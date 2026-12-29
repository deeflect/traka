//! Opt-in local OTLP HTTP/JSON listener (`traka otel-listen`) and config helper (`otel-env`).

use std::collections::VecDeque;
use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{sync_channel, SyncSender};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use jiff::Timestamp;
use rusqlite::{params, Connection};
use serde_json::{Map, Value};

use crate::db::{lock_db_timeout, open_db, publish_context, retry_sqlite_busy, QuotaCache};
use crate::{live, t3};

pub(crate) fn format_otel_env_warning(existing: Option<&str>, port: u16) -> Option<String> {
    let val = existing.map(str::trim).filter(|s| !s.is_empty())?;
    let trimmed = val.trim_end_matches('/');
    if trimmed == format!("http://127.0.0.1:{port}") || trimmed == format!("http://localhost:{port}") {
        Some(format!(
            "warning: OTEL_EXPORTER_OTLP_ENDPOINT is already set ({val}); if teeing to an upstream collector, run `traka otel-listen --port {port} --forward <url>`"
        ))
    } else {
        Some(format!(
            "warning: OTEL_EXPORTER_OTLP_ENDPOINT is already set to {val}; run `traka otel-listen --port {port} --forward {val}` to tee telemetry without losing your existing collector"
        ))
    }
}

pub fn print_env(port: u16) {
    if let Some(warn) = format_otel_env_warning(
        std::env::var("OTEL_EXPORTER_OTLP_ENDPOINT").ok().as_deref(),
        port,
    ) {
        eprintln!("{warn}");
    }
    println!("# Claude Code (~/.claude/settings.json env or shell):");
    println!("export CLAUDE_CODE_ENABLE_TELEMETRY=1");
    println!("export OTEL_EXPORTER_OTLP_PROTOCOL=http/json");
    println!("export OTEL_EXPORTER_OTLP_ENDPOINT=http://127.0.0.1:{port}");
    println!("export OTEL_LOGS_EXPORTER=otlp");
    println!("export OTEL_METRICS_EXPORTER=otlp");
    println!("export OTEL_LOG_USER_PROMPTS=0");
    println!();
    println!("# Codex (~/.codex/config.toml):");
    println!("[otel]");
    println!("log_user_prompt = false");
    println!();
    println!("[otel.exporter.\"otlp-http\"]");
    println!("endpoint = \"http://127.0.0.1:{port}/v1/logs\"");
    println!("protocol = \"json\"");
    println!();
    println!("[otel.metrics_exporter.\"otlp-http\"]");
    println!("endpoint = \"http://127.0.0.1:{port}/v1/metrics\"");
    println!("protocol = \"json\"");
}

const MAX_OTLP_BODY: usize = 4 * 1024 * 1024;
const MAX_HEADER_LINE_BYTES: usize = 8 * 1024;
const MAX_CHUNK_LINE_BYTES: usize = 128;
const MAX_HEADERS: usize = 64;
const MAX_TRAILERS: usize = 32;
const MAX_CONCURRENT_CONNS: usize = 16;
const CLIENT_IO_TIMEOUT: Duration = Duration::from_secs(5);
const REJECT_WRITE_TIMEOUT: Duration = Duration::from_millis(250);
const FORWARD_QUEUE_CAP: usize = 64;
const BG_LOCK_TIMEOUT: Duration = Duration::from_secs(10);
const HTTP_LOCK_TIMEOUT: Duration = Duration::from_secs(5);
const CHUNK_CAP_ERR: &str = "chunked body exceeds cap";

pub fn otel_lock_path(db_path: &Path) -> Option<PathBuf> {
    let s = db_path.as_os_str();
    if s.is_empty() || s == OsStr::new(":memory:") {
        return None;
    }
    let mut os = s.to_os_string();
    os.push(".otel.lock");
    Some(PathBuf::from(os))
}

pub(crate) fn acquire_listener_lock(db_path: &Path) -> Result<Option<File>, String> {
    let Some(lock_path) = otel_lock_path(db_path) else {
        return Ok(None);
    };
    if let Some(parent) = lock_path.parent() {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(parent)
            .map_err(|e| format!("create {}: {e}", parent.display()))?;
    }
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(&lock_path)
        .map_err(|e| format!("open {}: {e}", lock_path.display()))?;
    match file.try_lock() {
        Ok(()) => {
            let _ = file.set_len(0);
            let _ = writeln!(file, "{}", std::process::id());
            let _ = file.flush();
            Ok(Some(file))
        }
        Err(TryLockError::WouldBlock) => {
            Err(format!("another otel-listen already holds {}", lock_path.display()))
        }
        Err(TryLockError::Error(e)) => Err(format!("lock {}: {e}", lock_path.display())),
    }
}

/// Non-blocking probe returning true iff a live `otel-listen` process holds `<db_path>.otel.lock`.
pub fn is_listener_active(db_path: &Path) -> bool {
    let Some(lock_path) = otel_lock_path(db_path) else {
        return false;
    };
    let Ok(file) = OpenOptions::new().read(true).write(true).open(&lock_path) else {
        return false;
    };
    match file.try_lock() {
        Err(TryLockError::WouldBlock) => true,
        Ok(()) => {
            let _ = file.unlock();
            false
        }
        Err(TryLockError::Error(_)) => false,
    }
}

struct ForwardJob {
    url: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

pub(crate) struct Forwarder {
    base_url: String,
    tx: Option<SyncSender<ForwardJob>>,
    worker: Option<JoinHandle<()>>,
}

pub(crate) fn validate_forward_url(raw: &str, listen_port: u16) -> Result<String, String> {
    let trimmed = raw.trim();
    let parsed = url::Url::parse(trimmed).map_err(|e| format!("invalid --forward URL {raw:?}: {e}"))?;
    if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none() {
        return Err(format!("--forward URL must use http:// or https:// ({raw})"));
    }
    let is_loopback = matches!(parsed.host_str(), Some("127.0.0.1" | "localhost" | "[::1]"));
    let path = parsed.path().trim_end_matches('/');
    if parsed.scheme() == "http"
        && is_loopback
        && parsed.port_or_known_default() == Some(listen_port)
        && (path.is_empty() || matches!(path, "/v1/logs" | "/v1/metrics" | "/v1/traces"))
    {
        return Err(format!(
            "--forward URL {raw} points back to this listener on port {listen_port}"
        ));
    }
    Ok(trimmed.trim_end_matches('/').to_owned())
}

pub(crate) fn build_forward_target(base: &str, req_path: &str) -> String {
    if base.ends_with(req_path) {
        base.to_owned()
    } else {
        format!("{base}{req_path}")
    }
}

impl Forwarder {
    pub(crate) fn spawn(raw_url: &str, listen_port: u16) -> Result<Self, String> {
        let base_url = validate_forward_url(raw_url, listen_port)?;
        let (tx, rx) = sync_channel::<ForwardJob>(FORWARD_QUEUE_CAP);
        let worker = thread::spawn(move || {
            let agent: ureq::Agent = ureq::Agent::config_builder()
                .timeout_global(Some(Duration::from_secs(5)))
                .http_status_as_error(false)
                .build()
                .into();
            while let Ok(job) = rx.recv() {
                let mut req = agent.post(&job.url);
                let mut has_ct = false;
                for (k, v) in &job.headers {
                    if k.eq_ignore_ascii_case("content-type") {
                        has_ct = true;
                    }
                    req = req.header(k, v);
                }
                if !has_ct {
                    req = req.header("Content-Type", "application/json");
                }
                let _ = req.send(&job.body[..]);
            }
        });
        Ok(Self {
            base_url,
            tx: Some(tx),
            worker: Some(worker),
        })
    }

    fn try_forward(&self, req_path: &str, headers: &[(String, String)], body: &[u8]) {
        // Best-effort drop-on-full: never block the local OTLP receiver path.
        if let Some(tx) = &self.tx {
            let _ = tx.try_send(ForwardJob {
                url: build_forward_target(&self.base_url, req_path),
                headers: headers.to_vec(),
                body: body.to_vec(),
            });
        }
    }

    fn drain_and_join(&mut self) {
        self.tx.take();
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }

    pub(crate) fn shutdown(mut self) {
        self.drain_and_join();
    }
}

impl Drop for Forwarder {
    fn drop(&mut self) {
        self.drain_and_join();
    }
}

#[derive(Clone)]
pub(crate) struct ShutdownHandle {
    stop: Arc<AtomicBool>,
    bg_wake: Arc<(Mutex<bool>, Condvar)>,
    local_addr: SocketAddr,
}

impl ShutdownHandle {
    pub(crate) fn new(local_addr: SocketAddr) -> Self {
        Self {
            stop: Arc::new(AtomicBool::new(false)),
            bg_wake: Arc::new((Mutex::new(false), Condvar::new())),
            local_addr,
        }
    }

    fn is_stopped(&self) -> bool {
        self.stop.load(Ordering::Acquire)
    }

    fn mark_stopped(&self) {
        self.stop.store(true, Ordering::SeqCst);
        let mut g = self.bg_wake.0.lock().unwrap_or_else(|e| e.into_inner());
        *g = true;
        self.bg_wake.1.notify_all();
    }

    fn wait_tick(&self, dur: Duration) {
        let g = self.bg_wake.0.lock().unwrap_or_else(|e| e.into_inner());
        let _ = self
            .bg_wake
            .1
            .wait_timeout_while(g, dur, |_| !self.is_stopped());
    }

    #[cfg(test)]
    fn shutdown(&self) {
        self.mark_stopped();
        let _ = TcpStream::connect_timeout(&self.local_addr, Duration::from_millis(100));
    }
}

struct ConnPool {
    queue: VecDeque<TcpStream>,
    in_flight: usize,
    closed: bool,
}

fn open_ingest_db(quota_db: &Path) -> Option<Connection> {
    open_db(quota_db).ok()
}

fn run_background_tick(
    quota_db: &Path,
    t3_home: &Path,
    conn: &mut Connection,
    quota: &mut QuotaCache,
    ticks: &mut u32,
    lock_timeout: Duration,
) -> Result<(), String> {
    let _guard = lock_db_timeout(quota_db, lock_timeout)?;
    if let Err(e) = retry_sqlite_busy(|| live::drain_hook_queue(conn, t3_home)) {
        eprintln!("hook queue drain: {e}");
    }
    quota.ingest(conn);
    if let Err(e) = retry_sqlite_busy(|| t3::ingest(conn, t3_home, false)) {
        eprintln!("T3 ingest: {e}");
    }
    if let Err(e) = retry_sqlite_busy(|| publish_context(conn, t3_home)) {
        eprintln!("context publish: {e}");
    }
    *ticks = ticks.wrapping_add(1);
    if (*ticks).is_multiple_of(15) {
        let mut wal = quota_db.as_os_str().to_os_string();
        wal.push("-wal");
        if fs::metadata(PathBuf::from(wal)).is_ok_and(|m| m.len() > 0) {
            let _ = conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
        }
    }
    Ok(())
}

pub fn listen(home: &Path, db_path: &Path, port: u16, forward: Option<&str>) -> Result<(), String> {
    if let Some(url) = forward {
        validate_forward_url(url, port)?;
    }
    let addr = format!("127.0.0.1:{port}");
    let listener = TcpListener::bind(&addr).map_err(|e| format!("bind {addr}: {e}"))?;
    let local_addr = listener.local_addr().map_err(|e| format!("local_addr {addr}: {e}"))?;
    let handle = ShutdownHandle::new(local_addr);
    listen_until(home, db_path, listener, forward, &handle)
}

pub(crate) fn listen_until(
    home: &Path,
    db_path: &Path,
    listener: TcpListener,
    forward: Option<&str>,
    shutdown: &ShutdownHandle,
) -> Result<(), String> {
    let local_addr = shutdown.local_addr;
    let forwarder = match forward {
        Some(url) => Some(Forwarder::spawn(url, local_addr.port())?),
        None => None,
    };
    let conn_mu = Mutex::new(open_db(db_path)?);
    let _daemon_lock = acquire_listener_lock(db_path)?;
    match &forwarder {
        Some(fwd) => eprintln!(
            "traka otel-listen on http://{local_addr} -> {} (db {})",
            fwd.base_url,
            db_path.display()
        ),
        None => eprintln!(
            "traka otel-listen on http://{local_addr} (db {})",
            db_path.display()
        ),
    }

    let pool_mu = Mutex::new(ConnPool {
        queue: VecDeque::with_capacity(MAX_CONCURRENT_CONNS),
        in_flight: 0,
        closed: false,
    });
    let pool_cv = Condvar::new();
    let fwd_ref = forwarder.as_ref();

    thread::scope(|scope| {
        scope.spawn(|| {
            let mut conn = None;
            let mut quota = QuotaCache::new(home);
            let mut ticks: u32 = 0;
            while !shutdown.is_stopped() {
                conn = conn.or_else(|| open_ingest_db(db_path));
                if let Some(conn) = &mut conn {
                    if let Err(e) = run_background_tick(
                        db_path,
                        home,
                        conn,
                        &mut quota,
                        &mut ticks,
                        BG_LOCK_TIMEOUT,
                    ) {
                        eprintln!("background tick skipped ({e})");
                    }
                }
                shutdown.wait_tick(Duration::from_secs(60));
            }
        });

        for _ in 0..MAX_CONCURRENT_CONNS {
            scope.spawn(|| loop {
                let stream = {
                    let mut g = pool_mu.lock().unwrap_or_else(|e| e.into_inner());
                    loop {
                        if let Some(s) = g.queue.pop_front() {
                            break Some(s);
                        }
                        if g.closed {
                            break None;
                        }
                        g = pool_cv.wait(g).unwrap_or_else(|e| e.into_inner());
                    }
                };
                let Some(stream) = stream else { break };
                serve_stream(stream, db_path, &conn_mu, fwd_ref);
                let mut g = pool_mu.lock().unwrap_or_else(|e| e.into_inner());
                g.in_flight -= 1;
            });
        }

        while !shutdown.is_stopped() {
            let stream = match listener.accept() {
                Ok((stream, _)) => stream,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                    continue;
                }
                Err(_) if shutdown.is_stopped() => break,
                Err(_) => {
                    thread::sleep(Duration::from_millis(10));
                    continue;
                }
            };
            if shutdown.is_stopped() {
                break;
            }
            let rejected = {
                let mut g = pool_mu.lock().unwrap_or_else(|e| e.into_inner());
                if g.closed || g.in_flight >= MAX_CONCURRENT_CONNS {
                    Some(stream)
                } else {
                    g.in_flight += 1;
                    g.queue.push_back(stream);
                    pool_cv.notify_one();
                    None
                }
            };
            if let Some(mut excess) = rejected {
                let _ = excess.set_nonblocking(false);
                let _ = excess.set_write_timeout(Some(REJECT_WRITE_TIMEOUT));
                write_http_response(&mut excess, "503 Service Unavailable", false);
            }
        }

        {
            let mut g = pool_mu.lock().unwrap_or_else(|e| e.into_inner());
            g.closed = true;
            pool_cv.notify_all();
        }
        shutdown.mark_stopped();
    });

    if let Some(fwd) = forwarder {
        fwd.shutdown();
    }
    Ok(())
}

fn serve_stream(
    stream: TcpStream,
    db_path: &Path,
    conn_mu: &Mutex<Connection>,
    forwarder: Option<&Forwarder>,
) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(CLIENT_IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(CLIENT_IO_TIMEOUT));
    let mut reader = BufReader::new(stream);
    let status = handle_request_shared(db_path, conn_mu, &mut reader, forwarder, HTTP_LOCK_TIMEOUT);
    let mut stream = reader.into_inner();
    write_http_response(&mut stream, status, status != "200 OK");
}

fn write_http_response(stream: &mut TcpStream, status: &str, drain_unread: bool) {
    let ok = write!(
        stream,
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
    )
    .and_then(|()| stream.flush())
    .is_ok();
    let _ = stream.shutdown(Shutdown::Write);
    if ok && drain_unread {
        let _ = stream.set_read_timeout(Some(Duration::from_millis(25)));
        let mut scratch = [0u8; 4096];
        for _ in 0..16 {
            match stream.read(&mut scratch) {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum LineError {
    TooLong,
    Malformed,
}

fn read_line_capped(reader: &mut impl BufRead, max_bytes: usize) -> Result<String, LineError> {
    let mut buf = Vec::new();
    let n = reader
        .take((max_bytes as u64) + 1)
        .read_until(b'\n', &mut buf)
        .map_err(|_| LineError::Malformed)?;
    if n == 0 {
        return Err(LineError::Malformed);
    }
    if buf.len() > max_bytes {
        return Err(LineError::TooLong);
    }
    if buf.pop() != Some(b'\n') {
        return Err(LineError::Malformed);
    }
    if buf.last() == Some(&b'\r') {
        buf.pop();
    }
    if buf.contains(&b'\r') || buf.contains(&b'\0') {
        return Err(LineError::Malformed);
    }
    String::from_utf8(buf).map_err(|_| LineError::Malformed)
}

fn is_http_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~'
        )
}

fn is_stripped_forward_header(key: &str) -> bool {
    [
        "host",
        "accept-encoding",
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
        "expect",
        "content-length",
        "content-encoding",
    ]
    .iter()
    .any(|h| key.eq_ignore_ascii_case(h))
}

struct ParsedOtlpRequest {
    kind: &'static str,
    req_path: String,
    fwd_headers: Vec<(String, String)>,
    body: Vec<u8>,
}

fn parse_otlp_http_request(
    reader: &mut impl BufRead,
    collect_fwd_headers: bool,
) -> Result<ParsedOtlpRequest, &'static str> {
    const BAD_REQUEST: &str = "400 Bad Request";
    const HEADER_TOO_LARGE: &str = "431 Request Header Fields Too Large";

    let req_line = read_line_capped(reader, MAX_HEADER_LINE_BYTES).map_err(|_| BAD_REQUEST)?;
    let mut request = req_line.split_ascii_whitespace();
    let Some("POST") = request.next() else {
        return Err(BAD_REQUEST);
    };
    let Some(req_path) = request.next() else {
        return Err(BAD_REQUEST);
    };
    let Some(version) = request.next() else {
        return Err(BAD_REQUEST);
    };
    if !matches!(version, "HTTP/1.1" | "HTTP/1.0") || request.next().is_some() {
        return Err(BAD_REQUEST);
    }
    let kind = match req_path {
        "/v1/logs" => "log",
        "/v1/metrics" => "metric",
        "/v1/traces" => "span",
        _ => return Err("404 Not Found"),
    };
    let req_path = req_path.to_owned();

    let mut header_count = 0usize;
    let mut content_len = None;
    let mut chunked = false;
    let mut unsupported_encoding = false;
    let mut connection_tokens: Vec<String> = Vec::new();
    let mut fwd_headers: Vec<(String, String)> = Vec::new();

    loop {
        let line = match read_line_capped(reader, MAX_HEADER_LINE_BYTES) {
            Ok(line) => line,
            Err(LineError::TooLong) => return Err(HEADER_TOO_LARGE),
            Err(LineError::Malformed) => return Err(BAD_REQUEST),
        };
        if line.is_empty() {
            break;
        }
        header_count += 1;
        if header_count > MAX_HEADERS {
            return Err(HEADER_TOO_LARGE);
        }
        let Some((key, val)) = line.split_once(':') else {
            return Err(BAD_REQUEST);
        };
        if key.is_empty() || !key.bytes().all(is_http_tchar) {
            return Err(BAD_REQUEST);
        }
        let val_trim = val.trim_matches([' ', '\t']);
        if key.eq_ignore_ascii_case("content-length") {
            if val_trim.is_empty() || !val_trim.bytes().all(|b| b.is_ascii_digit()) {
                return Err(BAD_REQUEST);
            }
            let Ok(len) = val_trim.parse::<usize>() else {
                return Err(BAD_REQUEST);
            };
            if content_len.replace(len).is_some() {
                return Err(BAD_REQUEST);
            }
        } else if key.eq_ignore_ascii_case("transfer-encoding") {
            if chunked || !val_trim.eq_ignore_ascii_case("chunked") {
                return Err(BAD_REQUEST);
            }
            chunked = true;
        } else if key.eq_ignore_ascii_case("content-encoding") {
            let is_identity = !val_trim.is_empty()
                && val_trim
                    .split(',')
                    .all(|c| c.trim_matches([' ', '\t']).eq_ignore_ascii_case("identity"));
            if !is_identity {
                unsupported_encoding = true;
            }
        } else if key.eq_ignore_ascii_case("connection") {
            if collect_fwd_headers {
                for tok in val_trim.split(',') {
                    let tok = tok.trim_matches([' ', '\t']);
                    if !tok.is_empty() {
                        connection_tokens.push(tok.to_ascii_lowercase());
                    }
                }
            }
        } else if collect_fwd_headers && !is_stripped_forward_header(key) {
            fwd_headers.push((key.to_owned(), val_trim.to_owned()));
        }
    }

    if chunked && content_len.is_some() {
        return Err(BAD_REQUEST);
    }
    if unsupported_encoding {
        return Err("415 Unsupported Media Type");
    }

    if !connection_tokens.is_empty() {
        fwd_headers.retain(|(k, _)| {
            !connection_tokens
                .iter()
                .any(|tok| k.eq_ignore_ascii_case(tok))
        });
    }
    fwd_headers.truncate(16);

    let body = if chunked {
        match decode_chunked(reader, MAX_OTLP_BODY) {
            Ok(body) => body,
            Err(e) if e == CHUNK_CAP_ERR => return Err("413 Content Too Large"),
            Err(_) => return Err(BAD_REQUEST),
        }
    } else {
        let len = content_len.unwrap_or(0);
        if len > MAX_OTLP_BODY {
            return Err("413 Content Too Large");
        }
        let mut body = Vec::with_capacity(len.min(64 * 1024));
        if reader.take(len as u64).read_to_end(&mut body).is_err() || body.len() != len {
            return Err(BAD_REQUEST);
        }
        body
    };

    Ok(ParsedOtlpRequest {
        kind,
        req_path,
        fwd_headers,
        body,
    })
}

#[cfg(test)]
fn handle_request(conn: &Connection, reader: &mut impl BufRead) -> &'static str {
    handle_request_with(Path::new(":memory:"), conn, reader, None)
}

#[cfg(test)]
fn handle_request_with(
    db_path: &Path,
    conn: &Connection,
    reader: &mut impl BufRead,
    forwarder: Option<&Forwarder>,
) -> &'static str {
    handle_request_with_timeout(db_path, conn, reader, forwarder, HTTP_LOCK_TIMEOUT)
}

#[cfg(test)]
fn handle_request_with_timeout(
    db_path: &Path,
    conn: &Connection,
    reader: &mut impl BufRead,
    forwarder: Option<&Forwarder>,
    lock_timeout: Duration,
) -> &'static str {
    handle_request_inner(db_path, reader, forwarder, lock_timeout, |kind, val| {
        ingest_otlp_value(conn, kind, val)
    })
}

fn handle_request_shared(
    db_path: &Path,
    conn_mu: &Mutex<Connection>,
    reader: &mut impl BufRead,
    forwarder: Option<&Forwarder>,
    lock_timeout: Duration,
) -> &'static str {
    handle_request_inner(db_path, reader, forwarder, lock_timeout, |kind, val| {
        let conn = conn_mu.lock().unwrap_or_else(|e| e.into_inner());
        ingest_otlp_value(&conn, kind, val)
    })
}

fn handle_request_inner(
    db_path: &Path,
    reader: &mut impl BufRead,
    forwarder: Option<&Forwarder>,
    lock_timeout: Duration,
    ingest_fn: impl FnOnce(&str, &Value) -> Result<usize, IngestError>,
) -> &'static str {
    const BAD_REQUEST: &str = "400 Bad Request";
    let parsed = match parse_otlp_http_request(reader, forwarder.is_some()) {
        Ok(req) => req,
        Err(status) => return status,
    };
    let Ok(value) = serde_json::from_slice::<Value>(&parsed.body) else {
        return BAD_REQUEST;
    };
    let _guard = match lock_db_timeout(db_path, lock_timeout) {
        Ok(guard) => guard,
        Err(e) => {
            eprintln!("otlp ingest skipped ({e})");
            return "503 Service Unavailable";
        }
    };
    let res = ingest_fn(parsed.kind, &value);
    drop(_guard);
    match res {
        Ok(_) => {
            if let Some(fwd) = forwarder {
                fwd.try_forward(&parsed.req_path, &parsed.fwd_headers, &parsed.body);
            }
            "200 OK"
        }
        Err(IngestError::Payload) => BAD_REQUEST,
        Err(IngestError::Busy) => "503 Service Unavailable",
        Err(IngestError::Storage) => "500 Internal Server Error",
    }
}

pub fn decode_chunked(reader: &mut impl BufRead, cap: usize) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    loop {
        let line = match read_line_capped(reader, MAX_CHUNK_LINE_BYTES) {
            Ok(line) => line,
            Err(LineError::TooLong) => return Err("chunk size line exceeds limit".into()),
            Err(LineError::Malformed) => return Err("unexpected EOF in chunked header".into()),
        };
        let size_hex = line
            .split(';')
            .next()
            .unwrap_or("")
            .trim_end_matches([' ', '\t']);
        if size_hex.is_empty() || !size_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("invalid chunk size".into());
        }
        let size = usize::from_str_radix(size_hex, 16).map_err(|e| e.to_string())?;
        if size == 0 {
            let mut trailer_count = 0usize;
            loop {
                let tr = match read_line_capped(reader, MAX_HEADER_LINE_BYTES) {
                    Ok(tr) => tr,
                    Err(LineError::TooLong) => return Err("chunk trailer line exceeds limit".into()),
                    Err(LineError::Malformed) => {
                        return Err("unexpected EOF in chunked trailers".into())
                    }
                };
                if tr.is_empty() {
                    break;
                }
                trailer_count += 1;
                if trailer_count > MAX_TRAILERS {
                    return Err("too many chunked trailers".into());
                }
                let Some((key, _)) = tr.split_once(':') else {
                    return Err("malformed chunk trailer".into());
                };
                if key.is_empty() || !key.bytes().all(is_http_tchar) {
                    return Err("malformed chunk trailer".into());
                }
            }
            return Ok(out);
        }
        if out.len().saturating_add(size) > cap {
            return Err(CHUNK_CAP_ERR.into());
        }
        out.reserve(size.min(64 * 1024));
        let before = out.len();
        let read = reader
            .take(size as u64)
            .read_to_end(&mut out)
            .map_err(|e| e.to_string())?;
        if read != size || out.len() != before + size {
            return Err("unexpected EOF in chunk body".into());
        }
        let mut crlf = [0u8; 2];
        reader.read_exact(&mut crlf).map_err(|e| e.to_string())?;
        if &crlf != b"\r\n" {
            return Err("invalid chunk terminator".into());
        }
    }
}

#[derive(Debug)]
enum IngestError {
    Payload,
    Busy,
    Storage,
}

impl std::fmt::Display for IngestError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Payload => f.write_str("invalid payload"),
            Self::Busy => f.write_str("database is locked"),
            Self::Storage => f.write_str("storage error"),
        }
    }
}

impl From<rusqlite::Error> for IngestError {
    fn from(e: rusqlite::Error) -> Self {
        if crate::db::is_sqlite_busy(&e.to_string()) {
            Self::Busy
        } else {
            Self::Storage
        }
    }
}

struct ImmediateTx<'a> {
    conn: &'a Connection,
    committed: bool,
}

impl<'a> ImmediateTx<'a> {
    fn begin(conn: &'a Connection) -> rusqlite::Result<Self> {
        conn.execute_batch("BEGIN IMMEDIATE")?;
        Ok(Self { conn, committed: false })
    }

    fn commit(mut self) -> rusqlite::Result<()> {
        self.conn.execute_batch("COMMIT")?;
        self.committed = true;
        Ok(())
    }
}

impl Drop for ImmediateTx<'_> {
    fn drop(&mut self) {
        if !self.committed {
            let _ = self.conn.execute_batch("ROLLBACK");
        }
    }
}

// 100k overall ceiling (~15 MB); metrics are separately capped so high-rate gauges/histograms never evict logs/spans.
const MAX_OTLP_ROWS: i64 = 100_000;
const MAX_OTLP_METRIC_ROWS: i64 = 20_000;
const MAX_ATTRS_JSON: usize = 768;

#[cfg(test)]
fn ingest_otlp_json(conn: &Connection, kind: &str, body: &[u8]) -> Result<usize, IngestError> {
    let value: Value = serde_json::from_slice(body).map_err(|_| IngestError::Payload)?;
    ingest_otlp_value(conn, kind, &value)
}

fn ingest_otlp_value(conn: &Connection, kind: &str, value: &Value) -> Result<usize, IngestError> {
    retry_sqlite_busy(|| ingest_otlp_value_once(conn, kind, value))
}

fn ingest_otlp_value_once(conn: &Connection, kind: &str, value: &Value) -> Result<usize, IngestError> {
    let (resource_key, scope_key, record_key, time_key) = match kind {
        "log" => ("resourceLogs", "scopeLogs", "logRecords", "timeUnixNano"),
        "metric" => ("resourceMetrics", "scopeMetrics", "metrics", "timeUnixNano"),
        "span" => ("resourceSpans", "scopeSpans", "spans", "startTimeUnixNano"),
        _ => return Err(IngestError::Payload),
    };
    let resources = records(value, resource_key)?;
    if resources.is_empty() {
        return Ok(0);
    }

    let now_ms = Timestamp::now().as_millisecond();
    let mut count = 0;
    let tx = ImmediateTx::begin(conn)?;
    {
        let mut stmt = tx.conn.prepare_cached(
            "INSERT INTO otel_events (ts_ms, harness, kind, name, status_code, duration_ms, attempt, tokens, attrs_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        )?;
        let mut insert = |harness: Option<&str>,
                          name: Option<&str>,
                          record: &Value,
                          mut attrs: Map<String, Value>|
         -> rusqlite::Result<()> {
            let ts_ms = record
                .get(time_key)
                .and_then(nano_ms)
                .or_else(|| record.get("observedTimeUnixNano").and_then(nano_ms))
                .unwrap_or(now_ms);
            let mut severity_num = None;
            if kind == "log" {
                if let Some(severity) = record
                    .get("severityNumber")
                    .and_then(Value::as_u64)
                    .filter(|n| (1..=24).contains(n))
                {
                    severity_num = Some(severity);
                    attrs.insert("severity_number".into(), severity.into());
                }
            }
            let status = attrs_i64(&attrs, &["http.response.status_code", "status_code"]);
            let duration = attrs_i64(
                &attrs,
                &[
                    "duration_ms",
                    "interaction.duration_ms",
                    "total_duration_ms",
                ],
            );
            let attempt = attrs_i64(&attrs, &["attempt"]);
            let tokens = attrs_i64(
                &attrs,
                &[
                    "input_tokens",
                    "input_token_count",
                    "output_tokens",
                    "output_token_count",
                    "cache_read_tokens",
                    "cached_token_count",
                ],
            );
            // Drop unnamed non-error internal logs so null-name tracing spam never evicts real telemetry.
            if kind == "log"
                && name.is_none()
                && severity_num.is_none_or(|s| s < 17)
                && status.is_none()
                && duration.is_none()
                && tokens.is_none()
            {
                return Ok(());
            }
            let attrs_json = (!attrs.is_empty())
                .then(|| Value::Object(attrs).to_string())
                .filter(|s| s.len() <= MAX_ATTRS_JSON);
            count += stmt.execute(params![
                ts_ms, harness, kind, name, status, duration, attempt, tokens, attrs_json
            ])?;
            Ok(())
        };

        for resource in resources {
            let harness = service_name(resource.get("resource"));
            for scope in records(resource, scope_key)? {
                for record in records(scope, record_key)? {
                    if !record.is_object() {
                        return Err(IngestError::Payload);
                    }
                    match kind {
                        "log" => {
                            let name = record
                                .get("eventName")
                                .and_then(Value::as_str)
                                .and_then(event_name)
                                .or_else(|| {
                                    attr(record, "event.name")
                                        .and_then(Value::as_str)
                                        .and_then(event_name)
                                })
                                .or_else(|| {
                                    record
                                        .pointer("/body/stringValue")
                                        .and_then(Value::as_str)
                                        .and_then(event_name)
                                });
                            // Session-id-only lifecycle noise; hook_execution_complete carries the useful data.
                            if name.is_some_and(|n| {
                                matches!(
                                    n.strip_prefix("claude_code.").unwrap_or(n),
                                    "hook_execution_start" | "hook_registered"
                                )
                            }) {
                                continue;
                            }
                            insert(harness, name, record, numeric_attrs(record))?;
                        }
                        "metric" => {
                            let Some(name) = record
                                .get("name")
                                .and_then(Value::as_str)
                                .filter(|name| metric_name(name))
                            else {
                                continue;
                            };
                            for data in ["sum", "gauge", "histogram"]
                                .iter()
                                .filter_map(|key| record.get(key))
                            {
                                for point in records(data, "dataPoints")? {
                                    if !point.is_object() {
                                        return Err(IngestError::Payload);
                                    }
                                    let attrs = metric_attrs(name, data, point);
                                    if !attrs.contains_key("value")
                                        && !attrs.contains_key("count")
                                        && !attrs.contains_key("sum")
                                    {
                                        continue;
                                    }
                                    insert(harness, Some(name), point, attrs)?;
                                }
                            }
                        }
                        _ => {
                            let Some(name) =
                                record.get("name").and_then(Value::as_str).filter(|name| {
                                    matches!(
                                        *name,
                                        "claude_code.interaction"
                                            | "claude_code.llm_request"
                                            | "claude_code.hook"
                                            | "claude_code.tool"
                                            | "claude_code.tool.blocked_on_user"
                                            | "claude_code.tool.execution"
                                    )
                                })
                            else {
                                continue;
                            };
                            insert(harness, Some(name), record, numeric_attrs(record))?;
                        }
                    }
                }
            }
        }
    }

    if count > 0 {
        if kind == "metric" {
            tx.conn.prepare_cached(
                "DELETE FROM otel_events
                 WHERE kind = 'metric'
                   AND id <= COALESCE(
                       (SELECT id FROM otel_events WHERE kind = 'metric' ORDER BY id DESC LIMIT 1 OFFSET ?1),
                       0
                   )",
            )?
            .execute([MAX_OTLP_METRIC_ROWS])?;
        }
        // shortcut: gaps from individual row deletions can leave fewer survivors, use exact row counts if needed.
        tx.conn.prepare_cached(
            "DELETE FROM otel_events WHERE id <= (SELECT MAX(id) FROM otel_events) - ?1",
        )?
        .execute([MAX_OTLP_ROWS])?;
    }
    tx.commit()?;
    Ok(count)
}

fn records<'a>(container: &'a Value, key: &str) -> Result<&'a [Value], IngestError> {
    let object = container.as_object().ok_or(IngestError::Payload)?;
    match object.get(key) {
        None => Ok(&[]),
        Some(items) => items
            .as_array()
            .map(Vec::as_slice)
            .ok_or(IngestError::Payload),
    }
}

fn attributes(record: &Value) -> impl Iterator<Item = (&str, &Value)> {
    record
        .get("attributes")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|item| Some((item.get("key")?.as_str()?, item.get("value")?)))
}

fn attr<'a>(record: &'a Value, key: &str) -> Option<&'a Value> {
    attributes(record)
        .find(|(name, _)| *name == key)?
        .1
        .get("stringValue")
}

fn service_name(resource: Option<&Value>) -> Option<&'static str> {
    let name = attr(resource?, "service.name")?
        .as_str()?
        .to_ascii_lowercase();
    if name.contains("claude") {
        Some("claude")
    } else if name.contains("codex") {
        Some("codex")
    } else {
        None
    }
}

fn event_name(name: &str) -> Option<&str> {
    let event = name.strip_prefix("claude_code.").unwrap_or(name);
    match event {
        "managed_settings_resolved"
        | "hook_execution_start"
        | "hook_registered"
        | "plugin_loaded"
        | "hook_execution_complete"
        | "user_prompt"
        | "api_request"
        | "api_error"
        | "api_refusal"
        | "tool_result"
        | "tool_decision" => Some(name),
        _ if matches!(
            name,
            "codex.api_request"
                | "codex.sse_event"
                | "codex.user_prompt"
                | "codex.tool_result"
                | "codex.tool_decision"
                | "codex.conversation_starts"
                | "codex.startup_phase"
                | "codex.turn_ttft"
                | "codex.turn_cost"
                | "codex.websocket_connect"
                | "codex.websocket_request"
                | "codex.auth_recovery"
                | "codex.sandbox_outcome"
        ) =>
        {
            Some(name)
        }
        _ => None,
    }
}

fn is_noisy_codex_metric(tail: &str) -> bool {
    tail.split('.').any(|seg| {
        matches!(
            seg,
            "sqlite"
                | "db"
                | "state_db"
                | "websocket"
                | "ws"
                | "websocket_frame"
                | "websocket_ping"
                | "otel"
                | "tokio"
        ) || seg.starts_with("websocket_")
            || seg.starts_with("sqlite_")
    })
}

fn metric_name(name: &str) -> bool {
    name.len() <= 96
        && name.split_once('.').is_some_and(|(namespace, tail)| {
            matches!(namespace, "claude_code" | "codex")
                && !(namespace == "codex" && is_noisy_codex_metric(tail))
                && tail.split('.').all(|part| {
                    part.starts_with(|c: char| c.is_ascii_lowercase())
                        && part
                            .bytes()
                            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_')
                })
        })
}

fn nano_ms(v: &Value) -> Option<i64> {
    let n = v
        .as_str()
        .and_then(|s| s.parse::<u64>().ok())
        .or_else(|| v.as_u64())?;
    (n > 0).then_some((n / 1_000_000) as i64)
}

fn parse_i64(v: &Value) -> Option<i64> {
    v.as_i64()
        .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
}

fn attrs_i64(attrs: &Map<String, Value>, keys: &[&str]) -> Option<i64> {
    keys.iter()
        .find_map(|k| attrs.get(*k).and_then(Value::as_i64))
}

fn uuid_shape(id: &str) -> bool {
    id.len() == 36
        && id.bytes().enumerate().all(|(i, b)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                b == b'-'
            } else {
                b.is_ascii_hexdigit()
            }
        })
}

fn numeric_attrs(record: &Value) -> Map<String, Value> {
    attributes(record)
        .filter_map(|(k, v)| match k {
            "http.response.status_code"
            | "status_code"
            | "duration_ms"
            | "attempt"
            | "input_tokens"
            | "output_tokens"
            | "cache_read_tokens"
            | "cache_creation_tokens"
            | "input_token_count"
            | "output_token_count"
            | "cached_token_count"
            | "cache_write_token_count"
            | "reasoning_token_count"
            | "ttft_ms"
            | "cost_usd_micros"
            | "interaction.duration_ms"
            | "total_duration_ms"
            | "num_blocking"
            | "num_non_blocking_error" => {
                let n = parse_i64(v.get("intValue").or_else(|| v.get("stringValue"))?)?;
                (n >= 0).then(|| (k.into(), n.into()))
            }
            // Claude Code sends e.g. "PreToolUse:Bash"; bounded so attrs_json stays under its cap.
            "hook_event" | "hook_name" => {
                let s = v.get("stringValue")?.as_str()?;
                (s.len() <= 96 && s.bytes().all(|b| b.is_ascii_graphic()))
                    .then(|| (k.into(), s.into()))
            }
            "session.id" | "conversation.id" => {
                let id = v.get("stringValue")?.as_str()?;
                uuid_shape(id).then(|| (k.into(), id.into()))
            }
            _ => None,
        })
        .collect()
}

fn metric_attrs(name: &str, data: &Value, point: &Value) -> Map<String, Value> {
    let mut attrs = Map::new();
    for (key, field) in [("value", "asInt"), ("count", "count")] {
        if let Some(n) = point.get(field).and_then(parse_i64) {
            attrs.insert(key.into(), n.into());
        }
    }
    for (key, field) in [("value", "asDouble"), ("sum", "sum")] {
        if let Some(n) = point
            .get(field)
            .and_then(Value::as_f64)
            .and_then(serde_json::Number::from_f64)
        {
            attrs.entry(key).or_insert(Value::Number(n));
        }
    }
    if let Some(n) = data
        .get("aggregationTemporality")
        .and_then(Value::as_u64)
        .filter(|n| (1..=2).contains(n))
    {
        attrs.insert("aggregation_temporality".into(), n.into());
    }
    if name == "claude_code.token.usage" {
        if let Some(kind @ ("input" | "output" | "cacheRead" | "cacheCreation")) =
            attr(point, "type").and_then(Value::as_str)
        {
            attrs.insert("type".into(), kind.into());
        }
    }
    attrs
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn log_batch(logs: Value) -> Value {
        json!({"resourceLogs": [{"scopeLogs": [{"logRecords": logs}]}]})
    }

    #[test]
    fn background_ingest_uses_listener_busy_timeout() {
        let db = open_ingest_db(Path::new(":memory:")).unwrap();
        let timeout: u64 = db.pragma_query_value(None, "busy_timeout", |row| row.get(0)).unwrap();
        assert_eq!(timeout, 15000);
    }

    #[test]
    fn ingests_claude_and_codex_otlp_logs() {
        let dir = std::env::temp_dir().join(format!("traka-otel-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let conn = open_db(&dir.join("trace.db")).unwrap();
        let body = br#"{
          "resourceLogs": [{
            "resource": {"attributes": [{"key":"service.name","value":{"stringValue":"OpenAI-Codex-CLI"}}]},
            "scopeLogs": [{
              "logRecords": [{
                "timeUnixNano": "1795543181000000000",
                "attributes": [
                  {"key":"event.name","value":{"stringValue":"codex.api_request"}},
                  {"key":"http.response.status_code","value":{"intValue":"429"}},
                  {"key":"duration_ms","value":{"intValue":812}},
                  {"key":"attempt","value":{"intValue":2}},
                  {"key":"prompt","value":{"stringValue":"secret text"}}
                ]
              }]
            }]
          }]
        }"#;
        assert_eq!(ingest_otlp_json(&conn, "log", body).unwrap(), 1);
        let (h, name, status, dur, attempt, attrs): (String, String, i64, i64, i64, String) = conn
            .query_row("SELECT harness, name, status_code, duration_ms, attempt, attrs_json FROM otel_events", [], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?))
            })
            .unwrap();
        assert_eq!(
            (h.as_str(), name.as_str(), status, dur, attempt),
            ("codex", "codex.api_request", 429, 812, 2)
        );
        assert!(!attrs.contains("secret text"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn stores_only_bounded_fields_and_uses_observed_timestamp() {
        let conn = open_db(Path::new(":memory:")).unwrap();
        let hostile = "秘密🙂".repeat(400);
        let body = log_batch(json!([
            {
                "eventName": "claude_code.api_request",
                "timeUnixNano": "0",
                "observedTimeUnixNano": "1795543181000000000",
                "body": {"stringValue": hostile},
                "attributes": [
                    {"key": "user.email", "value": {"stringValue": "private-identity"}},
                    {"key": "session.id", "value": {"stringValue": "d1a04e82-d296-4739-92fd-2bdb21fa8617"}},
                    {"key": "conversation.id", "value": {"stringValue": hostile}},
                    {"key": "error.message", "value": {"stringValue": hostile}},
                    {"key": "response", "value": {"stringValue": hostile}},
                    {"key": "duration_ms", "value": {"stringValue": "812"}},
                    {"key": "cache_read_tokens", "value": {"intValue": "9223372036854775807"}},
                    {"key": "output_tokens", "value": {"stringValue": hostile}}
                ]
            },
            {
                "body": {"stringValue": hostile},
                "eventName": "codex.private.note",
                "severityNumber": 17,
                "timeUnixNano": 0
            },
            {
                "body": {"stringValue": "unnamed internal debug noise"},
                "eventName": "codex.internal.debug",
                "severityNumber": 9
            },
            {"body": {"stringValue": "codex.sse_event"}}
        ]));
        let before = Timestamp::now().as_millisecond();
        assert_eq!(
            ingest_otlp_json(&conn, "log", body.to_string().as_bytes()).unwrap(),
            3
        );
        let mut stmt = conn
            .prepare("SELECT name, ts_ms, attrs_json FROM otel_events ORDER BY id")
            .unwrap();
        let mut rows = stmt.query([]).unwrap();
        let row = rows.next().unwrap().unwrap();
        assert_eq!(row.get::<_, String>(0).unwrap(), "claude_code.api_request");
        assert_eq!(row.get::<_, i64>(1).unwrap(), 1_795_543_181_000);
        let attrs = row.get::<_, String>(2).unwrap();
        assert!(attrs.len() <= MAX_ATTRS_JSON);
        assert_eq!(
            serde_json::from_str::<Value>(&attrs).unwrap(),
            json!({
                "duration_ms": 812,
                "cache_read_tokens": i64::MAX,
                "session.id": "d1a04e82-d296-4739-92fd-2bdb21fa8617"
            })
        );
        let row = rows.next().unwrap().unwrap();
        assert_eq!(row.get::<_, Option<String>>(0).unwrap(), None);
        assert!(row.get::<_, i64>(1).unwrap() >= before);
        assert_eq!(
            row.get::<_, String>(2).unwrap(),
            r#"{"severity_number":17}"#
        );
        let row = rows.next().unwrap().unwrap();
        assert_eq!(row.get::<_, String>(0).unwrap(), "codex.sse_event");
    }

    #[test]
    fn stores_metric_values_and_filters_noisy_codex_internal_metrics() {
        let conn = open_db(Path::new(":memory:")).unwrap();
        let body = json!({"resourceMetrics": [{"scopeMetrics": [{"metrics": [
            {"name": "claude_code.token.usage", "sum": {"aggregationTemporality": 2, "dataPoints": [{
                "asInt": "630", "attributes": [
                    {"key": "type", "value": {"stringValue": "cacheRead"}},
                    {"key": "user.email", "value": {"stringValue": "private-identity"}}
                ]
            }]}},
            {"name": "codex.turn.duration_ms", "histogram": {"dataPoints": [{"count": "2", "sum": 6.5}]}},
            {"name": "codex.sqlite.logs.write.duration_ms", "histogram": {"dataPoints": [{"count": "2", "sum": 6.5}]}},
            {"name": "codex.websocket.frame.bytes", "sum": {"dataPoints": [{"asInt": "1024"}]}},
            {"name": "", "gauge": {"dataPoints": [{"asDouble": 1.0}]}},
            {"gauge": {"dataPoints": [{"asDouble": 1.0}]}},
            {"name": "codex.turn.empty", "gauge": {"dataPoints": [{}]}},
            {"name": "codex.private message", "gauge": {"dataPoints": [{"asDouble": 1.0}]}},
            {"name": format!("codex.{}", "a".repeat(500)), "gauge": {"dataPoints": [{"asDouble": 1.0}]}}
        ]}]}]});
        assert_eq!(
            ingest_otlp_json(&conn, "metric", body.to_string().as_bytes()).unwrap(),
            2
        );
        let mut stmt = conn
            .prepare("SELECT name, attrs_json FROM otel_events ORDER BY id")
            .unwrap();
        let mut rows = stmt.query([]).unwrap();
        for (name, attrs) in [
            (
                "claude_code.token.usage",
                json!({"aggregation_temporality": 2, "type": "cacheRead", "value": 630}),
            ),
            (
                "codex.turn.duration_ms",
                json!({"count": 2, "sum": 6.5}),
            ),
        ] {
            let row = rows.next().unwrap().unwrap();
            assert_eq!(row.get::<_, String>(0).unwrap(), name);
            assert_eq!(
                serde_json::from_str::<Value>(&row.get::<_, String>(1).unwrap()).unwrap(),
                attrs
            );
        }

        // Unnamed spans are also dropped
        let spans = json!({"resourceSpans": [{"scopeSpans": [{"spans": [
            {"name": "codex.internal.poll"},
            {"name": "claude_code.tool.execution"}
        ]}]}]});
        assert_eq!(
            ingest_otlp_json(&conn, "span", spans.to_string().as_bytes()).unwrap(),
            1
        );
    }

    #[test]
    fn metric_cap_never_evicts_log_events() {
        let conn = open_db(Path::new(":memory:")).unwrap();
        conn.execute(
            "INSERT INTO otel_events (ts_ms, harness, kind, name) VALUES (1, 'claude', 'log', 'claude_code.api_request')",
            [],
        )
        .unwrap();
        conn.execute(
            "WITH RECURSIVE ids(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM ids WHERE n < ?1)
             INSERT INTO otel_events (ts_ms, harness, kind, name) SELECT n, 'codex', 'metric', 'codex.turn.duration_ms' FROM ids",
            [MAX_OTLP_METRIC_ROWS + 50],
        )
        .unwrap();
        let metric_body = json!({"resourceMetrics": [{"scopeMetrics": [{"metrics": [
            {"name": "codex.turn.duration_ms", "gauge": {"dataPoints": [{"asInt": "10"}]}}
        ]}]}]});
        assert_eq!(
            ingest_otlp_json(&conn, "metric", metric_body.to_string().as_bytes()).unwrap(),
            1
        );
        let log_survivors: i64 = conn
            .query_row("SELECT COUNT(*) FROM otel_events WHERE kind = 'log'", [], |r| r.get(0))
            .unwrap();
        let metric_survivors: i64 = conn
            .query_row("SELECT COUNT(*) FROM otel_events WHERE kind = 'metric'", [], |r| r.get(0))
            .unwrap();
        assert_eq!(log_survivors, 1);
        assert_eq!(metric_survivors, MAX_OTLP_METRIC_ROWS);
    }

    #[test]
    fn trims_at_capacity_and_handles_deleted_ids() {
        let conn = open_db(Path::new(":memory:")).unwrap();
        conn.execute(
            "WITH RECURSIVE ids(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM ids WHERE n < ?1)
             INSERT INTO otel_events (id, ts_ms, kind, name) SELECT n, 0, 'log', 'codex.sse_event' FROM ids",
            [MAX_OTLP_ROWS],
        )
        .unwrap();
        let body = log_batch(json!([
            {"eventName": "codex.sse_event"},
            {"eventName": "codex.sse_event"}
        ]))
        .to_string();
        let ingest = || ingest_otlp_json(&conn, "log", body.as_bytes()).unwrap();
        let bounds = || {
            conn.query_row(
                "SELECT COUNT(*), MIN(id), MAX(id) FROM otel_events",
                [],
                |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, i64>(1)?,
                        r.get::<_, i64>(2)?,
                    ))
                },
            )
            .unwrap()
        };
        assert_eq!(ingest(), 2);
        assert_eq!(bounds(), (MAX_OTLP_ROWS, 3, MAX_OTLP_ROWS + 2));
        conn.execute("DELETE FROM otel_events WHERE id = 5", [])
            .unwrap();
        assert_eq!(ingest(), 2);
        assert_eq!(bounds(), (MAX_OTLP_ROWS - 1, 6, MAX_OTLP_ROWS + 4));
    }

    #[test]
    fn returns_http_errors_and_rolls_back_a_failed_batch() {
        let conn = open_db(Path::new(":memory:")).unwrap();
        conn.execute_batch(
            "CREATE TRIGGER fail_insert BEFORE INSERT ON otel_events
             WHEN NEW.name = 'codex.api_request'
             BEGIN SELECT RAISE(ABORT, 'synthetic failure'); END;",
        )
        .unwrap();
        let send = |body: &str| {
            let req = format!(
                "POST /v1/logs HTTP/1.1\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            handle_request(&conn, &mut std::io::Cursor::new(req))
        };
        let fails = log_batch(json!([
            {"eventName": "codex.sse_event"},
            {"eventName": "codex.api_request"}
        ]))
        .to_string();
        assert_eq!(send(&fails), "500 Internal Server Error");
        assert_eq!(
            send(&log_batch(json!([{}, 1])).to_string()),
            "400 Bad Request"
        );
        assert_eq!(send(r#"{"resourceLogs":42}"#), "400 Bad Request");
        assert_eq!(send("not json"), "400 Bad Request");
        assert_eq!(
            conn.query_row("SELECT COUNT(*) FROM otel_events", [], |r| r
                .get::<_, i64>(0))
                .unwrap(),
            0
        );
        assert_eq!(send("{}"), "200 OK");
    }

    #[test]
    fn drops_hook_lifecycle_noise_and_keeps_hook_latency() {
        let conn = open_db(Path::new(":memory:")).unwrap();
        let sid = json!({"key": "session.id", "value": {"stringValue": "d1a04e82-d296-4739-92fd-2bdb21fa8617"}});
        let s = |k: &str, v: &str| json!({"key": k, "value": {"stringValue": v}});
        let body = log_batch(json!([
            {"eventName": "hook_execution_start", "attributes": [sid, s("hook_name", "PreToolUse:Bash")]},
            {"eventName": "claude_code.hook_registered", "attributes": [sid]},
            {"attributes": [s("event.name", "hook_execution_start"), sid]},
            {"eventName": "hook_execution_complete", "attributes": [
                sid,
                s("hook_event", "PreToolUse"),
                s("hook_name", "PreToolUse:Bash"),
                s("total_duration_ms", "143"),
                s("num_blocking", "1"),
                s("num_non_blocking_error", "0"),
                s("stdout_chars", "999"),
                s("hook_definitions", "[{\"command\":\"secret\"}]")
            ]}
        ]));
        assert_eq!(
            ingest_otlp_json(&conn, "log", body.to_string().as_bytes()).unwrap(),
            1
        );
        let (count, name, dur, attrs): (i64, String, i64, String) = conn
            .query_row(
                "SELECT COUNT(*), name, duration_ms, attrs_json FROM otel_events",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .unwrap();
        assert_eq!(
            (count, name.as_str(), dur),
            (1, "hook_execution_complete", 143)
        );
        assert_eq!(
            serde_json::from_str::<Value>(&attrs).unwrap(),
            json!({
                "session.id": "d1a04e82-d296-4739-92fd-2bdb21fa8617",
                "hook_event": "PreToolUse",
                "hook_name": "PreToolUse:Bash",
                "total_duration_ms": 143,
                "num_blocking": 1,
                "num_non_blocking_error": 0
            })
        );
    }

    #[test]
    fn decodes_chunked_otlp_payload() {
        let chunked = b"11\r\n{\"resourceLogs\":[\r\n2\r\n]}\r\n0\r\n\r\n";
        let mut cur = std::io::Cursor::new(&chunked[..]);
        let decoded = decode_chunked(&mut cur, MAX_OTLP_BODY).unwrap();
        assert_eq!(decoded, br#"{"resourceLogs":[]}"#);
    }

    #[test]
    fn otel_env_warns_when_endpoint_is_set_and_forward_tees_without_blocking() {
        assert!(format_otel_env_warning(None, 4318).is_none());
        assert!(format_otel_env_warning(Some("   "), 4318).is_none());
        let w = format_otel_env_warning(Some("https://otel.langfuse.example"), 4318).unwrap();
        assert!(w.contains("--forward https://otel.langfuse.example"));
        assert!(validate_forward_url("http://127.0.0.1:4318", 4318).is_err());
        assert!(validate_forward_url("http://localhost:4318/v1/logs", 4318).is_err());

        // Start a tiny mock upstream OTLP collector on an ephemeral port
        let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
        let up_port = upstream.local_addr().unwrap().port();
        let (done_tx, done_rx) = sync_channel::<(String, Vec<u8>)>(1);
        thread::spawn(move || {
            let (mut stream, _) = upstream.accept().unwrap();
            let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
            let mut reader = BufReader::new(&mut stream);
            let mut req_line = String::new();
            reader.read_line(&mut req_line).unwrap();
            let mut len = 0usize;
            let mut auth = String::new();
            loop {
                let mut h = String::new();
                reader.read_line(&mut h).unwrap();
                if h == "\r\n" || h == "\n" || h.is_empty() {
                    break;
                }
                if let Some((k, v)) = h.split_once(':') {
                    if k.trim().eq_ignore_ascii_case("content-length") {
                        len = v.trim().parse().unwrap_or(0);
                    } else if k.trim().eq_ignore_ascii_case("authorization") {
                        auth = v.trim().to_owned();
                    }
                }
            }
            let mut body = vec![0u8; len];
            reader.read_exact(&mut body).unwrap();
            let _ = reader.into_inner().write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}");
            let _ = done_tx.send((format!("{req_line}|{auth}"), body));
        });

        let fwd = Forwarder::spawn(&format!("http://127.0.0.1:{up_port}"), 4318).unwrap();
        let conn = open_db(Path::new(":memory:")).unwrap();
        let payload = log_batch(json!([{"eventName": "codex.api_request"}])).to_string();
        let raw_req = format!(
            "POST /v1/logs HTTP/1.1\r\nAuthorization: Bearer tok\r\nContent-Length: {}\r\n\r\n{payload}",
            payload.len()
        );
        let status = handle_request_with(
            Path::new(":memory:"),
            &conn,
            &mut std::io::Cursor::new(raw_req),
            Some(&fwd),
        );
        assert_eq!(status, "200 OK");
        let (meta, forwarded_body) = done_rx.recv_timeout(Duration::from_secs(3)).unwrap();
        assert!(meta.starts_with("POST /v1/logs "));
        assert!(meta.ends_with("|Bearer tok"));
        assert_eq!(forwarded_body, payload.as_bytes());

        // Drop-on-full check: saturate a dummy bounded queue and prove handle_request_with never blocks
        let (full_tx, _hold_rx) = sync_channel::<ForwardJob>(1);
        let saturated = Forwarder {
            base_url: "http://127.0.0.1:9".into(),
            tx: Some(full_tx),
            worker: None,
        };
        let started = std::time::Instant::now();
        for _ in 0..10 {
            let req = format!(
                "POST /v1/logs HTTP/1.1\r\nContent-Length: {}\r\n\r\n{payload}",
                payload.len()
            );
            assert_eq!(
                handle_request_with(Path::new(":memory:"), &conn, &mut std::io::Cursor::new(req), Some(&saturated)),
                "200 OK"
            );
        }
        assert!(started.elapsed() < Duration::from_millis(250));
    }

    #[test]
    fn listener_daemon_flock_detects_active_instance() {
        let dir = std::env::temp_dir().join(format!("traka-otel-flock-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let db = dir.join("trace.db");
        assert!(!is_listener_active(&db));
        let guard = acquire_listener_lock(&db).unwrap();
        assert!(is_listener_active(&db));
        assert!(acquire_listener_lock(&db).is_err());
        drop(guard);
        assert!(!is_listener_active(&db));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn lock_contention_and_failure_prevent_unlocked_ingest() {
        let home = std::env::temp_dir().join(format!("traka-otel-lock-{}", std::process::id()));
        let _ = fs::remove_dir_all(&home);
        fs::create_dir_all(home.join(".local/state/agent-stack")).unwrap();
        let db_path = home.join("trace.db");
        let mut conn = open_db(&db_path).unwrap();

        let t3_log = t3::resolve_events_path(&home);
        fs::create_dir_all(t3_log.parent().unwrap()).unwrap();
        fs::write(&t3_log, "{\"event\":\"sample\",\"ts\":\"2026-12-11T00:00:00Z\"}\n").unwrap();

        let payload = log_batch(json!([{"eventName": "codex.api_request"}])).to_string();
        let make_req = || {
            format!(
                "POST /v1/logs HTTP/1.1\r\nContent-Length: {}\r\n\r\n{payload}",
                payload.len()
            )
        };
        let count = |conn: &Connection, table: &str| -> i64 {
            conn.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0))
                .unwrap()
        };

        let mut quota = QuotaCache::new(&home);
        let mut ticks = 0u32;

        // 1. Contention: another writer holds <db_path>.lock -> both HTTP ingest and background tick abort cleanly.
        let held = crate::db::lock_db(&db_path).unwrap();
        let status = handle_request_with_timeout(
            &db_path,
            &conn,
            &mut std::io::Cursor::new(make_req()),
            None,
            Duration::from_millis(40),
        );
        assert_eq!(status, "503 Service Unavailable");
        assert_eq!(count(&conn, "otel_events"), 0);

        let bg_err = run_background_tick(
            &db_path,
            &home,
            &mut conn,
            &mut quota,
            &mut ticks,
            Duration::from_millis(40),
        )
        .unwrap_err();
        assert!(bg_err.contains("busy"), "unexpected err: {bg_err}");
        assert_eq!(ticks, 0);
        assert_eq!(count(&conn, "t3_events"), 0);
        assert!(!home.join(".local/state/agent-stack/context.json").exists());

        // 2. Brief contention that clears within timeout succeeds on retry.
        let releaser = thread::spawn(move || {
            thread::sleep(Duration::from_millis(40));
            drop(held);
        });
        let status = handle_request_with_timeout(
            &db_path,
            &conn,
            &mut std::io::Cursor::new(make_req()),
            None,
            Duration::from_millis(500),
        );
        releaser.join().unwrap();
        assert_eq!(status, "200 OK");
        assert_eq!(count(&conn, "otel_events"), 1);

        run_background_tick(
            &db_path,
            &home,
            &mut conn,
            &mut quota,
            &mut ticks,
            Duration::from_millis(500),
        )
        .unwrap();
        assert_eq!(ticks, 1);
        assert_eq!(count(&conn, "t3_events"), 1);
        assert!(home.join(".local/state/agent-stack/context.json").is_file());

        // 3. Hard lock failure (lock path obstructed by a directory) prevents unlocked writes immediately.
        let lock_path = crate::db::db_lock_path(&db_path).unwrap();
        fs::remove_file(&lock_path).unwrap();
        fs::create_dir(&lock_path).unwrap();

        let status = handle_request_with_timeout(
            &db_path,
            &conn,
            &mut std::io::Cursor::new(make_req()),
            None,
            Duration::from_millis(200),
        );
        assert_eq!(status, "503 Service Unavailable");
        assert_eq!(count(&conn, "otel_events"), 1);

        assert!(run_background_tick(
            &db_path,
            &home,
            &mut conn,
            &mut quota,
            &mut ticks,
            Duration::from_millis(200),
        )
        .is_err());
        assert_eq!(ticks, 1);

        fs::remove_dir(&lock_path).unwrap();
        let integrity: String = conn
            .pragma_query_value(None, "integrity_check", |r| r.get(0))
            .unwrap();
        assert_eq!(integrity, "ok");

        drop(conn);
        fs::remove_dir_all(&home).unwrap();
    }

    #[test]
    fn rejects_oversize_lines_headers_chunk_lines_and_trailers() {
        let conn = open_db(Path::new(":memory:")).unwrap();
        let run = |raw: &[u8]| handle_request(&conn, &mut std::io::Cursor::new(raw));

        // Request line > 8 KiB -> 400; incomplete / bare-CR request lines -> 400.
        let huge_req_line = format!("POST /{} HTTP/1.1\r\n\r\n", "a".repeat(MAX_HEADER_LINE_BYTES));
        assert_eq!(run(huge_req_line.as_bytes()), "400 Bad Request");
        assert_eq!(run(b"POST /v1/logs HTTP/1.1"), "400 Bad Request");
        assert_eq!(run(b"POST /v1/logs\rHTTP/1.1\r\n\r\n"), "400 Bad Request");
        assert_eq!(run(b"POST /v1/logs\r\nContent-Length: 2\r\n\r\n{}"), "400 Bad Request");

        // Header line boundary: exactly 8 KiB (including \r\n) passes; 8 KiB + 1 byte -> 431.
        let exact_val = "v".repeat(MAX_HEADER_LINE_BYTES - "X-Pad: \r\n".len());
        let exact_hdr = format!(
            "POST /v1/logs HTTP/1.1\r\nX-Pad: {exact_val}\r\nContent-Length: 2\r\n\r\n{{}}"
        );
        assert_eq!(run(exact_hdr.as_bytes()), "200 OK");

        let over_hdr = format!(
            "POST /v1/logs HTTP/1.1\r\nX-Pad: {exact_val}x\r\nContent-Length: 2\r\n\r\n{{}}"
        );
        assert_eq!(
            run(over_hdr.as_bytes()),
            "431 Request Header Fields Too Large"
        );

        // Header count boundary: 64 headers pass; 65 headers -> 431.
        let mut hdrs_64 = String::from("POST /v1/logs HTTP/1.1\r\nContent-Length: 2\r\n");
        for i in 0..(MAX_HEADERS - 1) {
            hdrs_64.push_str(&format!("X-H{i}: 1\r\n"));
        }
        let ok_64 = format!("{hdrs_64}\r\n{{}}");
        assert_eq!(run(ok_64.as_bytes()), "200 OK");

        let over_65 = format!("{hdrs_64}X-Overflow: 1\r\n\r\n{{}}");
        assert_eq!(
            run(over_65.as_bytes()),
            "431 Request Header Fields Too Large"
        );

        // Truncated header at EOF, bare CR inside header, and whitespace before colon -> 400.
        assert_eq!(
            run(b"POST /v1/logs HTTP/1.1\r\nContent-Length: 2"),
            "400 Bad Request"
        );
        assert_eq!(
            run(b"POST /v1/logs HTTP/1.1\r\nX-Bad: a\rb\r\nContent-Length: 2\r\n\r\n{}"),
            "400 Bad Request"
        );
        assert_eq!(
            run(b"POST /v1/logs HTTP/1.1\r\nContent-Length : 2\r\n\r\n{}"),
            "400 Bad Request"
        );

        // Chunk-size line boundary: 128 B (including \r\n) passes; 129 B -> 400.
        let ext_ok = "e".repeat(MAX_CHUNK_LINE_BYTES - "2;x=\r\n".len());
        let chunk_ok = format!(
            "POST /v1/logs HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n2;x={ext_ok}\r\n{{}}\r\n0\r\n\r\n"
        );
        assert_eq!(run(chunk_ok.as_bytes()), "200 OK");

        let chunk_over = format!(
            "POST /v1/logs HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n2;x={ext_ok}z\r\n{{}}\r\n0\r\n\r\n"
        );
        assert_eq!(run(chunk_over.as_bytes()), "400 Bad Request");

        // Chunk trailer boundary: 32 trailers pass; 33 trailers -> 400; >8 KiB trailer -> 400.
        let mut trailers_32 = String::new();
        for i in 0..MAX_TRAILERS {
            trailers_32.push_str(&format!("X-Tr{i}: ok\r\n"));
        }
        let tr_ok = format!(
            "POST /v1/logs HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{{}}\r\n0\r\n{trailers_32}\r\n"
        );
        assert_eq!(run(tr_ok.as_bytes()), "200 OK");

        let tr_over = format!(
            "POST /v1/logs HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{{}}\r\n0\r\n{trailers_32}X-Tr32: nope\r\n\r\n"
        );
        assert_eq!(run(tr_over.as_bytes()), "400 Bad Request");

        let tr_huge = format!(
            "POST /v1/logs HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{{}}\r\n0\r\nX-Big: {}\r\n\r\n",
            "t".repeat(MAX_HEADER_LINE_BYTES)
        );
        assert_eq!(run(tr_huge.as_bytes()), "400 Bad Request");
    }

    #[test]
    fn enforces_unsigned_framing_rejects_gzip_strips_hop_headers_and_forwards_only_valid_json() {
        let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
        let up_port = upstream.local_addr().unwrap().port();
        let (seen_tx, seen_rx) = sync_channel::<(Vec<(String, String)>, Vec<u8>)>(8);
        let up_stop = Arc::new(AtomicBool::new(false));
        let up_stop_bg = Arc::clone(&up_stop);
        let up_thread = thread::spawn(move || {
            while !up_stop_bg.load(Ordering::Acquire) {
                let Ok((mut stream, _)) = upstream.accept() else {
                    break;
                };
                if up_stop_bg.load(Ordering::Acquire) {
                    break;
                }
                let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                let mut reader = BufReader::new(&mut stream);
                let mut req_line = String::new();
                if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
                    continue;
                }
                let mut len = 0usize;
                let mut hdrs = Vec::new();
                loop {
                    let mut h = String::new();
                    if reader.read_line(&mut h).unwrap_or(0) == 0 || h == "\r\n" || h == "\n" {
                        break;
                    }
                    if let Some((k, v)) = h.split_once(':') {
                        let k_trim = k.trim().to_ascii_lowercase();
                        let v_trim = v.trim().to_owned();
                        if k_trim == "content-length" {
                            len = v_trim.parse().unwrap_or(0);
                        }
                        hdrs.push((k_trim, v_trim));
                    }
                }
                let mut body = vec![0u8; len];
                let _ = reader.read_exact(&mut body);
                let _ = reader
                    .into_inner()
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}");
                let _ = seen_tx.send((hdrs, body));
            }
        });

        let fwd = Forwarder::spawn(&format!("http://127.0.0.1:{up_port}"), 4318).unwrap();
        let conn = open_db(Path::new(":memory:")).unwrap();
        let send_bytes = |raw: &[u8]| {
            handle_request_with(
                Path::new(":memory:"),
                &conn,
                &mut std::io::Cursor::new(raw),
                Some(&fwd),
            )
        };
        let send = |raw: &str| send_bytes(raw.as_bytes());

        // Signed framing and conflicting Content-Length -> 400 and never forwarded.
        assert_eq!(
            send("POST /v1/logs HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n+4\r\n{\"a\"\r\n0\r\n\r\n"),
            "400 Bad Request"
        );
        assert_eq!(
            send("POST /v1/logs HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n-2\r\n{}\r\n0\r\n\r\n"),
            "400 Bad Request"
        );
        assert_eq!(
            send("POST /v1/logs HTTP/1.1\r\nContent-Length: +2\r\n\r\n{}"),
            "400 Bad Request"
        );
        assert_eq!(
            send("POST /v1/logs HTTP/1.1\r\nContent-Length: -2\r\n\r\n{}"),
            "400 Bad Request"
        );
        assert_eq!(
            send("POST /v1/logs HTTP/1.1\r\nContent-Length: 2\r\nContent-Length: 4\r\n\r\n{}"),
            "400 Bad Request"
        );
        assert_eq!(
            send("POST /v1/logs HTTP/1.1\r\nTransfer-Encoding: chunked\r\nContent-Length: 2\r\n\r\n2\r\n{}\r\n0\r\n\r\n"),
            "400 Bad Request"
        );

        // Unsupported Content-Encoding -> 415 and never forwarded.
        assert_eq!(
            send_bytes(b"POST /v1/logs HTTP/1.1\r\nContent-Encoding: gzip\r\nContent-Length: 10\r\n\r\n\x1f\x8b12345678"),
            "415 Unsupported Media Type"
        );
        assert_eq!(
            send("POST /v1/logs HTTP/1.1\r\nContent-Encoding: identity, gzip\r\nContent-Length: 2\r\n\r\n{}"),
            "415 Unsupported Media Type"
        );

        // Malformed JSON and invalid OTLP schema -> 400 and never forwarded!
        assert_eq!(
            send("POST /v1/logs HTTP/1.1\r\nContent-Length: 8\r\n\r\nnot-json"),
            "400 Bad Request"
        );
        assert_eq!(
            send("POST /v1/logs HTTP/1.1\r\nContent-Length: 19\r\n\r\n{\"resourceLogs\":42}"),
            "400 Bad Request"
        );

        // Valid payload with Content-Encoding: identity and hop-by-hop + Connection-named headers:
        // only end-to-end headers and this single valid payload reach upstream.
        let valid_body = log_batch(json!([{"eventName": "codex.api_request"}])).to_string();
        let valid_req = format!(
            "POST /v1/logs HTTP/1.1\r\n\
             Content-Encoding: IDENTITY\r\n\
             X-Early-Hop: strip-before-connection\r\n\
             Authorization: Bearer keep-tok\r\n\
             Keep-Alive: timeout=5\r\n\
             Proxy-Authenticate: Basic realm=\"x\"\r\n\
             Proxy-Authorization: Basic secret\r\n\
             TE: trailers\r\n\
             Trailer: X-Tr\r\n\
             Upgrade: h2c\r\n\
             Expect: 100-continue\r\n\
             Connection: keep-alive, X-Early-Hop, X-Late-Hop\r\n\
             X-Late-Hop: strip-after-connection\r\n\
             X-Trace-End: preserve-me\r\n\
             Content-Length: {}\r\n\r\n{valid_body}",
            valid_body.len()
        );
        assert_eq!(send(&valid_req), "200 OK");

        fwd.shutdown();
        let (seen_hdrs, seen_body) = seen_rx.recv_timeout(Duration::from_secs(3)).unwrap();
        assert_eq!(seen_body, valid_body.as_bytes());
        assert!(seen_rx.try_recv().is_err(), "invalid requests must never be forwarded");

        let has_hdr = |name: &str| seen_hdrs.iter().any(|(k, _)| k == name);
        assert!(has_hdr("authorization"));
        assert!(has_hdr("x-trace-end"));
        for stripped in [
            "keep-alive",
            "proxy-authenticate",
            "proxy-authorization",
            "te",
            "trailer",
            "transfer-encoding",
            "upgrade",
            "expect",
            "content-encoding",
            "x-early-Hop",
            "x-early-hop",
            "x-late-hop",
        ] {
            assert!(!has_hdr(stripped), "hop-by-hop header {stripped} leaked upstream");
        }

        up_stop.store(true, Ordering::Release);
        let _ = TcpStream::connect_timeout(
            &SocketAddr::from(([127, 0, 0, 1], up_port)),
            Duration::from_millis(100),
        );
        up_thread.join().unwrap();
    }

    #[test]
    fn slow_tcp_clients_do_not_block_concurrent_otlp_ingestion() {
        let home = std::env::temp_dir().join(format!("traka-otel-conc-{}", std::process::id()));
        let _ = fs::remove_dir_all(&home);
        fs::create_dir_all(&home).unwrap();
        let db_path = home.join("trace.db");

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let shutdown = ShutdownHandle::new(addr);
        let server_shutdown = shutdown.clone();
        let home_bg = home.clone();
        let db_bg = db_path.clone();
        let server = thread::spawn(move || {
            listen_until(&home_bg, &db_bg, listener, None, &server_shutdown).unwrap();
        });

        // Hold multiple slow/unread TCP clients open mid-request without completing headers/body.
        let mut slow_clients = Vec::new();
        let s1 = TcpStream::connect(addr).unwrap();
        slow_clients.push(s1);
        let mut s2 = TcpStream::connect(addr).unwrap();
        s2.write_all(b"POST /v1/logs HTTP/1.1\r\nX-Partial: ").unwrap();
        slow_clients.push(s2);
        let mut s3 = TcpStream::connect(addr).unwrap();
        s3.write_all(b"POST /v1/logs HTTP/1.1\r\nContent-Length: 128\r\n\r\n{").unwrap();
        slow_clients.push(s3);

        // Concurrent valid client must receive 200 OK promptly without waiting for 5s read timeout.
        let payload = log_batch(json!([{"eventName": "codex.api_request"}])).to_string();
        let started = std::time::Instant::now();
        let mut fast = TcpStream::connect(addr).unwrap();
        fast.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        write!(
            fast,
            "POST /v1/logs HTTP/1.1\r\nContent-Length: {}\r\n\r\n{payload}",
            payload.len()
        )
        .unwrap();
        let mut resp = String::new();
        fast.read_to_string(&mut resp).unwrap();
        assert!(
            resp.starts_with("HTTP/1.1 200 OK\r\n"),
            "unexpected response: {resp}"
        );
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "fast client stalled behind slow clients for {:?}",
            started.elapsed()
        );

        // Also verify oversize header over real TCP socket cleanly returns 431 without ECONNRESET.
        let mut big_client = TcpStream::connect(addr).unwrap();
        big_client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let big_req = format!(
            "POST /v1/logs HTTP/1.1\r\nX-Huge: {}\r\nContent-Length: 2\r\n\r\n{{}}",
            "z".repeat(MAX_HEADER_LINE_BYTES * 2)
        );
        let _ = big_client.write_all(big_req.as_bytes());
        let mut big_resp = String::new();
        big_client.read_to_string(&mut big_resp).unwrap();
        assert!(
            big_resp.starts_with("HTTP/1.1 431 Request Header Fields Too Large\r\n"),
            "unexpected oversize TCP response: {big_resp}"
        );

        // Saturating all MAX_CONCURRENT_CONNS slots rejects excess connection cleanly with 503.
        while slow_clients.len() < MAX_CONCURRENT_CONNS {
            slow_clients.push(TcpStream::connect(addr).unwrap());
        }
        let mut excess = TcpStream::connect(addr).unwrap();
        excess.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let mut excess_resp = String::new();
        excess.read_to_string(&mut excess_resp).unwrap();
        assert!(
            excess_resp.starts_with("HTTP/1.1 503 Service Unavailable\r\n"),
            "unexpected excess response: {excess_resp}"
        );

        // Drop slow clients first so their workers observe EOF immediately rather than waiting 5s.
        drop(slow_clients);
        shutdown.shutdown();
        server.join().unwrap();

        let conn = open_db(&db_path).unwrap();
        let stored: i64 = conn
            .query_row("SELECT COUNT(*) FROM otel_events", [], |r| r.get(0))
            .unwrap();
        assert_eq!(stored, 1);
        drop(conn);
        fs::remove_dir_all(&home).unwrap();
    }

    #[test]
    fn graceful_shutdown_drains_buffered_forwarder_items() {
        let home = std::env::temp_dir().join(format!("traka-otel-drain-{}", std::process::id()));
        let _ = fs::remove_dir_all(&home);
        fs::create_dir_all(&home).unwrap();
        let db_path = home.join("trace.db");

        // Upstream mock blocks response #1 until gated so requests #2..=#5 queue in Forwarder.
        let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
        let up_addr = upstream.local_addr().unwrap();
        let (first_arrived_tx, first_arrived_rx) = sync_channel::<()>(1);
        let (release_tx, release_rx) = sync_channel::<()>(1);
        let total_batches = 5usize;
        let up_thread = thread::spawn(move || {
            let mut received = 0usize;
            for i in 0..total_batches {
                let (mut stream, _) = upstream.accept().unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(3)))
                    .unwrap();
                let mut reader = BufReader::new(&mut stream);
                let mut len = 0usize;
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap() == 0 || line == "\r\n" || line == "\n"
                    {
                        break;
                    }
                    if let Some((k, v)) = line.split_once(':') {
                        if k.trim().eq_ignore_ascii_case("content-length") {
                            len = v.trim().parse().unwrap_or(0);
                        }
                    }
                }
                let mut body = vec![0u8; len];
                reader.read_exact(&mut body).unwrap();
                if i == 0 {
                    let _ = first_arrived_tx.send(());
                    release_rx.recv_timeout(Duration::from_secs(3)).unwrap();
                }
                reader
                    .into_inner()
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
                    )
                    .unwrap();
                received += 1;
            }
            received
        });

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let listen_addr = listener.local_addr().unwrap();
        let shutdown = ShutdownHandle::new(listen_addr);
        let server_shutdown = shutdown.clone();
        let home_bg = home.clone();
        let db_bg = db_path.clone();
        let fwd_url = format!("http://{up_addr}");
        let server = thread::spawn(move || {
            listen_until(&home_bg, &db_bg, listener, Some(&fwd_url), &server_shutdown).unwrap();
        });

        let send_one = |attempt: usize| {
            let payload = log_batch(json!([{
                "eventName": "codex.api_request",
                "attributes": [{"key": "attempt", "value": {"intValue": attempt}}]
            }]))
            .to_string();
            let mut client = TcpStream::connect(listen_addr).unwrap();
            client
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            write!(
                client,
                "POST /v1/logs HTTP/1.1\r\nContent-Length: {}\r\n\r\n{payload}",
                payload.len()
            )
            .unwrap();
            let mut resp = String::new();
            client.read_to_string(&mut resp).unwrap();
            assert!(resp.starts_with("HTTP/1.1 200 OK\r\n"));
        };

        // Request #1 reaches upstream and pauses at release_rx.
        send_one(1);
        first_arrived_rx
            .recv_timeout(Duration::from_secs(3))
            .unwrap();

        // Requests #2..=#5 complete locally and sit buffered in Forwarder's channel.
        for i in 2..=total_batches {
            send_one(i);
        }

        // Initiate graceful shutdown while items #2..=#5 are still buffered, then release upstream.
        shutdown.shutdown();
        release_tx.send(()).unwrap();

        server.join().unwrap();
        assert_eq!(up_thread.join().unwrap(), total_batches);

        let conn = open_db(&db_path).unwrap();
        let stored: i64 = conn
            .query_row("SELECT COUNT(*) FROM otel_events", [], |r| r.get(0))
            .unwrap();
        assert_eq!(stored, total_batches as i64);
        drop(conn);
        fs::remove_dir_all(&home).unwrap();
    }
}
