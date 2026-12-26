//! Opt-in on-demand HTTP/1.1 reverse proxy (`traka proxy`) for byte-level KV prefix-diff forensics.

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use jiff::Timestamp;
use rusqlite::{params, Connection};
use serde_json::{json, Value};

use crate::db::{fnv_hex, open_db};

#[derive(Debug, Clone, Default)]
pub struct PrefixFingerprint {
    pub session_key: String,
    pub model: Option<String>,
    pub system_hash: Option<String>,
    pub tools_hash: Option<String>,
    pub block_hashes: Vec<String>,
    pub cache_control_json: Option<String>,
}

pub fn fingerprint_request(body: &[u8]) -> PrefixFingerprint {
    let Ok(v) = serde_json::from_slice::<Value>(body) else {
        return PrefixFingerprint { session_key: fnv_hex(body), ..Default::default() };
    };
    let model = v.get("model").and_then(Value::as_str).map(str::to_string);
    let system_val = v.get("system").or_else(|| v.get("instructions"));
    let system_hash = system_val.map(|s| fnv_hex(s.to_string().as_bytes()));
    let tools_hash = v.get("tools").map(|t| fnv_hex(t.to_string().as_bytes()));

    let mut block_hashes = Vec::new();
    if let Some(sh) = &system_hash {
        block_hashes.push(format!("sys:{sh}"));
    }
    if let Some(th) = &tools_hash {
        block_hashes.push(format!("tools:{th}"));
    }

    let msgs = v.get("messages").or_else(|| v.get("input")).and_then(Value::as_array);
    let mut first_msg_hash = String::new();
    let mut cc_paths = Vec::new();
    if let Some(arr) = msgs {
        for (i, m) in arr.iter().enumerate() {
            let h = fnv_hex(m.to_string().as_bytes());
            if i == 0 {
                first_msg_hash = h.clone();
            }
            block_hashes.push(format!("m{i}:{h}"));
            if let Some(content) = m.get("content").and_then(Value::as_array) {
                for (j, blk) in content.iter().enumerate() {
                    if let Some(cc) = blk.get("cache_control") {
                        cc_paths.push(json!({"msg": i, "blk": j, "cc": cc}));
                    }
                }
            }
        }
    }
    if let Some(sys_arr) = system_val.and_then(Value::as_array) {
        for (j, blk) in sys_arr.iter().enumerate() {
            if let Some(cc) = blk.get("cache_control") {
                cc_paths.push(json!({"sys": j, "cc": cc}));
            }
        }
    }

    let session_key = fnv_hex(format!("{}:{first_msg_hash}", model.as_deref().unwrap_or("")).as_bytes());
    let cache_control_json = (!cc_paths.is_empty()).then(|| Value::Array(cc_paths).to_string());
    PrefixFingerprint { session_key, model, system_hash, tools_hash, block_hashes, cache_control_json }
}

pub fn diff_prefix(prev: &[String], cur: &[String]) -> (usize, Option<usize>) {
    let matched = prev.iter().zip(cur.iter()).take_while(|(a, b)| a == b).count();
    let first_diff = if matched < cur.len() { Some(matched) } else { None };
    (matched, first_diff)
}

const MAX_BODY: usize = 32 * 1024 * 1024;
const MAX_LINE_BYTES: usize = 8 * 1024;
const MAX_HEADERS: usize = 64;
const MAX_CONCURRENT_CONNS: usize = 16;
const INITIAL_BODY_CAP: usize = 8 * 1024;
const CLIENT_IO_TIMEOUT: Duration = Duration::from_secs(if cfg!(test) { 1 } else { 60 });

type SessionHistory = Arc<Mutex<HashMap<String, (usize, Vec<String>)>>>;

struct ConnSlot(Arc<AtomicUsize>);

impl ConnSlot {
    fn try_acquire(active: &Arc<AtomicUsize>, max: usize) -> Option<Self> {
        let mut cur = active.load(Ordering::Acquire);
        while cur < max {
            match active.compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => return Some(Self(Arc::clone(active))),
                Err(actual) => cur = actual,
            }
        }
        None
    }
}

impl Drop for ConnSlot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

fn write_http_status(stream: &TcpStream, code: u16, reason: &str, extra_headers: &str) {
    let msg = format!(
        "HTTP/1.1 {code} {reason}\r\n{extra_headers}Content-Length: 0\r\nConnection: close\r\n\r\n"
    );
    let mut w = stream;
    let _ = w.write_all(msg.as_bytes());
    let _ = w.flush();
}

fn dispatch_client(
    stream: TcpStream,
    active: &Arc<AtomicUsize>,
    max_conns: usize,
    upstream: &str,
    agent: &Arc<ureq::Agent>,
    state: &SessionHistory,
    conn: &Arc<Mutex<Connection>>,
) {
    let Some(slot) = ConnSlot::try_acquire(active, max_conns) else {
        let _ = stream.set_write_timeout(Some(Duration::from_secs(1)));
        write_http_status(&stream, 503, "Service Unavailable", "");
        return;
    };
    let err_stream = stream.try_clone().ok();
    let conn = Arc::clone(conn);
    let state = Arc::clone(state);
    let agent = Arc::clone(agent);
    let upstream = upstream.to_owned();
    if let Err(e) = std::thread::Builder::new().spawn(move || {
        let _slot = slot;
        let _ = handle_client(stream, &upstream, &agent, &state, &conn);
    }) {
        eprintln!("traka proxy failed to spawn client thread: {e}");
        if let Some(s) = err_stream {
            let _ = s.set_write_timeout(Some(Duration::from_secs(1)));
            write_http_status(&s, 503, "Service Unavailable", "");
        }
    }
}

pub fn run_proxy(db_path: &Path, port: u16, upstream: &str) -> Result<(), String> {
    let conn = Arc::new(Mutex::new(open_db(db_path)?));
    let state: SessionHistory = Arc::new(Mutex::new(HashMap::new()));
    let agent = Arc::new(
        ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(300)))
            .http_status_as_error(false)
            .build()
            .into(),
    );
    let upstream = upstream.trim_end_matches('/').to_string();
    let addr = format!("127.0.0.1:{port}");
    let listener = TcpListener::bind(&addr).map_err(|e| format!("bind {addr}: {e}"))?;
    eprintln!("traka proxy listening on http://{addr} -> {upstream}");

    let active = Arc::new(AtomicUsize::new(0));
    for stream in listener.incoming().flatten() {
        dispatch_client(
            stream,
            &active,
            MAX_CONCURRENT_CONNS,
            &upstream,
            &agent,
            &state,
            &conn,
        );
    }
    Ok(())
}

enum LineErr {
    Io(String),
    Eof,
    TooLong,
    Malformed,
}

fn read_line_capped(reader: &mut impl BufRead, max_bytes: usize) -> Result<String, LineErr> {
    let mut buf = Vec::new();
    loop {
        let avail = reader.fill_buf().map_err(|e| LineErr::Io(e.to_string()))?;
        if avail.is_empty() {
            return if buf.is_empty() { Err(LineErr::Eof) } else { Err(LineErr::Malformed) };
        }
        if let Some(pos) = memchr::memchr(b'\n', avail) {
            if buf.len() + pos + 1 > max_bytes {
                reader.consume(pos + 1);
                return Err(LineErr::TooLong);
            }
            buf.extend_from_slice(&avail[..=pos]);
            reader.consume(pos + 1);
            if buf.last() == Some(&b'\n') {
                buf.pop();
            }
            if buf.last() == Some(&b'\r') {
                buf.pop();
            }
            let s = String::from_utf8(buf).map_err(|_| LineErr::Malformed)?;
            if s.bytes().any(|b| b == b'\r' || b == 0) {
                return Err(LineErr::Malformed);
            }
            return Ok(s);
        }
        if buf.len() + avail.len() > max_bytes {
            return Err(LineErr::TooLong);
        }
        let n = avail.len();
        buf.extend_from_slice(avail);
        reader.consume(n);
    }
}

fn is_http_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~'
        )
}

fn is_supported_method(method: &str) -> bool {
    matches!(method, "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD" | "OPTIONS")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BodyFraming {
    OmitContentLength,
    PreserveContentLength,
    FramedBody,
}

fn response_body_framing(method: &str, status: u16) -> BodyFraming {
    if (100..200).contains(&status) || status == 204 {
        BodyFraming::OmitContentLength
    } else if method == "HEAD" || status == 304 {
        BodyFraming::PreserveContentLength
    } else {
        BodyFraming::FramedBody
    }
}

fn is_valid_origin_path(path: &str) -> bool {
    path.starts_with('/')
        && !path.starts_with("//")
        && !path.contains('\\')
        && !path.chars().any(|c| c.is_whitespace() || c.is_control())
        && path.parse::<ureq::http::uri::PathAndQuery>().is_ok()
}

fn handle_client(
    stream: TcpStream,
    upstream: &str,
    agent: &ureq::Agent,
    state: &SessionHistory,
    conn: &Arc<Mutex<Connection>>,
) -> Result<(), String> {
    stream.set_read_timeout(Some(CLIENT_IO_TIMEOUT)).map_err(|e| e.to_string())?;
    stream.set_write_timeout(Some(CLIENT_IO_TIMEOUT)).map_err(|e| e.to_string())?;
    let mut reader = BufReader::new(stream.try_clone().map_err(|e| e.to_string())?);
    let req_line = match read_line_capped(&mut reader, MAX_LINE_BYTES) {
        Ok(line) => line,
        Err(LineErr::Io(e)) => return Err(e),
        Err(LineErr::Eof) => return Err("empty request".into()),
        Err(LineErr::TooLong | LineErr::Malformed) => {
            write_http_status(&stream, 400, "Bad Request", "");
            return Err("malformed or oversized request line".into());
        }
    };
    let mut parts = req_line.split(' ');
    let (Some(method), Some(path), Some(version), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        write_http_status(&stream, 400, "Bad Request", "");
        return Err("invalid HTTP request line".into());
    };
    if method.is_empty()
        || !method.bytes().all(is_http_tchar)
        || !matches!(version, "HTTP/1.1" | "HTTP/1.0")
    {
        write_http_status(&stream, 400, "Bad Request", "");
        return Err("invalid HTTP method token or version".into());
    }
    if !is_supported_method(method) {
        write_http_status(
            &stream,
            405,
            "Method Not Allowed",
            "Allow: GET, POST, PUT, PATCH, DELETE, HEAD, OPTIONS\r\n",
        );
        return Err(format!("unsupported HTTP method: {method}"));
    }
    if !is_valid_origin_path(path) {
        write_http_status(&stream, 400, "Bad Request", "");
        return Err("invalid origin-form request path".into());
    }

    let mut headers: Vec<(String, String)> = Vec::new();
    let mut content_len: Option<usize> = None;
    let mut chunked = false;
    let mut saw_te = false;
    let mut header_count = 0usize;
    loop {
        let h = match read_line_capped(&mut reader, MAX_LINE_BYTES) {
            Ok(line) => line,
            Err(LineErr::TooLong) => {
                write_http_status(&stream, 431, "Request Header Fields Too Large", "");
                return Err("header line too large".into());
            }
            Err(LineErr::Io(e)) => return Err(e),
            Err(LineErr::Eof | LineErr::Malformed) => {
                write_http_status(&stream, 400, "Bad Request", "");
                return Err("malformed request headers".into());
            }
        };
        if h.is_empty() {
            break;
        }
        header_count += 1;
        if header_count > MAX_HEADERS {
            write_http_status(&stream, 431, "Request Header Fields Too Large", "");
            return Err("too many request headers".into());
        }
        let Some((k, v)) = h.split_once(':') else {
            write_http_status(&stream, 400, "Bad Request", "");
            return Err("malformed header field".into());
        };
        if k.is_empty() || !k.bytes().all(is_http_tchar) {
            write_http_status(&stream, 400, "Bad Request", "");
            return Err("invalid header name".into());
        }
        let val = v.trim_matches([' ', '\t']);
        if val.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f) {
            write_http_status(&stream, 400, "Bad Request", "");
            return Err("invalid header value".into());
        }
        if k.eq_ignore_ascii_case("content-length") {
            if content_len.is_some()
                || saw_te
                || val.is_empty()
                || !val.bytes().all(|b| b.is_ascii_digit())
            {
                write_http_status(&stream, 400, "Bad Request", "");
                return Err("invalid or duplicate content-length".into());
            }
            let Ok(parsed_len) = val.parse::<usize>() else {
                write_http_status(&stream, 400, "Bad Request", "");
                return Err("content-length overflow".into());
            };
            content_len = Some(parsed_len);
        } else if k.eq_ignore_ascii_case("transfer-encoding") {
            // Decoded below; ureq re-frames the body with its own Content-Length.
            if saw_te || content_len.is_some() || !val.eq_ignore_ascii_case("chunked") {
                write_http_status(&stream, 400, "Bad Request", "");
                return Err("invalid or unsupported transfer-encoding".into());
            }
            saw_te = true;
            chunked = true;
        } else if !matches!(
            k.to_ascii_lowercase().as_str(),
            "host" | "connection" | "accept-encoding"
        ) {
            headers.push((k.to_string(), val.to_string()));
        }
    }

    let body = if chunked {
        match crate::otel::decode_chunked(&mut reader, MAX_BODY) {
            Ok(b) => b,
            Err(e) => {
                if e.contains("exceeds") {
                    write_http_status(&stream, 413, "Payload Too Large", "");
                } else {
                    write_http_status(&stream, 400, "Bad Request", "");
                }
                return Err(e);
            }
        }
    } else {
        let len = content_len.unwrap_or(0);
        if len > MAX_BODY {
            write_http_status(&stream, 413, "Payload Too Large", "");
            return Err("request body too large".into());
        }
        let mut body = Vec::with_capacity(len.min(INITIAL_BODY_CAP));
        if len > 0 {
            let read_n = (&mut reader)
                .take(len as u64)
                .read_to_end(&mut body)
                .map_err(|e| e.to_string())?;
            if read_n != len {
                write_http_status(&stream, 400, "Bad Request", "");
                return Err("truncated request body".into());
            }
        }
        body
    };

    let fp = fingerprint_request(&body);
    let (turn_num, prefix_match_blocks, first_diff_block) = {
        let mut g = state.lock().unwrap_or_else(|e| e.into_inner());
        let entry = g.entry(fp.session_key.clone()).or_insert_with(|| (0, Vec::new()));
        entry.0 += 1;
        let (matched, diff) = if entry.0 == 1 { (0, Some(0)) } else { diff_prefix(&entry.1, &fp.block_hashes) };
        entry.1 = fp.block_hashes.clone();
        (entry.0, matched, diff)
    };

    let started = Instant::now();
    let target_url = format!("{}{path}", upstream.trim_end_matches('/'));
    let mut req_builder = ureq::http::Request::builder().method(method).uri(&target_url);
    for (k, v) in &headers {
        req_builder = req_builder.header(k.as_str(), v.as_str());
    }
    let resp = if body.is_empty() && matches!(method, "GET" | "HEAD" | "DELETE" | "OPTIONS") {
        let req = req_builder.body(()).map_err(|e| e.to_string())?;
        agent.run(req)
    } else {
        let req = req_builder.body(&body[..]).map_err(|e| e.to_string())?;
        agent.run(req)
    };
    let resp = match resp {
        Ok(r) => r,
        Err(e) => {
            write_http_status(&stream, 502, "Bad Gateway", "");
            return Err(e.to_string());
        }
    };
    let ttft_ms = started.elapsed().as_millis() as i64;
    let status_code = resp.status();
    let code = status_code.as_u16();
    let status = i64::from(code);
    let reason = status_code.canonical_reason().unwrap_or("");
    let framing = response_body_framing(method, code);

    let mut rl_map = serde_json::Map::new();
    let mut out_headers = format!("HTTP/1.1 {code} {reason}\r\nConnection: close\r\n");
    for (name, value) in resp.headers() {
        let k = name.as_str();
        let Ok(v) = value.to_str() else { continue };
        let lower = k.to_ascii_lowercase();
        if lower.contains("ratelimit") || lower == "retry-after" {
            rl_map.insert(lower.clone(), json!(v));
        }
        let strip = matches!(
            lower.as_str(),
            "transfer-encoding" | "connection" | "keep-alive" | "proxy-connection"
        ) || (lower == "content-length" && framing != BodyFraming::PreserveContentLength)
            || (lower == "content-encoding" && v.trim().eq_ignore_ascii_case("identity"));
        if !strip {
            out_headers.push_str(&format!("{k}: {v}\r\n"));
        }
    }
    let resp_body = match framing {
        BodyFraming::OmitContentLength | BodyFraming::PreserveContentLength => {
            out_headers.push_str("\r\n");
            Vec::new()
        }
        BodyFraming::FramedBody => {
            let body_bytes = match resp
                .into_body()
                .into_with_config()
                .limit(MAX_BODY as u64)
                .read_to_vec()
            {
                Ok(b) => b,
                Err(e) => {
                    write_http_status(&stream, 502, "Bad Gateway", "");
                    return Err(e.to_string());
                }
            };
            out_headers.push_str(&format!("Content-Length: {}\r\n\r\n", body_bytes.len()));
            body_bytes
        }
    };

    let mut out_stream = reader.into_inner();
    out_stream.write_all(out_headers.as_bytes()).map_err(|e| e.to_string())?;
    if framing == BodyFraming::FramedBody && !resp_body.is_empty() {
        out_stream.write_all(&resp_body).map_err(|e| e.to_string())?;
    }
    let total_ms = started.elapsed().as_millis() as i64;

    let rl_json = (!rl_map.is_empty()).then(|| Value::Object(rl_map).to_string());
    let ts_ms = Timestamp::now().as_millisecond();
    if let Ok(c) = conn.lock() {
        let _ = c.execute(
            "INSERT INTO proxy_traces (
                ts_ms, session_key, turn_num, upstream, model, status, ttft_ms, total_ms, req_bytes,
                system_hash, tools_hash, first_diff_block, prefix_match_blocks, total_blocks,
                cache_control_json, rate_limit_headers_json
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)",
            params![
                ts_ms,
                fp.session_key,
                turn_num as i64,
                upstream,
                fp.model,
                status,
                ttft_ms,
                total_ms,
                body.len() as i64,
                fp.system_hash,
                fp.tools_hash,
                first_diff_block.map(|x| x as i64),
                prefix_match_blocks as i64,
                fp.block_hashes.len() as i64,
                fp.cache_control_json,
                rl_json,
            ],
        );
        let _ = c.execute(
            "DELETE FROM proxy_traces WHERE id NOT IN (SELECT id FROM proxy_traces ORDER BY id DESC LIMIT 2000)",
            [],
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprints_and_pinpoints_prefix_divergence() {
        let r1 = br#"{"model":"claude-sonnet-4-5","system":[{"type":"text","text":"sys","cache_control":{"type":"ephemeral"}}],"tools":[{"name":"Read"}],"messages":[{"role":"user","content":"hi"},{"role":"assistant","content":"ok"}]}"#;
        let r2 = br#"{"model":"claude-sonnet-4-5","system":[{"type":"text","text":"sys","cache_control":{"type":"ephemeral"}}],"tools":[{"name":"Read"}],"messages":[{"role":"user","content":"hi"},{"role":"assistant","content":"ok"},{"role":"user","content":"next"}]}"#;
        let r3 = br#"{"model":"claude-sonnet-4-5","system":[{"type":"text","text":"sysCHANGED","cache_control":{"type":"ephemeral"}}],"tools":[{"name":"Read"}],"messages":[{"role":"user","content":"hi"},{"role":"assistant","content":"ok"},{"role":"user","content":"next"}]}"#;

        let fp1 = fingerprint_request(r1);
        let fp2 = fingerprint_request(r2);
        let fp3 = fingerprint_request(r3);
        assert_eq!(fp1.session_key, fp2.session_key);
        assert!(fp1.cache_control_json.is_some());
        assert_eq!(diff_prefix(&fp1.block_hashes, &fp2.block_hashes), (4, Some(4)));
        assert_eq!(diff_prefix(&fp2.block_hashes, &fp3.block_hashes), (0, Some(0)));
    }

    /// Runs one proxied request against a fake upstream; returns the body the upstream saw.
    fn proxy_once(raw_request: &[u8]) -> Result<Vec<u8>, String> {
        let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
        let upstream_url = format!("http://{}", upstream.local_addr().unwrap());
        let seen = std::thread::spawn(move || {
            let (s, _) = upstream.accept().unwrap();
            let mut r = BufReader::new(s.try_clone().unwrap());
            let (mut len, mut chunked) = (0usize, false);
            loop {
                let mut h = String::new();
                r.read_line(&mut h).unwrap();
                let lower = h.to_ascii_lowercase();
                if let Some(v) = lower.strip_prefix("content-length:") {
                    len = v.trim().parse().unwrap();
                }
                chunked |= lower.starts_with("transfer-encoding:") && lower.contains("chunked");
                if h == "\r\n" || h.is_empty() {
                    break;
                }
            }
            let body = if chunked {
                crate::otel::decode_chunked(&mut r, 1 << 20).unwrap()
            } else {
                let mut b = vec![0u8; len];
                r.read_exact(&mut b).unwrap();
                b
            };
            (&s).write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok").unwrap();
            body
        });
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        client.write_all(raw_request).unwrap();
        let (server, _) = listener.accept().unwrap();
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(2)))
            .http_status_as_error(false)
            .build()
            .into();
        let state: SessionHistory = Arc::new(Mutex::new(HashMap::new()));
        let conn = Arc::new(Mutex::new(Connection::open_in_memory().unwrap()));
        handle_client(server, &upstream_url, &agent, &state, &conn)?;
        Ok(seen.join().unwrap())
    }

    #[test]
    fn forwards_a_chunked_request_body() {
        let req = b"POST /v1/messages HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
        assert_eq!(proxy_once(req).unwrap(), b"hello world");
    }

    #[test]
    fn a_silent_client_times_out() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let _client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server, _) = listener.accept().unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let agent: ureq::Agent = ureq::Agent::config_builder().build().into();
            let state: SessionHistory = Arc::new(Mutex::new(HashMap::new()));
            let conn = Arc::new(Mutex::new(Connection::open_in_memory().unwrap()));
            let _ = tx.send(handle_client(server, "http://127.0.0.1:9", &agent, &state, &conn).is_err());
        });
        assert_eq!(rx.recv_timeout(Duration::from_secs(10)), Ok(true));
    }

    fn send_raw_to_proxy_bytes(raw_request: &[u8], upstream_url: &str, close_after_write: bool) -> Vec<u8> {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        client.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        client.write_all(raw_request).unwrap();
        if close_after_write {
            let _ = client.shutdown(std::net::Shutdown::Write);
        }
        let (server, _) = listener.accept().unwrap();
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(2)))
            .http_status_as_error(false)
            .build()
            .into();
        let state: SessionHistory = Arc::new(Mutex::new(HashMap::new()));
        let conn = Arc::new(Mutex::new(Connection::open_in_memory().unwrap()));
        let _ = handle_client(server, upstream_url, &agent, &state, &conn);
        let mut resp = Vec::new();
        let _ = client.read_to_end(&mut resp);
        resp
    }

    fn send_raw_to_proxy(raw_request: &[u8], upstream_url: &str, close_after_write: bool) -> String {
        String::from_utf8_lossy(&send_raw_to_proxy_bytes(raw_request, upstream_url, close_after_write)).into_owned()
    }

    #[test]
    fn rejects_ssrf_and_invalid_origin_paths_with_400() {
        let sentinel = TcpListener::bind("127.0.0.1:0").unwrap();
        sentinel.set_nonblocking(true).unwrap();
        let upstream_url = format!("http://{}", sentinel.local_addr().unwrap());

        for bad in [
            "GET @evil.com/x HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer secret\r\n\r\n",
            "POST //evil.com/v1/messages HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\n\r\n",
            "GET http://evil.com/v1/messages HTTP/1.1\r\nHost: x\r\n\r\n",
            "GET /v1/\tbad HTTP/1.1\r\nHost: x\r\n\r\n",
            "GET /v1/\\evil HTTP/1.1\r\nHost: x\r\n\r\n",
            "OPTIONS * HTTP/1.1\r\nHost: x\r\n\r\n",
            "GET /v1/a b HTTP/1.1\r\nHost: x\r\n\r\n",
        ] {
            let resp = send_raw_to_proxy(bad.as_bytes(), &upstream_url, false);
            assert!(
                resp.starts_with("HTTP/1.1 400 Bad Request\r\n"),
                "expected 400 for {bad:?}, got {resp:?}"
            );
            assert!(sentinel.accept().is_err(), "upstream must never be contacted on invalid path");
        }
        assert!(is_valid_origin_path("/v1/messages?beta=true"));
        assert!(!is_valid_origin_path("@evil.com/x"));
        assert!(!is_valid_origin_path("//evil.com/x"));
    }

    #[test]
    fn rejects_unsupported_methods_with_405_and_forwards_supported_methods() {
        for unsupported in [
            b"TRACE /v1/messages HTTP/1.1\r\nHost: x\r\n\r\n".as_slice(),
            b"CONNECT evil.com:443 HTTP/1.1\r\nHost: x\r\n\r\n".as_slice(),
            b"PROPFIND /v1/messages HTTP/1.1\r\nHost: x\r\n\r\n".as_slice(),
        ] {
            let resp = send_raw_to_proxy(unsupported, "http://127.0.0.1:9", false);
            assert!(resp.starts_with("HTTP/1.1 405 Method Not Allowed\r\n"), "got {resp:?}");
        }

        assert_eq!(response_body_framing("GET", 100), BodyFraming::OmitContentLength);
        assert_eq!(response_body_framing("HEAD", 103), BodyFraming::OmitContentLength);
        assert_eq!(response_body_framing("HEAD", 204), BodyFraming::OmitContentLength);
        assert_eq!(response_body_framing("OPTIONS", 204), BodyFraming::OmitContentLength);
        assert_eq!(response_body_framing("HEAD", 200), BodyFraming::PreserveContentLength);
        assert_eq!(response_body_framing("GET", 304), BodyFraming::PreserveContentLength);
        assert_eq!(response_body_framing("GET", 200), BodyFraming::FramedBody);

        for (method, req_body, upstream_raw_resp, expected_status_prefix, expected_cl, expected_body) in [
            (
                "PUT",
                "{\"x\":1}",
                "HTTP/1.1 201 Created\r\nTransfer-Encoding: chunked\r\nKeep-Alive: timeout=5\r\nProxy-Connection: keep-alive\r\nX-RateLimit-Remaining: 9\r\n\r\n7\r\ncreated\r\n0\r\n\r\n",
                "HTTP/1.1 201 Created\r\n",
                Some(7usize),
                "created",
            ),
            (
                "PATCH",
                "{\"y\":2}",
                "HTTP/1.1 429 Too Many Requests\r\nRetry-After: 5\r\nContent-Encoding: identity\r\nContent-Length: 9\r\n\r\nthrottled",
                "HTTP/1.1 429 Too Many Requests\r\n",
                Some(9usize),
                "throttled",
            ),
            (
                "DELETE",
                "",
                "HTTP/1.1 404 Not Found\r\nContent-Length: 4\r\n\r\ngone",
                "HTTP/1.1 404 Not Found\r\n",
                Some(4usize),
                "gone",
            ),
            (
                "OPTIONS",
                "",
                "HTTP/1.1 204 No Content\r\nAllow: GET, POST\r\nContent-Length: 0\r\n\r\n",
                "HTTP/1.1 204 No Content\r\n",
                None,
                "",
            ),
            (
                "HEAD",
                "",
                "HTTP/1.1 200 OK\r\nContent-Length: 42\r\n\r\n",
                "HTTP/1.1 200 OK\r\n",
                Some(42usize),
                "",
            ),
            (
                "HEAD",
                "",
                "HTTP/1.1 200 OK\r\nX-Test: no-cl\r\n\r\n",
                "HTTP/1.1 200 OK\r\n",
                None,
                "",
            ),
            (
                "GET",
                "",
                "HTTP/1.1 304 Not Modified\r\nETag: \"v1\"\r\nContent-Length: 42\r\n\r\n",
                "HTTP/1.1 304 Not Modified\r\n",
                Some(42usize),
                "",
            ),
            (
                "GET",
                "",
                "HTTP/1.1 304 Not Modified\r\nETag: \"v2\"\r\n\r\n",
                "HTTP/1.1 304 Not Modified\r\n",
                None,
                "",
            ),
        ] {
            let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
            let upstream_url = format!("http://{}", upstream.local_addr().unwrap());
            let raw_resp = upstream_raw_resp.as_bytes().to_vec();
            let seen_method = std::thread::spawn(move || {
                let (mut s, _) = upstream.accept().unwrap();
                let mut r = BufReader::new(s.try_clone().unwrap());
                let mut first = String::new();
                r.read_line(&mut first).unwrap();
                let mut req_len = 0usize;
                loop {
                    let mut h = String::new();
                    r.read_line(&mut h).unwrap();
                    if let Some(v) = h.to_ascii_lowercase().strip_prefix("content-length:") {
                        req_len = v.trim().parse().unwrap_or(0);
                    }
                    if h == "\r\n" || h.is_empty() {
                        break;
                    }
                }
                if req_len > 0 {
                    let mut drain = vec![0u8; req_len];
                    let _ = r.read_exact(&mut drain);
                }
                s.write_all(&raw_resp).unwrap();
                first
            });

            let raw_req = if req_body.is_empty() {
                format!("{method} /v1/resource?k=1 HTTP/1.1\r\nHost: x\r\n\r\n")
            } else {
                format!(
                    "{method} /v1/resource?k=1 HTTP/1.1\r\nHost: x\r\nContent-Length: {}\r\n\r\n{req_body}",
                    req_body.len()
                )
            };
            let proxy_resp = send_raw_to_proxy(raw_req.as_bytes(), &upstream_url, false);
            let upstream_first = seen_method.join().unwrap();
            assert!(
                upstream_first.starts_with(&format!("{method} /v1/resource?k=1 ")),
                "upstream saw {upstream_first:?}"
            );
            assert!(
                proxy_resp.starts_with(expected_status_prefix),
                "expected {expected_status_prefix:?}, got {proxy_resp:?}"
            );
            let (hdrs, body_out) = proxy_resp.split_once("\r\n\r\n").unwrap();
            let hdr_lower = hdrs.to_ascii_lowercase();
            assert!(!hdr_lower.contains("transfer-encoding:"));
            assert!(!hdr_lower.contains("keep-alive:"));
            assert!(!hdr_lower.contains("proxy-connection:"));
            assert!(!hdr_lower.contains("content-encoding:"));
            match expected_cl {
                Some(cl) => assert!(
                    hdr_lower.contains(&format!("content-length: {cl}\r\n"))
                        || hdr_lower.ends_with(&format!("content-length: {cl}")),
                    "headers missing expected Content-Length: {cl}: {hdrs:?}"
                ),
                None => assert!(
                    !hdr_lower.contains("content-length:"),
                    "headers must omit Content-Length: {hdrs:?}"
                ),
            }
            assert_eq!(body_out, expected_body);
        }
    }

    #[test]
    fn preserves_non_identity_content_encoding_and_raw_body_length() {
        // Minimal valid gzip-compressed stream for "ok" (non-UTF-8 raw bytes).
        let gzip_bytes: &[u8] = &[
            0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03,
            0xcb, 0xcf, 0x06, 0x00, 0x93, 0x0e, 0x16, 0x17, 0x02, 0x00,
            0x00, 0x00,
        ];
        let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
        let upstream_url = format!("http://{}", upstream.local_addr().unwrap());
        let raw_payload = gzip_bytes.to_vec();
        let server = std::thread::spawn(move || {
            let (mut s, _) = upstream.accept().unwrap();
            let mut r = BufReader::new(s.try_clone().unwrap());
            loop {
                let mut h = String::new();
                r.read_line(&mut h).unwrap();
                if h == "\r\n" || h.is_empty() {
                    break;
                }
            }
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n",
                raw_payload.len()
            );
            s.write_all(head.as_bytes()).unwrap();
            s.write_all(&raw_payload).unwrap();
            s.write_all(b"\r\n0\r\n\r\n").unwrap();
        });

        let raw_resp = send_raw_to_proxy_bytes(
            b"GET /v1/compressed HTTP/1.1\r\nHost: x\r\n\r\n",
            &upstream_url,
            false,
        );
        server.join().unwrap();
        let sep = raw_resp
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .expect("HTTP response header/body separator");
        let hdrs = std::str::from_utf8(&raw_resp[..sep]).unwrap();
        let hdr_lower = hdrs.to_ascii_lowercase();
        let body_out = &raw_resp[sep + 4..];

        assert!(hdrs.starts_with("HTTP/1.1 200 OK\r\n"), "got {hdrs:?}");
        assert!(!hdr_lower.contains("transfer-encoding:"), "got {hdrs:?}");
        assert!(
            hdr_lower.contains("content-encoding: gzip"),
            "must preserve non-identity Content-Encoding: {hdrs:?}"
        );
        assert!(
            hdr_lower.contains(&format!("content-length: {}", gzip_bytes.len())),
            "Content-Length must match exact forwarded raw bytes: {hdrs:?}"
        );
        assert_eq!(body_out, gzip_bytes);
    }

    #[test]
    fn rejects_invalid_duplicate_or_oversized_headers_and_content_length() {
        let long_path = format!("GET /{} HTTP/1.1\r\nHost: x\r\n\r\n", "a".repeat(MAX_LINE_BYTES));
        assert!(send_raw_to_proxy(long_path.as_bytes(), "http://127.0.0.1:9", false).starts_with("HTTP/1.1 400 "));

        let long_hdr = format!("GET /v1/x HTTP/1.1\r\nX-Big: {}\r\n\r\n", "b".repeat(MAX_LINE_BYTES));
        assert!(send_raw_to_proxy(long_hdr.as_bytes(), "http://127.0.0.1:9", false).starts_with("HTTP/1.1 431 "));

        let mut many_hdrs = String::from("GET /v1/x HTTP/1.1\r\n");
        for i in 0..=MAX_HEADERS {
            many_hdrs.push_str(&format!("X-H{i}: {i}\r\n"));
        }
        many_hdrs.push_str("\r\n");
        assert!(send_raw_to_proxy(many_hdrs.as_bytes(), "http://127.0.0.1:9", false).starts_with("HTTP/1.1 431 "));

        for bad_cl in [
            "POST /v1/x HTTP/1.1\r\nContent-Length: abc\r\n\r\n",
            "POST /v1/x HTTP/1.1\r\nContent-Length: -5\r\n\r\n",
            "POST /v1/x HTTP/1.1\r\nContent-Length: +5\r\n\r\nhello",
            "POST /v1/x HTTP/1.1\r\nContent-Length: \r\n\r\n",
            "POST /v1/x HTTP/1.1\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\nhi",
            "POST /v1/x HTTP/1.1\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
        ] {
            let resp = send_raw_to_proxy(bad_cl.as_bytes(), "http://127.0.0.1:9", false);
            assert!(resp.starts_with("HTTP/1.1 400 Bad Request\r\n"), "case {bad_cl:?} got {resp:?}");
        }

        let too_big = format!("POST /v1/x HTTP/1.1\r\nContent-Length: {}\r\n\r\n", MAX_BODY + 1);
        assert!(send_raw_to_proxy(too_big.as_bytes(), "http://127.0.0.1:9", false).starts_with("HTTP/1.1 413 "));

        // Claiming 16 MiB Content-Length then closing after 3 bytes must not pre-allocate 16 MiB or forward partial data.
        let truncated = format!("POST /v1/x HTTP/1.1\r\nContent-Length: {}\r\n\r\nabc", 16 * 1024 * 1024);
        assert!(send_raw_to_proxy(truncated.as_bytes(), "http://127.0.0.1:9", true).starts_with("HTTP/1.1 400 "));
    }

    #[test]
    fn rejects_excess_concurrent_connections_with_503() {
        let active = Arc::new(AtomicUsize::new(0));
        let mut guards = Vec::new();
        for _ in 0..MAX_CONCURRENT_CONNS {
            guards.push(ConnSlot::try_acquire(&active, MAX_CONCURRENT_CONNS).expect("slot available"));
        }
        assert!(ConnSlot::try_acquire(&active, MAX_CONCURRENT_CONNS).is_none());

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut excess_client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        excess_client.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let (server, _) = listener.accept().unwrap();
        let agent: Arc<ureq::Agent> = Arc::new(ureq::Agent::config_builder().build().into());
        let state: SessionHistory = Arc::new(Mutex::new(HashMap::new()));
        let conn = Arc::new(Mutex::new(Connection::open_in_memory().unwrap()));
        dispatch_client(server, &active, MAX_CONCURRENT_CONNS, "http://127.0.0.1:9", &agent, &state, &conn);

        let mut buf = Vec::new();
        excess_client.read_to_end(&mut buf).unwrap();
        let text = String::from_utf8_lossy(&buf);
        assert!(text.starts_with("HTTP/1.1 503 Service Unavailable\r\n"), "got {text:?}");

        drop(guards);
        assert_eq!(active.load(Ordering::Acquire), 0);
    }
}
