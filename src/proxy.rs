//! Opt-in on-demand HTTP/1.1 reverse proxy (`traka proxy`) for byte-level KV prefix-diff forensics.

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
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
const CLIENT_IO_TIMEOUT: Duration = Duration::from_secs(if cfg!(test) { 1 } else { 60 });

type SessionHistory = Arc<Mutex<HashMap<String, (usize, Vec<String>)>>>;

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

    for stream in listener.incoming().flatten() {
        let conn = Arc::clone(&conn);
        let state = Arc::clone(&state);
        let agent = Arc::clone(&agent);
        let upstream = upstream.clone();
        std::thread::spawn(move || {
            let _ = handle_client(stream, &upstream, &agent, &state, &conn);
        });
    }
    Ok(())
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
    let mut req_line = String::new();
    reader.read_line(&mut req_line).map_err(|e| e.to_string())?;
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("POST");
    let path = parts.next().unwrap_or("/");

    let mut headers: Vec<(String, String)> = Vec::new();
    let mut content_len = 0usize;
    let mut chunked = false;
    loop {
        let mut h = String::new();
        reader.read_line(&mut h).map_err(|e| e.to_string())?;
        if h == "\r\n" || h == "\n" || h.is_empty() {
            break;
        }
        if let Some((k, v)) = h.split_once(':') {
            let key = k.trim().to_string();
            let val = v.trim().to_string();
            if key.eq_ignore_ascii_case("content-length") {
                content_len = val.parse::<usize>().unwrap_or(0);
            } else if key.eq_ignore_ascii_case("transfer-encoding") {
                // Decoded below; ureq re-frames the body with its own Content-Length.
                chunked = val.to_ascii_lowercase().contains("chunked");
            } else if !matches!(key.to_ascii_lowercase().as_str(), "host" | "connection" | "accept-encoding") {
                headers.push((key, val));
            }
        }
    }
    if content_len > MAX_BODY {
        let _ = (&stream).write_all(b"HTTP/1.1 413 Payload Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        return Err("request body too large".into());
    }
    let body = if chunked {
        crate::otel::decode_chunked(&mut reader, MAX_BODY)?
    } else {
        let mut body = vec![0u8; content_len];
        reader.read_exact(&mut body).map_err(|e| e.to_string())?;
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
    let target_url = format!("{upstream}{path}");
    let resp = if method == "GET" {
        let mut req = agent.get(&target_url);
        for (k, v) in &headers {
            req = req.header(k, v);
        }
        req.call()
    } else {
        let mut req = agent.post(&target_url);
        for (k, v) in &headers {
            req = req.header(k, v);
        }
        req.send(&body[..])
    }
    .map_err(|e| e.to_string())?;
    let ttft_ms = started.elapsed().as_millis() as i64;
    let status = i64::from(resp.status().as_u16());

    let mut rl_map = serde_json::Map::new();
    let mut out_headers = format!("HTTP/1.1 {status} OK\r\nConnection: close\r\n");
    for (name, value) in resp.headers() {
        let k = name.as_str();
        let Ok(v) = value.to_str() else { continue };
        let lower = k.to_ascii_lowercase();
        if lower.contains("ratelimit") || lower == "retry-after" {
            rl_map.insert(lower.clone(), json!(v));
        }
        if !matches!(lower.as_str(), "transfer-encoding" | "connection" | "content-encoding") {
            out_headers.push_str(&format!("{k}: {v}\r\n"));
        }
    }
    out_headers.push_str("\r\n");

    let mut out_stream = reader.into_inner();
    out_stream.write_all(out_headers.as_bytes()).map_err(|e| e.to_string())?;
    let mut resp_reader = resp.into_body().into_reader();
    let mut chunk = [0u8; 8192];
    loop {
        let n = resp_reader.read(&mut chunk).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        out_stream.write_all(&chunk[..n]).map_err(|e| e.to_string())?;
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
        let agent: ureq::Agent = ureq::Agent::config_builder().http_status_as_error(false).build().into();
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
}
