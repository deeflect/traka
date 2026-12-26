//! Best-effort hook receiver for live tool timing, approval wait, and quota capture.
//! `traka hook` appends a single compact JSON line via `O_APPEND` to `hook-queue.ndjson`
//! without ever opening `trace.db`; `otel-listen` and `traka sync` drain the queue atomically.

use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, ErrorKind, Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use jiff::Timestamp;
use rusqlite::{params, Connection};
use serde::de::{self, DeserializeSeed, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;

use crate::db::traka_state_dir;

pub fn hook_queue_path(home: &Path) -> PathBuf {
    traka_state_dir(home).join("hook-queue.ndjson")
}

fn hook_draining_path(home: &Path) -> PathBuf {
    traka_state_dir(home).join("hook-queue.draining.ndjson")
}

pub fn run_hook(home: &Path, harness: &str, event: &str) {
    run_hook_with_io(home, harness, event, io::stdin().lock(), io::stdout().lock());
}

pub fn run_hook_with_io(
    home: &Path,
    harness: &str,
    event: &str,
    stdin: impl Read,
    mut stdout: impl Write,
) {
    // Always exit 0. AGY parses stdout strictly as protojson `{}`; Claude/Codex expect empty stdout.
    let _ = enqueue_hook(home, harness, event, stdin);
    if harness.eq_ignore_ascii_case("agy") {
        let _ = stdout.write_all(b"{}\n");
        let _ = stdout.flush();
    }
}

fn is_false(b: &bool) -> bool {
    !*b
}

#[derive(Serialize, Deserialize)]
struct QueuedHook {
    ts_ms: i64,
    harness: String,
    event: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    session_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    tool_name: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    is_error: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    quota: Vec<(String, f64)>,
}

#[derive(Clone, Copy)]
enum Field {
    Object(&'static [(&'static str, Field)]),
    Scalar,
    ErrorFlag,
}

impl Field {
    fn scalar(self, value: impl Into<Value>) -> Value {
        if matches!(self, Self::ErrorFlag) { true.into() } else { value.into() }
    }
}

// Project the known metadata paths without building tool inputs or results into a JSON tree.
const HOOK_FIELDS: Field = Field::Object(&[
    ("session_id", Field::Scalar),
    ("sessionId", Field::Scalar),
    ("conversationId", Field::Scalar),
    ("thread_id", Field::Scalar),
    ("tool_name", Field::Scalar),
    ("toolName", Field::Scalar),
    ("toolCall", Field::Object(&[("name", Field::Scalar)])),
    ("tool_input", Field::Object(&[("name", Field::Scalar)])),
    ("error", Field::ErrorFlag),
    ("is_error", Field::Scalar),
    ("rate_limits", Field::Object(&[
        ("five_hour", Field::Object(&[("used_percentage", Field::Scalar)])),
        ("seven_day", Field::Object(&[("used_percentage", Field::Scalar)])),
    ])),
    ("quota", Field::Object(&[("remaining_fraction", Field::Scalar)])),
]);

impl<'de> DeserializeSeed<'de> for Field {
    type Value = Value;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Value, D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Field {
    type Value = Value;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a JSON value")
    }

    fn visit_unit<E: de::Error>(self) -> Result<Value, E> { Ok(Value::Null) }
    fn visit_bool<E: de::Error>(self, b: bool) -> Result<Value, E> { Ok(self.scalar(b)) }
    fn visit_i64<E: de::Error>(self, n: i64) -> Result<Value, E> { Ok(self.scalar(n)) }
    fn visit_u64<E: de::Error>(self, n: u64) -> Result<Value, E> { Ok(self.scalar(n)) }
    fn visit_f64<E: de::Error>(self, n: f64) -> Result<Value, E> { Ok(self.scalar(n)) }

    fn visit_str<E: de::Error>(self, s: &str) -> Result<Value, E> {
        Ok(match self {
            Self::Scalar if s.len() <= 1024 => s.into(),
            Self::Scalar | Self::Object(_) => Value::Null,
            Self::ErrorFlag => (!s.is_empty()).into(),
        })
    }

    fn visit_seq<A: SeqAccess<'de>>(self, seq: A) -> Result<Value, A::Error> {
        IgnoredAny::deserialize(de::value::SeqAccessDeserializer::new(seq))?;
        Ok(true.into())
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        let Self::Object(fields) = self else {
            IgnoredAny::deserialize(de::value::MapAccessDeserializer::new(map))?;
            return Ok(true.into());
        };
        let mut selected = serde_json::Map::new();
        while let Some(key) = map.next_key::<String>()? {
            if let Some((_, field)) = fields.iter().find(|(name, _)| *name == key) {
                selected.insert(key, map.next_value_seed(*field)?);
            } else {
                map.next_value::<IgnoredAny>()?;
            }
        }
        Ok(Value::Object(selected))
    }
}

fn read_payload(mut reader: impl Read) -> Value {
    let mut parser = serde_json::Deserializer::from_reader(&mut reader);
    match HOOK_FIELDS.deserialize(&mut parser).and_then(|payload| parser.end().map(|()| payload)) {
        Ok(payload) => payload,
        Err(_) => {
            let _ = io::copy(&mut reader, &mut io::sink());
            Value::Null
        }
    }
}

fn pick_str<'a>(payload: &'a Value, pointers: &[&str]) -> Option<&'a str> {
    pointers.iter().filter_map(|p| payload.pointer(p)?.as_str()).map(str::trim).find(|s| !s.is_empty())
}

const SESSION_IDS: &[&str] = &["/session_id", "/sessionId", "/conversationId", "/thread_id"];
const TOOL_NAMES: &[&str] = &["/tool_name", "/toolName", "/toolCall/name", "/tool_input/name"];

fn is_error(payload: &Value, event: &str) -> bool {
    event.contains("failure") || ["error", "is_error"].iter().any(|key| payload.get(key).and_then(Value::as_bool) == Some(true))
}

fn extract_inline_quota(v: &Value) -> Vec<(String, f64)> {
    let mut out = Vec::new();
    if let Some(rl) = v.get("rate_limits").and_then(Value::as_object) {
        for (key, label) in [("five_hour", "5h"), ("seven_day", "7d")] {
            if let Some(used) = rl.get(key).and_then(|w| w.get("used_percentage")).and_then(Value::as_f64) {
                out.push((label.to_owned(), (100.0 - used).clamp(0.0, 100.0)));
            }
        }
    }
    if let Some(frac) = v.pointer("/quota/remaining_fraction").and_then(Value::as_f64) {
        out.push(("live".to_owned(), (frac * 100.0).clamp(0.0, 100.0)));
    }
    out
}

fn enqueue_hook(home: &Path, harness: &str, event: &str, stdin: impl Read) -> Result<(), String> {
    let payload = read_payload(stdin);
    let item = QueuedHook {
        ts_ms: Timestamp::now().as_millisecond(),
        harness: harness.to_owned(),
        event: event.to_owned(),
        session_id: pick_str(&payload, SESSION_IDS).map(ToOwned::to_owned),
        tool_name: pick_str(&payload, TOOL_NAMES).map(ToOwned::to_owned),
        is_error: is_error(&payload, event),
        quota: extract_inline_quota(&payload),
    };
    let mut line = serde_json::to_vec(&item).map_err(|e| e.to_string())?;
    line.push(b'\n');

    let path = hook_queue_path(home);
    if let Some(parent) = path.parent() {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(parent)
            .map_err(|e| e.to_string())?;
    }
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(&path)
        .map_err(|e| e.to_string())?;
    if let Ok(meta) = file.metadata() {
        if (meta.permissions().mode() & 0o777) != 0o600 {
            let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
        }
    }
    file.write_all(&line).map_err(|e| e.to_string())
}

/// Atomically renames `hook-queue.ndjson` to `hook-queue.draining.ndjson`, drains all events
/// into `live_events` (and `quota_samples`) inside a single transaction, and removes the draining file.
/// Callers (`otel-listen` and `traka sync`) hold `trace.db.lock` to serialize drainers.
pub fn drain_hook_queue(conn: &Connection, home: &Path) -> Result<usize, String> {
    let queue = hook_queue_path(home);
    let draining = hook_draining_path(home);
    let mut total = 0usize;

    // Recover any unfinished draining batch from an interrupted run before rotating a fresh queue.
    if draining.is_file() {
        total += drain_file(conn, &draining)?;
    }

    match fs::metadata(&queue) {
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(total),
        Ok(m) if m.len() == 0 => return Ok(total),
        Err(e) => return Err(format!("stat {}: {e}", queue.display())),
        Ok(_) => {}
    }

    match fs::rename(&queue, &draining) {
        Ok(()) => {}
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(total),
        Err(e) => return Err(format!("rename {}: {e}", queue.display())),
    }

    total += drain_file(conn, &draining)?;
    Ok(total)
}

fn drain_file(conn: &Connection, path: &Path) -> Result<usize, String> {
    let file = match File::open(path) {
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(0),
        other => other.map_err(|e| format!("open {}: {e}", path.display()))?,
    };
    let mut entries = Vec::new();
    for line in BufReader::new(file).lines() {
        let Ok(line) = line else { break };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(item) = serde_json::from_str::<QueuedHook>(trimmed) {
            entries.push(item);
        }
    }
    let count = entries.len();
    if count > 0 {
        let tx = conn.unchecked_transaction().map_err(|e| e.to_string())?;
        for item in &entries {
            record_hook_event(
                &tx,
                item.ts_ms,
                &item.harness,
                &item.event,
                item.session_id.as_deref(),
                item.tool_name.as_deref(),
                item.is_error,
            )?;
            for (label, left) in &item.quota {
                let _ = tx.execute(
                    "INSERT OR IGNORE INTO quota_samples (ts_ms, provider, window_label, pct_left)
                     VALUES (?1, ?2, ?3, ?4)",
                    params![item.ts_ms, item.harness, label, left],
                );
            }
        }
        tx.commit().map_err(|e| e.to_string())?;
    }
    let _ = fs::remove_file(path);
    Ok(count)
}

pub fn record_hook_event(
    conn: &Connection,
    now_ms: i64,
    harness: &str,
    event: &str,
    session_id: Option<&str>,
    tool_name: Option<&str>,
    is_error: bool,
) -> Result<(), String> {
    let lookback_ms = now_ms - 600_000;
    let duration_ms: Option<i64> = if session_id.is_some() && tool_name.is_some() && matches!(event, "post-tool-use" | "post-tool-use-failure") {
        conn.query_row(
            "SELECT ts_ms FROM live_events
             WHERE harness = ?1 AND event = 'pre-tool-use' AND ts_ms >= ?2
               AND session_id = ?3 AND tool_name = ?4
             ORDER BY ts_ms DESC LIMIT 1",
            params![harness, lookback_ms, session_id, tool_name],
            |r| r.get::<_, i64>(0),
        )
        .ok()
        .map(|pre| (now_ms - pre).max(0))
    } else {
        None
    };

    let wait_ms: Option<i64> = if session_id.is_some() && tool_name.is_some() && event == "pre-tool-use" {
        let perm_ts: Option<i64> = conn
            .query_row(
                "SELECT ts_ms FROM live_events
                 WHERE harness = ?1 AND event = 'permission-request' AND ts_ms >= ?2
                   AND session_id = ?3 AND tool_name = ?4
                 ORDER BY ts_ms DESC LIMIT 1",
                params![harness, lookback_ms, session_id, tool_name],
                |r| r.get::<_, i64>(0),
            )
            .ok();
        let last_pre: Option<i64> = conn
            .query_row(
                "SELECT COALESCE(MAX(ts_ms), 0) FROM live_events
                 WHERE harness = ?1 AND event = 'pre-tool-use' AND ts_ms >= ?2 AND session_id = ?3",
                params![harness, lookback_ms, session_id],
                |r| r.get(0),
            )
            .ok();
        perm_ts.zip(last_pre).filter(|&(p, last)| p > last).map(|(p, _)| (now_ms - p).max(0))
    } else {
        None
    };

    conn.execute(
        "INSERT INTO live_events (ts_ms, harness, session_id, event, tool_name, duration_ms, wait_ms, is_error)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![now_ms, harness, session_id, event, tool_name, duration_ms, wait_ms, i64::from(is_error)],
    )
    .map_err(|e| e.to_string())?;

    if now_ms % 50 == 0 {
        let cutoff = now_ms - 90 * 86_400_000;
        let _ = conn.execute(
            "DELETE FROM live_events WHERE id IN (
                 SELECT id FROM live_events WHERE harness = ?1 AND ts_ms < ?2 LIMIT 256
             )",
            params![harness, cutoff],
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::{default_db_path, open_db};

    #[test]
    fn projects_large_payloads_and_all_metadata_aliases() {
        let large = format!(r#"{{"tool_response":{{"stdout":"{}"}},"session_id":" claude ","tool_name":"Bash"}}"#, "x".repeat(100_000));
        for (json, session, tool) in [
            (large.as_str(), "claude", "Bash"),
            (r#"{"session_id":null,"sessionId":"codex","toolName":"shell","tool_input":"custom input"}"#, "codex", "shell"),
            (r#"{"sessionId":" ","conversationId":"agy","toolCall":{"name":"read_file","args":{"name":"ignored"}}}"#, "agy", "read_file"),
            (r#"{"session_id":[],"thread_id":"thread","tool_name":7,"toolCall":false,"tool_input":{"name":"nested"}}"#, "thread", "nested"),
        ] {
            let payload = read_payload(json.as_bytes());
            assert_eq!(pick_str(&payload, SESSION_IDS), Some(session));
            assert_eq!(pick_str(&payload, TOOL_NAMES), Some(tool));
            assert!(payload.get("tool_response").is_none());
            assert!(payload.pointer("/toolCall/args").is_none());
        }

        let long_id = format!(r#"{{"session_id":"{}","sessionId":"fallback","tool_name":"{}"}}"#, "x".repeat(1025), "x".repeat(1025));
        let projected = read_payload(long_id.as_bytes());
        assert_eq!(pick_str(&projected, SESSION_IDS), Some("fallback"));
        assert_eq!(pick_str(&projected, TOOL_NAMES), None);

        let mut malformed = io::Cursor::new(b"[invalid JSON trailing bytes]");
        assert!(read_payload(&mut malformed).is_null());
        assert_eq!(malformed.position(), malformed.get_ref().len() as u64);
    }

    #[test]
    fn keeps_quota_and_failure_signals() {
        for (error, expected) in [("null", false), (r#""""#, false), (r#""denied""#, true), ("false", true), ("{}", true), ("[]", true)] {
            let json = format!(r#"{{"error":{error}}}"#);
            assert_eq!(is_error(&read_payload(json.as_bytes()), "post-tool-use"), expected);
        }
        assert!(is_error(&read_payload(br#"{"is_error":true}"#.as_slice()), "post-tool-use"));
        assert!(is_error(&Value::Null, "post-tool-use-failure"));

        let payload = read_payload(br#"{"rate_limits":{"five_hour":{"used_percentage":20},"seven_day":{"used_percentage":110}},"quota":{"remaining_fraction":0.3}}"#.as_slice());
        let extracted = extract_inline_quota(&payload);
        assert_eq!(
            extracted,
            vec![("5h".into(), 80.0), ("7d".into(), 0.0), ("live".into(), 30.0)]
        );
    }

    #[test]
    fn agy_hook_prints_json_object_and_claude_codex_stay_silent() {
        let home = std::env::temp_dir().join(format!("traka-hook-proto-{}", std::process::id()));
        let _ = fs::remove_dir_all(&home);

        for (harness, input, expected_out) in [
            ("agy", br#"{"conversationId":"c1","toolCall":{"name":"read_file"}}"#.as_slice(), "{}\n"),
            ("AGY", b"not valid json".as_slice(), "{}\n"),
            ("claude", br#"{"session_id":"s1","tool_name":"Bash"}"#.as_slice(), ""),
            ("codex", br#"{"thread_id":"t1","toolName":"shell"}"#.as_slice(), ""),
        ] {
            let mut out = Vec::new();
            run_hook_with_io(&home, harness, "pre-tool-use", input, &mut out);
            assert_eq!(String::from_utf8(out).unwrap(), expected_out, "harness={harness}");
        }
        // Must NEVER create or open trace.db during hook execution!
        assert!(!default_db_path(&home).exists());
        assert!(hook_queue_path(&home).is_file());
        assert_eq!(
            fs::metadata(hook_queue_path(&home)).unwrap().permissions().mode() & 0o777,
            0o600
        );
        fs::remove_dir_all(&home).unwrap();
    }

    #[test]
    fn hook_queue_append_and_atomic_drain_recovers_draining_and_computes_timings() {
        let home = std::env::temp_dir().join(format!("traka-hook-queue-{}", std::process::id()));
        let _ = fs::remove_dir_all(&home);

        // Simulate a leftover draining file from an earlier interrupted drain
        let draining = hook_draining_path(&home);
        fs::create_dir_all(draining.parent().unwrap()).unwrap();
        fs::write(
            &draining,
            "{\"ts_ms\":1000,\"harness\":\"claude\",\"event\":\"permission-request\",\"session_id\":\"s1\",\"tool_name\":\"Bash\"}\n",
        )
        .unwrap();

        // Append live hooks concurrently/sequentially into hook-queue.ndjson without touching DB
        let mut out = Vec::new();
        run_hook_with_io(
            &home,
            "claude",
            "pre-tool-use",
            br#"{"session_id":"s1","tool_name":"Bash","rate_limits":{"five_hour":{"used_percentage":25}}}"#.as_slice(),
            &mut out,
        );
        assert!(out.is_empty());
        run_hook_with_io(
            &home,
            "claude",
            "post-tool-use",
            br#"{"session_id":"s1","tool_name":"Bash","is_error":true}"#.as_slice(),
            &mut out,
        );
        assert!(!default_db_path(&home).exists(), "hook must never touch trace.db");

        let conn = open_db(&default_db_path(&home)).unwrap();
        assert_eq!(drain_hook_queue(&conn, &home).unwrap(), 3);
        assert!(!hook_queue_path(&home).exists());
        assert!(!draining.exists());
        // Second drain when queue is absent does 0 work
        assert_eq!(drain_hook_queue(&conn, &home).unwrap(), 0);

        let count: i64 = conn.query_row("SELECT COUNT(*) FROM live_events", [], |r| r.get(0)).unwrap();
        assert_eq!(count, 3);
        let is_err: i64 = conn
            .query_row("SELECT is_error FROM live_events WHERE event='post-tool-use'", [], |r| r.get(0))
            .unwrap();
        assert_eq!(is_err, 1);
        let pct_left: f64 = conn
            .query_row("SELECT pct_left FROM quota_samples WHERE provider='claude' AND window_label='5h'", [], |r| r.get(0))
            .unwrap();
        assert_eq!(pct_left, 75.0);

        drop(conn);
        fs::remove_dir_all(&home).unwrap();
    }

    #[test]
    fn computes_tool_duration_and_approval_wait() {
        let dir = std::env::temp_dir().join(format!("traka-hook-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let db = dir.join("trace.db");
        let conn = open_db(&db).unwrap();

        record_hook_event(&conn, 1000, "claude", "permission-request", Some("s1"), Some("Bash"), false).unwrap();
        record_hook_event(&conn, 3500, "claude", "pre-tool-use", Some("s1"), Some("Bash"), false).unwrap();
        record_hook_event(&conn, 5200, "claude", "post-tool-use", Some("s1"), Some("Bash"), false).unwrap();

        let (wait, dur): (Option<i64>, Option<i64>) = (
            conn.query_row("SELECT wait_ms FROM live_events WHERE event = 'pre-tool-use'", [], |r| r.get(0)).unwrap(),
            conn.query_row("SELECT duration_ms FROM live_events WHERE event = 'post-tool-use'", [], |r| r.get(0)).unwrap(),
        );
        assert_eq!(wait, Some(2500));
        assert_eq!(dur, Some(1700));
        record_hook_event(&conn, 5003, "claude", "permission-request", Some("s1"), Some("Edit"), false).unwrap();
        for (event, session, tool) in [
            ("pre-tool-use", None, Some("Edit")),
            ("post-tool-use", None, Some("Bash")),
            ("post-tool-use", Some("s1"), None),
            ("post-tool-use", Some("s2"), Some("Bash")),
        ] {
            record_hook_event(&conn, 6001, "claude", event, session, tool, false).unwrap();
        }
        let false_timings: i64 = conn.query_row(
            "SELECT COUNT(*) FROM live_events WHERE ts_ms = 6001 AND (duration_ms IS NOT NULL OR wait_ms IS NOT NULL)",
            [],
            |row| row.get(0),
        ).unwrap();
        assert_eq!(false_timings, 0);
        fs::remove_dir_all(&dir).unwrap();
    }
}
