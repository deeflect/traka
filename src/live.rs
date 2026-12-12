//! Best-effort hook receiver for live tool timing, approval wait, and quota capture.

use std::io::{self, Read};
use std::path::Path;

use jiff::Timestamp;
use rusqlite::{params, Connection};
use serde::de::{self, DeserializeSeed, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer};
use serde_json::Value;

use crate::db::{ingest_quota_cache, open_hook_db};

pub fn run_hook(home: &Path, db_path: &Path, harness: &str, event: &str) {
    // Always exit 0 and print nothing to stdout so hooks never block or break any harness.
    let _ = run_hook_inner(home, db_path, harness, event);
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

fn run_hook_inner(home: &Path, db_path: &Path, harness: &str, event: &str) -> Result<(), String> {
    let payload = read_payload(io::stdin().lock());
    let now_ms = Timestamp::now().as_millisecond();
    let session_id = pick_str(&payload, SESSION_IDS);
    let tool_name = pick_str(&payload, TOOL_NAMES);
    let is_error = is_error(&payload, event);

    let conn = open_hook_db(db_path).map_err(|e| e.to_string())?;
    record_hook_event(&conn, now_ms, harness, event, session_id, tool_name, is_error)?;
    ingest_inline_quota(&conn, now_ms, harness, &payload);
    if event == "stop" {
        let _ = ingest_quota_cache(&conn, home);
    }
    Ok(())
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

fn ingest_inline_quota(conn: &Connection, now_ms: i64, harness: &str, v: &Value) {
    if let Some(rl) = v.get("rate_limits").and_then(Value::as_object) {
        for (key, label) in [("five_hour", "5h"), ("seven_day", "7d")] {
            if let Some(used) = rl.get(key).and_then(|w| w.get("used_percentage")).and_then(Value::as_f64) {
                let left = (100.0 - used).clamp(0.0, 100.0);
                let _ = conn.execute(
                    "INSERT OR IGNORE INTO quota_samples (ts_ms, provider, window_label, pct_left) VALUES (?1, ?2, ?3, ?4)",
                    params![now_ms, harness, label, left],
                );
            }
        }
    }
    if let Some(frac) = v.pointer("/quota/remaining_fraction").and_then(Value::as_f64) {
        let _ = conn.execute(
            "INSERT OR IGNORE INTO quota_samples (ts_ms, provider, window_label, pct_left) VALUES (?1, ?2, 'live', ?3)",
            params![now_ms, harness, (frac * 100.0).clamp(0.0, 100.0)],
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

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
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("CREATE TABLE quota_samples (ts_ms, provider, window_label, pct_left)").unwrap();
        ingest_inline_quota(&conn, 1001, "claude", &payload);
        for (label, left) in [("5h", 80.0), ("7d", 0.0), ("live", 30.0)] {
            let pct: f64 = conn.query_row("SELECT pct_left FROM quota_samples WHERE window_label = ?", [label], |row| row.get(0)).unwrap();
            assert_eq!(pct, left);
        }
    }

    #[test]
    fn initializes_missing_live_tables_without_migrating_and_bounds_busy_wait() {
        let dir = std::env::temp_dir().join(format!("traka-hook-busy-{}", std::process::id()));
        let db = dir.join("trace.db");
        let mut writer = open_hook_db(&db).unwrap();
        let sessions: i64 = writer.query_row("SELECT COUNT(*) FROM sessions", [], |row| row.get(0)).unwrap();
        let version: i64 = writer.pragma_query_value(None, "user_version", |row| row.get(0)).unwrap();
        assert_eq!((sessions, version), (0, crate::db::SCHEMA_VERSION));
        writer.execute_batch("DROP TABLE files; CREATE TABLE files (legacy_value TEXT); INSERT INTO files VALUES ('keep');
                              DROP TABLE quota_samples; PRAGMA user_version = 1").unwrap();
        let hook = open_hook_db(&db).unwrap();
        let value: String = hook.query_row("SELECT legacy_value FROM files", [], |row| row.get(0)).unwrap();
        assert_eq!(value, "keep");
        let version: i64 = hook.pragma_query_value(None, "user_version", |row| row.get(0)).unwrap();
        assert_eq!(version, 1);
        hook.execute("INSERT INTO quota_samples VALUES (1, 'claude', 'live', 50)", []).unwrap();
        let tx = writer.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate).unwrap();
        let now = Instant::now();
        let hook = open_hook_db(&db).unwrap();
        assert!(record_hook_event(&hook, 1001, "claude", "stop", Some("session"), None, false).is_err());
        assert!(now.elapsed() < Duration::from_millis(50), "hook took {:?}", now.elapsed());
        tx.rollback().unwrap();
        record_hook_event(&hook, 1001, "claude", "stop", Some("session"), None, false).unwrap();
        hook.execute_batch(
            "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 300)
             INSERT INTO live_events (ts_ms, harness, event) SELECT 1, 'claude', 'stop' FROM n;
             INSERT INTO live_events (ts_ms, harness, event) VALUES (1, 'codex', 'stop');",
        ).unwrap();
        record_hook_event(&hook, 100 * 86_400_000, "claude", "stop", Some("session"), None, false).unwrap();
        let expired: i64 = hook.query_row("SELECT COUNT(*) FROM live_events WHERE ts_ms = 1", [], |row| row.get(0)).unwrap();
        assert_eq!(expired, 45);
        drop(hook);
        drop(writer);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn computes_tool_duration_and_approval_wait() {
        let dir = std::env::temp_dir().join(format!("traka-hook-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let db = dir.join("trace.db");
        let conn = open_hook_db(&db).unwrap();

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
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
