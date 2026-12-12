//! Index nope's append-only decision and compaction logs.
use std::fs::File;
use std::io::{BufRead, BufReader, ErrorKind, Read};
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use jiff::{civil::DateTime, tz::TimeZone, Timestamp};
use rusqlite::{params, Connection, Transaction};
use serde::Deserialize;

use crate::db::{fnv_hex, parse_ts_ms};

#[derive(Deserialize)]
struct Decision<'a> {
    time: &'a str,
    client: String,
    hook: String,
    outcome: String,
    reason: String,
    session: Option<String>,
}

fn timestamp(raw: &str) -> Option<i64> {
    parse_ts_ms(raw).or_else(|| {
        let local: DateTime = raw.parse().ok()?;
        Some(
            local
                .to_zoned(TimeZone::system())
                .ok()?
                .timestamp()
                .as_millisecond(),
        )
    })
}

fn decision(tx: &Transaction, line: &str) -> rusqlite::Result<usize> {
    let Ok(d) = serde_json::from_str::<Decision>(line) else {
        return Ok(0);
    };
    let Some(ts) = parse_ts_ms(d.time) else {
        return Ok(0);
    };
    let key = serde_json::json!([d.time, d.client, d.hook, d.outcome, d.reason, d.session]);
    tx.prepare_cached("INSERT OR IGNORE INTO guard_decisions
        (ts_ms, client, hook, outcome, reason, session_id, dedupe_key) VALUES (?1,?2,?3,?4,?5,?6,?7)")?
        .execute(params![ts, d.client, d.hook, d.outcome, d.reason, d.session, fnv_hex(key.to_string().as_bytes())])
}

fn compaction(tx: &Transaction, line: &str) -> rusqlite::Result<usize> {
    let mut fields = line.split('\t');
    let (Some(time), Some(cwd), Some(trigger), Some(size)) =
        (fields.next(), fields.next(), fields.next(), fields.next())
    else {
        return Ok(0);
    };
    let session = fields.next().filter(|s| !s.is_empty());
    if cwd.is_empty() || trigger.is_empty() || fields.next().is_some() {
        return Ok(0);
    }
    let Some(ts) = timestamp(time) else {
        return Ok(0);
    };
    let bytes = match size {
        "" => None,
        _ => match size.parse::<i64>() {
            Ok(n) if n >= 0 => Some(n),
            _ => return Ok(0),
        },
    };
    tx.prepare_cached(
        "INSERT OR IGNORE INTO guard_compactions
        (ts_ms, cwd, trigger, pre_bytes, session_id, dedupe_key) VALUES (?1,?2,?3,?4,?5,?6)",
    )?
    .execute(params![
        ts,
        cwd,
        trigger,
        bytes,
        session,
        fnv_hex(line.as_bytes())
    ])
}

fn ingest_file(
    conn: &mut Connection,
    path: &Path,
    full: bool,
    insert: fn(&Transaction, &str) -> rusqlite::Result<usize>,
) -> Result<usize, Box<dyn std::error::Error>> {
    let file = match File::open(path) {
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(0),
        other => other?,
    };
    let meta = file.metadata()?;
    let mtime = i64::try_from(meta.modified()?.duration_since(UNIX_EPOCH)?.as_millis())?;
    let size = meta.len();
    let path = path.to_string_lossy();
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    if !full
        && tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM files WHERE path=?1 AND mtime_ms=?2 AND size_bytes=?3)",
            params![path, mtime, size],
            |r| r.get::<_, bool>(0),
        )?
    {
        return Ok(0);
    }
    let mut added = 0;
    for bytes in BufReader::new(file.take(size)).split(b'\n') {
        let bytes = bytes?;
        if let Ok(line) = std::str::from_utf8(&bytes) {
            added += insert(&tx, line.trim_end_matches('\r'))?;
        }
    }
    tx.execute(
        "INSERT OR REPLACE INTO files (path,harness,session_id,mtime_ms,size_bytes,indexed_at)
        VALUES (?1,'nope','',?2,?3,?4)",
        params![path, mtime, size, Timestamp::now().as_millisecond()],
    )?;
    tx.commit()?;
    Ok(added)
}

pub fn state_dir(home: &Path) -> PathBuf {
    let modern = home.join(".nope/state");
    if modern.is_dir() {
        return modern;
    }
    home.join(".agent-guard/state")
}

pub fn ingest(conn: &mut Connection, home: &Path, full: bool) -> Result<(usize, usize), String> {
    let state = state_dir(home);
    let mut guards = ingest_file(conn, &state.join("decisions.jsonl.old"), full, decision)
        .map_err(|e| format!("nope decisions.old: {e}"))?;
    guards += ingest_file(conn, &state.join("decisions.jsonl"), full, decision)
        .map_err(|e| format!("nope decisions: {e}"))?;
    let compacts = ingest_file(conn, &state.join("compactions.log"), full, compaction)
        .map_err(|e| format!("nope compactions: {e}"))?;
    Ok((guards, compacts))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn migrate_v2_and_index_both_formats_idempotently() {
        let home = std::env::temp_dir().join(format!("traka-nope-{}", std::process::id()));
        let state = home.join(".nope/state");
        fs::create_dir_all(&state).unwrap();
        let path = home.join("trace.db");
        let db = crate::db::open_db(&path).unwrap();
        db.execute_batch(
            "DROP TABLE guard_decisions; DROP TABLE guard_compactions; PRAGMA user_version=2;
            INSERT INTO sessions (id,harness) VALUES ('keep','codex')",
        )
        .unwrap();
        drop(db);
        let mut db = crate::db::open_db(&path).unwrap();
        assert_eq!(
            db.query_row("SELECT id FROM sessions", [], |r| r.get::<_, String>(0))
                .unwrap(),
            "keep"
        );
        assert_eq!(
            db.pragma_query_value(None, "user_version", |r| r.get::<_, i64>(0))
                .unwrap(),
            crate::db::SCHEMA_VERSION
        );
        assert_eq!(ingest(&mut db, &home, false).unwrap(), (0, 0));
        let row = r#"{"client":"agy","hook":"safebash","outcome":"deny","reason":"unsafe-shell","session":"abc","time":"2026-12-11T18:35:52.219084+00:00","version":1}"#;
        fs::write(
            state.join("decisions.jsonl"),
            format!("bad\n{}\n{row}\n{row}\n", "{}"),
        )
        .unwrap();
        let local = "2026-12-11T10:18:11";
        let compact = format!("{local}\t/project\tauto\t18301");
        fs::write(state.join("compactions.log"), format!("{compact}\nbad\n{compact}\n2026-12-11T18:18:11Z\t/p\tmanual\t128\tabc\n{compact}\tabc\textra\n{local}\t/p\tauto\tbad\n")).unwrap();
        assert_eq!(ingest(&mut db, &home, false).unwrap(), (1, 2));
        assert_eq!(ingest(&mut db, &home, false).unwrap(), (0, 0));
        assert_eq!(ingest(&mut db, &home, true).unwrap(), (0, 0));
        let fields: (i64, i64, Option<String>) = db
            .query_row(
                "SELECT ts_ms,pre_bytes,session_id FROM guard_compactions WHERE trigger='auto'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        assert_eq!(fields, (timestamp(local).unwrap(), 18301, None));
        assert_eq!(
            db.query_row(
                "SELECT session_id FROM guard_compactions WHERE trigger='manual'",
                [],
                |r| r.get::<_, String>(0)
            )
            .unwrap(),
            "abc"
        );
        fs::write(
            state.join("decisions.jsonl"),
            format!("{row}\n{}\n", row.replace("unsafe-shell", "other")),
        )
        .unwrap();
        assert_eq!(ingest(&mut db, &home, false).unwrap(), (1, 0));
        drop(db);
        fs::remove_dir_all(home).unwrap();
    }
}
