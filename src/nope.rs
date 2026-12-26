//! Index nope's append-only decision and compaction logs.
use std::ffi::OsString;
use std::fs::File;
use std::io::{BufRead, BufReader, ErrorKind, Read, Seek, SeekFrom};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use jiff::{civil::DateTime, tz::TimeZone, Timestamp};
use rusqlite::{params, Connection, OptionalExtension, Transaction};
use serde::Deserialize;

use crate::db::{agent_stack_dir_with_env, fnv_hex, host_env, parse_ts_ms};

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

fn head_hash(file: &mut File, limit: u64) -> std::io::Result<String> {
    file.seek(SeekFrom::Start(0))?;
    let cap = limit.min(256) as usize;
    let mut buf = vec![0u8; cap];
    let n = file.read(&mut buf)?;
    buf.truncate(n);
    Ok(fnv_hex(&buf))
}

fn parse_nope_sid(sid: &str) -> Option<(&str, &str)> {
    // Format: "<dev>:<ino>:<16-hex-head-hash>"
    let (dev_ino, hash) = sid.rsplit_once(':')?;
    dev_ino.split_once(':')?;
    (hash.len() == 16).then_some((dev_ino, hash))
}

fn same_inode(a: &str, b: &str) -> bool {
    matches!((a.split_once(':'), b.split_once(':')), (Some((_, x)), Some((_, y))) if x == y)
}

fn ingest_file(
    conn: &mut Connection,
    path: &Path,
    full: bool,
    insert: fn(&Transaction, &str) -> rusqlite::Result<usize>,
) -> Result<usize, Box<dyn std::error::Error>> {
    let mut file = match File::open(path) {
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(0),
        other => other?,
    };
    let meta = file.metadata()?;
    let mtime = i64::try_from(meta.modified()?.duration_since(UNIX_EPOCH)?.as_millis())?;
    let size = meta.len();
    let cur_ino = format!("{}:{}", meta.dev(), meta.ino());
    let path_str = path.to_string_lossy();

    let mark: Option<(String, i64, u64)> = if full {
        None
    } else {
        conn.query_row(
            "SELECT session_id, mtime_ms, size_bytes FROM files WHERE path=?1",
            [path_str.as_ref()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get::<_, i64>(2)?.max(0) as u64)),
        )
        .optional()?
    };

    if let Some((ref prev_sid, prev_mtime, prev_offset)) = mark {
        if prev_mtime == mtime
            && prev_offset == size
            && (prev_sid.is_empty()
                || parse_nope_sid(prev_sid).is_some_and(|(ino, _)| same_inode(ino, &cur_ino)))
        {
            return Ok(0);
        }
    }

    let mut start = 0u64;
    if let Some((ref prev_sid, _, prev_offset)) = mark {
        if prev_offset <= size && prev_offset > 0 {
            if let Some((prev_ino, prev_hash)) = parse_nope_sid(prev_sid) {
                if same_inode(prev_ino, &cur_ino) && head_hash(&mut file, prev_offset)? == prev_hash {
                    if prev_offset == size {
                        return Ok(0);
                    }
                    start = prev_offset;
                }
            }
        }
    }

    file.seek(SeekFrom::Start(start))?;

    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let mut added = 0;
    let mut committed = start;
    {
        let mut reader = BufReader::new((&mut file).take(size - start));
        let mut raw = Vec::new();
        loop {
            raw.clear();
            let n = reader.read_until(b'\n', &mut raw)?;
            if n == 0 {
                break;
            }
            let ended_nl = raw.ends_with(b"\n");
            if !ended_nl {
                break;
            }
            let slice = raw.strip_suffix(b"\n").unwrap_or(&raw);
            if let Ok(line) = std::str::from_utf8(slice) {
                added += insert(&tx, line.trim_end_matches('\r'))?;
            }
            committed += n as u64;
        }
    }
    let cur_head = head_hash(&mut file, committed)?;
    let stored_mtime = if committed == size { mtime } else { -1 };
    let sid_tag = format!("{cur_ino}:{cur_head}");
    if added == 0
        && mark
            .as_ref()
            .is_some_and(|(s, m, o)| s == &sid_tag && *m == stored_mtime && *o == committed)
    {
        return Ok(0);
    }
    tx.execute(
        "INSERT OR REPLACE INTO files (path,harness,session_id,mtime_ms,size_bytes,indexed_at)
        VALUES (?1,'nope',?2,?3,?4,?5)",
        params![
            path_str,
            sid_tag,
            stored_mtime,
            committed as i64,
            Timestamp::now().as_millisecond()
        ],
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

pub fn resolve_decisions_path(home: &Path) -> PathBuf {
    resolve_decisions_path_with_env(home, |k| host_env(home, k))
}

pub fn resolve_decisions_path_with_env(
    home: &Path,
    env_fn: impl Fn(&str) -> Option<OsString>,
) -> PathBuf {
    if let Some(override_path) = env_fn("TRAKA_DECISIONS_LOG").filter(|v| !v.is_empty()) {
        return PathBuf::from(override_path);
    }
    let stack_dir = agent_stack_dir_with_env(home, &env_fn);
    let stack_decisions = stack_dir.join("decisions.ndjson");
    let nope_decisions = home.join(".nope/state/decisions.jsonl");
    let legacy_decisions = home.join(".agent-guard/state/decisions.jsonl");
    for cand in [&stack_decisions, &nope_decisions, &legacy_decisions] {
        if cand.is_file() {
            return cand.clone();
        }
    }
    if stack_dir.is_dir() {
        return stack_decisions;
    }
    if home.join(".nope/state").is_dir() {
        return nope_decisions;
    }
    if home.join(".agent-guard/state").is_dir() {
        return legacy_decisions;
    }
    nope_decisions
}

pub fn resolve_compactions_path(home: &Path) -> PathBuf {
    let stack_compactions = crate::db::agent_stack_dir(home).join("compactions.log");
    if stack_compactions.is_file() {
        return stack_compactions;
    }
    state_dir(home).join("compactions.log")
}

pub fn ingest(conn: &mut Connection, home: &Path, full: bool) -> Result<(usize, usize), String> {
    let decisions = resolve_decisions_path(home);
    let mut old_os = decisions.as_os_str().to_os_string();
    old_os.push(".old");
    let decisions_old = PathBuf::from(old_os);
    let mut guards = ingest_file(conn, &decisions_old, full, decision)
        .map_err(|e| format!("nope decisions.old: {e}"))?;
    guards += ingest_file(conn, &decisions, full, decision)
        .map_err(|e| format!("nope decisions: {e}"))?;
    let compacts = ingest_file(conn, &resolve_compactions_path(home), full, compaction)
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

    #[test]
    fn agent_stack_decisions_fallback_and_incremental_append() {
        use std::io::Write;
        let home = std::env::temp_dir().join(format!("traka-nope-stack-{}", std::process::id()));
        let _ = fs::remove_dir_all(&home);
        fs::create_dir_all(&home).unwrap();

        // 1. Legacy .agent-guard fallback
        let guard_dec = home.join(".agent-guard/state/decisions.jsonl");
        fs::create_dir_all(guard_dec.parent().unwrap()).unwrap();
        fs::write(&guard_dec, b"").unwrap();
        assert_eq!(resolve_decisions_path_with_env(&home, |_| None), guard_dec);

        // 2. .nope/state/decisions.jsonl overrides .agent-guard
        let nope_dec = home.join(".nope/state/decisions.jsonl");
        fs::create_dir_all(nope_dec.parent().unwrap()).unwrap();
        fs::write(&nope_dec, b"").unwrap();
        assert_eq!(resolve_decisions_path_with_env(&home, |_| None), nope_dec);

        // 3. agent-stack/decisions.ndjson overrides .nope/state
        let stack_dec = home.join(".local/state/agent-stack/decisions.ndjson");
        fs::create_dir_all(stack_dec.parent().unwrap()).unwrap();
        let row1 = "{\"client\":\"claude\",\"hook\":\"guard\",\"outcome\":\"deny\",\"reason\":\"r1\",\"session\":\"s1\",\"time\":\"2026-12-25T10:00:00Z\"}\n";
        fs::write(&stack_dec, row1).unwrap();
        assert_eq!(resolve_decisions_path_with_env(&home, |_| None), stack_dec);

        // 4. TRAKA_DECISIONS_LOG overrides everything
        let custom = home.join("custom-decisions.ndjson");
        assert_eq!(
            resolve_decisions_path_with_env(&home, |k| match k {
                "TRAKA_DECISIONS_LOG" => Some(custom.as_os_str().to_os_string()),
                _ => None,
            }),
            custom
        );

        // 5. Incremental append tail-seek indexes only new tail lines and no-op does 0 writes
        let mut db = crate::db::open_db(&home.join("trace.db")).unwrap();
        assert_eq!(ingest(&mut db, &home, false).unwrap(), (1, 0));
        assert_eq!(ingest(&mut db, &home, false).unwrap(), (0, 0));

        let mut f = fs::OpenOptions::new().append(true).open(&stack_dec).unwrap();
        f.write_all(b"{\"client\":\"codex\",\"hook\":\"guard\",\"outcome\":\"deny\",\"reason\":\"r2\",\"session\":\"s2\",\"time\":\"2026-12-25T10:01:00Z\"}\n").unwrap();
        drop(f);
        assert_eq!(ingest(&mut db, &home, false).unwrap(), (1, 0));
        let cnt: i64 = db.query_row("SELECT COUNT(*) FROM guard_decisions", [], |r| r.get(0)).unwrap();
        assert_eq!(cnt, 2);

        drop(db);
        fs::remove_dir_all(&home).unwrap();
    }

    #[test]
    fn torn_trailing_tsv_line_without_newline_waits_until_completed() {
        use std::io::Write;
        let home = std::env::temp_dir().join(format!("traka-nope-torn-{}", std::process::id()));
        let _ = fs::remove_dir_all(&home);
        let state = home.join(".nope/state");
        fs::create_dir_all(&state).unwrap();
        let log = state.join("compactions.log");
        let mut db = crate::db::open_db(&home.join("trace.db")).unwrap();

        // 1. Single mid-write TSV line (already 4 valid columns, missing trailing \n)
        fs::write(&log, b"2026-12-11T10:18:11\t/project\tauto\t18").unwrap();
        assert_eq!(ingest(&mut db, &home, false).unwrap(), (0, 0));
        let count = |db: &Connection| -> i64 {
            db.query_row("SELECT COUNT(*) FROM guard_compactions", [], |r| r.get(0))
                .unwrap()
        };
        assert_eq!(count(&db), 0);

        // Writer completes the first line and starts a second torn line without \n
        let mut f = fs::OpenOptions::new().append(true).open(&log).unwrap();
        f.write_all(b"301\tsess1\n2026-12-11T10:19:00\t/project\tmanual\t42").unwrap();
        drop(f);

        assert_eq!(ingest(&mut db, &home, false).unwrap(), (0, 1));
        assert_eq!(count(&db), 1);
        let first: (i64, Option<String>) = db
            .query_row(
                "SELECT pre_bytes, session_id FROM guard_compactions",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(first, (18301, Some("sess1".into())));

        // Writer completes the second line
        let mut f = fs::OpenOptions::new().append(true).open(&log).unwrap();
        f.write_all(b"00\tsess2\n").unwrap();
        drop(f);

        assert_eq!(ingest(&mut db, &home, false).unwrap(), (0, 1));
        assert_eq!(ingest(&mut db, &home, false).unwrap(), (0, 0));
        assert_eq!(count(&db), 2);
        let second: (i64, Option<String>) = db
            .query_row(
                "SELECT pre_bytes, session_id FROM guard_compactions WHERE trigger='manual'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(second, (4200, Some("sess2".into())));

        drop(db);
        fs::remove_dir_all(&home).unwrap();
    }
}
