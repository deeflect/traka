//! Incremental watermarked ingester for T3 Code's local `t3-events.ndjson` bridge.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::UNIX_EPOCH;

use jiff::Timestamp;
use rusqlite::{params, Connection, OptionalExtension, Transaction, TransactionBehavior};
use serde_json::Value;

use crate::db::{
    agent_stack_dir_with_env, finalize_session, host_env, parse_ts_ms, resolve_zstd,
    upsert_session, FileMeta, SessionData, ToolRow, TurnRow,
};

pub fn resolve_events_path(home: &Path) -> PathBuf {
    resolve_events_path_with_env(home, |k| host_env(home, k))
}

pub fn resolve_events_path_with_env(
    home: &Path,
    env_fn: impl Fn(&str) -> Option<OsString>,
) -> PathBuf {
    if let Some(override_path) = env_fn("T3CODE_LOCAL_TELEMETRY_LOG").filter(|v| !v.is_empty()) {
        return PathBuf::from(override_path);
    }
    let stack_dir = agent_stack_dir_with_env(home, &env_fn);
    let stack_events = stack_dir.join("events.ndjson");
    let traka_events = home.join(".local/share/traka/t3-events.ndjson");
    let legacy_events = home.join(".local/share/harness-trace/t3-events.ndjson");
    for cand in [&stack_events, &traka_events, &legacy_events] {
        if cand.is_file() || cand.parent().is_some_and(|p| p.join("archive").is_dir()) {
            return cand.clone();
        }
    }
    if stack_dir.is_dir() {
        return stack_events;
    }
    traka_events
}

pub fn normalize_harness(driver: &str) -> String {
    match driver.trim() {
        "claudeAgent" | "claude" => "claude".into(),
        "antigravity" | "agy" => "agy".into(),
        "codex" => "codex".into(),
        "grok" => "grok".into(),
        "opencode" => "opencode".into(),
        other => other.to_ascii_lowercase(),
    }
}

const DELEGATION: &str = "mcp.delegated_task.finished";

fn delegate_fields(props: &Value) -> (Option<String>, Option<&str>, Option<i64>) {
    let harness = props["targetProvider"].as_str().map(normalize_harness);
    let model = props["targetModel"].as_str();
    let millis = props["durationSeconds"].as_u64()
        .and_then(|s| i64::try_from(s).ok()?.checked_mul(1000));
    (harness, model, millis)
}

pub fn backfill_delegates(tx: &Transaction) -> rusqlite::Result<()> {
    let mut rows = tx.prepare("SELECT id,payload_json FROM t3_events WHERE event=?1 AND payload_json IS NOT NULL")?;
    let mut update = tx.prepare("UPDATE t3_events SET harness=coalesce(?1,harness),
        model=coalesce(?2,model),duration_ms=coalesce(?3,duration_ms) WHERE id=?4")?;
    let mut rows = rows.query([DELEGATION])?;
    while let Some(row) = rows.next()? {
        if let Ok(props) = serde_json::from_str::<Value>(&row.get::<_,String>(1)?) {
            let (driver, model, duration) = delegate_fields(&props);
            update.execute(params![driver, model, duration, row.get::<_,i64>(0)?])?;
        }
    }
    Ok(())
}

fn normalize_quota_provider(driver: &str) -> String {
    match driver.trim() {
        "claudeAgent" | "claude" => "claude".into(),
        "antigravity" | "agy" => "antigravity".into(),
        other => other.to_ascii_lowercase(),
    }
}

fn normalize_window_label(provider: &str, id: Option<&str>, label: Option<&str>) -> Option<String> {
    let raw_id = id.map(str::trim).unwrap_or("");
    let raw_lbl = label.map(str::trim).unwrap_or("");
    let combined = format!("{raw_id} {raw_lbl}").to_ascii_lowercase();
    if provider == "claude" {
        if raw_id == "five_hour" {
            return Some("5h".into());
        }
        if raw_id == "seven_day" {
            return Some("7d".into());
        }
        if raw_id.starts_with("seven_day_") && !raw_lbl.is_empty() {
            let scope = raw_lbl
                .strip_prefix("Weekly · ")
                .or_else(|| raw_lbl.strip_prefix("Weekly·"))
                .unwrap_or(raw_lbl)
                .trim();
            if !scope.is_empty() {
                return Some(format!("{scope} 7d"));
            }
        }
    } else if provider == "codex" {
        if combined.contains("5h") || combined.contains("five_hour") || combined.contains("5-hour") || combined.contains("session") {
            return Some("5h".into());
        }
        if combined.contains("7d") || combined.contains("weekly") {
            return Some("7d".into());
        }
    } else if provider == "antigravity" {
        let is_5h = combined.contains("5h") || combined.contains("5-hour");
        let is_7d = combined.contains("7d") || combined.contains("weekly");
        if combined.contains("3p") || combined.contains("claude") || combined.contains("gpt") {
            if is_5h {
                return Some("Claude+GPT 5h".into());
            }
            if is_7d {
                return Some("Claude+GPT 7d".into());
            }
        } else if combined.contains("gemini") {
            if is_5h {
                return Some("Gemini 5h".into());
            }
            if is_7d {
                return Some("Gemini 7d".into());
            }
        }
    }
    if !raw_lbl.is_empty() {
        Some(raw_lbl.to_owned())
    } else if !raw_id.is_empty() {
        Some(raw_id.to_owned())
    } else {
        None
    }
}

/// Harnesses whose native transcripts traka already parses directly into `sessions`/`turns`.
fn has_native_session_parser(harness: &str) -> bool {
    matches!(harness, "claude" | "codex" | "agy")
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct T3IngestStats {
    pub events: usize,
    pub quota: usize,
    pub sessions: usize,
    pub skipped: usize,
}

const ROTATE_BYTES: u64 = 50 * 1024 * 1024;
const MAX_T3_LINE_BYTES: usize = 16 * 1024 * 1024;
type ResultBox<T> = Result<T, Box<dyn std::error::Error>>;

#[derive(Debug, PartialEq, Eq)]
enum BoundedLine {
    Eof,
    Complete(u64),
    IncompleteEof(u64),
    Oversized { total_bytes: u64, has_newline: bool },
}

fn read_bounded_line(reader: &mut impl BufRead, buf: &mut Vec<u8>, max_bytes: usize) -> io::Result<BoundedLine> {
    buf.clear();
    let (mut total_bytes, mut oversized) = (0u64, false);
    loop {
        let chunk = match reader.fill_buf() {
            Ok(c) => c,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if chunk.is_empty() {
            return Ok(if total_bytes == 0 {
                BoundedLine::Eof
            } else if oversized {
                BoundedLine::Oversized { total_bytes, has_newline: false }
            } else {
                BoundedLine::IncompleteEof(total_bytes)
            });
        }
        let (content_len, take_len, has_nl) = match memchr::memchr(b'\n', chunk) {
            Some(i) => (i, i + 1, true),
            None => (chunk.len(), chunk.len(), false),
        };
        total_bytes += take_len as u64;
        if !oversized {
            if buf.len() + content_len <= max_bytes {
                buf.extend_from_slice(&chunk[..take_len]);
            } else {
                oversized = true;
                buf.clear();
            }
        }
        reader.consume(take_len);
        if has_nl {
            return Ok(if oversized {
                BoundedLine::Oversized { total_bytes, has_newline: true }
            } else {
                BoundedLine::Complete(total_bytes)
            });
        }
    }
}

struct SourceMeta<'a> { path: &'a Path, id: &'a str, mtime_ms: i64 }

pub fn ingest(conn: &mut Connection, home: &Path, full: bool) -> Result<T3IngestStats, String> {
    let path = resolve_events_path(home);
    let rotate = conn.path().map(Path::new) == Some(crate::db::default_db_path(home).as_path());
    ingest_path(conn, &path, full, rotate.then_some(ROTATE_BYTES)).map_err(|e| e.to_string())
}

fn watermark(tx: &Connection, path: &Path) -> rusqlite::Result<Option<(String, i64, u64)>> {
    tx.query_row("SELECT session_id, mtime_ms, size_bytes FROM files WHERE path=?1",
        [path.to_string_lossy()], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).optional()
}

fn identity(meta: &fs::Metadata) -> String {
    format!("{}:{}", meta.dev(), meta.ino())
}

// APFS can renumber devices on reboot. Keep the dev:ino format for existing
// watermarks and archive names, but match the inode within this log directory.
fn same_inode(a: &str, b: &str) -> bool {
    matches!((a.split_once(':'), b.split_once(':')), (Some((_, x)), Some((_, y))) if x == y)
}

// Keys are raw, private archive paths. A .zst and its raw input may coexist after a crash.
fn chunks(dir: &Path) -> io::Result<BTreeMap<PathBuf, String>> {
    let mut chunks = BTreeMap::new();
    let entries = match fs::read_dir(dir) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(chunks),
        other => other?,
    };
    for entry in entries {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        let raw = name.strip_suffix(".zst").unwrap_or(name);
        let Some(id) = raw.strip_prefix("t3-events-").and_then(|s| s.strip_suffix(".ndjson"))
            .and_then(|s| s.split_once('-')).and_then(|(_, s)| s.split_once('_')) else { continue };
        if !entry.file_type()?.is_file() || id.0.parse::<u64>().is_err() || id.1.parse::<u64>().is_err() {
            continue;
        }
        chunks.insert(dir.join(raw), format!("{}:{}", id.0, id.1));
    }
    Ok(chunks)
}

/// Delete up to `limit` T3 events older than 90 days, the `live_events` retention, in one short statement.
/// Turn and tool traces are never pruned: reopening a thread rebuilds its turns, tokens and cost from all of them.
pub fn prune(conn: &Connection, now_ms: i64, limit: u32) -> rusqlite::Result<usize> {
    let cutoff = now_ms - 90 * 86_400_000;
    let has_expired: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM t3_events WHERE ts_ms < ?1
           AND event NOT IN ('provider.turn.trace', 'provider.tool.trace') LIMIT 1)",
        [cutoff],
        |r| r.get(0),
    )?;
    if !has_expired {
        return Ok(0);
    }
    conn.execute(
        "DELETE FROM t3_events WHERE id IN (
             SELECT id FROM t3_events WHERE ts_ms < ?1
               AND event NOT IN ('provider.turn.trace', 'provider.tool.trace')
             LIMIT ?2)",
        params![cutoff, limit],
    )
}

fn needs_ingest_work(
    conn: &Connection,
    live: &Path,
    chunks: &BTreeMap<PathBuf, String>,
) -> ResultBox<bool> {
    if live.ends_with(".local/share/traka/t3-events.ndjson") {
        let has_legacy: bool = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM files WHERE harness='t3' AND path LIKE '%/harness-trace/%')",
            [],
            |r| r.get(0),
        )?;
        if has_legacy {
            return Ok(true);
        }
    }
    let live_mark = watermark(conn, live)?;
    if live.try_exists()? {
        let meta = fs::metadata(live)?;
        let id = identity(&meta);
        let up_to_date = live_mark
            .as_ref()
            .is_some_and(|(prev, _, offset)| same_inode(prev, &id) && *offset == meta.len());
        if !up_to_date {
            return Ok(true);
        }
    }
    for (raw, id) in chunks {
        if live_mark.as_ref().is_some_and(|m| same_inode(&m.0, id)) {
            return Ok(true);
        }
        if raw.try_exists()? {
            return Ok(true);
        }
        if watermark(conn, raw)?.is_none_or(|m| m.1 != -1) {
            return Ok(true);
        }
    }
    Ok(false)
}

fn ingest_path(conn: &mut Connection, live: &Path, full: bool, limit: Option<u64>) -> ResultBox<T3IngestStats> {
    ingest_path_with_max_line(conn, live, full, limit, MAX_T3_LINE_BYTES)
}

fn ingest_path_with_max_line(
    conn: &mut Connection,
    live: &Path,
    full: bool,
    limit: Option<u64>,
    max_line_bytes: usize,
) -> ResultBox<T3IngestStats> {
    let parent = live.parent().ok_or("missing T3 log directory")?;
    let lock = match File::open(parent) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(T3IngestStats::default()),
        other => other?,
    };
    // sync, sync --full and the OTLP collector share the filesystem handoff.
    lock.lock()?;
    let dir = parent.join("archive");
    let mut stats = T3IngestStats::default();
    for pass in 0..2 {
        let chunks = chunks(&dir)?;
        if chunks.is_empty() && !live.try_exists()? { break; }
        if !full && pass == 0 && !needs_ingest_work(conn, live, &chunks)? {
            break;
        }
        let (active, pass_stats) = crate::db::retry_sqlite_busy(|| -> ResultBox<(Option<(String, u64)>, T3IngestStats)> {
            let mut local_stats = T3IngestStats::default();
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            if full && pass == 0 {
                tx.execute("DELETE FROM t3_events", [])?;
                tx.execute("DELETE FROM live_events WHERE event='t3-tool'", [])?;
                tx.execute("DELETE FROM files WHERE harness='t3'", [])?;
            } else if pass == 0 && live.ends_with(".local/share/traka/t3-events.ndjson") {
                // A same-volume directory rename preserves file identities and offsets, but changes watermark keys.
                let legacy = parent.with_file_name("harness-trace");
                let mut adopt = tx.prepare_cached("UPDATE OR IGNORE files SET path=?1 WHERE path=?2 AND harness='t3'")?;
                for path in std::iter::once(live).chain(chunks.keys().map(PathBuf::as_path)) {
                    let old = legacy.join(path.strip_prefix(parent)?);
                    adopt.execute(params![path.to_string_lossy(), old.to_string_lossy()])?;
                }
            }
            let live_mark = watermark(&tx, live)?;
            for (raw, id) in &chunks {
                // Adopt the committed live offset after rename, including on another or rebuilt DB.
                if live_mark.as_ref().is_some_and(|m| same_inode(&m.0, id)) {
                    tx.execute("UPDATE OR IGNORE files SET path=?1 WHERE path=?2",
                        params![raw.to_string_lossy(), live.to_string_lossy()])?;
                }
                if raw.try_exists()? {
                    index_raw(&tx, raw, &mut local_stats, max_line_bytes)?;
                } else {
                    index_compressed(&tx, raw, id, &mut local_stats, max_line_bytes)?;
                }
            }
            let active = index_raw(&tx, live, &mut local_stats, max_line_bytes)?;
            tx.commit()?;
            Ok((active, local_stats))
        })?;
        stats.events += pass_stats.events;
        stats.quota += pass_stats.quota;
        stats.sessions += pass_stats.sessions;
        stats.skipped += pass_stats.skipped;

        let Some(limit) = limit else { break };
        for raw in chunks.keys() {
            if raw.try_exists()? {
                seal(conn, raw)?;
            }
        }
        let Some((id, offset)) = active else { break };
        if pass > 0 || offset <= limit { break; }
        let meta = fs::metadata(live)?;
        if meta.len() != offset || identity(&meta) != id { break; }
        fs::create_dir_all(&dir)?;
        let raw = dir.join(format!("t3-events-{}-{}.ndjson", Timestamp::now().as_nanosecond(), id.replace(':', "_")));
        if raw.try_exists()? || raw.with_extension("ndjson.zst").try_exists()? {
            return Err("T3 archive name already exists".into());
        }
        fs::rename(live, &raw)?;
        File::open(&dir)?.sync_all()?;
        // appendFile may already have created the replacement.
        OpenOptions::new().append(true).create(true).mode(0o600).open(live)?;
        lock.sync_all()?;
    }
    Ok(stats)
}

fn index_raw(
    tx: &Transaction,
    path: &Path,
    stats: &mut T3IngestStats,
    max_line_bytes: usize,
) -> ResultBox<Option<(String, u64)>> {
    let mut file = match File::open(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        other => other?,
    };
    let meta = file.metadata()?;
    let id = identity(&meta);
    let mark = watermark(tx, path)?;
    let start = mark.filter(|(prev, _, offset)| same_inode(prev, &id) && *offset <= meta.len()).map(|m| m.2);
    if start == Some(meta.len()) { return Ok(Some((id, meta.len()))); }
    let start = start.unwrap_or(0);
    file.seek(SeekFrom::Start(start))?;
    let mtime = meta.modified()?.duration_since(UNIX_EPOCH)?.as_millis() as i64;
    let src = SourceMeta { path, id: &id, mtime_ms: mtime };
    let end = index_reader(tx, &src, BufReader::new(file), start, stats, max_line_bytes)?;
    Ok(Some((id, end)))
}

fn index_compressed(
    tx: &Transaction,
    raw: &Path,
    id: &str,
    stats: &mut T3IngestStats,
    max_line_bytes: usize,
) -> ResultBox<()> {
    let mark = watermark(tx, raw)?;
    if mark.as_ref().is_some_and(|m| m.1 == -1) { return Ok(()); }
    let offset = mark.map_or(0, |m| m.2);
    let zstd = resolve_zstd();
    let mut child = Command::new(&zstd).args(["-qdc"]).arg(raw.with_extension("ndjson.zst"))
        .stdout(Stdio::piped()).spawn()?;
    let mut stream = child.stdout.take().ok_or("missing zstd output")?;
    let indexed = (|| -> ResultBox<()> {
        if io::copy(&mut (&mut stream).take(offset), &mut io::sink())? != offset {
            return Err("archived T3 log shorter than its watermark".into());
        }
        let src = SourceMeta { path: raw, id, mtime_ms: -1 };
        index_reader(tx, &src, BufReader::new(&mut stream), offset, stats, max_line_bytes)?;
        Ok(())
    })();
    drop(stream);
    let status = child.wait()?;
    indexed?;
    if !status.success() { return Err("T3 archive decompression failed".into()); }
    Ok(())
}

fn seal(conn: &Connection, raw: &Path) -> ResultBox<()> {
    // Only pre-rename appendFile handles can still write to this retired inode.
    if crate::compress::is_open(raw)? { return Ok(()); }
    let meta = fs::metadata(raw)?;
    if !watermark(conn, raw)?.is_some_and(|(id, _, n)| same_inode(&id, &identity(&meta)) && n == meta.len()) {
        return Ok(());
    }
    let tmp = raw.with_extension("zst.tmp");
    let output = OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&tmp)?;
    let zstd = resolve_zstd();
    let status = Command::new(&zstd).args(["-qc", "--check"]).arg(raw).stdout(output.try_clone()?).status()?;
    if !status.success() || !Command::new(&zstd).arg("-qt").arg(&tmp).status()?.success() {
        return Err("T3 archive verification failed; raw chunk retained".into());
    }
    output.sync_all()?;
    fs::rename(tmp, raw.with_extension("ndjson.zst"))?;
    let dir = File::open(raw.parent().ok_or("missing archive directory")?)?;
    dir.sync_all()?;
    conn.execute("UPDATE files SET mtime_ms=-1 WHERE path=?1", [raw.to_string_lossy()])?;
    fs::remove_file(raw)?;
    dir.sync_all()?;
    Ok(())
}

fn index_reader(
    tx: &Transaction,
    src: &SourceMeta<'_>,
    mut reader: impl BufRead,
    mut offset: u64,
    stats: &mut T3IngestStats,
    max_line_bytes: usize,
) -> ResultBox<u64> {
    let SourceMeta { path, id, mtime_ms } = *src;
    let indexed_at = Timestamp::now().as_millisecond();
    let mut touched_sessions: BTreeSet<(String, String)> = BTreeSet::new();

    {
        let mut insert_event = tx
            .prepare_cached(
                "INSERT INTO t3_events (
                    ts_ms, event, harness, session_id, turn_id, item_id, status, model,
                    duration_ms, input_tok, cache_read_tok, output_tok, payload_json
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
            )
            .map_err(|e| e.to_string())?;
        let mut insert_quota = tx
            .prepare_cached(
                "INSERT OR IGNORE INTO quota_samples (ts_ms, provider, window_label, pct_left)
                 VALUES (?1, ?2, ?3, ?4)",
            )
            .map_err(|e| e.to_string())?;
        let mut insert_live = tx
            .prepare_cached(
                "INSERT INTO live_events (ts_ms, harness, session_id, event, tool_name, duration_ms, wait_ms, is_error)
                 VALUES (?1, ?2, ?3, 't3-tool', ?4, ?5, NULL, ?6)",
            )
            .map_err(|e| e.to_string())?;

        let mut line = Vec::new();
        loop {
            let line_bytes = match read_bounded_line(&mut reader, &mut line, max_line_bytes)? {
                BoundedLine::Eof => break,
                BoundedLine::IncompleteEof(_)
                | BoundedLine::Oversized { has_newline: false, .. } => {
                    if mtime_ms == -1 {
                        return Err("incomplete line in sealed T3 archive".into());
                    }
                    break;
                }
                BoundedLine::Oversized { total_bytes, has_newline: true } => {
                    let at = offset;
                    offset += total_bytes;
                    eprintln!(
                        "traka: skipped oversized T3 event ({total_bytes} bytes > {max_line_bytes}) at {} byte {at}",
                        path.display()
                    );
                    stats.skipped += 1;
                    continue;
                }
                BoundedLine::Complete(total_bytes) => total_bytes,
            };
            let at = offset;
            offset += line_bytes;
            if line.trim_ascii().is_empty() { continue; }
            // A torn or foreign line must not hold back every committed line after it.
            let v: Value = match serde_json::from_slice(&line) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("traka: skipped invalid T3 event at {} byte {at}: {e}", path.display());
                    stats.skipped += 1;
                    continue;
                }
            };
            let Some(event) = v.get("event").and_then(Value::as_str) else {
                eprintln!("traka: skipped T3 event without a name at {} byte {at}", path.display());
                stats.skipped += 1;
                continue;
            };
            let ts_ms = v.get("ts").and_then(Value::as_str).and_then(parse_ts_ms).unwrap_or(indexed_at);
            let props = v.get("properties").and_then(Value::as_object);
            let raw_driver = props
                .and_then(|p| p.get("driver").or_else(|| p.get("provider")))
                .and_then(Value::as_str);
            let harness = raw_driver.map(normalize_harness);
            let session_id = props
                .and_then(|p| p.get("providerThreadId").or_else(|| p.get("threadId")))
                .and_then(Value::as_str)
                .map(ToOwned::to_owned);
            let turn_id = props
                .and_then(|p| p.get("providerTurnId"))
                .and_then(Value::as_str)
                .map(ToOwned::to_owned);
            let item_id = props
                .and_then(|p| p.get("itemId"))
                .and_then(Value::as_str)
                .map(ToOwned::to_owned);
            let status = props
                .and_then(|p| p.get("status").or_else(|| p.get("terminalStatus")))
                .and_then(Value::as_str)
                .map(ToOwned::to_owned);
            let model = props
                .and_then(|p| p.get("model"))
                .and_then(Value::as_str)
                .map(ToOwned::to_owned);

            let (duration_ms, input_tok, cache_read_tok, output_tok) = match event {
                "provider.turn.trace" => {
                    let dur = compute_turn_duration_ms(props);
                    let tok = extract_turn_tokens(props);
                    (
                        dur,
                        tok.input.map(|n| n as i64),
                        tok.cache_read.map(|n| n as i64),
                        tok.output.map(|n| n as i64),
                    )
                }
                "provider.tool.trace" => {
                    let dur = props.and_then(|p| p.get("durationMs")).and_then(Value::as_i64);
                    (dur, None, None, None)
                }
                _ => {
                    let dur = props.and_then(|p| p.get("durationMs")).and_then(Value::as_i64);
                    let inp = props.and_then(|p| p.get("inputTokens")).and_then(Value::as_i64);
                    let cr = props.and_then(|p| p.get("cachedInputTokens")).and_then(Value::as_i64);
                    let out = props.and_then(|p| p.get("outputTokens")).and_then(Value::as_i64);
                    (dur, inp, cr, out)
                }
            };

            let (harness, model, duration_ms) = if event == DELEGATION {
                let (target, target_model, duration) = delegate_fields(&v["properties"]);
                (target.or(harness), target_model.map(str::to_owned).or(model), duration.or(duration_ms))
            } else {
                (harness, model, duration_ms)
            };
            let payload_json = props.map(|p| Value::Object(p.clone()).to_string());
            insert_event
                .execute(params![
                    ts_ms,
                    event,
                    harness,
                    session_id,
                    turn_id,
                    item_id,
                    status,
                    model,
                    duration_ms,
                    input_tok,
                    cache_read_tok,
                    output_tok,
                    payload_json,
                ])
                .map_err(|e| e.to_string())?;
            stats.events += 1;

            match event {
                "provider.usage_limits.trace" => {
                    if let (Some(drv), Some(p)) = (raw_driver, props) {
                        let provider = normalize_quota_provider(drv);
                        let checked_ms = p
                            .get("checkedAt")
                            .and_then(Value::as_str)
                            .and_then(parse_ts_ms)
                            .unwrap_or(ts_ms);
                        for w in p.get("windows").and_then(Value::as_array).into_iter().flatten() {
                            let id = w.get("id").and_then(Value::as_str);
                            let label = w.get("label").and_then(Value::as_str);
                            let Some(win_label) = normalize_window_label(&provider, id, label) else {
                                continue;
                            };
                            let left = w
                                .get("leftPercent")
                                .and_then(Value::as_f64)
                                .or_else(|| {
                                    w.get("usedPercent")
                                        .and_then(Value::as_f64)
                                        .map(|u| (100.0 - u).clamp(0.0, 100.0))
                                });
                            let Some(pct_left) = left else { continue };
                            stats.quota += insert_quota
                                .execute(params![checked_ms, provider, win_label, pct_left])
                                .map_err(|e| e.to_string())?;
                        }
                    }
                }
                "provider.tool.trace" => {
                    if let (Some(h), Some(p)) = (harness.as_deref(), props) {
                        if !has_native_session_parser(h) {
                            let tool_name = p
                                .get("toolName")
                                .and_then(Value::as_str)
                                .or_else(|| p.get("toolType").and_then(Value::as_str));
                            let tool_ts = p
                                .get("completedAt")
                                .and_then(Value::as_str)
                                .and_then(parse_ts_ms)
                                .or_else(|| p.get("startedAt").and_then(Value::as_str).and_then(parse_ts_ms))
                                .unwrap_or(ts_ms);
                            let is_err = p.get("isError").and_then(Value::as_bool).unwrap_or(false);
                            insert_live
                                .execute(params![
                                    tool_ts,
                                    h,
                                    session_id.as_deref(),
                                    tool_name,
                                    duration_ms,
                                    i64::from(is_err),
                                ])
                                .map_err(|e| e.to_string())?;
                            if let Some(sid) = session_id.as_deref() {
                                touched_sessions.insert((h.to_owned(), sid.to_owned()));
                            }
                        }
                    }
                }
                "provider.turn.trace" => {
                    if let (Some(h), Some(sid)) = (harness.as_deref(), session_id.as_deref()) {
                        if !has_native_session_parser(h) {
                            touched_sessions.insert((h.to_owned(), sid.to_owned()));
                        }
                    }
                }
                _ => {}
            }
        }
    }

    for (harness, raw_sid) in &touched_sessions {
        if rebuild_t3_session(tx, harness, raw_sid, indexed_at)? {
            stats.sessions += 1;
        }
    }

    tx.execute(
        "INSERT OR REPLACE INTO files (path, harness, session_id, mtime_ms, size_bytes, indexed_at)
         VALUES (?1, 't3', ?2, ?3, ?4, ?5)",
        params![path.to_string_lossy(), id, mtime_ms, offset, indexed_at],
    )
    .map_err(|e| e.to_string())?;

    Ok(offset)
}

fn compute_turn_duration_ms(props: Option<&serde_json::Map<String, Value>>) -> Option<i64> {
    let p = props?;
    let start = p.get("startedAt").and_then(Value::as_str).and_then(parse_ts_ms)?;
    let end = p.get("completedAt").and_then(Value::as_str).and_then(parse_ts_ms)?;
    Some((end - start).max(0))
}

#[derive(Default)]
struct TurnTokens {
    input: Option<u64>,
    cache_read: Option<u64>,
    cache_write: Option<u64>,
    output: Option<u64>,
    reasoning: Option<u64>,
}

fn extract_turn_tokens(props: Option<&serde_json::Map<String, Value>>) -> TurnTokens {
    let Some(p) = props else {
        return TurnTokens::default();
    };
    let turn_usage = p.get("turnTokenUsage").and_then(Value::as_object);
    let live_usage = p.get("tokenUsage").and_then(Value::as_object);
    let pick = |turn_key: &str, live_key: &str| {
        turn_usage
            .and_then(|u| u.get(turn_key))
            .and_then(Value::as_u64)
            .or_else(|| live_usage.and_then(|u| u.get(live_key)).and_then(Value::as_u64))
    };
    TurnTokens {
        input: pick("inputTokens", "inputTokens"),
        cache_read: pick("cachedInputTokens", "cachedInputTokens"),
        cache_write: pick("cacheCreationTokens", "cacheCreationTokens"),
        output: pick("outputTokens", "outputTokens"),
        reasoning: pick("reasoningTokens", "reasoningOutputTokens"),
    }
}

/// Rebuilds `sessions`, `turns`, and `tool_calls` for one T3-only harness session from `t3_events`.
fn rebuild_t3_session(
    tx: &Transaction,
    harness: &str,
    raw_sid: &str,
    indexed_at: i64,
) -> Result<bool, String> {
    let mut session = SessionData {
        id: format!("t3:{harness}:{raw_sid}"),
        harness: harness.to_owned(),
        ..Default::default()
    };

    let mut turn_seq_by_id: Vec<(String, usize)> = Vec::new();
    {
        let mut st = tx
            .prepare_cached(
                "SELECT ts_ms, event, turn_id, model, duration_ms, payload_json
                 FROM t3_events
                 WHERE harness = ?1 AND session_id = ?2
                   AND event IN ('provider.turn.trace', 'provider.tool.trace')
                 ORDER BY ts_ms ASC, id ASC",
            )
            .map_err(|e| e.to_string())?;
        let rows = st
            .query_map(params![harness, raw_sid], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, Option<String>>(2)?,
                    r.get::<_, Option<String>>(3)?,
                    r.get::<_, Option<i64>>(4)?,
                    r.get::<_, Option<String>>(5)?,
                ))
            })
            .map_err(|e| e.to_string())?;

        let mut pending_tools: Vec<(Option<String>, ToolRow)> = Vec::new();
        for row in rows.flatten() {
            let (ts_ms, event, turn_id, model, duration_ms, payload_json) = row;
            let parsed = payload_json
                .as_deref()
                .and_then(|raw| serde_json::from_str::<Value>(raw).ok());
            let props = parsed.as_ref().and_then(Value::as_object);
            if event == "provider.turn.trace" {
                let tok = extract_turn_tokens(props);
                let cache_read_tok = tok.cache_read.unwrap_or(0);
                let cache_write_5m_tok = tok.cache_write.unwrap_or(0);
                let input_tok = tok
                    .input
                    .unwrap_or(0)
                    .saturating_sub(cache_read_tok)
                    .saturating_sub(cache_write_5m_tok);
                let turn_ts = props
                    .and_then(|p| p.get("startedAt").or_else(|| p.get("completedAt")))
                    .and_then(Value::as_str)
                    .and_then(parse_ts_ms)
                    .unwrap_or(ts_ms);
                let context_window = props
                    .and_then(|p| p.get("tokenUsage"))
                    .and_then(Value::as_object)
                    .and_then(|u| u.get("maxTokens"))
                    .and_then(Value::as_u64);
                let stop_reason = props
                    .and_then(|p| p.get("status"))
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned);
                let seq = session.turns.len();
                if let Some(tid) = turn_id {
                    turn_seq_by_id.push((tid, seq));
                }
                session.turns.push(TurnRow {
                    seq,
                    ts_ms: turn_ts,
                    model,
                    input_tok,
                    cache_read_tok,
                    cache_write_5m_tok,
                    output_tok: tok.output.unwrap_or(0),
                    thinking_tok: tok.reasoning.unwrap_or(0),
                    context_window,
                    duration_ms,
                    stop_reason,
                    ..Default::default()
                });
            } else if event == "provider.tool.trace" {
                let tool_name = props
                    .and_then(|p| p.get("toolName").or_else(|| p.get("toolType")))
                    .and_then(Value::as_str)
                    .unwrap_or("tool")
                    .to_owned();
                let tool_ts = props
                    .and_then(|p| p.get("startedAt").or_else(|| p.get("completedAt")))
                    .and_then(Value::as_str)
                    .and_then(parse_ts_ms)
                    .unwrap_or(ts_ms);
                let arg_bytes = props
                    .and_then(|p| p.get("argBytes"))
                    .and_then(Value::as_u64)
                    .unwrap_or(0) as usize;
                let result_bytes = props
                    .and_then(|p| p.get("resultBytes"))
                    .and_then(Value::as_u64)
                    .unwrap_or(0) as usize;
                let is_error = props
                    .and_then(|p| p.get("isError"))
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                pending_tools.push((
                    turn_id,
                    ToolRow {
                        turn_seq: 0,
                        ts_ms: tool_ts,
                        tool_name,
                        arg_bytes,
                        result_bytes,
                        duration_ms,
                        is_error,
                        ..Default::default()
                    },
                ));
            }
        }
        for (tid, mut tool) in pending_tools {
            if let Some(seq) = tid
                .as_deref()
                .and_then(|id| turn_seq_by_id.iter().find(|(k, _)| k == id).map(|(_, s)| *s))
            {
                tool.turn_seq = seq;
            }
            session.tools.push(tool);
        }
    }

    if session.turns.is_empty() && session.tools.is_empty() {
        return Ok(false);
    }

    finalize_session(&mut session);
    let meta = FileMeta {
        path: format!("t3-session://{harness}/{raw_sid}"),
        harness: harness.to_owned(),
        session_id: session.id.clone(),
        mtime_ms: session.ended_ms.unwrap_or(indexed_at),
        size_bytes: session.turns.len() as u64,
    };
    upsert_session(tx, &meta, &session, indexed_at, None).map_err(|e| e.to_string())?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use super::*;
    use crate::db::open_db;

    #[test]
    fn delegation_target_and_seconds_survive_ingest_and_backfill() {
        let dir = std::env::temp_dir().join(format!("traka-target-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("trace.db");
        let log = dir.join("events");
        let mut db = open_db(&path).unwrap();
        fs::write(&log, concat!(r#"{"event":"mcp.delegated_task.finished","properties":{"callerProvider":"codex","targetProvider":"claudeAgent","targetModel":"test","durationSeconds":12}}"#, "\n")).unwrap();
        ingest_path(&mut db, &log, false, None).unwrap();
        let check = |db: &Connection| assert_eq!(db.query_row("SELECT count(*) FROM t3_events WHERE harness='claude'
            AND model='test' AND duration_ms=12000 AND json_extract(payload_json,'$.callerProvider')='codex'",
            [], |r| r.get::<_, i64>(0)).unwrap(), 1);
        check(&db);
        db.execute_batch("UPDATE t3_events SET harness=NULL,model=NULL,duration_ms=NULL; PRAGMA user_version=3").unwrap();
        drop(db);
        check(&open_db(&path).unwrap());
        check(&open_db(&path).unwrap());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn prune_drops_old_events_in_bounded_batches_and_keeps_every_trace() {
        let dir = std::env::temp_dir().join(format!("traka-prune-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let db = open_db(&dir.join("trace.db")).unwrap();
        let day = 86_400_000i64;
        let now = 1_000 * day;
        let add = |ts: i64, event: &str, sid: Option<&str>| db.execute(
            "INSERT INTO t3_events(ts_ms,event,harness,session_id) VALUES (?1,?2,'grok',?3)",
            params![ts, event, sid]).unwrap();
        for _ in 0..3 { add(now - 100 * day, "mcp.delegated_task.finished", None); }
        add(now - 31 * day, "mcp.delegated_task.finished", None);
        // Old traces stay whether or not the session is still active: a later rebuild needs them.
        add(now - 100 * day, "provider.turn.trace", Some("live"));
        add(now - day, "provider.turn.trace", Some("live"));
        add(now - 100 * day, "provider.turn.trace", Some("gone"));
        let count = || db.query_row("SELECT count(*) FROM t3_events", [], |r| r.get::<_, i64>(0)).unwrap();

        assert_eq!(prune(&db, now, 2).unwrap(), 2);
        assert_eq!(prune(&db, now, 2).unwrap(), 1);
        assert_eq!(prune(&db, now, 2).unwrap(), 0);
        assert_eq!(count(), 4);
        assert_eq!(db.query_row("SELECT count(*) FROM t3_events WHERE ts_ms < ?1", [now - 90 * day],
            |r| r.get::<_, i64>(0)).unwrap(), 2, "old traces of live and idle sessions both survive");
        drop(db);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn reviving_a_thread_after_the_prune_window_keeps_its_old_turns_and_tokens() {
        let dir = std::env::temp_dir().join(format!("traka-revive-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let log = dir.join("t3-events.ndjson");
        let mut db = open_db(&dir.join("trace.db")).unwrap();
        let turn = |ts: &str, id: &str, input: u64| serde_json::json!({
            "ts": ts, "event": "provider.turn.trace",
            "properties": { "driver": "grok", "providerThreadId": "thread-old", "providerTurnId": id, "status": "completed",
                "model": "grok-4.7", "startedAt": ts, "completedAt": ts, "turnTokenUsage": { "inputTokens": input, "outputTokens": 10 } }
        }).to_string() + "\n";
        let totals = |db: &Connection| db.query_row(
            "SELECT count(*), sum(input_tok) FROM turns WHERE session_id = 't3:grok:thread-old'", [],
            |r| Ok((r.get::<_, i64>(0)?, r.get::<_, Option<i64>>(1)?))).unwrap();

        fs::write(&log, turn("2026-11-30T18:00:00.000Z", "turn-1", 5_000)).unwrap();
        ingest_path(&mut db, &log, false, None).unwrap();
        assert_eq!(totals(&db), (1, Some(5_000)));

        // 100 idle days later the prune runs, then the thread is reopened.
        let later = "2027-03-10T00:00:00Z".parse::<Timestamp>().unwrap().as_millisecond();
        while prune(&db, later, 5_000).unwrap() > 0 {}
        let mut f = OpenOptions::new().append(true).open(&log).unwrap();
        std::io::Write::write_all(&mut f, turn("2027-03-10T00:00:00.000Z", "turn-2", 7_000).as_bytes()).unwrap();
        ingest_path(&mut db, &log, false, None).unwrap();
        assert_eq!(totals(&db), (2, Some(12_000)), "the old turn and its tokens must survive the rebuild");
        drop(db);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn moved_data_directory_keeps_live_and_archived_watermarks() {
        let home = std::env::temp_dir().join(format!("traka-cutover-{}", std::process::id()));
        let legacy = home.join(".local/share/harness-trace");
        fs::create_dir_all(&legacy).unwrap();
        let mut db = open_db(&legacy.join("trace.db")).unwrap();
        let log = legacy.join("t3-events.ndjson");
        let event = b"{\"event\":\"sample\",\"ts\":\"2026-12-11T00:00:00Z\"}\n";
        fs::write(&log, event).unwrap();
        assert_eq!(ingest_path(&mut db, &log, false, Some(1)).unwrap().events, 1);
        fs::write(&log, event).unwrap();
        assert_eq!(ingest_path(&mut db, &log, false, None).unwrap().events, 1);
        drop(db);
        let path = crate::db::default_db_path(&home);
        fs::rename(&legacy, path.parent().unwrap()).unwrap();
        let mut db = open_db(&path).unwrap();
        assert_eq!(ingest(&mut db, &home, false).unwrap().events, 0);
        assert_eq!(db.query_row("SELECT COUNT(*) FROM t3_events", [], |r| r.get::<_,i64>(0)).unwrap(), 2);
        drop(db);
        fs::remove_dir_all(home).unwrap();
    }

    #[test]
    fn device_change_preserves_offset_but_truncation_and_replacement_reset_it() {
        use std::io::Write;
        let dir = std::env::temp_dir().join(format!("traka-device-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let live = dir.join("t3-events.ndjson");
        let mut db = open_db(&dir.join("trace.db")).unwrap();
        let first = b"{\"event\":\"first\"}\n";
        fs::write(&live, first).unwrap();
        assert_eq!(ingest_path(&mut db, &live, false, None).unwrap().events, 1);
        let meta = fs::metadata(&live).unwrap();
        let previous = format!("{}:{}", meta.dev() + 1, meta.ino());
        db.execute("UPDATE files SET session_id=?1 WHERE harness='t3'", [previous]).unwrap();
        OpenOptions::new().append(true).open(&live).unwrap().write_all(b"{\"event\":\"next\"}\n").unwrap();
        assert_eq!(ingest_path(&mut db, &live, false, None).unwrap().events, 1);
        assert_eq!(ingest_path(&mut db, &live, false, None).unwrap().events, 0);

        fs::write(&live, first).unwrap();
        assert_eq!(fs::metadata(&live).unwrap().ino(), meta.ino());
        assert_eq!(ingest_path(&mut db, &live, false, None).unwrap().events, 1);
        fs::rename(&live, dir.join("old")).unwrap();
        fs::write(&live, first).unwrap();
        assert_ne!(fs::metadata(&live).unwrap().ino(), meta.ino());
        assert_eq!(ingest_path(&mut db, &live, false, None).unwrap().events, 1);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn archived_offset_survives_device_changes_before_rotation_and_sealing() {
        let dir = std::env::temp_dir().join(format!("traka-reboot-{}", std::process::id()));
        let archive = dir.join("archive");
        fs::create_dir_all(&archive).unwrap();
        let live = dir.join("t3-events.ndjson");
        let mut db = open_db(&dir.join("trace.db")).unwrap();
        let mut secondary = open_db(&dir.join("secondary.db")).unwrap();
        fs::write(&live, b"{\"event\":\"first\"}\n").unwrap();
        let meta = fs::metadata(&live).unwrap();
        for conn in [&mut db, &mut secondary] {
            assert_eq!(ingest_path(conn, &live, false, None).unwrap().events, 1);
            let previous = format!("{}:{}", meta.dev() + 1, meta.ino());
            conn.execute("UPDATE files SET session_id=?1 WHERE harness='t3'", [previous]).unwrap();
        }
        let raw = archive.join(format!("t3-events-123-{}_{}.ndjson", meta.dev() + 2, meta.ino()));
        fs::rename(&live, &raw).unwrap();
        assert_eq!(ingest_path(&mut db, &live, false, Some(1)).unwrap().events, 0);
        assert!(!raw.exists());
        assert!(raw.with_extension("ndjson.zst").exists());
        assert_eq!(ingest_path(&mut secondary, &live, false, None).unwrap().events, 0);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn rotates_only_committed_lines_and_drains_old_handles_before_sealing() {
        use std::io::Write;
        let dir = std::env::temp_dir().join(format!("traka-rotate-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let live = dir.join("t3-events.ndjson");
        let mut db = open_db(&dir.join("trace.db")).unwrap();
        let mut secondary = open_db(&dir.join("other.db")).unwrap();
        let mut old = OpenOptions::new().append(true).create(true).open(&live).unwrap();
        let first = b"{\"event\":\"first\"}\n";
        let late = b"{\"event\":\"late\"}\n";
        old.write_all(&first[..first.len()-1]).unwrap();
        assert_eq!(ingest_path(&mut db, &live, false, Some(1)).unwrap().events, 0);
        assert!(!dir.join("archive").exists());
        old.write_all(b"\n").unwrap();
        ingest_path(&mut secondary, &live, false, None).unwrap();
        assert_eq!(ingest_path(&mut db, &live, false, Some(1)).unwrap().events, 1);
        let raw = chunks(&dir.join("archive")).unwrap().into_keys().next().unwrap();
        assert!(raw.exists());
        assert_eq!(fs::metadata(&live).unwrap().len(), 0);
        old.write_all(late).unwrap();
        drop(old);
        fs::write(&live, b"{\"event\":\"fresh\"}\n").unwrap();
        assert_eq!(ingest_path(&mut db, &live, false, Some(100)).unwrap().events, 2);
        assert!(!raw.exists());
        let sealed = raw.with_extension("ndjson.zst");
        let decoded = Command::new(resolve_zstd()).arg("-dc").arg(&sealed).output().unwrap();
        assert!(decoded.status.success());
        assert_eq!(decoded.stdout, [first.as_slice(), late.as_slice()].concat());
        assert_eq!(ingest_path(&mut secondary, &live, false, None).unwrap().events, 2);
        assert_eq!(ingest_path(&mut db, &live, false, None).unwrap().events, 0);
        assert_eq!(ingest_path(&mut db, &live, true, None).unwrap().events, 3);
        for c in [&db, &secondary] {
            let count: (u64, u64) = c.query_row("SELECT count(*), count(DISTINCT event) FROM t3_events",
                [], |r| Ok((r.get(0)?, r.get(1)?))).unwrap();
            assert_eq!(count, (3, 3));
        }
        fs::write(&sealed, b"broken").unwrap();
        assert!(ingest_path(&mut db, &live, true, None).is_err());
        assert_eq!(db.query_row("SELECT count(*) FROM t3_events", [], |r| r.get::<_, u64>(0)).unwrap(), 3);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn ingests_t3_turns_tools_and_quota_incrementally_without_duplicating_native_harnesses() {
        let dir = std::env::temp_dir().join(format!("traka-t3-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("trace.db");
        let log_path = dir.join("t3-events.ndjson");
        let mut conn = open_db(&db_path).unwrap();

        let batch1 = [
            // Non-native harness (grok): should land in t3_events, sessions, turns, and tool_calls.
            serde_json::json!({
                "ts": "2026-11-30T18:00:05.000Z",
                "event": "provider.turn.trace",
                "properties": {
                    "driver": "grok",
                    "providerTurnId": "turn-1",
                    "providerThreadId": "thread-grok-1",
                    "status": "completed",
                    "model": "grok-4.7",
                    "startedAt": "2026-11-30T18:00:00.000Z",
                    "completedAt": "2026-11-30T18:00:05.000Z",
                    "tokenUsage": { "usedTokens": 10200, "maxTokens": 500000 },
                    "turnTokenUsage": {
                        "inputTokens": 10000,
                        "cachedInputTokens": 8000,
                        "cacheCreationTokens": 0,
                        "outputTokens": 200,
                        "reasoningTokens": 50
                    }
                }
            })
            .to_string(),
            serde_json::json!({
                "ts": "2026-11-30T18:00:03.000Z",
                "event": "provider.tool.trace",
                "properties": {
                    "driver": "grok",
                    "providerThreadId": "thread-grok-1",
                    "providerTurnId": "turn-1",
                    "itemId": "tool-1",
                    "toolType": "command_execution",
                    "toolName": "command_execution",
                    "status": "completed",
                    "isError": false,
                    "startedAt": "2026-11-30T18:00:01.000Z",
                    "completedAt": "2026-11-30T18:00:03.000Z",
                    "durationMs": 2000,
                    "argBytes": 24,
                    "resultBytes": 128
                }
            })
            .to_string(),
            // Native harness (claudeAgent): stays in t3_events & live_events, NOT duplicated in turns.
            serde_json::json!({
                "ts": "2026-11-30T18:00:10.000Z",
                "event": "provider.turn.trace",
                "properties": {
                    "driver": "claudeAgent",
                    "providerTurnId": "turn-c1",
                    "providerThreadId": "thread-claude-1",
                    "status": "completed",
                    "model": "claude-opus-4-6",
                    "startedAt": "2026-11-30T18:00:08.000Z",
                    "completedAt": "2026-11-30T18:00:10.000Z",
                    "turnTokenUsage": { "inputTokens": 5000, "cachedInputTokens": 4000, "outputTokens": 100 }
                }
            })
            .to_string(),
            // Usage limits for non-Claude + Claude providers.
            serde_json::json!({
                "ts": "2026-11-30T18:01:00.000Z",
                "event": "provider.usage_limits.trace",
                "properties": {
                    "driver": "antigravity",
                    "instanceId": "antigravity",
                    "checkedAt": "2026-11-30T18:01:00.000Z",
                    "windows": [
                        { "id": "gemini_5h", "label": "Gemini 5h", "usedPercent": 25.0, "leftPercent": 75.0 }
                    ]
                }
            })
            .to_string(),
        ]
        .join("\n")
            + "\n";
        fs::write(&log_path, &batch1).unwrap();

        let s1 = ingest_path(&mut conn, &log_path, false, None).unwrap();
        assert_eq!(s1, T3IngestStats { events: 4, quota: 1, sessions: 1, skipped: 0 });
        // Second call with unchanged file is a no-op.
        let s2 = ingest_path(&mut conn, &log_path, false, None).unwrap();
        assert_eq!(s2, T3IngestStats::default());

        // Append a second Grok turn 10 minutes later; verify incremental seek + gap_ms computation.
        let line2 = serde_json::json!({
            "ts": "2026-11-30T18:10:05.000Z",
            "event": "provider.turn.trace",
            "properties": {
                "driver": "grok",
                "providerTurnId": "turn-2",
                "providerThreadId": "thread-grok-1",
                "status": "completed",
                "model": "grok-4.7",
                "startedAt": "2026-11-30T18:10:00.000Z",
                "completedAt": "2026-11-30T18:10:05.000Z",
                "turnTokenUsage": {
                    "inputTokens": 12000,
                    "cachedInputTokens": 6000,
                    "cacheCreationTokens": 0,
                    "outputTokens": 150
                }
            }
        })
        .to_string()
            + "\n";
        let mut f = fs::OpenOptions::new().append(true).open(&log_path).unwrap();
        use std::io::Write;
        f.write_all(line2.as_bytes()).unwrap();
        drop(f);

        let s3 = ingest_path(&mut conn, &log_path, false, None).unwrap();
        assert_eq!(s3, T3IngestStats { events: 1, quota: 0, sessions: 1, skipped: 0 });

        // Verify turns: only 2 grok turns (0 claude turns), with accurate uncached input_tok + gap_ms.
        let turns: Vec<(String, i64, i64, Option<i64>, f64)> = {
            let mut st = conn
                .prepare("SELECT harness, input_tok, cache_read_tok, gap_ms, cache_hit_pct FROM turns ORDER BY seq")
                .unwrap();
            st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)))
                .unwrap()
                .collect::<Result<Vec<_>, _>>()
                .unwrap()
        };
        assert_eq!(turns.len(), 2);
        assert_eq!(turns[0], ("grok".into(), 2000, 8000, None, 80.0));
        assert_eq!(turns[1], ("grok".into(), 6000, 6000, Some(600_000), 50.0));

        // Verify quota_samples has the antigravity sample.
        let pct: f64 = conn
            .query_row(
                "SELECT pct_left FROM quota_samples WHERE provider = 'antigravity' AND window_label = 'Gemini 5h'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(pct, 75.0);

        // Verify window label normalization unifies Antigravity & Codex label schemes.
        assert_eq!(
            normalize_window_label("antigravity", Some("3p-weekly"), Some("Claude and GPT models · Weekly")).as_deref(),
            Some("Claude+GPT 7d")
        );
        assert_eq!(
            normalize_window_label("antigravity", Some("gemini-weekly"), Some("Gemini Models · Weekly")).as_deref(),
            Some("Gemini 7d")
        );
        assert_eq!(
            normalize_window_label("codex", Some("weekly"), Some("Weekly")).as_deref(),
            Some("7d")
        );
        assert_eq!(
            normalize_window_label("codex", Some("five_hour"), Some("Session")).as_deref(),
            Some("5h")
        );

        // Verify live_events recorded the t3-tool row.
        let live_cnt: i64 = conn
            .query_row("SELECT COUNT(*) FROM live_events WHERE event = 't3-tool' AND harness = 'grok'", [], |r| r.get(0))
            .unwrap();
        assert_eq!(live_cnt, 1);

        drop(conn);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn bad_line_is_skipped_and_later_events_still_ingest() {
        let dir = std::env::temp_dir().join(format!("traka-poison-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let live = dir.join("t3-events.ndjson");
        let mut db = open_db(&dir.join("trace.db")).unwrap();
        fs::write(&live, b"{\"event\":\"first\"}\n{\"event\":\"torn\n\n{\"no_event\":1}\n{\"event\":\"second\"}\n{\"event\":\"third\"}\n").unwrap();
        let stats = ingest_path(&mut db, &live, false, None).unwrap();
        assert_eq!((stats.events, stats.skipped), (3, 2));
        assert_eq!(db.query_row("SELECT group_concat(event) FROM t3_events", [], |r| r.get::<_, String>(0)).unwrap(),
            "first,second,third");
        assert_eq!(db.query_row("SELECT size_bytes FROM files WHERE harness='t3'", [], |r| r.get::<_, u64>(0)).unwrap(),
            fs::metadata(&live).unwrap().len());
        assert_eq!(ingest_path(&mut db, &live, false, None).unwrap(), T3IngestStats::default());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn agent_stack_events_path_fallback_and_skips_native_t3_tool_live_rows() {
        let home = std::env::temp_dir().join(format!("traka-t3-stack-{}", std::process::id()));
        let _ = fs::remove_dir_all(&home);
        fs::create_dir_all(&home).unwrap();

        // 1. Default when nothing exists
        assert_eq!(
            resolve_events_path_with_env(&home, |_| None),
            home.join(".local/share/traka/t3-events.ndjson")
        );

        // 2. Legacy harness-trace fallback
        let legacy = home.join(".local/share/harness-trace/t3-events.ndjson");
        fs::create_dir_all(legacy.parent().unwrap()).unwrap();
        fs::write(&legacy, b"").unwrap();
        assert_eq!(resolve_events_path_with_env(&home, |_| None), legacy);

        // 3. traka/t3-events.ndjson overrides harness-trace
        let traka_ev = home.join(".local/share/traka/t3-events.ndjson");
        fs::create_dir_all(traka_ev.parent().unwrap()).unwrap();
        fs::write(&traka_ev, b"").unwrap();
        assert_eq!(resolve_events_path_with_env(&home, |_| None), traka_ev);

        // 4. agent-stack/events.ndjson overrides traka/t3-events.ndjson
        let stack_dir = home.join("custom-stack");
        fs::create_dir_all(&stack_dir).unwrap();
        let stack_ev = stack_dir.join("events.ndjson");
        fs::write(&stack_ev, b"").unwrap();
        let env_stack = |k: &str| match k {
            "AGENT_STACK_STATE_DIR" => Some(stack_dir.as_os_str().to_os_string()),
            _ => None,
        };
        assert_eq!(resolve_events_path_with_env(&home, env_stack), stack_ev);

        // 5. T3CODE_LOCAL_TELEMETRY_LOG overrides everything
        let explicit = home.join("explicit-events.ndjson");
        assert_eq!(
            resolve_events_path_with_env(&home, |k| match k {
                "T3CODE_LOCAL_TELEMETRY_LOG" => Some(explicit.as_os_str().to_os_string()),
                "AGENT_STACK_STATE_DIR" => Some(stack_dir.as_os_str().to_os_string()),
                _ => None,
            }),
            explicit
        );

        // 6. Native harnesses (claudeAgent, codex, antigravity) do NOT insert duplicate t3-tool rows in live_events
        let lines = [
            serde_json::json!({
                "ts": "2026-12-25T12:00:00Z",
                "event": "provider.tool.trace",
                "properties": { "driver": "claudeAgent", "providerThreadId": "c1", "toolName": "Bash", "durationMs": 50 }
            }).to_string(),
            serde_json::json!({
                "ts": "2026-12-25T12:00:01Z",
                "event": "provider.tool.trace",
                "properties": { "driver": "codex", "providerThreadId": "cx1", "toolName": "exec_command", "durationMs": 60 }
            }).to_string(),
            serde_json::json!({
                "ts": "2026-12-25T12:00:02Z",
                "event": "provider.tool.trace",
                "properties": { "driver": "antigravity", "providerThreadId": "a1", "toolName": "read_file", "durationMs": 20 }
            }).to_string(),
            serde_json::json!({
                "ts": "2026-12-25T12:00:03Z",
                "event": "provider.tool.trace",
                "properties": { "driver": "grok", "providerThreadId": "g1", "toolName": "search", "durationMs": 90 }
            }).to_string(),
        ].join("\n") + "\n";
        fs::write(&stack_ev, lines).unwrap();

        let mut db = open_db(&home.join("trace.db")).unwrap();
        let st = ingest_path(&mut db, &stack_ev, false, None).unwrap();
        assert_eq!(st.events, 4);
        let t3_tool_harnesses: String = db
            .query_row(
                "SELECT COALESCE(group_concat(harness), '') FROM live_events WHERE event = 't3-tool'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(t3_tool_harnesses, "grok");

        drop(db);
        fs::remove_dir_all(&home).unwrap();
    }

    #[test]
    fn oversized_t3_lines_are_skipped_with_accurate_byte_offset_watermark() {
        use std::io::Write;
        struct InterruptOnce<'a> { inner: &'a [u8], pos: usize, hit: bool }
        impl Read for InterruptOnce<'_> {
            fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
                if !self.hit && self.pos > 0 { self.hit = true; return Err(io::Error::new(io::ErrorKind::Interrupted, "EINTR")); }
                let rem = &self.inner[self.pos..];
                let n = out.len().min(5).min(rem.len());
                out[..n].copy_from_slice(&rem[..n]);
                self.pos += n;
                Ok(n)
            }
        }

        let mut rdr = BufReader::with_capacity(7, InterruptOnce { inner: b"exact10chr\n0123456789X\nok\nunterminated_oversized", pos: 0, hit: false });
        let mut buf = Vec::new();
        assert_eq!(read_bounded_line(&mut rdr, &mut buf, 10).unwrap(), BoundedLine::Complete(11));
        assert_eq!(buf, b"exact10chr\n");
        assert_eq!(read_bounded_line(&mut rdr, &mut buf, 10).unwrap(), BoundedLine::Oversized { total_bytes: 12, has_newline: true });
        assert!(buf.is_empty());
        assert_eq!(read_bounded_line(&mut rdr, &mut buf, 10).unwrap(), BoundedLine::Complete(3));
        assert_eq!(read_bounded_line(&mut rdr, &mut buf, 10).unwrap(), BoundedLine::Oversized { total_bytes: 22, has_newline: false });
        assert_eq!(read_bounded_line(&mut rdr, &mut buf, 10).unwrap(), BoundedLine::Eof);

        let dir = std::env::temp_dir().join(format!("traka-t3-oversize-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let live = dir.join("t3-events.ndjson");
        let mut db = open_db(&dir.join("trace.db")).unwrap();

        let raw: Vec<u8> = [
            br#"{"ts":"2026-12-25T10:00:00Z","event":"before"}"#.as_slice(), b"\n{\"event\":\"giant\",\"blob\":\"",
            &vec![0xfeu8; 4096], b"\"}\n",
            br#"{"ts":"2026-12-25T10:00:01Z","event":"after"}"#, b"\n",
            &vec![b'A'; 512], b"\n",
            br#"{"ts":"2026-12-25T10:00:02Z","event":"third"}"#, b"\n",
        ].concat();
        fs::write(&live, &raw).unwrap();

        let s1 = ingest_path_with_max_line(&mut db, &live, false, None, 128).unwrap();
        assert_eq!((s1.events, s1.skipped), (3, 2));
        let events_str = |db: &Connection| db.query_row("SELECT group_concat(event) FROM (SELECT event FROM t3_events ORDER BY id)", [], |r| r.get::<_, String>(0)).unwrap();
        let mark = |db: &Connection| db.query_row("SELECT size_bytes FROM files WHERE harness='t3'", [], |r| r.get::<_, u64>(0)).unwrap();
        assert_eq!(events_str(&db), "before,after,third");
        assert_eq!(mark(&db), raw.len() as u64);
        assert_eq!(ingest_path_with_max_line(&mut db, &live, false, None, 128).unwrap(), T3IngestStats::default());

        OpenOptions::new().append(true).open(&live).unwrap().write_all(&vec![b'Z'; 300]).unwrap();
        let s2 = ingest_path_with_max_line(&mut db, &live, false, Some(1), 128).unwrap();
        assert_eq!((s2.events, s2.skipped), (0, 0));
        assert_eq!(mark(&db), raw.len() as u64);
        assert!(!dir.join("archive").exists());

        let tail: Vec<u8> = [
            b"tail-of-oversized\n".as_slice(),
            br#"{"ts":"2026-12-25T10:00:03Z","event":"appended"}"#,
            b"\n",
        ].concat();
        OpenOptions::new().append(true).open(&live).unwrap().write_all(&tail).unwrap();
        let s3 = ingest_path_with_max_line(&mut db, &live, false, None, 128).unwrap();
        assert_eq!((s3.events, s3.skipped), (1, 1));
        assert_eq!(mark(&db), (raw.len() + 300 + tail.len()) as u64);
        assert_eq!(events_str(&db), "before,after,third,appended");

        let s_full = ingest_path_with_max_line(&mut db, &live, true, None, 128).unwrap();
        assert_eq!((s_full.events, s_full.skipped), (4, 3));
        assert_eq!(mark(&db), (raw.len() + 300 + tail.len()) as u64);
        assert_eq!(events_str(&db), "before,after,third,appended");

        drop(db);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn sealed_t3_archive_rejects_unterminated_oversized_line() {
        let dir = std::env::temp_dir().join(format!("traka-t3-sealed-oversize-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let mut db = open_db(&dir.join("trace.db")).unwrap();

        let payload: Vec<u8> = [
            br#"{"ts":"2026-12-25T10:00:00Z","event":"ok"}"#.as_slice(),
            b"\n",
            &vec![b'X'; 300],
        ].concat();
        let sealed = dir.join("sealed.ndjson");
        let src = SourceMeta { path: &sealed, id: "1:1", mtime_ms: -1 };
        let tx = db.transaction().unwrap();
        let mut stats = T3IngestStats::default();
        let err = index_reader(&tx, &src, BufReader::new(payload.as_slice()), 0, &mut stats, 128).unwrap_err();
        assert!(err.to_string().contains("incomplete line in sealed T3 archive"), "unexpected err: {err}");
        drop(tx);

        drop(db);
        fs::remove_dir_all(&dir).unwrap();
    }
}
