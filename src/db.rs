//! SQLite WAL schema (v3), shared session types, cache-bust classification, and quota ingestion.

use std::collections::{BTreeMap, HashMap};
use std::ffi::{OsStr, OsString};
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, FileExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use jiff::Timestamp;
use rusqlite::{params, Connection, Transaction};
use serde_json::{json, Value};

use crate::prompts::{self, PromptKey};

pub fn default_db_path(home: &Path) -> PathBuf {
    home.join(".local/share/traka/trace.db")
}

pub fn home_dir() -> PathBuf {
    std::env::var_os("HOME").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("/tmp"))
}

pub(crate) fn host_env(home: &Path, key: &str) -> Option<OsString> {
    if cfg!(test) && home != home_dir() {
        return None;
    }
    std::env::var_os(key).filter(|v| !v.is_empty())
}

pub fn traka_state_dir(home: &Path) -> PathBuf {
    traka_state_dir_with_env(home, |k| host_env(home, k))
}

pub fn traka_state_dir_with_env(home: &Path, env_fn: impl Fn(&str) -> Option<OsString>) -> PathBuf {
    env_fn("XDG_STATE_HOME")
        .filter(|v| !v.is_empty())
        .map(|v| PathBuf::from(v).join("traka"))
        .unwrap_or_else(|| home.join(".local/state/traka"))
}

pub fn agent_stack_dir(home: &Path) -> PathBuf {
    agent_stack_dir_with_env(home, |k| host_env(home, k))
}

pub fn agent_stack_dir_with_env(home: &Path, env_fn: impl Fn(&str) -> Option<OsString>) -> PathBuf {
    if let Some(dir) = env_fn("AGENT_STACK_STATE_DIR").filter(|v| !v.is_empty()) {
        return PathBuf::from(dir);
    }
    if let Some(xdg) = env_fn("XDG_STATE_HOME").filter(|v| !v.is_empty()) {
        return PathBuf::from(xdg).join("agent-stack");
    }
    home.join(".local/state/agent-stack")
}

pub fn resolve_bin(name: &str, fallbacks: &[&str]) -> PathBuf {
    let is_exec = |p: &Path| {
        fs::metadata(p).is_ok_and(|m| m.is_file() && (m.permissions().mode() & 0o111) != 0)
    };
    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let cand = dir.join(name);
            if is_exec(&cand) {
                return cand;
            }
        }
    }
    for fb in fallbacks {
        let cand = Path::new(fb);
        if is_exec(cand) {
            return cand.to_path_buf();
        }
    }
    PathBuf::from(name)
}

pub fn resolve_zstd() -> PathBuf {
    resolve_bin("zstd", &["/opt/homebrew/bin/zstd", "/usr/local/bin/zstd"])
}

pub fn db_lock_path(db_path: &Path) -> Option<PathBuf> {
    let s = db_path.as_os_str();
    if s.is_empty() || s == OsStr::new(":memory:") {
        return None;
    }
    let mut lock = s.to_os_string();
    lock.push(".lock");
    Some(PathBuf::from(lock))
}

fn open_db_lock_file(db_path: &Path) -> Result<Option<(PathBuf, File)>, String> {
    let Some(lock_path) = db_lock_path(db_path) else {
        return Ok(None);
    };
    if let Some(parent) = lock_path.parent() {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(parent)
            .map_err(|e| format!("create {}: {e}", parent.display()))?;
    }
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(&lock_path)
        .map_err(|e| format!("open {}: {e}", lock_path.display()))?;
    Ok(Some((lock_path, file)))
}

/// Acquires an exclusive advisory `flock` on `<db_path>.lock` to serialize writers (`otel-listen` & `sync`).
pub fn lock_db(db_path: &Path) -> Result<Option<File>, String> {
    let Some((lock_path, file)) = open_db_lock_file(db_path)? else {
        return Ok(None);
    };
    loop {
        match file.lock() {
            Ok(()) => return Ok(Some(file)),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(format!("lock {}: {e}", lock_path.display())),
        }
    }
}

/// Like [`lock_db`], but retries non-blocking `try_lock` until `timeout` elapses before failing.
pub fn lock_db_timeout(db_path: &Path, timeout: Duration) -> Result<Option<File>, String> {
    let Some((lock_path, file)) = open_db_lock_file(db_path)? else {
        return Ok(None);
    };
    let deadline = Instant::now() + timeout;
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(Some(file)),
            Err(TryLockError::WouldBlock) => {
                let now = Instant::now();
                if now >= deadline {
                    return Err(format!(
                        "lock {} busy after {}ms",
                        lock_path.display(),
                        timeout.as_millis()
                    ));
                }
                let remaining = deadline.saturating_duration_since(now);
                std::thread::sleep(remaining.min(Duration::from_millis(25)));
            }
            Err(TryLockError::Error(e)) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(TryLockError::Error(e)) => {
                return Err(format!("lock {}: {e}", lock_path.display()));
            }
        }
    }
}

pub fn tool_target(name: &str, path: Option<String>) -> (Option<String>, Option<String>) {
    let hash = path.as_ref().map(|p| fnv_hex(p.as_bytes()));
    (hash, path.filter(|_| matches!(name, "Read" | "read_file" | "view_file" | "cat")))
}

pub fn fnv_hex(bytes: &[u8]) -> String {
    let h = bytes.iter().fold(0xcbf2_9ce4_8422_2325u64, |h, b| (h ^ u64::from(*b)).wrapping_mul(0x0100_0000_01b3));
    format!("{h:016x}")
}

pub fn parse_ts_ms(s: &str) -> Option<i64> {
    s.trim().parse::<Timestamp>().ok().map(|t| t.as_millisecond())
}

pub fn parse_num_ts_ms(v: Option<&Value>) -> Option<i64> {
    let v = v?;
    if let Some(s) = v.as_str() {
        return parse_ts_ms(s);
    }
    let raw = v.as_u64()?;
    let ms = if raw > 10_000_000_000 { raw } else { raw.checked_mul(1_000)? };
    i64::try_from(ms).ok()
}

pub const DB_BUSY_TIMEOUT_MS: u64 = 15_000;
pub const DB_RO_BUSY_TIMEOUT_MS: u64 = 10_000;
pub const DB_CACHE_SIZE_KIB: i64 = -65_536;

pub fn is_sqlite_busy(msg: &str) -> bool {
    let lower = msg.to_ascii_lowercase();
    lower.contains("database is locked") || lower.contains("database is busy")
}

/// Retries a closure with exponential backoff when SQLite returns `SQLITE_BUSY` / `SQLITE_LOCKED`.
pub fn retry_sqlite_busy<T, E: std::fmt::Display>(mut op: impl FnMut() -> Result<T, E>) -> Result<T, E> {
    const DELAYS_MS: &[u64] = &[50, 100, 200, 400, 800];
    let mut attempt = 0usize;
    loop {
        match op() {
            Ok(v) => return Ok(v),
            Err(e) if attempt < DELAYS_MS.len() && is_sqlite_busy(&e.to_string()) => {
                std::thread::sleep(Duration::from_millis(DELAYS_MS[attempt]));
                attempt += 1;
            }
            Err(e) => return Err(e),
        }
    }
}

pub fn apply_write_pragmas(conn: &Connection, is_mem: bool) -> Result<(), String> {
    conn.busy_timeout(Duration::from_millis(DB_BUSY_TIMEOUT_MS))
        .map_err(|e| e.to_string())?;
    if !is_mem {
        let mode: String = conn
            .pragma_query_value(None, "journal_mode", |r| r.get(0))
            .unwrap_or_default();
        if !mode.eq_ignore_ascii_case("wal") {
            conn.execute_batch("PRAGMA journal_mode=WAL;")
                .map_err(|e| format!("journal_mode: {e}"))?;
        }
    }
    conn.execute_batch(&format!(
        "PRAGMA synchronous=NORMAL;
         PRAGMA cache_size={DB_CACHE_SIZE_KIB};
         PRAGMA temp_store=MEMORY;
         PRAGMA foreign_keys=OFF;"
    ))
    .map_err(|e| format!("pragmas: {e}"))
}

pub fn apply_ro_pragmas(conn: &Connection) -> Result<(), String> {
    conn.busy_timeout(Duration::from_millis(DB_RO_BUSY_TIMEOUT_MS))
        .map_err(|e| e.to_string())?;
    conn.execute_batch(&format!(
        "PRAGMA cache_size={DB_CACHE_SIZE_KIB};
         PRAGMA temp_store=MEMORY;
         PRAGMA mmap_size=3000000000;"
    ))
    .map_err(|e| format!("ro pragmas: {e}"))
}

pub fn file_stamp_no_wal(path: &Path) -> Option<(i64, u64)> {
    let m = fs::metadata(path).ok()?;
    let mtime: i64 = m.modified().ok()?.duration_since(UNIX_EPOCH).ok()?.as_millis().try_into().ok()?;
    Some((mtime, m.len()))
}

pub fn file_stamp(path: &Path) -> Option<(i64, u64)> {
    let (mtime, len) = file_stamp_no_wal(path)?;
    // Only SQLite `.db` files can have a `-wal` sidecar; skip wasted stat() syscalls on `.jsonl`/`.zst`.
    if path.extension().is_some_and(|e| e == "db") {
        let mut wal = path.as_os_str().to_owned();
        wal.push("-wal");
        if let Some((wm, ws)) = fs::metadata(PathBuf::from(wal)).ok().and_then(|w| {
            let t: i64 = w.modified().ok()?.duration_since(UNIX_EPOCH).ok()?.as_millis().try_into().ok()?;
            Some((t, w.len()))
        }) {
            return Some((mtime.max(wm), len.saturating_add(ws)));
        }
    }
    Some((mtime, len))
}

#[derive(Debug, Clone)]
pub struct FileMeta {
    pub path: String,
    pub harness: String,
    pub session_id: String,
    pub mtime_ms: i64,
    pub size_bytes: u64,
}

#[derive(Debug, Clone, Default)]
pub struct TurnRow {
    pub seq: usize,
    pub ts_ms: i64,
    pub model: Option<String>,
    pub speed: Option<String>,
    pub effort: Option<String>,
    pub input_tok: u64,
    pub cache_read_tok: u64,
    pub cache_write_5m_tok: u64,
    pub cache_write_1h_tok: u64,
    pub output_tok: u64,
    pub thinking_tok: u64,
    pub context_window: Option<u64>,
    pub prompt_tok_est: u64,
    pub gap_ms: Option<i64>,
    pub duration_ms: Option<i64>,
    pub ttft_ms: Option<i64>,
    pub shape_hash: Option<String>,
    pub cache_hit_pct: f64,
    pub bust_reason: Option<String>,
    pub quota_used_pct: Option<f64>,
    pub stop_reason: Option<String>,
    pub thinking_ms: Option<i64>,
    pub skill: Option<String>,
    pub cache_ttl: Option<String>,
    pub cache_breakpoints: Option<u32>,
    pub api_error_status: Option<i64>,
    pub sys_tok: Option<u64>,
    pub tools_tok: Option<u64>,
    pub skills_tok: Option<u64>,
    pub rules_tok: Option<u64>,
    pub mcp_tok: Option<u64>,
    pub subagents_tok: Option<u64>,
    pub chat_tok: Option<u64>,
}

#[derive(Debug, Clone, Default)]
pub struct ToolRow {
    pub turn_seq: usize,
    pub ts_ms: i64,
    pub tool_name: String,
    pub mcp_server: Option<String>,
    pub target_hash: Option<String>,
    pub read_path: Option<String>,
    pub arg_bytes: usize,
    pub result_bytes: usize,
    pub result_tok_delta: Option<i64>,
    pub duration_ms: Option<i64>,
    pub is_error: bool,
    pub denied: bool,
}

#[derive(Debug, Clone, Default)]
pub struct CompactionRow {
    pub ts_ms: i64,
    pub trigger: Option<String>,
    pub pre_tokens: Option<u64>,
    pub post_tokens: Option<u64>,
    pub dropped_tokens: Option<u64>,
    pub duration_ms: Option<i64>,
}

#[derive(Debug, Clone, Default)]
pub struct ShapeRow {
    pub shape_hash: String,
    pub harness: String,
    pub system_bytes: usize,
    pub tools_count: usize,
    pub mcp_tools_count: usize,
    pub tool_names: String,
}

#[derive(Debug, Clone, Default)]
pub struct PromptItemRow {
    pub category: String,
    pub name: String,
    pub tokens: u64,
}

#[derive(Debug, Clone, Default)]
pub struct HarnessErrorRow {
    pub ts_ms: i64,
    pub level: Option<String>,
    pub target: Option<String>,
    pub status_code: Option<i64>,
    pub kind: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct PromptRow {
    pub seq: usize,
    pub ts_ms: i64,
    pub turn_seq: Option<usize>,
    pub is_human: bool,
    pub char_len: usize,
    pub line_count: usize,
    pub has_code: bool,
    pub has_paste: bool,
    pub is_slash: bool,
    pub is_question: bool,
    pub after_interrupt: bool,
    pub redacted: bool,
    pub text_hash: String,
    pub turns_after: u32,
    pub tokens_after: u64,
    pub uncached_after: u64,
    pub tool_calls_after: u32,
    pub tool_errors_after: u32,
    pub busts_after: u32,
    pub compactions_after: u32,
    pub duration_ms: Option<i64>,
    /// In-memory scrubbed text during sync; encrypted to `text_enc` on upsert and never stored raw.
    pub plaintext: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct SessionData {
    pub id: String,
    pub harness: String,
    pub project: Option<String>,
    pub parent_id: Option<String>,
    pub is_subagent: bool,
    pub cli_version: Option<String>,
    pub model: Option<String>,
    pub effort: Option<String>,
    pub started_ms: Option<i64>,
    pub ended_ms: Option<i64>,
    pub interrupts: u32,
    pub hook_count: u32,
    pub hook_ms: u64,
    pub prompts: u32,
    pub api_ms: u64,
    pub api_no_retry_ms: u64,
    pub tool_ms: u64,
    pub lines_added: u64,
    pub lines_removed: u64,
    pub api_errors: u32,
    pub permission_denials: u32,
    pub plan_handoffs: u32,
    pub turns: Vec<TurnRow>,
    pub tools: Vec<ToolRow>,
    pub compactions: Vec<CompactionRow>,
    pub shapes: Vec<ShapeRow>,
    pub prompt_items: Vec<PromptItemRow>,
    pub errors: Vec<HarnessErrorRow>,
    pub prompt_rows: Vec<PromptRow>,
}

pub const SCHEMA_VERSION: i64 = 4;

const QUOTA_SCHEMA: &str = "CREATE TABLE IF NOT EXISTS quota_samples (
    ts_ms INTEGER NOT NULL,
    provider TEXT NOT NULL,
    window_label TEXT NOT NULL,
    pct_left REAL NOT NULL,
    PRIMARY KEY (ts_ms, provider, window_label)
);";

const LIVE_SCHEMA: &str = "CREATE TABLE IF NOT EXISTS live_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts_ms INTEGER NOT NULL,
    harness TEXT NOT NULL,
    session_id TEXT,
    event TEXT NOT NULL,
    tool_name TEXT,
    duration_ms INTEGER,
    wait_ms INTEGER,
    is_error INTEGER NOT NULL DEFAULT 0
);";

const LIVE_INDEXES: &str = "CREATE INDEX IF NOT EXISTS idx_live_events_ts ON live_events(harness, ts_ms);
    CREATE INDEX IF NOT EXISTS idx_live_events_session_ts ON live_events(harness, session_id, event, ts_ms);
    CREATE INDEX IF NOT EXISTS idx_live_permissions ON live_events(event, ts_ms)
        WHERE event='permission-request' OR wait_ms IS NOT NULL;
    CREATE INDEX IF NOT EXISTS idx_live_events_ts_cov ON live_events(ts_ms, harness, event, tool_name, duration_ms, wait_ms);";

pub fn tighten_db_perms(path: &Path) {
    let ensure_mode = |p: &Path, target: u32| {
        if let Ok(meta) = fs::metadata(p) {
            if (meta.permissions().mode() & 0o777) != target {
                let _ = fs::set_permissions(p, fs::Permissions::from_mode(target));
            }
        }
    };
    if let Some(parent) = path.parent() {
        ensure_mode(parent, 0o700);
    }
    for suffix in ["", "-wal", "-shm", ".lock", ".otel.lock"] {
        let mut os = path.as_os_str().to_owned();
        os.push(suffix);
        ensure_mode(&PathBuf::from(os), 0o600);
    }
}

pub fn open_db(path: &Path) -> Result<Connection, String> {
    let is_mem = path == Path::new(":memory:");
    let new_db = is_mem || !path.exists();
    if !is_mem {
        if let Some(parent) = path.parent() {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(parent)
                .map_err(|e| format!("create {}: {e}", parent.display()))?;
        }
    }
    let mut conn = Connection::open(path).map_err(|e| format!("open {}: {e}", path.display()))?;
    conn.busy_timeout(Duration::from_millis(DB_BUSY_TIMEOUT_MS)).map_err(|e| e.to_string())?;
    if !new_db {
        let ver: i64 = conn.pragma_query_value(None, "user_version", |r| r.get(0)).unwrap_or(0);
        if ver >= SCHEMA_VERSION
            && has_read_path(&conn).unwrap_or(false)
            && has_perf_indexes(&conn).unwrap_or(false)
        {
            apply_write_pragmas(&conn, is_mem)?;
            tighten_db_perms(path);
            return Ok(conn);
        }
    }
    if new_db && !is_mem {
        conn.execute_batch("PRAGMA auto_vacuum=INCREMENTAL;")
            .map_err(|e| format!("auto_vacuum: {e}"))?;
    }
    apply_write_pragmas(&conn, is_mem)?;

    let _guard = lock_db(path)?;
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate).map_err(|e| e.to_string())?;
    let ver: i64 = tx.pragma_query_value(None, "user_version", |r| r.get(0)).map_err(|e| e.to_string())?;
    if ver < 2 {
        tx.execute_batch(
            "DROP TABLE IF EXISTS files;
             DROP TABLE IF EXISTS sessions;
             DROP TABLE IF EXISTS turns;
             DROP TABLE IF EXISTS tool_calls;
             DROP TABLE IF EXISTS compactions;
             DROP TABLE IF EXISTS shapes;
             DROP TABLE IF EXISTS prompt_items;
             DROP TABLE IF EXISTS harness_errors;",
        )
        .map_err(|e| format!("migrate v2: {e}"))?;
    }

    init_schema(&tx).map_err(|e| format!("init schema: {e}"))?;
    if ver < 4 {
        crate::t3::backfill_delegates(&tx).map_err(|e| format!("migrate delegated tasks: {e}"))?;
    }
    if ver < SCHEMA_VERSION {
        tx.pragma_update(None, "user_version", SCHEMA_VERSION).map_err(|e| e.to_string())?;
    }
    if !has_read_path(&tx).map_err(|e| e.to_string())? {
        tx.execute_batch("ALTER TABLE tool_calls ADD COLUMN read_path TEXT").map_err(|e| e.to_string())?;
    }
    tx.commit().map_err(|e| e.to_string())?;
    tighten_db_perms(path);
    Ok(conn)
}

pub fn has_read_path(conn: &Connection) -> rusqlite::Result<bool> {
    conn.query_row("SELECT EXISTS(SELECT 1 FROM pragma_table_info('tool_calls') WHERE name='read_path')", [], |r| r.get(0))
}

fn has_perf_indexes(conn: &Connection) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT COUNT(*) = 6 FROM sqlite_schema WHERE type='index' AND name IN (
            'idx_tools_ts_harness_err',
            'idx_live_events_ts_cov',
            'idx_files_indexed_at',
            'idx_t3_prunable_ts',
            'idx_t3_tool_payload_ts',
            'idx_otel_events_ts_only'
        )",
        [],
        |r| r.get(0),
    )
}

fn init_schema(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS files (
             path TEXT PRIMARY KEY,
             harness TEXT NOT NULL,
             session_id TEXT NOT NULL,
             mtime_ms INTEGER NOT NULL,
             size_bytes INTEGER NOT NULL,
             indexed_at INTEGER NOT NULL
         );
         CREATE TABLE IF NOT EXISTS task_ratings (
             run_id TEXT PRIMARY KEY, rating TEXT, trial TEXT
         );
         CREATE TABLE IF NOT EXISTS guard_decisions (
             id INTEGER PRIMARY KEY, ts_ms INTEGER NOT NULL, client TEXT NOT NULL,
             hook TEXT NOT NULL, outcome TEXT NOT NULL, reason TEXT NOT NULL,
             session_id TEXT, dedupe_key TEXT UNIQUE NOT NULL
         );
         CREATE INDEX IF NOT EXISTS idx_guard_ts ON guard_decisions(ts_ms);
         CREATE INDEX IF NOT EXISTS idx_guard_hook_outcome ON guard_decisions(hook, outcome);
         CREATE INDEX IF NOT EXISTS idx_guard_client_ts ON guard_decisions(client, ts_ms);
         CREATE INDEX IF NOT EXISTS idx_guard_session_client ON guard_decisions(session_id, client);
         CREATE TABLE IF NOT EXISTS guard_compactions (
             id INTEGER PRIMARY KEY, ts_ms INTEGER NOT NULL, cwd TEXT NOT NULL,
             trigger TEXT NOT NULL, pre_bytes INTEGER, session_id TEXT, dedupe_key TEXT UNIQUE NOT NULL
         );
         CREATE INDEX IF NOT EXISTS idx_guard_compact_ts ON guard_compactions(ts_ms);
         CREATE INDEX IF NOT EXISTS idx_guard_compact_cwd ON guard_compactions(cwd);
         CREATE TABLE IF NOT EXISTS sessions (
             id TEXT PRIMARY KEY,
             harness TEXT NOT NULL,
             project TEXT,
             parent_id TEXT,
             is_subagent INTEGER NOT NULL DEFAULT 0,
             cli_version TEXT,
             model TEXT,
             effort TEXT,
             started_ms INTEGER,
             ended_ms INTEGER,
             turns INTEGER NOT NULL DEFAULT 0,
             compactions INTEGER NOT NULL DEFAULT 0,
             tool_calls INTEGER NOT NULL DEFAULT 0,
             tool_errors INTEGER NOT NULL DEFAULT 0,
             interrupts INTEGER NOT NULL DEFAULT 0,
             hook_count INTEGER NOT NULL DEFAULT 0,
             hook_ms INTEGER NOT NULL DEFAULT 0,
             prompts INTEGER NOT NULL DEFAULT 0,
             api_ms INTEGER NOT NULL DEFAULT 0,
             api_no_retry_ms INTEGER NOT NULL DEFAULT 0,
             tool_ms INTEGER NOT NULL DEFAULT 0,
             lines_added INTEGER NOT NULL DEFAULT 0,
             lines_removed INTEGER NOT NULL DEFAULT 0,
             api_errors INTEGER NOT NULL DEFAULT 0,
             permission_denials INTEGER NOT NULL DEFAULT 0,
             plan_handoffs INTEGER NOT NULL DEFAULT 0
         );
         CREATE TABLE IF NOT EXISTS turns (
             session_id TEXT NOT NULL,
             seq INTEGER NOT NULL,
             harness TEXT NOT NULL,
             ts_ms INTEGER NOT NULL,
             model TEXT,
             speed TEXT,
             effort TEXT,
             input_tok INTEGER NOT NULL,
             cache_read_tok INTEGER NOT NULL,
             cache_write_5m_tok INTEGER NOT NULL,
             cache_write_1h_tok INTEGER NOT NULL,
             output_tok INTEGER NOT NULL,
             thinking_tok INTEGER NOT NULL,
             context_window INTEGER,
             prompt_tok_est INTEGER NOT NULL,
             gap_ms INTEGER,
             duration_ms INTEGER,
             ttft_ms INTEGER,
             shape_hash TEXT,
             cache_hit_pct REAL,
             bust_reason TEXT,
             quota_used_pct REAL,
             stop_reason TEXT,
             thinking_ms INTEGER,
             skill TEXT,
             cache_ttl TEXT,
             cache_breakpoints INTEGER,
             api_error_status INTEGER,
             sys_tok INTEGER,
             tools_tok INTEGER,
             skills_tok INTEGER,
             rules_tok INTEGER,
             mcp_tok INTEGER,
             subagents_tok INTEGER,
             chat_tok INTEGER,
             PRIMARY KEY (session_id, seq)
         );
         CREATE TABLE IF NOT EXISTS tool_calls (
             id INTEGER PRIMARY KEY AUTOINCREMENT,
             session_id TEXT NOT NULL,
             turn_seq INTEGER NOT NULL,
             harness TEXT NOT NULL,
             ts_ms INTEGER NOT NULL,
             tool_name TEXT NOT NULL,
             mcp_server TEXT,
             target_hash TEXT,
             read_path TEXT,
             arg_bytes INTEGER NOT NULL DEFAULT 0,
             result_bytes INTEGER NOT NULL DEFAULT 0,
             result_tok_delta INTEGER,
             duration_ms INTEGER,
             is_error INTEGER NOT NULL DEFAULT 0,
             denied INTEGER NOT NULL DEFAULT 0
         );
         CREATE TABLE IF NOT EXISTS compactions (
             id INTEGER PRIMARY KEY AUTOINCREMENT,
             session_id TEXT NOT NULL,
             harness TEXT NOT NULL,
             ts_ms INTEGER NOT NULL,
             trigger TEXT,
             pre_tokens INTEGER,
             post_tokens INTEGER,
             dropped_tokens INTEGER,
             duration_ms INTEGER
         );
         CREATE TABLE IF NOT EXISTS shapes (
             shape_hash TEXT PRIMARY KEY,
             harness TEXT NOT NULL,
             system_bytes INTEGER NOT NULL,
             tools_count INTEGER NOT NULL,
             mcp_tools_count INTEGER NOT NULL,
             tool_names TEXT
         );
         CREATE TABLE IF NOT EXISTS prompt_items (
             session_id TEXT NOT NULL,
             harness TEXT NOT NULL,
             category TEXT NOT NULL,
             name TEXT NOT NULL,
             tokens INTEGER NOT NULL,
             PRIMARY KEY (session_id, category, name)
         );
         CREATE TABLE IF NOT EXISTS harness_errors (
             id INTEGER PRIMARY KEY AUTOINCREMENT,
             harness TEXT NOT NULL,
             ts_ms INTEGER NOT NULL,
             session_id TEXT,
             level TEXT,
             target TEXT,
             status_code INTEGER,
             kind TEXT
         );
         CREATE TABLE IF NOT EXISTS otel_events (
             id INTEGER PRIMARY KEY AUTOINCREMENT,
             ts_ms INTEGER NOT NULL,
             harness TEXT,
             kind TEXT NOT NULL,
             name TEXT,
             status_code INTEGER,
             duration_ms INTEGER,
             attempt INTEGER,
             tokens INTEGER,
             attrs_json TEXT
         );
         CREATE TABLE IF NOT EXISTS proxy_traces (
             id INTEGER PRIMARY KEY AUTOINCREMENT,
             ts_ms INTEGER NOT NULL,
             session_key TEXT,
             turn_num INTEGER NOT NULL,
             upstream TEXT NOT NULL,
             model TEXT,
             status INTEGER,
             ttft_ms INTEGER,
             total_ms INTEGER,
             req_bytes INTEGER NOT NULL,
             system_hash TEXT,
             tools_hash TEXT,
             first_diff_block INTEGER,
             prefix_match_blocks INTEGER,
             total_blocks INTEGER,
             cache_control_json TEXT,
             rate_limit_headers_json TEXT
         );
         CREATE TABLE IF NOT EXISTS prompts (
             session_id TEXT NOT NULL,
             seq INTEGER NOT NULL,
             harness TEXT NOT NULL,
             ts_ms INTEGER NOT NULL,
             turn_seq INTEGER,
             is_human INTEGER NOT NULL DEFAULT 1,
             char_len INTEGER NOT NULL,
             line_count INTEGER NOT NULL,
             has_code INTEGER NOT NULL DEFAULT 0,
             has_paste INTEGER NOT NULL DEFAULT 0,
             is_slash INTEGER NOT NULL DEFAULT 0,
             is_question INTEGER NOT NULL DEFAULT 0,
             after_interrupt INTEGER NOT NULL DEFAULT 0,
             redacted INTEGER NOT NULL DEFAULT 0,
             text_hash TEXT NOT NULL,
             turns_after INTEGER NOT NULL DEFAULT 0,
             tokens_after INTEGER NOT NULL DEFAULT 0,
             uncached_after INTEGER NOT NULL DEFAULT 0,
             tool_calls_after INTEGER NOT NULL DEFAULT 0,
             tool_errors_after INTEGER NOT NULL DEFAULT 0,
             busts_after INTEGER NOT NULL DEFAULT 0,
             compactions_after INTEGER NOT NULL DEFAULT 0,
             duration_ms INTEGER,
             text_enc BLOB,
             PRIMARY KEY (session_id, seq)
         );
         CREATE TABLE IF NOT EXISTS t3_events (
             id INTEGER PRIMARY KEY AUTOINCREMENT,
             ts_ms INTEGER NOT NULL,
             event TEXT NOT NULL,
             harness TEXT,
             session_id TEXT,
             turn_id TEXT,
             item_id TEXT,
             status TEXT,
             model TEXT,
             duration_ms INTEGER,
             input_tok INTEGER,
             cache_read_tok INTEGER,
             output_tok INTEGER,
             payload_json TEXT
         );
         CREATE INDEX IF NOT EXISTS idx_files_indexed_at ON files(indexed_at);
         CREATE INDEX IF NOT EXISTS idx_t3_events_ts ON t3_events(event, ts_ms);
         CREATE INDEX IF NOT EXISTS idx_t3_session ON t3_events(harness, session_id, ts_ms)
             WHERE event IN ('provider.turn.trace', 'provider.tool.trace');
         CREATE INDEX IF NOT EXISTS idx_t3_prunable_ts ON t3_events(ts_ms)
             WHERE event NOT IN ('provider.turn.trace', 'provider.tool.trace');
         CREATE INDEX IF NOT EXISTS idx_t3_tool_payload_ts ON t3_events(ts_ms)
             WHERE event = 'provider.tool.trace' AND payload_json IS NOT NULL;
         CREATE INDEX IF NOT EXISTS idx_t3_events_harness ON t3_events(harness, ts_ms);
         CREATE INDEX IF NOT EXISTS idx_turns_harness_ts ON turns(harness, ts_ms);
         CREATE INDEX IF NOT EXISTS idx_turns_bust ON turns(harness, bust_reason);
         CREATE INDEX IF NOT EXISTS idx_tools_harness_name ON tool_calls(harness, tool_name);
         CREATE INDEX IF NOT EXISTS idx_tools_dup ON tool_calls(session_id, tool_name, target_hash);
         CREATE INDEX IF NOT EXISTS idx_compactions_harness_ts ON compactions(harness, ts_ms);
         CREATE INDEX IF NOT EXISTS idx_prompt_items_cat ON prompt_items(harness, category, name);
         CREATE INDEX IF NOT EXISTS idx_prompts_harness_ts ON prompts(harness, ts_ms);
         CREATE INDEX IF NOT EXISTS idx_prompts_hash ON prompts(text_hash);
         CREATE INDEX IF NOT EXISTS idx_otel_events_ts ON otel_events(harness, ts_ms);
         CREATE INDEX IF NOT EXISTS idx_otel_events_ts_only ON otel_events(ts_ms);
         CREATE INDEX IF NOT EXISTS idx_proxy_traces_ts ON proxy_traces(ts_ms);
         CREATE INDEX IF NOT EXISTS idx_errors_harness_ts ON harness_errors(harness, ts_ms);
         CREATE INDEX IF NOT EXISTS idx_tools_ts ON tool_calls(ts_ms);
         CREATE INDEX IF NOT EXISTS idx_tools_ts_harness_err ON tool_calls(ts_ms, harness, is_error);
         CREATE INDEX IF NOT EXISTS idx_turns_ts ON turns(ts_ms);
         CREATE INDEX IF NOT EXISTS idx_sessions_started ON sessions(started_ms);
         CREATE INDEX IF NOT EXISTS idx_compactions_session ON compactions(session_id);
         CREATE INDEX IF NOT EXISTS idx_errors_session ON harness_errors(session_id);",
    )?;
    conn.execute_batch(QUOTA_SCHEMA)?;
    conn.execute_batch(LIVE_SCHEMA)?;
    conn.execute_batch(LIVE_INDEXES)
}

pub fn load_file_watermarks(conn: &Connection) -> Result<HashMap<String, (i64, u64)>, String> {
    let mut stmt = conn.prepare("SELECT path, mtime_ms, size_bytes FROM files").map_err(|e| e.to_string())?;
    let rows = stmt
        .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?, r.get::<_, i64>(2)? as u64)))
        .map_err(|e| e.to_string())?;
    let mut out = HashMap::new();
    for (p, m, s) in rows.flatten() {
        out.insert(p, (m, s));
    }
    Ok(out)
}

pub fn finalize_session(data: &mut SessionData) {
    data.compactions.sort_by_key(|c| c.ts_ms);
    let mut indexed: Vec<(usize, TurnRow)> = data.turns.drain(..).enumerate().collect();
    indexed.sort_by_key(|(orig_idx, t)| (t.ts_ms, *orig_idx));
    let mut seq_map: HashMap<usize, usize> = HashMap::with_capacity(indexed.len());
    for (new_seq, (orig_idx, mut t)) in indexed.into_iter().enumerate() {
        seq_map.insert(orig_idx, new_seq);
        t.seq = new_seq;
        let tok_sum = t.input_tok + t.cache_read_tok + t.cache_write_5m_tok + t.cache_write_1h_tok;
        t.prompt_tok_est = t.prompt_tok_est.max(tok_sum);
        t.cache_hit_pct = if t.prompt_tok_est > 0 {
            (100.0 * t.cache_read_tok as f64) / t.prompt_tok_est as f64
        } else {
            0.0
        };
        data.turns.push(t);
    }

    for tool in &mut data.tools {
        if let Some(&mapped) = seq_map.get(&tool.turn_seq) {
            tool.turn_seq = mapped;
        }
    }

    let compaction_between = |a_ms: i64, b_ms: i64| -> bool {
        data.compactions.iter().any(|c| c.ts_ms > a_ms && c.ts_ms <= b_ms)
    };

    for i in 0..data.turns.len() {
        if i == 0 {
            data.turns[i].bust_reason = Some("cold".into());
            continue;
        }
        let (prev, cur) = data.turns.split_at_mut(i);
        let p = &prev[i - 1];
        let t = &mut cur[0];
        let gap = (t.ts_ms - p.ts_ms).max(0);
        t.gap_ms = Some(gap);
        // When >=75% of the previous turn's prefix hit cache, a low cache_hit_pct is simply
        // large fresh tool output (e.g. parallel read_file bursts), not a KV cache bust.
        let prev_prefix_cached = p.prompt_tok_est >= 8_000
            && t.cache_read_tok >= (p.prompt_tok_est * 75) / 100;
        let busted = t.prompt_tok_est >= 4_000
            && !prev_prefix_cached
            && (t.cache_hit_pct < 50.0 || (p.prompt_tok_est >= 8_000 && t.cache_read_tok < (p.prompt_tok_est * 65) / 100));
        if busted {
            t.bust_reason = Some(if compaction_between(p.ts_ms, t.ts_ms) {
                "compaction".into()
            } else if t.model.is_some() && p.model.is_some() && t.model != p.model {
                "model_switch".into()
            } else if t.shape_hash.is_some() && p.shape_hash.is_some() && t.shape_hash != p.shape_hash {
                "shape_change".into()
            } else if gap > 300_000 {
                "ttl_gap".into()
            } else {
                "mid_session_bust".into()
            });
        }
    }

    let mut by_turn: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for (idx, tool) in data.tools.iter().enumerate() {
        by_turn.entry(tool.turn_seq).or_default().push(idx);
    }
    for (turn_seq, tool_indices) in by_turn {
        if turn_seq + 1 >= data.turns.len() || tool_indices.is_empty() {
            continue;
        }
        let cur = &data.turns[turn_seq];
        let next = &data.turns[turn_seq + 1];
        if compaction_between(cur.ts_ms, next.ts_ms) {
            continue;
        }
        let delta = (next.prompt_tok_est as i64 - cur.prompt_tok_est as i64 - cur.output_tok as i64).max(0);
        let sum_bytes: usize = tool_indices.iter().map(|&idx| data.tools[idx].result_bytes).sum();
        let n = tool_indices.len() as i64;
        for &idx in &tool_indices {
            let share = if sum_bytes > 0 {
                ((delta as f64) * (data.tools[idx].result_bytes as f64 / sum_bytes as f64)).round() as i64
            } else {
                delta / n
            };
            data.tools[idx].result_tok_delta = Some(share);
        }
    }

    let mut min_ts: Option<i64> = None;
    let mut max_ts: Option<i64> = None;
    let mut bump = |ts: i64| {
        if ts > 0 {
            min_ts = Some(min_ts.map_or(ts, |m| m.min(ts)));
            max_ts = Some(max_ts.map_or(ts, |m| m.max(ts)));
        }
    };
    for t in &data.turns {
        bump(t.ts_ms);
        if t.model.is_some() {
            data.model = t.model.clone();
        }
        if t.effort.is_some() {
            data.effort = t.effort.clone();
        }
    }
    for t in &data.tools {
        bump(t.ts_ms);
    }
    for c in &data.compactions {
        bump(c.ts_ms);
    }
    for p in &data.prompt_rows {
        bump(p.ts_ms);
    }
    data.started_ms = data.started_ms.or(min_ts);
    data.ended_ms = data.ended_ms.or(max_ts);

    // Sort prompts chronologically and attribute downstream turns/tokens/errors/busts per prompt.
    if !data.prompt_rows.is_empty() {
        data.prompt_rows.sort_by_key(|p| (p.ts_ms, p.seq));
        let agent_spawned = data.is_subagent
            || data
                .prompt_rows
                .first()
                .and_then(|p| p.plaintext.as_deref())
                .is_some_and(prompts::is_agent_spawned);
        let n = data.prompt_rows.len();
        let bounds: Vec<(i64, i64)> = (0..n)
            .map(|i| {
                let start = data.prompt_rows[i].ts_ms;
                let end = if i + 1 < n { data.prompt_rows[i + 1].ts_ms } else { i64::MAX };
                (start, end)
            })
            .collect();
        for (i, p) in data.prompt_rows.iter_mut().enumerate() {
            p.seq = i;
            p.is_human &= !agent_spawned;
            let (start, end) = bounds[i];
            let mut last_act = 0i64;
            for t in &data.turns {
                if t.ts_ms >= start && t.ts_ms < end {
                    if p.turn_seq.is_none() {
                        p.turn_seq = Some(t.seq);
                    }
                    p.turns_after += 1;
                    p.tokens_after += t.input_tok + t.cache_read_tok + t.cache_write_5m_tok + t.cache_write_1h_tok + t.output_tok;
                    p.uncached_after += t.input_tok + t.cache_write_5m_tok + t.cache_write_1h_tok;
                    if t.bust_reason.as_deref().is_some_and(|r| r != "cold") {
                        p.busts_after += 1;
                    }
                    last_act = last_act.max(t.ts_ms);
                }
            }
            for tc in &data.tools {
                if tc.ts_ms >= start && tc.ts_ms < end {
                    p.tool_calls_after += 1;
                    if tc.is_error {
                        p.tool_errors_after += 1;
                    }
                    last_act = last_act.max(tc.ts_ms);
                }
            }
            for c in &data.compactions {
                if c.ts_ms >= start && c.ts_ms < end {
                    p.compactions_after += 1;
                }
            }
            if last_act >= start && start > 0 {
                p.duration_ms = Some(last_act - start);
            }
        }
        data.prompts = data.prompts.max(data.prompt_rows.len() as u32);
    }
}

pub fn upsert_session(
    tx: &Transaction,
    file: &FileMeta,
    data: &SessionData,
    indexed_at: i64,
    key: Option<&PromptKey>,
) -> rusqlite::Result<()> {
    tx.execute("DELETE FROM turns WHERE session_id = ?1", [&data.id])?;
    tx.execute("DELETE FROM tool_calls WHERE session_id = ?1", [&data.id])?;
    tx.execute("DELETE FROM compactions WHERE session_id = ?1", [&data.id])?;
    tx.execute("DELETE FROM prompt_items WHERE session_id = ?1", [&data.id])?;
    tx.execute("DELETE FROM prompts WHERE session_id = ?1", [&data.id])?;
    tx.execute("DELETE FROM harness_errors WHERE session_id = ?1", [&data.id])?;

    {
        let mut st = tx.prepare_cached(
            "INSERT INTO turns (
                session_id, seq, harness, ts_ms, model, speed, effort,
                input_tok, cache_read_tok, cache_write_5m_tok, cache_write_1h_tok, output_tok, thinking_tok,
                context_window, prompt_tok_est, gap_ms, duration_ms, ttft_ms,
                shape_hash, cache_hit_pct, bust_reason, quota_used_pct,
                stop_reason, thinking_ms, skill, cache_ttl, cache_breakpoints, api_error_status,
                sys_tok, tools_tok, skills_tok, rules_tok, mcp_tok, subagents_tok, chat_tok
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26, ?27, ?28, ?29, ?30, ?31, ?32, ?33, ?34, ?35)",
        )?;
        for t in &data.turns {
            st.execute(params![
                data.id,
                t.seq as i64,
                data.harness,
                t.ts_ms,
                t.model,
                t.speed,
                t.effort,
                t.input_tok as i64,
                t.cache_read_tok as i64,
                t.cache_write_5m_tok as i64,
                t.cache_write_1h_tok as i64,
                t.output_tok as i64,
                t.thinking_tok as i64,
                t.context_window.map(|v| v as i64),
                t.prompt_tok_est as i64,
                t.gap_ms,
                t.duration_ms,
                t.ttft_ms,
                t.shape_hash,
                t.cache_hit_pct,
                t.bust_reason,
                t.quota_used_pct,
                t.stop_reason,
                t.thinking_ms,
                t.skill,
                t.cache_ttl,
                t.cache_breakpoints.map(i64::from),
                t.api_error_status,
                t.sys_tok.map(|v| v as i64),
                t.tools_tok.map(|v| v as i64),
                t.skills_tok.map(|v| v as i64),
                t.rules_tok.map(|v| v as i64),
                t.mcp_tok.map(|v| v as i64),
                t.subagents_tok.map(|v| v as i64),
                t.chat_tok.map(|v| v as i64),
            ])?;
        }
    }

    {
        let mut st = tx.prepare_cached(
            "INSERT INTO tool_calls (
                session_id, turn_seq, harness, ts_ms, tool_name, mcp_server,
                target_hash, arg_bytes, result_bytes, result_tok_delta, duration_ms, is_error, denied, read_path
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
        )?;
        for tc in &data.tools {
            st.execute(params![
                data.id,
                tc.turn_seq as i64,
                data.harness,
                tc.ts_ms,
                tc.tool_name,
                tc.mcp_server,
                tc.target_hash,
                tc.arg_bytes as i64,
                tc.result_bytes as i64,
                tc.result_tok_delta,
                tc.duration_ms,
                i64::from(tc.is_error),
                i64::from(tc.denied),
                tc.read_path,
            ])?;
        }
    }

    {
        let mut st = tx.prepare_cached(
            "INSERT INTO compactions (
                session_id, harness, ts_ms, trigger, pre_tokens, post_tokens, dropped_tokens, duration_ms
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        )?;
        for c in &data.compactions {
            st.execute(params![
                data.id,
                data.harness,
                c.ts_ms,
                c.trigger,
                c.pre_tokens.map(|v| v as i64),
                c.post_tokens.map(|v| v as i64),
                c.dropped_tokens.map(|v| v as i64),
                c.duration_ms,
            ])?;
        }
    }

    if !data.shapes.is_empty() {
        let mut st = tx.prepare_cached(
            "INSERT OR REPLACE INTO shapes (shape_hash, harness, system_bytes, tools_count, mcp_tools_count, tool_names)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        )?;
        for sh in &data.shapes {
            st.execute(params![
                sh.shape_hash,
                sh.harness,
                sh.system_bytes as i64,
                sh.tools_count as i64,
                sh.mcp_tools_count as i64,
                sh.tool_names,
            ])?;
        }
    }

    if !data.prompt_items.is_empty() {
        let mut st = tx.prepare_cached(
            "INSERT OR REPLACE INTO prompt_items (session_id, harness, category, name, tokens)
             VALUES (?1, ?2, ?3, ?4, ?5)",
        )?;
        for pi in &data.prompt_items {
            st.execute(params![data.id, data.harness, pi.category, pi.name, pi.tokens as i64])?;
        }
    }

    if !data.prompt_rows.is_empty() {
        let mut st = tx.prepare_cached(
            "INSERT OR REPLACE INTO prompts (
                session_id, seq, harness, ts_ms, turn_seq, is_human,
                char_len, line_count, has_code, has_paste, is_slash, is_question,
                after_interrupt, redacted, text_hash,
                turns_after, tokens_after, uncached_after, tool_calls_after, tool_errors_after,
                busts_after, compactions_after, duration_ms, text_enc
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24)",
        )?;
        for p in &data.prompt_rows {
            let text_enc: Option<Vec<u8>> = match (key, p.plaintext.as_deref()) {
                (Some(k), Some(txt)) => Some(
                    k.encrypt(&data.harness, &data.id, p.seq, txt)
                        .map_err(|e| rusqlite::Error::ToSqlConversionFailure(e.into()))?,
                ),
                _ => None,
            };
            st.execute(params![
                data.id,
                p.seq as i64,
                data.harness,
                p.ts_ms,
                p.turn_seq.map(|v| v as i64),
                i64::from(p.is_human),
                p.char_len as i64,
                p.line_count as i64,
                i64::from(p.has_code),
                i64::from(p.has_paste),
                i64::from(p.is_slash),
                i64::from(p.is_question),
                i64::from(p.after_interrupt),
                i64::from(p.redacted),
                p.text_hash,
                i64::from(p.turns_after),
                p.tokens_after as i64,
                p.uncached_after as i64,
                i64::from(p.tool_calls_after),
                i64::from(p.tool_errors_after),
                i64::from(p.busts_after),
                i64::from(p.compactions_after),
                p.duration_ms,
                text_enc,
            ])?;
        }
    }

    if !data.errors.is_empty() {
        let mut st = tx.prepare_cached(
            "INSERT INTO harness_errors (harness, ts_ms, session_id, level, target, status_code, kind)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        )?;
        for err in &data.errors {
            st.execute(params![data.harness, err.ts_ms, data.id, err.level, err.target, err.status_code, err.kind])?;
        }
    }

    let tool_errors = data.tools.iter().filter(|t| t.is_error).count() as i64;
    tx.execute(
        "INSERT OR REPLACE INTO sessions (
            id, harness, project, parent_id, is_subagent, cli_version, model, effort,
            started_ms, ended_ms, turns, compactions, tool_calls, tool_errors, interrupts, hook_count, hook_ms,
            prompts, api_ms, api_no_retry_ms, tool_ms, lines_added, lines_removed, api_errors, permission_denials, plan_handoffs
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26)",
        params![
            data.id,
            data.harness,
            data.project,
            data.parent_id,
            i64::from(data.is_subagent),
            data.cli_version,
            data.model,
            data.effort,
            data.started_ms,
            data.ended_ms,
            data.turns.len() as i64,
            data.compactions.len() as i64,
            data.tools.len() as i64,
            tool_errors,
            i64::from(data.interrupts),
            i64::from(data.hook_count),
            data.hook_ms as i64,
            i64::from(data.prompts),
            data.api_ms as i64,
            data.api_no_retry_ms as i64,
            data.tool_ms as i64,
            data.lines_added as i64,
            data.lines_removed as i64,
            i64::from(data.api_errors),
            i64::from(data.permission_denials),
            i64::from(data.plan_handoffs),
        ],
    )?;

    tx.execute(
        "INSERT OR REPLACE INTO files (path, harness, session_id, mtime_ms, size_bytes, indexed_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![file.path, file.harness, file.session_id, file.mtime_ms, file.size_bytes as i64, indexed_at],
    )?;
    Ok(())
}

pub fn resolve_quota_path(home: &Path) -> PathBuf {
    resolve_quota_path_with_env(home, |k| host_env(home, k))
}

pub fn resolve_quota_path_with_env(home: &Path, env_fn: impl Fn(&str) -> Option<OsString>) -> PathBuf {
    if let Some(override_path) = env_fn("TRAKA_QUOTA_CACHE").filter(|v| !v.is_empty()) {
        return PathBuf::from(override_path);
    }
    let stack_quota = agent_stack_dir_with_env(home, &env_fn).join("quota.json");
    if stack_quota.is_file() {
        return stack_quota;
    }
    let legacy = home.join(".local/share/traka/quota-cache.json");
    if legacy.is_file() {
        return legacy;
    }
    if stack_quota.parent().is_some_and(Path::is_dir) {
        return stack_quota;
    }
    legacy
}

pub fn ingest_quota_cache(conn: &Connection, home: &Path) -> usize {
    let path = resolve_quota_path(home);
    let Ok(mut file) = fs::File::open(&path) else { return 0 };
    let Ok(meta) = file.metadata() else { return 0 };
    let Some(mtime_ms) = meta.modified().ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .and_then(|d| i64::try_from(d.as_millis()).ok()) else { return 0 };
    let size = meta.len();
    let key = path.to_string_lossy();
    let unchanged: bool = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM files WHERE path=?1 AND harness='quota' AND mtime_ms=?2 AND size_bytes=?3)",
            params![key.as_ref(), mtime_ms, size as i64],
            |r| r.get(0),
        )
        .unwrap_or(false);
    if unchanged {
        return 0;
    }
    let mut raw = Vec::new();
    if file.read_to_end(&mut raw).is_err() {
        return 0;
    }
    let Some(inserted) = ingest_quota_snapshot_with_watermark(conn, &raw, Some((key.as_ref(), mtime_ms, size))) else {
        return 0;
    };
    inserted
}

/// Optional external quota cache JSON file (override via `TRAKA_QUOTA_CACHE`).
pub struct QuotaCache {
    home: PathBuf,
    pub path: PathBuf,
    stamp: Option<(PathBuf, u64, u64, SystemTime, u64)>,
}

impl QuotaCache {
    pub fn new(home: &Path) -> Self {
        let path = resolve_quota_path(home);
        Self { home: home.to_path_buf(), path, stamp: None }
    }

    pub fn ingest(&mut self, conn: &Connection) -> Option<usize> {
        self.path = resolve_quota_path(&self.home);
        let mut file = fs::File::open(&self.path).ok()?;
        let meta = file.metadata().ok()?;
        // Writers replace the cache atomically, so use the opened file's identity.
        let stamp = (self.path.clone(), meta.dev(), meta.ino(), meta.modified().ok()?, meta.len());
        if self.stamp.as_ref() == Some(&stamp) {
            return Some(0);
        }
        let mut raw = Vec::new();
        file.read_to_end(&mut raw).ok()?;
        let mtime_ms = stamp.3.duration_since(UNIX_EPOCH).ok().and_then(|d| i64::try_from(d.as_millis()).ok());
        let key = self.path.to_string_lossy();
        let wm = mtime_ms.map(|m| (key.as_ref(), m, stamp.4));
        let inserted = ingest_quota_snapshot_with_watermark(conn, &raw, wm)?;
        self.stamp = Some(stamp);
        Some(inserted)
    }
}

fn ingest_quota_snapshot_with_watermark(
    conn: &Connection,
    raw: &[u8],
    watermark: Option<(&str, i64, u64)>,
) -> Option<usize> {
    let v: Value = serde_json::from_slice(raw).ok()?;
    let accounts = v.get("accounts").and_then(Value::as_object)?;
    let tx = conn.unchecked_transaction().ok()?;
    let mut inserted = 0;
    {
        let mut stmt = tx.prepare_cached(
            "INSERT OR IGNORE INTO quota_samples (ts_ms, provider, window_label, pct_left) VALUES (?1, ?2, ?3, ?4)",
        ).ok()?;
        for row in accounts.values() {
            if row.get("active").and_then(Value::as_bool) != Some(true) {
                continue;
            }
            let Some(provider) = row.get("provider").and_then(Value::as_str) else { continue };
            let observed = row.get("window_observed").and_then(Value::as_object);
            let fetched_at = row.get("fetched_at").and_then(Value::as_i64);
            for w in row.get("windows").and_then(Value::as_array).into_iter().flatten() {
                let (Some(label), Some(left)) = (w.get("label").and_then(Value::as_str), w.get("left").and_then(Value::as_f64)) else {
                    continue;
                };
                let Some(ts_ms) = observed.and_then(|times| times.get(label)).and_then(Value::as_i64)
                    .or(fetched_at).and_then(|ts| ts.checked_mul(1_000)) else { continue };
                inserted += stmt.execute(params![ts_ms, provider, label, left]).ok()?;
            }
        }
    }
    if let Some((path, mtime_ms, size)) = watermark {
        let has_files: bool = tx
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name='files')",
                [],
                |r| r.get(0),
            )
            .unwrap_or(false);
        if has_files {
            let _ = tx.execute(
                "INSERT OR REPLACE INTO files (path, harness, session_id, mtime_ms, size_bytes, indexed_at)
                 VALUES (?1, 'quota', '', ?2, ?3, ?4)",
                params![path, mtime_ms, size as i64, Timestamp::now().as_millisecond()],
            );
        }
    }
    tx.commit().ok()?;
    Some(inserted)
}

fn is_uuid_36(s: &str) -> bool {
    s.len() == 36
        && s.bytes().enumerate().all(|(i, b)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                b == b'-'
            } else {
                b.is_ascii_hexdigit()
            }
        })
}

pub fn normalize_context_sid(session_id: &str) -> String {
    let rest = if let Some(t3_rest) = session_id.strip_prefix("t3:") {
        t3_rest.split_once(':').map_or(t3_rest, |(_, sid)| sid)
    } else if let Some(c) = session_id.strip_prefix("claude:") {
        c.rsplit('/').next().unwrap_or(c)
    } else if let Some(a) = session_id.strip_prefix("agy:") {
        a
    } else if let Some(cx) = session_id.strip_prefix("codex:") {
        if cx.starts_with("rollout-") && cx.len() > 37 && cx.as_bytes()[cx.len() - 37] == b'-' {
            let tail = &cx[cx.len() - 36..];
            if is_uuid_36(tail) {
                return tail.to_owned();
            }
        }
        cx
    } else {
        session_id
    };
    rest.to_owned()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FileStamp {
    dev: u64,
    ino: u64,
    mtime: i64,
    mtime_nsec: i64,
    len: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct WalStamp {
    file: FileStamp,
    header: Option<[u8; 32]>,
    tail: Option<[u8; 32]>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ShmStamp {
    dev: u64,
    ino: u64,
    len: u64,
    hdr: [u8; 48],
    n_backfill: [u8; 4],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ContextWatermark {
    db_file: FileStamp,
    db_header: Option<[u8; 20]>,
    wal: Option<WalStamp>,
    shm: Option<ShmStamp>,
    conn_addr: usize,
    data_version: i64,
    total_changes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DbKey {
    path: PathBuf,
    dev: u64,
    ino: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CachedContextWatermark {
    db_key: DbKey,
    watermark: ContextWatermark,
    target_stamp: FileStamp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ContextPublishOutcome {
    Disabled,
    SkippedWatermark,
    SkippedUnchanged,
    Written,
}

fn context_watermarks() -> &'static Mutex<HashMap<PathBuf, CachedContextWatermark>> {
    static CACHE: OnceLock<Mutex<HashMap<PathBuf, CachedContextWatermark>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn file_stamp_from_meta(m: &fs::Metadata) -> Option<FileStamp> {
    m.is_file().then_some(FileStamp {
        dev: m.dev(),
        ino: m.ino(),
        mtime: m.mtime(),
        mtime_nsec: m.mtime_nsec(),
        len: m.len(),
    })
}

fn target_file_stamp(path: &Path) -> Option<FileStamp> {
    let m = fs::metadata(path).ok()?;
    file_stamp_from_meta(&m)
}

fn sidecar_path(db_path: &Path, suffix: &str) -> PathBuf {
    let mut s = db_path.as_os_str().to_os_string();
    s.push(suffix);
    PathBuf::from(s)
}

fn current_db_key(conn: &Connection) -> Option<DbKey> {
    let raw = conn.path()?;
    if raw.is_empty() || raw == ":memory:" {
        return None;
    }
    let path = PathBuf::from(raw);
    let m = fs::metadata(&path).ok()?;
    m.is_file().then_some(DbKey {
        path,
        dev: m.dev(),
        ino: m.ino(),
    })
}

fn read_wal_stamp(db_path: &Path) -> Option<Option<WalStamp>> {
    let wal_path = sidecar_path(db_path, "-wal");
    let file = match File::open(&wal_path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Some(None),
        Err(_) => return None,
    };
    let meta = file.metadata().ok()?;
    let stamp = file_stamp_from_meta(&meta)?;
    let (header, tail) = if stamp.len >= 32 {
        let mut hdr = [0u8; 32];
        file.read_exact_at(&mut hdr, 0).ok()?;
        let mut end = [0u8; 32];
        file.read_exact_at(&mut end, stamp.len - 32).ok()?;
        (Some(hdr), Some(end))
    } else if stamp.len == 0 {
        (None, None)
    } else {
        return None;
    };
    Some(Some(WalStamp {
        file: stamp,
        header,
        tail,
    }))
}

fn read_shm_stamp(db_path: &Path) -> Option<Option<ShmStamp>> {
    let shm_path = sidecar_path(db_path, "-shm");
    let file = match File::open(&shm_path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Some(None),
        Err(_) => return None,
    };
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.len() < 100 {
        return None;
    }
    let mut buf = [0u8; 100];
    file.read_exact_at(&mut buf, 0).ok()?;
    // SQLite writes two identical 48-byte WalIndexHdr copies (0..48 and 48..96).
    // A mismatch means a writer is mid-update; bypass the cache rather than caching a torn state.
    if buf[..48] != buf[48..96] {
        return None;
    }
    let mut hdr = [0u8; 48];
    hdr.copy_from_slice(&buf[..48]);
    let mut n_backfill = [0u8; 4];
    n_backfill.copy_from_slice(&buf[96..100]);
    Some(Some(ShmStamp {
        dev: meta.dev(),
        ino: meta.ino(),
        len: meta.len(),
        hdr,
        n_backfill,
    }))
}

fn read_db_watermark(conn: &Connection) -> Option<(DbKey, ContextWatermark)> {
    // Bypass cache inside an active transaction so uncommitted writes or later ROLLBACKs are never cached.
    if !conn.is_autocommit() {
        return None;
    }
    let db_key = current_db_key(conn)?;
    // O(1) read check refreshes data_version on cross-connection writes and ensures WAL/SHM state is current.
    let data_version: i64 = conn
        .query_row("PRAGMA data_version", [], |r| r.get(0))
        .ok()?;
    let total_changes = conn.total_changes();

    let db_handle = File::open(&db_key.path).ok()?;
    let db_meta = db_handle.metadata().ok()?;
    let db_file = file_stamp_from_meta(&db_meta)?;
    if db_file.dev != db_key.dev || db_file.ino != db_key.ino {
        return None;
    }
    let db_header = if db_file.len >= 44 {
        let mut hdr = [0u8; 20];
        db_handle.read_exact_at(&mut hdr, 24).ok()?;
        Some(hdr)
    } else if db_file.len == 0 {
        None
    } else {
        return None;
    };

    let wal = read_wal_stamp(&db_key.path)?;
    let shm = read_shm_stamp(&db_key.path)?;

    Some((
        db_key,
        ContextWatermark {
            db_file,
            db_header,
            wal,
            shm,
            conn_addr: conn as *const Connection as usize,
            data_version,
            total_changes,
        },
    ))
}

fn store_context_watermark(
    target: PathBuf,
    db_key: DbKey,
    watermark: ContextWatermark,
    target_stamp: FileStamp,
) {
    let mut cache = context_watermarks().lock().unwrap_or_else(|e| e.into_inner());
    cache.insert(
        target,
        CachedContextWatermark {
            db_key,
            watermark,
            target_stamp,
        },
    );
}

pub fn publish_context(conn: &Connection, home: &Path) -> Result<bool, String> {
    publish_context_with_env(conn, home, |k| host_env(home, k))
}

pub fn publish_context_with_env(
    conn: &Connection,
    home: &Path,
    env_fn: impl Fn(&str) -> Option<OsString>,
) -> Result<bool, String> {
    Ok(publish_context_inner(conn, home, env_fn)? == ContextPublishOutcome::Written)
}

fn publish_context_inner(
    conn: &Connection,
    home: &Path,
    env_fn: impl Fn(&str) -> Option<OsString>,
) -> Result<ContextPublishOutcome, String> {
    let dir = agent_stack_dir_with_env(home, &env_fn);
    let forced = env_fn("TRAKA_PUBLISH_CONTEXT").is_some_and(|v| v == OsStr::new("1"));
    if !dir.is_dir() && !forced {
        return Ok(ContextPublishOutcome::Disabled);
    }
    if !dir.is_dir() {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&dir)
            .map_err(|e| format!("create {}: {e}", dir.display()))?;
    }

    let target = dir.join("context.json");
    let db_watermark = read_db_watermark(conn);
    if let (Some(stamp), Some((db_key, wm))) = (target_file_stamp(&target), &db_watermark) {
        let cache = context_watermarks().lock().unwrap_or_else(|e| e.into_inner());
        if cache.get(&target).is_some_and(|c| {
            &c.db_key == db_key && &c.watermark == wm && c.target_stamp == stamp
        }) {
            return Ok(ContextPublishOutcome::SkippedWatermark);
        }
    }

    let has_turns: bool = conn
        .query_row("SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name='turns')", [], |r| r.get(0))
        .unwrap_or(false);
    let has_otel: bool = conn
        .query_row("SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name='otel_events')", [], |r| r.get(0))
        .unwrap_or(false);

    let mut by_sid: HashMap<String, (u64, i64)> = HashMap::new();
    if has_turns {
        // Scan recent turns in descending timestamp order to collect at least 64 active sessions quickly via idx_turns_ts.
        if let Ok(mut st) = conn.prepare(
            "SELECT session_id, seq, prompt_tok_est, ts_ms
             FROM turns
             WHERE prompt_tok_est > 0
             ORDER BY ts_ms DESC, seq DESC
             LIMIT 4096",
        ) {
            let mut seen_raw: HashMap<String, usize> = HashMap::new();
            if let Ok(rows) = st.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, i64>(1)? as usize,
                    r.get::<_, i64>(2)?.max(0) as u64,
                    r.get::<_, i64>(3)?,
                ))
            }) {
                for (raw_sid, seq, tok, ts_ms) in rows.flatten() {
                    if let Some(&best_seq) = seen_raw.get(&raw_sid) {
                        if seq <= best_seq {
                            continue;
                        }
                    }
                    seen_raw.insert(raw_sid.clone(), seq);
                    let sid = normalize_context_sid(&raw_sid);
                    if sid.is_empty() {
                        continue;
                    }
                    match by_sid.get(&sid) {
                        Some(&(_, prev_ts)) if prev_ts >= ts_ms => {}
                        _ => {
                            by_sid.insert(sid, (tok, ts_ms));
                        }
                    }
                    if seen_raw.len() >= 128 && by_sid.len() >= 96 {
                        break;
                    }
                }
            }
        }
    }

    if has_otel {
        if let Ok(mut st) = conn.prepare(
            "SELECT ts_ms, harness, attrs_json FROM otel_events
             WHERE attrs_json IS NOT NULL
             ORDER BY id DESC LIMIT 2048",
        ) {
            if let Ok(rows) = st.query_map([], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, Option<String>>(1)?,
                    r.get::<_, String>(2)?,
                ))
            }) {
                for (ts_ms, harness, attrs_raw) in rows.flatten() {
                    let Ok(attrs) = serde_json::from_str::<Value>(&attrs_raw) else { continue };
                    let Some(sid) = attrs
                        .get("session.id")
                        .or_else(|| attrs.get("conversation.id"))
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                    else {
                        continue;
                    };
                    let est = if harness.as_deref() == Some("codex") || attrs.get("input_token_count").is_some() {
                        let inp = attrs.get("input_token_count").and_then(Value::as_u64).unwrap_or(0);
                        let cached = attrs.get("cached_token_count").and_then(Value::as_u64).unwrap_or(0);
                        inp.max(cached)
                    } else {
                        let inp = attrs.get("input_tokens").and_then(Value::as_u64).unwrap_or(0);
                        let cr = attrs.get("cache_read_tokens").and_then(Value::as_u64).unwrap_or(0);
                        let cw = attrs.get("cache_creation_tokens").and_then(Value::as_u64).unwrap_or(0);
                        inp + cr + cw
                    };
                    if est == 0 {
                        continue;
                    }
                    match by_sid.get(sid) {
                        Some(&(_, prev_ts)) if prev_ts >= ts_ms => {}
                        _ => {
                            by_sid.insert(sid.to_owned(), (est, ts_ms));
                        }
                    }
                }
            }
        }
    }

    let mut ranked: Vec<(String, u64, i64)> = by_sid
        .into_iter()
        .map(|(sid, (tok, ts))| (sid, tok, ts))
        .collect();
    ranked.sort_by(|a, b| b.2.cmp(&a.2).then_with(|| a.0.cmp(&b.0)));
    ranked.truncate(64);

    let fmt_iso = |ms: i64| -> String {
        Timestamp::from_millisecond(ms)
            .unwrap_or_else(|_| Timestamp::now())
            .to_string()
    };
    let now_str = Timestamp::now().to_string();
    let mut sessions_map = serde_json::Map::with_capacity(ranked.len());
    for (sid, prompt_tok_est, ts_ms) in ranked {
        sessions_map.insert(
            sid,
            json!({
                "prompt_tok_est": prompt_tok_est,
                "updated_at": fmt_iso(ts_ms),
            }),
        );
    }
    let payload = json!({
        "schema": 1,
        "updated_at": now_str,
        "sessions": sessions_map,
    });
    let mut bytes = serde_json::to_vec_pretty(&payload).map_err(|e| e.to_string())?;
    bytes.push(b'\n');

    if let Ok(mut existing_file) = File::open(&target) {
        let existing_stamp = existing_file
            .metadata()
            .ok()
            .and_then(|m| file_stamp_from_meta(&m));
        let mut existing = Vec::new();
        if existing_file.read_to_end(&mut existing).is_ok() {
            if let Ok(prev) = serde_json::from_slice::<Value>(&existing) {
                if prev.get("sessions") == payload.get("sessions") {
                    if let (Some(stamp), Some((db_key, wm))) = (existing_stamp, db_watermark) {
                        store_context_watermark(target, db_key, wm, stamp);
                    }
                    return Ok(ContextPublishOutcome::SkippedUnchanged);
                }
            }
        }
    }

    let tmp = dir.join(format!(".context.json.{}.tmp", std::process::id()));
    let mut f = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)
        .map_err(|e| format!("open {}: {e}", tmp.display()))?;
    let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    f.write_all(&bytes).map_err(|e| format!("write {}: {e}", tmp.display()))?;
    f.sync_all().map_err(|e| format!("sync {}: {e}", tmp.display()))?;
    let written_stamp = f.metadata().ok().and_then(|m| file_stamp_from_meta(&m));
    drop(f);
    fs::rename(&tmp, &target).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("rename {}: {e}", target.display())
    })?;
    if let (Some(stamp), Some((db_key, wm))) = (written_stamp, db_watermark) {
        store_context_watermark(target, db_key, wm, stamp);
    }
    Ok(ContextPublishOutcome::Written)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hot_window_and_session_queries_use_indexes() {
        let dir = std::env::temp_dir().join(format!("traka-indexes-{}", std::process::id()));
        let conn = open_db(&dir.join("trace.db")).unwrap();
        for sql in [
            "SELECT COUNT(*) FROM tool_calls WHERE ts_ms BETWEEN 1 AND 2",
            "SELECT SUM(input_tok) FROM turns WHERE ts_ms BETWEEN 1 AND 2",
            "SELECT COUNT(*) FROM sessions WHERE started_ms >= 1 AND started_ms < 2",
            "DELETE FROM compactions WHERE session_id = 'x'",
            "DELETE FROM harness_errors WHERE session_id = 'x'",
        ] {
            let plan: Vec<String> = conn.prepare(&format!("EXPLAIN QUERY PLAN {sql}")).unwrap()
                .query_map([], |r| r.get(3)).unwrap().map(Result::unwrap).collect();
            assert!(plan.iter().any(|p| p.starts_with("SEARCH")), "{sql}: {plan:?}");
        }
        drop(conn);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn covering_and_partial_indexes_eliminate_scans_and_migrate_v4_dbs() {
        let dir = std::env::temp_dir().join(format!("traka-cov-idx-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let db_path = dir.join("trace.db");
        let conn = open_db(&db_path).unwrap();

        let eqp = |c: &Connection, sql: &str| -> Vec<String> {
            c.prepare(&format!("EXPLAIN QUERY PLAN {sql}"))
                .unwrap()
                .query_map([], |r| r.get(3))
                .unwrap()
                .map(Result::unwrap)
                .collect()
        };

        // 1. tool_totals covering index in stats.rs
        let plan_tools = eqp(
            &conn,
            "SELECT harness,MIN(ts_ms) ts_ms,COUNT(*) n,SUM(is_error) errors
             FROM tool_calls WHERE ts_ms BETWEEN 100 AND 300 GROUP BY harness,ts_ms>=200",
        );
        assert!(
            plan_tools.iter().any(|p| p.contains("SEARCH tool_calls USING COVERING INDEX idx_tools_ts_harness_err")),
            "tool_totals EQP: {plan_tools:?}"
        );
        assert!(!plan_tools.iter().any(|p| p.contains("SCAN tool_calls")), "tool_totals EQP: {plan_tools:?}");

        // 2. friction permissions & slow_live_events covering index (zero SCAN live_events)
        for harness_clause in ["(NULL IS NULL OR harness = NULL)", "('agy' IS NULL OR harness = 'agy')"] {
            let plan_perm = eqp(
                &conn,
                &format!(
                    "SELECT harness,tool_name,COUNT(*) requests FROM live_events
                     WHERE ts_ms >= 100 AND ts_ms < 200 AND {harness_clause}
                       AND event LIKE '%permission%'
                     GROUP BY harness,tool_name ORDER BY requests DESC,harness,tool_name LIMIT 10"
                ),
            );
            assert!(
                plan_perm.iter().any(|p| p.contains("SEARCH live_events USING COVERING INDEX idx_live_events_ts_cov")),
                "permissions EQP: {plan_perm:?}"
            );
            assert!(!plan_perm.iter().any(|p| p.contains("SCAN live_events")), "permissions EQP: {plan_perm:?}");

            let plan_slow = eqp(
                &conn,
                &format!(
                    "WITH top AS (
                        SELECT id, MAX(IFNULL(duration_ms,0),IFNULL(wait_ms,0)) elapsed_ms
                        FROM live_events WHERE ts_ms >= 100 AND ts_ms < 200 AND {harness_clause}
                          AND MAX(IFNULL(duration_ms,0),IFNULL(wait_ms,0))>0
                        ORDER BY elapsed_ms DESC,ts_ms DESC,id DESC LIMIT 10)
                     SELECT l.ts_ms,l.harness,l.session_id,l.event,l.tool_name,l.duration_ms,l.wait_ms,top.elapsed_ms
                     FROM top JOIN live_events l USING(id)
                     ORDER BY top.elapsed_ms DESC,l.ts_ms DESC,l.id DESC LIMIT 10"
                ),
            );
            assert!(
                plan_slow.iter().any(|p| p.contains("SEARCH live_events USING COVERING INDEX idx_live_events_ts_cov")),
                "slow_live_events EQP: {plan_slow:?}"
            );
            assert!(
                !plan_slow.iter().any(|p| p.contains("SCAN live_events") || p.contains("SCAN l")),
                "slow_live_events EQP: {plan_slow:?}"
            );
        }

        // 3. doctor.rs O(1) MAX(indexed_at)
        let plan_files = eqp(&conn, "SELECT MAX(indexed_at) FROM files");
        assert!(
            plan_files.iter().any(|p| p.contains("SEARCH files USING COVERING INDEX idx_files_indexed_at")),
            "files MAX(indexed_at) EQP: {plan_files:?}"
        );

        // 4. t3::prune O(1) partial index seek (zero SCAN t3_events)
        for prune_sql in [
            "SELECT EXISTS(SELECT 1 FROM t3_events WHERE ts_ms < 1000
               AND event NOT IN ('provider.turn.trace', 'provider.tool.trace') LIMIT 1)",
            "DELETE FROM t3_events WHERE id IN (
               SELECT id FROM t3_events WHERE ts_ms < 1000
                 AND event NOT IN ('provider.turn.trace', 'provider.tool.trace')
               LIMIT 5000)",
        ] {
            let plan_t3 = eqp(&conn, prune_sql);
            assert!(
                plan_t3.iter().any(|p| p.contains("SEARCH t3_events USING") && p.contains("idx_t3_prunable_ts (ts_ms<?)")),
                "{prune_sql} EQP: {plan_t3:?}"
            );
            assert!(!plan_t3.iter().any(|p| p.contains("SCAN t3_events")), "{prune_sql} EQP: {plan_t3:?}");
        }

        // 5. Existing v4 DB missing the new indexes rebuilds them on open_db
        conn.execute_batch(
            "DROP INDEX idx_tools_ts_harness_err;
             DROP INDEX idx_live_events_ts_cov;
             DROP INDEX idx_files_indexed_at;
             DROP INDEX idx_t3_prunable_ts;",
        )
        .unwrap();
        assert!(!has_perf_indexes(&conn).unwrap());
        drop(conn);

        let migrated = open_db(&db_path).unwrap();
        assert!(has_perf_indexes(&migrated).unwrap());
        drop(migrated);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn quota_cache_records_fresh_windows_and_retries_failed_snapshots() {
        let dir = std::env::temp_dir().join(format!("traka-quota-{}", std::process::id()));
        let db_path = dir.join("trace.db");
        let mut cache = QuotaCache::new(&dir);
        fs::create_dir_all(cache.path.parent().unwrap()).unwrap();
        let conn = open_db(&db_path).unwrap();
        conn.busy_timeout(std::time::Duration::from_millis(25)).unwrap();
        let mut writer = open_db(&db_path).unwrap();
        let pending = cache.path.with_extension("tmp");
        let mut snapshot = serde_json::json!({"accounts": {
            "agy": {"active": true, "provider": "antigravity", "fetched_at": 123,
                "window_observed": {"Gemini 5h": 120}, "windows": [
                    {"label": "Gemini 5h", "left": 0.0}, {"label": "Gemini 7d", "left": 70.0}]},
            "inactive": {"active": false, "provider": "codex", "fetched_at": 123,
                "windows": [{"label": "5h", "left": 90.0}]}
        }});
        let replace_path = cache.path.clone();
        let replace = move |raw: &[u8]| {
            fs::write(&pending, raw).unwrap();
            fs::rename(&pending, &replace_path).unwrap();
        };
        assert_eq!(cache.ingest(&conn), None);
        replace(snapshot.to_string().as_bytes());
        assert_eq!(cache.ingest(&conn), Some(2));
        assert_eq!(cache.ingest(&conn), Some(0));
        replace(b"{");
        assert_eq!(cache.ingest(&conn), None);

        snapshot["accounts"]["agy"]["fetched_at"] = 124.into();
        snapshot["accounts"]["agy"]["windows"][1]["left"] = 69.0.into();
        replace(snapshot.to_string().as_bytes());
        let tx = writer.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate).unwrap();
        assert_eq!(cache.ingest(&conn), None);
        tx.rollback().unwrap();
        assert_eq!(cache.ingest(&conn), Some(1));

        let mut stmt = conn.prepare("SELECT ts_ms, provider, window_label, pct_left FROM quota_samples ORDER BY ts_ms").unwrap();
        let rows = stmt.query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?, r.get::<_, f64>(3)?)))
            .unwrap().collect::<Result<Vec<_>, _>>().unwrap();
        assert_eq!(rows, vec![
            (120_000, "antigravity".into(), "Gemini 5h".into(), 0.0),
            (123_000, "antigravity".into(), "Gemini 7d".into(), 70.0),
            (124_000, "antigravity".into(), "Gemini 7d".into(), 69.0),
        ]);
        drop(stmt);
        drop(conn);
        drop(writer);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn bust_classification_and_tool_delta() {
        let mut s = SessionData { id: "claude:x".into(), harness: "claude".into(), ..Default::default() };
        s.turns.push(TurnRow { ts_ms: 1_000, model: Some("opus".into()), input_tok: 5_000, cache_write_5m_tok: 5_000, output_tok: 100, shape_hash: Some("a".into()), ..Default::default() });
        s.turns.push(TurnRow { ts_ms: 10_000, model: Some("opus".into()), input_tok: 20, cache_read_tok: 12_000, output_tok: 50, shape_hash: Some("a".into()), ..Default::default() });
        s.turns.push(TurnRow { ts_ms: 20_000, model: Some("opus".into()), input_tok: 2_000, cache_write_5m_tok: 10_000, cache_read_tok: 1_000, output_tok: 50, shape_hash: Some("b".into()), ..Default::default() });
        s.tools.push(ToolRow { turn_seq: 0, ts_ms: 1_000, tool_name: "Read".into(), result_bytes: 1_000, ..Default::default() });
        s.tools.push(ToolRow { turn_seq: 0, ts_ms: 1_000, tool_name: "Bash".into(), result_bytes: 3_000, ..Default::default() });
        finalize_session(&mut s);

        assert_eq!(s.turns[0].bust_reason.as_deref(), Some("cold"));
        assert_eq!(s.turns[1].bust_reason, None);
        assert_eq!(s.turns[2].bust_reason.as_deref(), Some("shape_change"));
        assert_eq!(s.tools[0].result_tok_delta, Some(480));
        assert_eq!(s.tools[1].result_tok_delta, Some(1440));
    }

    #[test]
    fn t3_envelopes_in_mixed_session_keep_only_user_messages_human() {
        let messages = [
            "Delegated task node:delegated-task:123\nRun the tests",
            "Please review the change",
            "Context handoff (manual_context):\nProvider context handoff from another thread",
            "[T3 Code: the agent in T3 thread \"abc\" sent this message, not the user.]\n\nDone",
            "Context handoff (manual_context):\nProvider context handoff\n\nUser message:\nWhat changed?",
            "Explain the Delegated task node:delegated-task: prefix",
        ];
        let mut s = SessionData { id: "codex:mixed".into(), harness: "codex".into(), ..Default::default() };
        for (seq, msg) in messages.iter().enumerate() {
            s.prompt_rows.push(prompts::build_prompt(msg, seq as i64, seq, false).unwrap());
        }
        finalize_session(&mut s);
        assert_eq!(s.prompt_rows[4].plaintext.as_deref(), Some("What changed?"));

        let mut conn = Connection::open_in_memory().unwrap();
        init_schema(&conn).unwrap();
        let file = FileMeta { path: "mixed.jsonl".into(), harness: s.harness.clone(), session_id: s.id.clone(), mtime_ms: 1, size_bytes: 1 };
        let tx = conn.transaction().unwrap();
        upsert_session(&tx, &file, &s, 1, None).unwrap();
        tx.commit().unwrap();
        let mut st = conn.prepare("SELECT is_human FROM prompts ORDER BY seq").unwrap();
        let stored = st.query_map([], |r| r.get::<_, bool>(0)).unwrap().collect::<rusqlite::Result<Vec<_>>>().unwrap();
        assert_eq!(stored, [false, true, false, false, true, true]);
    }

    #[test]
    fn encrypted_prompts_upsert_and_outcome_attribution() {
        let dir = std::env::temp_dir().join(format!("traka-prompts-db-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let db_path = dir.join("trace.db");
        let mut conn = open_db(&db_path).unwrap();
        let key = PromptKey::from_bytes([0x77; 32]);

        let mut s = SessionData { id: "claude:enc1".into(), harness: "claude".into(), project: Some("/w/app".into()), ..Default::default() };
        s.prompt_rows.push(prompts::build_prompt("fix the auth bug with sk-ant-api03-abcdefghijklmnopqrstuvwx", 1_000, 0, false).unwrap());
        s.prompt_rows.push(prompts::build_prompt("add unit test?", 10_000, 1, true).unwrap());
        s.turns.push(TurnRow { ts_ms: 2_000, model: Some("opus".into()), input_tok: 1_000, cache_write_5m_tok: 4_000, output_tok: 200, ..Default::default() });
        s.turns.push(TurnRow { ts_ms: 12_000, model: Some("opus".into()), input_tok: 500, cache_read_tok: 5_000, output_tok: 100, ..Default::default() });
        s.tools.push(ToolRow { turn_seq: 0, ts_ms: 3_000, tool_name: "Bash".into(), is_error: true, ..Default::default() });
        finalize_session(&mut s);

        assert_eq!(s.prompt_rows[0].turns_after, 1);
        assert_eq!(s.prompt_rows[0].uncached_after, 5_000);
        assert_eq!(s.prompt_rows[0].tool_errors_after, 1);
        assert!(s.prompt_rows[0].redacted);
        assert_eq!(s.prompt_rows[1].turns_after, 1);
        assert!(s.prompt_rows[1].is_question);
        assert!(s.prompt_rows[1].after_interrupt);

        let meta = FileMeta { path: "/tmp/enc1.jsonl".into(), harness: "claude".into(), session_id: s.id.clone(), mtime_ms: 1, size_bytes: 10 };
        let tx = conn.transaction().unwrap();
        upsert_session(&tx, &meta, &s, 20_000, Some(&key)).unwrap();
        tx.commit().unwrap();

        let (blob, red): (Vec<u8>, i64) = conn
            .query_row("SELECT text_enc, redacted FROM prompts WHERE session_id = 'claude:enc1' AND seq = 0", [], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap();
        assert_eq!(red, 1);
        assert!(!blob.windows(4).any(|w| w == b"auth"), "ciphertext must not contain plaintext");
        let plain = key.decrypt("claude", "claude:enc1", 0, &blob).unwrap();
        assert!(plain.contains("fix the auth bug"));
        assert!(!plain.contains("sk-ant-api03"));
        assert!(plain.contains("[REDACTED]"));

        // Verify file permissions were tightened to 0600 / 0700.
        assert_eq!(fs::metadata(&db_path).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(fs::metadata(&dir).unwrap().permissions().mode() & 0o777, 0o700);
        drop(conn);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn agent_stack_quota_path_resolution_and_context_publish() {
        let home = std::env::temp_dir().join(format!("traka-stack-db-{}", std::process::id()));
        let _ = fs::remove_dir_all(&home);
        fs::create_dir_all(&home).unwrap();

        // 1. Default legacy fallback when nothing exists
        assert_eq!(
            resolve_quota_path_with_env(&home, |_| None),
            home.join(".local/share/traka/quota-cache.json")
        );

        // 2. Legacy file exists
        let legacy = home.join(".local/share/traka/quota-cache.json");
        fs::create_dir_all(legacy.parent().unwrap()).unwrap();
        fs::write(&legacy, b"{}").unwrap();
        assert_eq!(resolve_quota_path_with_env(&home, |_| None), legacy);

        // 3. agent-stack/quota.json takes priority over legacy
        let xdg = home.join("xdg-state");
        let stack_dir = xdg.join("agent-stack");
        fs::create_dir_all(&stack_dir).unwrap();
        let stack_quota = stack_dir.join("quota.json");
        fs::write(&stack_quota, b"{}").unwrap();
        let env_xdg = |k: &str| match k {
            "XDG_STATE_HOME" => Some(xdg.as_os_str().to_os_string()),
            _ => None,
        };
        assert_eq!(resolve_quota_path_with_env(&home, env_xdg), stack_quota);

        // 4. TRAKA_QUOTA_CACHE env var takes top priority
        let custom = home.join("custom-quota.json");
        assert_eq!(
            resolve_quota_path_with_env(&home, |k| match k {
                "TRAKA_QUOTA_CACHE" => Some(custom.as_os_str().to_os_string()),
                "XDG_STATE_HOME" => Some(xdg.as_os_str().to_os_string()),
                _ => None,
            }),
            custom
        );

        // 5. Context publisher: skips when agent-stack dir absent and TRAKA_PUBLISH_CONTEXT!=1
        let conn = open_db(&home.join("trace.db")).unwrap();
        assert!(!publish_context_with_env(&conn, &home, |_| None).unwrap());
        assert!(!home.join(".local/state/agent-stack/context.json").exists());

        // Populate 70 sessions + 1 fresher live otel event to test 64-session cap & SID normalization
        for i in 0..68 {
            let sid = format!("claude:sess-{i:03}");
            conn.execute(
                "INSERT INTO turns (session_id, seq, harness, ts_ms, input_tok, cache_read_tok,
                 cache_write_5m_tok, cache_write_1h_tok, output_tok, thinking_tok, prompt_tok_est)
                 VALUES (?1, 0, 'claude', ?2, 100, 0, 0, 0, 10, 0, ?3)",
                params![sid, 1_700_000_000_000i64 + i * 1000, 1000 + i],
            )
            .unwrap();
        }
        conn.execute(
            "INSERT INTO turns (session_id, seq, harness, ts_ms, input_tok, cache_read_tok,
             cache_write_5m_tok, cache_write_1h_tok, output_tok, thinking_tok, prompt_tok_est)
             VALUES ('codex:rollout-2026-12-25T10-00-00-d1a04e82-d296-4739-92fd-2bdb21fa8617', 0, 'codex', 1700000900000, 100, 0, 0, 0, 10, 0, 42000)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO otel_events (ts_ms, harness, kind, name, attrs_json)
             VALUES (1700000950000, 'codex', 'log', 'codex.api_request',
             '{\"conversation.id\":\"d1a04e82-d296-4739-92fd-2bdb21fa8617\",\"input_token_count\":55000,\"cached_token_count\":40000}')",
            [],
        )
        .unwrap();

        // Publish via existing XDG agent-stack dir
        assert!(publish_context_with_env(&conn, &home, env_xdg).unwrap());
        // Second call without DB changes is a no-op
        assert!(!publish_context_with_env(&conn, &home, env_xdg).unwrap());

        let ctx_path = stack_dir.join("context.json");
        assert_eq!(fs::metadata(&ctx_path).unwrap().permissions().mode() & 0o777, 0o600);
        let parsed: Value = serde_json::from_slice(&fs::read(&ctx_path).unwrap()).unwrap();
        assert_eq!(parsed["schema"], 1);
        let sessions = parsed["sessions"].as_object().unwrap();
        assert_eq!(sessions.len(), 64);
        // Live otel_events updated the normalized Codex UUID from 42000 -> 55000
        assert_eq!(
            sessions["d1a04e82-d296-4739-92fd-2bdb21fa8617"]["prompt_tok_est"],
            55000
        );
        // Oldest claude sessions were evicted by the 64-session cap
        assert!(!sessions.contains_key("sess-000"));
        assert!(sessions.contains_key("sess-067"));

        // Forced publish via TRAKA_PUBLISH_CONTEXT=1 creates default agent-stack dir
        assert!(publish_context_with_env(&conn, &home, |k| match k {
            "TRAKA_PUBLISH_CONTEXT" => Some("1".into()),
            _ => None,
        })
        .unwrap());
        assert!(home.join(".local/state/agent-stack/context.json").is_file());

        drop(conn);
        fs::remove_dir_all(&home).unwrap();
    }

    #[test]
    fn publish_context_watermark_short_circuits_and_refreshes_on_changes() {
        let home = std::env::temp_dir().join(format!("traka-ctx-wm-{}", std::process::id()));
        let _ = fs::remove_dir_all(&home);
        let stack_dir = home.join("xdg-state/agent-stack");
        fs::create_dir_all(&stack_dir).unwrap();
        let xdg = home.join("xdg-state");
        let env_xdg = |k: &str| match k {
            "XDG_STATE_HOME" => Some(xdg.as_os_str().to_os_string()),
            _ => None,
        };

        let conn = open_db(&home.join("trace.db")).unwrap();

        conn.execute(
            "INSERT INTO turns (session_id, seq, harness, ts_ms, input_tok, cache_read_tok,
             cache_write_5m_tok, cache_write_1h_tok, output_tok, thinking_tok, prompt_tok_est)
             VALUES ('claude:sess-a', 0, 'claude', 1700000001000, 100, 0, 0, 0, 10, 0, 12000)",
            [],
        )
        .unwrap();

        // First publish writes context.json.
        assert_eq!(
            publish_context_inner(&conn, &home, env_xdg).unwrap(),
            ContextPublishOutcome::Written
        );
        let ctx_path = stack_dir.join("context.json");
        let parsed: Value = serde_json::from_slice(&fs::read(&ctx_path).unwrap()).unwrap();
        assert_eq!(parsed["sessions"]["sess-a"]["prompt_tok_est"], 12000);

        // Unchanged DB short-circuits via O(1) watermark without scanning tables.
        assert_eq!(
            publish_context_inner(&conn, &home, env_xdg).unwrap(),
            ContextPublishOutcome::SkippedWatermark
        );

        // Missing target file always bypasses the short-circuit and rewrites.
        fs::remove_file(&ctx_path).unwrap();
        assert_eq!(
            publish_context_inner(&conn, &home, env_xdg).unwrap(),
            ContextPublishOutcome::Written
        );
        assert!(ctx_path.is_file());
        assert_eq!(
            publish_context_inner(&conn, &home, env_xdg).unwrap(),
            ContextPublishOutcome::SkippedWatermark
        );

        // Externally corrupted context.json bypasses the short-circuit and rewrites.
        fs::write(&ctx_path, b"{corrupt json").unwrap();
        assert_eq!(
            publish_context_inner(&conn, &home, env_xdg).unwrap(),
            ContextPublishOutcome::Written
        );
        let parsed: Value = serde_json::from_slice(&fs::read(&ctx_path).unwrap()).unwrap();
        assert_eq!(parsed["sessions"]["sess-a"]["prompt_tok_est"], 12000);
        assert_eq!(
            publish_context_inner(&conn, &home, env_xdg).unwrap(),
            ContextPublishOutcome::SkippedWatermark
        );

        // Externally modified valid JSON with tampered session data triggers rewrite.
        fs::write(
            &ctx_path,
            b"{\"schema\":1,\"sessions\":{\"sess-a\":{\"prompt_tok_est\":1}}}\n",
        )
        .unwrap();
        assert_eq!(
            publish_context_inner(&conn, &home, env_xdg).unwrap(),
            ContextPublishOutcome::Written
        );
        let parsed: Value = serde_json::from_slice(&fs::read(&ctx_path).unwrap()).unwrap();
        assert_eq!(parsed["sessions"]["sess-a"]["prompt_tok_est"], 12000);
        assert_eq!(
            publish_context_inner(&conn, &home, env_xdg).unwrap(),
            ContextPublishOutcome::SkippedWatermark
        );

        // In-place UPDATE on turns refreshes context.json immediately.
        conn.execute(
            "UPDATE turns SET prompt_tok_est = 18500 WHERE session_id = 'claude:sess-a' AND seq = 0",
            [],
        )
        .unwrap();
        assert_eq!(
            publish_context_inner(&conn, &home, env_xdg).unwrap(),
            ContextPublishOutcome::Written
        );
        let parsed: Value = serde_json::from_slice(&fs::read(&ctx_path).unwrap()).unwrap();
        assert_eq!(parsed["sessions"]["sess-a"]["prompt_tok_est"], 18500);
        assert_eq!(
            publish_context_inner(&conn, &home, env_xdg).unwrap(),
            ContextPublishOutcome::SkippedWatermark
        );

        // New turn refreshes context.json immediately.
        conn.execute(
            "INSERT INTO turns (session_id, seq, harness, ts_ms, input_tok, cache_read_tok,
             cache_write_5m_tok, cache_write_1h_tok, output_tok, thinking_tok, prompt_tok_est)
             VALUES ('claude:sess-a', 1, 'claude', 1700000002000, 200, 0, 0, 0, 20, 0, 25000)",
            [],
        )
        .unwrap();
        assert_eq!(
            publish_context_inner(&conn, &home, env_xdg).unwrap(),
            ContextPublishOutcome::Written
        );
        let parsed: Value = serde_json::from_slice(&fs::read(&ctx_path).unwrap()).unwrap();
        assert_eq!(parsed["sessions"]["sess-a"]["prompt_tok_est"], 25000);
        assert_eq!(
            publish_context_inner(&conn, &home, env_xdg).unwrap(),
            ContextPublishOutcome::SkippedWatermark
        );

        // New session-bearing otel event refreshes context.json immediately.
        conn.execute(
            "INSERT INTO otel_events (ts_ms, harness, kind, name, attrs_json)
             VALUES (1700000003000, 'claude', 'log', 'claude_code.api_request',
             '{\"session.id\":\"d1a04e82-d296-4739-92fd-2bdb21fa8617\",\"input_tokens\":30000,\"cache_read_tokens\":3000}')",
            [],
        )
        .unwrap();
        assert_eq!(
            publish_context_inner(&conn, &home, env_xdg).unwrap(),
            ContextPublishOutcome::Written
        );
        let parsed: Value = serde_json::from_slice(&fs::read(&ctx_path).unwrap()).unwrap();
        assert_eq!(
            parsed["sessions"]["d1a04e82-d296-4739-92fd-2bdb21fa8617"]["prompt_tok_est"],
            33000
        );
        assert_eq!(
            publish_context_inner(&conn, &home, env_xdg).unwrap(),
            ContextPublishOutcome::SkippedWatermark
        );

        // Non-session otel event advances the cached watermark without rewriting, then next tick short-circuits.
        conn.execute(
            "INSERT INTO otel_events (ts_ms, harness, kind, name, attrs_json)
             VALUES (1700000004000, 'codex', 'metric', 'codex.turn.duration_ms', '{\"count\":1}')",
            [],
        )
        .unwrap();
        assert_eq!(
            publish_context_inner(&conn, &home, env_xdg).unwrap(),
            ContextPublishOutcome::SkippedUnchanged
        );
        assert_eq!(
            publish_context_inner(&conn, &home, env_xdg).unwrap(),
            ContextPublishOutcome::SkippedWatermark
        );

        // WAL checkpoint/reset re-caches cleanly and subsequent writes still invalidate.
        conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);").unwrap();
        assert_eq!(
            publish_context_inner(&conn, &home, env_xdg).unwrap(),
            ContextPublishOutcome::SkippedUnchanged
        );
        assert_eq!(
            publish_context_inner(&conn, &home, env_xdg).unwrap(),
            ContextPublishOutcome::SkippedWatermark
        );

        drop(conn);
        fs::remove_dir_all(&home).unwrap();
    }

    #[test]
    fn publish_context_watermark_detects_upsert_session_same_and_separate_conn() {
        let home = std::env::temp_dir().join(format!("traka-ctx-upsert-{}", std::process::id()));
        let _ = fs::remove_dir_all(&home);
        let stack_dir = home.join("xdg-state/agent-stack");
        fs::create_dir_all(&stack_dir).unwrap();
        let xdg = home.join("xdg-state");
        let env_xdg = |k: &str| match k {
            "XDG_STATE_HOME" => Some(xdg.as_os_str().to_os_string()),
            _ => None,
        };

        let db_path = home.join("trace.db");
        let mut conn1 = open_db(&db_path).unwrap();

        let make_session = |prompt_tok_est: u64, mtime_ms: i64| -> (FileMeta, SessionData) {
            let file = FileMeta {
                path: "/tmp/sess-upsert.jsonl".into(),
                harness: "claude".into(),
                session_id: "claude:sess-upsert".into(),
                mtime_ms,
                size_bytes: 512,
            };
            let data = SessionData {
                id: "claude:sess-upsert".into(),
                harness: "claude".into(),
                started_ms: Some(1700000001000),
                ended_ms: Some(1700000001000),
                turns: vec![TurnRow {
                    seq: 0,
                    ts_ms: 1700000001000,
                    input_tok: 100,
                    output_tok: 10,
                    prompt_tok_est,
                    ..TurnRow::default()
                }],
                ..SessionData::default()
            };
            (file, data)
        };

        let run_upsert = |conn: &mut Connection, prompt_tok_est: u64, mtime_ms: i64| {
            let (file, data) = make_session(prompt_tok_est, mtime_ms);
            let tx = conn.transaction().unwrap();
            upsert_session(&tx, &file, &data, mtime_ms, None).unwrap();
            tx.commit().unwrap();
        };

        // Initial upsert & publish.
        run_upsert(&mut conn1, 15000, 1700000001000);
        let initial_rowid: i64 = conn1
            .query_row(
                "SELECT rowid FROM turns WHERE session_id = 'claude:sess-upsert'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            publish_context_inner(&conn1, &home, env_xdg).unwrap(),
            ContextPublishOutcome::Written
        );
        let ctx_path = stack_dir.join("context.json");
        let read_tok = || -> u64 {
            let parsed: Value = serde_json::from_slice(&fs::read(&ctx_path).unwrap()).unwrap();
            parsed["sessions"]["sess-upsert"]["prompt_tok_est"]
                .as_u64()
                .unwrap()
        };
        assert_eq!(read_tok(), 15000);
        assert_eq!(
            publish_context_inner(&conn1, &home, env_xdg).unwrap(),
            ContextPublishOutcome::SkippedWatermark
        );

        // Same-connection upsert_session re-indexes the tail session via DELETE+INSERT with identical
        // turn count, ts_ms, and reused rowid, but updated prompt_tok_est.
        run_upsert(&mut conn1, 27000, 1700000002000);
        let same_conn_rowid: i64 = conn1
            .query_row(
                "SELECT rowid FROM turns WHERE session_id = 'claude:sess-upsert'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(same_conn_rowid, initial_rowid);
        assert_eq!(
            publish_context_inner(&conn1, &home, env_xdg).unwrap(),
            ContextPublishOutcome::Written
        );
        assert_eq!(read_tok(), 27000);
        assert_eq!(
            publish_context_inner(&conn1, &home, env_xdg).unwrap(),
            ContextPublishOutcome::SkippedWatermark
        );

        // Separate connection commits upsert_session with identical rowid/count/ts_ms;
        // publishing from conn1 immediately sees the update.
        let mut conn2 = open_db(&db_path).unwrap();
        run_upsert(&mut conn2, 39000, 1700000003000);
        let sep_conn_rowid: i64 = conn2
            .query_row(
                "SELECT rowid FROM turns WHERE session_id = 'claude:sess-upsert'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(sep_conn_rowid, initial_rowid);
        assert_eq!(
            publish_context_inner(&conn1, &home, env_xdg).unwrap(),
            ContextPublishOutcome::Written
        );
        assert_eq!(read_tok(), 39000);
        assert_eq!(
            publish_context_inner(&conn1, &home, env_xdg).unwrap(),
            ContextPublishOutcome::SkippedWatermark
        );

        // Separate connection commits upsert_session, then a brand-new connection (data_version=1,
        // total_changes=0) publishes and must NOT hit the stale cache entry.
        run_upsert(&mut conn2, 48000, 1700000004000);
        drop(conn2);
        drop(conn1);
        let conn3 = open_db(&db_path).unwrap();
        assert_eq!(
            publish_context_inner(&conn3, &home, env_xdg).unwrap(),
            ContextPublishOutcome::Written
        );
        assert_eq!(read_tok(), 48000);
        assert_eq!(
            publish_context_inner(&conn3, &home, env_xdg).unwrap(),
            ContextPublishOutcome::SkippedWatermark
        );

        drop(conn3);
        fs::remove_dir_all(&home).unwrap();
    }

    #[test]
    fn publish_context_watermark_switches_db_and_bypasses_memory_db() {
        let home = std::env::temp_dir().join(format!("traka-ctx-dbkey-{}", std::process::id()));
        let _ = fs::remove_dir_all(&home);
        let stack_dir = home.join("xdg-state/agent-stack");
        fs::create_dir_all(&stack_dir).unwrap();
        let xdg = home.join("xdg-state");
        let env_xdg = |k: &str| match k {
            "XDG_STATE_HOME" => Some(xdg.as_os_str().to_os_string()),
            _ => None,
        };
        let ctx_path = stack_dir.join("context.json");

        // Switching to a different DB file targeting the same context.json must refresh.
        let conn_a = open_db(&home.join("trace-a.db")).unwrap();
        conn_a
            .execute(
                "INSERT INTO turns (session_id, seq, harness, ts_ms, input_tok, cache_read_tok,
                 cache_write_5m_tok, cache_write_1h_tok, output_tok, thinking_tok, prompt_tok_est)
                 VALUES ('claude:sess-a', 0, 'claude', 1700000001000, 100, 0, 0, 0, 10, 0, 11000)",
                [],
            )
            .unwrap();
        assert_eq!(
            publish_context_inner(&conn_a, &home, env_xdg).unwrap(),
            ContextPublishOutcome::Written
        );
        assert_eq!(
            publish_context_inner(&conn_a, &home, env_xdg).unwrap(),
            ContextPublishOutcome::SkippedWatermark
        );

        let conn_b = open_db(&home.join("trace-b.db")).unwrap();
        conn_b
            .execute(
                "INSERT INTO turns (session_id, seq, harness, ts_ms, input_tok, cache_read_tok,
                 cache_write_5m_tok, cache_write_1h_tok, output_tok, thinking_tok, prompt_tok_est)
                 VALUES ('claude:sess-b', 0, 'claude', 1700000002000, 100, 0, 0, 0, 10, 0, 22000)",
                [],
            )
            .unwrap();
        assert_eq!(
            publish_context_inner(&conn_b, &home, env_xdg).unwrap(),
            ContextPublishOutcome::Written
        );
        let parsed: Value = serde_json::from_slice(&fs::read(&ctx_path).unwrap()).unwrap();
        let sessions = parsed["sessions"].as_object().unwrap();
        assert!(!sessions.contains_key("sess-a"));
        assert_eq!(sessions["sess-b"]["prompt_tok_est"], 22000);
        assert_eq!(
            publish_context_inner(&conn_b, &home, env_xdg).unwrap(),
            ContextPublishOutcome::SkippedWatermark
        );

        // Distinct :memory: DBs return None for DbKey and bypass the process-global cache completely.
        let mem1 = open_db(Path::new(":memory:")).unwrap();
        let mem2 = open_db(Path::new(":memory:")).unwrap();
        assert!(current_db_key(&mem1).is_none());
        assert!(current_db_key(&mem2).is_none());

        mem1.execute(
            "INSERT INTO turns (session_id, seq, harness, ts_ms, input_tok, cache_read_tok,
             cache_write_5m_tok, cache_write_1h_tok, output_tok, thinking_tok, prompt_tok_est)
             VALUES ('claude:mem-1', 0, 'claude', 1700000003000, 100, 0, 0, 0, 10, 0, 31000)",
            [],
        )
        .unwrap();
        mem2.execute(
            "INSERT INTO turns (session_id, seq, harness, ts_ms, input_tok, cache_read_tok,
             cache_write_5m_tok, cache_write_1h_tok, output_tok, thinking_tok, prompt_tok_est)
             VALUES ('claude:mem-2', 0, 'claude', 1700000004000, 100, 0, 0, 0, 10, 0, 42000)",
            [],
        )
        .unwrap();

        assert_eq!(
            publish_context_inner(&mem1, &home, env_xdg).unwrap(),
            ContextPublishOutcome::Written
        );
        // Must NOT return SkippedWatermark for :memory: DBs.
        assert_eq!(
            publish_context_inner(&mem1, &home, env_xdg).unwrap(),
            ContextPublishOutcome::SkippedUnchanged
        );
        // Second :memory: DB must not collide with the first and must immediately overwrite.
        assert_eq!(
            publish_context_inner(&mem2, &home, env_xdg).unwrap(),
            ContextPublishOutcome::Written
        );
        let parsed: Value = serde_json::from_slice(&fs::read(&ctx_path).unwrap()).unwrap();
        let sessions = parsed["sessions"].as_object().unwrap();
        assert!(!sessions.contains_key("mem-1"));
        assert_eq!(sessions["mem-2"]["prompt_tok_est"], 42000);

        drop(mem2);
        drop(mem1);
        drop(conn_b);
        drop(conn_a);
        fs::remove_dir_all(&home).unwrap();
    }

    #[test]
    fn retry_sqlite_busy_backs_off_only_on_busy_errors() {
        let mut attempts = 0usize;
        let ok = retry_sqlite_busy(|| -> Result<&'static str, &'static str> {
            attempts += 1;
            if attempts < 3 {
                Err("database is locked")
            } else {
                Ok("ok")
            }
        });
        assert_eq!(ok, Ok("ok"));
        assert_eq!(attempts, 3);

        let mut non_busy_attempts = 0usize;
        let err = retry_sqlite_busy(|| -> Result<(), &'static str> {
            non_busy_attempts += 1;
            Err("syntax error")
        });
        assert_eq!(err, Err("syntax error"));
        assert_eq!(non_busy_attempts, 1);
    }
}
