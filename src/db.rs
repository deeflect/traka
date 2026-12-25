//! SQLite WAL schema (v3), shared session types, cache-bust classification, and quota ingestion.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io::Read;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use jiff::Timestamp;
use rusqlite::{params, Connection, Transaction};
use serde_json::Value;

use crate::prompts::{self, PromptKey};

pub fn default_db_path(home: &Path) -> PathBuf {
    home.join(".local/share/traka/trace.db")
}

pub fn home_dir() -> PathBuf {
    std::env::var_os("HOME").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("/tmp"))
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

pub fn file_stamp(path: &Path) -> Option<(i64, u64)> {
    let m = fs::metadata(path).ok()?;
    let mtime: i64 = m.modified().ok()?.duration_since(UNIX_EPOCH).ok()?.as_millis().try_into().ok()?;
    let mut wal = path.as_os_str().to_owned();
    wal.push("-wal");
    if let Some((wm, ws)) = fs::metadata(PathBuf::from(wal)).ok().and_then(|w| {
        let t: i64 = w.modified().ok()?.duration_since(UNIX_EPOCH).ok()?.as_millis().try_into().ok()?;
        Some((t, w.len()))
    }) {
        return Some((mtime.max(wm), m.len().saturating_add(ws)));
    }
    Some((mtime, m.len()))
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
        WHERE event='permission-request' OR wait_ms IS NOT NULL;";

pub fn open_hook_db(path: &Path) -> Result<Connection, rusqlite::Error> {
    let new_db = !path.exists();
    if new_db {
        if let Some(parent) = path.parent() {
            // Let SQLite report failure to open the database if the directory can't be made.
            let _ = fs::create_dir_all(parent);
        }
    }
    let mut conn = Connection::open(path)?;
    conn.busy_timeout(std::time::Duration::from_millis(25))?;
    if new_db {
        conn.execute_batch("PRAGMA journal_mode=WAL; PRAGMA auto_vacuum=INCREMENTAL;")?;
    }
    conn.pragma_update(None, "synchronous", "NORMAL")?;
    // Fast path: skip sqlite_schema scan on every tool call once schema is current.
    let ver: i64 = conn.pragma_query_value(None, "user_version", |row| row.get(0)).unwrap_or(0);
    if !new_db && ver >= SCHEMA_VERSION {
        return Ok(conn);
    }
    let (has_live, has_quota): (bool, bool) = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = 'live_events'),
                EXISTS(SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = 'quota_samples')",
        [],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    if !has_live || !has_quota {
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let empty = !has_live && !has_quota && tx.query_row(
            "SELECT NOT EXISTS(SELECT 1 FROM sqlite_schema)", [], |row| row.get::<_, bool>(0),
        )?;
        if empty {
            init_schema(&tx)?;
            let version: i64 = tx.pragma_query_value(None, "user_version", |row| row.get(0))?;
            if version == 0 {
                tx.pragma_update(None, "user_version", SCHEMA_VERSION)?;
            }
        } else {
            if !has_live {
                tx.execute_batch(LIVE_SCHEMA)?;
                tx.execute_batch(LIVE_INDEXES)?;
            }
            if !has_quota {
                tx.execute_batch(QUOTA_SCHEMA)?;
            }
        }
        tx.commit()?;
    }
    Ok(conn)
}

pub fn tighten_db_perms(path: &Path) {
    if let Some(parent) = path.parent() {
        let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
    }
    for suffix in ["", "-wal", "-shm"] {
        let mut os = path.as_os_str().to_owned();
        os.push(suffix);
        let p = PathBuf::from(os);
        if p.exists() {
            let _ = fs::set_permissions(&p, fs::Permissions::from_mode(0o600));
        }
    }
}

pub fn open_db(path: &Path) -> Result<Connection, String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("create {}: {e}", parent.display()))?;
    }
    let mut conn = Connection::open(path).map_err(|e| format!("open {}: {e}", path.display()))?;
    conn.busy_timeout(std::time::Duration::from_millis(15000)).map_err(|e| e.to_string())?;
    conn.execute_batch(
        "PRAGMA journal_mode=WAL;
         PRAGMA synchronous=NORMAL;
         PRAGMA auto_vacuum=INCREMENTAL;
         PRAGMA temp_store=MEMORY;
         PRAGMA foreign_keys=OFF;",
    )
    .map_err(|e| format!("pragmas: {e}"))?;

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
         CREATE INDEX IF NOT EXISTS idx_t3_events_ts ON t3_events(event, ts_ms);
         CREATE INDEX IF NOT EXISTS idx_t3_session ON t3_events(harness, session_id, ts_ms)
             WHERE event IN ('provider.turn.trace', 'provider.tool.trace');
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
         CREATE INDEX IF NOT EXISTS idx_proxy_traces_ts ON proxy_traces(ts_ms);
         CREATE INDEX IF NOT EXISTS idx_errors_harness_ts ON harness_errors(harness, ts_ms);
         CREATE INDEX IF NOT EXISTS idx_tools_ts ON tool_calls(ts_ms);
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
        let busted = t.prompt_tok_est >= 4_000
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

pub fn ingest_quota_cache(conn: &Connection, home: &Path) -> usize {
    QuotaCache::new(home).ingest(conn).unwrap_or_default()
}

/// Optional external quota cache JSON file (override via `TRAKA_QUOTA_CACHE`).
pub struct QuotaCache {
    path: PathBuf,
    stamp: Option<(u64, u64, SystemTime, u64)>,
}

impl QuotaCache {
    pub fn new(home: &Path) -> Self {
        let path = std::env::var_os("TRAKA_QUOTA_CACHE")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| home.join(".local/share/traka/quota-cache.json"));
        Self { path, stamp: None }
    }

    pub fn ingest(&mut self, conn: &Connection) -> Option<usize> {
        let mut file = fs::File::open(&self.path).ok()?;
        let meta = file.metadata().ok()?;
        // Writers replace the cache atomically, so use the opened file's identity.
        let stamp = (meta.dev(), meta.ino(), meta.modified().ok()?, meta.len());
        if self.stamp == Some(stamp) {
            return Some(0);
        }
        let mut raw = Vec::new();
        file.read_to_end(&mut raw).ok()?;
        let inserted = ingest_quota_snapshot(conn, &raw)?;
        self.stamp = Some(stamp);
        Some(inserted)
    }
}

fn ingest_quota_snapshot(conn: &Connection, raw: &[u8]) -> Option<usize> {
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
    tx.commit().ok()?;
    Some(inserted)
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
    fn quota_cache_records_fresh_windows_and_retries_failed_snapshots() {
        let dir = std::env::temp_dir().join(format!("traka-quota-{}", std::process::id()));
        let db_path = dir.join("trace.db");
        let mut cache = QuotaCache::new(&dir);
        fs::create_dir_all(cache.path.parent().unwrap()).unwrap();
        let conn = open_hook_db(&db_path).unwrap();
        let mut writer = open_hook_db(&db_path).unwrap();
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
}
