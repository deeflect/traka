//! Streaming parser for Codex CLI rollouts (`~/.codex/{sessions,archived_sessions}/**/*.{jsonl,jsonl.zst}`)
//! plus read-only error log ingestion from `~/.codex/logs_2.sqlite`.

use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

use jiff::Timestamp;
use memchr::memmem::Finder;
use rusqlite::{params, Connection, OpenFlags, OptionalExtension};
use serde_json::Value;

use crate::db::{fnv_hex, parse_num_ts_ms, CompactionRow, SessionData, ToolRow, TurnRow};

pub fn discover(home: &Path) -> Vec<PathBuf> {
    let mut seen_stems = HashSet::new();
    let mut out = Vec::new();
    for dir in [home.join(".codex/sessions"), home.join(".codex/archived_sessions")] {
        let mut files = Vec::new();
        walk_rollouts(&dir, &mut files);
        files.sort();
        for p in files {
            let name = p.file_name().and_then(|s| s.to_str()).unwrap_or_default();
            let stem = name.strip_suffix(".jsonl.zst").or_else(|| name.strip_suffix(".jsonl")).unwrap_or("");
            if !stem.is_empty() && seen_stems.insert(stem.to_string()) {
                out.push(p);
            }
        }
    }
    out
}

fn walk_rollouts(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(rd) = fs::read_dir(dir) else { return };
    for entry in rd.flatten() {
        let Ok(ft) = entry.file_type() else { continue };
        let name_os = entry.file_name();
        if ft.is_dir() {
            walk_rollouts(&entry.path(), out);
        } else if ft.is_file() {
            if let Some(name) = name_os.to_str() {
                if name.ends_with(".jsonl") || name.ends_with(".jsonl.zst") {
                    out.push(entry.path());
                }
            }
        } else if ft.is_symlink() {
            let p = entry.path();
            if p.is_dir() {
                walk_rollouts(&p, out);
            } else if let Some(name) = name_os.to_str() {
                if name.ends_with(".jsonl") || name.ends_with(".jsonl.zst") {
                    out.push(p);
                }
            }
        }
    }
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
struct RawUsage {
    input: u64,
    cached: u64,
    creation: u64,
    output: u64,
    reasoning: u64,
}

impl RawUsage {
    fn from_value(v: Option<&Value>) -> Option<Self> {
        let v = v.filter(|v| v.is_object())?;
        let n = |keys: &[&str]| keys.iter().find_map(|k| v.get(*k).and_then(Value::as_u64));
        let input = n(&["input_tokens", "prompt_tokens", "input"]).unwrap_or(0);
        let output = n(&["output_tokens", "completion_tokens", "output"]).unwrap_or(0);
        Some(
            Self {
                input,
                cached: n(&["cached_input_tokens", "cache_read_input_tokens", "cached_tokens"]).unwrap_or(0),
                creation: n(&["cache_write_input_tokens", "cache_creation_input_tokens"]).unwrap_or(0),
                output,
                reasoning: n(&["reasoning_output_tokens", "reasoning_tokens"]).unwrap_or(0),
            }
            .normalized(),
        )
    }

    fn normalized(mut self) -> Self {
        self.cached = self.cached.min(self.input);
        self.creation = self.creation.min(self.input - self.cached);
        self
    }

    fn minus(self, prev: Option<Self>) -> Self {
        let p = prev.unwrap_or_default();
        Self {
            input: self.input.saturating_sub(p.input),
            cached: self.cached.saturating_sub(p.cached),
            creation: self.creation.saturating_sub(p.creation),
            output: self.output.saturating_sub(p.output),
            reasoning: self.reasoning.saturating_sub(p.reasoning),
        }
        .normalized()
    }

    fn is_zero(self) -> bool {
        self.input == 0 && self.cached == 0 && self.creation == 0 && self.output == 0 && self.reasoning == 0
    }
}

pub fn parse_file(path: &Path) -> Result<SessionData, String> {
    let name = path.file_name().and_then(|s| s.to_str()).unwrap_or("unknown");
    let stem = name.strip_suffix(".jsonl.zst").or_else(|| name.strip_suffix(".jsonl")).unwrap_or(name);
    let mut data = SessionData { id: format!("codex:{stem}"), harness: "codex".into(), ..Default::default() };

    let mut child: Option<Child> = None;
    let reader: Box<dyn Read> = if name.ends_with(".zst") {
        let mut c = Command::new(crate::db::resolve_zstd()).args(["-dc", "--quiet"]).arg(path).stdout(Stdio::piped()).stderr(Stdio::null()).spawn()
            .map_err(|e| format!("zstd: {e}"))?;
        let Some(stdout) = c.stdout.take() else {
            let _ = c.wait();
            return Err("zstd: missing output".into());
        };
        child = Some(c);
        Box::new(stdout)
    } else {
        Box::new(File::open(path).map_err(|e| e.to_string())?)
    };
    let mut buf = BufReader::with_capacity(256 * 1024, reader);

    let markers = [
        Finder::new("session_meta"),
        Finder::new("turn_context"),
        Finder::new("token_count"),
        Finder::new("task_complete"),
        Finder::new("compacted"),
        Finder::new("thread_settings_applied"),
        Finder::new("function_call"),
        Finder::new("custom_tool_call"),
        Finder::new("turn_aborted"),
        Finder::new("item_completed"),
        Finder::new("user_message"),
    ];

    let mut prev_totals: Option<RawUsage> = None;
    let mut cur_model: Option<String> = None;
    let mut cur_effort: Option<String> = None;
    let mut cur_speed: Option<String> = None;
    let mut cur_shape: Option<String> = None;
    let mut call_idx_by_id: HashMap<String, usize> = HashMap::new();
    let mut saw_user_msg_event = false;
    let mut saw_interrupt = false;
    let mut raw = Vec::new();
    let mut read_err = None;

    loop {
        raw.clear();
        match buf.read_until(b'\n', &mut raw) {
            Ok(0) => break,
            Err(e) => {
                read_err = Some(e.to_string());
                break;
            }
            Ok(_) => {}
        }
        let line = raw.strip_suffix(b"\n").unwrap_or(&raw);
        if line.is_empty() || !markers.iter().any(|f| f.find(line).is_some()) {
            continue;
        }
        let Ok(v) = serde_json::from_slice::<Value>(line) else { continue };
        let ts_ms = parse_num_ts_ms(v.get("timestamp")).unwrap_or(0);
        let kind = v.get("type").and_then(Value::as_str);
        let p = v.get("payload").filter(|x| x.is_object()).unwrap_or(&Value::Null);
        let pk = p.get("type").and_then(Value::as_str);
        let str_of = |obj: &Value, k: &str| obj.get(k).and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()).map(str::to_string);

        match (kind, pk) {
            (Some("session_meta"), _) => {
                data.project = data.project.take().or_else(|| str_of(p, "cwd"));
                data.cli_version = data.cli_version.take().or_else(|| str_of(p, "cli_version"));
                if let Some(sub) = p.pointer("/source/subagent") {
                    data.is_subagent = true;
                    data.parent_id = data.parent_id.take().or_else(|| {
                        str_of(p, "parent_thread_id")
                            .or_else(|| sub.pointer("/thread_spawn/parent_thread_id").and_then(Value::as_str).map(|s| format!("codex:{s}")))
                    });
                }
            }
            (Some("turn_context"), _) => {
                data.project = data.project.take().or_else(|| str_of(p, "cwd"));
                if let Some(m) = str_of(p, "model").or_else(|| str_of(p, "model_name")) {
                    cur_model = Some(m);
                }
                if let Some(e) = str_of(p, "effort") {
                    cur_effort = Some(e);
                }
                if let Some(ch) = str_of(p, "comp_hash") {
                    cur_shape = Some(ch);
                }
            }
            (Some("event_msg"), Some("thread_settings_applied")) => {
                if let Some(t) = p.pointer("/thread_settings/service_tier").and_then(Value::as_str) {
                    cur_speed = match t {
                        "fast" | "priority" => Some("fast".into()),
                        "default" | "standard" => Some("standard".into()),
                        _ => None,
                    };
                }
            }
            (Some("event_msg"), Some("user_message")) => {
                saw_user_msg_event = true;
                match p.get("message").and_then(Value::as_str) {
                    Some(msg) => {
                        if let Some(row) = crate::prompts::build_prompt(msg, ts_ms, data.prompt_rows.len(), saw_interrupt) {
                            data.prompt_rows.push(row);
                            data.prompts += 1;
                            saw_interrupt = false;
                        }
                    }
                    None => {
                        data.prompts += 1;
                    }
                }
            }
            (Some("event_msg"), Some("token_count")) => {
                let info = p.get("info").filter(|i| i.is_object());
                let last = info.and_then(|i| RawUsage::from_value(i.get("last_token_usage")));
                let total = info.and_then(|i| RawUsage::from_value(i.get("total_token_usage")));
                let advanced = total.is_none_or(|t| prev_totals != Some(t));
                let usage = last.filter(|_| advanced).or_else(|| total.map(|t| t.minus(prev_totals)));
                if total.is_some() {
                    prev_totals = total;
                }
                let Some(u) = usage.filter(|u| !u.is_zero()) else { continue };
                let parsed_model = str_of(p, "model").or_else(|| info.and_then(|i| str_of(i, "model")));
                if parsed_model.is_some() {
                    cur_model = parsed_model;
                }
                let uncached_input = u.input.saturating_sub(u.cached).saturating_sub(u.creation);
                let ctx_win = info.and_then(|i| i.get("model_context_window")).and_then(Value::as_u64);
                let quota_used = p.pointer("/rate_limits/primary/used_percent").and_then(Value::as_f64);
                let seq = data.turns.len();
                data.turns.push(TurnRow {
                    seq,
                    ts_ms,
                    model: cur_model.clone(),
                    speed: cur_speed.clone(),
                    effort: cur_effort.clone(),
                    input_tok: uncached_input,
                    cache_read_tok: u.cached,
                    cache_write_5m_tok: u.creation,
                    output_tok: u.output,
                    thinking_tok: u.reasoning,
                    context_window: ctx_win,
                    shape_hash: cur_shape.clone(),
                    quota_used_pct: quota_used,
                    ..Default::default()
                });
            }
            (Some("event_msg"), Some("task_complete")) => {
                if let Some(last) = data.turns.last_mut() {
                    if last.duration_ms.is_none() {
                        last.duration_ms = p.get("duration_ms").and_then(Value::as_i64);
                    }
                    if last.ttft_ms.is_none() {
                        last.ttft_ms = p.get("time_to_first_token_ms").and_then(Value::as_i64);
                    }
                }
            }
            (Some("event_msg"), Some("turn_aborted")) => {
                data.interrupts += 1;
                saw_interrupt = true;
            }
            (Some("compacted"), _) | (Some("event_msg"), Some("context_compacted")) => {
                data.compactions.push(CompactionRow { ts_ms, trigger: Some("auto".into()), ..Default::default() });
            }
            (Some("event_msg"), Some("item_completed")) => {
                let Some(item) = p.get("item").filter(|x| x.is_object()) else { continue };
                let turn_seq = data.turns.len().saturating_sub(1);
                match item.get("type").and_then(Value::as_str) {
                    Some("CommandExecution") => {
                        let dur = item_dur_ms(item.get("duration"));
                        let out_bytes = item.get("aggregated_output").and_then(Value::as_str).map_or(0, str::len);
                        let exit_nonzero = item.get("exit_code").and_then(Value::as_i64).is_some_and(|c| c != 0)
                            || item.get("status").and_then(Value::as_str) == Some("failed");
                        let arg_bytes = item.get("command").map_or(0, |c| serde_json::to_vec(c).map_or(0, |v| v.len()));
                        if let Some(id) = str_of(item, "id").and_then(|id| call_idx_by_id.get(&id).copied()) {
                            data.tools[id].duration_ms = dur.or(data.tools[id].duration_ms);
                            data.tools[id].result_bytes = data.tools[id].result_bytes.max(out_bytes);
                            data.tools[id].is_error |= exit_nonzero;
                        } else {
                            let idx = data.tools.len();
                            if let Some(id) = str_of(item, "id") {
                                call_idx_by_id.insert(id, idx);
                            }
                            data.tools.push(ToolRow {
                                turn_seq,
                                ts_ms,
                                tool_name: "exec_command".into(),
                                arg_bytes,
                                result_bytes: out_bytes,
                                duration_ms: dur,
                                is_error: exit_nonzero,
                                ..Default::default()
                            });
                        }
                    }
                    Some("McpToolCall") => {
                        let server = str_of(item, "server").unwrap_or_default();
                        let tool = str_of(item, "tool").unwrap_or_default();
                        let name = if server.is_empty() { tool.clone() } else { format!("mcp__{server}__{tool}") };
                        let dur = item_dur_ms(item.get("duration"));
                        let out_bytes = item.get("result").map_or(0, |r| serde_json::to_vec(r).map_or(0, |v| v.len()));
                        let arg_bytes = item.get("arguments").map_or(0, |a| serde_json::to_vec(a).map_or(0, |v| v.len()));
                        let is_err = item.get("status").and_then(Value::as_str) == Some("failed");
                        if let Some(id) = str_of(item, "id").and_then(|id| call_idx_by_id.get(&id).copied()) {
                            data.tools[id].duration_ms = dur.or(data.tools[id].duration_ms);
                            data.tools[id].result_bytes = data.tools[id].result_bytes.max(out_bytes);
                            data.tools[id].is_error |= is_err;
                        } else {
                            let idx = data.tools.len();
                            if let Some(id) = str_of(item, "id") {
                                call_idx_by_id.insert(id, idx);
                            }
                            data.tools.push(ToolRow {
                                turn_seq,
                                ts_ms,
                                tool_name: name,
                                mcp_server: (!server.is_empty()).then_some(server),
                                arg_bytes,
                                result_bytes: out_bytes,
                                duration_ms: dur,
                                is_error: is_err,
                                ..Default::default()
                            });
                        }
                    }
                    Some("FileChange") => {
                        let target_hash = item
                            .get("changes")
                            .and_then(Value::as_object)
                            .and_then(|m| m.keys().next())
                            .map(|k| fnv_hex(k.as_bytes()));
                        let is_err = item.get("status").and_then(Value::as_str) == Some("failed");
                        let out_bytes = item.get("stdout").and_then(Value::as_str).map_or(0, str::len)
                            + item.get("stderr").and_then(Value::as_str).map_or(0, str::len);
                        data.tools.push(ToolRow {
                            turn_seq,
                            ts_ms,
                            tool_name: "file_change".into(),
                            target_hash,
                            result_bytes: out_bytes,
                            is_error: is_err,
                            ..Default::default()
                        });
                    }
                    Some("ContextCompaction") => {
                        if !data.compactions.iter().any(|c| (c.ts_ms - ts_ms).abs() <= 5_000) {
                            data.compactions.push(CompactionRow { ts_ms, trigger: Some("auto".into()), ..Default::default() });
                        }
                    }
                    Some("UserMessage") if !saw_user_msg_event => {
                        let text = item
                            .get("message")
                            .and_then(Value::as_str)
                            .map(str::to_string)
                            .or_else(|| {
                                item.get("content").and_then(Value::as_array).map(|arr| {
                                    arr.iter()
                                        .filter_map(|c| c.get("text").and_then(Value::as_str))
                                        .collect::<Vec<_>>()
                                        .join("\n")
                                })
                            });
                        match text {
                            Some(t) if !t.trim().is_empty() => {
                                if let Some(row) = crate::prompts::build_prompt(&t, ts_ms, data.prompt_rows.len(), saw_interrupt) {
                                    data.prompt_rows.push(row);
                                    data.prompts += 1;
                                    saw_interrupt = false;
                                }
                            }
                            _ => {
                                data.prompts += 1;
                            }
                        }
                    }
                    _ => {}
                }
            }
            (Some("response_item"), Some("function_call" | "custom_tool_call")) => {
                let Some(name) = str_of(p, "name") else { continue };
                let args = p.get("arguments").or_else(|| p.get("input")).and_then(Value::as_str).unwrap_or("");
                let (target_hash, read_path) = crate::db::tool_target(&name, extract_target(args));
                let turn_seq = data.turns.len().saturating_sub(1);
                let idx = data.tools.len();
                if let Some(cid) = str_of(p, "call_id") {
                    call_idx_by_id.insert(cid, idx);
                }
                let mcp_server = name.strip_prefix("mcp__").and_then(|s| s.split("__").next()).map(str::to_string);
                data.tools.push(ToolRow {
                    turn_seq,
                    ts_ms,
                    tool_name: name,
                    mcp_server,
                    target_hash,
                    read_path,
                    arg_bytes: args.len(),
                    ..Default::default()
                });
            }
            (Some("response_item"), Some("function_call_output" | "custom_tool_call_output")) => {
                let Some(cid) = str_of(p, "call_id") else { continue };
                let Some(&idx) = call_idx_by_id.get(&cid) else { continue };
                let out_v = p.get("output");
                let (bytes, err) = match out_v {
                    Some(Value::String(s)) => (s.len(), exit_code_nonzero(s)),
                    Some(Value::Object(m)) => {
                        let b = serde_json::to_vec(m).map_or(0, |v| v.len());
                        let e = m.get("exit_code").and_then(Value::as_i64).is_some_and(|c| c != 0);
                        (b, e)
                    }
                    _ => (0, false),
                };
                data.tools[idx].result_bytes = data.tools[idx].result_bytes.max(bytes);
                data.tools[idx].is_error |= err;
            }
            _ => {}
        }
    }
    drop(buf);
    if let Some(mut c) = child {
        let status = c.wait().map_err(|e| e.to_string())?;
        // A corrupt archive still streams a prefix before zstd fails; never store that as the whole session.
        if !status.success() { return Err(format!("zstd exited with {status}")); }
    }
    read_err.map_or(Ok(data), Err)
}

type LegacyErrorCounts = HashMap<(String, String), usize>;
type LogEntry = (i64, i64, String, String);

const CODEX_LOG_WHERE: &str = "level IN ('ERROR', 'WARN')
    AND (level = 'ERROR' OR target LIKE '%http%' OR target LIKE '%api%' OR target LIKE '%rate%' OR target LIKE '%retry%' OR target LIKE '%stream%')";

fn collect_log_rows<P: rusqlite::Params>(
    ro_tx: &rusqlite::Transaction<'_>,
    sql: &str,
    params: P,
) -> Option<Vec<LogEntry>> {
    let mut st = ro_tx.prepare(sql).ok()?;
    let rows = st
        .query_map(params, |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, Option<String>>(3)?.unwrap_or_default(),
            ))
        })
        .ok()?;
    rows.collect::<rusqlite::Result<Vec<_>>>().ok()
}

fn parse_log_cursor(sid: &str) -> Option<(&str, i64, i64)> {
    // Format: "<dev>:<ino>:<last_ts>:<last_rowid>"
    let (rest, id_str) = sid.rsplit_once(':')?;
    let (dev_ino, ts_str) = rest.rsplit_once(':')?;
    dev_ino.split_once(':')?;
    Some((dev_ino, ts_str.parse().ok()?, id_str.parse().ok()?))
}

fn same_log_inode(a: &str, b: &str) -> bool {
    matches!((a.split_once(':'), b.split_once(':')), (Some((_, x)), Some((_, y))) if x == y)
}

pub fn ingest_codex_logs(conn: &Connection, home: &Path) -> usize {
    ingest_codex_logs_batched(conn, home, 5_000)
}

pub(crate) fn ingest_codex_logs_batched(
    conn: &Connection,
    home: &Path,
    batch_limit: usize,
) -> usize {
    if batch_limit == 0 {
        return 0;
    }
    let db = home.join(".codex/logs_2.sqlite");
    let Ok(meta) = fs::metadata(&db) else {
        return 0;
    };
    if !meta.is_file() {
        return 0;
    }
    let cur_ino = format!("{}:{}", meta.dev(), meta.ino());
    let path_str = db.to_string_lossy();

    let Ok(stored_sid) = conn
        .query_row(
            "SELECT session_id FROM files WHERE path = ?1 AND harness = 'codex_logs'",
            [path_str.as_ref()],
            |r| r.get::<_, String>(0),
        )
        .optional()
    else {
        return 0;
    };
    let stored_cursor: Option<(i64, i64)> = stored_sid.and_then(|sid| {
        let (ino, ts, rowid) = parse_log_cursor(&sid)?;
        same_log_inode(ino, &cur_ino).then_some((ts, rowid))
    });

    let uri = format!("file:{}?mode=ro&immutable=1", db.display());
    let Ok(ro) = Connection::open_with_flags(
        uri,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_URI,
    ) else {
        return 0;
    };
    let Ok(ro_tx) = ro.unchecked_transaction() else {
        return 0;
    };
    let Ok(Some((tip_ts, tip_id))) = ro_tx
        .query_row(
            "SELECT ts, rowid FROM logs ORDER BY ts DESC, rowid DESC LIMIT 1",
            [],
            |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)),
        )
        .optional()
    else {
        return 0;
    };

    let active_cursor = match stored_cursor {
        Some(prev) if prev == (tip_ts, tip_id) => return 0,
        Some(prev) if (tip_ts, tip_id) > prev => Some(prev),
        _ => None,
    };

    let (entries, (next_ts, next_id)) = if let Some((start_ts, start_id)) = active_cursor {
        let sql = format!(
            "SELECT rowid, ts, level, target FROM logs
             WHERE ts >= ?1
               AND (ts > ?1 OR rowid > ?2)
               AND {CODEX_LOG_WHERE}
             ORDER BY ts ASC, rowid ASC
             LIMIT ?3"
        );
        let Some(batch) =
            collect_log_rows(&ro_tx, &sql, params![start_ts, start_id, batch_limit as i64])
        else {
            return 0;
        };
        let next = if batch.len() == batch_limit {
            let &(rowid, ts, _, _) = batch.last().unwrap();
            (ts, rowid)
        } else {
            (tip_ts, tip_id)
        };
        (batch, next)
    } else {
        let Ok(legacy_max_ms) = conn.query_row(
            "SELECT MAX(ts_ms) FROM harness_errors WHERE harness = 'codex' AND session_id IS NULL",
            [],
            |r| r.get::<_, Option<i64>>(0),
        ) else {
            return 0;
        };
        match legacy_max_ms.map(|ms| ms.div_euclid(1_000)) {
            // DB rolled back or inode replaced with a snapshot older than already-ingested logs:
            // anchor cursor at `(tip_ts, tip_id)` without re-ingesting historical rows.
            Some(lts) if tip_ts < lts => (Vec::new(), (tip_ts, tip_id)),
            Some(lts) => {
                let mut counts: LegacyErrorCounts = HashMap::new();
                let Ok(mut st) = conn.prepare(
                    "SELECT COALESCE(level, ''), COALESCE(target, '') FROM harness_errors
                     WHERE harness = 'codex' AND session_id IS NULL AND ts_ms = ?1",
                ) else {
                    return 0;
                };
                let Ok(rows) = st.query_map([lts.saturating_mul(1_000)], |r| {
                    Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
                }) else {
                    return 0;
                };
                for pair in rows {
                    let Ok(pair) = pair else {
                        return 0;
                    };
                    *counts.entry(pair).or_insert(0) += 1;
                }

                // Drain all matching rows at `ts == lts` in one pass before applying
                // `batch_limit` to `ts > lts` so multiset dedupe never splits across calls.
                let eq_sql = format!(
                    "SELECT rowid, ts, level, target FROM logs
                     WHERE ts = ?1
                       AND {CODEX_LOG_WHERE}
                     ORDER BY rowid ASC"
                );
                let Some(lts_rows) = collect_log_rows(&ro_tx, &eq_sql, params![lts]) else {
                    return 0;
                };
                let last_lts_rowid = lts_rows.last().map(|r| r.0);
                let mut filtered = Vec::with_capacity(lts_rows.len().min(batch_limit));
                for (rowid, ts, level, target) in lts_rows {
                    if let Some(c) = counts.get_mut(&(level.clone(), target.clone())) {
                        if *c > 0 {
                            *c -= 1;
                            continue;
                        }
                    }
                    filtered.push((rowid, ts, level, target));
                }

                let remaining = batch_limit.saturating_sub(filtered.len());
                let next = if tip_ts == lts {
                    (tip_ts, tip_id)
                } else if remaining == 0 {
                    (lts, last_lts_rowid.unwrap_or(i64::MAX))
                } else {
                    let gt_sql = format!(
                        "SELECT rowid, ts, level, target FROM logs
                         WHERE ts > ?1
                           AND {CODEX_LOG_WHERE}
                         ORDER BY ts ASC, rowid ASC
                         LIMIT ?2"
                    );
                    let Some(gt_rows) =
                        collect_log_rows(&ro_tx, &gt_sql, params![lts, remaining as i64])
                    else {
                        return 0;
                    };
                    let next = if gt_rows.len() == remaining {
                        let &(rowid, ts, _, _) = gt_rows.last().unwrap();
                        (ts, rowid)
                    } else {
                        (tip_ts, tip_id)
                    };
                    filtered.extend(gt_rows);
                    next
                };
                (filtered, next)
            }
            None => {
                // Fresh start: no `rowid > 0` floor so non-positive rowids (`<= 0`) are included.
                let sql = format!(
                    "SELECT rowid, ts, level, target FROM logs
                     WHERE ts >= ?1
                       AND {CODEX_LOG_WHERE}
                     ORDER BY ts ASC, rowid ASC
                     LIMIT ?2"
                );
                let Some(batch) =
                    collect_log_rows(&ro_tx, &sql, params![i64::MIN, batch_limit as i64])
                else {
                    return 0;
                };
                let next = if batch.len() == batch_limit {
                    let &(rowid, ts, _, _) = batch.last().unwrap();
                    (ts, rowid)
                } else {
                    (tip_ts, tip_id)
                };
                (batch, next)
            }
        }
    };
    drop(ro_tx);
    drop(ro);

    let Ok(tx) = conn.unchecked_transaction() else {
        return 0;
    };
    let mut added = 0;
    if !entries.is_empty() {
        let Ok(mut ins) = tx.prepare_cached(
            "INSERT INTO harness_errors (harness, ts_ms, session_id, level, target, status_code, kind)
             VALUES ('codex', ?1, NULL, ?2, ?3, NULL, 'codex_log')",
        ) else {
            return 0;
        };
        for (_rowid, ts, level, target) in entries {
            if ins
                .execute(params![ts.saturating_mul(1_000), level, target])
                .is_err()
            {
                return 0;
            }
            added += 1;
        }
    }
    let sid_tag = format!("{cur_ino}:{next_ts}:{next_id}");
    if tx
        .execute(
            "INSERT OR REPLACE INTO files (path, harness, session_id, mtime_ms, size_bytes, indexed_at)
             VALUES (?1, 'codex_logs', ?2, ?3, ?4, ?5)",
            params![
                path_str.as_ref(),
                sid_tag,
                next_ts.saturating_mul(1_000),
                next_id,
                Timestamp::now().as_millisecond(),
            ],
        )
        .is_err()
    {
        return 0;
    }
    if tx.commit().is_err() {
        return 0;
    }
    added
}

fn item_dur_ms(v: Option<&Value>) -> Option<i64> {
    let v = v?;
    let secs = v.get("secs").or_else(|| v.get("seconds")).and_then(Value::as_i64).unwrap_or(0);
    let nanos = v.get("nanos").and_then(Value::as_i64).unwrap_or(0);
    (secs > 0 || nanos > 0).then_some(secs * 1000 + nanos / 1_000_000)
}

fn extract_target(args: &str) -> Option<String> {
    if args.is_empty() || args.len() > 65_536 || !args.starts_with('{') {
        return None;
    }
    let v = serde_json::from_str::<Value>(args).ok()?;
    let target = ["file_path", "path", "target_file"].iter().find_map(|k| v.get(*k)?.as_str()).filter(|s| !s.is_empty())?;
    Some(target.to_owned())
}

fn exit_code_nonzero(s: &str) -> bool {
    s.lines()
        .take(4)
        .filter_map(|l| l.trim().strip_prefix("Exit code:").or_else(|| l.trim().strip_prefix("Process exited with code ")))
        .any(|rest| rest.trim().parse::<i64>().is_ok_and(|c| c != 0))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::finalize_session;

    #[test]
    fn parses_codex_deltas_item_completed_and_zst() {
        let dir = std::env::temp_dir().join(format!("traka-codex-v2-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("rollout-1.jsonl");
        let lines = [
            r#"{"timestamp":"2026-11-20T12:00:00Z","type":"session_meta","payload":{"cwd":"/w/proj","cli_version":"0.172.0"}}"#,
            r#"{"timestamp":"2026-11-20T12:00:01Z","type":"turn_context","payload":{"model":"gpt-5-codex","effort":"medium","comp_hash":"h1"}}"#,
            r#"{"timestamp":"2026-11-20T12:00:02Z","type":"event_msg","payload":{"type":"user_message","message":"run tests"}}"#,
            r#"{"timestamp":"2026-11-20T12:00:02Z","type":"event_msg","payload":{"type":"thread_settings_applied","thread_settings":{"service_tier":"fast"}}}"#,
            r#"{"timestamp":"2026-11-20T12:00:03Z","type":"event_msg","payload":{"type":"token_count","info":{"last_token_usage":{"input_tokens":10000,"cached_input_tokens":0,"output_tokens":100,"reasoning_output_tokens":40},"total_token_usage":{"input_tokens":10000,"cached_input_tokens":0,"output_tokens":100,"reasoning_output_tokens":40},"model_context_window":258400},"rate_limits":{"primary":{"used_percent":25.0}}}}"#,
            r#"{"timestamp":"2026-11-20T12:00:04Z","type":"event_msg","payload":{"type":"item_completed","item":{"type":"CommandExecution","id":"ex1","command":["cargo","test"],"aggregated_output":"failed\n","exit_code":1,"status":"failed","duration":{"secs":1,"nanos":250000000}}}}"#,
            r#"{"timestamp":"2026-11-20T12:00:05Z","type":"event_msg","payload":{"type":"item_completed","item":{"type":"McpToolCall","id":"m1","server":"demo","tool":"get_tree","status":"completed","duration":{"secs":0,"nanos":400000000},"result":{"ok":true}}}}"#,
            r#"{"timestamp":"2026-11-20T12:00:06Z","type":"event_msg","payload":{"type":"task_complete","duration_ms":4200,"time_to_first_token_ms":900}}"#,
        ];
        fs::write(&path, lines.join("\n")).unwrap();
        let mut s = parse_file(&path).unwrap();
        finalize_session(&mut s);

        assert_eq!(s.prompts, 1);
        assert_eq!(s.tools.len(), 2);
        assert_eq!((s.tools[0].tool_name.as_str(), s.tools[0].duration_ms, s.tools[0].is_error), ("exec_command", Some(1250), true));
        assert_eq!((s.tools[1].tool_name.as_str(), s.tools[1].duration_ms), ("mcp__demo__get_tree", Some(400)));

        // Verify .jsonl.zst streaming round-trip
        let zst_path = dir.join("rollout-2.jsonl.zst");
        assert!(Command::new(crate::db::resolve_zstd()).args(["-q", "-o"]).arg(&zst_path).arg(&path).status().unwrap().success());
        let mut s2 = parse_file(&zst_path).unwrap();
        finalize_session(&mut s2);
        assert_eq!(s2.turns.len(), 1);
        assert_eq!(s2.tools.len(), 2);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn same_second_codex_logs_across_small_batches_ingest_without_drop_or_dup() {
        let home = std::env::temp_dir().join(format!("traka-codex-logs-{}", std::process::id()));
        let _ = fs::remove_dir_all(&home);
        let codex_dir = home.join(".codex");
        fs::create_dir_all(&codex_dir).unwrap();

        let logs_path = codex_dir.join("logs_2.sqlite");
        let logs_db = Connection::open(&logs_path).unwrap();
        logs_db
            .execute_batch(
                "CREATE TABLE logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts INTEGER NOT NULL,
                    ts_nanos INTEGER NOT NULL DEFAULT 0,
                    level TEXT NOT NULL,
                    target TEXT NOT NULL
                );
                CREATE INDEX idx_logs_ts ON logs(ts DESC, ts_nanos DESC, id DESC);",
            )
            .unwrap();

        let same_sec = 1_700_000_000i64;
        for i in 0..10 {
            logs_db
                .execute(
                    "INSERT INTO logs (ts, ts_nanos, level, target) VALUES (?1, ?2, 'ERROR', ?3)",
                    params![same_sec, i * 1_000, format!("codex::err_{i}")],
                )
                .unwrap();
            // Interleave non-matching INFO rows in the same second
            logs_db
                .execute(
                    "INSERT INTO logs (ts, ts_nanos, level, target) VALUES (?1, ?2, 'INFO', 'codex::noise')",
                    params![same_sec, i * 1_000 + 500],
                )
                .unwrap();
        }
        drop(logs_db);

        // 1. Fresh DB across small batch limit = 3: 3 + 3 + 3 + 1 + 0 = 10
        let db = crate::db::open_db(&home.join("trace.db")).unwrap();
        assert_eq!(ingest_codex_logs_batched(&db, &home, 3), 3);
        assert_eq!(ingest_codex_logs_batched(&db, &home, 3), 3);
        assert_eq!(ingest_codex_logs_batched(&db, &home, 3), 3);
        assert_eq!(ingest_codex_logs_batched(&db, &home, 3), 1);
        assert_eq!(ingest_codex_logs_batched(&db, &home, 3), 0);

        let targets = |c: &Connection| -> Vec<String> {
            c.prepare("SELECT target FROM harness_errors WHERE harness='codex' ORDER BY id ASC")
                .unwrap()
                .query_map([], |r| r.get(0))
                .unwrap()
                .map(Result::unwrap)
                .collect()
        };
        let expected: Vec<String> = (0..10).map(|i| format!("codex::err_{i}")).collect();
        assert_eq!(targets(&db), expected);

        // 2. Two more logs arrive later within the exact same second
        let logs_db = Connection::open(&logs_path).unwrap();
        for i in 10..12 {
            logs_db
                .execute(
                    "INSERT INTO logs (ts, ts_nanos, level, target) VALUES (?1, ?2, 'WARN', ?3)",
                    params![same_sec, i * 1_000, format!("codex::http_retry_{i}")],
                )
                .unwrap();
        }
        drop(logs_db);

        assert_eq!(ingest_codex_logs_batched(&db, &home, 3), 2);
        assert_eq!(ingest_codex_logs_batched(&db, &home, 3), 0);
        assert_eq!(targets(&db).len(), 12);

        // 3. Legacy DB upgrade (no cursor in `files`, first 3 rows already in `harness_errors`)
        let legacy_db = crate::db::open_db(&home.join("legacy.db")).unwrap();
        for i in 0..3 {
            legacy_db
                .execute(
                    "INSERT INTO harness_errors (harness, ts_ms, session_id, level, target, kind)
                     VALUES ('codex', ?1, NULL, 'ERROR', ?2, 'codex_log')",
                    params![same_sec * 1000, format!("codex::err_{i}")],
                )
                .unwrap();
        }
        let mut recovered = 0;
        loop {
            let n = ingest_codex_logs_batched(&legacy_db, &home, 4);
            if n == 0 {
                break;
            }
            recovered += n;
        }
        assert_eq!(recovered, 9);
        assert_eq!(targets(&legacy_db).len(), 12);

        drop(db);
        drop(legacy_db);
        fs::remove_dir_all(&home).unwrap();
    }

    #[test]
    fn codex_logs_older_tip_after_rollback_or_inode_swap_never_reingests_history() {
        let home =
            std::env::temp_dir().join(format!("traka-codex-rollback-{}", std::process::id()));
        let _ = fs::remove_dir_all(&home);
        let codex_dir = home.join(".codex");
        fs::create_dir_all(&codex_dir).unwrap();

        let logs_path = codex_dir.join("logs_2.sqlite");
        let init_logs_schema = |c: &Connection| {
            c.execute_batch(
                "CREATE TABLE logs (
                    id INTEGER PRIMARY KEY,
                    ts INTEGER NOT NULL,
                    ts_nanos INTEGER NOT NULL DEFAULT 0,
                    level TEXT NOT NULL,
                    target TEXT NOT NULL
                );
                CREATE INDEX idx_logs_ts ON logs(ts DESC, ts_nanos DESC, id DESC);",
            )
            .unwrap();
        };

        let logs_db = Connection::open(&logs_path).unwrap();
        init_logs_schema(&logs_db);
        // Include non-positive rowids (-5 and 0) to verify fresh start never skips `rowid <= 0`.
        for (id, ts, target) in [
            (-5i64, 1_700_000_000i64, "codex::err_neg5"),
            (0, 1_700_000_000, "codex::err_zero"),
            (1, 1_700_000_010, "codex::err_10"),
            (2, 1_700_000_020, "codex::err_20"),
            (3, 1_700_000_030, "codex::err_30"),
        ] {
            logs_db
                .execute(
                    "INSERT INTO logs (id, ts, level, target) VALUES (?1, ?2, 'ERROR', ?3)",
                    params![id, ts, target],
                )
                .unwrap();
        }
        drop(logs_db);

        let db = crate::db::open_db(&home.join("trace.db")).unwrap();
        assert_eq!(ingest_codex_logs_batched(&db, &home, 2), 2);
        assert_eq!(ingest_codex_logs_batched(&db, &home, 2), 2);
        assert_eq!(ingest_codex_logs_batched(&db, &home, 2), 1);
        assert_eq!(ingest_codex_logs_batched(&db, &home, 2), 0);

        let err_count = |c: &Connection| -> i64 {
            c.query_row(
                "SELECT COUNT(*) FROM harness_errors WHERE harness = 'codex'",
                [],
                |r| r.get(0),
            )
            .unwrap()
        };
        assert_eq!(err_count(&db), 5);

        // 1. Same-inode rollback: newest rows deleted so `tip_ts` (..010) < `lts` (..030).
        let logs_db = Connection::open(&logs_path).unwrap();
        logs_db
            .execute("DELETE FROM logs WHERE ts >= 1700000020", [])
            .unwrap();
        drop(logs_db);

        assert_eq!(ingest_codex_logs_batched(&db, &home, 2), 0);
        assert_eq!(ingest_codex_logs_batched(&db, &home, 2), 0);
        assert_eq!(err_count(&db), 5);

        // 2. Inode replacement: replace `logs_2.sqlite` with a new file whose `tip_ts` (..015) < `lts` (..030).
        let old_ino = fs::metadata(&logs_path).unwrap().ino();
        let replacement = codex_dir.join("logs_replacement.sqlite");
        let rep_db = Connection::open(&replacement).unwrap();
        init_logs_schema(&rep_db);
        for (id, ts, target) in [
            (1i64, 1_700_000_000i64, "codex::err_neg5"),
            (2, 1_700_000_010, "codex::err_10"),
            (3, 1_700_000_015, "codex::err_15_historical"),
        ] {
            rep_db
                .execute(
                    "INSERT INTO logs (id, ts, level, target) VALUES (?1, ?2, 'ERROR', ?3)",
                    params![id, ts, target],
                )
                .unwrap();
        }
        drop(rep_db);
        fs::rename(&replacement, &logs_path).unwrap();
        assert_ne!(fs::metadata(&logs_path).unwrap().ino(), old_ino);

        assert_eq!(ingest_codex_logs_batched(&db, &home, 2), 0);
        assert_eq!(ingest_codex_logs_batched(&db, &home, 2), 0);
        assert_eq!(err_count(&db), 5);

        // 3. Failed `files` cursor update must roll back `harness_errors` inserts atomically.
        db.execute_batch(
            "CREATE TRIGGER abort_codex_cursor BEFORE INSERT ON files
             WHEN NEW.harness = 'codex_logs'
             BEGIN
                 SELECT RAISE(ABORT, 'simulated cursor write failure');
             END;",
        )
        .unwrap();
        let rep_db = Connection::open(&logs_path).unwrap();
        rep_db
            .execute(
                "INSERT INTO logs (id, ts, level, target) VALUES (4, 1700000040, 'ERROR', 'codex::err_40')",
                [],
            )
            .unwrap();
        drop(rep_db);

        assert_eq!(ingest_codex_logs_batched(&db, &home, 2), 0);
        assert_eq!(err_count(&db), 5);

        db.execute_batch("DROP TRIGGER abort_codex_cursor;").unwrap();
        assert_eq!(ingest_codex_logs_batched(&db, &home, 2), 1);
        assert_eq!(ingest_codex_logs_batched(&db, &home, 2), 0);
        assert_eq!(err_count(&db), 6);

        drop(db);
        fs::remove_dir_all(&home).unwrap();
    }

    #[test]
    fn legacy_upgrade_dedupes_multiset_exceeding_batch_limit_at_same_ts() {
        let home = std::env::temp_dir().join(format!(
            "traka-codex-legacy-multiset-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&home);
        let codex_dir = home.join(".codex");
        fs::create_dir_all(&codex_dir).unwrap();

        let logs_path = codex_dir.join("logs_2.sqlite");
        let logs_db = Connection::open(&logs_path).unwrap();
        logs_db
            .execute_batch(
                "CREATE TABLE logs (
                    id INTEGER PRIMARY KEY,
                    ts INTEGER NOT NULL,
                    ts_nanos INTEGER NOT NULL DEFAULT 0,
                    level TEXT NOT NULL,
                    target TEXT NOT NULL
                );
                CREATE INDEX idx_logs_ts ON logs(ts DESC, ts_nanos DESC, id DESC);",
            )
            .unwrap();

        let lts = 1_700_000_100i64;
        // 12 matching rows all at `ts == lts` (starting at non-positive rowids -1, 0, 1..=10),
        // including 3 identical `codex::dup_target` rows to exercise multiset counting.
        let same_ts_rows: Vec<(i64, &'static str, String)> = vec![
            (-1, "ERROR", "codex::err_neg1".into()),
            (0, "ERROR", "codex::err_zero".into()),
            (1, "ERROR", "codex::dup_target".into()),
            (2, "ERROR", "codex::err_2".into()),
            (3, "ERROR", "codex::err_3".into()),
            (4, "ERROR", "codex::dup_target".into()),
            (5, "WARN", "codex::http_retry_5".into()),
            (6, "ERROR", "codex::err_6".into()),
            (7, "ERROR", "codex::err_7".into()),
            (8, "ERROR", "codex::dup_target".into()),
            (9, "ERROR", "codex::err_9".into()),
            (10, "ERROR", "codex::err_10".into()),
        ];
        for (id, level, target) in &same_ts_rows {
            logs_db
                .execute(
                    "INSERT INTO logs (id, ts, level, target) VALUES (?1, ?2, ?3, ?4)",
                    params![id, lts, level, target],
                )
                .unwrap();
        }
        drop(logs_db);

        // Case A: All rows in `logs` are at `ts == lts`, `batch_limit = 3` (12 > 3),
        // and 7 of the 12 rows (spanning first, middle, 2 of 3 `dup_target`, and last rowid 10)
        // already exist in `harness_errors` before cursor upgrade.
        let legacy_a = crate::db::open_db(&home.join("legacy_a.db")).unwrap();
        for idx in [0usize, 1, 2, 4, 5, 7, 11] {
            let (_, level, ref target) = same_ts_rows[idx];
            legacy_a
                .execute(
                    "INSERT INTO harness_errors (harness, ts_ms, session_id, level, target, kind)
                     VALUES ('codex', ?1, NULL, ?2, ?3, 'codex_log')",
                    params![lts * 1_000, level, target],
                )
                .unwrap();
        }
        let mut added_a = 0;
        loop {
            let n = ingest_codex_logs_batched(&legacy_a, &home, 3);
            if n == 0 {
                break;
            }
            added_a += n;
        }
        assert_eq!(added_a, 5);
        // Subsequent call must remain idempotent with 0 duplicates.
        assert_eq!(ingest_codex_logs_batched(&legacy_a, &home, 3), 0);

        let fetch_multiset = |c: &Connection| -> Vec<(i64, String, String)> {
            let mut v: Vec<(i64, String, String)> = c
                .prepare(
                    "SELECT ts_ms, level, target FROM harness_errors
                     WHERE harness = 'codex' ORDER BY ts_ms ASC, level ASC, target ASC",
                )
                .unwrap()
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
                .unwrap()
                .map(Result::unwrap)
                .collect();
            v.sort();
            v
        };
        let mut expected_a: Vec<(i64, String, String)> = same_ts_rows
            .iter()
            .map(|(_, lvl, tgt)| (lts * 1_000, (*lvl).to_string(), tgt.clone()))
            .collect();
        expected_a.sort();
        assert_eq!(fetch_multiset(&legacy_a), expected_a);

        // Case B: All 12 rows at `ts == lts` already exist in `harness_errors` (> batch_limit = 3),
        // plus 5 newer rows at `ts = lts + 1` that must still drain across batched calls.
        let logs_db = Connection::open(&logs_path).unwrap();
        for i in 0..5 {
            logs_db
                .execute(
                    "INSERT INTO logs (id, ts, level, target) VALUES (?1, ?2, 'ERROR', ?3)",
                    params![20 + i, lts + 1, format!("codex::next_sec_{i}")],
                )
                .unwrap();
        }
        drop(logs_db);

        let legacy_b = crate::db::open_db(&home.join("legacy_b.db")).unwrap();
        for (_, level, target) in &same_ts_rows {
            legacy_b
                .execute(
                    "INSERT INTO harness_errors (harness, ts_ms, session_id, level, target, kind)
                     VALUES ('codex', ?1, NULL, ?2, ?3, 'codex_log')",
                    params![lts * 1_000, level, target],
                )
                .unwrap();
        }
        assert_eq!(ingest_codex_logs_batched(&legacy_b, &home, 3), 3);
        assert_eq!(ingest_codex_logs_batched(&legacy_b, &home, 3), 2);
        assert_eq!(ingest_codex_logs_batched(&legacy_b, &home, 3), 0);

        let mut expected_b = expected_a;
        for i in 0..5 {
            expected_b.push((
                (lts + 1) * 1_000,
                "ERROR".to_string(),
                format!("codex::next_sec_{i}"),
            ));
        }
        expected_b.sort();
        assert_eq!(fetch_multiset(&legacy_b), expected_b);

        drop(legacy_a);
        drop(legacy_b);
        fs::remove_dir_all(&home).unwrap();
    }
}
