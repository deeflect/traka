//! Streaming parser for Claude Code transcripts (`~/.claude/projects/**/*.jsonl`).

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};

use memchr::memmem::Finder;
use serde::Deserialize;
use serde_json::value::RawValue;
use serde_json::Value;

use crate::db::{ parse_ts_ms, CompactionRow, HarnessErrorRow, SessionData, ShapeRow, ToolRow, TurnRow};

pub fn discover(home: &Path) -> Vec<PathBuf> {
    let root = home.join(".claude/projects");
    let mut out = Vec::new();
    walk_jsonl(&root, &mut out);
    out.sort();
    out
}

fn is_non_transcript_dir(name: &std::ffi::OsStr) -> bool {
    let Some(s) = name.to_str() else { return false };
    matches!(s, "tool-results" | "memory" | "model-calls") || s.starts_with("pdf-")
}

fn walk_jsonl(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(rd) = fs::read_dir(dir) else { return };
    for entry in rd.flatten() {
        let Ok(ft) = entry.file_type() else { continue };
        let name = entry.file_name();
        if ft.is_dir() {
            if !is_non_transcript_dir(&name) {
                walk_jsonl(&entry.path(), out);
            }
        } else if ft.is_file() {
            if Path::new(&name).extension().is_some_and(|e| e == "jsonl") {
                out.push(entry.path());
            }
        } else if ft.is_symlink() {
            let p = entry.path();
            if p.is_dir() {
                if !is_non_transcript_dir(&name) {
                    walk_jsonl(&p, out);
                }
            } else if p.extension().is_some_and(|e| e == "jsonl") {
                out.push(p);
            }
        }
    }
}

pub fn session_identity(path: &Path) -> (String, bool, Option<String>) {
    let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("unknown");
    let parts: Vec<&str> = path.components().filter_map(|c| c.as_os_str().to_str()).collect();
    if let Some(idx) = parts.iter().position(|&c| c == "subagents") {
        let parent = idx.checked_sub(1).and_then(|i| parts.get(i)).copied().unwrap_or("parent");
        return (format!("claude:{parent}/{stem}"), true, Some(format!("claude:{parent}")));
    }
    (format!("claude:{stem}"), false, None)
}

#[derive(Deserialize)]
struct Line<'a> {
    #[serde(rename = "type")]
    kind: Option<&'a str>,
    subtype: Option<&'a str>,
    timestamp: Option<&'a str>,
    cwd: Option<String>,
    version: Option<String>,
    #[serde(rename = "isSidechain")]
    sidechain: Option<bool>,
    #[serde(rename = "isMeta")]
    is_meta: Option<bool>,
    #[serde(rename = "requestId")]
    request_id: Option<String>,
    #[serde(rename = "shapeHash")]
    shape_hash: Option<String>,
    #[serde(borrow)]
    shape: Option<ShapePayload<'a>>,
    #[serde(rename = "cacheControl")]
    cache_control: Option<Vec<CacheCtrlEntry>>,
    #[serde(rename = "perTurnEffort")]
    per_turn_effort: Option<String>,
    effort: Option<String>,
    #[serde(rename = "durationMs")]
    duration_ms: Option<i64>,
    #[serde(rename = "thinkingDurationMs")]
    thinking_duration_ms: Option<i64>,
    #[serde(rename = "attributionSkill")]
    attribution_skill: Option<String>,
    #[serde(rename = "apiError")]
    api_error: Option<Value>,
    #[serde(rename = "apiErrorStatus")]
    api_error_status: Option<i64>,
    #[serde(rename = "totalAPIDuration")]
    total_api_duration: Option<u64>,
    #[serde(rename = "totalAPIDurationWithoutRetries")]
    total_api_no_retry: Option<u64>,
    #[serde(rename = "totalToolDuration")]
    total_tool_duration: Option<u64>,
    #[serde(rename = "totalLinesAdded")]
    total_lines_added: Option<u64>,
    #[serde(rename = "totalLinesRemoved")]
    total_lines_removed: Option<u64>,
    #[serde(rename = "permissionDecision")]
    permission_decision: Option<PermissionDecision>,
    #[serde(rename = "hookCount")]
    hook_count: Option<u32>,
    #[serde(rename = "hookInfos")]
    hook_infos: Option<Vec<HookInfo>>,
    #[serde(rename = "compactMetadata")]
    compact: Option<CompactMeta>,
    #[serde(rename = "interruptedMessageId")]
    interrupted: Option<serde::de::IgnoredAny>,
    #[serde(borrow)]
    message: Option<Msg<'a>>,
}

#[derive(Deserialize)]
struct ShapePayload<'a> {
    #[serde(borrow)]
    system: Option<&'a RawValue>,
    tools: Option<Vec<Value>>,
}

#[derive(Deserialize)]
struct CacheCtrlEntry {
    value: Option<CacheCtrlValue>,
}

#[derive(Deserialize)]
struct CacheCtrlValue {
    ttl: Option<String>,
}

#[derive(Deserialize)]
struct PermissionDecision {
    decision: Option<String>,
}

#[derive(Deserialize)]
struct HookInfo {
    #[serde(rename = "durationMs")]
    duration_ms: Option<u64>,
}

#[derive(Deserialize)]
struct CompactMeta {
    trigger: Option<String>,
    #[serde(rename = "preTokens")]
    pre_tokens: Option<u64>,
    #[serde(rename = "postTokens")]
    post_tokens: Option<u64>,
    #[serde(rename = "cumulativeDroppedTokens")]
    dropped_tokens: Option<u64>,
    #[serde(rename = "durationMs")]
    duration_ms: Option<i64>,
}

#[derive(Deserialize)]
struct Msg<'a> {
    id: Option<String>,
    model: Option<String>,
    stop_reason: Option<String>,
    usage: Option<Usage>,
    #[serde(borrow)]
    content: Option<&'a RawValue>,
}

#[derive(Deserialize)]
struct Usage {
    #[serde(default)]
    input_tokens: u64,
    #[serde(default)]
    output_tokens: u64,
    #[serde(default)]
    cache_creation_input_tokens: u64,
    #[serde(default)]
    cache_read_input_tokens: u64,
    speed: Option<String>,
    cache_creation: Option<CacheCreation>,
    output_tokens_details: Option<OutputDetails>,
}

#[derive(Deserialize)]
struct CacheCreation {
    #[serde(default)]
    ephemeral_5m_input_tokens: u64,
    #[serde(default)]
    ephemeral_1h_input_tokens: u64,
}

#[derive(Deserialize)]
struct OutputDetails {
    #[serde(default)]
    thinking_tokens: u64,
}

#[derive(Deserialize)]
struct Block<'a> {
    #[serde(rename = "type")]
    kind: Option<&'a str>,
    id: Option<String>,
    name: Option<String>,
    text: Option<&'a str>,
    #[serde(borrow)]
    input: Option<&'a RawValue>,
    tool_use_id: Option<String>,
    is_error: Option<bool>,
    #[serde(borrow)]
    content: Option<&'a RawValue>,
}

#[derive(Deserialize)]
struct TargetArg {
    file_path: Option<String>,
    path: Option<String>,
}

fn skip_ws(b: &[u8], mut i: usize) -> usize {
    while i < b.len() && b[i].is_ascii_whitespace() {
        i += 1;
    }
    i
}

fn scan_json_str(b: &[u8], start: usize) -> Option<(&[u8], usize, bool)> {
    let mut i = start;
    let mut escaped = false;
    while let Some(rel) = memchr::memchr2(b'"', b'\\', &b[i..]) {
        let pos = i + rel;
        if b[pos] == b'\\' {
            escaped = true;
            if pos + 1 >= b.len() {
                return None;
            }
            i = pos + 2;
        } else {
            return Some((&b[start..pos], pos + 1, escaped));
        }
    }
    None
}

/// Extracts the unescaped top-level `"type"` string value of a JSON object without parsing nested payloads.
fn top_level_type(line: &[u8]) -> Option<&str> {
    let mut i = skip_ws(line, 0);
    if line.get(i) != Some(&b'{') {
        return None;
    }
    i += 1;
    let mut depth = 1usize;
    let mut expect_key = true;
    while i < line.len() {
        match line[i] {
            b' ' | b'\t' | b'\r' | b'\n' => i += 1,
            b'"' if depth == 1 && expect_key => {
                let (key, next, escaped) = scan_json_str(line, i + 1)?;
                i = skip_ws(line, next);
                if line.get(i) != Some(&b':') {
                    return None;
                }
                i = skip_ws(line, i + 1);
                expect_key = false;
                if !escaped && key == b"type" {
                    if line.get(i) == Some(&b'"') {
                        let (val, _, val_escaped) = scan_json_str(line, i + 1)?;
                        if !val_escaped {
                            return std::str::from_utf8(val).ok();
                        }
                    }
                    return None;
                }
            }
            b'"' => {
                let (_, next, _) = scan_json_str(line, i + 1)?;
                i = next;
            }
            b'{' | b'[' => {
                depth += 1;
                i += 1;
            }
            b'}' | b']' => {
                depth -= 1;
                if depth == 0 {
                    return None;
                }
                i += 1;
            }
            b',' if depth == 1 => {
                expect_key = true;
                i += 1;
            }
            _ => i += 1,
        }
    }
    None
}

pub fn parse_file(path: &Path) -> Result<SessionData, String> {
    let (id, is_subagent, parent_id) = session_identity(path);
    let mut data = SessionData { id, harness: "claude".into(), is_subagent, parent_id, ..Default::default() };
    let f = File::open(path).map_err(|e| e.to_string())?;
    let mut reader = BufReader::with_capacity(256 * 1024, f);

    let f_usage = Finder::new(br#""usage""#);

    let mut cur_shape: Option<String> = None;
    let mut cur_ttl: Option<String> = None;
    let mut cur_breakpoints: Option<u32> = None;
    let mut turn_by_key: HashMap<(String, String), usize> = HashMap::new();
    let mut tool_idx_by_id: HashMap<String, usize> = HashMap::new();
    let mut saw_interrupt = false;
    let mut raw = Vec::new();

    loop {
        raw.clear();
        if reader.read_until(b'\n', &mut raw).map_err(|e| e.to_string())? == 0 {
            break;
        }
        let line = raw.strip_suffix(b"\n").unwrap_or(&raw);
        if line.is_empty() {
            continue;
        }
        // Keep `api-request-shape` and `cost-state`; skip heavy non-telemetry payloads unless carrying usage.
        if matches!(
            top_level_type(line),
            Some(
                "api-request-blob"
                    | "file-history-snapshot"
                    | "attachment"
                    | "queue-operation"
                    | "progress"
                    | "data-flow-records"
            )
        ) && f_usage.find(line).is_none()
        {
            continue;
        }

        let Ok(l) = serde_json::from_slice::<Line>(line) else { continue };
        let ts_ms = l.timestamp.and_then(parse_ts_ms).unwrap_or(0);
        if data.project.is_none() {
            data.project = l.cwd;
        }
        if data.cli_version.is_none() {
            data.cli_version = l.version;
        }
        data.is_subagent |= l.sidechain == Some(true);

        match l.kind {
            Some("api-request-shape") => {
                if let (Some(hash), Some(sh)) = (l.shape_hash, l.shape) {
                    let system_bytes = sh.system.map_or(0, |r| r.get().len());
                    let tools = sh.tools.unwrap_or_default();
                    let names: Vec<String> = tools
                        .iter()
                        .filter_map(|t| t.get("name").and_then(Value::as_str).or_else(|| t.as_str()).map(str::to_string))
                        .collect();
                    let mcp_tools_count = names.iter().filter(|n| n.starts_with("mcp__")).count();
                    let mut tool_names = names.join(",");
                    if tool_names.len() > 500 {
                        tool_names.truncate(tool_names.floor_char_boundary(500));
                    }
                    data.shapes.push(ShapeRow {
                        shape_hash: hash,
                        harness: "claude".into(),
                        system_bytes,
                        tools_count: tools.len(),
                        mcp_tools_count,
                        tool_names,
                    });
                }
            }
            Some("api-request") => {
                if l.shape_hash.is_some() {
                    cur_shape = l.shape_hash;
                }
                if let Some(cc) = l.cache_control {
                    cur_breakpoints = Some(cc.len() as u32);
                    let has_1h = cc.iter().any(|e| e.value.as_ref().and_then(|v| v.ttl.as_deref()) == Some("1h"));
                    cur_ttl = if has_1h {
                        Some("1h".into())
                    } else if !cc.is_empty() {
                        Some("5m".into())
                    } else {
                        None
                    };
                }
            }
            Some("cost-state") => {
                data.api_ms = data.api_ms.max(l.total_api_duration.unwrap_or(0));
                data.api_no_retry_ms = data.api_no_retry_ms.max(l.total_api_no_retry.unwrap_or(0));
                data.tool_ms = data.tool_ms.max(l.total_tool_duration.unwrap_or(0));
                data.lines_added = data.lines_added.max(l.total_lines_added.unwrap_or(0));
                data.lines_removed = data.lines_removed.max(l.total_lines_removed.unwrap_or(0));
            }
            Some("system") => match l.subtype {
                Some("compact_boundary") => {
                    if let Some(cm) = l.compact {
                        data.compactions.push(CompactionRow {
                            ts_ms,
                            trigger: cm.trigger,
                            pre_tokens: cm.pre_tokens,
                            post_tokens: cm.post_tokens,
                            dropped_tokens: cm.dropped_tokens,
                            duration_ms: cm.duration_ms,
                        });
                    }
                }
                Some("turn_duration") => {
                    if let (Some(dur), Some(last)) = (l.duration_ms, data.turns.last_mut()) {
                        if last.duration_ms.is_none() {
                            last.duration_ms = Some(dur);
                        }
                    }
                }
                Some("stop_hook_summary") => {
                    data.hook_count = data.hook_count.saturating_add(l.hook_count.unwrap_or(0));
                    if let Some(infos) = l.hook_infos {
                        data.hook_ms += infos.iter().filter_map(|h| h.duration_ms).sum::<u64>();
                    }
                }
                _ => {}
            },
            Some("assistant") => {
                if l.api_error.is_some() || l.api_error_status.is_some() {
                    data.api_errors += 1;
                    data.errors.push(HarnessErrorRow {
                        ts_ms,
                        level: Some("ERROR".into()),
                        target: Some("api".into()),
                        status_code: l.api_error_status,
                        kind: l.api_error.as_ref().and_then(|v| v.as_str().map(str::to_string)).or_else(|| Some("api_error".into())),
                    });
                }
                let Some(msg) = l.message else { continue };
                let model = msg.model.filter(|m| m != "<synthetic>");
                let stop_reason = msg.stop_reason;
                let dedup_key = match (&msg.id, &l.request_id) {
                    (Some(mid), Some(rid)) => Some((mid.clone(), rid.clone())),
                    (Some(mid), None) => Some((mid.clone(), String::new())),
                    _ => None,
                };
                let turn_idx = if let Some(u) = msg.usage {
                    let (w5, w1) = match u.cache_creation {
                        Some(cc) => (cc.ephemeral_5m_input_tokens, cc.ephemeral_1h_input_tokens),
                        None => (u.cache_creation_input_tokens, 0),
                    };
                    let thinking = u.output_tokens_details.map_or(0, |d| d.thinking_tokens);
                    let effort = l.per_turn_effort.or(l.effort);
                    if let Some(idx) = dedup_key.as_ref().and_then(|k| turn_by_key.get(k).copied()) {
                        let t = &mut data.turns[idx];
                        if ts_ms > t.ts_ms {
                            t.ts_ms = ts_ms;
                        }
                        t.input_tok = t.input_tok.max(u.input_tokens);
                        t.cache_read_tok = t.cache_read_tok.max(u.cache_read_input_tokens);
                        t.cache_write_5m_tok = t.cache_write_5m_tok.max(w5);
                        t.cache_write_1h_tok = t.cache_write_1h_tok.max(w1);
                        t.output_tok = t.output_tok.max(u.output_tokens);
                        t.thinking_tok = t.thinking_tok.max(thinking);
                        if model.is_some() {
                            t.model = model;
                        }
                        if u.speed.is_some() {
                            t.speed = u.speed;
                        }
                        if effort.is_some() {
                            t.effort = effort;
                        }
                        if stop_reason.is_some() {
                            t.stop_reason = stop_reason;
                        }
                        if l.thinking_duration_ms.is_some() {
                            t.thinking_ms = l.thinking_duration_ms;
                        }
                        if l.attribution_skill.is_some() {
                            t.skill = l.attribution_skill;
                        }
                        if l.api_error_status.is_some() {
                            t.api_error_status = l.api_error_status;
                        }
                        if cur_shape.is_some() {
                            t.shape_hash = cur_shape.clone();
                        }
                        if cur_ttl.is_some() {
                            t.cache_ttl = cur_ttl.clone();
                        }
                        if cur_breakpoints.is_some() {
                            t.cache_breakpoints = cur_breakpoints;
                        }
                        idx
                    } else {
                        let idx = data.turns.len();
                        if let Some(k) = dedup_key {
                            turn_by_key.insert(k, idx);
                        }
                        data.turns.push(TurnRow {
                            seq: idx,
                            ts_ms,
                            model,
                            speed: u.speed,
                            effort,
                            input_tok: u.input_tokens,
                            cache_read_tok: u.cache_read_input_tokens,
                            cache_write_5m_tok: w5,
                            cache_write_1h_tok: w1,
                            output_tok: u.output_tokens,
                            thinking_tok: thinking,
                            shape_hash: cur_shape.clone(),
                            stop_reason,
                            thinking_ms: l.thinking_duration_ms,
                            skill: l.attribution_skill,
                            cache_ttl: cur_ttl.clone(),
                            cache_breakpoints: cur_breakpoints,
                            api_error_status: l.api_error_status,
                            ..Default::default()
                        });
                        idx
                    }
                } else {
                    data.turns.len().saturating_sub(1)
                };

                if let Some(content) = msg.content {
                    if content.get().starts_with('[') {
                        if let Ok(blocks) = serde_json::from_str::<Vec<Block>>(content.get()) {
                            for b in blocks {
                                if b.kind != Some("tool_use") {
                                    continue;
                                }
                                let Some(name) = b.name else { continue };
                                if let Some(tid) = b.id.as_ref() {
                                    if tool_idx_by_id.contains_key(tid) {
                                        continue;
                                    }
                                }
                                let mcp_server = name.strip_prefix("mcp__").and_then(|s| s.split("__").next()).map(str::to_string);
                                let arg_raw = b.input.map_or("", |r| r.get());
                                let target = if arg_raw.len() < 65_536 {
                                    serde_json::from_str::<TargetArg>(arg_raw)
                                        .ok()
                                        .and_then(|a| a.file_path.or(a.path))
                                        .filter(|s| !s.is_empty())
                                } else {
                                    None
                                };
                                let (target_hash, read_path) = crate::db::tool_target(&name, target);
                                let t_idx = data.tools.len();
                                if let Some(tid) = b.id {
                                    tool_idx_by_id.insert(tid, t_idx);
                                }
                                data.tools.push(ToolRow {
                                    turn_seq: turn_idx,
                                    ts_ms,
                                    tool_name: name,
                                    mcp_server,
                                    target_hash,
                                    read_path,
                                    arg_bytes: arg_raw.len(),
                                    ..Default::default()
                                });
                            }
                        }
                    }
                }
            }
            Some("user") => {
                if l.interrupted.is_some() {
                    data.interrupts += 1;
                    saw_interrupt = true;
                }
                if l.permission_decision.as_ref().and_then(|p| p.decision.as_deref()) == Some("deny") {
                    data.permission_denials += 1;
                    if let Some(last_tool) = data.tools.last_mut() {
                        last_tool.denied = true;
                    }
                }
                if let Some(content) = l.message.and_then(|m| m.content) {
                    let s = content.get();
                    if s.starts_with('"') {
                        if l.is_meta != Some(true) {
                            if let Ok(txt) = serde_json::from_str::<String>(s) {
                                if txt.trim_start().starts_with("[Request interrupted") {
                                    saw_interrupt = true;
                                } else if let Some(row) = crate::prompts::build_prompt(&txt, ts_ms, data.prompt_rows.len(), saw_interrupt) {
                                    data.prompt_rows.push(row);
                                    data.prompts += 1;
                                    saw_interrupt = false;
                                }
                            }
                        }
                    } else if s.starts_with('[') {
                        if let Ok(blocks) = serde_json::from_str::<Vec<Block>>(s) {
                            if l.is_meta != Some(true) {
                                let joined = blocks
                                    .iter()
                                    .filter(|b| b.kind == Some("text"))
                                    .filter_map(|b| b.text)
                                    .collect::<Vec<_>>()
                                    .join("\n");
                                if joined.trim_start().starts_with("[Request interrupted") {
                                    saw_interrupt = true;
                                } else if let Some(row) = crate::prompts::build_prompt(&joined, ts_ms, data.prompt_rows.len(), saw_interrupt) {
                                    data.prompt_rows.push(row);
                                    data.prompts += 1;
                                    saw_interrupt = false;
                                }
                            }
                            for b in blocks {
                                if b.kind != Some("tool_result") {
                                    continue;
                                }
                                let Some(tid) = b.tool_use_id else { continue };
                                let Some(&t_idx) = tool_idx_by_id.get(&tid) else { continue };
                                let res_bytes = b.content.map_or(0, |r| r.get().len());
                                data.tools[t_idx].result_bytes = data.tools[t_idx].result_bytes.max(res_bytes);
                                data.tools[t_idx].is_error |= b.is_error == Some(true);
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }

    Ok(data)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::finalize_session;

    #[test]
    fn parses_shape_cost_state_skill_stop_reason_and_prompts() {
        let dir = std::env::temp_dir().join(format!("traka-claude-v2-{}", std::process::id()));
        let sub = dir.join("proj/parent-uuid/subagents");
        fs::create_dir_all(&sub).unwrap();
        let main_path = dir.join("proj/parent-uuid.jsonl");
        let lines = [
            r#"{"type":"api-request-shape","timestamp":"2026-11-20T10:00:00Z","shapeHash":"s1","shape":{"system":"sys","tools":[{"name":"Read"},{"name":"mcp__demo__get_tree"}]}}"#,
            r#"{"type":"api-request","timestamp":"2026-11-20T10:00:00Z","version":"2.1.331","shapeHash":"s1","cacheControl":[{"path":["system",1],"value":{"type":"ephemeral","ttl":"1h"}}]}"#,
            r#"{"type":"user","timestamp":"2026-11-20T10:00:00Z","message":{"role":"user","content":"fix the bug"}}"#,
            r#"{"type":"assistant","timestamp":"2026-11-20T10:00:01Z","cwd":"/w/app","requestId":"r1","thinkingDurationMs":650,"attributionSkill":"demo","message":{"id":"m1","model":"claude-sonnet-4-5","stop_reason":"tool_use","usage":{"input_tokens":100,"cache_creation":{"ephemeral_5m_input_tokens":0,"ephemeral_1h_input_tokens":5000},"cache_read_input_tokens":0,"output_tokens":80,"output_tokens_details":{"thinking_tokens":20}},"content":[{"type":"tool_use","id":"tu1","name":"mcp__demo__get_tree","input":{"file_path":"/w/app/a.rs"}}]}}"#,
            r#"{"type":"user","timestamp":"2026-11-20T10:00:03Z","permissionDecision":{"decision":"deny"},"message":{"role":"user","content":[{"type":"tool_result","tool_use_id":"tu1","is_error":true,"content":"denied"}]}}"#,
            r#"{"type":"cost-state","totalAPIDuration":5000,"totalAPIDurationWithoutRetries":4200,"totalToolDuration":900,"totalLinesAdded":40,"totalLinesRemoved":12}"#,
        ];
        fs::write(&main_path, lines.join("\n")).unwrap();
        let mut s = parse_file(&main_path).unwrap();
        finalize_session(&mut s);

        assert_eq!(s.prompts, 1);
        assert_eq!(s.permission_denials, 1);
        assert!(s.tools[0].denied);
        assert_eq!(s.api_ms, 5000);
        assert_eq!(s.api_no_retry_ms, 4200);
        assert_eq!(s.lines_added, 40);
        assert_eq!(s.lines_removed, 12);
        assert_eq!(s.shapes.len(), 1);
        assert_eq!(s.shapes[0].mcp_tools_count, 1);
        assert_eq!(s.turns[0].stop_reason.as_deref(), Some("tool_use"));
        assert_eq!(s.turns[0].thinking_ms, Some(650));
        assert_eq!(s.turns[0].skill.as_deref(), Some("demo"));
        assert_eq!(s.turns[0].cache_ttl.as_deref(), Some("1h"));
        assert_eq!(s.turns[0].cache_breakpoints, Some(1));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn utf8_tool_name_truncation_and_top_level_type_fast_filter() {
        let dir = std::env::temp_dir().join(format!("traka-claude-utf8-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("sess.jsonl");

        // 167 * 3 bytes = 501 bytes; byte index 500 falls inside the 167th 3-byte UTF-8 character.
        let utf8_tool = "工".repeat(167);
        assert_eq!(utf8_tool.len(), 501);
        assert!(!utf8_tool.is_char_boundary(500));

        let shape_line = serde_json::json!({
            "type": "api-request-shape",
            "timestamp": "2026-11-20T10:00:00Z",
            "shapeHash": "utf8-shape",
            "shape": {
                "system": "sys",
                "tools": [{ "name": utf8_tool }]
            }
        })
        .to_string();

        // User prompts & nested objects containing "progress", "attachment", and {"type":"progress"}
        let user_prompt_1 = serde_json::json!({
            "type": "user",
            "timestamp": "2026-11-20T10:00:01Z",
            "message": {
                "role": "user",
                "content": "why does {\"type\":\"progress\",\"attachment\":\"a.png\"} stall progress?"
            }
        })
        .to_string();
        let user_prompt_2 = serde_json::json!({
            "cwd": "/w/app",
            "toolUseResult": { "type": "progress", "kind": "attachment" },
            "type": "user",
            "timestamp": "2026-11-20T10:00:02Z",
            "message": {
                "role": "user",
                "content": "check api-request-blob and file-history-snapshot handling"
            }
        })
        .to_string();
        // Actual non-telemetry records that SHOULD be skipped
        let real_progress = r#"{"type":"progress","timestamp":"2026-11-20T10:00:03Z","message":{"role":"user","content":"ignored"}}"#;
        let real_snapshot = r#"{ "type" : "file-history-snapshot" , "snapshot": {"message":{"role":"user","content":"ignored"}} }"#;

        fs::write(
            &path,
            [
                shape_line.as_str(),
                user_prompt_1.as_str(),
                user_prompt_2.as_str(),
                real_progress,
                real_snapshot,
            ]
            .join("\n"),
        )
        .unwrap();

        let mut s = parse_file(&path).unwrap();
        finalize_session(&mut s);

        assert_eq!(s.shapes.len(), 1);
        assert_eq!(s.shapes[0].tool_names.len(), 498);
        assert_eq!(s.shapes[0].tool_names, "工".repeat(166));
        assert_eq!(s.prompts, 2);
        assert_eq!(s.prompt_rows.len(), 2);
        assert_eq!(s.project.as_deref(), Some("/w/app"));

        fs::remove_dir_all(&dir).unwrap();
    }
}
