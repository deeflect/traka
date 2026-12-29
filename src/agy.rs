//! Safe read-only parser for Antigravity CLI (`agy`) SQLite + protobuf conversations.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use ring::rand::{SecureRandom, SystemRandom};
use rusqlite::{Connection, OpenFlags};
use serde::Deserialize;

use crate::db::{fnv_hex, CompactionRow, PromptItemRow, SessionData, ToolRow, TurnRow};

fn collect_db_dir_with_wal_hint(dir: &Path, out: &mut Vec<(PathBuf, bool)>) {
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    let mut dbs: Vec<(PathBuf, std::ffi::OsString)> = Vec::new();
    let mut wals: std::collections::HashSet<std::ffi::OsString> = std::collections::HashSet::new();
    for entry in rd.flatten() {
        let name = entry.file_name();
        if let Some(s) = name.to_str() {
            if let Some(base) = s.strip_suffix("-wal") {
                if base.ends_with(".db") {
                    wals.insert(std::ffi::OsString::from(base));
                    continue;
                }
            }
            if s.ends_with(".db") {
                dbs.push((entry.path(), name));
            }
        }
    }
    for (p, name) in dbs {
        let has_wal = wals.contains(&name);
        out.push((p, has_wal));
    }
}

pub fn discover_with_wal_hint(home: &Path) -> Vec<(PathBuf, bool)> {
    let mut out = Vec::new();
    collect_db_dir_with_wal_hint(&home.join(".gemini/antigravity-cli/conversations"), &mut out);
    // T3 Code isolates each Antigravity instance under ~/.t3/userdata/providers/antigravity/<hash>/antigravity-acp/conversations/.
    if let Ok(profiles) = fs::read_dir(home.join(".t3/userdata/providers/antigravity")) {
        for entry in profiles.flatten() {
            collect_db_dir_with_wal_hint(&entry.path().join("antigravity-acp/conversations"), &mut out);
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out.dedup_by(|a, b| a.0 == b.0);
    out
}

#[cfg_attr(not(test), allow(dead_code))]
pub fn discover(home: &Path) -> Vec<PathBuf> {
    discover_with_wal_hint(home).into_iter().map(|(p, _)| p).collect()
}

fn wal_path(db: &Path) -> PathBuf {
    PathBuf::from(format!("{}-wal", db.display()))
}

fn shm_path(db: &Path) -> PathBuf {
    PathBuf::from(format!("{}-shm", db.display()))
}

fn sqlite_immutable_uri(db: &Path) -> String {
    let raw = db.to_string_lossy();
    let mut uri = String::with_capacity(raw.len() + 32);
    uri.push_str("file:");
    if raw.starts_with("//") {
        uri.push_str("//localhost");
    }
    for ch in raw.chars() {
        match ch {
            '%' => uri.push_str("%25"),
            '?' => uri.push_str("%3F"),
            '#' => uri.push_str("%23"),
            c if c.is_ascii_control() || c == ' ' => uri.push_str(&format!("%{:02X}", c as u8)),
            c => uri.push(c),
        }
    }
    uri.push_str("?mode=ro&immutable=1");
    uri
}

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Result<Self, String> {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let base = std::env::temp_dir();
        let rng = SystemRandom::new();
        for _ in 0..32 {
            let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
            let mut rand_bytes = [0u8; 8];
            rng.fill(&mut rand_bytes).map_err(|_| "system RNG failed".to_string())?;
            let nonce = u64::from_ne_bytes(rand_bytes);
            let cand = base.join(format!("{prefix}-{}-{seq}-{nonce:016x}", std::process::id()));
            #[cfg(unix)]
            let res = {
                use std::os::unix::fs::DirBuilderExt;
                fs::DirBuilder::new().mode(0o700).create(&cand)
            };
            #[cfg(not(unix))]
            let res = fs::create_dir(&cand);
            match res {
                Ok(()) => return Ok(Self(cand)),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e.to_string()),
            }
        }
        Err("failed to allocate exclusive temp directory".into())
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn with_db<T>(db: &Path, f: impl FnOnce(&Connection) -> T) -> Result<T, String> {
    // read_conn tolerates missing tables, so prove the file is SQLite before trusting an empty read.
    let check = |c: &Connection| -> Result<(), String> {
        c.query_row("SELECT COUNT(*) FROM sqlite_master", [], |r| r.get::<_, i64>(0))
            .map(|_| ())
            .map_err(|e| e.to_string())
    };
    if !wal_path(db).is_file() {
        let uri = sqlite_immutable_uri(db);
        let c = Connection::open_with_flags(uri, OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_URI)
            .map_err(|e| e.to_string())?;
        check(&c)?;
        return Ok(f(&c));
    }
    // Attach directly read-only when shared-memory WAL index exists to avoid multi-hundred-MB temp copies.
    if shm_path(db).is_file() {
        if let Ok(c) = Connection::open_with_flags(db, OpenFlags::SQLITE_OPEN_READ_ONLY) {
            let _ = c.busy_timeout(std::time::Duration::from_millis(250));
            if check(&c).is_ok() {
                return Ok(f(&c));
            }
        }
    }
    let tmp = TempDirGuard::new("traka-agy")?;
    let copy = tmp.path().join("c.db");
    fs::copy(db, &copy).map_err(|e| e.to_string())?;
    fs::copy(wal_path(db), wal_path(&copy)).map_err(|e| e.to_string())?;
    if shm_path(db).is_file() {
        let _ = fs::copy(shm_path(db), shm_path(&copy));
    }
    let c = Connection::open_with_flags(&copy, OpenFlags::SQLITE_OPEN_READ_WRITE).map_err(|e| e.to_string())?;
    check(&c)?;
    Ok(f(&c))
}

#[derive(Deserialize)]
struct ToolArgs {
    #[serde(rename = "Path", alias = "path", alias = "file_path")]
    path: Option<String>,
    #[serde(rename = "ServerName")]
    server: Option<String>,
    #[serde(rename = "ToolName")]
    tool: Option<String>,
}

pub fn parse_file(db: &Path) -> Result<SessionData, String> {
    let stem = db.file_stem().and_then(|s| s.to_str()).unwrap_or("unknown");
    let mut data = with_db(db, |c| read_conn(c, stem))?;
    if data.parent_id.as_deref() == Some(format!("agy:{stem}").as_str()) {
        data.parent_id = None;
        data.is_subagent = false;
    }
    Ok(data)
}

fn read_conn(c: &Connection, stem: &str) -> SessionData {
    let mut data = SessionData { id: format!("agy:{stem}"), harness: "agy".into(), ..Default::default() };

    if let Ok(mut st) = c.prepare("SELECT data FROM trajectory_metadata_blob WHERE id = 'main'") {
        if let Ok(mut rows) = st.query([]) {
            if let Ok(Some(row)) = rows.next() {
                if let Ok(blob) = row.get::<_, Vec<u8>>(0) {
                    if let Some(uri) = bytes(&blob, 7).and_then(|b| std::str::from_utf8(b).ok()) {
                        data.project = url::Url::parse(uri)
                            .ok()
                            .and_then(|u| u.to_file_path().ok())
                            .map(|p| p.to_string_lossy().into_owned());
                    }
                }
            }
        }
    }

    if let Ok(cnt) = c.query_row("SELECT COUNT(*) FROM executor_metadata", [], |r| r.get::<_, i64>(0)) {
        data.plan_handoffs = cnt.max(0) as u32;
    }

    let mut step_ms: HashMap<i64, i64> = HashMap::new();
    let mut raw_tools: Vec<(i64, ToolRow)> = Vec::new();
    let sql = "SELECT idx, step_type, metadata, length(step_payload), status, CASE WHEN step_type = 14 THEN step_payload END FROM steps ORDER BY idx";
    let sql_legacy = "SELECT idx, step_type, metadata, length(step_payload), 0, CASE WHEN step_type = 14 THEN step_payload END FROM steps ORDER BY idx";
    if let Ok(mut st) = c.prepare(sql).or_else(|_| c.prepare(sql_legacy)) {
        if let Ok(rows) = st.query_map([], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, Option<Vec<u8>>>(2)?,
                r.get::<_, Option<i64>>(3)?.unwrap_or(0) as usize,
                r.get::<_, Option<i64>>(4)?.unwrap_or(0),
                r.get::<_, Option<Vec<u8>>>(5)?,
            ))
        }) {
            for (idx, kind, meta, payload_len, status, user_payload) in rows.flatten() {
                let Some(ts_ms) = meta.as_deref().and_then(|m| bytes(m, 1)).and_then(time_ms) else {
                    continue;
                };
                step_ms.insert(idx, ts_ms);
                if kind == 14 {
                    let extracted = user_payload
                        .as_deref()
                        .and_then(|p| bytes(bytes(p, 19)?, 2))
                        .map(|b| String::from_utf8_lossy(b).into_owned());
                    match extracted {
                        Some(txt) if !txt.trim().is_empty() => {
                            if let Some(row) = crate::prompts::build_prompt(&txt, ts_ms, data.prompt_rows.len(), false) {
                                data.prompt_rows.push(row);
                                data.prompts += 1;
                            }
                        }
                        _ => {
                            data.prompts += 1;
                        }
                    }
                } else if kind == 23 {
                    data.compactions.push(CompactionRow {
                        ts_ms,
                        trigger: Some("checkpoint".into()),
                        ..Default::default()
                    });
                } else if kind == 132 {
                    if let Some(tc) = meta.as_deref().and_then(|m| bytes(m, 4)) {
                        let name = bytes(tc, 2).and_then(|n| std::str::from_utf8(n).ok()).unwrap_or("tool");
                        let args = bytes(tc, 3).unwrap_or_default();
                        let parsed = if name == "call_mcp_tool" || args.len() < 65_536 {
                            serde_json::from_slice::<ToolArgs>(args).ok()
                        } else {
                            None
                        };
                        let mut mcp_server = name.strip_prefix("mcp__").and_then(|s| s.split("__").next()).map(str::to_string);
                        let mut tool_name = name.to_string();
                        if name == "call_mcp_tool" {
                            if let Some(call) = &parsed {
                                mcp_server = call.server.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(str::to_owned);
                                if let (Some(server), Some(tool)) = (&mcp_server, call.tool.as_deref().map(str::trim).filter(|s| !s.is_empty())) {
                                    tool_name = format!("mcp__{server}__{tool}");
                                }
                            }
                        }
                        let target = parsed.and_then(|a| a.path).filter(|s| !s.is_empty());
                        let (target_hash, read_path) = crate::db::tool_target(&tool_name, target);
                        raw_tools.push((
                            idx,
                            ToolRow {
                                turn_seq: 0,
                                ts_ms,
                                tool_name,
                                mcp_server,
                                target_hash,
                                read_path,
                                arg_bytes: args.len(),
                                result_bytes: payload_len,
                                is_error: matches!(status, 4 | 7),
                                ..Default::default()
                            },
                        ));
                    }
                }
            }
        }
    }

    let mut turn_step_idx: Vec<(i64, usize)> = Vec::new();
    let mut captured_items = false;
    if let Ok(mut st) = c.prepare("SELECT idx, data FROM gen_metadata ORDER BY idx") {
        if let Ok(rows) = st.query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, Option<Vec<u8>>>(1)?))) {
            let last_step_ms = step_ms.values().copied().max().unwrap_or(0);
            for (_, blob) in rows.flatten() {
                let Some(d) = blob.as_deref() else { continue };
                let Some(g) = bytes(d, 1) else { continue };
                let u = bytes(g, 4).unwrap_or_default();
                let input_tok = varint(u, 2).unwrap_or(0);
                let output_tok = varint(u, 3).unwrap_or(0);
                let cache_read_tok = varint(u, 5).unwrap_or(0);
                let thinking_tok = varint(u, 9).unwrap_or(0);

                let ctx_block = bytes(g, 9).and_then(|f9| bytes(f9, 10)).unwrap_or_default();
                let prompt_tok_est = varint(ctx_block, 1).unwrap_or(0);
                let context_window = varint(ctx_block, 4);
                let sections = decode_sections(ctx_block);

                let d11 = bytes(g, 11).and_then(dur_ms);
                let d12 = bytes(g, 12).and_then(dur_ms);
                let duration_ms = match (d11, d12) {
                    (Some(a), Some(b)) => a.checked_add(b),
                    (Some(a), None) | (None, Some(a)) => Some(a),
                    (None, None) => None,
                };

                // Compute true static prompt shape hash from static section sizes (1.17.4 is per-request ID).
                let shape_hash = if sections.has_static() {
                    Some(fnv_hex(
                        format!(
                            "{}:{}:{}:{}:{}:{}",
                            sections.sys_tok.unwrap_or(0),
                            sections.tools_tok.unwrap_or(0),
                            sections.skills_tok.unwrap_or(0),
                            sections.rules_tok.unwrap_or(0),
                            sections.mcp_tok.unwrap_or(0),
                            sections.subagents_tok.unwrap_or(0),
                        )
                        .as_bytes(),
                    ))
                } else {
                    None
                };

                if !captured_items && !sections.items.is_empty() {
                    captured_items = true;
                    data.prompt_items = sections
                        .items
                        .into_iter()
                        .map(|((category, name), tokens)| PromptItemRow { category, name, tokens })
                        .collect();
                }

                let model = bytes(g, 21)
                    .or_else(|| bytes(g, 19))
                    .and_then(|m| std::str::from_utf8(m).ok())
                    .map(str::to_string);
                let effort = model.as_deref().and_then(infer_effort);

                let mut step_idx = None;
                for (_, val) in fields(g).filter(|(f, _)| *f == 20) {
                    let Val::Bytes(kv) = val else { continue };
                    let (Some(k), Some(v)) = (bytes(kv, 1), bytes(kv, 2).and_then(|v| std::str::from_utf8(v).ok())) else {
                        continue;
                    };
                    match k {
                        b"last_step_index" => step_idx = v.parse::<i64>().ok(),
                        b"subagent_type" if !v.is_empty() => data.is_subagent = true,
                        b"root_cascade_id" if !v.is_empty() => data.parent_id = Some(format!("agy:{v}")),
                        b"parent_cascade_id" if !v.is_empty() && data.parent_id.is_none() => {
                            data.parent_id = Some(format!("agy:{v}"));
                        }
                        _ => {}
                    }
                }
                let ts_ms = step_idx.and_then(|i| step_ms.get(&i).copied()).unwrap_or(last_step_ms);
                if ts_ms == 0 {
                    continue;
                }
                let seq = data.turns.len();
                if let Some(si) = step_idx {
                    turn_step_idx.push((si, seq));
                }
                data.turns.push(TurnRow {
                    seq,
                    ts_ms,
                    model,
                    effort,
                    input_tok,
                    cache_read_tok,
                    output_tok,
                    thinking_tok,
                    context_window,
                    prompt_tok_est,
                    duration_ms,
                    ttft_ms: d11,
                    shape_hash,
                    sys_tok: sections.sys_tok,
                    tools_tok: sections.tools_tok,
                    skills_tok: sections.skills_tok,
                    rules_tok: sections.rules_tok,
                    mcp_tok: sections.mcp_tok,
                    subagents_tok: sections.subagents_tok,
                    chat_tok: sections.chat_tok,
                    ..Default::default()
                });
            }
        }
    }

    // Inferred compaction detection: Chat Messages tokens drop >=30% and >=10k from >=20k on same model.
    let mut sorted_chat: Vec<(i64, Option<String>, Option<u64>)> = data
        .turns
        .iter()
        .map(|t| (t.ts_ms, t.model.clone(), t.chat_tok))
        .collect();
    sorted_chat.sort_by_key(|x| x.0);
    for win in sorted_chat.windows(2) {
        if let (Some(prev_c), Some(cur_c)) = (win[0].2, win[1].2) {
            if win[0].1 == win[1].1 && prev_c >= 20_000 && cur_c + 10_000 <= prev_c && cur_c * 100 <= prev_c * 70
                && !data.compactions.iter().any(|c| c.trigger.as_deref() == Some("checkpoint") && (win[0].0..=win[1].0).contains(&c.ts_ms))
            {
                data.compactions.push(CompactionRow {
                    ts_ms: win[1].0,
                    trigger: Some("auto_inferred".into()),
                    pre_tokens: Some(prev_c),
                    post_tokens: Some(cur_c),
                    dropped_tokens: Some(prev_c.saturating_sub(cur_c)),
                    duration_ms: None,
                });
            }
        }
    }

    for (step_idx, mut tool) in raw_tools {
        let turn_seq = turn_step_idx
            .iter()
            .rev()
            .find(|(si, _)| *si <= step_idx)
            .or_else(|| turn_step_idx.first())
            .map_or(0, |(_, seq)| *seq);
        tool.turn_seq = turn_seq;
        data.tools.push(tool);
    }
    data
}

#[derive(Default)]
struct SectionBreakdown {
    sys_tok: Option<u64>,
    tools_tok: Option<u64>,
    skills_tok: Option<u64>,
    rules_tok: Option<u64>,
    mcp_tok: Option<u64>,
    subagents_tok: Option<u64>,
    chat_tok: Option<u64>,
    items: BTreeMap<(String, String), u64>,
}

impl SectionBreakdown {
    fn has_static(&self) -> bool {
        self.sys_tok.unwrap_or(0) > 0
            || self.tools_tok.unwrap_or(0) > 0
            || self.skills_tok.unwrap_or(0) > 0
            || self.rules_tok.unwrap_or(0) > 0
            || self.mcp_tok.unwrap_or(0) > 0
            || self.subagents_tok.unwrap_or(0) > 0
    }
}

fn decode_sections(ctx_block: &[u8]) -> SectionBreakdown {
    let mut out = SectionBreakdown::default();
    let Some(f3) = bytes(ctx_block, 3) else { return out };
    for (_, val) in fields(f3).filter(|(f, _)| *f == 1) {
        let Val::Bytes(sec) = val else { continue };
        let Some(cat) = bytes(sec, 1).and_then(|b| std::str::from_utf8(b).ok()) else { continue };
        let tok = varint(sec, 4).unwrap_or(0);
        match cat {
            "System Prompt" => out.sys_tok = Some(tok),
            "Tools" => out.tools_tok = Some(tok),
            "Skills" => out.skills_tok = Some(tok),
            "Rules" => out.rules_tok = Some(tok),
            "Mcp Tools" => out.mcp_tok = Some(tok),
            "Subagents" => out.subagents_tok = Some(tok),
            "Chat Messages" => out.chat_tok = Some(tok),
            _ => {}
        }
        if cat != "Chat Messages" {
            for (_, iv) in fields(sec).filter(|(f, _)| *f == 5) {
                let Val::Bytes(item) = iv else { continue };
                let Some(name) = bytes(item, 1).and_then(|b| std::str::from_utf8(b).ok()) else { continue };
                let itok = varint(item, 3).unwrap_or(0);
                if itok > 0 {
                    *out.items.entry((cat.to_string(), name.to_string())).or_default() += itok;
                }
            }
        }
    }
    out
}

fn infer_effort(model: &str) -> Option<String> {
    let lower = model.to_lowercase();
    for tag in ["xhigh", "high", "medium", "low"] {
        if lower.contains(&format!("({tag})")) || lower.ends_with(&format!("-{tag}")) {
            return Some(tag.into());
        }
    }
    None
}

#[derive(Clone, Copy)]
enum Val<'a> {
    Int(u64),
    Bytes(&'a [u8]),
    Fixed,
}

fn fields(mut b: &[u8]) -> impl Iterator<Item = (u64, Val<'_>)> {
    std::iter::from_fn(move || {
        let key = take_varint(&mut b)?;
        let v = match key & 7 {
            0 => Val::Int(take_varint(&mut b)?),
            1 | 5 => {
                b = b.get(if key & 7 == 1 { 8 } else { 4 }..)?;
                Val::Fixed
            }
            2 => {
                let n = usize::try_from(take_varint(&mut b)?).ok()?;
                let v = b.get(..n)?;
                b = &b[n..];
                Val::Bytes(v)
            }
            _ => return None,
        };
        Some((key >> 3, v))
    })
}

fn take_varint(b: &mut &[u8]) -> Option<u64> {
    let mut v = 0u64;
    for (i, c) in b.iter().enumerate().take(10) {
        v |= u64::from(c & 0x7f) << (7 * i);
        if c & 0x80 == 0 {
            *b = &b[i + 1..];
            return Some(v);
        }
    }
    None
}

fn bytes(b: &[u8], f: u64) -> Option<&[u8]> {
    fields(b).find_map(|(n, v)| match v {
        Val::Bytes(x) if n == f => Some(x),
        _ => None,
    })
}

fn varint(b: &[u8], f: u64) -> Option<u64> {
    fields(b).find_map(|(n, v)| match v {
        Val::Int(x) if n == f => Some(x),
        _ => None,
    })
}

fn time_ms(t: &[u8]) -> Option<i64> {
    let secs = i64::try_from(varint(t, 1)?).ok()?;
    let nanos = match varint(t, 2) {
        Some(n) => i64::try_from(n).ok()?,
        None => 0,
    };
    secs.checked_mul(1000)?.checked_add(nanos / 1_000_000)
}

fn dur_ms(t: &[u8]) -> Option<i64> {
    let s = varint(t, 1).unwrap_or(0);
    let ns = varint(t, 2).unwrap_or(0);
    if s == 0 && ns == 0 {
        return None;
    }
    let secs = i64::try_from(s).ok()?;
    let nanos = i64::try_from(ns).ok()?;
    secs.checked_mul(1000)?.checked_add(nanos / 1_000_000)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::finalize_session;

    fn pb_int(f: u64, v: u64) -> Vec<u8> {
        let mut out = Vec::new();
        for mut x in [f << 3, v] {
            while x >= 0x80 {
                out.push(x as u8 | 0x80);
                x >>= 7;
            }
            out.push(x as u8);
        }
        out
    }
    fn pb_msg(f: u64, body: &[u8]) -> Vec<u8> {
        let mut out = pb_int(f, body.len() as u64);
        out[0] |= 2;
        [out, body.to_vec()].concat()
    }
    fn at(s: u64) -> Vec<u8> {
        pb_msg(1, &[pb_int(1, s)].concat())
    }

    #[test]
    fn parses_agy_sections_and_inferred_compaction() {
        let dir = std::env::temp_dir().join(format!("traka-agy-v2-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let db = dir.join("conv1.db");
        let c = Connection::open(&db).unwrap();
        c.execute_batch(
            "CREATE TABLE steps (idx INTEGER, step_type INTEGER, status INTEGER, metadata BLOB, step_payload BLOB);
             CREATE TABLE gen_metadata (idx INTEGER, data BLOB);
             CREATE TABLE trajectory_metadata_blob (id TEXT, data BLOB);
             CREATE TABLE executor_metadata (idx INTEGER, data BLOB);",
        )
        .unwrap();
        c.execute("INSERT INTO steps VALUES (0, 14, 0, ?1, ?2)", rusqlite::params![at(1_800_000_000), Vec::<u8>::new()]).unwrap();
        let tc = pb_msg(4, &[pb_msg(2, b"read_file"), pb_msg(3, br#"{"Path":"/w/app/a.rs"}"#)].concat());
        c.execute("INSERT INTO steps VALUES (1, 132, 4, ?1, ?2)", rusqlite::params![[at(1_800_000_005), tc].concat(), vec![b'x'; 2048]]).unwrap();
        c.execute("INSERT INTO steps VALUES (2, 15, 0, ?1, ?2)", rusqlite::params![at(1_800_000_010), Vec::<u8>::new()]).unwrap();
        c.execute("INSERT INTO executor_metadata VALUES (0, X'01')", []).unwrap();

        let make_gen = |step_idx: &[u8], chat_tok: u64, req_id: &[u8]| {
            let usage = pb_msg(4, &[pb_int(2, 500), pb_int(3, 300), pb_int(5, 9500), pb_int(9, 200)].concat());
            let sec_sys = pb_msg(1, &[pb_msg(1, b"System Prompt"), pb_int(4, 4600), pb_msg(5, &[pb_msg(1, b"artifacts"), pb_int(3, 1200)].concat())].concat());
            let sec_chat = pb_msg(1, &[pb_msg(1, b"Chat Messages"), pb_int(4, chat_tok)].concat());
            let f9 = pb_msg(9, &pb_msg(10, &[pb_int(1, 4600 + chat_tok), pb_msg(3, &[sec_sys, sec_chat].concat()), pb_int(4, 512000)].concat()));
            let d11 = pb_msg(11, &[pb_int(1, 2), pb_int(2, 500_000_000)].concat());
            let d12 = pb_msg(12, &[pb_int(1, 1), pb_int(2, 0)].concat());
            let f17 = pb_msg(17, &pb_msg(4, req_id));
            let kv1 = pb_msg(20, &[pb_msg(1, b"last_step_index"), pb_msg(2, step_idx)].concat());
            pb_msg(1, &[usage, f9, d11, d12, f17, kv1, pb_msg(21, b"Gemini 4 Neon (High)")].concat())
        };
        c.execute("INSERT INTO gen_metadata VALUES (0, ?1)", [make_gen(b"0", 40_000, b"reqA")]).unwrap();
        c.execute("INSERT INTO gen_metadata VALUES (1, ?1)", [make_gen(b"2", 12_000, b"reqB")]).unwrap();
        c.execute("INSERT INTO trajectory_metadata_blob VALUES ('main', ?1)", [pb_msg(7, b"file:///w/app")]).unwrap();
        drop(c);

        let mut s = parse_file(&db).unwrap();
        finalize_session(&mut s);
        assert_eq!(s.prompts, 1);
        assert_eq!(s.plan_handoffs, 1);
        assert_eq!(s.turns[0].sys_tok, Some(4600));
        assert_eq!(s.turns[0].shape_hash, s.turns[1].shape_hash);
        assert_eq!(s.compactions.len(), 1);
        assert_eq!(s.compactions[0].trigger.as_deref(), Some("auto_inferred"));
        assert_eq!(s.prompt_items[0].name, "artifacts");

        let c = Connection::open(&db).unwrap();
        c.execute("INSERT INTO steps VALUES (3, 23, 0, ?1, NULL)", [at(1_800_000_008)]).unwrap();
        let s = read_conn(&c, "conv1");
        assert_eq!(s.compactions.len(), 1);
        assert_eq!(s.compactions[0].trigger.as_deref(), Some("checkpoint"));
        drop(c);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn native_checkpoints_and_mcp_tools_survive_reindex() {
        let source = Connection::open_in_memory().unwrap();
        source.execute_batch("CREATE TABLE steps (idx INTEGER, step_type INTEGER, metadata BLOB, step_payload BLOB)").unwrap();
        for idx in [1, 2] {
            source.execute("INSERT INTO steps VALUES (?1, 23, ?2, NULL)", rusqlite::params![idx, at(10)]).unwrap();
        }
        let args = br#"{"ServerName":"calendar","ToolName":"list_events","Arguments":{"ServerName":"wrong"}}"#;
        let tc = pb_msg(4, &[pb_msg(2, b"call_mcp_tool"), pb_msg(3, args)].concat());
        source.execute("INSERT INTO steps VALUES (3, 132, ?1, NULL)", [[at(11), tc].concat()]).unwrap();
        let dir = std::env::temp_dir().join(format!("traka-native-{}", std::process::id()));
        let mut index = crate::db::open_db(&dir.join("index.db")).unwrap();
        let file = crate::db::FileMeta { path: "conv.db".into(), session_id: "agy:conv".into(), harness: "agy".into(), mtime_ms: 1, size_bytes: 1 };
        for _ in 0..2 {
            let mut session = read_conn(&source, "conv");
            finalize_session(&mut session);
            let tx = index.transaction().unwrap();
            crate::db::upsert_session(&tx, &file, &session, 1, None).unwrap();
            tx.commit().unwrap();
        }
        assert_eq!(index.query_row("SELECT COUNT(*) FROM compactions WHERE trigger = 'checkpoint' AND ts_ms = 10000", [], |r| r.get::<_, i64>(0)).unwrap(), 2);
        let tool: (String, String) = index.query_row("SELECT tool_name, mcp_server FROM tool_calls", [], |r| Ok((r.get(0)?, r.get(1)?))).unwrap();
        assert_eq!(tool, ("mcp__calendar__list_events".into(), "calendar".into()));
        drop(index);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn discovers_cli_and_t3_antigravity_dbs() {
        let home = std::env::temp_dir().join(format!("traka-agy-discover-{}", std::process::id()));
        let _ = fs::remove_dir_all(&home);
        let cli_dir = home.join(".gemini/antigravity-cli/conversations");
        let t3_dir = home.join(".t3/userdata/providers/antigravity/abc123/antigravity-acp/conversations");
        fs::create_dir_all(&cli_dir).unwrap();
        fs::create_dir_all(&t3_dir).unwrap();
        let a = cli_dir.join("cli1.db");
        let b = t3_dir.join("t3-1.db");
        let ignored = t3_dir.join("notes.txt");
        fs::write(&a, b"").unwrap();
        fs::write(&b, b"").unwrap();
        fs::write(&ignored, b"").unwrap();

        let found = discover(&home);
        assert_eq!(found, vec![a, b]);
        fs::remove_dir_all(&home).unwrap();
    }

    #[test]
    fn opens_immutable_sqlite_paths_with_uri_special_chars() {
        let dir = TempDirGuard::new("traka-agy-uri-test").unwrap();
        let weird_subdir = dir.path().join("dir%20with?query#frag & spaces");
        fs::create_dir_all(&weird_subdir).unwrap();
        let db = weird_subdir.join("conv%25?a=1#b.db");

        let c = Connection::open(&db).unwrap();
        c.execute_batch(
            "CREATE TABLE steps (idx INTEGER, step_type INTEGER, status INTEGER, metadata BLOB, step_payload BLOB);",
        )
        .unwrap();
        c.execute(
            "INSERT INTO steps VALUES (0, 14, 0, ?1, ?2)",
            rusqlite::params![at(1_800_000_123), Vec::<u8>::new()],
        )
        .unwrap();
        drop(c);
        assert!(!wal_path(&db).exists());

        let parsed = parse_file(&db).unwrap();
        assert_eq!(parsed.prompts, 1);
    }

    #[test]
    fn temp_dir_guard_is_exclusive_0700_and_cleans_up_on_panic_and_wal_copy() {
        let guard = TempDirGuard::new("traka-agy-guard").unwrap();
        let created_path = guard.path().to_path_buf();
        assert!(created_path.is_dir());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::symlink_metadata(&created_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o700);
        }
        drop(guard);
        assert!(!created_path.exists());

        let mut leaked_path = PathBuf::new();
        let unwind_res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let g = TempDirGuard::new("traka-agy-panic").unwrap();
            leaked_path = g.path().to_path_buf();
            fs::write(leaked_path.join("dummy.db"), b"payload").unwrap();
            panic!("simulated panic");
        }));
        assert!(unwind_res.is_err());
        assert!(!leaked_path.exists(), "TempDirGuard must clean up on panic");

        // Exercise WAL-without-SHM temp copy path in with_db and prove panic cleanup too.
        let src_dir = TempDirGuard::new("traka-agy-wal-src").unwrap();
        let db = src_dir.path().join("walconv.db");
        let c = Connection::open(&db).unwrap();
        c.pragma_update(None, "journal_mode", "WAL").unwrap();
        c.pragma_update(None, "wal_autocheckpoint", 0).unwrap();
        c.execute_batch(
            "CREATE TABLE steps (idx INTEGER, step_type INTEGER, status INTEGER, metadata BLOB, step_payload BLOB);",
        )
        .unwrap();
        c.execute(
            "INSERT INTO steps VALUES (0, 14, 0, ?1, ?2)",
            rusqlite::params![at(1_800_000_555), Vec::<u8>::new()],
        )
        .unwrap();
        // Copy DB and WAL into a second directory without any -shm file so with_db takes the temp-copy branch.
        let wal_only_dir = TempDirGuard::new("traka-agy-wal-only").unwrap();
        let wal_only_db = wal_only_dir.path().join("walconv.db");
        fs::copy(&db, &wal_only_db).unwrap();
        fs::copy(wal_path(&db), wal_path(&wal_only_db)).unwrap();
        drop(c);
        assert!(wal_path(&wal_only_db).is_file());
        assert!(!shm_path(&wal_only_db).exists());

        let parsed = parse_file(&wal_only_db).unwrap();
        assert_eq!(parsed.prompts, 1);

        let mut copied_db_parent = PathBuf::new();
        let wal_panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = with_db(&wal_only_db, |conn| {
                let p: Option<String> = conn
                    .query_row("PRAGMA database_list", [], |r| r.get(2))
                    .ok();
                if let Some(db_file) = p {
                    if let Some(parent) = Path::new(&db_file).parent() {
                        copied_db_parent = parent.to_path_buf();
                    }
                }
                panic!("boom inside with_db callback");
            });
        }));
        assert!(wal_panic.is_err());
        assert!(!copied_db_parent.as_os_str().is_empty());
        assert!(!copied_db_parent.exists(), "WAL temp dir must be cleaned up on panic");
    }

    #[test]
    fn checked_time_ms_and_dur_ms_reject_overflowing_varints() {
        assert_eq!(
            time_ms(&[pb_int(1, 1_800_000_000), pb_int(2, 250_000_000)].concat()),
            Some(1_800_000_000_250)
        );
        assert_eq!(
            dur_ms(&[pb_int(1, 3), pb_int(2, 750_000_000)].concat()),
            Some(3_750)
        );
        assert_eq!(dur_ms(&[]), None);

        for huge in [u64::MAX, i64::MAX as u64, (i64::MAX / 1000) as u64 + 1] {
            assert_eq!(time_ms(&pb_int(1, huge)), None);
            assert_eq!(dur_ms(&pb_int(1, huge)), None);
        }
        assert_eq!(time_ms(&[pb_int(1, 1), pb_int(2, u64::MAX)].concat()), None);
        assert_eq!(dur_ms(&[pb_int(1, 1), pb_int(2, u64::MAX)].concat()), None);
        assert_eq!(
            time_ms(&[pb_int(1, (i64::MAX / 1000) as u64), pb_int(2, 999_000_000)].concat()),
            None
        );
    }
}
