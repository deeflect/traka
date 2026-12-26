//! Additive, key-order-preserving, position-safe `traka install` & `traka uninstall`.

use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use ring::rand::{SecureRandom, SystemRandom};
use serde::de::{self, Deserializer, MapAccess, SeqAccess, Visitor};
use serde::ser::{SerializeMap, SerializeSeq, Serializer};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HarnessTarget {
    Claude,
    Codex,
    Agy,
}

impl HarnessTarget {
    pub fn parse_list(only: Option<&str>) -> Result<Vec<Self>, String> {
        let Some(raw) = only.map(str::trim).filter(|s| !s.is_empty()) else {
            return Ok(vec![Self::Claude, Self::Codex, Self::Agy]);
        };
        let mut out = Vec::new();
        for token in raw.split(',') {
            let t = match token.trim().to_ascii_lowercase().as_str() {
                "claude" => Self::Claude,
                "codex" => Self::Codex,
                "agy" | "antigravity" => Self::Agy,
                other => {
                    return Err(format!(
                        "unknown harness {other:?} in --only (expected claude,codex,agy)"
                    ))
                }
            };
            if !out.contains(&t) {
                out.push(t);
            }
        }
        Ok(out)
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Claude => "claude",
            Self::Codex => "codex",
            Self::Agy => "agy",
        }
    }

    pub fn config_path(self, home: &Path) -> PathBuf {
        match self {
            Self::Claude => home.join(".claude/settings.json"),
            Self::Codex => home.join(".codex/hooks.json"),
            Self::Agy => home.join(".gemini/config/hooks.json"),
        }
    }

    fn is_installed(self, home: &Path) -> bool {
        let cfg = self.config_path(home);
        if cfg.is_file() {
            return true;
        }
        match self {
            Self::Claude => home.join(".claude").is_dir(),
            Self::Codex => home.join(".codex").is_dir(),
            Self::Agy => {
                home.join(".gemini/config").is_dir()
                    || home.join(".gemini/antigravity-cli").is_dir()
            }
        }
    }
}

/// JSON value preserving exact object key order without requiring `indexmap`.
#[derive(Clone, Debug, PartialEq)]
enum OrderedJson {
    Null,
    Bool(bool),
    Int(i64),
    Uint(u64),
    Float(f64),
    Str(String),
    Array(Vec<OrderedJson>),
    Object(Vec<(String, OrderedJson)>),
}

impl OrderedJson {
    fn as_object(&self) -> Option<&[(String, OrderedJson)]> {
        match self {
            Self::Object(entries) => Some(entries),
            _ => None,
        }
    }

    fn as_object_mut(&mut self) -> Option<&mut Vec<(String, OrderedJson)>> {
        match self {
            Self::Object(entries) => Some(entries),
            _ => None,
        }
    }

    fn as_array_mut(&mut self) -> Option<&mut Vec<OrderedJson>> {
        match self {
            Self::Array(items) => Some(items),
            _ => None,
        }
    }

    fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s),
            _ => None,
        }
    }

    fn get(&self, key: &str) -> Option<&OrderedJson> {
        self.as_object()?
            .iter()
            .find_map(|(k, v)| (k == key).then_some(v))
    }

    fn get_mut(&mut self, key: &str) -> Option<&mut OrderedJson> {
        self.as_object_mut()?
            .iter_mut()
            .find_map(|(k, v)| (k == key).then_some(v))
    }

    fn get_or_insert_object(&mut self, key: &str) -> Result<&mut OrderedJson, String> {
        let obj = self
            .as_object_mut()
            .ok_or_else(|| format!("expected JSON object while accessing {key:?}"))?;
        if let Some(idx) = obj.iter().position(|(k, _)| k == key) {
            if !matches!(obj[idx].1, Self::Object(_)) {
                return Err(format!("expected {key:?} to be a JSON object"));
            }
            return Ok(&mut obj[idx].1);
        }
        obj.push((key.to_owned(), Self::Object(Vec::new())));
        Ok(&mut obj.last_mut().unwrap().1)
    }

    fn get_or_insert_array(&mut self, key: &str) -> Result<&mut Vec<OrderedJson>, String> {
        let obj = self
            .as_object_mut()
            .ok_or_else(|| format!("expected JSON object while accessing {key:?}"))?;
        if let Some(idx) = obj.iter().position(|(k, _)| k == key) {
            return obj[idx]
                .1
                .as_array_mut()
                .ok_or_else(|| format!("expected {key:?} to be a JSON array"));
        }
        obj.push((key.to_owned(), Self::Array(Vec::new())));
        Ok(obj.last_mut().unwrap().1.as_array_mut().unwrap())
    }

    fn set_key(&mut self, key: &str, val: OrderedJson) {
        if let Some(obj) = self.as_object_mut() {
            if let Some((_, existing)) = obj.iter_mut().find(|(k, _)| k == key) {
                *existing = val;
            } else {
                obj.push((key.to_owned(), val));
            }
        }
    }
}

impl Serialize for OrderedJson {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Null => serializer.serialize_none(),
            Self::Bool(b) => serializer.serialize_bool(*b),
            Self::Int(n) => serializer.serialize_i64(*n),
            Self::Uint(n) => serializer.serialize_u64(*n),
            Self::Float(f) => serializer.serialize_f64(*f),
            Self::Str(s) => serializer.serialize_str(s),
            Self::Array(arr) => {
                let mut seq = serializer.serialize_seq(Some(arr.len()))?;
                for item in arr {
                    seq.serialize_element(item)?;
                }
                seq.end()
            }
            Self::Object(entries) => {
                let mut map = serializer.serialize_map(Some(entries.len()))?;
                for (k, v) in entries {
                    map.serialize_entry(k, v)?;
                }
                map.end()
            }
        }
    }
}

impl<'de> Deserialize<'de> for OrderedJson {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct OrderedVisitor;

        impl<'de> Visitor<'de> for OrderedVisitor {
            type Value = OrderedJson;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("any valid JSON value")
            }

            fn visit_unit<E: de::Error>(self) -> Result<OrderedJson, E> {
                Ok(OrderedJson::Null)
            }
            fn visit_bool<E: de::Error>(self, v: bool) -> Result<OrderedJson, E> {
                Ok(OrderedJson::Bool(v))
            }
            fn visit_i64<E: de::Error>(self, v: i64) -> Result<OrderedJson, E> {
                Ok(OrderedJson::Int(v))
            }
            fn visit_u64<E: de::Error>(self, v: u64) -> Result<OrderedJson, E> {
                Ok(OrderedJson::Uint(v))
            }
            fn visit_f64<E: de::Error>(self, v: f64) -> Result<OrderedJson, E> {
                Ok(OrderedJson::Float(v))
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<OrderedJson, E> {
                Ok(OrderedJson::Str(v.to_owned()))
            }
            fn visit_string<E: de::Error>(self, v: String) -> Result<OrderedJson, E> {
                Ok(OrderedJson::Str(v))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<OrderedJson, A::Error> {
                let mut out = Vec::new();
                while let Some(elem) = seq.next_element()? {
                    out.push(elem);
                }
                Ok(OrderedJson::Array(out))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<OrderedJson, A::Error> {
                let mut out: Vec<(String, OrderedJson)> = Vec::new();
                while let Some((k, v)) = map.next_entry::<String, OrderedJson>()? {
                    if let Some((_, existing)) = out.iter_mut().find(|(ek, _)| *ek == k) {
                        *existing = v;
                    } else {
                        out.push((k, v));
                    }
                }
                Ok(OrderedJson::Object(out))
            }
        }

        deserializer.deserialize_any(OrderedVisitor)
    }
}

fn resolve_traka_bin(home: &Path) -> PathBuf {
    let local = home.join(".local/bin/traka");
    if local.is_file() {
        return local;
    }
    if !cfg!(test) {
        if let Ok(exe) = std::env::current_exe() {
            return exe;
        }
    }
    local
}

fn format_hook_command(bin: &Path, harness: &str, event_slug: &str) -> String {
    let bin_str = bin.display().to_string();
    if bin_str.contains(' ') {
        format!("\"{bin_str}\" hook {harness} {event_slug}")
    } else {
        format!("{bin_str} hook {harness} {event_slug}")
    }
}

pub(crate) fn is_traka_hook_command(cmd: &str) -> bool {
    let trimmed = cmd.trim();
    let (first, rest) = if let Some(stripped) = trimmed.strip_prefix('"') {
        let Some((q, r)) = stripped.split_once('"') else {
            return false;
        };
        (q, r.trim_start())
    } else if let Some(stripped) = trimmed.strip_prefix('\'') {
        let Some((q, r)) = stripped.split_once('\'') else {
            return false;
        };
        (q, r.trim_start())
    } else {
        let mut parts = trimmed.splitn(2, char::is_whitespace);
        let Some(f) = parts.next() else {
            return false;
        };
        (f, parts.next().unwrap_or("").trim_start())
    };
    let basename = Path::new(first)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(first);
    let next_word = rest.split_whitespace().next().unwrap_or("");
    basename == "traka" && next_word == "hook"
}

fn make_async_handler(command: String) -> OrderedJson {
    OrderedJson::Object(vec![
        ("type".into(), OrderedJson::Str("command".into())),
        ("command".into(), OrderedJson::Str(command)),
        ("async".into(), OrderedJson::Bool(true)),
    ])
}

fn update_handler_in_place(handler: &mut OrderedJson, command: String) {
    handler.set_key("type", OrderedJson::Str("command".into()));
    handler.set_key("command", OrderedJson::Str(command));
    handler.set_key("async", OrderedJson::Bool(true));
}

fn wire_claude_or_codex(
    root: &mut OrderedJson,
    bin: &Path,
    harness: &str,
    events: &[(&str, &str)],
) -> Result<(), String> {
    let hooks_obj = root.get_or_insert_object("hooks")?;
    for &(event_key, slug) in events {
        let desired_cmd = format_hook_command(bin, harness, slug);
        let groups = hooks_obj.get_or_insert_array(event_key)?;
        let mut updated = false;
        for group in groups.iter_mut() {
            let Some(inner) = group.get_mut("hooks").and_then(OrderedJson::as_array_mut) else {
                continue;
            };
            for handler in inner.iter_mut() {
                let is_traka = handler
                    .get("command")
                    .and_then(OrderedJson::as_str)
                    .is_some_and(is_traka_hook_command);
                if is_traka {
                    update_handler_in_place(handler, desired_cmd.clone());
                    updated = true;
                    break;
                }
            }
            if updated {
                break;
            }
        }
        if !updated {
            // Append to tail so traka runs AFTER nope on PreToolUse and never shifts existing indices.
            groups.push(OrderedJson::Object(vec![(
                "hooks".into(),
                OrderedJson::Array(vec![make_async_handler(desired_cmd)]),
            )]));
        }
    }
    Ok(())
}

fn unwire_claude_or_codex(root: &mut OrderedJson) -> Result<usize, String> {
    let Some(hooks_val) = root.get_mut("hooks") else {
        return Ok(0);
    };
    let hooks_obj = hooks_val
        .as_object_mut()
        .ok_or_else(|| "expected \"hooks\" to be a JSON object".to_string())?;
    let mut removed = 0usize;
    for (_, event_val) in hooks_obj.iter_mut() {
        let Some(groups) = event_val.as_array_mut() else {
            continue;
        };
        let mut i = 0;
        while i < groups.len() {
            let mut drop_empty_group = false;
            if let Some(inner) = groups[i].get_mut("hooks").and_then(OrderedJson::as_array_mut) {
                let before = inner.len();
                inner.retain(|h| {
                    !h.get("command")
                        .and_then(OrderedJson::as_str)
                        .is_some_and(is_traka_hook_command)
                });
                let delta = before - inner.len();
                removed += delta;
                if delta > 0 && inner.is_empty() {
                    drop_empty_group = true;
                }
            }
            if drop_empty_group {
                groups.remove(i);
            } else {
                i += 1;
            }
        }
    }
    Ok(removed)
}

fn make_agy_traka_entry(bin: &Path) -> OrderedJson {
    let grouped = |slug: &str| {
        OrderedJson::Array(vec![OrderedJson::Object(vec![
            ("matcher".into(), OrderedJson::Str("*".into())),
            (
                "hooks".into(),
                OrderedJson::Array(vec![OrderedJson::Object(vec![
                    ("type".into(), OrderedJson::Str("command".into())),
                    (
                        "command".into(),
                        OrderedJson::Str(format_hook_command(bin, "agy", slug)),
                    ),
                ])]),
            ),
        ])])
    };
    let flat_stop = OrderedJson::Array(vec![OrderedJson::Object(vec![
        ("type".into(), OrderedJson::Str("command".into())),
        (
            "command".into(),
            OrderedJson::Str(format_hook_command(bin, "agy", "stop")),
        ),
    ])]);
    OrderedJson::Object(vec![
        ("PreToolUse".into(), grouped("pre-tool-use")),
        ("PostToolUse".into(), grouped("post-tool-use")),
        ("Stop".into(), flat_stop),
    ])
}

fn wire_agy(root: &mut OrderedJson, bin: &Path) -> Result<(), String> {
    let obj = root
        .as_object_mut()
        .ok_or_else(|| "expected AGY hooks.json root to be a JSON object".to_string())?;
    let entry = make_agy_traka_entry(bin);
    if let Some((_, existing)) = obj.iter_mut().find(|(k, _)| k == "traka") {
        *existing = entry;
    } else {
        obj.push(("traka".into(), entry));
    }
    Ok(())
}

fn unwire_agy(root: &mut OrderedJson) -> Result<usize, String> {
    let obj = root
        .as_object_mut()
        .ok_or_else(|| "expected AGY hooks.json root to be a JSON object".to_string())?;
    let before = obj.len();
    obj.retain(|(k, _)| k != "traka");
    Ok(before - obj.len())
}

fn parse_json_object(path: &Path, raw: &[u8]) -> Result<OrderedJson, String> {
    let doc: OrderedJson = serde_json::from_slice(raw)
        .map_err(|e| format!("{}: malformed JSON: {e}", path.display()))?;
    if doc.as_object().is_none() {
        return Err(format!("{}: root JSON value must be an object", path.display()));
    }
    Ok(doc)
}

fn resolve_write_target(path: &Path) -> Result<(PathBuf, Option<u32>), String> {
    match fs::symlink_metadata(path) {
        Ok(lmeta) if lmeta.file_type().is_symlink() => {
            let resolved = fs::canonicalize(path)
                .map_err(|e| format!("resolve symlink {}: {e}", path.display()))?;
            let target_meta = fs::metadata(&resolved)
                .map_err(|e| format!("stat symlink target {}: {e}", resolved.display()))?;
            if !target_meta.is_file() {
                return Err(format!(
                    "symlink target {} (from {}) is not a regular file",
                    resolved.display(),
                    path.display()
                ));
            }
            Ok((resolved, Some(target_meta.permissions().mode() & 0o7777)))
        }
        Ok(lmeta) => {
            if !lmeta.is_file() {
                return Err(format!("{} is not a regular file", path.display()));
            }
            Ok((path.to_path_buf(), Some(lmeta.permissions().mode() & 0o7777)))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok((path.to_path_buf(), None)),
        Err(e) => Err(format!("stat {}: {e}", path.display())),
    }
}

fn next_temp_suffix() -> String {
    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let mut rnd = [0u8; 8];
    if SystemRandom::new().fill(&mut rnd).is_err() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos() as u64);
        rnd = nanos.to_le_bytes();
    }
    format!("{}.{seq}.{:016x}", std::process::id(), u64::from_le_bytes(rnd))
}

fn open_unique_temp_with(
    parent: &Path,
    base_name: &str,
    mode: u32,
    mut suffix_fn: impl FnMut() -> String,
) -> Result<(PathBuf, fs::File), String> {
    for _ in 0..64 {
        let tmp_name = format!(".{base_name}.traka.{}.tmp", suffix_fn());
        let tmp_path = parent.join(tmp_name);
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(&tmp_path)
        {
            Ok(file) => return Ok((tmp_path, file)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(format!("open temp {}: {e}", tmp_path.display())),
        }
    }
    Err(format!(
        "failed to allocate unique temp file in {} after 64 attempts",
        parent.display()
    ))
}

fn write_atomic_with_backup(
    path: &Path,
    original: Option<(&[u8], u32)>,
    rendered: &[u8],
) -> Result<Option<PathBuf>, String> {
    let (write_target, existing_mode) = resolve_write_target(path)?;
    let parent = path
        .parent()
        .ok_or_else(|| format!("missing parent for {}", path.display()))?;
    if !parent.is_dir() {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(parent)
            .map_err(|e| format!("create {}: {e}", parent.display()))?;
    }
    let target_parent = write_target
        .parent()
        .ok_or_else(|| format!("missing parent for {}", write_target.display()))?;
    if !target_parent.is_dir() {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(target_parent)
            .map_err(|e| format!("create {}: {e}", target_parent.display()))?;
    }

    let mut created_backup = None;
    let mode = match original {
        Some((orig_bytes, orig_mode)) => {
            let mut bak_os = path.as_os_str().to_os_string();
            bak_os.push(".traka.bak");
            let bak_path = PathBuf::from(bak_os);
            match OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&bak_path)
            {
                Ok(mut bf) => {
                    let bak_res = (|| -> Result<(), String> {
                        bf.set_permissions(fs::Permissions::from_mode(0o600))
                            .map_err(|e| format!("chmod backup {}: {e}", bak_path.display()))?;
                        bf.write_all(orig_bytes)
                            .map_err(|e| format!("write backup {}: {e}", bak_path.display()))?;
                        bf.sync_all()
                            .map_err(|e| format!("sync backup {}: {e}", bak_path.display()))
                    })();
                    if let Err(e) = bak_res {
                        drop(bf);
                        let _ = fs::remove_file(&bak_path);
                        return Err(e);
                    }
                    created_backup = Some(bak_path);
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    let bmeta = fs::symlink_metadata(&bak_path)
                        .map_err(|se| format!("backup {}: {se}", bak_path.display()))?;
                    if !bmeta.is_file() {
                        return Err(format!(
                            "backup {} exists and is not a regular file",
                            bak_path.display()
                        ));
                    }
                }
                Err(e) => return Err(format!("backup {}: {e}", bak_path.display())),
            }
            orig_mode & 0o7777
        }
        None => existing_mode.unwrap_or(0o600),
    };

    let base_name = write_target
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("hooks.json");
    let (tmp_path, mut tf) = open_unique_temp_with(target_parent, base_name, mode, next_temp_suffix)?;
    let write_res = (|| -> Result<(), String> {
        tf.set_permissions(fs::Permissions::from_mode(mode))
            .map_err(|e| format!("chmod {}: {e}", tmp_path.display()))?;
        tf.write_all(rendered)
            .map_err(|e| format!("write {}: {e}", tmp_path.display()))?;
        tf.sync_all()
            .map_err(|e| format!("sync {}: {e}", tmp_path.display()))?;
        drop(tf);
        fs::rename(&tmp_path, &write_target).map_err(|e| {
            format!(
                "rename {} -> {}: {e}",
                tmp_path.display(),
                write_target.display()
            )
        })
    })();
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }
    Ok(created_backup)
}

#[derive(Debug, PartialEq, Eq)]
pub enum ActionOutcome {
    SkippedMissing,
    Unchanged,
    Planned,
    Applied { backup: Option<PathBuf> },
}

pub fn run_install(home: &Path, only: Option<&str>, apply: bool) -> Result<Vec<(HarnessTarget, ActionOutcome)>, String> {
    run_manage(home, only, apply, true)
}

pub fn run_uninstall(home: &Path, only: Option<&str>, apply: bool) -> Result<Vec<(HarnessTarget, ActionOutcome)>, String> {
    run_manage(home, only, apply, false)
}

fn run_manage(
    home: &Path,
    only: Option<&str>,
    apply: bool,
    installing: bool,
) -> Result<Vec<(HarnessTarget, ActionOutcome)>, String> {
    let targets = HarnessTarget::parse_list(only)?;
    let bin = resolve_traka_bin(home);
    let verb = if installing { "install" } else { "uninstall" };
    let mut outcomes = Vec::with_capacity(targets.len());

    for target in targets {
        let cfg_path = target.config_path(home);
        let path_present = match fs::symlink_metadata(&cfg_path) {
            Ok(_) => true,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
            Err(e) => return Err(format!("stat {}: {e}", cfg_path.display())),
        };
        if !path_present && (!installing || !target.is_installed(home)) {
            println!("{verb} [{}]: skipped ({} not present)", target.name(), cfg_path.display());
            outcomes.push((target, ActionOutcome::SkippedMissing));
            continue;
        }

        let (orig_bytes, orig_mode, before_doc) = if path_present {
            let meta = fs::metadata(&cfg_path)
                .map_err(|e| format!("stat {}: {e}", cfg_path.display()))?;
            if !meta.is_file() {
                return Err(format!("{}: not a regular file", cfg_path.display()));
            }
            let bytes = fs::read(&cfg_path)
                .map_err(|e| format!("read {}: {e}", cfg_path.display()))?;
            let doc = parse_json_object(&cfg_path, &bytes)?;
            (Some((bytes, meta.permissions().mode())), meta.permissions().mode() & 0o7777, doc)
        } else {
            (None, 0o600, OrderedJson::Object(Vec::new()))
        };

        let mut after_doc = before_doc.clone();
        if installing {
            match target {
                HarnessTarget::Claude => wire_claude_or_codex(
                    &mut after_doc,
                    &bin,
                    "claude",
                    &[
                        ("PreToolUse", "pre-tool-use"),
                        ("PostToolUse", "post-tool-use"),
                        ("PostToolUseFailure", "post-tool-use-failure"),
                        ("PermissionRequest", "permission-request"),
                        ("Stop", "stop"),
                    ],
                )?,
                HarnessTarget::Codex => wire_claude_or_codex(
                    &mut after_doc,
                    &bin,
                    "codex",
                    &[
                        ("PreToolUse", "pre-tool-use"),
                        ("PostToolUse", "post-tool-use"),
                        ("Stop", "stop"),
                    ],
                )?,
                HarnessTarget::Agy => wire_agy(&mut after_doc, &bin)?,
            }
        } else {
            match target {
                HarnessTarget::Claude | HarnessTarget::Codex => {
                    unwire_claude_or_codex(&mut after_doc)?;
                }
                HarnessTarget::Agy => {
                    unwire_agy(&mut after_doc)?;
                }
            }
        }

        if after_doc == before_doc {
            println!("{verb} [{}]: unchanged ({})", target.name(), cfg_path.display());
            outcomes.push((target, ActionOutcome::Unchanged));
            continue;
        }

        let mut rendered = serde_json::to_vec_pretty(&after_doc).map_err(|e| e.to_string())?;
        rendered.push(b'\n');

        if !apply {
            println!(
                "{verb} [{}] (dry-run): would update {} (mode {:04o}; pass --apply to write)",
                target.name(),
                cfg_path.display(),
                orig_mode
            );
            outcomes.push((target, ActionOutcome::Planned));
            continue;
        }

        let orig_ref = orig_bytes.as_ref().map(|(b, m)| (b.as_slice(), *m));
        let backup = write_atomic_with_backup(&cfg_path, orig_ref, &rendered)?;
        match &backup {
            Some(bak) => println!(
                "{verb} [{}]: updated {} (backup saved to {})",
                target.name(),
                cfg_path.display(),
                bak.display()
            ),
            None => println!("{verb} [{}]: updated {}", target.name(), cfg_path.display()),
        }
        outcomes.push((target, ActionOutcome::Applied { backup }));
    }

    if !apply && outcomes.iter().any(|(_, o)| *o == ActionOutcome::Planned) {
        println!("Dry-run complete. Re-run with `--apply` to write changes.");
    }
    Ok(outcomes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    #[test]
    fn preserves_codex_hook_indices_key_order_permissions_and_first_touch_backup() {
        let home = std::env::temp_dir().join(format!("traka-install-{}", std::process::id()));
        let _ = fs::remove_dir_all(&home);
        let bin = home.join(".local/bin/traka");
        fs::create_dir_all(bin.parent().unwrap()).unwrap();
        fs::write(&bin, b"").unwrap();

        // Setup Codex hooks.json with nope at PreToolUse[0] and PostToolUse[0], mode 0600, custom key order
        let codex_cfg = home.join(".codex/hooks.json");
        fs::create_dir_all(codex_cfg.parent().unwrap()).unwrap();
        let initial_codex = r#"{
  "z_custom_meta": true,
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash",
        "hooks": [
          {
            "type": "command",
            "command": "/Users/test/.local/bin/nope hook codex PreToolUse"
          }
        ]
      }
    ],
    "PostToolUse": [
      {
        "hooks": [
          {
            "type": "command",
            "command": "/Users/test/.local/bin/nope hook codex PostToolUse"
          }
        ]
      }
    ]
  }
}
"#;
        fs::write(&codex_cfg, initial_codex).unwrap();
        fs::set_permissions(&codex_cfg, fs::Permissions::from_mode(0o600)).unwrap();

        // Setup AGY hooks.json with nope first
        let agy_cfg = home.join(".gemini/config/hooks.json");
        fs::create_dir_all(agy_cfg.parent().unwrap()).unwrap();
        let initial_agy = r#"{
  "nope": {
    "PreToolUse": [
      {
        "matcher": "*",
        "hooks": [
          {
            "type": "command",
            "command": "/Users/test/.local/bin/nope hook agy PreToolUse"
          }
        ]
      }
    ]
  }
}
"#;
        fs::write(&agy_cfg, initial_agy).unwrap();
        fs::set_permissions(&agy_cfg, fs::Permissions::from_mode(0o600)).unwrap();
        // Leave Claude completely absent so auto-detection skips it cleanly!

        // 1. Dry-run makes zero filesystem mutations
        let dry = run_install(&home, None, false).unwrap();
        assert_eq!(
            dry,
            vec![
                (HarnessTarget::Claude, ActionOutcome::SkippedMissing),
                (HarnessTarget::Codex, ActionOutcome::Planned),
                (HarnessTarget::Agy, ActionOutcome::Planned),
            ]
        );
        assert_eq!(fs::read_to_string(&codex_cfg).unwrap(), initial_codex);
        assert!(!home.join(".codex/hooks.json.traka.bak").exists());

        // 2. Apply installs Codex (appended at tail, async: true) and AGY (top-level "traka", matcher "*")
        let applied = run_install(&home, None, true).unwrap();
        assert!(matches!(applied[0].1, ActionOutcome::SkippedMissing));
        assert!(matches!(applied[1].1, ActionOutcome::Applied { backup: Some(_) }));
        assert!(matches!(applied[2].1, ActionOutcome::Applied { backup: Some(_) }));

        assert_eq!(fs::metadata(&codex_cfg).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(fs::metadata(&agy_cfg).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(
            fs::read_to_string(home.join(".codex/hooks.json.traka.bak")).unwrap(),
            initial_codex
        );

        let codex_after_text = fs::read_to_string(&codex_cfg).unwrap();
        // Key order preserved: z_custom_meta stays before hooks!
        assert!(codex_after_text.find("\"z_custom_meta\"").unwrap() < codex_after_text.find("\"hooks\"").unwrap());
        let codex_v: Value = serde_json::from_str(&codex_after_text).unwrap();
        let pre = codex_v["hooks"]["PreToolUse"].as_array().unwrap();
        assert_eq!(pre.len(), 2);
        // Index 0 is STILL nope (Codex [hooks.state] index preserved, runs before traka!)
        assert!(pre[0]["hooks"][0]["command"].as_str().unwrap().contains("nope"));
        assert!(pre[1]["hooks"][0]["command"].as_str().unwrap().ends_with("traka hook codex pre-tool-use"));
        assert_eq!(pre[1]["hooks"][0]["async"], Value::Bool(true));

        let agy_text = fs::read_to_string(&agy_cfg).unwrap();
        assert!(agy_text.find("\"nope\"").unwrap() < agy_text.find("\"traka\"").unwrap());
        let agy_v: Value = serde_json::from_str(&agy_text).unwrap();
        assert_eq!(agy_v["traka"]["PreToolUse"][0]["matcher"], "*");
        assert!(agy_v["traka"]["PreToolUse"][0]["hooks"][0]["command"]
            .as_str()
            .unwrap()
            .ends_with("traka hook agy pre-tool-use"));
        assert!(agy_v["traka"]["Stop"][0]["command"]
            .as_str()
            .unwrap()
            .ends_with("traka hook agy stop"));

        // 3. Re-running install is idempotent (Unchanged)
        let rerun = run_install(&home, None, true).unwrap();
        assert_eq!(rerun[1].1, ActionOutcome::Unchanged);
        assert_eq!(rerun[2].1, ActionOutcome::Unchanged);

        // 4. Updating an older traka command happens IN PLACE without shifting later entries!
        let codex_with_trailing = serde_json::json!({
            "hooks": {
                "PreToolUse": [
                    {"hooks": [{"type": "command", "command": "nope hook codex PreToolUse"}]},
                    {"matcher": "*", "hooks": [{"type": "command", "command": "traka hook codex old-event"}]},
                    {"hooks": [{"type": "command", "command": "audit-tool check"}]}
                ],
                "PostToolUse": [
                    {"hooks": [{"type": "command", "command": format!("{} hook codex post-tool-use", bin.display()), "async": true}]}
                ],
                "Stop": [
                    {"hooks": [{"type": "command", "command": format!("{} hook codex stop", bin.display()), "async": true}]}
                ]
            }
        });
        fs::write(&codex_cfg, serde_json::to_string_pretty(&codex_with_trailing).unwrap()).unwrap();
        run_install(&home, Some("codex"), true).unwrap();
        // Original first-touch backup was NOT overwritten!
        assert_eq!(
            fs::read_to_string(home.join(".codex/hooks.json.traka.bak")).unwrap(),
            initial_codex
        );
        let updated_v: Value = serde_json::from_str(&fs::read_to_string(&codex_cfg).unwrap()).unwrap();
        let pre2 = updated_v["hooks"]["PreToolUse"].as_array().unwrap();
        assert_eq!(pre2.len(), 3);
        assert_eq!(pre2[0]["hooks"][0]["command"], "nope hook codex PreToolUse");
        assert!(pre2[1]["hooks"][0]["command"].as_str().unwrap().ends_with("traka hook codex pre-tool-use"));
        assert_eq!(pre2[1]["hooks"][0]["async"], true);
        assert_eq!(pre2[1]["matcher"], "*");
        assert_eq!(pre2[2]["hooks"][0]["command"], "audit-tool check");

        // 5. Uninstall removes only traka entries and preserves nope at index 0
        fs::write(&codex_cfg, &codex_after_text).unwrap();
        run_uninstall(&home, Some("codex,agy"), true).unwrap();
        let codex_uninstalled: Value = serde_json::from_str(&fs::read_to_string(&codex_cfg).unwrap()).unwrap();
        let pre_after_un = codex_uninstalled["hooks"]["PreToolUse"].as_array().unwrap();
        assert_eq!(pre_after_un.len(), 1);
        assert!(pre_after_un[0]["hooks"][0]["command"].as_str().unwrap().contains("nope"));
        let agy_uninstalled: Value = serde_json::from_str(&fs::read_to_string(&agy_cfg).unwrap()).unwrap();
        assert!(agy_uninstalled.get("nope").is_some());
        assert!(agy_uninstalled.get("traka").is_none());

        // 6. Claude settings.json wires all 5 events with async: true after nope and uninstalls cleanly
        let claude_cfg = home.join(".claude/settings.json");
        fs::create_dir_all(claude_cfg.parent().unwrap()).unwrap();
        fs::write(
            &claude_cfg,
            r#"{"hooks":{"PreToolUse":[{"hooks":[{"type":"command","command":"nope hook claude PreToolUse"}]}]}}"#,
        )
        .unwrap();
        fs::set_permissions(&claude_cfg, fs::Permissions::from_mode(0o600)).unwrap();
        run_install(&home, Some("claude"), true).unwrap();
        let claude_v: Value = serde_json::from_str(&fs::read_to_string(&claude_cfg).unwrap()).unwrap();
        for ev in ["PreToolUse", "PostToolUse", "PostToolUseFailure", "PermissionRequest", "Stop"] {
            assert!(claude_v["hooks"][ev].is_array(), "missing {ev}");
        }
        assert_eq!(claude_v["hooks"]["PreToolUse"][0]["hooks"][0]["command"], "nope hook claude PreToolUse");
        assert_eq!(claude_v["hooks"]["PreToolUse"][1]["hooks"][0]["async"], true);
        run_uninstall(&home, Some("claude"), true).unwrap();
        let claude_after: Value = serde_json::from_str(&fs::read_to_string(&claude_cfg).unwrap()).unwrap();
        assert_eq!(claude_after["hooks"]["PreToolUse"].as_array().unwrap().len(), 1);

        fs::remove_dir_all(&home).unwrap();
    }

    #[test]
    fn refuses_malformed_json_without_touching_file() {
        let home = std::env::temp_dir().join(format!("traka-install-bad-{}", std::process::id()));
        let _ = fs::remove_dir_all(&home);
        let claude_cfg = home.join(".claude/settings.json");
        fs::create_dir_all(claude_cfg.parent().unwrap()).unwrap();
        fs::write(&claude_cfg, b"{ broken json").unwrap();

        assert!(run_install(&home, Some("claude"), false).is_err());
        assert!(run_install(&home, Some("claude"), true).is_err());
        assert!(run_uninstall(&home, Some("claude"), true).is_err());
        assert_eq!(fs::read(&claude_cfg).unwrap(), b"{ broken json");
        assert!(!home.join(".claude/settings.json.traka.bak").exists());

        fs::remove_dir_all(&home).unwrap();
    }

    #[test]
    fn write_atomic_with_backup_preserves_symlinks_and_rejects_dangling_or_dir_targets() {
        use std::os::unix::fs::symlink;

        let root = std::env::temp_dir().join(format!("traka-install-symlink-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let home = root.join("home");
        let dotfiles = root.join("dotfiles/claude");
        fs::create_dir_all(home.join(".claude")).unwrap();
        fs::create_dir_all(&dotfiles).unwrap();
        let bin = home.join(".local/bin/traka");
        fs::create_dir_all(bin.parent().unwrap()).unwrap();
        fs::write(&bin, b"").unwrap();

        let real_settings = dotfiles.join("settings.json");
        let initial = "{\"theme\":\"dark\"}\n";
        fs::write(&real_settings, initial).unwrap();
        fs::set_permissions(&real_settings, fs::Permissions::from_mode(0o640)).unwrap();

        let rel_target = PathBuf::from("../../dotfiles/claude/settings.json");
        let link_settings = home.join(".claude/settings.json");
        symlink(&rel_target, &link_settings).unwrap();

        let applied = run_install(&home, Some("claude"), true).unwrap();
        assert!(matches!(applied[0].1, ActionOutcome::Applied { backup: Some(_) }));

        // Symlink itself remains intact and continues pointing at the relative target.
        assert!(fs::symlink_metadata(&link_settings).unwrap().file_type().is_symlink());
        assert_eq!(fs::read_link(&link_settings).unwrap(), rel_target);
        // Real target file was updated atomically and kept its 0640 permissions.
        assert_eq!(fs::metadata(&real_settings).unwrap().permissions().mode() & 0o777, 0o640);
        let parsed: Value = serde_json::from_str(&fs::read_to_string(&real_settings).unwrap()).unwrap();
        assert_eq!(parsed["theme"], "dark");
        assert!(parsed["hooks"]["PreToolUse"].is_array());
        // First-touch backup written cleanly with 0600 permissions.
        let bak = home.join(".claude/settings.json.traka.bak");
        assert_eq!(fs::read_to_string(&bak).unwrap(), initial);
        assert_eq!(fs::metadata(&bak).unwrap().permissions().mode() & 0o777, 0o600);

        // Uninstall also preserves the symlink intact.
        run_uninstall(&home, Some("claude"), true).unwrap();
        assert!(fs::symlink_metadata(&link_settings).unwrap().file_type().is_symlink());

        // Dangling symlink fails cleanly without replacing the symlink or creating the target.
        let dangling = root.join("dangling.json");
        let missing = root.join("missing-target.json");
        symlink(&missing, &dangling).unwrap();
        assert!(write_atomic_with_backup(&dangling, None, b"{}\n").is_err());
        assert!(fs::symlink_metadata(&dangling).unwrap().file_type().is_symlink());
        assert!(!missing.exists());

        // Symlink pointing to a directory fails cleanly.
        let dir_target = root.join("some-dir");
        fs::create_dir_all(&dir_target).unwrap();
        let dir_link = root.join("dir-link.json");
        symlink(&dir_target, &dir_link).unwrap();
        assert!(write_atomic_with_backup(&dir_link, None, b"{}\n").is_err());
        assert!(fs::symlink_metadata(&dir_link).unwrap().file_type().is_symlink());

        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn write_atomic_with_backup_uses_create_new_and_retries_conflicting_tmp_files() {
        use std::os::unix::fs::symlink;

        let dir = std::env::temp_dir().join(format!("traka-install-tmp-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let target = dir.join("hooks.json");
        let victim = dir.join("victim.json");
        // Pre-create the old predictable `.{name}.traka.{pid}.tmp` path as a dangling symlink.
        let predictable_tmp = dir.join(format!(".hooks.json.traka.{}.tmp", std::process::id()));
        symlink(&victim, &predictable_tmp).unwrap();

        let bak = write_atomic_with_backup(&target, None, b"{\"safe\":true}\n").unwrap();
        assert!(bak.is_none());
        assert_eq!(fs::read_to_string(&target).unwrap(), "{\"safe\":true}\n");
        assert_eq!(fs::metadata(&target).unwrap().permissions().mode() & 0o777, 0o600);
        assert!(!victim.exists(), "predictable temp symlink target must never be created");
        assert!(fs::symlink_metadata(&predictable_tmp).unwrap().file_type().is_symlink());

        // Deterministically exercise the AlreadyExists retry branch on both regular file and symlink collisions.
        let existing_tmp = dir.join(".hooks.json.traka.collide-file.tmp");
        fs::write(&existing_tmp, b"keep-me").unwrap();
        let symlink_tmp = dir.join(".hooks.json.traka.collide-link.tmp");
        let victim2 = dir.join("victim2.json");
        symlink(&victim2, &symlink_tmp).unwrap();

        let mut suffixes = ["collide-file", "collide-link", "fresh-winner"].into_iter();
        let (opened_path, mut opened_file) = open_unique_temp_with(&dir, "hooks.json", 0o600, || {
            suffixes.next().unwrap().to_owned()
        })
        .unwrap();
        opened_file.write_all(b"ok").unwrap();
        drop(opened_file);
        assert_eq!(opened_path, dir.join(".hooks.json.traka.fresh-winner.tmp"));
        assert_eq!(fs::read(&existing_tmp).unwrap(), b"keep-me");
        assert!(!victim2.exists());

        fs::remove_dir_all(&dir).unwrap();
    }
}
