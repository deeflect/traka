//! Encrypted prompt history: prompt cleaning, secret scrubbing, ChaCha20-Poly1305 AEAD
//! encryption keyed via macOS Keychain, and the `traka prompts` search/pattern CLI.

use std::io::{Read, Write};
use std::path::Path;
use std::process::{Command, ExitStatus, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use jiff::Timestamp;
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, CHACHA20_POLY1305};
use ring::rand::{SecureRandom, SystemRandom};
use rusqlite::{params, Connection, OpenFlags};
use serde_json::{json, Value};
use zeroize::Zeroizing;

use crate::db::{fnv_hex, PromptRow};
use crate::report::{fmt_tok, print_table};

const KEYCHAIN_SERVICE: &str = "dev.traka";
const KEYCHAIN_ACCOUNT: &str = "prompt-history-key";
const KEYCHAIN_TIMEOUT: Duration = Duration::from_secs(5);
const ENC_VERSION: u8 = 1;
const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;
const MAX_STORED_BYTES: usize = 32 * 1024;

/// 256-bit ChaCha20-Poly1305 key held in zeroizing memory.
pub struct PromptKey {
    bytes: Zeroizing<[u8; 32]>,
}

impl PromptKey {
    pub fn from_bytes(raw: [u8; 32]) -> Self {
        Self { bytes: Zeroizing::new(raw) }
    }

    /// Load existing key from macOS Keychain; never creates a new key.
    pub fn load_existing() -> Result<Self, String> {
        match keychain_read(KEYCHAIN_TIMEOUT)? {
            Some(key) => Ok(key),
            None => Err("no prompt encryption key in Keychain — run `traka sync --full` first".into()),
        }
    }

    /// Load key from macOS Keychain, or generate and store one if not found.
    /// Fails closed on Keychain errors so an existing key is never overwritten.
    pub fn load_or_create() -> Result<Self, String> {
        if let Some(key) = keychain_read(KEYCHAIN_TIMEOUT)? {
            return Ok(key);
        }
        let mut raw = Zeroizing::new([0u8; 32]);
        SystemRandom::new()
            .fill(&mut *raw)
            .map_err(|_| "system RNG failed while generating prompt key".to_string())?;
        keychain_store(&raw)?;
        Ok(Self { bytes: raw })
    }

    pub fn encrypt(&self, harness: &str, session_id: &str, seq: usize, plaintext: &str) -> Result<Vec<u8>, String> {
        let mut nonce_bytes = [0u8; NONCE_LEN];
        SystemRandom::new()
            .fill(&mut nonce_bytes)
            .map_err(|_| "system RNG failed for nonce".to_string())?;
        let unbound = UnboundKey::new(&CHACHA20_POLY1305, &*self.bytes)
            .map_err(|_| "invalid encryption key".to_string())?;
        let key = LessSafeKey::new(unbound);
        let aad = aad_bytes(harness, session_id, seq);
        let mut buf = plaintext.as_bytes().to_vec();
        key.seal_in_place_append_tag(Nonce::assume_unique_for_key(nonce_bytes), Aad::from(aad.as_slice()), &mut buf)
            .map_err(|_| "prompt encryption failed".to_string())?;

        let mut out = Vec::with_capacity(1 + NONCE_LEN + buf.len());
        out.push(ENC_VERSION);
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&buf);
        Ok(out)
    }

    pub fn decrypt(&self, harness: &str, session_id: &str, seq: usize, blob: &[u8]) -> Result<String, String> {
        if blob.len() < 1 + NONCE_LEN + TAG_LEN {
            return Err("truncated encrypted prompt".into());
        }
        if blob[0] != ENC_VERSION {
            return Err(format!("unsupported prompt cipher version {}", blob[0]));
        }
        let nonce_bytes: [u8; NONCE_LEN] = blob[1..1 + NONCE_LEN]
            .try_into()
            .map_err(|_| "invalid nonce length".to_string())?;
        let unbound = UnboundKey::new(&CHACHA20_POLY1305, &*self.bytes)
            .map_err(|_| "invalid encryption key".to_string())?;
        let key = LessSafeKey::new(unbound);
        let aad = aad_bytes(harness, session_id, seq);
        let mut buf = blob[1 + NONCE_LEN..].to_vec();
        let plain = key
            .open_in_place(Nonce::assume_unique_for_key(nonce_bytes), Aad::from(aad.as_slice()), &mut buf)
            .map_err(|_| "prompt decryption failed (wrong key or tampered row)".to_string())?;
        String::from_utf8(plain.to_vec()).map_err(|_| "decrypted prompt is not valid UTF-8".to_string())
    }
}

fn aad_bytes(harness: &str, session_id: &str, seq: usize) -> Vec<u8> {
    let mut aad = Vec::with_capacity(harness.len() + session_id.len() + 24);
    aad.extend_from_slice(harness.as_bytes());
    aad.push(0);
    aad.extend_from_slice(session_id.as_bytes());
    aad.push(0);
    aad.extend_from_slice(seq.to_string().as_bytes());
    aad
}

fn validate_keychain_service(service: &str) -> Result<&str, String> {
    if service.is_empty() || service.len() > 255 {
        return Err("invalid Keychain service name: must be 1..=255 ASCII chars".into());
    }
    if service.starts_with('-') {
        return Err("invalid Keychain service name: must not start with '-'".into());
    }
    if !service
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'/' | b'-'))
    {
        return Err(
            "invalid Keychain service name: only [A-Za-z0-9._:/-] characters are allowed".into(),
        );
    }
    Ok(service)
}

fn keychain_service() -> Result<String, String> {
    match std::env::var("TRAKA_KEYCHAIN_SERVICE") {
        Ok(val) => validate_keychain_service(&val).map(str::to_owned),
        Err(std::env::VarError::NotPresent) => {
            validate_keychain_service(KEYCHAIN_SERVICE).map(str::to_owned)
        }
        Err(std::env::VarError::NotUnicode(_)) => {
            Err("invalid TRAKA_KEYCHAIN_SERVICE: must be valid ASCII".into())
        }
    }
}

struct CmdOutput {
    status: ExitStatus,
    stdout: Zeroizing<Vec<u8>>,
    stderr: Vec<u8>,
}

fn run_with_timeout(
    mut cmd: Command,
    stdin_bytes: Option<Zeroizing<Vec<u8>>>,
    timeout: Duration,
    label: &str,
) -> Result<CmdOutput, String> {
    cmd.stdin(if stdin_bytes.is_some() { Stdio::piped() } else { Stdio::null() })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("failed to run {label}: {e}"))?;

    let (out_tx, out_rx) = mpsc::sync_channel(1);
    if let Some(mut stdout) = child.stdout.take() {
        std::thread::spawn(move || {
            let mut buf = Zeroizing::new(Vec::new());
            let res = stdout.read_to_end(&mut buf).map(|_| buf);
            let _ = out_tx.send(res);
        });
    }
    let (err_tx, err_rx) = mpsc::sync_channel(1);
    if let Some(mut stderr) = child.stderr.take() {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let res = stderr.read_to_end(&mut buf).map(|_| buf);
            let _ = err_tx.send(res);
        });
    }
    let in_rx = match (child.stdin.take(), stdin_bytes) {
        (Some(mut stdin), Some(bytes)) => {
            let (tx, rx) = mpsc::sync_channel(1);
            std::thread::spawn(move || {
                let res = match stdin.write_all(&bytes) {
                    Ok(()) => Ok(()),
                    Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => Ok(()),
                    Err(e) => Err(e),
                };
                drop(stdin);
                let _ = tx.send(res);
            });
            Some(rx)
        }
        _ => None,
    };

    // A locked login keychain can leave /usr/bin/security waiting indefinitely for GUI approval.
    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                let now = Instant::now();
                if now >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = out_rx.recv_timeout(Duration::from_millis(50));
                    let _ = err_rx.recv_timeout(Duration::from_millis(50));
                    return Err(format!("{label} timed out after {}ms", timeout.as_millis()));
                }
                std::thread::sleep(Duration::from_millis(5).min(deadline - now));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("failed waiting for {label}: {e}"));
            }
        }
    };

    let drain_wait = deadline
        .saturating_duration_since(Instant::now())
        .max(Duration::from_millis(50));
    if let Some(rx) = in_rx {
        rx.recv_timeout(drain_wait)
            .map_err(|_| format!("{label} stdin write timed out"))?
            .map_err(|e| format!("failed writing to {label}: {e}"))?;
    }
    let stdout = out_rx
        .recv_timeout(drain_wait)
        .map_err(|_| format!("{label} stdout drain timed out"))?
        .map_err(|e| format!("failed reading {label} stdout: {e}"))?;
    let stderr = err_rx
        .recv_timeout(drain_wait)
        .map_err(|_| format!("{label} stderr drain timed out"))?
        .map_err(|e| format!("failed reading {label} stderr: {e}"))?;

    Ok(CmdOutput { status, stdout, stderr })
}

fn keychain_read(timeout: Duration) -> Result<Option<PromptKey>, String> {
    let service = keychain_service()?;
    read_service(&service, timeout)
}

fn read_service(service: &str, timeout: Duration) -> Result<Option<PromptKey>, String> {
    let service = validate_keychain_service(service)?;
    let mut cmd = Command::new("/usr/bin/security");
    cmd.args(["find-generic-password", "-s", service, "-a", KEYCHAIN_ACCOUNT, "-w"]);
    let out = run_with_timeout(cmd, None, timeout, "Keychain read")?;
    if out.status.success() {
        let hex = Zeroizing::new(String::from_utf8_lossy(&out.stdout).trim().to_string());
        let raw = decode_hex_32(&hex)?;
        return Ok(Some(PromptKey::from_bytes(raw)));
    }
    // macOS errSecItemNotFound = 44
    if out.status.code() == Some(44) {
        return Ok(None);
    }
    let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
    Err(format!("Keychain read failed (exit {:?}): {err}", out.status.code()))
}

fn keychain_store(raw: &[u8; 32]) -> Result<(), String> {
    let service = keychain_service()?;
    store_service(&service, raw, KEYCHAIN_TIMEOUT)
}

fn store_service(service: &str, raw: &[u8; 32], timeout: Duration) -> Result<(), String> {
    let service = validate_keychain_service(service)?;
    // Pass via stdin (`security -i`) so the key hex never appears in process argv (`ps`).
    let hex = Zeroizing::new(encode_hex(raw));
    let stdin_cmd = Zeroizing::new(
        format!(
            "add-generic-password -s {service} -a {KEYCHAIN_ACCOUNT} -w {}\n",
            hex.as_str()
        )
        .into_bytes(),
    );
    let mut cmd = Command::new("/usr/bin/security");
    cmd.arg("-i");
    let out = run_with_timeout(cmd, Some(stdin_cmd), timeout, "Keychain store")?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(format!("Keychain store failed (exit {:?}): {err}", out.status.code()));
    }
    // Verify round-trip readback so we know the item is accessible.
    if !read_service(service, timeout)?.is_some_and(|key| *key.bytes == *raw) {
        return Err("Keychain readback did not match the generated key".into());
    }
    Ok(())
}

fn encode_hex(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(64);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

fn decode_hex_32(hex: &str) -> Result<[u8; 32], String> {
    if hex.len() != 64 {
        return Err(format!("Keychain prompt key has unexpected length {} (expected 64 hex chars)", hex.len()));
    }
    let mut out = [0u8; 32];
    let b = hex.as_bytes();
    for i in 0..32 {
        let hi = from_hex(b[i * 2]).ok_or_else(|| "invalid hex in Keychain prompt key".to_string())?;
        let lo = from_hex(b[i * 2 + 1]).ok_or_else(|| "invalid hex in Keychain prompt key".to_string())?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

fn from_hex(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

// ---------- Prompt cleaning, classification, and secret scrubbing ----------

const INJECTED_TAGS: &[&str] = &[
    "in-app-browser-context",
    "recommended_plugins",
    "environment_context",
    "user_instructions",
    "system-reminder",
    "user-prompt-submit-hook",
    "ide_context",
    "ide_opened_file",
    "local-command-caveat",
    "local-command-stdout",
    "command-message",
];

const NOISE_MARKERS: &[&str] = &[
    "<local-command",
    "<system-reminder",
    "tool_result",
    "[request interrupted",
    "<recommended_plugins",
    "<user_instructions",
    "<environment_context",
];

const SYNTHETIC_PREFIXES: &[&str] = &[
    "this session is being continued from a previous conversation",
    "you did not call any tools. you should continue calling tools",
    "base directory for this skill:",
    "caveat: the messages below were generated by the user while running local commands",
];

/// Strip harness-injected XML blocks and normalize slash-command wrappers.
pub fn clean_prompt(text: &str) -> String {
    let mut s = text.to_string();
    for tag in INJECTED_TAGS {
        strip_tag(&mut s, tag);
    }
    // Claude wraps slash commands as `<command-name>/plan</command-name> <command-args>...</command-args>`.
    if let Some(cmd) = extract_tag(&s, "command-name") {
        let args = extract_tag(&s, "command-args").unwrap_or_default();
        let cmd = cmd.trim();
        let args = args.trim();
        if !cmd.is_empty() {
            return if args.is_empty() { cmd.to_string() } else { format!("{cmd} {args}") };
        }
    }
    let t = s.trim_start();
    let t = t
        .strip_prefix('#')
        .map(|r| r.trim_start_matches('#').trim_start())
        .and_then(|r| r.strip_prefix("My request for Codex:"))
        .unwrap_or(t);
    t.trim().to_string()
}

fn strip_tag(s: &mut String, tag: &str) {
    let open = format!("<{tag}");
    let close = format!("</{tag}>");
    let mut from = 0;
    while let Some(i) = s.to_ascii_lowercase()[from..].find(&open).map(|i| i + from) {
        let after = s.as_bytes().get(i + open.len()).copied();
        if after.is_some_and(|b| b.is_ascii_alphanumeric() || b == b'_') {
            from = i + open.len();
            continue;
        }
        let end = s.to_ascii_lowercase()[i..].find(&close).map_or(s.len(), |j| i + j + close.len());
        s.replace_range(i..end, "");
        from = i;
    }
}

fn extract_tag(s: &str, tag: &str) -> Option<String> {
    let low = s.to_ascii_lowercase();
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = low.find(&open)? + open.len();
    let end = low[start..].find(&close)? + start;
    Some(s[start..end].to_string())
}

pub fn is_real_prompt(cleaned: &str) -> bool {
    let t = cleaned.trim();
    if t.is_empty() || t.starts_with('[') || t.starts_with('<') {
        return false;
    }
    let low = t.to_lowercase();
    if SYNTHETIC_PREFIXES.iter().any(|p| low.starts_with(p)) {
        return false;
    }
    !NOISE_MARKERS.iter().any(|m| low.contains(m))
}

pub fn is_agent_spawned(first: &str) -> bool {
    let t = first.trim().to_lowercase();
    const STARTS: &[&str] = &[
        "the following is the codex agent history",
        "you are subagent",
        "you are worker",
        "you are a ",
        "you are an ",
        "you are the ",
        "read-only investigation",
        "read-only reverse",
        "fresh independent pass",
        "you are reviewing /",
    ];
    let word_end = |rest: &str| rest.chars().next().is_none_or(|c| !c.is_alphanumeric() && c != '_');
    STARTS.iter().any(|p| t.starts_with(p))
        || ["research task", "research track"].iter().any(|p| t.strip_prefix(p).is_some_and(word_end))
        || within(&t, "repo: ", 120, &["you are worker"])
        || within(&t, "use the ", 30, &["approach."])
        || within(&t, "in /volumes/", 120, &["inspect", "audit", "investigate"])
}

fn within(t: &str, prefix: &str, max: usize, needles: &[&str]) -> bool {
    let Some(rest) = t.strip_prefix(prefix) else { return false };
    let line = rest.split('\n').next().unwrap_or_default();
    needles.iter().any(|n| line.match_indices(n).any(|(i, _)| line[..i].chars().count() <= max))
}

/// Scrub high-confidence secrets (PEM blocks, API keys, JWTs, Bearer/Basic auth, URL creds,
/// and secret KEY=VALUE pairs) before encrypting so credentials aren't hoarded in prompt history.
pub fn scrub_secrets(input: &str) -> (String, bool) {
    let mut out = input.to_string();
    let mut redacted = false;

    // 1. PEM private key blocks.
    let mut pem_from = 0usize;
    while let Some(rel) = out[pem_from..].find("-----BEGIN ") {
        let start = pem_from + rel;
        let Some(hdr_end) = out[start + 11..].find("-----") else { break };
        let header_end = start + 11 + hdr_end + 5;
        if !out[start..header_end].contains("PRIVATE KEY") {
            pem_from = header_end;
            continue;
        }
        let end = out[start..]
            .find("-----END ")
            .and_then(|e| out[start + e + 9..].find("-----").map(|k| start + e + 9 + k + 5))
            .unwrap_or(out.len());
        out.replace_range(start..end, "[REDACTED_KEY]");
        redacted = true;
        pem_from = start + "[REDACTED_KEY]".len();
    }

    // 2. Prefix-based tokens and JWTs.
    let (s2, r2) = scrub_tokens(&out);
    out = s2;
    redacted |= r2;

    // 3. Bearer / Basic auth headers.
    let (s3, r3) = scrub_auth_headers(&out);
    out = s3;
    redacted |= r3;

    // 4. URL user:pass@host credentials.
    let (s4, r4) = scrub_url_creds(&out);
    out = s4;
    redacted |= r4;

    // 5. Secret env/config assignments (`FOO_API_KEY=...`, `secret_token: ...`).
    let (s5, r5) = scrub_kv_secrets(&out);
    out = s5;
    redacted |= r5;

    // 6. `curl -u user:pass` / `--user user:pass`.
    let (s6, r6) = scrub_cli_user(&out);
    out = s6;
    redacted |= r6;

    // 7. `--password X`, `mysql -pX`, `sshpass -p X`.
    let (s7, r7) = scrub_cli_flags(&out);
    out = s7;
    redacted |= r7;

    (out, redacted)
}

fn is_tok_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'+' | b'/' | b'=')
}

/// The last run of token bytes seen after an `eyJ`, with the dots in it. Every `eyJ` inside one run
/// shares it, so a long `eyJ-eyJ-…` is read once instead of once per `eyJ`.
#[derive(Default)]
struct TokRun {
    start: usize,
    end: usize,
    /// `end` without trailing dots, so a JWT that ends a sentence (`…sig.`) still has three parts.
    trimmed: usize,
    dots: Vec<usize>,
}

impl TokRun {
    /// End of the JWT starting at `i` (three dot-separated parts of 10+ bytes, 36+ in all), if there is one.
    fn jwt_end(&mut self, bytes: &[u8], i: usize) -> Option<usize> {
        let from = i + 3;
        if !(self.start <= from && from <= self.end) {
            self.start = from;
            self.end = from;
            self.dots.clear();
            while self.end < bytes.len() && is_tok_byte(bytes[self.end]) {
                if bytes[self.end] == b'.' {
                    self.dots.push(self.end);
                }
                self.end += 1;
            }
            self.trimmed = self.end;
            while self.trimmed > self.start && bytes[self.trimmed - 1] == b'.' {
                self.trimmed -= 1;
            }
        }
        let end = self.trimmed;
        let dots = &self.dots[self.dots.partition_point(|&d| d < i)..self.dots.partition_point(|&d| d < end)];
        match dots {
            &[a, b] if end - i >= 36 && a - i >= 10 && b - a > 10 && end - b > 10 => Some(end),
            _ => None,
        }
    }
}

fn scrub_tokens(s: &str) -> (String, bool) {
    // (prefix, min total length, token is one alphanumeric run; non-AWS ones also need a digit).
    // The strict body keeps identifiers like `npm_package_version` or `hf_hub_download` intact.
    const PREFIXES: &[(&str, usize, bool)] = &[
        ("sk-ant-", 24, false),
        ("sk-proj-", 24, false),
        ("sk-live-", 24, false),
        ("sk-test-", 24, false),
        ("sk-", 28, false),
        ("sk_live_", 24, true),
        ("sk_test_", 24, true),
        ("rk_live_", 24, true),
        ("rk_test_", 24, true),
        ("whsec_", 32, true),
        ("npm_", 36, true),
        ("hf_", 30, true),
        ("glpat-", 26, false),
        ("xai-", 40, true),
        ("gsk_", 40, true),
        ("SG.", 60, false),
        ("github_pat_", 24, false),
        ("ghp_", 20, false),
        ("gho_", 20, false),
        ("ghu_", 20, false),
        ("ghs_", 20, false),
        ("ghr_", 20, false),
        ("xoxb-", 20, false),
        ("xoxp-", 20, false),
        ("xoxa-", 20, false),
        ("xoxr-", 20, false),
        ("AIza", 30, false),
        ("AKIA", 20, true),
        ("ASIA", 20, true),
        ("eyJ", 36, false),
        ("shpat_", 38, true),
        ("shpss_", 38, true),
        ("lin_api_", 48, true),
        ("secret_", 50, true),
        ("ntn_", 40, true),
        ("figd_", 45, false),
        ("pypi-AgEIcHlwaS5vcmc", 60, false),
        ("sbp_", 44, true),
        ("dop_v1_", 70, true),
        ("PMAK-", 55, false),
        ("ATATT", 100, false),
        ("r8_", 40, true),
        ("key-", 36, true),
        ("hooks.slack.com/services/", 60, false),
    ];

    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    let mut redacted = false;
    let mut jwt_run = TokRun::default();
    while i < bytes.len() {
        let prev_ok = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
        let mut matched_end = None;
        if prev_ok {
            for &(pref, min_len, alnum_body) in PREFIXES {
                // `key-eyJ…`: a letters-only body would stop at the JWT's first dot, so let `eyJ` take the whole token.
                if bytes[i..].starts_with(pref.as_bytes()) && !(alnum_body && s[i + pref.len()..].starts_with("eyJ")) {
                    if pref == "eyJ" {
                        if let Some(end) = jwt_run.jwt_end(bytes, i) {
                            matched_end = Some(end);
                            break;
                        }
                        continue;
                    }
                    let mut j = i + pref.len();
                    let in_tok = |b: u8| if alnum_body { b.is_ascii_alphanumeric() } else { is_tok_byte(b) };
                    while j < bytes.len() && in_tok(bytes[j]) {
                        j += 1;
                    }
                    let tok = &s[i..j];
                    let ok = if pref == "AKIA" || pref == "ASIA" {
                        tok.len() == 20
                            // Base32 after `ASIA`, as AWS issues them, so `...2026Q4REPORT...` order ids stay; `AKIA` is rare enough
                            // in ordinary text to take any upper-case letters and digits.
                            && tok[4..].bytes().all(|c| c.is_ascii_uppercase() || if pref == "AKIA" { c.is_ascii_digit() } else { (b'2'..=b'7').contains(&c) })
                            && (pref == "AKIA" || tok.bytes().any(|c| c.is_ascii_digit()))
                    } else if alnum_body {
                        tok.len() >= min_len && tok.bytes().any(|c| c.is_ascii_digit())
                    } else {
                        tok.len() >= min_len
                    };
                    if ok {
                        matched_end = Some(j);
                        break;
                    }
                }
            }
        }
        // `api.telegram.org/bot<token>/sendMessage`: the bot token follows `/bot` with no break.
        if (prev_ok || bytes[..i].ends_with(b"/bot")) && matched_end.is_none() {
            matched_end = vendor_shape_end(bytes, i);
        }
        if let Some(end) = matched_end {
            out.push_str("[REDACTED]");
            redacted = true;
            i = end;
        } else {
            let ch = s[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    (out, redacted)
}

/// End of a vendor token with a fixed shape and no long prefix (Twilio, Resend, Telegram, Discord) starting at `i`.
/// Each check reads at most 80 bytes, so the scan stays linear.
fn vendor_shape_end(b: &[u8], i: usize) -> Option<usize> {
    let at = |k: usize| b.get(k).copied().unwrap_or(b' ');
    let run = |from: usize, max: usize, ok: fn(u8) -> bool| (from..(from + max).min(b.len())).take_while(|&k| ok(b[k])).count();
    let url64 = |c: u8| c.is_ascii_alphanumeric() || c == b'_' || c == b'-';
    let end_if = |end: usize, ok: bool| (ok && !url64(at(end))).then_some(end);
    match b[i] {
        // Twilio API key or account SID: `SK`/`AC` and 32 lower-case hex.
        b'S' | b'A' if b[i..].starts_with(b"SK") || b[i..].starts_with(b"AC") => {
            end_if(i + 34, run(i + 2, 33, |c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)) == 32)
        }
        // Resend: `re_`, 8 letters or digits, `_`, 24 letters or digits.
        b'r' if b[i..].starts_with(b"re_") => {
            end_if(i + 36, run(i + 3, 9, |c| c.is_ascii_alphanumeric()) == 8 && at(i + 11) == b'_' && run(i + 12, 25, |c| c.is_ascii_alphanumeric()) == 24)
        }
        // Telegram bot token: the bot id, `:A`, 34 url-safe base64 bytes.
        b'0'..=b'9' => {
            let d = run(i, 17, |c| c.is_ascii_digit());
            end_if(i + d + 36, (5..=16).contains(&d) && b[i + d..].starts_with(b":A") && run(i + d + 2, 35, |c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-') == 34)
        }
        // Discord bot token: base64 of the decimal bot id (each 4-byte group starts with M/N/O then D/T/j/z), `.`, 6, `.`, 27-38.
        b'M' | b'N' | b'O' => {
            let id = run(i, 27, |c| c.is_ascii_alphanumeric());
            let digits = (0..id).all(|k| match k % 4 {
                0 => b"MNO".contains(&b[i + k]),
                // The last byte of an unpadded partial group carries only two bits: `A`, `Q`, `g` or `w`.
                1 => b"DTjz".contains(&b[i + k]) || (k + 1 == id && b"AQgw".contains(&b[i + k])),
                _ => true,
            });
            let ts = i + id + 1;
            let hmac = ts + 7;
            let n = run(hmac, 39, |c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-');
            end_if(hmac + n, (23..=26).contains(&id) && digits && at(ts - 1) == b'.' && run(ts, 7, |c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-') == 6 && at(hmac - 1) == b'.' && (27..=38).contains(&n))
        }
        _ => None,
    }
}

fn scrub_auth_headers(s: &str) -> (String, bool) {
    let mut out = String::with_capacity(s.len());
    let bytes = s.as_bytes();
    let mut i = 0;
    let mut redacted = false;
    while i < bytes.len() {
        let scheme = if bytes[i..].get(..7).is_some_and(|b| b.eq_ignore_ascii_case(b"bearer ")) {
            Some(7)
        } else if bytes[i..].get(..6).is_some_and(|b| b.eq_ignore_ascii_case(b"basic "))
            || (bytes[i..].get(..6).is_some_and(|b| b.eq_ignore_ascii_case(b"token "))
                && s[..i].trim_end().to_ascii_lowercase().ends_with("authorization:"))
        {
            Some(6)
        } else {
            None
        };
        if let Some(slen) = scheme {
            let mut j = i + slen;
            while j < bytes.len() && is_tok_byte(bytes[j]) {
                j += 1;
            }
            let tok = &s[i + slen..j];
            if tok.len() >= 16 && !tok.starts_with("[REDACTED") {
                out.push_str(&s[i..i + slen]);
                out.push_str("[REDACTED]");
                redacted = true;
                i = j;
                continue;
            }
        }
        let ch = s[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    (out, redacted)
}

fn scrub_url_creds(s: &str) -> (String, bool) {
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    let mut redacted = false;
    while let Some(rel) = s[i..].find("://") {
        let proto_end = i + rel + 3;
        out.push_str(&s[i..proto_end]);
        let rest = &s[proto_end..];
        let auth_end = rest.find(|c: char| c.is_whitespace() || matches!(c, '/' | '?' | '#' | '"' | '\'' | ')' | '>')).unwrap_or(rest.len());
        let auth = &rest[..auth_end];
        if let Some(at) = auth.rfind('@') {
            if auth[..at].split_once(':').is_some_and(|(_, pass)| !pass.contains("[REDACTED") || glued_marker(pass)) {
                out.push_str("[REDACTED]@");
                out.push_str(&auth[at + 1..]);
                redacted = true;
                i = proto_end + auth_end;
                continue;
            }
        }
        i = proto_end;
    }
    out.push_str(&s[i..]);
    (out, redacted)
}

fn scrub_kv_secrets(s: &str) -> (String, bool) {
    const SUFFIXES: &[&str] = &["_KEY", "_SECRET", "_TOKEN", "_PASSWORD", "_PASSWD", "APIKEY", "PRIVATE_KEY", "ACCESS_TOKEN", "_CREDENTIAL", "_CREDENTIALS"];
    let mut out = String::with_capacity(s.len());
    let mut redacted = false;
    for (idx, line) in s.split('\n').enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        // Check every `=`/`:` so a later pair on the line (`A=1 B_KEY=...`, JSON objects) is not missed.
        let (mut copied, mut from) = (0, 0);
        while let Some(rel) = line[from..].find(['=', ':']) {
            let sep = from + rel;
            from = sep + 1;
            if let Some((start, end)) = secret_value(line, sep, SUFFIXES) {
                // A value that ends in the next key (`t=ghp_….y,password: x`) must not hide that key's value: check the
                // last separator inside the value as well. Linear: each value is searched at most twice.
                if start >= copied {
                    out.push_str(&line[copied..start]);
                    out.push_str("[REDACTED]");
                }
                copied = copied.max(end);
                from = line[start..end].rfind(['=', ':']).map_or(end, |p| start + p);
                redacted = true;
            }
        }
        out.push_str(&line[copied..]);
    }
    (out, redacted)
}

/// Password of `curl -u user:pass` and `--user user:pass` / `--user=user:pass`.
fn scrub_cli_user(s: &str) -> (String, bool) {
    let mut out = String::with_capacity(s.len());
    let mut redacted = false;
    let mut curl_cont = false;
    for (idx, line) in s.split('\n').enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        let mut copied = 0;
        // `-u` only on a `curl` line or its `\` continuation, so `docker run -u 1000:1000` and `sort -u a:b` stay.
        let curl = line.contains("curl") || curl_cont;
        curl_cont = curl && line.trim_end().ends_with('\\');
        let flags: &[&str] = if curl { &[" --user=", " --user ", " -u"] } else { &[" --user=", " --user "] };
        // Every flag is searched from the line start and the hits are applied in order, so a later `--user` hit cannot
        // move the copy point past an earlier `-u` that was not checked yet.
        let mut hits = Vec::new();
        for flag in flags {
            let mut from = 0;
            while let Some(rel) = line[from..].find(flag) {
                let mut at = from + rel + flag.len();
                // `-u admin:pw` and `-uadmin:pw`.
                at += line[at..].len() - line[at..].trim_start().len();
                let quote = line[at..].chars().next().filter(|c| matches!(c, '"' | '\''));
                at += quote.map_or(0, |q| q.len_utf8());
                let end = at + match quote {
                    Some(q) => line[at..].find(q),
                    None => line[at..].find(char::is_whitespace),
                }
                .unwrap_or(line.len() - at);
                from = end;
                let Some(colon) = line[at..end].find(':') else { continue };
                let pass = &line[at + colon + 1..end];
                // A value that starts with a marker is hidden whole too: an earlier pass may have hidden only its start.
                if pass.is_empty() || pass.parse::<f64>().is_ok() {
                    continue;
                }
                hits.push((at + colon + 1, end));
            }
        }
        hits.sort_unstable();
        for (a, b) in hits {
            // Overlapping hits (a `-u` inside a quoted `--user` value) extend the hidden range.
            if a < copied {
                copied = copied.max(b);
                continue;
            }
            out.push_str(&line[copied..a]);
            out.push_str("[REDACTED]");
            copied = b;
            redacted = true;
        }
        out.push_str(&line[copied..]);
    }
    (out, redacted)
}

/// Secret passed as a flag value: `--password X` / `--token X` (a space where `=` is already covered),
/// `mysql -pX` (glued, as the client wants it), `sshpass -p X` and `docker login -p X`.
/// shortcut: `-p X` after any other command is a port or a path, so it stays; a short all-letter `--token` value stays too.
fn scrub_cli_flags(s: &str) -> (String, bool) {
    const LONG: &[&str] = &["--password", "--passwd", "--token", "--api-key", "--apikey", "--auth-token", "--access-token",
        "--client-secret", "--with-token"];
    const MYSQL: &[&str] = &["mysql", "mysqldump", "mysqladmin", "mysqlcheck", "mysqlimport", "mariadb", "mariadb-dump"];
    let mut out = String::with_capacity(s.len());
    let mut redacted = false;
    for (idx, line) in s.split('\n').enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        // Words, with a quoted word kept whole; `(start, end)` of each, quotes included.
        let mut words: Vec<(usize, usize)> = Vec::new();
        let mut i = 0;
        while i < line.len() {
            let rest = &line[i..];
            if rest.starts_with(char::is_whitespace) {
                i += rest.chars().next().map_or(1, char::len_utf8);
                continue;
            }
            let end = match rest.chars().next() {
                Some(q @ ('"' | '\'')) => rest[1..].find(q).map(|e| e + 2),
                _ => None,
            }
            .filter(|e| rest[*e..].starts_with(char::is_whitespace) || *e == rest.len())
            .unwrap_or_else(|| rest.find(char::is_whitespace).unwrap_or(rest.len()));
            words.push((i, i + end));
            i += end;
        }
        // The word without its quotes, and whether it had any.
        let inner = |(a, b): (usize, usize)| match line[a..b].chars().next() {
            Some('"' | '\'') if b - a >= 2 && line[a..b].ends_with(&line[a..a + 1]) => ((a + 1, b - 1), true),
            _ => ((a, b), false),
        };
        // `-pX`/`-p X` apply only after the command that takes a password there.
        let (mut mysql, mut pass_arg) = (false, false);
        let mut hits: Vec<(usize, usize)> = Vec::new();
        for (n, &w) in words.iter().enumerate() {
            let t = &line[w.0..w.1];
            let base = t.trim_start_matches(['`', '"', '\'', '(']).rsplit('/').next().unwrap_or(t);
            mysql |= MYSQL.contains(&base);
            pass_arg |= base == "sshpass" || (t == "login" && n > 0 && matches!(&line[words[n - 1].0..words[n - 1].1], "docker" | "podman"));
            // `-p` after the command sshpass wraps, or after the next command on the line, is a port again.
            if matches!(base, "ssh" | "scp" | "sftp" | "rsync") || matches!(t, "&&" | "||" | "|" | ";") {
                (mysql, pass_arg) = (false, false);
            }
            // `(value range, the position alone says it is a password)`; `ext` is a quoted value that runs past the word.
            let mut ext = None;
            let value = if LONG.contains(&t) {
                words.get(n + 1).map(|&v| inner(v))
            } else if let Some(f) = t.split_once('=').map(|(f, _)| f).filter(|f| LONG.contains(f)) {
                // `--token=X`: the `=` form is not caught by the key=value rule for every flag name.
                let v = w.0 + f.len() + 1;
                // `--token="p@ss w0rd"`: an open quote runs to its closing quote past the word. Words stay split, so the
                // words inside still get their own checks. Linear: each search stops at the next quote of its kind.
                let q = &line[v..w.1][..line[v..w.1].starts_with(['"', '\'']) as usize];
                let close = (!q.is_empty() && !(w.1 - v >= 2 && line[..w.1].ends_with(q)))
                    .then(|| line[v + 1..].find(q).map(|c| v + 1 + c))
                    .flatten()
                    // The value must run past this word; after its closing quote a backtick, call or command may end too:
                    // `` `tool --token="a b"` ``. A one-word value keeps the word as it was.
                    .filter(|&c| {
                        c >= w.1
                            && (c + 1 == line.len()
                                || line[c + 1..].starts_with(|ch: char| ch.is_whitespace() || matches!(ch, '`' | ')' | ';' | '|' | '&' | '"' | '\'')))
                    });
                // An extra hit: the word keeps its own check, so `--token="/Secret12 x"` stays hidden as it was before.
                ext = close.map(|c| ((v + 1, c), false));
                Some(inner((v, w.1)))
            } else if pass_arg && t == "-p" {
                words.get(n + 1).map(|&v| (inner(v).0, true))
            } else if (mysql || pass_arg) && t.len() > 2 && t.starts_with("-p") && !t.starts_with("--") {
                Some((inner((w.0 + 2, w.1)).0, true))
            } else {
                None
            };
            for ((a, b), explicit) in value.into_iter().chain(ext) {
                let v = &line[a..b];
                if glued_marker(v) {
                    hits.push((a, b));
                    continue;
                }
                if v.is_empty() || v.starts_with(['-', '$', '<', '[', '{', '(', '/', '~', '.', '\\']) || v.contains("[REDACTED") {
                    continue;
                }
                // After `--token` an unquoted word must look like a credential (a digit, a symbol or mixed case),
                // so prose such as `--token explicitly` stays; a quoted value or one after `-p` is taken as it is.
                let has = |f: fn(&u8) -> bool| v.bytes().any(|b| f(&b));
                let looks = v.len() >= 6
                    && (has(u8::is_ascii_digit) || v.bytes().any(|b| b"!@#%^&*+=?".contains(&b)) || (has(u8::is_ascii_uppercase) && has(u8::is_ascii_lowercase)));
                let num = v.trim_end_matches([',', ';', '.', ')', '"', '\'']).parse::<f64>().is_ok();
                if explicit || (looks && !num && !matches!(v, "true" | "false")) {
                    hits.push((a, b));
                }
            }
        }
        let mut copied = 0;
        for (a, b) in hits {
            // A word inside a quoted `--token="…"` value is already covered.
            if a < copied {
                copied = copied.max(b);
                continue;
            }
            out.push_str(&line[copied..a]);
            out.push_str("[REDACTED]");
            copied = b;
            redacted = true;
        }
        out.push_str(&line[copied..]);
    }
    (out, redacted)
}

/// Whole key names that hold a secret (`password`, `x-api-key` after `-` → `_`, `PGPASSWORD`).
const SECRET_NAMES: &[&str] = &["PASSWORD", "PASSWD", "PASSPHRASE", "SECRET", "TOKEN", "API_KEY", "APIKEY", "AUTHORIZATION",
    "PROXY_AUTHORIZATION", "COOKIE", "SET_COOKIE", "PGPASSWORD", "MYSQL_PWD"];

/// An upper-case key that clearly holds a secret, not just any `*_KEY` / `*_TOKEN` (`cache_key`, `next_token`).
/// `env_style`: the key was written in upper case, where `SESSION_TOKEN` is a credential.
fn names_secret(key: &str, env_style: bool) -> bool {
    const WORDS: &[&str] = &["PASSWORD", "PASSWD", "PASSPHRASE", "SECRET", "CREDENTIAL", "PRIVATE_KEY", "API_KEY", "APIKEY",
        "AUTH_TOKEN", "ACCESS_TOKEN", "REFRESH_TOKEN", "API_TOKEN"];
    // Tokens named after the providers `scrub_tokens` knows by prefix (`GH_TOKEN`, `NPM_TOKEN`).
    const PROVIDERS: &[&str] = &["GH", "GITHUB", "GITLAB", "NPM", "HF", "HUGGINGFACE", "OPENAI", "ANTHROPIC", "XAI", "GROQ",
        "SENDGRID", "STRIPE", "SLACK", "AWS", "GOOGLE", "GEMINI"];
    let provider = key.strip_suffix("_TOKEN").or_else(|| key.strip_suffix("_KEY"));
    WORDS.iter().any(|w| key.contains(w))
        || provider.is_some_and(|p| PROVIDERS.contains(&p))
        || SECRET_NAMES.contains(&key)
        || (env_style && key.ends_with("_TOKEN"))
}

/// `!!str hunter22` and `&pw hunter22`: the value follows a core tag or an anchor. A custom `!tag` stays put:
/// `!secret db_password` and `!Ref DbPassword` name a secret, they are not one; `!vault |` is a block.
fn skip_yaml_tag<'a>(line: &str, mut at: usize, mut val: &'a str) -> (usize, &'a str) {
    loop {
        // Read only the first word, so a long line of `a:a:…` is not searched to its end from every `:`.
        let n = val.find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '!' | '&' | '_' | '-'))).unwrap_or(val.len());
        let (w, rest) = val.split_at(n);
        if !rest.starts_with([' ', '\t']) {
            break;
        }
        let rest = rest.trim_start();
        let tag = w.strip_prefix("!!").is_some_and(|t| !t.is_empty() && t.bytes().all(|b| b.is_ascii_alphabetic()))
            || w.strip_prefix('&').is_some_and(|a| !a.is_empty() && a.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')));
        if !tag || rest.is_empty() || rest.starts_with(['|', '>', '#']) {
            break;
        }
        (at, val) = (line.len() - rest.len(), rest);
    }
    (at, val)
}

/// Byte range of the value after `sep` when the key just before it names a secret.
/// A skipped `&anchor` or `!!tag` may be the password itself (`password: &Xy7kL9pQ2mZ4 for prod`):
/// cover it together with the value, or alone as it was before tags were skipped.
fn secret_value(line: &str, sep: usize, suffixes: &[&str]) -> Option<(usize, usize)> {
    let at0 = line.len() - line[sep + 1..].trim_start().len();
    if skip_yaml_tag(line, at0, &line[at0..]).0 == at0 {
        return secret_value_from(line, sep, suffixes, false);
    }
    secret_value_from(line, sep, suffixes, true).map(|(_, end)| (at0, end)).or_else(|| secret_value_from(line, sep, suffixes, false))
}

fn secret_value_from(line: &str, sep: usize, suffixes: &[&str], skip_tag: bool) -> Option<(usize, usize)> {
    let left = line[..sep].trim_end().trim_end_matches(['"', '\'', '`']);
    let key = &left[left.trim_end_matches(|c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.')).len()..];
    let upper = key.to_ascii_uppercase().replace('-', "_");
    // Paging cursors and limits named like tokens.
    const NOT_SECRET: &[&str] = &["NEXT_TOKEN", "PAGE_TOKEN", "CONTINUATION_TOKEN", "MAX_TOKEN"];
    // `pass:` (YAML) and `pwd=` (connection strings, URLs) count only in that spelling, as the first key on the line or in a
    // list: `pass` is also code and prose (`third pass: …`), `eof_action=pass:…` a filter, `PWD=/home/x` the working directory.
    let weak = ((upper == "PASS" && line[sep..].starts_with(':')) || (upper == "PWD" && line[sep..].starts_with('=')))
        && line[..left.len() - key.len()].trim_end_matches(['"', '\'']).trim_end().chars().next_back().is_none_or(|c| matches!(c, '{' | ',' | ';') || (upper == "PWD" && matches!(c, '&' | '?')));
    if NOT_SECRET.iter().any(|s| upper.ends_with(s))
        || !(weak || SECRET_NAMES.contains(&upper.as_str()) || suffixes.iter().any(|s| upper.ends_with(s)))
    {
        return None;
    }
    // Under a weak name only a short word counts: read at most 128 bytes past the separator, so `{pass:{pass:…` stays linear.
    if weak {
        let v = line[sep + 1..].trim_start().as_bytes();
        let q = v.first().copied().filter(|c| matches!(c, b'"' | b'\''));
        if v.len() > 129 && !v.iter().skip(q.is_some() as usize).take(129).any(|&b| q.map_or(b.is_ascii_whitespace(), |q| b == q)) {
            return None;
        }
    }
    let val = line[sep + 1..].trim_start();
    let at = line.len() - val.len();
    let (at, val) = if skip_tag { skip_yaml_tag(line, at, val) } else { (at, val) };
    // A quoted value runs to its closing quote, so `!@#` and spaces in passwords stay covered.
    let (at, val) = match val.chars().next() {
        Some(q @ ('"' | '\'')) => (at + 1, val[1..].split(q).next().unwrap_or_default()),
        // `Authorization: Basic abc123` (or `Bot`, `ApiKey`, `SSWS`) keeps its scheme word and redacts what follows.
        _ if upper.ends_with("AUTHORIZATION")
            && val.split_once(' ').is_some_and(|(w, _)| !w.is_empty() && w.bytes().all(|b| b.is_ascii_alphabetic())) =>
        {
            let rest = val.split_once(' ').map_or("", |(_, r)| r).trim_start();
            (line.len() - rest.len(), rest.split(char::is_whitespace).next().unwrap_or_default())
        }
        _ => {
            let mut end = at + val.split(char::is_whitespace).next().unwrap_or_default().len();
            // `Cookie: theme=dark; sid=…` is a list: cover every pair, not only the first.
            while upper == "COOKIE" && line[..end].ends_with(';') {
                let rest = line[end..].trim_start();
                let next = rest.split(char::is_whitespace).next().unwrap_or_default().trim_end_matches(['"', '\'']);
                if !next.contains('=') {
                    break;
                }
                end = line.len() - rest.len() + next.len();
            }
            (at, &line[at..end])
        }
    };
    let bare = val.trim_end_matches([',', ';', '}', ']', ')']);
    // After a skipped `&anchor` the marker is the value, and the anchor may be the password: cover them together.
    if val.contains("[REDACTED") {
        return (skip_tag || glued_marker(val)).then_some((at, at + val.len()));
    }
    if bare.parse::<f64>().is_ok() || matches!(bare, "true" | "false") {
        return None;
    }
    let env_style = !key.bytes().any(|b| b.is_ascii_lowercase());
    // A bare lower/mixed-case name followed by unquoted code (`token: Option<String>`, `password: req.body.pw`)
    // is a type or expression, not a credential. Env-style and `*_PASSWORD`-style keys are not loosened.
    let quoted = line[..at].ends_with(['"', '\'']);
    // A raw `Authorization` token can be all letters, so there only calls, generics and indexing count as code.
    let more = !line[at + val.len()..].trim().is_empty();
    let code = looks_like_code(bare, more) && (!upper.ends_with("AUTHORIZATION") || bare.contains(['(', '<', '[']));
    // Under a weak name only one word with a digit or symbol counts, never code, a pointer, a tuple, a path or an expansion.
    if weak
        && (code
            || val.contains(char::is_whitespace)
            || val.starts_with(['/', '~', '.', '$', '`', '-', '+', '{', '%', '*', '(', '!', '&'])
            || !val.bytes().any(|b| b.is_ascii_digit() || b"!@#%^&*+/=?~".contains(&b))
            // Unquoted: not a list, call, path or name (`"pass":true,…`, `12/40`, `test_x_1`), not a date or version, and after
            // `pass:` nothing but a comment may follow (`Pass: index9 looks fine`).
            || (!quoted
                && (bare.contains([',', '/', '\\', '_', '(', '[', '{', ':', '"', '\''])
                    || !bare.trim_start_matches(['v', 'V']).bytes().any(|b| b.is_ascii_alphabetic())
                    || (upper == "PASS" && more && !line[at + val.len()..].trim_start().starts_with('#')))))
    {
        return None;
    }
    if code && !quoted && !env_style && SECRET_NAMES.contains(&upper.as_str()) && !suffixes.iter().any(|s| upper.ends_with(s)) {
        return None;
    }
    // A real `Set-Cookie` starts with the cookie, never an attribute (`Set-Cookie: SameSite=None` is prose).
    const COOKIE_ATTRS: &[&str] = &["path", "domain", "expires", "max-age", "samesite", "secure", "httponly", "partitioned", "priority"];
    if upper == "SET_COOKIE" && COOKIE_ATTRS.contains(&bare.split(['=', ';']).next().unwrap_or_default().to_ascii_lowercase().as_str()) {
        return None;
    }
    // Short values (6-11 bytes) count only with a digit or symbol and a key that names a secret,
    // so `partition_key=2024-12-19`, `max_token=128000` and `next_token: 1734567890` stay.
    // shortcut: a short all-letter password is missed, add a dictionary check if that shows up.
    let short_secret = val.len() >= 6
        && val.bytes().any(|b| b.is_ascii_digit() || b"!@#%^&*+/=?~".contains(&b))
        && (weak || names_secret(&upper, env_style));
    if (val.len() < 12 && !short_secret)
        || val.starts_with('[')
        || val.starts_with('<')
        || val.starts_with('$')
        || val.starts_with("your_")
        || val.starts_with("YOUR_")
    {
        return None;
    }
    Some((at, at + val.len()))
}

/// An earlier pass hid only part of this value (`AKIA…:secret`, `x.SK….y`), so a later pass must hide the rest with it
/// instead of skipping it. `"[REDACTED]",` and `Bearer [REDACTED]` (a scheme word) are already whole.
fn glued_marker(v: &str) -> bool {
    let v = v.trim_matches(['"', '\'', '`', ',', ';', ')', '}']);
    // After `[REDACTED]@` comes a host, after `[REDACTED]&` the next query pair: not more of the secret.
    let v = v.find("]@").or_else(|| v.find("]&")).map_or(v, |e| &v[..=e]);
    let rest = v.strip_suffix("[REDACTED]").or_else(|| v.strip_suffix("[REDACTED_KEY]")).map(str::trim_end);
    v.contains("[REDACTED") && !rest.is_some_and(|r| r.bytes().all(|b| b.is_ascii_alphabetic()))
}

/// Code, not a credential: a name of camelCase, snake_case or CONSTANT words, or a dotted path of them (`hashedPassword`,
/// `req.body.pw`, `RULES.a.b`); that name called or indexed (`secrets.token_hex(8)`), or `parts[0]`; any word called, typed or indexed
/// with a name or nothing (`f()`, `Option<String>`); `String!`, `token!` (TypeScript, more code after); `!vault |` (YAML).
/// A single word with a digit argument (`Secret(99)`, `hunter[22]`), mixed-up case (`xKqPzRtL`) or `Welcome!` is a password.
fn looks_like_code(v: &str, more: bool) -> bool {
    if let Some(tag) = v.strip_prefix('!') {
        return more && !tag.is_empty() && tag.bytes().all(|b| b.is_ascii_alphabetic());
    }
    let (path, rest) = v.split_at(v.find(|c: char| !(c.is_ascii_alphabetic() || matches!(c, '_' | '.'))).unwrap_or(v.len()));
    if path.is_empty() || path.split('.').any(str::is_empty) {
        return false;
    }
    // Every upper-case letter starts a word (`accessToken`), or the word is a CONSTANT in a path or with `_`.
    let word = |s: &str| {
        s.bytes().enumerate().all(|(i, a)| !a.is_ascii_uppercase() || s.as_bytes().get(i + 1).is_some_and(u8::is_ascii_lowercase))
            || (!s.bytes().any(|b| b.is_ascii_lowercase()) && (path.contains('.') || s.contains('_')))
    };
    let name = path.split('.').all(word) && (path.contains(['.', '_']) || path.bytes().skip(1).any(|b| b.is_ascii_uppercase()));
    let Some(open) = rest.chars().next() else { return name };
    if open == '!' {
        let ts = more && path.starts_with(|c: char| c.is_ascii_lowercase());
        return rest == "!" && (ts || ["String", "Int", "Float", "Boolean", "ID"].contains(&path));
    }
    let close = match open {
        '(' => ')',
        '<' => '>',
        '[' => ']',
        _ => return false,
    };
    // A borrow, a nested call or tuple, or a JSON-escaped quote may come first: `Option<&str>`, `f(("A",), x)`, `get(\"k\")`.
    let inner = rest[1..].trim_start_matches(['&', '*', '(', '\\']);
    let arg = &inner[..inner.find(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).unwrap_or(inner.len())];
    // `bare` has its trailing `)` / `]` trimmed, so `randomUUID()` arrives as `randomUUID(`.
    match arg.bytes().next() {
        // After an empty call no word may follow: `f().x` and `f()\n` are code, `Abc()Def123` is not.
        None => {
            inner.is_empty()
                || inner.starts_with(['"', '\'', '[', '{'])
                || inner.strip_prefix(close).is_some_and(|t| !t.starts_with(|c: char| c.is_ascii_alphanumeric()))
        }
        // `parts[0]` is code; `hunter[22]` and `Secret(99)` are passwords.
        Some(b) if b.is_ascii_digit() => {
            arg.bytes().all(|b| b.is_ascii_digit())
                && (name || (open == '[' && arg.len() == 1 && path.starts_with(|c: char| c.is_ascii_lowercase())))
        }
        Some(_) => !arg.bytes().any(|b| b.is_ascii_digit()),
    }
}

fn truncate_utf8(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…[truncated]", &s[..end])
}

/// Build a `PromptRow` from raw user text, returning `None` if it's harness noise.
pub fn build_prompt(raw: &str, ts_ms: i64, seq: usize, after_interrupt: bool) -> Option<PromptRow> {
    let raw = raw.trim_start();
    let handoff = |s: &str| s.strip_prefix("Context handoff (")
        .and_then(|rest| rest.lines().next()?.split_once(')'))
        .is_some_and(|(_, body)| body.starts_with(':') || body.starts_with(". "));
    let raw = if handoff(raw) {
        raw.rsplit_once("\n\nUser message:\n").map_or(raw, |(_, user)| user.trim_start())
    } else {
        raw
    };
    let header = raw.lines().next().unwrap_or_default();
    let envelope = header.starts_with("Delegated task node:delegated-task:")
        || handoff(raw)
        || (header.starts_with("[T3 Code: the agent in T3 thread ") && header.ends_with(" sent this message, not the user.]"));
    let cleaned = clean_prompt(raw);
    if !envelope && !is_real_prompt(&cleaned) {
        return None;
    }
    let (scrubbed, redacted) = scrub_secrets(&cleaned);
    let char_len = scrubbed.chars().count();
    let line_count = scrubbed.lines().count().max(1);
    let has_code = scrubbed.contains("```");
    let has_paste = char_len >= 600 || line_count >= 12;
    let is_slash = scrubbed.starts_with('/');
    let low_trim = scrubbed.trim().to_lowercase();
    let is_question = low_trim.ends_with('?')
        || ["how ", "why ", "what ", "where ", "when ", "can we ", "do we ", "does ", "is there ", "should we "]
            .iter()
            .any(|p| low_trim.starts_with(p));
    let norm: String = scrubbed.split_whitespace().collect::<Vec<_>>().join(" ").to_lowercase();
    let text_hash = fnv_hex(norm.as_bytes());
    let stored = truncate_utf8(&scrubbed, MAX_STORED_BYTES);

    Some(PromptRow {
        seq,
        ts_ms,
        turn_seq: None,
        is_human: !envelope,
        char_len,
        line_count,
        has_code,
        has_paste,
        is_slash,
        is_question,
        after_interrupt,
        redacted,
        text_hash,
        plaintext: Some(stored),
        ..Default::default()
    })
}

// ---------- CLI: `traka prompts` ----------

pub struct PromptsOpts {
    pub days: u32,
    pub harness: String,
    pub project: Option<String>,
    pub search: Option<String>,
    pub sort: String,
    pub repeats: bool,
    pub limit: usize,
    pub include_agents: bool,
    pub no_text: bool,
    pub json: bool,
}

pub fn run_prompts(db: &Path, opts: &PromptsOpts) -> Result<(), String> {
    if !db.is_file() {
        return Err(format!("DB not found at {} — run `traka sync` first", db.display()));
    }
    let conn = Connection::open_with_flags(db, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .map_err(|e| format!("open {}: {e}", db.display()))?;
    let cutoff_ms = Timestamp::now().as_millisecond() - i64::from(opts.days.max(1)) * 86_400_000;
    let h_filter = (opts.harness != "all").then_some(opts.harness.as_str());
    let key = if opts.no_text && opts.search.is_none() {
        None
    } else {
        Some(PromptKey::load_existing()?)
    };

    if opts.repeats {
        return run_repeats(&conn, cutoff_ms, h_filter, opts, key.as_ref());
    }

    let order_by = match opts.sort.as_str() {
        "burn" => "p.uncached_after DESC, p.ts_ms DESC",
        "turns" => "p.turns_after DESC, p.ts_ms DESC",
        "errors" => "p.tool_errors_after DESC, p.uncached_after DESC",
        "longest" => "p.char_len DESC, p.ts_ms DESC",
        _ => "p.ts_ms DESC",
    };

    let sql = format!(
        "SELECT p.harness, p.session_id, p.seq, p.ts_ms, COALESCE(s.project, ''),
                p.char_len, p.line_count, p.has_code, p.has_paste, p.is_slash, p.is_question,
                p.after_interrupt, p.redacted, p.turns_after, p.tokens_after, p.uncached_after,
                p.tool_calls_after, p.tool_errors_after, p.busts_after, p.compactions_after,
                p.text_enc
         FROM prompts p
         LEFT JOIN sessions s ON s.id = p.session_id
         WHERE p.ts_ms >= ?1
           AND (?2 IS NULL OR p.harness = ?2)
           AND (?3 = 1 OR p.is_human = 1)
         ORDER BY {order_by}"
    );

    let proj_needle = opts.project.as_deref().map(str::to_lowercase);
    let search_needle = opts.search.as_deref().map(str::to_lowercase);
    let mut stmt = conn.prepare(&sql).map_err(|e| e.to_string())?;
    let rows = stmt
        .query_map(params![cutoff_ms, h_filter, i64::from(opts.include_agents)], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, i64>(2)? as usize,
                r.get::<_, i64>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, i64>(5)?,
                r.get::<_, i64>(6)?,
                r.get::<_, i64>(7)? != 0,
                r.get::<_, i64>(8)? != 0,
                r.get::<_, i64>(9)? != 0,
                r.get::<_, i64>(10)? != 0,
                r.get::<_, i64>(11)? != 0,
                r.get::<_, i64>(12)? != 0,
                r.get::<_, i64>(13)?,
                r.get::<_, i64>(14)?,
                r.get::<_, i64>(15)?,
                r.get::<_, i64>(16)?,
                r.get::<_, i64>(17)?,
                r.get::<_, i64>(18)?,
                r.get::<_, i64>(19)?,
                r.get::<_, Option<Vec<u8>>>(20)?,
            ))
        })
        .map_err(|e| e.to_string())?;

    let mut matched: Vec<Value> = Vec::new();
    let mut table_rows: Vec<Vec<String>> = Vec::new();
    let mut scanned = 0usize;

    for row in rows.flatten() {
        let (harness, sid, seq, ts_ms, proj, chars, lines, has_code, has_paste, is_slash, is_q, after_int, redacted, turns, toks, uncached, tools, errs, busts, comps, enc) = row;
        if let Some(ref pn) = proj_needle {
            if !proj.to_lowercase().contains(pn) {
                continue;
            }
        }
        scanned += 1;
        let text = match (&key, enc.as_deref()) {
            (Some(k), Some(blob)) => k.decrypt(&harness, &sid, seq, blob).ok(),
            _ => None,
        };
        if let Some(ref needle) = search_needle {
            let Some(ref t) = text else { continue };
            if !t.to_lowercase().contains(needle) {
                continue;
            }
        }
        let short_proj = proj.rsplit('/').next().unwrap_or(&proj);
        let when = fmt_day_time(ts_ms);
        let flags = format_flags(is_slash, is_q, has_code, has_paste, after_int, redacted);

        if opts.json {
            matched.push(json!({
                "harness": harness,
                "session_id": sid,
                "seq": seq,
                "ts_ms": ts_ms,
                "when": when,
                "project": short_proj,
                "char_len": chars,
                "line_count": lines,
                "flags": flags,
                "turns_after": turns,
                "tokens_after": toks,
                "uncached_after": uncached,
                "tool_calls_after": tools,
                "tool_errors_after": errs,
                "busts_after": busts,
                "compactions_after": comps,
                "text": if opts.no_text { Value::Null } else { text.map(Value::String).unwrap_or(Value::Null) },
            }));
        } else {
            let snippet = if opts.no_text {
                "<encrypted>".to_string()
            } else {
                snippet_one_line(text.as_deref().unwrap_or(""), 96)
            };
            table_rows.push(vec![
                when,
                harness,
                short_proj.to_string(),
                chars.to_string(),
                turns.to_string(),
                fmt_tok(uncached),
                format!("{errs}/{busts}"),
                flags,
                snippet,
            ]);
        }

        if matched.len() >= opts.limit || table_rows.len() >= opts.limit {
            break;
        }
    }

    if opts.json {
        println!("{}", serde_json::to_string_pretty(&matched).unwrap_or_default());
    } else {
        let title = match &opts.search {
            Some(q) => format!("# Prompts matching {:?} (last {}d · scanned {scanned})", q, opts.days),
            None => format!("# Prompts (last {}d · sort={})", opts.days, opts.sort),
        };
        println!("{title}\n");
        print_table(
            &["When", "Harness", "Project", "Chars", "Turns", "Burn", "Err/Bust", "Flags", "Prompt"],
            &table_rows,
        );
    }
    Ok(())
}

fn run_repeats(
    conn: &Connection,
    cutoff_ms: i64,
    h_filter: Option<&str>,
    opts: &PromptsOpts,
    key: Option<&PromptKey>,
) -> Result<(), String> {
    let sql = "
        WITH g AS (
            SELECT p.text_hash, COUNT(*) AS n, SUM(p.uncached_after) AS total_burn,
                   ROUND(AVG(p.turns_after), 1) AS avg_turns, SUM(p.tool_errors_after) AS errs,
                   MAX(p.rowid) AS sample_rowid
            FROM prompts p
            WHERE p.ts_ms >= ?1
              AND (?2 IS NULL OR p.harness = ?2)
              AND (?3 = 1 OR p.is_human = 1)
              AND p.char_len >= 8
            GROUP BY p.text_hash
            HAVING COUNT(*) >= 2
            ORDER BY n DESC, total_burn DESC
            LIMIT ?4
        )
        SELECT g.text_hash, g.n, g.total_burn, g.avg_turns, g.errs,
               p2.harness, p2.session_id, p2.seq, p2.text_enc
        FROM g
        JOIN prompts p2 ON p2.rowid = g.sample_rowid
        ORDER BY g.n DESC, g.total_burn DESC";
    let mut stmt = conn.prepare(sql).map_err(|e| e.to_string())?;
    let rows = stmt
        .query_map(params![cutoff_ms, h_filter, i64::from(opts.include_agents), opts.limit as i64], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, f64>(3)?,
                r.get::<_, i64>(4)?,
                r.get::<_, String>(5)?,
                r.get::<_, String>(6)?,
                r.get::<_, i64>(7).unwrap_or(0) as usize,
                r.get::<_, Option<Vec<u8>>>(8)?,
            ))
        })
        .map_err(|e| e.to_string())?;

    let mut json_out = Vec::new();
    let mut table_rows = Vec::new();
    for (hash, n, burn, avg_turns, errs, harness, sid, seq, enc) in rows.flatten() {
        let text = match (key, enc.as_deref()) {
            (Some(k), Some(blob)) => k.decrypt(&harness, &sid, seq, blob).ok(),
            _ => None,
        };
        if opts.json {
            json_out.push(json!({
                "text_hash": hash,
                "count": n,
                "total_burn": burn,
                "avg_turns": avg_turns,
                "tool_errors": errs,
                "text": text,
            }));
        } else {
            let snip = if opts.no_text {
                format!("<{hash}>")
            } else {
                snippet_one_line(text.as_deref().unwrap_or(""), 100)
            };
            table_rows.push(vec![
                n.to_string(),
                fmt_tok(burn),
                format!("{avg_turns:.1}"),
                errs.to_string(),
                snip,
            ]);
        }
    }

    if opts.json {
        println!("{}", serde_json::to_string_pretty(&json_out).unwrap_or_default());
    } else {
        println!("# Repeated Prompts (last {}d)\n", opts.days);
        print_table(&["Count", "Total Burn", "Avg Turns", "Tool Errs", "Prompt"], &table_rows);
    }
    Ok(())
}

// Rank across the whole session so a lookback cutoff cannot turn a later prompt into an opener.
const HUMAN_POSITIONS: &str = "WITH human_positions AS (
    SELECT rowid AS prompt_id, ROW_NUMBER() OVER (PARTITION BY session_id ORDER BY seq) - 1 AS human_seq,
           COUNT(*) OVER (PARTITION BY session_id) AS human_count
    FROM prompts WHERE is_human = 1 AND (?2 IS NULL OR harness = ?2)
)";

const PERMISSION_STALLS: &str = "
    WITH matched AS MATERIALIZED (
        SELECT p.wait_ms, (
            SELECT r.id FROM live_events r
            WHERE r.harness = p.harness AND r.session_id = p.session_id AND r.tool_name = p.tool_name
              AND r.event = 'permission-request' AND r.ts_ms = p.ts_ms - p.wait_ms
            ORDER BY r.id DESC LIMIT 1
        ) AS request_id
        FROM live_events p
        WHERE p.event = 'pre-tool-use' AND p.wait_ms IS NOT NULL AND p.ts_ms >= ?1
          AND (?2 IS NULL OR p.harness = ?2)
    )
    SELECT r.harness, COALESCE(r.tool_name, '?'), COUNT(DISTINCT r.id) AS n,
           COUNT(m.wait_ms), ROUND(AVG(m.wait_ms) / 1000.0, 1)
    FROM live_events r LEFT JOIN matched m ON m.request_id = r.id
    WHERE r.event = 'permission-request' AND r.ts_ms >= ?1 AND (?2 IS NULL OR r.harness = ?2)
    GROUP BY r.harness, r.tool_name ORDER BY n DESC, r.harness, r.tool_name";

/// One-command prompt & permission friction retrospective (`traka retro`).
pub fn run_retro(db: &Path, days: u32, harness: &str, as_json: bool, aggregates_only: bool) -> Result<(), String> {
    if !db.is_file() {
        return Err(format!("DB not found at {} — run `traka sync` first", db.display()));
    }
    let conn = Connection::open_with_flags(db, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .map_err(|e| format!("open {}: {e}", db.display()))?;
    let cutoff_ms = Timestamp::now().as_millisecond() - i64::from(days.max(1)) * 86_400_000;
    let h_filter = (harness != "all").then_some(harness);

    // 1. Harness x length matrix.
    let matrix_sql = "
        SELECT harness,
            CASE WHEN char_len < 40 THEN '1.tiny(<40)'
                 WHEN char_len < 150 THEN '2.short(40-150)'
                 WHEN char_len < 600 THEN '3.med(150-600)'
                 ELSE '4.long(600+)' END AS bucket,
            COUNT(*) AS n,
            ROUND(AVG(turns_after), 1),
            ROUND(AVG(uncached_after)),
            ROUND(100.0 * SUM(CASE WHEN tool_errors_after > 0 THEN 1 ELSE 0 END) / COUNT(*), 1),
            ROUND(100.0 * SUM(CASE WHEN busts_after > 0 THEN 1 ELSE 0 END) / COUNT(*), 1),
            ROUND(100.0 * SUM(after_interrupt) / COUNT(*), 1)
        FROM prompts
        WHERE ts_ms >= ?1 AND is_human = 1 AND (?2 IS NULL OR harness = ?2)
        GROUP BY harness, bucket
        ORDER BY harness, bucket";
    let mut matrix_rows = Vec::new();
    let mut matrix_json = Vec::new();
    let mut st = conn.prepare(matrix_sql).map_err(|e| e.to_string())?;
    for r in st
        .query_map(params![cutoff_ms, h_filter], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, f64>(3)?,
                r.get::<_, f64>(4)?,
                r.get::<_, f64>(5)?,
                r.get::<_, f64>(6)?,
                r.get::<_, f64>(7)?,
            ))
        })
        .map_err(|e| e.to_string())?
        .flatten()
    {
        matrix_json.push(json!({
            "harness": r.0, "bucket": r.1, "prompts": r.2, "avg_turns": r.3,
            "avg_burn": r.4.round() as i64, "err_pct": r.5, "bust_pct": r.6, "int_pct": r.7
        }));
        matrix_rows.push(vec![
            r.0,
            r.1,
            r.2.to_string(),
            format!("{:.1}", r.3),
            fmt_tok(r.4.round() as i64),
            format!("{:.1}%", r.5),
            format!("{:.1}%", r.6),
            format!("{:.1}%", r.7),
        ]);
    }

    // 2. Session depth cliff.
    let depth_sql = format!("{HUMAN_POSITIONS}
        SELECT
            CASE WHEN human_seq = 0 THEN '1.opener(0)'
                 WHEN human_seq <= 3 THEN '2.early(1-3)'
                 WHEN human_seq <= 10 THEN '3.mid(4-10)'
                 WHEN human_seq <= 25 THEN '4.deep(11-25)'
                 ELSE '5.marathon(26+)' END AS depth,
            COUNT(*), ROUND(AVG(char_len)), ROUND(AVG(turns_after), 1), ROUND(AVG(uncached_after)),
            ROUND(100.0 * SUM(CASE WHEN tool_errors_after > 0 THEN 1 ELSE 0 END) / COUNT(*), 1),
            ROUND(100.0 * SUM(CASE WHEN busts_after > 0 THEN 1 ELSE 0 END) / COUNT(*), 1),
            ROUND(100.0 * SUM(CASE WHEN compactions_after > 0 THEN 1 ELSE 0 END) / COUNT(*), 1)
        FROM prompts p JOIN human_positions h ON h.prompt_id = p.rowid
        WHERE ts_ms >= ?1
        GROUP BY depth ORDER BY depth");
    let mut depth_rows = Vec::new();
    let mut depth_json = Vec::new();
    let mut st = conn.prepare(&depth_sql).map_err(|e| e.to_string())?;
    for r in st
        .query_map(params![cutoff_ms, h_filter], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, f64>(2)?,
                r.get::<_, f64>(3)?,
                r.get::<_, f64>(4)?,
                r.get::<_, f64>(5)?,
                r.get::<_, f64>(6)?,
                r.get::<_, f64>(7)?,
            ))
        })
        .map_err(|e| e.to_string())?
        .flatten()
    {
        depth_json.push(json!({
            "depth": r.0, "prompts": r.1, "avg_chars": r.2.round() as i64, "avg_turns": r.3,
            "avg_burn": r.4.round() as i64, "err_pct": r.5, "bust_pct": r.6, "compact_pct": r.7
        }));
        depth_rows.push(vec![
            r.0,
            r.1.to_string(),
            format!("{:.0}", r.2),
            format!("{:.1}", r.3),
            fmt_tok(r.4.round() as i64),
            format!("{:.1}%", r.5),
            format!("{:.1}%", r.6),
            format!("{:.1}%", r.7),
        ]);
    }

    // 3. Permission request stalls from live_events.
    let mut perm_rows = Vec::new();
    let mut perm_json = Vec::new();
    let mut st = conn.prepare(PERMISSION_STALLS).map_err(|e| e.to_string())?;
    for r in st
        .query_map(params![cutoff_ms, h_filter], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, i64>(2)?, r.get::<_, i64>(3)?, r.get::<_, Option<f64>>(4)?))
        })
        .map_err(|e| e.to_string())?
        .flatten()
    {
        perm_json.push(json!({ "harness": r.0, "tool": r.1, "requests": r.2, "matched_waits": r.3, "avg_wait_s": r.4 }));
        perm_rows.push(vec![
            r.0,
            r.1,
            r.2.to_string(),
            r.3.to_string(),
            r.4.map_or("—".into(), |w| format!("{w:.1}s")),
        ]);
    }

    if aggregates_only {
        let args = params![cutoff_ms, h_filter];
        let (repeated, repeat_burn): (i64, i64) = conn.query_row("
            SELECT COALESCE(SUM(n), 0), COALESCE(SUM(burn), 0) FROM (
                SELECT COUNT(*) n, SUM(uncached_after) burn FROM prompts
                WHERE ts_ms >= ?1 AND is_human = 1 AND char_len >= 8 AND (?2 IS NULL OR harness = ?2)
                GROUP BY text_hash HAVING COUNT(*) >= 2
            )", args, |r| Ok((r.get(0)?, r.get(1)?))).map_err(|e| e.to_string())?;
        let (interrupts, interrupt_burn, wins): (i64, i64, i64) = conn.query_row(&format!("{HUMAN_POSITIONS}
            SELECT COUNT(CASE WHEN p.after_interrupt = 1 THEN 1 END),
                COALESCE(SUM(CASE WHEN p.after_interrupt = 1 THEN p.uncached_after END), 0),
                COUNT(CASE WHEN human_seq = 0 AND p.is_slash = 0 AND p.turns_after >= 5
                    AND p.tool_errors_after = 0 AND p.busts_after = 0 AND human_count <= 2 THEN 1 END)
            FROM prompts p JOIN human_positions h ON h.prompt_id = p.rowid
            WHERE p.ts_ms >= ?1"),
            args, |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).map_err(|e| e.to_string())?;
        println!("{}", json!({ "days": days, "harness_length_matrix": matrix_json, "session_depth": depth_json,
            "permission_requests": perm_json, "repeated_count": repeated, "repeated_total_burn": repeat_burn,
            "after_interrupt_count": interrupts, "after_interrupt_burn": interrupt_burn, "one_shot_win_count": wins }));
        return Ok(());
    }
    let key = keychain_read(if as_json { Duration::from_secs(1) } else { KEYCHAIN_TIMEOUT }).ok().flatten();

    // 4. Top repeated human prompts (skill / rule candidates).
    let rep_sql = "
        WITH g AS (
            SELECT text_hash, COUNT(*) AS n, SUM(uncached_after) AS total_burn,
                   ROUND(AVG(turns_after), 1) AS avg_turns, MAX(rowid) AS sample_rowid
            FROM prompts
            WHERE ts_ms >= ?1 AND is_human = 1 AND char_len >= 8 AND (?2 IS NULL OR harness = ?2)
            GROUP BY text_hash HAVING COUNT(*) >= 2
            ORDER BY n DESC, total_burn DESC LIMIT 12
        )
        SELECT g.n, g.total_burn, g.avg_turns, p2.harness, p2.session_id, p2.seq, p2.text_enc
        FROM g JOIN prompts p2 ON p2.rowid = g.sample_rowid
        ORDER BY g.n DESC, g.total_burn DESC";
    let mut rep_rows = Vec::new();
    let mut rep_json = Vec::new();
    let mut st = conn.prepare(rep_sql).map_err(|e| e.to_string())?;
    for (n, burn, avg_t, h, sid, seq, enc) in st
        .query_map(params![cutoff_ms, h_filter], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, f64>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, i64>(5)? as usize,
                r.get::<_, Option<Vec<u8>>>(6)?,
            ))
        })
        .map_err(|e| e.to_string())?
        .flatten()
    {
        let txt = match (&key, enc.as_deref()) {
            (Some(k), Some(b)) => k.decrypt(&h, &sid, seq, b).ok(),
            _ => None,
        };
        let snip = txt.as_deref().map_or("<locked>".into(), |t| snippet_one_line(t, 88));
        rep_json.push(json!({ "count": n, "total_burn": burn, "avg_turns": avg_t, "prompt": snip }));
        rep_rows.push(vec![n.to_string(), fmt_tok(burn), format!("{avg_t:.1}"), snip]);
    }

    // 5. Top after-interrupt friction prompts by burn.
    let int_sql = "
        SELECT p.harness, p.session_id, p.seq, COALESCE(s.project, ''), p.uncached_after, p.tool_errors_after, p.text_enc
        FROM prompts p LEFT JOIN sessions s ON s.id = p.session_id
        WHERE p.ts_ms >= ?1 AND p.is_human = 1 AND p.after_interrupt = 1 AND (?2 IS NULL OR p.harness = ?2)
        ORDER BY p.uncached_after DESC LIMIT 8";
    let mut int_rows = Vec::new();
    let mut int_json = Vec::new();
    let mut st = conn.prepare(int_sql).map_err(|e| e.to_string())?;
    for (h, sid, seq, proj, burn, errs, enc) in st
        .query_map(params![cutoff_ms, h_filter], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, i64>(2)? as usize,
                r.get::<_, String>(3)?,
                r.get::<_, i64>(4)?,
                r.get::<_, i64>(5)?,
                r.get::<_, Option<Vec<u8>>>(6)?,
            ))
        })
        .map_err(|e| e.to_string())?
        .flatten()
    {
        let txt = match (&key, enc.as_deref()) {
            (Some(k), Some(b)) => k.decrypt(&h, &sid, seq, b).ok(),
            _ => None,
        };
        let short_proj = proj.rsplit('/').next().unwrap_or(&proj).to_string();
        let snip = txt.as_deref().map_or("<locked>".into(), |t| snippet_one_line(t, 84));
        int_json.push(json!({ "harness": h, "project": short_proj, "burn": burn, "errors": errs, "prompt": snip }));
        int_rows.push(vec![h, short_proj, fmt_tok(burn), errs.to_string(), snip]);
    }

    // 6. Cleanest one-shot openers.
    let win_sql = format!("{HUMAN_POSITIONS}
        SELECT p.harness, p.session_id, p.seq, COALESCE(s.project, ''), p.char_len, p.turns_after, p.uncached_after, p.text_enc
        FROM prompts p JOIN human_positions h ON h.prompt_id = p.rowid LEFT JOIN sessions s ON s.id = p.session_id
        WHERE p.ts_ms >= ?1 AND human_seq = 0 AND p.is_slash = 0
          AND p.turns_after >= 5 AND p.tool_errors_after = 0 AND p.busts_after = 0
          AND human_count <= 2
        ORDER BY p.turns_after DESC LIMIT 8");
    let mut win_rows = Vec::new();
    let mut win_json = Vec::new();
    let mut st = conn.prepare(&win_sql).map_err(|e| e.to_string())?;
    for (h, sid, seq, proj, chars, turns, burn, enc) in st
        .query_map(params![cutoff_ms, h_filter], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, i64>(2)? as usize,
                r.get::<_, String>(3)?,
                r.get::<_, i64>(4)?,
                r.get::<_, i64>(5)?,
                r.get::<_, i64>(6)?,
                r.get::<_, Option<Vec<u8>>>(7)?,
            ))
        })
        .map_err(|e| e.to_string())?
        .flatten()
    {
        let txt = match (&key, enc.as_deref()) {
            (Some(k), Some(b)) => k.decrypt(&h, &sid, seq, b).ok(),
            _ => None,
        };
        let short_proj = proj.rsplit('/').next().unwrap_or(&proj).to_string();
        let snip = txt.as_deref().map_or("<locked>".into(), |t| snippet_one_line(t, 80));
        win_json.push(json!({ "harness": h, "project": short_proj, "chars": chars, "turns": turns, "burn": burn, "prompt": snip }));
        win_rows.push(vec![h, short_proj, chars.to_string(), turns.to_string(), fmt_tok(burn), snip]);
    }

    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "days": days,
                "harness": harness,
                "harness_length_matrix": matrix_json,
                "session_depth": depth_json,
                "permission_requests": perm_json,
                "repeated_prompts": rep_json,
                "after_interrupt": int_json,
                "one_shot_wins": win_json,
            }))
            .unwrap_or_default()
        );
        return Ok(());
    }

    println!("# traka retro (last {days}d{})\n", h_filter.map(|h| format!(" · {h}")).unwrap_or_default());
    println!("## 1. Harness x Prompt Length (Human Only)");
    print_table(&["Harness", "Length", "Prompts", "Avg Turns", "Avg Burn", "Err%", "Bust%", "Int%"], &matrix_rows);
    println!("\n## 2. Session Depth Cliff");
    print_table(&["Depth", "Prompts", "Avg Chars", "Avg Turns", "Avg Burn", "Err%", "Bust%", "Compact%"], &depth_rows);
    if !perm_rows.is_empty() {
        println!("\n## 3. Permission Request Stalls");
        print_table(&["Harness", "Tool", "Requests", "Matched", "Avg Wait"], &perm_rows[..perm_rows.len().min(10)]);
    }
    println!("\n## 4. Top Repeated Prompts (Skill / Rule Candidates)");
    print_table(&["Count", "Total Burn", "Avg Turns", "Prompt"], &rep_rows);
    if !int_rows.is_empty() {
        println!("\n## 5. Highest-Burn Prompts After Interrupts");
        print_table(&["Harness", "Project", "Burn", "Errs", "Prompt"], &int_rows);
    }
    if !win_rows.is_empty() {
        println!("\n## 6. Cleanest One-Shot Openers (0 Err · 0 Bust)");
        print_table(&["Harness", "Project", "Chars", "Turns", "Burn", "Prompt"], &win_rows);
    }
    Ok(())
}

fn fmt_day_time(ts_ms: i64) -> String {
    Timestamp::from_millisecond(ts_ms)
        .map(|t| t.strftime("%m-%d %H:%M").to_string())
        .unwrap_or_else(|_| "?".into())
}

fn format_flags(slash: bool, q: bool, code: bool, paste: bool, int: bool, red: bool) -> String {
    let mut f = String::new();
    if slash { f.push('/'); }
    if q { f.push('?'); }
    if code { f.push('C'); }
    if paste { f.push('P'); }
    if int { f.push('!'); }
    if red { f.push('*'); }
    if f.is_empty() { "—".into() } else { f }
}

fn snippet_one_line(s: &str, max_chars: usize) -> String {
    let flat: String = s.split_whitespace().collect::<Vec<_>>().join(" ");
    let count = flat.chars().count();
    if count <= max_chars {
        flat
    } else {
        let mut out: String = flat.chars().take(max_chars.saturating_sub(1)).collect();
        out.push('…');
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_keychain_service_is_dev_traka() {
        assert_eq!(KEYCHAIN_SERVICE, "dev.traka");
    }

    #[test]
    fn validates_keychain_service_and_rejects_interactive_injection() {
        for valid in [
            KEYCHAIN_SERVICE,
            "com.traka.prompts",
            "dev.traka:test_1/v2-local",
            "traka01",
        ] {
            assert_eq!(validate_keychain_service(valid).unwrap(), valid);
        }

        let overlong = "a".repeat(256);
        let bad_inputs = [
            "",
            "   ",
            "dev traka",
            "dev.traka ",
            " dev.traka",
            "dev.traka\ndelete-keychain login.keychain",
            "dev.traka\radd-generic-password -s evil -a a -w 00",
            "dev.traka\tfoo",
            "dev'traka",
            "dev\"traka",
            "dev\\traka",
            "dev\0traka",
            "dev\x1btraka",
            "dev\x7ftraka",
            "-s",
            "--help",
            "dev.traka;id",
            "dev.traka$HOME",
            "dev.traka🔒",
            overlong.as_str(),
        ];
        for bad in bad_inputs {
            assert!(validate_keychain_service(bad).is_err(), "accepted {bad:?}");
            assert!(
                store_service(bad, &[0x24; 32], Duration::from_millis(50)).is_err(),
                "store_service accepted {bad:?}"
            );
            assert!(
                read_service(bad, Duration::from_millis(50)).is_err(),
                "read_service accepted {bad:?}"
            );
        }
    }

    #[test]
    fn subprocess_timeout_kills_and_reaps_child_and_drains_large_pipes() {
        let dir = std::env::temp_dir().join(format!("traka-kc-timeout-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let pid_file = dir.join("child.pid");

        let mut sleep_cmd = Command::new("/bin/sh");
        sleep_cmd
            .args(["-c", "echo $$ > \"$1\" && exec /bin/sleep 30", "sh"])
            .arg(&pid_file);
        let started = Instant::now();
        let err = run_with_timeout(sleep_cmd, None, Duration::from_millis(180), "Keychain sleep")
            .err()
            .expect("sleeping child must time out");
        assert!(err.contains("timed out"), "unexpected error: {err}");
        assert!(started.elapsed() < Duration::from_secs(3), "timeout hung: {:?}", started.elapsed());

        let pid = std::fs::read_to_string(&pid_file).unwrap_or_default();
        let pid = pid.trim();
        assert!(!pid.is_empty(), "child PID was not recorded before timeout");
        let probe = Command::new("/bin/kill")
            .args(["-0", pid])
            .stderr(Stdio::null())
            .status()
            .unwrap();
        assert!(!probe.success(), "timed-out child PID {pid} is still alive or unreaped zombie");
        let _ = std::fs::remove_dir_all(&dir);

        // Concurrent pipe draining must not deadlock past the 64 KiB macOS pipe buffer.
        let payload = vec![b'k'; 256 * 1024];
        let mut cat_cmd = Command::new("/bin/cat");
        cat_cmd.args(["-"]);
        let out = run_with_timeout(
            cat_cmd,
            Some(Zeroizing::new(payload.clone())),
            Duration::from_secs(3),
            "pipe drain",
        )
        .unwrap();
        assert!(out.status.success());
        assert_eq!(*out.stdout, payload);
    }

    #[test]
    fn permission_stalls_count_requests_once_and_average_only_matched_waits() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("CREATE TABLE live_events (id INTEGER PRIMARY KEY, harness, session_id, tool_name, event, ts_ms INTEGER, wait_ms INTEGER);
            INSERT INTO live_events VALUES
            (1,'codex','s','exec','permission-request',1000,NULL),
            (2,'codex','s','exec','permission-request',1000,NULL),
            (3,'codex','s','exec','pre-tool-use',3500,2500),
            (4,'codex','s','exec','permission-request',4000,NULL),
            (5,'codex','s','exec','pre-tool-use',4000,0),
            (6,'codex','s','exec','pre-tool-use',5000,NULL),
            (7,'codex','s','exec','permission-request',900,NULL),
            (8,'codex','s','exec','pre-tool-use',1100,200),
            (9,'claude','s','exec','permission-request',1000,NULL),
            (10,'codex','x','exec','pre-tool-use',2500,1500);").unwrap();
        let stats: (i64, i64, f64) = conn.query_row(PERMISSION_STALLS, params![1000, "codex"], |r| {
            Ok((r.get(2)?, r.get(3)?, r.get(4)?))
        }).unwrap();
        assert_eq!(stats, (3, 2, 1.3));
    }

    #[test]
    fn encrypt_decrypt_roundtrip_and_aad_binding() {
        let key = PromptKey::from_bytes([0x42; 32]);
        let ct1 = key.encrypt("claude", "claude:s1", 0, "hello secret prompt").unwrap();
        let ct2 = key.encrypt("claude", "claude:s1", 0, "hello secret prompt").unwrap();
        assert_ne!(ct1, ct2, "fresh random nonce per encryption");
        assert!(!ct1.windows(5).any(|w| w == b"hello"), "plaintext must not appear in ciphertext");
        assert_eq!(key.decrypt("claude", "claude:s1", 0, &ct1).unwrap(), "hello secret prompt");
        // Tampered AAD or wrong key must fail authentication.
        assert!(key.decrypt("claude", "claude:s1", 1, &ct1).is_err());
        assert!(key.decrypt("codex", "claude:s1", 0, &ct1).is_err());
        assert!(PromptKey::from_bytes([0x99; 32]).decrypt("claude", "claude:s1", 0, &ct1).is_err());
    }

    #[test]
    fn scrubs_secrets_before_storage() {
        let sample = "use sk-ant-api03-abcdefghijklmnopqrstuvwx and Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghij1234567890\n\
                      DATABASE_URL=postgres://admin:supersecret@db.internal:5432/app\n\
                      OPENAI_API_KEY=my_very_secret_value_12345\n\
                      -----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----";
        let (clean, red) = scrub_secrets(sample);
        assert!(red);
        assert!(!clean.contains("sk-ant-api03"));
        assert!(!clean.contains("eyJhbGci"));
        assert!(!clean.contains("supersecret"));
        assert!(!clean.contains("my_very_secret_value_12345"));
        assert!(!clean.contains("MIIEowIBAAKCAQEA"));
        assert!(clean.contains("[REDACTED]"));
        assert!(clean.contains("[REDACTED_KEY]"));

        // Multi-byte UTF-8 near 6/7-byte slice offsets must never panic.
        let (utf8_out, utf8_red) = scrub_secrets("123456—≈≤ test 🚀 bearer short");
        assert!(!utf8_red);
        assert_eq!(utf8_out, "123456—≈≤ test 🚀 bearer short");
    }

    #[test]
    fn scrubs_every_secret_pair_and_whole_quoted_values() {
        let sample = "export DEBUG=1 OPENAI_API_KEY=fakeval_aaaa1111bbbb\n\
                      {\"env\":\"prod\",\"api_key\":\"fakeval_cccc2222dddd\"}\n\
                      DB_PASSWORD=\"fakepw_3333!@#tailpart\" # local";
        let (clean, red) = scrub_secrets(sample);
        assert!(red);
        for leak in ["fakeval_aaaa1111bbbb", "fakeval_cccc2222dddd", "fakepw_3333", "tailpart"] {
            assert!(!clean.contains(leak), "{leak} leaked: {clean}");
        }
        assert!(clean.contains("DEBUG=1") && clean.contains("\"env\":\"prod\"") && clean.ends_with("\" # local"));
    }

    #[test]
    fn scrubs_short_values_and_more_token_prefixes() {
        // Fake tokens built here; none is a real credential.
        let body = "a1B2c3D4e5".repeat(6);
        let tokens = [
            format!("sk_live_{}", &body[..24]),
            format!("rk_live_{}", &body[..24]),
            format!("whsec_{}", &body[..32]),
            format!("npm_{}", &body[..36]),
            format!("hf_{}", &body[..34]),
            format!("glpat-{}", &body[..20]),
            format!("xai-{}", &body[..48]),
            format!("gsk_{}", &body[..52]),
            format!("SG.{}.{}", &body[..22], &body[..43]),
            format!("ASIA{}", "Q7".repeat(8)),
        ];
        for tok in &tokens {
            let (clean, red) = scrub_secrets(&format!("token {tok}. done"));
            assert!(red && !clean.contains(tok.as_str()), "{tok} leaked: {clean}");
        }
        let auth = format!("Authorization: Token {}", &body[..20]);
        assert!(!scrub_secrets(&auth).0.contains(&body[..20]), "Token auth header leaked");
        for short in ["DB_PASSWORD=hunter22", "api_key: \"Zx9!kq\"", "GH_TOKEN=Ab3dEf9h"] {
            let (clean, red) = scrub_secrets(short);
            assert!(red && clean.contains("[REDACTED]"), "short secret leaked: {clean}");
        }

        // Ordinary words, identifiers and git hashes stay as written.
        for keep in [
            "primary_key: created_at",
            "sort_key: user_id and MAX_TOKENS=4096",
            "commit 1b8bb1b9794f9f35a56a77f7d179b2accb268bd6 fixed it",
            "run npm_package_version and hf_hub_download_with_retries_here",
            "the token expiration_handling_logic_is_wrong here",
            "ASIAPACIFICREGIONSXY and sk_live_mode_enabled_for_users",
            "password: required",
        ] {
            assert_eq!(scrub_secrets(keep), (keep.to_string(), false), "over-redacted");
        }
    }

    #[test]
    fn keeps_ordinary_short_values_under_non_secret_key_and_token_names() {
        // The Dec 19 branch review's strings: dates, limits, cursors, ids and public keys are not secrets.
        let order_id = format!("Order ID {}2026Q4REPORTXYZW", "ASIA");
        let public_key = format!("PUBLIC_KEY=ssh-ed25519 {} user@host", "AAAAC3Nz".repeat(3));
        for keep in [
            "partition_key=2024-12-19 and sort_key=2024-12-20",
            "set max_token=128000",
            "cache_key: build-42",
            "foreign_key: users.id2",
            "translation_key: home.title2",
            "The idempotency_key=req-123456",
            "next_token: 1734567890",
            "next_page_token=abc123def",
            public_key.as_str(),
            "STRIPE_PRICE_KEY: price_1Abc",
            order_id.as_str(),
            "key_id: k-2024-01",
            "Tests pass: 120/124",
            "primary key: id_2024",
            "key: v1.2.3",
            "\"hotkey\": \"cmd+shift+4\"",
            "MAX_TOKENS=4096",
        ] {
            assert_eq!(scrub_secrets(keep), (keep.to_string(), false), "over-redacted");
        }
        for keep in [
            "next_token: 17345678901234567",
            "page_token=eyJvZmZzZXQiOjEwMH0",
            "continuation_token: c0ffee-cursor-0042",
            "\"nextPageToken\": \"CAoQAA-page2xyz\"",
            "max_tokens=128000 total_tokens: 4821 input_tokens: 1200 output_tokens: 3621",
            "token_count: 9000 and tokens: 12345",
            "token: 1734567890123",
            "\"password\": true",
            "NEXT_PAGE_TOKEN=abc123def456ghi",
            "Set-Cookie: header handling",
        ] {
            assert_eq!(scrub_secrets(keep), (keep.to_string(), false), "over-redacted");
        }
        // Short values under keys that do name a secret are still redacted.
        for short in [
            "DB_PASSWORD=hunter22", "api_key: \"Zx9!kq\"", "GH_TOKEN=Ab3dEf9h", "client_secret=s3cr3t!",
            "AUTH_TOKEN=tok-1234", "db_passwd: pa55word", "PRIVATE_KEY=k3y-9999", "aws_credentials=Abc123xyz",
            "SMTP_PASSWORD=\"a b c 1\"", "npm_token: n9m-1234",
        ] {
            let (clean, red) = scrub_secrets(short);
            assert!(red && clean.contains("[REDACTED]"), "short secret leaked: {clean}");
        }
        // AWS key ids use base32 after the prefix (A-Z, 2-7); this is AWS's documented example id.
        assert!(scrub_secrets(&format!("key {}IOSFODNN7EXAMPLE here", "AKIA")).1, "AWS key id leaked");
    }

    #[test]
    fn scrubs_bare_dashed_header_and_env_secret_names() {
        // (input, text that must not survive). Each leaked before Dec 19 round 3; `api_key`, `apikey`,
        // `*_SECRET`, `*_PASSWORD` and `*_API_KEY` were already caught and stay covered above.
        for (input, leak) in [
            ("password: hunter2xyz99", "hunter2xyz99"),
            ("{\"password\": \"hunter2xyz99\"}", "hunter2xyz99"),
            ("passwd=s3cret!", "s3cret!"),
            ("secret: Zq8vLm2pTx", "Zq8vLm2pTx"),
            ("token=a1b2c3d4e5", "a1b2c3d4e5"),
            ("x-api-key: ab12cd34", "ab12cd34"),
            ("-H 'api-key: ab12cd34ef'", "ab12cd34ef"),
            ("authorization: ab12cd34ef", "ab12cd34ef"),
            ("Authorization: Basic dXNlcjpwYTE=", "dXNlcjpwYTE="),
            ("Proxy-Authorization: Basic dXNlcjpwYTE=", "dXNlcjpwYTE="),
            ("cookie: session=ab12cd", "ab12cd"),
            ("Set-Cookie: sid=a1b2c3; Path=/", "a1b2c3"),
            ("PGPASSWORD=hunter22 psql -h db", "hunter22"),
            ("MYSQL_PWD=hunter22 mysql", "hunter22"),
            ("SESSION_TOKEN=a1b2c3d4e5", "a1b2c3d4e5"),
            ("BOT_TOKEN=a1b2c3d4e5", "a1b2c3d4e5"),
            ("curl -u admin:hunter22 https://x.test", "hunter22"),
            ("curl --user admin:hunter22 https://x.test", "hunter22"),
            ("curl --user=admin:hunter22 https://x.test", "hunter22"),
            ("curl -s -u \"admin:p@ss w0rd\" https://x.test", "p@ss w0rd"),
        ] {
            let (clean, red) = scrub_secrets(input);
            assert!(red && !clean.contains(leak), "{input:?} leaked: {clean}");
        }
    }

    #[test]
    fn keeps_code_under_bare_secret_names() {
        // Dec 20 branch review finding 2: ordinary code that the bare names redacted for good.
        for keep in [
            "  password: z.string().min(8),",
            "  token: Option<String>,",
            "  pub password: Option<SecretString>,",
            "  token: Record<string, string>;",
            "  token: process.env.GITHUB_TOKEN,",
            "  token: ctx.session.user.accessToken,",
            "  password: req.body.password,",
            "  password: String!",
            "  token: String!",
            "  secret: Annotated[str, Field(min_length=8)]",
            "Set-Cookie: SameSite=None; Secure",
            "  'Authorization': getAuthorizationHeader(user),",
            "  password: hashedPassword,",
            "  secret: config.jwtSecret,",
            "  token: crypto.randomUUID(),",
            "password: !vault |",
            "  cookie: cookieHeaderFromJar,",
            "  token: jwt.sign(payload, SECRET),",
            // Seen in real traces during the Dec 20 replay.
            "    secret: RULES.shows.private.cost }",
            "    token = secrets.token_hex(8)",
            "const secret = randomBytes(32);",
            "  const token = createToken(32);",
            "Filter({ doc: doc!, page: page!, token: token! });",
            "  token: GITHUB_TOKEN",
            "    token = get_secret([\"GH_APP_TOKEN\"], cache)",
            "    const token=parts[1];",
            "dict(secret=argv[1], other=1)",
            // Review 10 replay: borrows, nested calls and escaped quotes are code too.
            "        token: Option<&HeaderValue>) -> Result<()> {",
            "        token: parse_bearer(&header[0])?,",
            "        token = first_value((\"OPENAI_API_KEY\",), env)",
            "        token = query.get(\\\"token\\\") or None",
            "  const token = createToken().trim();",
        ] {
            assert_eq!(scrub_secrets(keep), (keep.to_string(), false), "over-redacted");
        }
        // Quoted, env-style, suffixed, digit-bearing or symbol-bearing values stay redacted.
        for (input, leak) in [
            ("password: 'hashedPassword'", "hashedPassword"),
            ("token: \"process.env.TOKEN\"", "process.env.TOKEN"),
            ("PASSWORD=hashedPassword", "hashedPassword"),
            ("TOKEN=config.jwtSecretValue", "config.jwtSecretValue"),
            ("db_password: hashedPassword", "hashedPassword"),
            ("password: hunter22", "hunter22"),
            ("password: hunter22!", "hunter22!"),
            ("secret: a1.b2.c3d4e5", "a1.b2.c3d4e5"),
            ("password: P@ss(w0rd", "P@ss(w0rd"),
            ("authorization: abcdefghijklmnop", "abcdefghijklmnop"),
            // Branch review 4 T1: human passwords that read as code on fa3e402.
            ("password: Welcome!", "Welcome"),
            ("password: Summer!", "Summer"),
            ("password: MySecret!", "MySecret"),
            ("password: !Welcome", "Welcome"),
            ("password: Secret(99)", "Secret(99"),
            ("password: hunter[22]", "hunter[22"),
            ("password: Summer<2024>", "Summer<2024"),
            ("password: Pass(w0rd!", "Pass(w0rd"),
            ("secret: abc[123]xyz", "abc[123]xyz"),
            ("token: Abc(DefGhiJkl123456", "DefGhiJkl123456"),
            ("token: Key<A1B2C3D4E5F6G7H8>", "A1B2C3D4E5F6G7H8"),
            // Random letters with no digit by chance, and a single long word.
            ("token: xKqPzRtLmNvBwYcD", "xKqPzRtLmNvBwYcD"),
            ("secret: QWERTYUIOPASDFGH", "QWERTYUIOPASDFGH"),
            ("cookie: abcDEF.ghiJKL.mnoPQR", "abcDEF"),
            ("password: correcthorsebattery", "correcthorsebattery"),
            ("token: aBcDeFgHiJkLmNoP,", "aBcDeFgHiJkLmNoP"),
            ("password: welcome!", "welcome"),
            ("token: GITHUBTOKENVALUEX", "GITHUBTOKENVALUEX"),
            ("token: Abc(12345678abcdef", "12345678abcdef"),
            // Review 10: an empty call followed by more password, and a borrow before digits.
            ("password: Abc()Def123", "Def123"),
            ("password: Secret(&99)", "Secret(&99"),
            ("token: Pass((2024)", "Pass((2024"),
        ] {
            let (clean, red) = scrub_secrets(input);
            assert!(red && !clean.contains(leak), "{input:?} leaked: {clean}");
        }
    }

    #[test]
    fn scrubs_curl_continuations_cookie_lists_and_any_auth_scheme() {
        for (input, leak) in [
            ("curl -X POST https://x.test \\\n  -u admin:hunter22 \\\n  -d '{}'", "hunter22"),
            ("curl -X POST https://x.test \\\n  -H 'a: b' \\\n  --user admin:hunter22", "hunter22"),
            ("curl -uadmin:hunter22 https://x.test", "hunter22"),
            ("Cookie: theme=dark; session_id=a8f9e2b1c4d7e6f5a3b2", "a8f9e2b1c4d7e6f5a3b2"),
            ("curl -H \"Cookie: a=b; sid=Xy7k2q9\" https://x.test", "Xy7k2q9"),
            (concat!("Authorization: Bot ", "MTk4NjIyNDgzNDcxOTI1MjQ4", ".Cl2FMQ.", "ZnCjm1XVW7vRze4b7Cq4se7kKWs"), "MTk4NjIyNDgzNDcxOTI1MjQ4"),
            ("Authorization: ApiKey a1b2c3d4e5f6a7b8", "a1b2c3d4e5f6a7b8"),
            ("Authorization: SSWS 00QCjAl4MlV-WPXM-ABCDEFGHIJKLMNOP", "00QCjAl4MlV"),
        ] {
            let (clean, red) = scrub_secrets(input);
            assert!(red && !clean.contains(leak), "{input:?} leaked: {clean}");
        }
        assert_eq!(
            scrub_secrets("curl -X POST https://x.test \\\n  -d '{}'\ndocker run -u 1000:1000 image\nsort -u a:b"),
            ("curl -X POST https://x.test \\\n  -d '{}'\ndocker run -u 1000:1000 image\nsort -u a:b".to_string(), false)
        );
        assert_eq!(scrub_secrets("Cookie: a=b; c=d").0, "Cookie: [REDACTED]");
        assert_eq!(scrub_secrets("Authorization: Bot abcdefghij123456").0, "Authorization: Bot [REDACTED]");
        for keep in ["authorization: required", "Authorization: the user must log in", "  headers: { authorization: authHeader },"] {
            assert_eq!(scrub_secrets(keep), (keep.to_string(), false), "over-redacted");
        }
    }

    #[test]
    fn scrubs_cli_password_flags_vendor_prefixes_and_yaml_tags() {
        // Fake values built here; none is a real credential.
        let hex = "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d0e1f2";
        let alnum = "Qk3Lm9Zt2Xv7Bn4Rw8Hy5Pc1Jd6Fg0Sa3Ue9Ti2Ok7Wl4";
        let vendor = [
            format!("shpat_{}", &hex[..32]),
            format!("lin_api_{}", &alnum[..40]),
            format!("secret_{}", &alnum[..43]),
            format!("ntn_{}", &alnum[..44]),
            format!("figd_{}-{}", &alnum[..20], &alnum[20..40]),
            format!("pypi-AgEIcHlwaS5vcmc{}", alnum.repeat(2)),
            format!("sbp_{}", &hex[..40]),
            format!("dop_v1_{}", &hex[..64]),
            format!("PMAK-{}-{}", &hex[..24], &hex[..34]),
            format!("ATATT3xFfGF0{}", alnum.repeat(3)),
            format!("r8_{}", &alnum[..37]),
            format!("key-{}", &hex[..32]),
            format!("https://hooks.slack.com/services/T0A1B2C3D/B4E5F6G7H/{}", &alnum[..24]),
        ];
        for tok in &vendor {
            let (clean, red) = scrub_secrets(&format!("here is my key {tok} please use it"));
            assert!(red && !clean.contains(&tok[tok.len() - 20..]), "{tok} leaked: {clean}");
        }
        // Flags with a space instead of `=`, mysql-style `-pSECRET`, `-p SECRET` after sshpass / docker login.
        for (input, leak) in [
            ("run it with --password hunter22 now", "hunter22"),
            ("deploy --password 'p@ss w0rd' --yes", "p@ss w0rd"),
            ("deploy --password \"correcthorsebattery\"", "correcthorsebattery"),
            ("tool --token a1b2c3d4e5f6g7h8", "a1b2c3d4e5f6g7h8"),
            ("tool --api-key abcdef123456 --verbose", "abcdef123456"),
            ("tool --client-secret Zx9kQ2mL7vB", "Zx9kQ2mL7vB"),
            ("tool --token=hunter22", "hunter22"),
            ("tool --with-token=\"S3cr3t!x\"", "S3cr3t!x"),
            ("gh auth login --with-token ghx9Kq2Lm7Zt3Xv8Bn4Rw5Hy6Pc1Jd0Fg", "ghx9Kq2Lm7Zt3Xv8Bn4Rw5Hy6Pc1Jd0Fg"),
            ("mysql -u root -pHunter22 app", "Hunter22"),
            ("mysqldump -uroot -p'p@ss w0rd' db > dump.sql", "p@ss w0rd"),
            ("docker exec db mysql -uroot -psecret1", "secret1"),
            ("sshpass -p 'S3cr3t!' ssh root@host", "S3cr3t!"),
            ("sshpass -p hunter ssh root@host", "hunter"),
            ("key-eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
             "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"),
            ("docker login -u deploy -p hunter22 registry.example.com", "hunter22"),
            // YAML core tag and anchor in front of the value.
            ("password: !!str hunter22", "hunter22"),
            ("password: &pw hunter22", "hunter22"),
            ("db_password: &pw !!str S3cr3t!x", "S3cr3t!x"),
            // A password that itself looks like an anchor or tag stays covered.
            ("password: &Xy7kL9pQ2mZ4 for prod", "Xy7kL9pQ2mZ4"),
            ("DB_PASSWORD=&Xy7kL9pQ2mZ4 ./run.sh", "Xy7kL9pQ2mZ4"),
            ("password: !!Secretpassword (rotated)", "Secretpassword"),
        ] {
            let (clean, red) = scrub_secrets(input);
            assert!(red && !clean.contains(leak), "{input:?} leaked: {clean}");
        }
        // Ordinary text and commands stay as written.
        for keep in [
            "mkdir -p /tmp/a/b",
            "ssh -p 2222 host",
            "docker run -p 8080:80 nginx",
            "docker run -p8080:80 mysql:8",
            "docker run -p3306:3306 mysql",
            "mysql -u root -p mydb",
            "mysql -h db -P 3306 -u root",
            "docker login --password-stdin registry.example.com",
            "gh auth login --with-token < token.txt",
            "tool --token $GH_TOKEN --password \"$DB_PASS\"",
            "tool --password <your-password> --token ${{ secrets.TOKEN }}",
            "pass it with the --password flag or --token explicitly",
            "docker build --secret id=npm,src=.npmrc .",
            "tool --token-file /run/secrets/token --password-file /run/secrets/pw",
            "tool --password",
            "tool --token 12345",
            "sshpass -f /run/secrets/pw ssh host",
            "sshpass -f /run/secrets/pw ssh -p 2222 host",
            "docker login reg && docker run -p 8080:80 nginx",
            "the key-value store and api-key-rotation-policy-for-production-2024",
            "secret_rotation_policy_enabled_for_production_2024_and_more",
            "see pypi-mirror and r8_ratio and sbp_value and key-management-service",
            "password: !vault |",
            "password: &pw",
            "password: !!str",
            "db_password: !Ref DbPassword",
            "token: !secret db_token_name",
            "password: !GetAtt Secret.Password",
            "name: &base web\nreplicas: 3",
        ] {
            assert_eq!(scrub_secrets(keep), (keep.to_string(), false), "over-redacted");
        }
    }

    #[test]
    fn curl_user_hides_the_rest_of_a_password_after_a_token() {
        // Fake values built here; none is a real credential.
        let sid = format!("SK{}", "0f1e2d3c".repeat(4));
        let akid = format!("AKIA{}", "Q7X9Z1B8".repeat(2));
        for (input, leak) in [
            (format!("curl -u user:{sid}&Hunter2 https://x"), "Hunter2"),
            (format!("curl --user \"user:{akid}:tail99x\" https://x"), "tail99x"),
        ] {
            let (clean, red) = scrub_secrets(&input);
            assert!(red && !clean.contains(leak), "{input:?} leaked: {clean}");
        }
        assert_eq!(scrub_secrets(&format!("curl -u {sid}:Zx9kQ2mL7vB https://x")).0, "curl -u [REDACTED]:[REDACTED] https://x");
    }

    #[test]
    fn curl_user_checks_every_flag_on_a_line() {
        // Fake value built here; not a real credential.
        let pat = format!("ghp_{}", "Ab3".repeat(12));
        for input in [
            format!("curl -u admin:hunter22 https://a && curl --user \"bot:{pat}\" https://b"),
            format!("curl -u admin:hunter22 https://a && curl --user=bot:{pat}&x https://b"),
            "curl -u admin:hunter22 https://a && curl --user bot:pw2xyz https://b".to_string(),
        ] {
            let (clean, red) = scrub_secrets(&input);
            assert!(red && !clean.contains("hunter22"), "{input:?} leaked: {clean}");
        }
        assert_eq!(scrub_secrets("curl -u a:b1 -u c:d2 --user e:f3").0, "curl -u a:[REDACTED] -u c:[REDACTED] --user e:[REDACTED]");
    }

    #[test]
    fn cleans_injected_tags_and_preserves_slash_commands() {
        assert_eq!(clean_prompt("<system-reminder>hi</system-reminder> fix tests"), "fix tests");
        assert_eq!(clean_prompt("<command-name>/mentor</command-name><command-args>30d</command-args>"), "/mentor 30d");
        assert_eq!(clean_prompt("## My request for Codex: speed up build"), "speed up build");
        assert!(!is_real_prompt("[Request interrupted by user]"));
        assert!(!is_real_prompt("This session is being continued from a previous conversation that ran out of context."));
        assert!(!is_real_prompt("You did not call any tools. You should continue calling tools until done."));
        assert!(!is_real_prompt("Base directory for this skill: /Users/alice/.claude/skills/foo"));
        assert!(is_real_prompt("/mentor 30d"));
        assert!(is_agent_spawned("You are worker 1. Fix X"));
        assert!(!is_agent_spawned("fix the login bug?"));
    }

    #[test]
    fn jwt_scan_is_linear_and_keeps_its_shape_rules() {
        let seg = "a".repeat(12);
        let jwt = format!("eyJ{seg}.{seg}.{seg}");
        assert_eq!(scrub_secrets(&format!("x {jwt} y")).0, "x [REDACTED] y");
        // Too few or too many dots, or a segment under 10 bytes, is not a JWT.
        for not in [format!("eyJ{seg}.{seg}{seg}"), format!("{jwt}.{seg}"), format!("eyJ{seg}.short.{seg}")] {
            assert_eq!(scrub_secrets(&not).0, not);
        }
        // A JWT that ends a sentence keeps its full stop and is still redacted.
        for (text, want) in [(format!("token {jwt}."), "token [REDACTED]."), (format!("use {jwt}..."), "use [REDACTED]..."), (format!("url?t={jwt}.\n"), "url?t=[REDACTED].\n")] {
            assert_eq!(scrub_secrets(&text).0, want);
        }
        // A long run of `eyJ-` has no JWT in it and used to be rescanned from every `eyJ`.
        for unit in ["eyJ-", "eyJ.", "eyJ.eyJ-"] {
            let big = unit.repeat(100_000 / unit.len());
            let start = std::time::Instant::now();
            let (out, red) = scrub_secrets(&big);
            let took = start.elapsed();
            assert!(!red && out == big, "{unit:?} changed");
            let limit = if cfg!(debug_assertions) { 1000 } else { 100 };
            assert!(took.as_millis() < limit, "{unit:?} took {took:?}");
        }
    }

    #[test]
    fn scrubs_pass_and_pwd_keys_but_not_code_or_prose() {
        for (input, leak) in [
            ("pass: hunter22", "hunter22"),
            ("  pass: S3cr3t!", "S3cr3t!"),
            ("{\"user\": \"a\", \"pass\": \"Zx9kQ2mL7vB\"}", "Zx9kQ2mL7vB"),
            ("pwd=hunter22", "hunter22"),
            ("Server=db;Uid=app;Pwd=S3cr3t!x;", "S3cr3t!x"),
            ("https://x.zoom.us/j/123?pwd=kq9XHxMKWCW1t2ZY", "kq9XHxMKWCW1t2ZY"),
        ] {
            let (clean, red) = scrub_secrets(input);
            assert!(red && !clean.contains(leak), "{input:?} leaked: {clean}");
        }
        for keep in [
            "  pass: Schema.Boolean,",
            "  pass: *GraphicsAPI.RenderPass,",
            "  \"pass\": (\"game-passes/v1/{u}\", \"x\"),",
            "  pass: checks.every((check) => check.pass),",
            "Tier-2 MCP pass: MCPServers.org confirmed",
            "fight test: pass",
            "const pass = current?.storage === storage;",
            "let mut pwd = ffi::GhosttyString::default();",
            "PWD=/home/dee/app2 npm test",
            "echo he${PWD:-000}xx",
            "overlay=0:0:eof_action=pass:enable='lt(t,2)'",
            "pass: 3",
            "pwd: hunter22 is the default in the docs",
            "PASS: 268/302",
            "pass: 2026-11-09",
            "pass: v8.11.4",
            "PASS: test_case_70",
            "Pass: index9 looks fine",
            "pwd=bloom7/item",
            "{\"name\":\"a\",\"pass\":true,\"ms\":1}",
            "return {pass:a.length===3,count:2}",
            "  pass: !failed.length,",
            "fn f(&self, pass: &RenderPass) {",
            "{ok ? 'PASS' : data.grade?.buildSuccess === false ? 'FAIL' : '-'}",
        ] {
            assert_eq!(scrub_secrets(keep), (keep.to_string(), false), "over-redacted");
        }
        for unit in ["pass:", ", pass: a1", "?pwd=", " ;pwd=x1", "{pass:", "{pwd=", ";pwd=$", "{\"pass\":{", ",pass:function(){}"] {
            let big = unit.repeat(100_000 / unit.len());
            let start = std::time::Instant::now();
            scrub_secrets(&big);
            let limit = if cfg!(debug_assertions) { 1000 } else { 100 };
            assert!(start.elapsed().as_millis() < limit, "{unit:?} took {:?}", start.elapsed());
        }
    }

    #[test]
    fn scrubs_short_values_under_api_token() {
        for (input, leak) in [("api_token: hunter22", "hunter22"), ("\"api_token\": \"Zx9kQ2mL7vB\"", "Zx9kQ2mL7vB"), ("api_token: &pw S3cr3t!x", "S3cr3t!x")] {
            let (clean, red) = scrub_secrets(input);
            assert!(red && !clean.contains(leak), "{input:?} leaked: {clean}");
        }
        for keep in ["api_token: 123456", "api_token: required", "api_token: true", "api_token: ${API_TOKEN}"] {
            assert_eq!(scrub_secrets(keep), (keep.to_string(), false), "over-redacted");
        }
    }

    #[test]
    fn a_value_hidden_whole_does_not_hide_the_next_keys_value() {
        // Fake values built here; none is a real credential.
        let sid = format!("SK{}", "0f1e2d3c".repeat(4));
        for (input, leak) in [
            (format!("{{token:{sid}.y,password: hunter22}}"), "hunter22"),
            (format!("token={sid}.x\"Authorization: Bearer Zx9kQ2mL7vB"), "Zx9kQ2mL7vB"),
            (format!("api_key=abc.{sid}.x;password: \"two words9\""), "words9"),
            ("token=plain.value99,password: hunter22".to_string(), "hunter22"),
        ] {
            let (clean, red) = scrub_secrets(&input);
            assert!(red && !clean.contains(leak), "{input:?} leaked: {clean}");
        }
        for unit in ["password=", "password=x1,password: ", "token=a:"] {
            let big = unit.repeat(100_000 / unit.len());
            let start = std::time::Instant::now();
            scrub_secrets(&big);
            let limit = if cfg!(debug_assertions) { 1000 } else { 100 };
            assert!(start.elapsed().as_millis() < limit, "{unit:?} took {:?}", start.elapsed());
        }
    }

    #[test]
    fn scrubs_values_after_a_tab_separated_yaml_tag() {
        for (input, leak) in [("password: &pw\thunter22", "hunter22"), ("db_password:\t&pw\tS3cr3t!x", "S3cr3t!x"), ("password: !!str\thunter22", "hunter22")] {
            let (clean, red) = scrub_secrets(input);
            assert!(red && !clean.contains(leak), "{input:?} leaked: {clean}");
        }
        for keep in ["password: &pw", "name: &base\tweb", "password: !vault\t|"] {
            assert_eq!(scrub_secrets(keep), (keep.to_string(), false), "over-redacted");
        }
        for big in [format!("password: {}x", "&a\t".repeat(25_000)), "password:\t&a\t".repeat(8_000)] {
            let start = std::time::Instant::now();
            scrub_secrets(&big);
            let limit = if cfg!(debug_assertions) { 1000 } else { 100 };
            assert!(start.elapsed().as_millis() < limit, "tag chain took {:?}", start.elapsed());
        }
    }

    #[test]
    fn scrubs_quoted_flag_values_with_spaces_after_equals() {
        for (input, leak) in [
            ("tool --token=\"p@ss w0rd\"", "w0rd"),
            ("tool --with-token=\"p@ss w0rd\" --yes", "w0rd"),
            ("tool --password='correct horse battery' -v", "horse battery"),
        ] {
            let (clean, red) = scrub_secrets(input);
            assert!(red && !clean.contains(leak), "{input:?} leaked: {clean}");
        }
        // Joining the quoted words must not hide a flag inside another quoted string from its own check.
        for (input, leak) in [
            ("ARGS=\"--user admin --password hunter22\" ./run.sh", "hunter22"),
            ("tool --token=\"$X --password hunter22\"", "hunter22"),
            ("tool --token=\"p@ss --password hunter22\" -v", "hunter22"),
            ("run `tool --token=\"p@ss w0rd\"` now", "w0rd"),
            ("sh(\"tool --token='p@ss w0rd'\");", "w0rd"),
            ("tool --token=\"p@ss w0rd\"; echo ok", "w0rd"),
        ] {
            let (clean, red) = scrub_secrets(input);
            assert!(red && !clean.contains(leak), "{input:?} leaked: {clean}");
        }
        for keep in ["tool --token=\"$GH_TOKEN\" --name=\"my app\"", "x --title=\"a b c\" --token=\"${{ secrets.T }}\""] {
            assert_eq!(scrub_secrets(keep), (keep.to_string(), false), "over-redacted");
        }
        // Many open `="` words on one line stay linear.
        for unit in ["a=\" ", "--token=\"x ", "--token='x\" "] {
            let big = unit.repeat(100_000 / unit.len());
            let start = std::time::Instant::now();
            scrub_secrets(&big);
            let took = start.elapsed();
            let limit = if cfg!(debug_assertions) { 1000 } else { 100 };
            assert!(took.as_millis() < limit, "{unit:?} took {took:?}");
        }
    }

    #[test]
    fn a_quoted_flag_value_keeps_the_check_on_its_first_word() {
        // Fake value built here; not a real credential.
        let sid = format!("SK{}", "0f1e2d3c".repeat(4));
        for (input, leak) in [
            ("tool --token=\"/Secret12 x\" -v".to_string(), "Secret12"),
            ("sh(\"tool --token='~Pa55word '\");".to_string(), "Pa55word"),
            (format!("tool --token=\"Hunter {sid}\" -v"), "Hunter"),
        ] {
            let (clean, red) = scrub_secrets(&input);
            assert!(red && !clean.contains(leak), "{input:?} leaked: {clean}");
        }
    }

    #[test]
    fn scrubs_a_telegram_token_in_the_bot_api_url() {
        // Fake value built here; not a real credential.
        let tok = format!("8012235385:AA{}", "Qk3Lm9Zt2Xv".repeat(3));
        let (clean, red) = scrub_secrets(&format!("curl https://api.telegram.org/bot{tok}/sendMessage"));
        assert!(red && clean == "curl https://api.telegram.org/bot[REDACTED]/sendMessage", "{clean}");
        assert_eq!(scrub_secrets("see /bot12345678:Abort now"), ("see /bot12345678:Abort now".to_string(), false));
    }

    #[test]
    fn scrubs_fixed_shape_vendor_tokens() {
        // Fake values built here; none is a real credential.
        let hex = "0f1e2d3c4b5a69788796a5b4c3d2e1f0";
        let b64 = "Qk3Lm9Zt2Xv7Bn4Rw8Hy5Pc1Jd6Fg0Sa3Ue9Ti2Ok7Wl4";
        let tokens = [
            format!("AKIA{}", "Q7X9Z1B8".repeat(2)),
            format!("SK{hex}"),
            format!("AC{hex}"),
            format!("8012235385:AA{}", &b64[..33]),
            format!("re_{}_{}", &b64[..8], &b64[8..32]),
            // Discord: base64 of the decimal bot id, then two more parts.
            format!("NzYyMjYzMjIxMjA2MTc1OTc5.{}.{}", &b64[..6], &b64[6..33]),
            format!("NTU2MjYxMzkwMjgxNTEwMjIxNg.{}.{}", &b64[..6], &b64[6..44]),
        ];
        for tok in &tokens {
            for text in [format!("here is my key {tok} please use it"), format!("`{tok}`"), format!("token {tok}.")] {
                let (clean, red) = scrub_secrets(&text);
                assert!(red && !clean.contains(tok.as_str()), "{tok} leaked: {clean}");
            }
        }
        for keep in [
            "the SKU is SK1234 and ACME ships it",
            &format!("md5 {hex} and sha {hex}{}", &hex[..8]),
            &format!("SK{hex}0 is too long, AC{} too short", &hex[..31]),
            "re_compile_pattern_for_the_url_matcher_x",
            "at 2026-12-20 10:30:AAx it said 12345678:AAshort",
            "NzYyMjYzMjIxMjA2MTc1OTc5 alone is just base64",
            "Component.displayName.withSomethingLongEnoughHere",
        ] {
            assert_eq!(scrub_secrets(keep), (keep.to_string(), false), "over-redacted");
        }
        // Each new shape reads a bounded number of bytes, so long near-misses stay linear.
        let units = [
            format!("SK{}-", &hex[..31]),
            format!("re_{}_{}-", &b64[..8], &b64[..23]),
            format!("1234567890:AA{}.", &b64[..32]),
            format!("NzYyMjYzMjIxMjA2MTc1OTc5.{}.-", &b64[..6]),
            "MDNz-".to_string(),
            "AKIA-".to_string(),
        ];
        for unit in &units {
            let big = unit.repeat(100_000 / unit.len());
            let start = std::time::Instant::now();
            scrub_secrets(&big);
            let took = start.elapsed();
            let limit = if cfg!(debug_assertions) { 1000 } else { 100 };
            assert!(took.as_millis() < limit, "{unit:?} took {took:?}");
        }
    }

    #[test]
    fn a_token_inside_a_value_does_not_shield_the_rest() {
        // Fake values built here; none is a real credential.
        let akid = format!("AKIA{}", "Q7X9Z1B8".repeat(2));
        let rest = "Zx9kQ2mL7vB".repeat(4);
        let sid = format!("SK{}", "0f1e2d3c".repeat(4));
        for (input, leak) in [
            (format!("AWS_SECRET={akid}:{rest}"), rest.as_str()),
            (format!("password: abc9.{sid}.xyz7"), "abc9"),
            (format!("tool --password abc9.{sid}.xyz7"), "abc9"),
            (format!("psql postgres://app:abc9.{sid}.xyz7@db/x"), "abc9"),
            (format!("x_api_token=\"{akid}:\t{rest}\""), rest.as_str()),
            (format!("password: \"abc9\u{a0}{sid}\""), "abc9"),
            (format!("password: &Xy7kL9pQ {sid}"), "Xy7kL9pQ"),
        ] {
            let (clean, red) = scrub_secrets(&input);
            assert!(red && !clean.contains(leak), "{input:?} leaked: {clean}");
        }
        // A value that is only the marker, or a scheme and the marker, stays as it is.
        assert_eq!(scrub_secrets(&format!("api_key: \"{sid}\"")).0, "api_key: \"[REDACTED]\"");
        assert_eq!(scrub_secrets(&format!("see key={akid}&x=1")).0, "see key=[REDACTED]&x=1");
        let bearer = format!("Bearer ghp_{}", "Ab3".repeat(10));
        assert_eq!(scrub_secrets(&format!("  Authorization: \"{bearer}\",")).0, "  Authorization: \"Bearer [REDACTED]\",");
        assert_eq!(scrub_secrets(&format!("git clone https://dee:ghp_{}@github.com/x", "Ab3".repeat(10))).0, "git clone https://dee:[REDACTED]@github.com/x");
        let pat = format!("ghp_{}", "Ab3".repeat(10));
        assert_eq!(scrub_secrets(&format!("https://x-access-token:{pat}@github.com/o/r")).0, "https://x-access-token:[REDACTED]@github.com/o/r");
        assert_eq!(scrub_secrets(&format!("/v1?api_key={pat}&env=dev")).0, "/v1?api_key=[REDACTED]&env=dev");
    }
}
