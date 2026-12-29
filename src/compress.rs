//! Safe lossless macOS APFS transparent compression (`ditto --hfsCompression`) and optional
//! zstd cold archiving of indexed transcripts.

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::db;

#[cfg(target_os = "macos")]
const UF_COMPRESSED: u32 = 0x20;
// macOS `ditto --hfsCompression` never compresses files smaller than 16 KB (leaves flags=0, blocks unchanged).
const MIN_BYTES: u64 = 16_384;

fn is_already_compressed_ext(path: &Path) -> bool {
    let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
        return false;
    };
    matches!(
        ext.to_ascii_lowercase().as_str(),
        "gz" | "zst"
            | "bz2"
            | "xz"
            | "lz4"
            | "br"
            | "zip"
            | "tgz"
            | "7z"
            | "rar"
            | "jpg"
            | "jpeg"
            | "png"
            | "webp"
            | "gif"
            | "avif"
            | "heic"
            | "heif"
            | "mp4"
            | "mov"
            | "webm"
            | "mkv"
            | "mp3"
            | "m4a"
            | "aac"
            | "ogg"
            | "opus"
            | "flac"
            | "pdf"
            | "woff"
            | "woff2"
    )
}

#[cfg(target_os = "macos")]
fn is_apfs_compressed(meta: &fs::Metadata) -> bool {
    use std::os::macos::fs::MetadataExt as _;
    (meta.st_flags() & UF_COMPRESSED) != 0
}

#[cfg(not(target_os = "macos"))]
fn is_apfs_compressed(_meta: &fs::Metadata) -> bool {
    false
}

#[derive(Default)]
pub struct BucketStats {
    pub files: usize,
    pub apparent: u64,
    pub physical_before: u64,
    pub physical_after: u64,
    pub compressed_count: usize,
    pub skipped: usize,
    pub errors: usize,
}

#[derive(Clone)]
struct Candidate {
    harness: &'static str,
    path: PathBuf,
    size: u64,
    modified: SystemTime,
    inode: u64,
    blocks: u64,
}

pub fn run(
    home: &Path,
    db_path: &Path,
    days: u32,
    apply: bool,
    include_brain: bool,
    cold_archive_days: Option<u32>,
    archive_dir: Option<&Path>,
) -> Result<(), String> {
    if let Some(cold_days) = cold_archive_days {
        let out_dir = archive_dir.ok_or("--archive-dir is required with --cold-archive-days")?;
        cold_archive(home, db_path, cold_days, out_dir, apply)?;
    }

    let cutoff_ms = jiff::Timestamp::now().as_millisecond() - i64::from(days) * 86_400_000;
    let candidates = collect_candidates(home, cutoff_ms, include_brain);

    let mut summary: BTreeMap<&'static str, BucketStats> = BTreeMap::new();
    for c in &candidates {
        let s = summary.entry(c.harness).or_default();
        s.files += 1;
        s.apparent += c.size;
        s.physical_before += c.blocks * 512;
    }

    if !apply {
        println!(
            "Dry-run APFS compression (`--days {days}`{}): {} eligible uncompressed files (>= 16 KB, non-WAL-DB, uncompressed formats)",
            if include_brain { ", --include-brain" } else { "" },
            candidates.len()
        );
        let (mut tot_app, mut tot_phys) = (0u64, 0u64);
        for (h, s) in &summary {
            tot_app += s.apparent;
            tot_phys += s.physical_before;
            println!("  {:<12} {:>5} files  apparent={}  physical={}", h, s.files, fmt_bytes(s.apparent), fmt_bytes(s.physical_before));
        }
        println!("  {:<12} {:>5} files  apparent={}  physical={}", "TOTAL", candidates.len(), fmt_bytes(tot_app), fmt_bytes(tot_phys));
        println!("Re-run with `--apply` to losslessly APFS-compress in place (preserves path, size, and mtime).");
        return Ok(());
    }

    let next_idx = AtomicUsize::new(0);
    let results: Mutex<BTreeMap<&'static str, BucketStats>> = Mutex::new(BTreeMap::new());
    let workers = std::thread::available_parallelism().map_or(4, |n| n.get().clamp(2, 8));

    std::thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| {
                let mut local: BTreeMap<&'static str, BucketStats> = BTreeMap::new();
                loop {
                    let i = next_idx.fetch_add(1, Ordering::Relaxed);
                    let Some(c) = candidates.get(i) else { break };
                    let s = local.entry(c.harness).or_default();
                    s.files += 1;
                    s.apparent += c.size;
                    s.physical_before += c.blocks * 512;
                    match compress_one(c, i) {
                        Ok(Some(new_blocks)) => {
                            s.compressed_count += 1;
                            s.physical_after += new_blocks * 512;
                        }
                        Ok(None) => {
                            s.skipped += 1;
                            s.physical_after += c.blocks * 512;
                        }
                        Err(e) => {
                            eprintln!("compress {}: {e}", c.path.display());
                            s.errors += 1;
                            s.physical_after += c.blocks * 512;
                        }
                    }
                }
                let mut g = results.lock().unwrap_or_else(|e| e.into_inner());
                for (h, ls) in local {
                    let gs = g.entry(h).or_default();
                    gs.files += ls.files;
                    gs.apparent += ls.apparent;
                    gs.physical_before += ls.physical_before;
                    gs.physical_after += ls.physical_after;
                    gs.compressed_count += ls.compressed_count;
                    gs.skipped += ls.skipped;
                    gs.errors += ls.errors;
                }
            });
        }
    });

    let res = results.into_inner().unwrap_or_else(|e| e.into_inner());
    let (mut tot_b, mut tot_a, mut tot_ok, mut tot_skip, mut tot_err) = (0u64, 0u64, 0usize, 0usize, 0usize);
    println!("APFS lossless compression (`--days {days}`):");
    for (h, s) in &res {
        tot_b += s.physical_before;
        tot_a += s.physical_after;
        tot_ok += s.compressed_count;
        tot_skip += s.skipped;
        tot_err += s.errors;
        println!(
            "  {:<12} compressed={:<5} skipped={:<4} errors={:<2}  {} -> {} (saved {})",
            h,
            s.compressed_count,
            s.skipped,
            s.errors,
            fmt_bytes(s.physical_before),
            fmt_bytes(s.physical_after),
            fmt_bytes(s.physical_before.saturating_sub(s.physical_after))
        );
    }
    println!(
        "TOTAL: compressed={tot_ok} skipped={tot_skip} errors={tot_err}  {} -> {} (reclaimed {})",
        fmt_bytes(tot_b),
        fmt_bytes(tot_a),
        fmt_bytes(tot_b.saturating_sub(tot_a))
    );
    Ok(())
}

fn collect_candidates(home: &Path, cutoff_ms: i64, include_brain: bool) -> Vec<Candidate> {
    let mut roots: Vec<(&'static str, PathBuf)> = vec![
        ("claude", home.join(".claude/projects")),
        ("t3-provider", home.join(".t3/userdata/logs/provider")),
        ("codex", home.join(".codex/sessions")),
        ("codex", home.join(".codex/archived_sessions")),
        ("agy", home.join(".gemini/antigravity-cli/conversations")),
    ];
    if include_brain {
        roots.push(("agy-brain", home.join(".gemini/antigravity-cli/brain")));
    }
    let mut out = Vec::new();
    for (harness, root) in roots {
        walk_candidates(harness, &root, cutoff_ms, &mut out);
    }
    out
}

fn walk_candidates(harness: &'static str, dir: &Path, cutoff_ms: i64, out: &mut Vec<Candidate>) {
    let Ok(rd) = fs::read_dir(dir) else { return };
    for entry in rd.flatten() {
        let Ok(ft) = entry.file_type() else { continue };
        if ft.is_symlink() {
            continue;
        }
        let p = entry.path();
        if ft.is_dir() {
            if harness != "t3-provider" { walk_candidates(harness, &p, cutoff_ms, out); }
            continue;
        }
        if !ft.is_file() {
            continue;
        }
        if is_already_compressed_ext(&p) {
            continue;
        }
        if harness == "t3-provider" && p.extension().is_none_or(|e| e != "log") {
            continue;
        }
        let name = p.file_name().and_then(|s| s.to_str()).unwrap_or_default();
        if name.starts_with(".traka-comp.")
            || name.ends_with("-wal")
            || name.ends_with("-shm")
            || name.ends_with(".lock")
            || name.ends_with(".tmp")
        {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&p) else { continue };
        if harness == "t3-provider" && meta.nlink() != 1 {
            continue;
        }
        if meta.len() < MIN_BYTES || is_apfs_compressed(&meta) {
            continue;
        }
        if p.extension().is_some_and(|e| e == "db") {
            let wal = PathBuf::from(format!("{}-wal", p.display()));
            let shm = PathBuf::from(format!("{}-shm", p.display()));
            if wal.exists() || shm.exists() {
                continue;
            }
        }
        let Ok(modified) = meta.modified() else { continue };
        let Some(mtime_ms) = modified.duration_since(UNIX_EPOCH).ok().and_then(|d| i64::try_from(d.as_millis()).ok()) else {
            continue;
        };
        if mtime_ms >= cutoff_ms {
            continue;
        }
        out.push(Candidate { harness, path: p, size: meta.len(), modified, inode: meta.ino(), blocks: meta.blocks() });
    }
}

pub(crate) fn is_open(path: &Path) -> Result<bool, String> {
    let lsof = db::resolve_bin("lsof", &["/usr/sbin/lsof", "/usr/bin/lsof"]);
    let result = Command::new(lsof).args(["-nP", "-t", "--"]).arg(path)
        .output().map_err(|e| e.to_string())?;
    match result.status.code() {
        Some(0) if !result.stdout.is_empty() => Ok(true),
        Some(1) if result.stdout.is_empty() && result.stderr.is_empty() => Ok(false),
        _ => Err(format!("cannot check open handles on {}", path.display())),
    }
}

/// Losslessly compresses `c.path` via `ditto --hfsCompression` to a sibling temp file, verifies
/// identical size/mtime + smaller physical blocks + unchanged source, and atomically renames.
fn compress_one(c: &Candidate, idx: usize) -> Result<Option<u64>, String> {
    let provider = c.harness == "t3-provider";
    if provider && is_open(&c.path)? { return Ok(None); }
    let parent = c.path.parent().ok_or("missing parent")?;
    let tmp = parent.join(format!(".traka-comp.{}.{idx}.tmp", std::process::id()));
    let _ = fs::remove_file(&tmp);
    let status = Command::new("/usr/bin/ditto")
        .arg("--hfsCompression")
        .arg(&c.path)
        .arg(&tmp)
        .status()
        .map_err(|e| e.to_string())?;
    if !status.success() {
        let _ = fs::remove_file(&tmp);
        return Err("ditto failed".into());
    }
    let res = (|| -> Result<Option<u64>, String> {
        let tm = fs::symlink_metadata(&tmp).map_err(|e| e.to_string())?;
        if tm.len() != c.size || tm.modified().ok() != Some(c.modified) || tm.blocks() >= c.blocks {
            return Ok(None);
        }
        if provider && is_open(&c.path)? { return Ok(None); }
        let unchanged = |m: &fs::Metadata| m.ino() == c.inode && m.len() == c.size
            && m.modified().ok() == Some(c.modified);
        let cur = fs::symlink_metadata(&c.path).map_err(|e| e.to_string())?;
        if !unchanged(&cur) { return Ok(None); }
        // Retain the original inode across replacement in case T3 reopens it during rename.
        let backup = c.path.with_extension("log.traka-original");
        if provider { fs::hard_link(&c.path, &backup).map_err(|e| e.to_string())?; }
        fs::rename(&tmp, &c.path).map_err(|e| e.to_string())?;
        if provider {
            if is_open(&backup)? || !unchanged(&fs::metadata(&backup).map_err(|e| e.to_string())?) {
                return Err(format!("provider log reopened during compression; original retained at {}", backup.display()));
            }
            fs::remove_file(backup).map_err(|e| e.to_string())?;
        }
        Ok(Some(tm.blocks()))
    })();
    if !matches!(res, Ok(Some(_))) {
        let _ = fs::remove_file(&tmp);
    }
    res
}

fn archive_files_tar_zstd(
    tar: &Path,
    zstd: &Path,
    ready: &[PathBuf],
    list_file: &Path,
    tar_zst: &Path,
) -> Result<(), String> {
    let mut list_body = Vec::new();
    for p in ready {
        #[cfg(unix)]
        let raw_bytes = {
            use std::os::unix::ffi::OsStrExt;
            p.as_os_str().as_bytes()
        };
        #[cfg(not(unix))]
        let raw_bytes = p.to_string_lossy().into_owned();
        #[cfg(not(unix))]
        let raw_bytes = raw_bytes.as_bytes();
        if raw_bytes.contains(&0) {
            return Err("path contains NUL byte".into());
        }
        list_body.extend_from_slice(raw_bytes);
        list_body.push(0);
    }
    fs::write(list_file, list_body).map_err(|e| e.to_string())?;

    let run_res = (|| -> Result<(), String> {
        let mut tar_child = Command::new(tar)
            .args(["-cf", "-", "--null", "-T"])
            .arg(list_file)
            .stdout(Stdio::piped())
            .spawn()
            .map_err(|e| e.to_string())?;
        let Some(tar_stdout) = tar_child.stdout.take() else {
            let _ = tar_child.kill();
            let _ = tar_child.wait();
            return Err("failed to capture tar stdout".into());
        };
        let mut zstd_cmd = Command::new(zstd);
        zstd_cmd
            .args(["-19", "-T0", "-f", "-o"])
            .arg(tar_zst)
            .stdin(Stdio::from(tar_stdout));
        let mut zstd_child = match zstd_cmd.spawn() {
            Ok(child) => child,
            Err(e) => {
                drop(zstd_cmd);
                let _ = tar_child.kill();
                let _ = tar_child.wait();
                return Err(e.to_string());
            }
        };
        // Close parent's copy of the pipe read end immediately so `tar` gets EPIPE if `zstd` exits early.
        drop(zstd_cmd);
        let zstd_res = zstd_child.wait();
        if !matches!(&zstd_res, Ok(s) if s.success()) {
            let _ = tar_child.kill();
        }
        let tar_res = tar_child.wait();
        let zstd_status = zstd_res.map_err(|e| e.to_string())?;
        let tar_status = tar_res.map_err(|e| e.to_string())?;
        if !tar_status.success() || !zstd_status.success() {
            return Err("tar/zstd archive failed".into());
        }
        Ok(())
    })();
    let _ = fs::remove_file(list_file);
    if run_res.is_err() {
        let _ = fs::remove_file(tar_zst);
    }
    run_res
}

fn cold_archive(home: &Path, db_path: &Path, days: u32, archive_dir: &Path, apply: bool) -> Result<(), String> {
    let conn = db::open_db(db_path)?;
    let indexed = db::load_file_watermarks(&conn)?;
    let cutoff_ms = jiff::Timestamp::now().as_millisecond() - i64::from(days) * 86_400_000;
    let sub_root = home.join(".claude/projects");
    let mut sub_files = Vec::new();
    walk_subagents(&sub_root, cutoff_ms, &mut sub_files);
    let ready: Vec<PathBuf> = sub_files
        .into_iter()
        .filter(|p| p.to_str().is_some_and(|s| indexed.contains_key(s)))
        .collect();
    if !apply {
        let bytes: u64 = ready.iter().filter_map(|p| fs::symlink_metadata(p).ok().map(|m| m.len())).sum();
        println!(
            "Cold archive dry-run (--cold-archive-days {days}): {} indexed Claude subagent JSONLs ({}) ready for zstd archive -> {}",
            ready.len(),
            fmt_bytes(bytes),
            archive_dir.display()
        );
        return Ok(());
    }
    if ready.is_empty() {
        return Ok(());
    }
    fs::create_dir_all(archive_dir).map_err(|e| e.to_string())?;
    let list_file = archive_dir.join(format!("claude-subagents-{days}d.files"));
    let tar_zst = archive_dir.join(format!("claude-subagents-{days}d-{}.tar.zst", jiff::Timestamp::now().as_second()));
    let zstd = db::resolve_zstd();
    let tar = db::resolve_bin("tar", &["/usr/bin/tar", "/bin/tar"]);
    archive_files_tar_zstd(&tar, &zstd, &ready, &list_file, &tar_zst)?;
    let test = Command::new(&zstd).args(["-t"]).arg(&tar_zst).status().map_err(|e| e.to_string())?;
    if !test.success() {
        return Err("zstd integrity test failed; originals kept".into());
    }
    let mut removed = 0usize;
    for p in &ready {
        if fs::remove_file(p).is_ok() {
            removed += 1;
        }
    }
    println!("Cold-archived and pruned {removed} indexed Claude subagent files -> {}", tar_zst.display());
    Ok(())
}

fn walk_subagents(dir: &Path, cutoff_ms: i64, out: &mut Vec<PathBuf>) {
    let Ok(dir_meta) = fs::symlink_metadata(dir) else { return };
    if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
        return;
    }
    let Ok(rd) = fs::read_dir(dir) else { return };
    for entry in rd.flatten() {
        let p = entry.path();
        let Ok(meta) = fs::symlink_metadata(&p) else { continue };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            walk_subagents(&p, cutoff_ms, out);
        } else if meta.is_file()
            && p.extension().is_some_and(|e| e == "jsonl")
            && p.components().any(|c| c.as_os_str() == "subagents")
        {
            if let Some(ms) = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .and_then(|d| i64::try_from(d.as_millis()).ok())
            {
                if ms < cutoff_ms {
                    out.push(p);
                }
            }
        }
    }
}

pub fn fmt_bytes(b: u64) -> String {
    let mut v = b as f64;
    for u in ["B", "KB", "MB", "GB", "TB"] {
        if v < 1024.0 {
            return format!("{v:.1}{u}");
        }
        v /= 1024.0;
    }
    format!("{v:.1}PB")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_compresses_closed_old_provider_logs_in_the_provider_directory() {
        let home = std::env::temp_dir().join(format!("traka-provider-{}", std::process::id()));
        let dir = home.join(".t3/userdata/logs/provider");
        fs::create_dir_all(dir.join("child")).unwrap();
        let old = UNIX_EPOCH + std::time::Duration::new(1_700_000_000, 123_456_789);
        let payload = b"provider-event\n".repeat(10000);
        for name in ["old.log", "active.log", "other.json", "child/nested.log"] {
            let path = dir.join(name);
            fs::write(&path, &payload).unwrap();
            fs::File::open(path).unwrap().set_modified(old).unwrap();
        }
        fs::write(dir.join("recent.log"), &payload).unwrap();
        std::os::unix::fs::symlink(dir.join("old.log"), dir.join("link.log")).unwrap();
        let mut candidates = collect_candidates(&home, 1_700_000_001_000, false);
        candidates.sort_by(|a,b| a.path.cmp(&b.path));
        assert_eq!(candidates.len(), 2);
        let handle = fs::OpenOptions::new().append(true).open(dir.join("active.log")).unwrap();
        assert_eq!(compress_one(&candidates[0], 0).unwrap(), None);
        assert!(compress_one(&candidates[1], 1).unwrap().is_some());
        assert_eq!(fs::read(dir.join("old.log")).unwrap(), payload);
        assert_eq!(fs::metadata(dir.join("old.log")).unwrap().modified().unwrap(), old);
        drop(handle);
        fs::remove_dir_all(home).unwrap();
    }

    #[test]
    fn apfs_compression_preserves_bytes_size_and_mtime() {
        let dir = std::env::temp_dir().join(format!("traka-comp-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("sample.jsonl");
        let payload = "{\"type\":\"assistant\",\"text\":\"cache hit test line 0123456789abcdef\"}\n".repeat(4000);
        fs::write(&path, payload.as_bytes()).unwrap();
        let old_time = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
        let f = fs::OpenOptions::new().write(true).open(&path).unwrap();
        f.set_modified(old_time).unwrap();
        drop(f);

        let before = fs::symlink_metadata(&path).unwrap();
        let cand = Candidate {
            harness: "claude",
            path: path.clone(),
            size: before.len(),
            modified: old_time,
            inode: before.ino(),
            blocks: before.blocks(),
        };
        let new_blocks = compress_one(&cand, 0).unwrap().expect("should compress");
        let after = fs::symlink_metadata(&path).unwrap();
        assert_eq!(after.len(), before.len());
        assert_eq!(after.modified().unwrap(), before.modified().unwrap());
        assert!(is_apfs_compressed(&after));
        assert!(new_blocks < before.blocks());
        assert_eq!(fs::read(&path).unwrap(), payload.as_bytes());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn walk_subagents_skips_symlink_loops_and_out_of_tree_symlinks() {
        let root = std::env::temp_dir().join(format!("traka-walk-sub-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let sub_dir = root.join("home/.claude/projects/p1/subagents");
        let outside_dir = root.join("outside/subagents");
        fs::create_dir_all(&sub_dir).unwrap();
        fs::create_dir_all(&outside_dir).unwrap();

        let old = UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
        let real_file = sub_dir.join("real.jsonl");
        let outside_file = outside_dir.join("secret.jsonl");
        for f in [&real_file, &outside_file] {
            fs::write(f, b"{\"ok\":true}\n").unwrap();
            fs::OpenOptions::new().write(true).open(f).unwrap().set_modified(old).unwrap();
        }

        // Symlink cycle (`loop -> ..`) + out-of-tree dir symlink + out-of-tree file symlink.
        std::os::unix::fs::symlink(&sub_dir, sub_dir.join("cycle")).unwrap();
        std::os::unix::fs::symlink(&outside_dir, sub_dir.join("ext_dir")).unwrap();
        std::os::unix::fs::symlink(&outside_file, sub_dir.join("ext_file.jsonl")).unwrap();

        let mut found = Vec::new();
        walk_subagents(&root.join("home/.claude/projects"), 1_700_000_010_000, &mut found);
        assert_eq!(found, vec![real_file]);
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn cold_archive_handles_newlines_in_paths_and_spaces_in_zstd_without_shell() {
        let root = std::env::temp_dir().join(format!("traka-cold-arch-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let home = root.join("home");
        let sub_dir = home.join(".claude/projects/proj/subagents");
        let outside_dir = root.join("outside");
        let archive_dir = root.join("archive");
        fs::create_dir_all(&sub_dir).unwrap();
        fs::create_dir_all(&outside_dir).unwrap();
        fs::create_dir_all(&archive_dir).unwrap();

        let old = UNIX_EPOCH + std::time::Duration::from_secs(1_600_000_000);
        let normal = sub_dir.join("agent-1.jsonl");
        let newline_path = sub_dir.join("agent\ninjected.jsonl");
        let cr_path = sub_dir.join("agent\rcarriage.jsonl");
        let outside_target = outside_dir.join("keep.jsonl");
        for f in [&normal, &newline_path, &cr_path, &outside_target] {
            fs::write(f, b"{\"turn\":1}\n").unwrap();
            fs::OpenOptions::new().write(true).open(f).unwrap().set_modified(old).unwrap();
        }
        let symlink_in_sub = sub_dir.join("linked.jsonl");
        std::os::unix::fs::symlink(&outside_target, &symlink_in_sub).unwrap();

        // Verify shell-free tar -> zstd pipeline even when zstd binary path has spaces & shell metacharacters.
        let real_zstd = db::resolve_zstd();
        let real_tar = db::resolve_bin("tar", &["/usr/bin/tar", "/bin/tar"]);
        let weird_bin_dir = root.join("bin with spaces & 'quotes'; false");
        fs::create_dir_all(&weird_bin_dir).unwrap();
        let weird_zstd = weird_bin_dir.join("my zstd");
        std::os::unix::fs::symlink(&real_zstd, &weird_zstd).unwrap();

        let direct_list = archive_dir.join("direct.files");
        let direct_zst = archive_dir.join("direct.tar.zst");
        archive_files_tar_zstd(
            &real_tar,
            &weird_zstd,
            &[normal.clone(), newline_path.clone(), cr_path.clone()],
            &direct_list,
            &direct_zst,
        )
        .unwrap();
        assert!(!direct_list.exists());
        assert!(Command::new(&weird_zstd).arg("-t").arg(&direct_zst).status().unwrap().success());
        fs::remove_file(&direct_zst).unwrap();

        // Verify early zstd failure on a >pipe-buffer payload does not deadlock and cleans up temp files.
        let big_file = root.join("big.jsonl");
        fs::write(&big_file, vec![b'x'; 256 * 1024]).unwrap();
        let fail_list = archive_dir.join("fail.files");
        let fail_zst = archive_dir.join("fail.tar.zst");
        let false_bin = db::resolve_bin("false", &["/usr/bin/false", "/bin/false"]);
        assert!(archive_files_tar_zstd(&real_tar, &false_bin, &[big_file], &fail_list, &fail_zst).is_err());
        assert!(!fail_list.exists());
        assert!(!fail_zst.exists());

        // Verify end-to-end cold_archive prunes indexed real subagent files (including newline/CR filenames)
        // while skipping symlinked files and preserving out-of-tree targets.
        let db_path = root.join("trace.db");
        let conn = db::open_db(&db_path).unwrap();
        for (i, p) in [&normal, &newline_path, &cr_path, &symlink_in_sub, &outside_target].iter().enumerate() {
            conn.execute(
                "INSERT INTO files (path, harness, session_id, mtime_ms, size_bytes, indexed_at)
                 VALUES (?1, 'claude', ?2, 1600000000000, 11, 1600000000000)",
                rusqlite::params![p.to_str().unwrap(), format!("s{i}")],
            )
            .unwrap();
        }
        drop(conn);

        cold_archive(&home, &db_path, 14, &archive_dir, true).unwrap();
        assert!(!normal.exists(), "indexed subagent file should be archived and pruned");
        assert!(!newline_path.exists(), "newline-named subagent file should be archived and pruned");
        assert!(!cr_path.exists(), "CR-named subagent file should be archived and pruned");
        assert!(outside_target.exists(), "out-of-tree symlink target must never be unlinked");
        let archives: Vec<_> = fs::read_dir(&archive_dir)
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|e| e == "zst"))
            .collect();
        assert_eq!(archives.len(), 1);
        assert!(Command::new(&real_zstd).arg("-t").arg(&archives[0]).status().unwrap().success());
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn skips_already_compressed_extensions_and_sub_16kb_files() {
        let home = std::env::temp_dir().join(format!("traka-comp-filter-{}", std::process::id()));
        let _ = fs::remove_dir_all(&home);
        let dir = home.join(".claude/projects/p1");
        fs::create_dir_all(&dir).unwrap();
        let old = UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
        let big = vec![b'a'; 24 * 1024];
        let small = vec![b'a'; 8 * 1024];

        for (name, bytes) in [
            ("keep.jsonl", big.as_slice()),
            ("too-small.jsonl", small.as_slice()),
            ("already.jsonl.gz", big.as_slice()),
            ("already.jsonl.zst", big.as_slice()),
            ("photo.jpg", big.as_slice()),
            ("shot.png", big.as_slice()),
            ("img.webp", big.as_slice()),
            ("clip.mp4", big.as_slice()),
        ] {
            let p = dir.join(name);
            fs::write(&p, bytes).unwrap();
            fs::OpenOptions::new().write(true).open(&p).unwrap().set_modified(old).unwrap();
        }

        let candidates = collect_candidates(&home, 1_700_000_010_000, false);
        let names: Vec<_> = candidates
            .iter()
            .filter_map(|c| c.path.file_name()?.to_str())
            .collect();
        assert_eq!(names, vec!["keep.jsonl"]);
        fs::remove_dir_all(&home).unwrap();
    }
}
