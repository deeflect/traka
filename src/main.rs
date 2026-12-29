//! Opt-in local telemetry indexer, cache/churn debugger, lossless APFS compressor,
//! live hook/OTLP capture, and prefix-diff reverse proxy for Claude Code, Codex CLI, and `agy`.

mod agy;
mod claude;
mod codex;
mod compress;
mod db;
mod doctor;
mod install;
mod live;
mod nope;
mod stats;
mod otel;
mod prompts;
mod proxy;
mod prune;
mod quality;
mod report;
mod t3;

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::Instant;

use clap::{Parser, Subcommand};
use jiff::Timestamp;

use db::{
    file_stamp, file_stamp_no_wal, finalize_session, home_dir, ingest_quota_cache,
    load_file_watermarks, lock_db, open_db, publish_context, retry_sqlite_busy, upsert_session,
    FileMeta, SessionData,
};

#[derive(Parser)]
#[command(name = "traka", version, about = "Local telemetry, stats & friction radar for Claude Code, Codex, AGY, T3, and nope")]
struct Cli {
    /// Override SQLite database path (default: ~/.local/share/traka/trace.db)
    #[arg(long, global = true)]
    db: Option<PathBuf>,

    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Incrementally index transcripts, T3 events, nope logs, and quota snapshots
    Sync {
        /// Re-index all files regardless of mtime/size watermarks
        #[arg(long)]
        full: bool,
        /// Skip Keychain prompt text encryption (for headless/Linux environments)
        #[arg(long)]
        no_prompts: bool,
        /// Optional retention window in days for bounded pruning during sync (default: 21d for live/otel/tool-trace)
        #[arg(long, value_parser = clap::value_parser!(u32).range(1..))]
        prune_days: Option<u32>,
    },
    /// Prune old high-volume telemetry rows, strip old tool payloads, and reclaim SQLite space (dry-run unless --apply)
    Prune {
        /// Retention window in days for t3_events, live_events, and otel_events
        #[arg(long, default_value_t = 21, value_parser = clap::value_parser!(u32).range(1..))]
        days: u32,
        /// Keep full payload_json on provider.tool.trace rows for N days before stripping (summary columns kept)
        #[arg(long, default_value_t = 3)]
        strip_tool_payload_days: u32,
        /// Preview what would be pruned without modifying trace.db (default unless --apply is set)
        #[arg(long, conflicts_with = "apply")]
        dry_run: bool,
        /// Execute deletions/updates (dry-run by default)
        #[arg(long)]
        apply: bool,
        /// Run full VACUUM (also switches auto_vacuum to INCREMENTAL if currently NONE)
        #[arg(long)]
        vacuum: bool,
    },
    /// Compare telemetry with the preceding window of equal length
    Stats {
        #[command(flatten)]
        window: stats::Window,
    },
    /// Review T3 task outcomes, or label one run locally for a comparison.
    Quality(quality::Options),
    /// Rank guard blocks, tool failures, wasted reads, compactions, and slow events
    Friction {
        #[command(flatten)]
        window: stats::Window,
        #[arg(long, default_value_t = 10, value_parser = clap::value_parser!(i64).range(1..))]
        limit: i64,
    },
    /// Check local installation, database, collectors, and harness wiring
    Doctor {
        #[arg(long)]
        json: bool,
    },
    /// Show cache hits/busts, static prompt tax, tool bloat/duration, duplicate reads, and worst sessions
    Report {
        /// Lookback window in days
        #[arg(long, default_value_t = 30)]
        days: u32,
        /// Filter to one harness: all, claude, codex, agy
        #[arg(long, default_value = "all")]
        harness: String,
        /// Emit machine-readable JSON summary
        #[arg(long)]
        json: bool,
    },
    /// Search, rank, and inspect encrypted prompt history and repeated-prompt patterns
    Prompts {
        /// Lookback window in days
        #[arg(long, default_value_t = 30)]
        days: u32,
        /// Filter to one harness: all, claude, codex, agy
        #[arg(long, default_value = "all")]
        harness: String,
        /// Filter to projects whose path contains this substring
        #[arg(long)]
        project: Option<String>,
        /// Case-insensitive substring search over decrypted prompts
        #[arg(long)]
        search: Option<String>,
        /// Sort order: recent, burn, turns, errors, longest
        #[arg(long, default_value = "recent")]
        sort: String,
        /// Group repeated prompts (count >= 2) to spot skill/rule candidates
        #[arg(long)]
        repeats: bool,
        /// Maximum rows to display
        #[arg(long, default_value_t = 20)]
        limit: usize,
        /// Include subagent / agent-spawned prompts
        #[arg(long)]
        include_agents: bool,
        /// Show metadata only without unlocking Keychain
        #[arg(long)]
        no_text: bool,
        /// Emit machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Prompt & permission friction retrospective (harness matrix, depth cliff, repeats, interrupts, wins)
    Retro {
        /// Lookback window in days
        #[arg(long, default_value_t = 30)]
        days: u32,
        /// Filter to one harness: all, claude, codex, agy
        #[arg(long, default_value = "all")]
        harness: String,
        /// Emit machine-readable JSON
        #[arg(long)]
        json: bool,
        /// Return whole-window totals without opening Keychain or reading prompt examples
        #[arg(long, requires = "json")]
        aggregates_only: bool,
    },
    /// Run a read-only SQL query against trace.db
    Sql {
        query: String,
        #[arg(long)]
        csv: bool,
        #[arg(long)]
        json: bool,
    },
    /// Losslessly APFS-compress old transcripts in place (dry-run unless --apply)
    Compress {
        #[arg(long, default_value_t = 14)]
        days: u32,
        #[arg(long)]
        apply: bool,
        #[arg(long)]
        include_brain: bool,
        #[arg(long)]
        cold_archive_days: Option<u32>,
        #[arg(long)]
        archive_dir: Option<PathBuf>,
    },
    /// Fast (<5ms) non-blocking live hook receiver
    Hook {
        harness: String,
        event: String,
    },
    /// Start local OTLP HTTP/JSON listener into trace.db
    OtelListen {
        #[arg(long, default_value_t = 4318)]
        port: u16,
        /// Best-effort async tee of incoming OTLP payloads to an upstream collector URL
        #[arg(long)]
        forward: Option<String>,
    },
    /// Print env/config snippets for enabling native OTel in Claude Code and Codex
    OtelEnv {
        #[arg(long, default_value_t = 4318)]
        port: u16,
    },
    /// Additively wire traka hooks into installed harnesses (dry-run unless --apply)
    Install {
        /// Comma-separated subset of harnesses: claude,codex,agy
        #[arg(long)]
        only: Option<String>,
        /// Write changes atomically (dry-run by default)
        #[arg(long)]
        apply: bool,
    },
    /// Remove traka hooks from harness configs (dry-run unless --apply)
    Uninstall {
        /// Comma-separated subset of harnesses: claude,codex,agy
        #[arg(long)]
        only: Option<String>,
        /// Write changes atomically (dry-run by default)
        #[arg(long)]
        apply: bool,
    },
    /// Start opt-in HTTP/1.1 reverse proxy for byte-level KV prefix-diff forensics
    Proxy {
        #[arg(long, default_value_t = 4319)]
        port: u16,
        #[arg(long, default_value = "https://api.anthropic.com")]
        upstream: String,
    },
}

fn main() {
    let cli = Cli::parse();
    let home = home_dir();
    let db_path = cli.db.unwrap_or_else(|| db::default_db_path(&home));

    let res = match cli.cmd {
        Cmd::Sync { full, no_prompts, prune_days } => cmd_sync(&home, &db_path, full, no_prompts, prune_days),
        Cmd::Prune { days, strip_tool_payload_days, dry_run: _, apply, vacuum } => {
            prune::run(&db_path, &prune::PruneOpts { days, strip_tool_payload_days, apply, vacuum }).map(|_| ())
        }
        Cmd::Quality(opts) => quality::run(&home, &db_path, opts).map_err(|e|e.to_string()),
        Cmd::Stats { window } => stats::run(&db_path, &window, None),
        Cmd::Friction { window, limit } => stats::run(&db_path, &window, Some(limit)),
        Cmd::Doctor { json } => {
            if !doctor::run(&home, &db_path, json) { std::process::exit(1); }
            Ok(())
        }
        Cmd::Report { days, harness, json } => report::run_report(&db_path, days, Some(&harness), json),
        Cmd::Prompts { days, harness, project, search, sort, repeats, limit, include_agents, no_text, json } => {
            prompts::run_prompts(
                &db_path,
                &prompts::PromptsOpts { days, harness, project, search, sort, repeats, limit, include_agents, no_text, json },
            )
        }
        Cmd::Retro { days, harness, json, aggregates_only } => prompts::run_retro(&db_path, days, &harness, json, aggregates_only),
        Cmd::Sql { query, csv, json } => report::run_sql(&db_path, &query, csv, json),
        Cmd::Compress { days, apply, include_brain, cold_archive_days, archive_dir } => {
            compress::run(&home, &db_path, days, apply, include_brain, cold_archive_days, archive_dir.as_deref())
        }
        Cmd::Hook { harness, event } => {
            live::run_hook(&home, &harness, &event);
            Ok(())
        }
        Cmd::OtelListen { port, forward } => otel::listen(&home, &db_path, port, forward.as_deref()),
        Cmd::OtelEnv { port } => {
            otel::print_env(port);
            Ok(())
        }
        Cmd::Install { only, apply } => install::run_install(&home, only.as_deref(), apply).map(|_| ()),
        Cmd::Uninstall { only, apply } => install::run_uninstall(&home, only.as_deref(), apply).map(|_| ()),
        Cmd::Proxy { port, upstream } => proxy::run_proxy(&db_path, port, &upstream),
    };
    if let Err(e) = res {
        eprintln!("traka: {e}");
        std::process::exit(1);
    }
}

fn cmd_sync(home: &Path, db_path: &Path, full: bool, no_prompts: bool, prune_days: Option<u32>) -> Result<(), String> {
    let started = Instant::now();
    let mut conn = open_db(db_path)?;
    let watermarks = if full { Default::default() } else { load_file_watermarks(&conn)? };

    let mut targets: Vec<(&'static str, PathBuf, i64, u64)> = Vec::new();
    let mut skipped = 0usize;
    for (harness, paths) in [
        ("claude", claude::discover(home)),
        ("codex", codex::discover(home)),
    ] {
        for p in paths {
            let Some((mtime_ms, size_bytes)) = file_stamp_no_wal(&p) else { continue };
            let key = p.to_string_lossy();
            if !full && watermarks.get(key.as_ref()).is_some_and(|&(m, s)| m == mtime_ms && s == size_bytes) {
                skipped += 1;
                continue;
            }
            targets.push((harness, p, mtime_ms, size_bytes));
        }
    }
    for (p, has_wal) in agy::discover_with_wal_hint(home) {
        let Some((mtime_ms, size_bytes)) = (if has_wal { file_stamp(&p) } else { file_stamp_no_wal(&p) }) else {
            continue;
        };
        let key = p.to_string_lossy();
        if !full && watermarks.get(key.as_ref()).is_some_and(|&(m, s)| m == mtime_ms && s == size_bytes) {
            skipped += 1;
            continue;
        }
        targets.push(("agy", p, mtime_ms, size_bytes));
    }

    let next_idx = AtomicUsize::new(0);
    let parsed: Mutex<Vec<(FileMeta, SessionData)>> = Mutex::new(Vec::with_capacity(targets.len()));
    let workers = std::thread::available_parallelism().map_or(4, |n| n.get().clamp(2, 8));

    std::thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| {
                let mut local = Vec::new();
                loop {
                    let i = next_idx.fetch_add(1, Ordering::Relaxed);
                    let Some((harness, path, mtime_ms, size_bytes)) = targets.get(i) else { break };
                    let parsed = match *harness {
                        "claude" => claude::parse_file(path),
                        "codex" => codex::parse_file(path),
                        "agy" => agy::parse_file(path),
                        _ => continue,
                    };
                    // No row and no watermark, so the next sync retries the file.
                    let mut session = match parsed {
                        Ok(s) => s,
                        Err(e) => {
                            eprintln!("traka: skipped unreadable {}: {e}", path.display());
                            continue;
                        }
                    };
                    finalize_session(&mut session);
                    let meta = FileMeta {
                        path: path.to_string_lossy().into_owned(),
                        harness: (*harness).into(),
                        session_id: session.id.clone(),
                        mtime_ms: *mtime_ms,
                        size_bytes: *size_bytes,
                    };
                    local.push((meta, session));
                }
                if !local.is_empty() {
                    parsed.lock().unwrap_or_else(|e| e.into_inner()).extend(local);
                }
            });
        }
    });

    let items = parsed.into_inner().unwrap_or_else(|e| e.into_inner());
    let prompt_key = if !no_prompts && items.iter().any(|(_, s)| !s.prompt_rows.is_empty()) {
        Some(prompts::PromptKey::load_or_create()?)
    } else {
        None
    };

    let _db_guard = lock_db(db_path)?;
    let hooks_drained = retry_sqlite_busy(|| live::drain_hook_queue(&conn, home))?;

    let mut prompt_count = 0usize;
    if !items.is_empty() {
        let indexed_at = Timestamp::now().as_millisecond();
        prompt_count = retry_sqlite_busy(|| -> Result<usize, String> {
            let mut n = 0usize;
            let tx = conn
                .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
                .map_err(|e| e.to_string())?;
            for (meta, session) in &items {
                n += session.prompt_rows.len();
                upsert_session(&tx, meta, session, indexed_at, prompt_key.as_ref())
                    .map_err(|e| format!("upsert {}: {e}", session.id))?;
            }
            tx.commit().map_err(|e| e.to_string())?;
            Ok(n)
        })?;
        db::tighten_db_perms(db_path);
    }

    let listener_live = !full && otel::is_listener_active(db_path);
    let (quota_added, t3_stats) = if listener_live {
        (0, t3::T3IngestStats::default())
    } else {
        let q = ingest_quota_cache(&conn, home);
        let t = retry_sqlite_busy(|| t3::ingest(&mut conn, home, full))?;
        (q, t)
    };
    let now_ms = Timestamp::now().as_millisecond();
    // One bounded delete/strip step per sync keeps the write lock short; a backlog drains over a few runs.
    if let Err(e) = retry_sqlite_busy(|| t3::prune(&conn, now_ms, 5_000)) {
        eprintln!("T3 prune: {e}");
    }
    if let Err(e) = retry_sqlite_busy(|| prune::auto_prune_step(&conn, now_ms, prune_days, 3, 5_000)) {
        eprintln!("auto prune: {e}");
    }
    let (guards, compacts) = nope::ingest(&mut conn, home, full)?;
    let log_errs = codex::ingest_codex_logs(&conn, home);
    if let Err(e) = publish_context(&conn, home) {
        eprintln!("context publish: {e}");
    }
    drop(_db_guard);

    let db_bytes = std::fs::metadata(db_path).map_or(0, |m| m.len());
    println!(
        "sync: indexed {} file(s), +{prompt_count} prompt(s), skipped {skipped} unchanged, +{hooks_drained} hook(s), +{} quota, +{} t3 ({} session(s), {} bad line(s) skipped), +{guards} guard(s), +{compacts} compact(s), +{log_errs} codex log err(s) in {:.2}s (db {})",
        items.len(),
        quota_added + t3_stats.quota,
        t3_stats.events,
        t3_stats.sessions,
        t3_stats.skipped,
        started.elapsed().as_secs_f64(),
        compress::fmt_bytes(db_bytes),
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unreadable_session_files_are_not_stored_or_watermarked() {
        let home = std::env::temp_dir().join(format!("traka-failclosed-{}", std::process::id()));
        let codex = home.join(".codex/sessions");
        let agy = home.join(".gemini/antigravity-cli/conversations");
        std::fs::create_dir_all(&codex).unwrap();
        std::fs::create_dir_all(&agy).unwrap();
        std::fs::write(codex.join("rollout-bad.jsonl.zst"), b"not zstd").unwrap();
        std::fs::write(agy.join("bad.db"), b"not sqlite, just bytes long enough to fill a header page").unwrap();
        let db_path = home.join("trace.db");
        let conn = open_db(&db_path).unwrap();
        // A session indexed earlier from the same codex file must survive a failed re-read.
        conn.execute("INSERT INTO sessions (id, harness) VALUES ('codex:rollout-bad', 'codex')", []).unwrap();
        conn.execute("INSERT INTO turns (session_id, seq, harness, ts_ms, input_tok, cache_read_tok, cache_write_5m_tok,
            cache_write_1h_tok, output_tok, thinking_tok, prompt_tok_est) VALUES ('codex:rollout-bad', 0, 'codex', 1, 0, 0, 0, 0, 0, 0, 0)", []).unwrap();
        drop(conn);
        cmd_sync(&home, &db_path, false, true, None).unwrap();
        let conn = open_db(&db_path).unwrap();
        let count = |sql: &str| conn.query_row(sql, [], |r| r.get::<_, i64>(0)).unwrap();
        assert_eq!(count("SELECT COUNT(*) FROM sessions WHERE id='' OR id LIKE 'agy:%'"), 0);
        assert_eq!(count("SELECT COUNT(*) FROM turns WHERE session_id='codex:rollout-bad'"), 1);
        assert_eq!(count("SELECT COUNT(*) FROM files"), 0);
        std::fs::remove_dir_all(home).unwrap();
    }

    #[test]
    fn noop_sync_leaves_wal_untouched_and_skips_t3_when_listener_active() {
        let home = std::env::temp_dir().join(format!("traka-noop-sync-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&home);
        let claude_dir = home.join(".claude/projects/p");
        std::fs::create_dir_all(&claude_dir).unwrap();
        std::fs::write(
            claude_dir.join("s1.jsonl"),
            r#"{"type":"user","timestamp":"2026-11-20T10:00:00Z","message":{"role":"user","content":"hello"}}
{"type":"assistant","timestamp":"2026-11-20T10:00:01Z","requestId":"r1","message":{"id":"m1","model":"claude-sonnet-4-5","usage":{"input_tokens":100,"output_tokens":20}}}"#,
        )
        .unwrap();

        let db_path = home.join("trace.db");
        // First sync with --no-prompts indexes without Keychain and stores text_enc = NULL
        cmd_sync(&home, &db_path, false, true, None).unwrap();
        let conn = open_db(&db_path).unwrap();
        let enc_count: i64 = conn
            .query_row("SELECT COUNT(text_enc) FROM prompts", [], |r| r.get(0))
            .unwrap();
        assert_eq!(enc_count, 0);
        conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);").unwrap();
        drop(conn);

        let wal_path = PathBuf::from(format!("{}-wal", db_path.display()));
        let wal_before = std::fs::metadata(&wal_path).map_or(0, |m| m.len());
        assert_eq!(wal_before, 0);

        // No-op sync must perform zero SQLite writes (WAL stays 0 bytes!)
        cmd_sync(&home, &db_path, false, true, None).unwrap();
        let wal_after = std::fs::metadata(&wal_path).map_or(0, |m| m.len());
        assert_eq!(wal_after, 0, "no-op sync dirtied WAL ({wal_after} bytes)");

        // When otel-listen holds live lock, sync skips t3::ingest + QuotaCache
        let t3_log = t3::resolve_events_path(&home);
        std::fs::create_dir_all(t3_log.parent().unwrap()).unwrap();
        std::fs::write(&t3_log, "{\"event\":\"sample\",\"ts\":\"2026-12-11T00:00:00Z\"}\n").unwrap();
        let listener_guard = otel::acquire_listener_lock(&db_path).unwrap();
        cmd_sync(&home, &db_path, false, true, None).unwrap();
        let conn = open_db(&db_path).unwrap();
        let t3_cnt: i64 = conn.query_row("SELECT COUNT(*) FROM t3_events", [], |r| r.get(0)).unwrap();
        assert_eq!(t3_cnt, 0, "sync should skip t3::ingest while otel-listen is active");
        drop(listener_guard);
        drop(conn);

        cmd_sync(&home, &db_path, false, true, None).unwrap();
        let conn = open_db(&db_path).unwrap();
        let t3_cnt: i64 = conn.query_row("SELECT COUNT(*) FROM t3_events", [], |r| r.get(0)).unwrap();
        assert_eq!(t3_cnt, 1);
        drop(conn);
        std::fs::remove_dir_all(&home).unwrap();
    }

    #[test]
    fn sqlite_pragmas_applied_on_write_and_ro_connections() {
        let dir = std::env::temp_dir().join(format!("traka-pragmas-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("trace.db");

        // Open twice to test both slow-path (creation) and fast-path (existing schema).
        for _ in 0..2 {
            let conn = open_db(&db_path).unwrap();
            let timeout: i64 = conn.pragma_query_value(None, "busy_timeout", |r| r.get(0)).unwrap();
            let cache: i64 = conn.pragma_query_value(None, "cache_size", |r| r.get(0)).unwrap();
            let journal: String = conn.pragma_query_value(None, "journal_mode", |r| r.get(0)).unwrap();
            let sync_mode: i64 = conn.pragma_query_value(None, "synchronous", |r| r.get(0)).unwrap();
            let temp: i64 = conn.pragma_query_value(None, "temp_store", |r| r.get(0)).unwrap();
            assert!(timeout >= 10_000, "busy_timeout={timeout}");
            assert_eq!(cache, -65_536);
            assert!(journal.eq_ignore_ascii_case("wal"), "journal_mode={journal}");
            assert_eq!(sync_mode, 1, "expected synchronous=NORMAL (1)");
            assert_eq!(temp, 2, "expected temp_store=MEMORY (2)");
        }

        let ro = report::open_ro(&db_path).unwrap();
        let ro_timeout: i64 = ro.pragma_query_value(None, "busy_timeout", |r| r.get(0)).unwrap();
        let ro_cache: i64 = ro.pragma_query_value(None, "cache_size", |r| r.get(0)).unwrap();
        let ro_temp: i64 = ro.pragma_query_value(None, "temp_store", |r| r.get(0)).unwrap();
        assert_eq!(ro_timeout, 10_000);
        assert_eq!(ro_cache, -65_536);
        assert_eq!(ro_temp, 2);
        drop(ro);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn sync_fast_path_skips_non_transcript_dirs_and_unchanged_files() {
        let home = std::env::temp_dir().join(format!("traka-sync-fastpath-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&home);
        let proj = home.join(".claude/projects/p1");
        let tool_res = proj.join("s1/tool-results");
        let memory = proj.join("memory");
        let subagents = proj.join("s1/subagents");
        std::fs::create_dir_all(&tool_res).unwrap();
        std::fs::create_dir_all(&memory).unwrap();
        std::fs::create_dir_all(&subagents).unwrap();

        let valid_jsonl = concat!(
            r#"{"type":"user","timestamp":"2026-12-20T10:00:00Z","message":{"role":"user","content":"hi"}}"#, "\n",
            r#"{"type":"assistant","timestamp":"2026-12-20T10:00:01Z","requestId":"r1","message":{"id":"m1","model":"claude-sonnet-4-5","usage":{"input_tokens":100,"output_tokens":20}}}"#, "\n"
        );
        std::fs::write(proj.join("s1.jsonl"), valid_jsonl).unwrap();
        std::fs::write(subagents.join("agent-1.jsonl"), valid_jsonl).unwrap();
        // Junk .jsonl inside skipped subdirs must NOT be discovered or indexed.
        std::fs::write(tool_res.join("ignored.jsonl"), valid_jsonl).unwrap();
        std::fs::write(memory.join("ignored.jsonl"), valid_jsonl).unwrap();

        let discovered = claude::discover(&home);
        assert_eq!(discovered.len(), 2, "expected only s1.jsonl and subagents/agent-1.jsonl: {discovered:?}");

        let db_path = home.join("trace.db");
        cmd_sync(&home, &db_path, false, true, None).unwrap();
        let conn = open_db(&db_path).unwrap();
        let indexed_at_1: i64 = conn.query_row("SELECT MAX(indexed_at) FROM files", [], |r| r.get(0)).unwrap();
        assert_eq!(conn.query_row("SELECT COUNT(*) FROM files WHERE harness='claude'", [], |r| r.get::<_, i64>(0)).unwrap(), 2);
        drop(conn);

        std::thread::sleep(std::time::Duration::from_millis(5));
        // Second sync skips both unchanged files without touching indexed_at.
        cmd_sync(&home, &db_path, false, true, None).unwrap();
        let conn = open_db(&db_path).unwrap();
        let indexed_at_2: i64 = conn.query_row("SELECT MAX(indexed_at) FROM files", [], |r| r.get(0)).unwrap();
        assert_eq!(indexed_at_1, indexed_at_2, "unchanged files should be skipped via mtime/size watermark");
        drop(conn);
        std::fs::remove_dir_all(&home).unwrap();
    }
}
