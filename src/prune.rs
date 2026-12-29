//! Retention pruning and SQLite space reclamation (`traka prune` + bounded sync maintenance).

use std::fs;
use std::path::Path;
use std::time::Instant;

use jiff::Timestamp;
use rusqlite::{params, Connection, TransactionBehavior};

use crate::compress::fmt_bytes;
use crate::db::{lock_db, open_db, retry_sqlite_busy, tighten_db_perms};
use crate::report::open_ro;

const DAY_MS: i64 = 86_400_000;
const DELETE_BATCH: u32 = 20_000;
const STRIP_BATCH: u32 = 10_000;
const AUTO_VACUUM_INCREMENTAL: i64 = 2;

#[derive(Debug, Clone)]
pub struct PruneOpts {
    pub days: u32,
    pub strip_tool_payload_days: u32,
    pub apply: bool,
    pub vacuum: bool,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct PruneReport {
    pub t3_deleted: usize,
    pub live_deleted: usize,
    pub otel_deleted: usize,
    pub tool_payloads_stripped: usize,
    pub tool_payload_bytes: u64,
    pub auto_vacuum_before: i64,
    pub auto_vacuum_after: i64,
    pub db_bytes_before: u64,
    pub db_bytes_after: u64,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct AutoPruneStats {
    pub t3_deleted: usize,
    pub live_deleted: usize,
    pub otel_deleted: usize,
    pub tool_payloads_stripped: usize,
}

impl AutoPruneStats {
    pub fn total_touched(&self) -> usize {
        self.t3_deleted + self.live_deleted + self.otel_deleted + self.tool_payloads_stripped
    }
}

fn db_size_bytes(db_path: &Path) -> u64 {
    fs::metadata(db_path).map_or(0, |m| m.len())
}

fn query_auto_vacuum(conn: &Connection) -> i64 {
    conn.pragma_query_value(None, "auto_vacuum", |r| r.get(0)).unwrap_or(0)
}

fn auto_vacuum_name(v: i64) -> &'static str {
    match v {
        0 => "NONE",
        1 => "FULL",
        2 => "INCREMENTAL",
        _ => "UNKNOWN",
    }
}

pub fn run(db_path: &Path, opts: &PruneOpts) -> Result<PruneReport, String> {
    let now_ms = Timestamp::now().as_millisecond();
    run_at(db_path, opts, now_ms)
}

pub fn run_at(db_path: &Path, opts: &PruneOpts, now_ms: i64) -> Result<PruneReport, String> {
    let started = Instant::now();
    let cutoff_ms = now_ms - i64::from(opts.days.max(1)) * DAY_MS;
    let strip_cutoff_ms = now_ms - i64::from(opts.strip_tool_payload_days) * DAY_MS;
    let db_bytes_before = db_size_bytes(db_path);

    if !opts.apply {
        let conn = open_ro(db_path)?;
        let auto_vacuum = query_auto_vacuum(&conn);
        let t3_n: i64 = conn
            .query_row("SELECT COUNT(*) FROM t3_events WHERE ts_ms < ?1", [cutoff_ms], |r| r.get(0))
            .map_err(|e| e.to_string())?;
        let live_n: i64 = conn
            .query_row("SELECT COUNT(*) FROM live_events WHERE ts_ms < ?1", [cutoff_ms], |r| r.get(0))
            .map_err(|e| e.to_string())?;
        let otel_n: i64 = conn
            .query_row("SELECT COUNT(*) FROM otel_events WHERE ts_ms < ?1", [cutoff_ms], |r| r.get(0))
            .map_err(|e| e.to_string())?;
        // Count tool traces eligible for payload stripping that wouldn't already be deleted by `--days`.
        let (strip_n, strip_bytes): (i64, i64) = conn
            .query_row(
                "SELECT COUNT(*), COALESCE(SUM(LENGTH(payload_json)), 0)
                 FROM t3_events
                 WHERE event = 'provider.tool.trace'
                   AND ts_ms >= ?1 AND ts_ms < ?2
                   AND payload_json IS NOT NULL",
                params![cutoff_ms, strip_cutoff_ms],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .map_err(|e| e.to_string())?;
        let report = PruneReport {
            t3_deleted: t3_n.max(0) as usize,
            live_deleted: live_n.max(0) as usize,
            otel_deleted: otel_n.max(0) as usize,
            tool_payloads_stripped: strip_n.max(0) as usize,
            tool_payload_bytes: strip_bytes.max(0) as u64,
            auto_vacuum_before: auto_vacuum,
            auto_vacuum_after: auto_vacuum,
            db_bytes_before,
            db_bytes_after: db_bytes_before,
        };
        println!(
            "Dry-run prune (--days {}, --strip-tool-payload-days {}): db={} auto_vacuum={}",
            opts.days,
            opts.strip_tool_payload_days,
            fmt_bytes(db_bytes_before),
            auto_vacuum_name(auto_vacuum),
        );
        println!("  t3_events > {}d:                    {} row(s) to delete", opts.days, report.t3_deleted);
        println!("  live_events > {}d:                  {} row(s) to delete", opts.days, report.live_deleted);
        println!("  otel_events > {}d:                  {} row(s) to delete", opts.days, report.otel_deleted);
        println!(
            "  provider.tool.trace payload > {}d:  {} row(s) to strip ({})",
            opts.strip_tool_payload_days,
            report.tool_payloads_stripped,
            fmt_bytes(report.tool_payload_bytes),
        );
        if auto_vacuum != AUTO_VACUUM_INCREMENTAL {
            println!("  note: auto_vacuum is {}; pass `--apply --vacuum` once to switch to INCREMENTAL and reclaim space.", auto_vacuum_name(auto_vacuum));
        }
        println!("Re-run with `--apply` to execute (add `--vacuum` to compact immediately).");
        return Ok(report);
    }

    let mut conn = open_db(db_path)?;
    let _guard = lock_db(db_path)?;
    let auto_vacuum_before = query_auto_vacuum(&conn);

    // Measure payload bytes to strip before mutating.
    let tool_payload_bytes: u64 = conn
        .query_row(
            "SELECT COALESCE(SUM(LENGTH(payload_json)), 0)
             FROM t3_events
             WHERE event = 'provider.tool.trace'
               AND ts_ms >= ?1 AND ts_ms < ?2
               AND payload_json IS NOT NULL",
            params![cutoff_ms, strip_cutoff_ms],
            |r| r.get::<_, i64>(0),
        )
        .map_err(|e| e.to_string())?
        .max(0) as u64;

    let t3_deleted = delete_in_batches(
        &mut conn,
        "DELETE FROM t3_events WHERE id IN (SELECT id FROM t3_events WHERE ts_ms < ?1 LIMIT ?2)",
        cutoff_ms,
        DELETE_BATCH,
    )?;
    let live_deleted = delete_in_batches(
        &mut conn,
        "DELETE FROM live_events WHERE id IN (SELECT id FROM live_events WHERE ts_ms < ?1 LIMIT ?2)",
        cutoff_ms,
        DELETE_BATCH,
    )?;
    let otel_deleted = delete_in_batches(
        &mut conn,
        "DELETE FROM otel_events WHERE id IN (SELECT id FROM otel_events WHERE ts_ms < ?1 LIMIT ?2)",
        cutoff_ms,
        DELETE_BATCH,
    )?;
    let tool_payloads_stripped = delete_in_batches(
        &mut conn,
        "UPDATE t3_events SET payload_json = NULL
         WHERE id IN (
             SELECT id FROM t3_events
             WHERE event = 'provider.tool.trace' AND ts_ms < ?1 AND payload_json IS NOT NULL
             LIMIT ?2
         )",
        strip_cutoff_ms,
        STRIP_BATCH,
    )?;

    let vacuum_action = if opts.vacuum {
        retry_sqlite_busy(|| {
            if query_auto_vacuum(&conn) != AUTO_VACUUM_INCREMENTAL {
                conn.execute_batch("PRAGMA auto_vacuum = INCREMENTAL;")?;
            }
            conn.execute_batch("VACUUM; PRAGMA wal_checkpoint(TRUNCATE);")
        })
        .map_err(|e| format!("vacuum: {e}"))?;
        tighten_db_perms(db_path);
        "VACUUM + auto_vacuum=INCREMENTAL"
    } else if auto_vacuum_before == AUTO_VACUUM_INCREMENTAL {
        retry_sqlite_busy(|| conn.execute_batch("PRAGMA incremental_vacuum; PRAGMA wal_checkpoint(TRUNCATE);"))
            .map_err(|e| format!("incremental_vacuum: {e}"))?;
        "incremental_vacuum"
    } else {
        let _ = retry_sqlite_busy(|| conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);"));
        "skipped (auto_vacuum=NONE; run once with --vacuum)"
    };

    let auto_vacuum_after = query_auto_vacuum(&conn);
    drop(_guard);
    let db_bytes_after = db_size_bytes(db_path);

    let report = PruneReport {
        t3_deleted,
        live_deleted,
        otel_deleted,
        tool_payloads_stripped,
        tool_payload_bytes,
        auto_vacuum_before,
        auto_vacuum_after,
        db_bytes_before,
        db_bytes_after,
    };

    println!(
        "prune (--days {}, --strip-tool-payload-days {}): deleted t3={} live={} otel={}, stripped {} tool payload(s) ({}), reclaim={} | db {} -> {} (auto_vacuum {} -> {}) in {:.2}s",
        opts.days,
        opts.strip_tool_payload_days,
        report.t3_deleted,
        report.live_deleted,
        report.otel_deleted,
        report.tool_payloads_stripped,
        fmt_bytes(report.tool_payload_bytes),
        vacuum_action,
        fmt_bytes(report.db_bytes_before),
        fmt_bytes(report.db_bytes_after),
        auto_vacuum_name(report.auto_vacuum_before),
        auto_vacuum_name(report.auto_vacuum_after),
        started.elapsed().as_secs_f64(),
    );
    Ok(report)
}

fn delete_in_batches(conn: &mut Connection, sql: &str, cutoff_ms: i64, batch: u32) -> Result<usize, String> {
    let mut total = 0usize;
    loop {
        let n = retry_sqlite_busy(|| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let changed = tx.execute(sql, params![cutoff_ms, batch])?;
            tx.commit()?;
            Ok::<usize, rusqlite::Error>(changed)
        })
        .map_err(|e| e.to_string())?;
        total += n;
        if n < batch as usize {
            break;
        }
    }
    Ok(total)
}

/// Bounded maintenance step called during `traka sync`.
/// Uses O(1) `EXISTS` checks first so no-op syncs perform zero SQLite writes (leaving WAL untouched).
pub fn auto_prune_step(
    conn: &Connection,
    now_ms: i64,
    retention_days: Option<u32>,
    strip_tool_payload_days: u32,
    batch_limit: u32,
) -> rusqlite::Result<AutoPruneStats> {
    let mut stats = AutoPruneStats::default();
    let default_days = retention_days.unwrap_or(21).max(1);
    let cutoff_ms = now_ms - i64::from(default_days) * DAY_MS;
    let strip_cutoff_ms = now_ms - i64::from(strip_tool_payload_days) * DAY_MS;

    // 1. Strip bulky payload_json on older provider.tool.trace rows (keeping summary columns intact).
    let has_tool_payload: bool = conn.query_row(
        "SELECT EXISTS(
             SELECT 1 FROM t3_events
             WHERE event = 'provider.tool.trace' AND ts_ms < ?1 AND payload_json IS NOT NULL
             LIMIT 1
         )",
        [strip_cutoff_ms],
        |r| r.get(0),
    )?;
    if has_tool_payload {
        stats.tool_payloads_stripped = conn.execute(
            "UPDATE t3_events SET payload_json = NULL
             WHERE id IN (
                 SELECT id FROM t3_events
                 WHERE event = 'provider.tool.trace' AND ts_ms < ?1 AND payload_json IS NOT NULL
                 LIMIT ?2
             )",
            params![strip_cutoff_ms, batch_limit],
        )?;
    }

    // 2. Delete expired high-volume provider.tool.trace rows (or all t3_events if --prune-days was explicit).
    if retention_days.is_some() {
        let has_t3: bool = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM t3_events WHERE ts_ms < ?1 LIMIT 1)",
            [cutoff_ms],
            |r| r.get(0),
        )?;
        if has_t3 {
            stats.t3_deleted = conn.execute(
                "DELETE FROM t3_events WHERE id IN (SELECT id FROM t3_events WHERE ts_ms < ?1 LIMIT ?2)",
                params![cutoff_ms, batch_limit],
            )?;
        }
    } else {
        let has_tool_old: bool = conn.query_row(
            "SELECT EXISTS(
                 SELECT 1 FROM t3_events WHERE event = 'provider.tool.trace' AND ts_ms < ?1 LIMIT 1
             )",
            [cutoff_ms],
            |r| r.get(0),
        )?;
        if has_tool_old {
            stats.t3_deleted = conn.execute(
                "DELETE FROM t3_events WHERE id IN (
                     SELECT id FROM t3_events WHERE event = 'provider.tool.trace' AND ts_ms < ?1 LIMIT ?2
                 )",
                params![cutoff_ms, batch_limit],
            )?;
        }
    }

    // 3. Delete expired live_events.
    let has_live: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM live_events WHERE ts_ms < ?1 LIMIT 1)",
        [cutoff_ms],
        |r| r.get(0),
    )?;
    if has_live {
        stats.live_deleted = conn.execute(
            "DELETE FROM live_events WHERE id IN (SELECT id FROM live_events WHERE ts_ms < ?1 LIMIT ?2)",
            params![cutoff_ms, batch_limit],
        )?;
    }

    // 4. Delete expired otel_events.
    let has_otel: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM otel_events WHERE ts_ms < ?1 LIMIT 1)",
        [cutoff_ms],
        |r| r.get(0),
    )?;
    if has_otel {
        stats.otel_deleted = conn.execute(
            "DELETE FROM otel_events WHERE id IN (SELECT id FROM otel_events WHERE ts_ms < ?1 LIMIT ?2)",
            params![cutoff_ms, batch_limit],
        )?;
    }

    // 5. Reclaim pages incrementally only when rows were actually modified and auto_vacuum=INCREMENTAL.
    if stats.total_touched() > 0 && query_auto_vacuum(conn) == AUTO_VACUUM_INCREMENTAL {
        let _ = conn.execute_batch("PRAGMA incremental_vacuum(2000);");
    }

    Ok(stats)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seed_db(path: &Path, now_ms: i64, legacy_no_auto_vacuum: bool) {
        if legacy_no_auto_vacuum {
            // Simulate a pre-existing DB created with auto_vacuum = NONE.
            let c = Connection::open(path).unwrap();
            c.execute_batch("PRAGMA auto_vacuum = NONE; CREATE TABLE _seed(x INT); DROP TABLE _seed;").unwrap();
            drop(c);
        }
        let conn = open_db(path).unwrap();
        let big_payload = format!(r#"{{"toolName":"read_file","blob":"{}"}}"#, "x".repeat(4096));
        // Old rows (>21d) across all three tables
        for i in 0..20 {
            let old_ts = now_ms - (25 + i) * DAY_MS;
            conn.execute(
                "INSERT INTO t3_events (ts_ms, event, harness, session_id, duration_ms, payload_json)
                 VALUES (?1, 'provider.tool.trace', 'agy', 's-old', 42, ?2)",
                params![old_ts, &big_payload],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO live_events (ts_ms, harness, session_id, event, tool_name, duration_ms)
                 VALUES (?1, 'claude', 's-old', 'post-tool-use', 'Read', 15)",
                [old_ts],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO otel_events (ts_ms, harness, kind, name, attrs_json)
                 VALUES (?1, 'codex', 'log', 'codex.api_request', ?2)",
                params![old_ts, &big_payload],
            )
            .unwrap();
        }
        // Medium-age rows (5d old: inside 21d retention, outside 3d payload strip window)
        for i in 0..10 {
            let mid_ts = now_ms - (5 * DAY_MS + i * 1000);
            conn.execute(
                "INSERT INTO t3_events (ts_ms, event, harness, session_id, status, model, duration_ms, payload_json)
                 VALUES (?1, 'provider.tool.trace', 'agy', 's-mid', 'completed', 'neon', 77, ?2)",
                params![mid_ts, &big_payload],
            )
            .unwrap();
            // Non-tool trace row at 5d must keep its payload_json intact
            conn.execute(
                "INSERT INTO t3_events (ts_ms, event, harness, session_id, duration_ms, payload_json)
                 VALUES (?1, 'provider.turn.trace', 'grok', 's-mid', 99, '{\"keep\":true}')",
                [mid_ts],
            )
            .unwrap();
        }
        // Recent rows (1d old: kept completely intact including tool payload_json)
        let recent_ts = now_ms - DAY_MS;
        conn.execute(
            "INSERT INTO t3_events (ts_ms, event, harness, session_id, duration_ms, payload_json)
             VALUES (?1, 'provider.tool.trace', 'agy', 's-new', 12, ?2)",
            params![recent_ts, &big_payload],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO live_events (ts_ms, harness, session_id, event, tool_name, duration_ms)
             VALUES (?1, 'claude', 's-new', 'post-tool-use', 'Read', 5)",
            [recent_ts],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO otel_events (ts_ms, harness, kind, name)
             VALUES (?1, 'codex', 'log', 'codex.api_request')",
            [recent_ts],
        )
        .unwrap();
        conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);").unwrap();
    }

    #[test]
    fn prune_dry_run_apply_payload_strip_and_vacuum_enables_incremental() {
        let dir = std::env::temp_dir().join(format!("traka-prune-cmd-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("trace.db");
        let now_ms = 1_800_000_000_000i64;
        seed_db(&db_path, now_ms, true);

        // 1. Dry-run reports accurate counts and modifies nothing.
        let dry = run_at(
            &db_path,
            &PruneOpts { days: 21, strip_tool_payload_days: 3, apply: false, vacuum: false },
            now_ms,
        )
        .unwrap();
        assert_eq!(dry.t3_deleted, 20);
        assert_eq!(dry.live_deleted, 20);
        assert_eq!(dry.otel_deleted, 20);
        assert_eq!(dry.tool_payloads_stripped, 10);
        assert!(dry.tool_payload_bytes > 40_000);
        assert_eq!(dry.auto_vacuum_before, 0);

        // Verify dry-run left all rows untouched.
        let conn = open_ro(&db_path).unwrap();
        assert_eq!(conn.query_row("SELECT COUNT(*) FROM t3_events", [], |r| r.get::<_, i64>(0)).unwrap(), 41);
        drop(conn);

        // 2. Apply + --vacuum prunes old rows, strips >3d tool payloads, keeps summary columns,
        //    enables auto_vacuum=INCREMENTAL, and reduces DB file size.
        let applied = run_at(
            &db_path,
            &PruneOpts { days: 21, strip_tool_payload_days: 3, apply: true, vacuum: true },
            now_ms,
        )
        .unwrap();
        assert_eq!(applied.t3_deleted, 20);
        assert_eq!(applied.live_deleted, 20);
        assert_eq!(applied.otel_deleted, 20);
        assert_eq!(applied.tool_payloads_stripped, 10);
        assert_eq!(applied.auto_vacuum_before, 0);
        assert_eq!(applied.auto_vacuum_after, AUTO_VACUUM_INCREMENTAL);
        assert!(
            applied.db_bytes_after < applied.db_bytes_before,
            "expected vacuum to shrink DB: {} -> {}",
            applied.db_bytes_before,
            applied.db_bytes_after
        );

        let conn = open_ro(&db_path).unwrap();
        // 10 stripped mid-age tool traces + 10 mid-age turn traces + 1 recent tool trace = 21 rows
        assert_eq!(conn.query_row("SELECT COUNT(*) FROM t3_events", [], |r| r.get::<_, i64>(0)).unwrap(), 21);
        assert_eq!(conn.query_row("SELECT COUNT(*) FROM live_events", [], |r| r.get::<_, i64>(0)).unwrap(), 1);
        assert_eq!(conn.query_row("SELECT COUNT(*) FROM otel_events", [], |r| r.get::<_, i64>(0)).unwrap(), 1);
        // Summary columns on stripped tool trace rows remain intact while payload_json is NULL.
        let (stripped_ok, stripped_null): (i64, i64) = conn
            .query_row(
                "SELECT COUNT(*), COUNT(*) FILTER (WHERE payload_json IS NULL)
                 FROM t3_events WHERE session_id = 's-mid' AND event = 'provider.tool.trace' AND duration_ms = 77 AND model = 'neon'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!((stripped_ok, stripped_null), (10, 10));
        // Turn trace payload_json at 5d and recent tool trace payload_json at 1d stay intact.
        assert_eq!(
            conn.query_row(
                "SELECT COUNT(*) FROM t3_events WHERE event = 'provider.turn.trace' AND payload_json IS NOT NULL",
                [],
                |r| r.get::<_, i64>(0),
            )
            .unwrap(),
            10
        );
        assert_eq!(
            conn.query_row(
                "SELECT COUNT(*) FROM t3_events WHERE session_id = 's-new' AND payload_json IS NOT NULL",
                [],
                |r| r.get::<_, i64>(0),
            )
            .unwrap(),
            1
        );
        drop(conn);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn auto_prune_step_is_zero_write_when_clean_and_bounded_when_dirty() {
        let dir = std::env::temp_dir().join(format!("traka-autoprune-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("trace.db");
        let now_ms = 1_800_000_000_000i64;
        let conn = open_db(&db_path).unwrap();
        conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);").unwrap();
        let wal_path = Path::new(&format!("{}-wal", db_path.display())).to_path_buf();
        assert_eq!(fs::metadata(&wal_path).map_or(0, |m| m.len()), 0);

        // Clean DB: zero writes, WAL stays 0 bytes.
        let s0 = auto_prune_step(&conn, now_ms, None, 3, 5000).unwrap();
        assert_eq!(s0.total_touched(), 0);
        assert_eq!(fs::metadata(&wal_path).map_or(0, |m| m.len()), 0);
        drop(conn);

        // Seed dirty rows and verify bounded cleanup.
        seed_db(&db_path, now_ms, false);
        let conn = open_db(&db_path).unwrap();
        let s1 = auto_prune_step(&conn, now_ms, None, 3, 5).unwrap();
        assert_eq!(s1.tool_payloads_stripped, 5);
        assert_eq!(s1.t3_deleted, 5);
        assert_eq!(s1.live_deleted, 5);
        assert_eq!(s1.otel_deleted, 5);
        drop(conn);
        fs::remove_dir_all(&dir).unwrap();
    }
}
