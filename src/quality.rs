use std::path::Path;

use clap::Args;
use rusqlite::{params, Connection};
use serde_json::{json, Value};

use crate::report::query_rows;

#[derive(Args)]
pub struct Options {
    #[arg(long,default_value_t=7,value_parser=clap::value_parser!(i64).range(1..=3650))]
    days: i64,
    /// Include the most recent completed runs with IDs for rating.
    #[arg(long, default_value_t=0,value_parser=clap::value_parser!(i64).range(0..=100))]
    recent: i64,
    /// Exact completed T3 run ID.
    #[arg(long)]
    run: Option<String>,
    #[arg(long,requires="run",value_parser=["first-pass","reworked","rejected"])]
    rate: Option<String>,
    #[arg(long,requires="run",value_parser=["design","motion","engineering","handoff","control"])]
    trial: Option<String>,
    /// Remove a local rating and trial assignment.
    #[arg(long,requires="run",conflicts_with_all=["rate","trial"])]
    clear: bool,
}

fn sid_hash(s: &str) -> String {
    let bytes = ring::digest::digest(&ring::digest::SHA256, s.as_bytes());
    bytes.as_ref()[..6]
        .iter()
        .map(|n| format!("{n:02x}"))
        .collect()
}

fn rate(c: &Connection, opts: &Options) -> rusqlite::Result<()> {
    if let Some(id) = opts.run.as_ref() {
        if opts.clear {
            c.execute("DELETE FROM task_ratings WHERE run_id=?1", [id])?;
        } else if opts.rate.is_some() || opts.trial.is_some() {
            c.execute(
                "INSERT INTO task_ratings(run_id,rating,trial) VALUES (?1,?2,?3)
                ON CONFLICT(run_id) DO UPDATE SET rating=coalesce(excluded.rating,rating),
                trial=coalesce(excluded.trial,trial)",
                params![id, opts.rate, opts.trial],
            )?;
        }
    }
    Ok(())
}

pub fn run(home: &Path, path: &Path, opts: Options) -> Result<(), Box<dyn std::error::Error>> {
    // Never attach the live install to a writable connection.
    let t3 = crate::report::open_ro(&home.join(".t3/userdata/statev2.sqlite"))?;
    if let Some(id) = &opts.run {
        if !opts.clear && !t3.query_row(
            "SELECT EXISTS(SELECT 1 FROM orchestration_v2_projection_runs WHERE run_id=?1 AND status='completed')",
            [id], |r|r.get::<_,bool>(0))? {
            return Err("expected a completed T3 run ID".into());
        }
    }
    let mut c = if opts.rate.is_some() || opts.trial.is_some() || opts.clear {
        crate::db::open_db(path)?
    } else {
        crate::report::open_ro(path)?
    };
    init(&c)?;
    let since = jiff::Timestamp::now().as_millisecond() - opts.days * 86400000;
    let cutoff = jiff::Timestamp::from_millisecond(since)?.to_string();
    // Only metadata crosses the boundary. Never select messages, tool output or titles.
    let tx = c.transaction()?;
    {
        let mut tasks = tx.prepare("INSERT INTO tasks VALUES(?,?,?,?,?,?,?)")?;
        let mut source=t3.prepare("SELECT r.run_id,r.thread_id,json_extract(r.payload_json,'$.modelSelection.model'),
          CAST(unixepoch(r.requested_at,'subsec')*1000 AS INTEGER),CAST(unixepoch(r.completed_at,'subsec')*1000 AS INTEGER),
          json_extract(t.payload_json,'$.nativeThreadRef.nativeId'),r.status='completed'
          FROM orchestration_v2_projection_runs r LEFT JOIN orchestration_v2_projection_provider_threads t
          USING(provider_thread_id) WHERE r.requested_at>=?1 OR r.run_id=?2")?;
        let mut rs = source.query(params![cutoff, opts.run])?;
        while let Some(r) = rs.next()? {
            let sid = r.get::<_, Option<String>>(5)?.map(|s| sid_hash(&s));
            tasks.execute(params![
                r.get::<_, rusqlite::types::Value>(0)?,
                r.get::<_, rusqlite::types::Value>(1)?,
                r.get::<_, rusqlite::types::Value>(2)?,
                r.get::<_, rusqlite::types::Value>(3)?,
                r.get::<_, rusqlite::types::Value>(4)?,
                sid,
                r.get::<_, rusqlite::types::Value>(6)?
            ])?;
        }
        let mut links = tx.prepare("INSERT INTO links VALUES(?,?,?,?)")?;
        let mut source=t3.prepare("SELECT run_id,child_thread_id,CAST(unixepoch(started_at,'subsec')*1000 AS INTEGER),
            CAST(unixepoch(completed_at,'subsec')*1000 AS INTEGER) FROM orchestration_v2_projection_subagents
            WHERE origin='app_owned' AND started_at>=?1")?;
        let mut rs = source.query([&cutoff])?;
        while let Some(r) = rs.next()? {
            links.execute(params![
                r.get::<_, rusqlite::types::Value>(0)?,
                r.get::<_, rusqlite::types::Value>(1)?,
                r.get::<_, rusqlite::types::Value>(2)?,
                r.get::<_, rusqlite::types::Value>(3)?
            ])?;
        }
        let mut turns = tx.prepare("INSERT INTO attempts VALUES(?,?)")?;
        let mut source=t3.prepare("SELECT p.provider_turn_id,run_id FROM orchestration_v2_projection_provider_turns p
            JOIN orchestration_v2_projection_run_attempts ON attempt_id=run_attempt_id WHERE started_at>=?1")?;
        let mut rs = source.query([&cutoff])?;
        while let Some(r) = rs.next()? {
            turns.execute(params![
                r.get::<_, rusqlite::types::Value>(0)?,
                r.get::<_, rusqlite::types::Value>(1)?
            ])?;
        }
    }
    rate(&tx, &opts)?;
    tx.commit()?;
    let report = report(&c, since, &opts)?;
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(())
}

fn init(c: &Connection) -> rusqlite::Result<()> {
    c.execute_batch("CREATE TEMP TABLE tasks(id TEXT PRIMARY KEY,thread TEXT,model TEXT,start INTEGER,finish INTEGER,sid TEXT,completed INTEGER);
        CREATE TEMP TABLE links(parent TEXT,child TEXT,started INTEGER,finished INTEGER);
        CREATE INDEX links_by_parent ON links(parent);
        CREATE TEMP TABLE attempts(turn TEXT PRIMARY KEY,run TEXT);")
}

fn report(c: &Connection, since: i64, opts: &Options) -> rusqlite::Result<Value> {
    c.execute(
        "CREATE TEMP TABLE usage AS SELECT a.run, count(*) turns,
        sum(CASE WHEN json_extract(e.payload_json,'$.turnTokenUsage.usageStatus')='complete'
             THEN max(0,e.input_tok-e.cache_read_tok) END) fresh,
        count(*) FILTER (WHERE json_extract(e.payload_json,'$.turnTokenUsage.usageStatus')='complete'
            AND e.input_tok IS NOT NULL AND e.cache_read_tok IS NOT NULL) complete
        FROM attempts a LEFT JOIN (
          SELECT turn_id,input_tok,cache_read_tok,payload_json FROM t3_events
          WHERE event='provider.turn.trace' AND ts_ms>=?1 GROUP BY turn_id HAVING count(*)=1
        ) e ON e.turn_id=a.turn GROUP BY a.run",
        [since],
    )?;
    c.execute_batch("CREATE INDEX tasks_by_thread ON tasks(thread,start);
      CREATE TEMP TABLE edges AS SELECT l.parent,t.id FROM links l LEFT JOIN tasks t
          ON t.thread=l.child AND t.start BETWEEN l.started-1000 AND coalesce(l.finished,9223372036854774807)+1000;
      CREATE INDEX children ON edges(parent);
      CREATE INDEX roots ON edges(id);
      CREATE INDEX usage_run ON usage(run);
      CREATE TEMP TABLE proofs AS
        SELECT t.id, g.ts_ms, g.id event_id, g.outcome, g.reason,
            row_number() OVER (PARTITION BY t.id ORDER BY g.ts_ms DESC,g.id DESC) AS latest
        FROM tasks t JOIN guard_decisions g ON g.session_id=t.sid AND g.ts_ms BETWEEN t.start AND t.finish
        WHERE g.hook='verification-stop';
      CREATE INDEX proofs_by_task ON proofs(id,latest);
      CREATE TEMP TABLE checks AS
        SELECT t.id, g.ts_ms, g.id event_id, g.outcome,
            row_number() OVER (PARTITION BY t.id ORDER BY g.ts_ms DESC,g.id DESC) AS latest,
            max(g.outcome='fail') OVER (PARTITION BY t.id) AS had_failure
        FROM tasks t JOIN guard_decisions g ON g.session_id=t.sid AND g.ts_ms BETWEEN t.start AND t.finish
        WHERE g.hook='verify' AND (
            (g.outcome='allow' AND g.reason IN ('successful-check','runner-successful-check')) OR
            (g.outcome='fail' AND g.reason IN ('no-successful-check','focused-test-failed')) OR
            (g.outcome='unknown' AND g.reason='terminated'));
      CREATE INDEX checks_by_task ON checks(id,latest);
      CREATE TEMP TABLE results AS WITH RECURSIVE tree(root,id) AS (
          SELECT id,id FROM tasks WHERE completed AND (NOT EXISTS (SELECT 1 FROM edges WHERE edges.id=tasks.id)
              OR EXISTS(SELECT 1 FROM task_ratings WHERE run_id=tasks.id))
          UNION SELECT tree.root,e.id FROM tree JOIN edges e ON tree.id=e.parent
      ), costs AS (SELECT root,count(*)-1 children,
          CASE WHEN count(*)=count(u.fresh) AND min(u.turns=u.complete)=1 THEN sum(u.fresh) END fresh
          FROM tree LEFT JOIN usage u ON u.run=tree.id GROUP BY root)
      SELECT t.id,t.model,t.start,t.finish-t.start elapsed_ms,children,fresh,r.rating,r.trial,
          CASE WHEN ck.outcome='fail' THEN 'failed'
               WHEN ck.outcome='unknown' THEN 'stopped'
               WHEN ck.had_failure THEN 'recovered'
               WHEN ck.outcome='allow' THEN 'clean' END check_result,
          p.reason evidence,
          CASE WHEN r.rating IS NULL AND (p.ts_ms,p.event_id) > (ck.ts_ms,ck.event_id)
            AND NOT EXISTS (SELECT 1 FROM guard_decisions g WHERE g.session_id=t.sid
                AND g.hook='verify' AND g.outcome='unknown' AND g.ts_ms BETWEEN ck.ts_ms AND t.finish
                AND (g.ts_ms,g.id) > (ck.ts_ms,ck.event_id)) THEN
            CASE WHEN ck.outcome='allow' AND p.outcome='allow' AND p.reason IN ('tested-tree','checked-tree')
                 THEN CASE WHEN ck.had_failure THEN 'reworked' ELSE 'first-pass' END
                 WHEN ck.outcome='fail' AND p.outcome='unknown' AND p.reason='unverified-tree'
                 THEN 'unresolved' END END auto_rating
          FROM costs JOIN tasks t ON t.id=costs.root
          LEFT JOIN proofs p ON p.id=t.id AND p.latest=1
          LEFT JOIN checks ck ON ck.id=t.id AND ck.latest=1 LEFT JOIN task_ratings r ON r.run_id=t.id;")?;
    let summary=query_rows(c,"WITH ranked AS (SELECT *,
        row_number() OVER (PARTITION BY model,trial ORDER BY fresh NULLS LAST) fr,
        count(fresh) OVER (PARTITION BY model,trial) nf,
        row_number() OVER (PARTITION BY model,trial ORDER BY elapsed_ms NULLS LAST) er,
        count(elapsed_ms) OVER (PARTITION BY model,trial) ne
        FROM results)
        SELECT model,trial,count(*) runs,count(rating) reviewed,count(fresh) metered,
        count(auto_rating) auto_rated,
        count(*) FILTER (WHERE auto_rating='first-pass') auto_first_pass,
        count(*) FILTER (WHERE auto_rating='reworked') auto_reworked,
        count(*) FILTER (WHERE auto_rating='unresolved') auto_unresolved,
        count(fresh) FILTER (WHERE auto_rating IS NOT NULL) auto_metered,
        sum(fresh) FILTER (WHERE auto_rating IS NOT NULL) /
            nullif(count(fresh) FILTER (WHERE auto_rating IN ('first-pass','reworked')),0) auto_fresh_per_pass,
        count(*) FILTER (WHERE check_result='clean') clean_checks,
        count(*) FILTER (WHERE check_result='recovered') recovered_checks,
        count(*) FILTER (WHERE check_result='failed') failed_checks,
        count(*) FILTER (WHERE check_result='stopped') stopped_checks,
        count(*) FILTER (WHERE check_result IS NULL) unobserved_checks,
        round(avg(fresh) FILTER (WHERE check_result IN ('clean','recovered')),0) avg_fresh_passing,
        count(fresh) FILTER (WHERE check_result IN ('clean','recovered')) metered_passing,
        round(100.0*avg(rating='first-pass'),1) first_pass_pct,
        round(100.0*avg(rating='reworked'),1) rework_pct,
        count(evidence) observed_stops,round(100.0*avg(evidence='tested-tree'),1) tested_pct,
        round(100.0*avg(evidence IN ('tested-tree','checked-tree')),1) checked_pct,
        round(avg(elapsed_ms)/1000.0,1) avg_seconds,round(avg(fresh),0) avg_fresh,
        avg(elapsed_ms) FILTER (WHERE er IN ((ne+1)/2,(ne+2)/2))/1000.0 median_seconds,
        avg(fresh) FILTER (WHERE fr IN ((nf+1)/2,(nf+2)/2)) median_fresh,
        CASE WHEN count(rating)=count(fresh) FILTER (WHERE rating IS NOT NULL)
             THEN sum(fresh) FILTER (WHERE rating IS NOT NULL)/nullif(sum(rating!='rejected'),0) END fresh_per_accepted
        FROM ranked GROUP BY model,trial ORDER BY runs DESC,model,trial",[])?;
    let recent = query_rows(
        c,
        "SELECT id,datetime(start/1000,'unixepoch','localtime') started,model,trial,rating,auto_rating,elapsed_ms,children,fresh,evidence,check_result FROM results
        WHERE ?1 IS NULL OR id=?1 ORDER BY start DESC LIMIT ?2",
        params![opts.run, if opts.run.is_some() { 1 } else { opts.recent }],
    )?;
    Ok(json!({"days":opts.days,"summary":summary,"recent":recent}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auto_ratings_require_a_matching_final_tree_and_yield_to_reviews() {
        let c = crate::db::open_db(Path::new(":memory:")).unwrap();
        init(&c).unwrap();
        for (sid, checks, proof) in [
            ("clean", "p", "checked-tree"),
            ("fixed", "fp", "tested-tree"),
            ("failed", "pf", "unverified-tree"),
            ("conflict", "p", "unverified-tree"),
            ("stop", "ps", "tested-tree"),
            ("ambiguous", "fu", "unverified-tree"),
            ("old", "p", "tested-tree"),
            ("none", "", "tested-tree"),
            ("manual", "p", "tested-tree"),
        ] {
            c.execute("INSERT INTO tasks VALUES (?1,?1,'model',1,10,?1,1)", [sid])
                .unwrap();
            c.execute("INSERT INTO attempts VALUES (?1,?1)", [sid])
                .unwrap();
            c.execute(r#"INSERT INTO t3_events(ts_ms,event,turn_id,input_tok,cache_read_tok,payload_json)
                VALUES (1,'provider.turn.trace',?1,25,5,'{"turnTokenUsage":{"usageStatus":"complete"}}')"#, [sid]).unwrap();
            let event = |ts: usize, hook: &str, outcome: &str, reason: &str| {
                c.execute("INSERT INTO guard_decisions(ts_ms,client,hook,outcome,reason,session_id,dedupe_key)
                    VALUES(?1,'codex',?2,?3,?4,?5,?5||?1)", params![ts,hook,outcome,reason,sid]).unwrap();
            };
            for (i, check) in checks.chars().enumerate() {
                let (outcome, reason) = match check {
                    'p' => ("allow", "successful-check"),
                    'f' => ("fail", "no-successful-check"),
                    'u' => ("unknown", "runner-no-proof"),
                    _ => ("unknown", "terminated"),
                };
                event(i + 2, "verify", outcome, reason);
            }
            event(
                if sid == "old" { 1 } else { 9 },
                "verification-stop",
                if proof == "unverified-tree" {
                    "unknown"
                } else {
                    "allow"
                },
                proof,
            );
        }
        c.execute(
            "INSERT INTO task_ratings(run_id,rating) VALUES ('manual','rejected')",
            [],
        )
        .unwrap();
        let opts = Options {
            days: 7,
            recent: 10,
            run: None,
            rate: None,
            trial: None,
            clear: false,
        };
        let r = report(&c, 0, &opts).unwrap();
        let s = &r["summary"][0];
        assert_eq!(s["auto_rated"], 3);
        assert_eq!(s["auto_first_pass"], 1);
        assert_eq!(s["auto_reworked"], 1);
        assert_eq!(s["auto_unresolved"], 1);
        assert_eq!(s["auto_fresh_per_pass"], 30);
        assert_eq!(s["reviewed"], 1);
        assert!(s["fresh_per_accepted"].is_null());
        for row in r["recent"].as_array().unwrap() {
            let expected = match row["id"].as_str().unwrap() {
                "clean" => json!("first-pass"),
                "fixed" => json!("reworked"),
                "failed" => json!("unresolved"),
                _ => Value::Null,
            };
            assert_eq!(row["auto_rating"], expected, "{}", row["id"]);
        }
    }

    #[test]
    fn review_is_explicit_includes_child_usage_and_clears() {
        let c = crate::db::open_db(Path::new(":memory:")).unwrap();
        init(&c).unwrap();
        c.execute_batch(
            r#"INSERT INTO tasks VALUES ('a','t','model',1,10,'hash',1),
            ('b','other','worker',2,8,'child',1),('c','third','model',20,30,'hash',1);
            INSERT INTO links VALUES ('a','other',2,8);
            INSERT INTO attempts VALUES ('ta','a'),('tb','b'),('tc','c'),('tc2','c');
            INSERT INTO guard_decisions(ts_ms,client,hook,outcome,reason,session_id,dedupe_key)
            VALUES(9,'codex','verification-stop','allow','tested-tree','hash','unique'),
            (4,'codex','verify','fail','focused-test-failed','hash','first'),
            (6,'codex','verify','allow','runner-successful-check','hash','second'),
            (7,'codex','verify','unknown','runner-no-proof','hash','ignored'),
            (12,'codex','verify','fail','no-successful-check','hash','outside'),
            (21,'codex','verify','unknown','terminated','hash','stopped');
            INSERT INTO t3_events(ts_ms,event,turn_id,input_tok,cache_read_tok,payload_json) VALUES
            (1,'provider.turn.trace','ta',200,110,'{"turnTokenUsage":{"usageStatus":"complete"}}'),
            (3,'provider.turn.trace','tc',41,11,'{"turnTokenUsage":{"usageStatus":"complete"}}'),
            (4,'provider.turn.trace','tc2',40,NULL,'{"turnTokenUsage":{"usageStatus":"complete"}}'),
            (2,'provider.turn.trace','tb',40,10,'{"turnTokenUsage":{"usageStatus":"complete"}}');"#,
        )
        .unwrap();
        let mut opts = Options {
            days: 7,
            run: Some("a".into()),
            rate: Some("first-pass".into()),
            trial: None,
            clear: false,
            recent: 0,
        };
        rate(&c, &opts).unwrap();
        let r = report(&c, 0, &opts).unwrap();
        let s = &r["summary"][0];
        assert_eq!(s["runs"], 2);
        assert_eq!(s["reviewed"], 1);
        assert_eq!(s["recovered_checks"], 1);
        assert_eq!(s["stopped_checks"], 1);
        assert_eq!(s["failed_checks"], 0);
        assert_eq!(s["avg_fresh_passing"], 120.0);
        assert_eq!(r["recent"][0]["check_result"], "recovered");
        assert_eq!(s["observed_stops"], 1);
        assert_eq!(s["metered"], 1);
        assert_eq!(s["fresh_per_accepted"], 120);
        assert_eq!(s["median_fresh"], 120.0);
        assert_eq!(s["median_seconds"], 0.0095);
        assert_eq!(s["first_pass_pct"], 100.0);
        opts.clear = true;
        rate(&c, &opts).unwrap();
        assert_eq!(
            c.query_row("select count(*) from task_ratings", [], |r| r
                .get::<_, i64>(0))
                .unwrap(),
            0
        );
    }
}
