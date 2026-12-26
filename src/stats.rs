//! Read-only, windowed summaries for stats and friction.
use std::path::Path;

use clap::Args;
use jiff::Timestamp;
use rusqlite::{params, Connection, Result};
use serde_json::{json, Map, Value};

use crate::report::{open_ro, print_table, query_rows};

#[derive(Args)]
pub struct Window {
    #[arg(long, default_value_t = 7, value_parser = clap::value_parser!(u32).range(1..))]
    days: u32,
    #[arg(long, default_value = "all", value_parser = ["all", "claude", "codex", "agy"])]
    harness: String,
    #[arg(long)]
    json: bool,
}

const DAY: i64 = 86_400_000;
const TIME: &str = "ts_ms >= ?1 AND ts_ms < ?2";
const HARNESS: &str = "(?3 IS NULL OR harness = ?3)";
const CLIENT: &str = "(?3 IS NULL OR client = ?3)";
const BLOCK: &str = "outcome='deny'";
// Guard logs may use an opaque session ID shared only with the decision log.
const COMPACT_HARNESS: &str = "(?3 IS NULL OR ?3 = COALESCE(
    (SELECT MIN(harness) FROM sessions WHERE id IN (g.session_id, 'claude:' || g.session_id,
       'codex:' || g.session_id, 'agy:' || g.session_id) HAVING MIN(harness)=MAX(harness)),
    (SELECT MIN(client) FROM guard_decisions WHERE session_id=g.session_id HAVING MIN(client)=MAX(client))))";
const CACHE_PCT: &str = "100.0 * SUM(cache_read_tok) / SUM(input_tok + cache_read_tok + cache_write_5m_tok + cache_write_1h_tok)";
const FINISHED: &str = "event='mcp.delegated_task.finished'";
const NOT_COMPLETED: &str = "100.0 * AVG(status IS NOT 'completed')";
const MEDIAN: &str = "AVG(duration_ms) FILTER (WHERE rn IN ((n+1)/2,(n+2)/2))";
const P95: &str = "MAX(duration_ms) FILTER (WHERE rn=(95*n+99)/100)";

fn period(
    conn: &Connection,
    start: i64,
    end: i64,
    harness: Option<&str>,
) -> Result<Map<String, Value>> {
    let mut out = Map::new();
    for sql in [
        format!("SELECT COUNT(*) sessions FROM sessions WHERE started_ms >= ?1 AND started_ms < ?2 AND {HARNESS}"),
        format!("SELECT COALESCE(SUM(n),0) turns, COALESCE(SUM(input_tok),0) input_tokens,
            COALESCE(SUM(fresh),0) fresh_input_tokens, COALESCE(SUM(drops),0) fresh_at_cache_drop,
            COALESCE(SUM(cached),0) cache_read_tokens, COALESCE(SUM(output),0) output_tokens,
            100.0*SUM(cached)/SUM(fresh+cached) cache_hit_pct, COALESCE(SUM(busts),0) cache_busts
            FROM temp.turn_totals WHERE {TIME} AND {HARNESS}"),
        format!("SELECT COALESCE(SUM(n),0) tool_calls, 100.0*(1.0*SUM(errors)/SUM(n)) tool_error_pct
            FROM temp.tool_totals WHERE {TIME} AND {HARNESS}"),
        format!("SELECT COUNT(*) FILTER (WHERE {BLOCK}) nope_blocks,
            COUNT(*) FILTER (WHERE outcome='nudge') nope_nudges,
            COUNT(*) FILTER (WHERE outcome IN ('fail','failure')) nope_failures,
            COUNT(*) FILTER (WHERE hook='verify' AND outcome='unknown') verification_unknown
            FROM guard_decisions WHERE {TIME} AND {CLIENT}"),
        format!("WITH counts AS (SELECT
            (SELECT COUNT(*) FROM compactions WHERE {TIME} AND {HARNESS}) native_compactions,
            COUNT(*) guard_compactions, COUNT(*) FILTER (WHERE EXISTS (
                SELECT 1 FROM compactions c WHERE c.ts_ms BETWEEN g.ts_ms-5000 AND g.ts_ms+5000
                  AND c.session_id IN (g.session_id,'claude:'||g.session_id,'agy:'||g.session_id,'codex:'||g.session_id)
                  AND (?3 IS NULL OR c.harness=?3))) matched_compactions
            FROM guard_compactions g WHERE {TIME} AND {COMPACT_HARNESS})
            SELECT *, native_compactions+guard_compactions-matched_compactions compactions FROM counts"),
        format!("SELECT COUNT(*) delegations, {NOT_COMPLETED} delegation_non_completed_pct,
            {MEDIAN} delegation_median_ms, {P95} delegation_p95_ms FROM (
                SELECT status,duration_ms, ROW_NUMBER() OVER (ORDER BY duration_ms NULLS LAST) rn,
                    COUNT(duration_ms) OVER () n FROM temp.delegation_events WHERE {TIME} AND {HARNESS})"),
    ] {
        let rows = query_rows(conn, &sql, params![start, end, harness])?;
        if let Some(Value::Object(row)) = rows.into_iter().next() { out.extend(row); }
    }
    Ok(out)
}

fn comparison(
    conn: &Connection,
    start: i64,
    now: i64,
    span: i64,
    harness: Option<&str>,
) -> Result<Value> {
    let current = period(conn, start, now + 1, harness)?;
    let prior = period(conn, start - span, start, harness)?;
    let mut delta = Map::new();
    for (metric, c) in &current {
        let p = &prior[metric];
        let change = if let (Some(a), Some(b)) = (c.as_i64(), p.as_i64()) {
            json!(a - b)
        } else {
            json!(c.as_f64().zip(p.as_f64()).map(|(a, b)| a - b))
        };
        delta.insert(metric.clone(), change);
    }
    Ok(json!({"current":current, "prior":prior, "delta":delta}))
}

fn stats(conn: &Connection, now: i64, days: u32, harness: Option<&str>) -> Result<Value> {
    let span = i64::from(days) * DAY;
    let start = now - span;
    // Scan each large table once. Keep counts so ratios stay weighted across harnesses.
    conn.execute_batch(
        "DROP TABLE IF EXISTS temp.turn_totals;
         DROP TABLE IF EXISTS temp.tool_totals;
         DROP TABLE IF EXISTS temp.delegation_events;",
    )?;
    let bounds = params![start - span, start, now];
    conn.execute("CREATE TEMP TABLE turn_totals AS
        SELECT harness,MIN(ts_ms) ts_ms,COUNT(*) n,SUM(input_tok) input_tok,
        SUM(input_tok+cache_write_5m_tok+cache_write_1h_tok) fresh,
        SUM(input_tok+cache_write_5m_tok+cache_write_1h_tok) FILTER (WHERE bust_reason IN ('mid_session_bust','ttl_gap')) drops,
        SUM(cache_read_tok) cached,SUM(output_tok) output,COUNT(*) FILTER (WHERE bust_reason!='cold') busts
        FROM turns WHERE ts_ms BETWEEN ?1 AND ?3 GROUP BY harness,ts_ms>=?2",bounds)?;
    conn.execute("CREATE TEMP TABLE tool_totals AS
        SELECT harness,MIN(ts_ms) ts_ms,COUNT(*) n,SUM(is_error) errors
        FROM tool_calls WHERE ts_ms BETWEEN ?1 AND ?3 GROUP BY harness,ts_ms>=?2",bounds)?;
    conn.execute(
        &format!(
            "CREATE TEMP TABLE delegation_events AS
             SELECT ts_ms, harness, status, duration_ms
             FROM t3_events WHERE {FINISHED} AND ts_ms BETWEEN ?1 AND ?2 AND {HARNESS}"
        ),
        params![start - span, now, harness],
    )?;
    let total = comparison(conn, start, now, span, harness)?;
    let mut harnesses = Map::new();
    for h in ["claude", "codex", "agy"] {
        if harness.is_none_or(|filter| filter == h) {
            let values = if harness.is_some() {
                total.clone()
            } else {
                comparison(conn, start, now, span, Some(h))?
            };
            harnesses.insert(h.into(), values);
        }
    }
    Ok(
        json!({"days":days, "harness":harness.unwrap_or("all"), "now_ms":now, "current_start_ms":start,
        "prior_start_ms":start-span, "total":total, "harnesses":harnesses}),
    )
}

fn friction(
    conn: &Connection,
    now: i64,
    days: u32,
    harness: Option<&str>,
    limit: i64,
) -> Result<Value> {
    let start = now - i64::from(days) * DAY;
    let mut sections = Map::new();
    let slow = format!("WITH ranked AS (
        SELECT tool_name, duration_ms, ROW_NUMBER() OVER (PARTITION BY tool_name ORDER BY duration_ms) rn,
          COUNT(*) OVER (PARTITION BY tool_name) n FROM tool_calls WHERE {TIME} AND {HARNESS} AND duration_ms IS NOT NULL)
        SELECT tool_name, COUNT(*) timed_calls, AVG(duration_ms) avg_ms, {P95} p95_ms FROM ranked GROUP BY tool_name");
    for (name, sql) in [
        ("guard_blocks", format!("SELECT client,hook,outcome,reason,COUNT(*) blocks FROM guard_decisions
            WHERE {TIME} AND {CLIENT} AND {BLOCK} GROUP BY client,hook,outcome,reason ORDER BY blocks DESC,client,hook,outcome,reason")),
        ("denied_sessions", format!("SELECT client,session_id,COUNT(*) denies FROM guard_decisions
            WHERE {TIME} AND {CLIENT} AND outcome='deny' AND NULLIF(session_id,'') IS NOT NULL
            GROUP BY client,session_id ORDER BY denies DESC,client,session_id")),
        ("failing_tools", format!("SELECT tool_name,COUNT(*) calls,SUM(is_error) errors,100.0*AVG(is_error) error_pct
            FROM tool_calls WHERE {TIME} AND {HARNESS} GROUP BY tool_name HAVING errors>0 ORDER BY errors DESC,error_pct DESC,tool_name")),
        ("slow_tools_avg", format!("{slow} ORDER BY avg_ms DESC,p95_ms DESC,tool_name")),
        ("slow_tools_p95", format!("{slow} ORDER BY p95_ms DESC,avg_ms DESC,tool_name")),
        ("cache_busts", format!("SELECT bust_reason,COUNT(*) busts FROM turns WHERE {TIME} AND {HARNESS} AND bust_reason IS NOT NULL
            GROUP BY bust_reason ORDER BY busts DESC,bust_reason")),
        ("duplicate_reads", format!("WITH reads AS (
            SELECT read_path,COUNT(*)-1 repeats FROM tool_calls WHERE {TIME} AND {HARNESS} AND read_path IS NOT NULL
            GROUP BY harness,session_id,read_path HAVING COUNT(*)>1)
            SELECT read_path,SUM(repeats) duplicate_reads FROM reads GROUP BY read_path ORDER BY duplicate_reads DESC,read_path")),
        ("auto_compactions", format!("SELECT cwd,COUNT(*) compactions FROM guard_compactions g
            WHERE {TIME} AND {COMPACT_HARNESS} AND trigger='auto' GROUP BY cwd ORDER BY compactions DESC,cwd")),
        ("delegation_status", format!("SELECT status,COUNT(*) delegations FROM t3_events
            WHERE {TIME} AND {HARNESS} AND {FINISHED} GROUP BY status ORDER BY delegations DESC,status")),
        ("delegation_models", format!("WITH ranked AS (
            SELECT harness,model,status,duration_ms,ROW_NUMBER() OVER (PARTITION BY harness,model ORDER BY duration_ms NULLS LAST) rn,
                COUNT(duration_ms) OVER (PARTITION BY harness,model) n FROM t3_events WHERE {TIME} AND {HARNESS} AND {FINISHED})
            SELECT harness,model,COUNT(*) delegations,{NOT_COMPLETED} non_completed_pct,{MEDIAN} median_ms,{P95} p95_ms
            FROM ranked GROUP BY harness,model ORDER BY delegations DESC,harness,model")),
        ("permissions", format!("SELECT harness,tool_name,COUNT(*) requests FROM live_events WHERE {TIME} AND {HARNESS}
            AND event LIKE '%permission%' GROUP BY harness,tool_name ORDER BY requests DESC,harness,tool_name")),
        ("slow_live_events", format!("WITH top AS (
            SELECT id, MAX(IFNULL(duration_ms,0),IFNULL(wait_ms,0)) elapsed_ms
            FROM live_events WHERE {TIME} AND {HARNESS}
              AND MAX(IFNULL(duration_ms,0),IFNULL(wait_ms,0))>0
            ORDER BY elapsed_ms DESC,ts_ms DESC,id DESC LIMIT ?4)
            SELECT l.ts_ms,l.harness,l.session_id,l.event,l.tool_name,l.duration_ms,l.wait_ms,top.elapsed_ms
            FROM top JOIN live_events l USING(id)
            ORDER BY top.elapsed_ms DESC,l.ts_ms DESC,l.id DESC")),
    ] {
        let rows = query_rows(conn, &format!("{sql} LIMIT ?4"), params![start, now + 1, harness, limit])?;
        sections.insert(name.into(), json!(rows));
    }
    let depth = query_rows(conn, &format!("WITH depth AS (SELECT 0 deep UNION ALL SELECT 1),
        turns_by_depth AS (SELECT seq>20 deep, COUNT(*) turns, {CACHE_PCT} cache_hit_pct,
            100.0*AVG(IFNULL(api_error_status >= 400,0)) api_error_pct
            FROM turns WHERE {TIME} AND {HARNESS} GROUP BY deep),
        tools_by_depth AS (SELECT turn_seq>20 deep,COUNT(*) calls,100.0*AVG(is_error) tool_error_pct
            FROM tool_calls WHERE {TIME} AND {HARNESS} GROUP BY deep)
        SELECT CASE deep WHEN 0 THEN 'early' ELSE 'deep' END depth,IFNULL(turns,0) turns,
            cache_hit_pct,api_error_pct,IFNULL(calls,0) tool_calls,tool_error_pct FROM depth
            LEFT JOIN turns_by_depth USING(deep) LEFT JOIN tools_by_depth USING(deep) ORDER BY deep"),
        params![start, now + 1, harness])?;
    sections.insert("turn_depth".into(), json!(depth));
    Ok(
        json!({"days":days,"harness":harness.unwrap_or("all"),"start_ms":start,"now_ms":now,"sections":sections}),
    )
}

fn cell(v: &Value) -> String {
    match v {
        Value::Null => "—".into(),
        Value::String(s) => s.clone(),
        Value::Number(n) if n.is_f64() => format!("{:.2}", n.as_f64().unwrap()),
        _ => v.to_string(),
    }
}

pub fn run(path: &Path, window: &Window, limit: Option<i64>) -> std::result::Result<(), String> {
    let mut conn = open_ro(path)?;
    let tx = conn.transaction().map_err(|e| e.to_string())?;
    let now = Timestamp::now().as_millisecond();
    let filter = (window.harness != "all").then_some(window.harness.as_str());
    let report = match limit {
        Some(n) => friction(&tx, now, window.days, filter, n),
        None => stats(&tx, now, window.days, filter),
    }
    .map_err(|e| format!("report: {e} (run traka sync to update the index)"))?;
    if window.json {
        println!("{report:#}");
    } else if let Some(sections) = report["sections"].as_object() {
        println!("Friction · {} days · {}", window.days, window.harness);
        for (name, section) in sections {
            println!("\n{}", name.replace('_', " "));
            let rows = section.as_array().unwrap();
            if let Some(first) = rows.first() {
                let headers: Vec<_> = first
                    .as_object()
                    .unwrap()
                    .keys()
                    .map(String::as_str)
                    .collect();
                let cells = rows
                    .iter()
                    .map(|r| headers.iter().map(|h| cell(&r[h])).collect())
                    .collect::<Vec<_>>();
                print_table(&headers, &cells);
            } else {
                println!("(no rows)");
            }
        }
    } else {
        println!(
            "Stats · {} days vs preceding {} days · {}",
            window.days, window.days, window.harness
        );
        let groups = report["harnesses"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(h, v)| (h.as_str(), v));
        for (group, v) in
            std::iter::once(("total", &report["total"])).chain(groups.filter(|_| filter.is_none()))
        {
            println!("\n{group}");
            let rows = v["current"]
                .as_object()
                .unwrap()
                .iter()
                .map(|(metric, c)| {
                    vec![
                        metric.replace('_', " "),
                        cell(c),
                        cell(&v["prior"][metric]),
                        cell(&v["delta"][metric]),
                    ]
                })
                .collect::<Vec<_>>();
            print_table(&["metric", "current", "prior", "delta"], &rows);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_split_at_boundary_include_now_and_report_delta() {
        let db = crate::db::open_db(Path::new(":memory:")).unwrap();
        db.execute_batch("INSERT INTO sessions(id,harness,started_ms) VALUES
            ('a','agy',0),('b','agy',86400000),('c','codex',172800000),('future','agy',172800001);
            INSERT INTO turns(session_id,seq,harness,ts_ms,input_tok,cache_read_tok,cache_write_5m_tok,
                cache_write_1h_tok,output_tok,thinking_tok,prompt_tok_est,bust_reason) VALUES
            ('a',0,'agy',0,80,20,0,0,4,0,100,'cold'),('b',0,'agy',86400000,20,60,20,0,8,0,100,'ttl_gap'),
            ('c',0,'codex',172800000,0,0,0,0,3,0,0,NULL),('future',0,'agy',172800001,500,0,0,0,1,0,500,NULL);
            INSERT INTO tool_calls(session_id,turn_seq,harness,ts_ms,tool_name,is_error) VALUES
            ('b',0,'agy',86400000,'x',1),('b',0,'agy',86400001,'x',0),('c',0,'codex',172800000,'x',0);
            INSERT INTO guard_compactions(ts_ms,cwd,trigger,session_id,dedupe_key) VALUES
            (86400000,'/p','auto','b','1'),(86400000,'/p','auto',NULL,'2');
            INSERT INTO compactions(session_id,harness,ts_ms) VALUES ('c','codex',172800000);
            INSERT INTO t3_events(ts_ms,event,harness,status,duration_ms) VALUES
            (86400000,'mcp.delegated_task.finished','agy','completed',10),
            (86400000,'mcp.delegated_task.finished','agy','failed',20);
            INSERT INTO guard_decisions(ts_ms,client,hook,outcome,reason,dedupe_key)
            VALUES (86400000,'agy','hook','deny','reason','k')").unwrap();
        let result = stats(&db, 2 * DAY, 1, None).unwrap();
        let parsed: Value = serde_json::from_str(&result.to_string()).unwrap();
        let total = &parsed["total"];
        assert_eq!(total["current"]["sessions"], 2);
        assert_eq!(total["prior"]["sessions"], 1);
        assert_eq!(total["delta"]["turns"], 1);
        assert_eq!(total["delta"]["output_tokens"], 7);
        assert_eq!(total["delta"]["cache_hit_pct"], 40.0);
        assert_eq!(total["current"]["cache_busts"], 1);
        assert_eq!(total["current"]["fresh_at_cache_drop"], 40);
        assert_eq!(total["current"]["tool_error_pct"], 100.0 * (1.0/3.0));
        assert_eq!(parsed["harnesses"]["agy"]["current"]["tool_error_pct"], 50.0);
        assert_eq!(total["prior"]["tool_calls"], 0);
        assert!(total["prior"]["tool_error_pct"].is_null());
        assert_eq!(total["current"]["compactions"], 3);
        assert_eq!(total["current"]["nope_blocks"], 1);
        assert_eq!(total["current"]["delegation_median_ms"], 15.0);
        assert_eq!(total["current"]["delegation_non_completed_pct"], 50.0);
        assert!(total["delta"]["delegation_median_ms"].is_null());
        assert_eq!(parsed["harnesses"]["agy"]["current"]["compactions"], 1);
        assert_eq!(parsed["harnesses"]["codex"]["current"]["compactions"], 1);
        assert_eq!(
            stats(&db, 2 * DAY, 1, Some("agy")).unwrap()["total"],
            parsed["harnesses"]["agy"]
        );
    }

    #[test]
    fn separate_nudges_and_match_only_same_session_compactions() {
        let db = crate::db::open_db(Path::new(":memory:")).unwrap();
        db.execute_batch("INSERT INTO compactions(session_id,harness,ts_ms) VALUES ('claude:a','claude',10000);
          INSERT INTO guard_compactions(ts_ms,cwd,trigger,session_id,dedupe_key) VALUES
          (11000,'/','auto','a','1'), (11000,'/','auto','b','2'),(16000,'/','auto','a','3');
          INSERT INTO guard_decisions(ts_ms,client,hook,outcome,reason,dedupe_key) VALUES
          (7,'agy','x','nudge','x','1'),(8,'agy','x','fail','x','2')").unwrap();
        let m = &stats(&db, DAY, 1, None).unwrap()["total"]["current"];
        assert_eq!(m["compactions"], 3);
        assert_eq!(m["matched_compactions"], 1);
        assert_eq!(m["nope_blocks"], 0);
        assert_eq!(m["nope_nudges"], 1);
        assert_eq!(m["nope_failures"], 1);
    }

    #[test]
    fn friction_groups_sources_ranks_within_window_and_filters_harness() {
        let db = crate::db::open_db(Path::new(":memory:")).unwrap();
        db.execute_batch("INSERT INTO sessions(id,harness) VALUES ('agy:abc','agy');
            INSERT INTO guard_decisions(ts_ms,client,hook,outcome,reason,session_id,dedupe_key) VALUES
            (7,'agy','guard','deny','x','abc','a'),(7,'agy','guard','deny','x','abc','b'),
            (7,'agy','guard','nudge','y','abc','c'),(7,'agy','guard','allow','z','abc','d'),
            (7,'codex','guard','deny','x','abc','e'),(7,'agy','guard','allow','z','opaque','g'),(-1,'agy','guard','deny','x','abc','f');
            INSERT INTO tool_calls(session_id,turn_seq,harness,ts_ms,tool_name,duration_ms,is_error,read_path) VALUES
            ('agy:abc',20,'agy',7,'Read',10,0,'/r'),('agy:abc',21,'agy',8,'Read',100,1,'/r'),
            ('other',21,'agy',8,'Read',NULL,0,'/r'),('other',21,'codex',8,'Bash',1000,1,NULL);
            INSERT INTO turns(session_id,seq,harness,ts_ms,input_tok,cache_read_tok,cache_write_5m_tok,cache_write_1h_tok,
                output_tok,thinking_tok,prompt_tok_est,bust_reason,api_error_status) VALUES
            ('agy:abc',20,'agy',7,10,90,0,0,0,0,100,'cold',NULL),
            ('agy:abc',21,'agy',8,80,20,0,0,0,0,100,'shape_change',429);
            INSERT INTO guard_compactions(ts_ms,cwd,trigger,session_id,dedupe_key) VALUES
            (7,'/p','auto','abc','a'),(8,'/q','manual','abc','b'),(8,'/p','auto',NULL,'c'),(9,'/p','auto','opaque','d');
            INSERT INTO t3_events(ts_ms,event,harness,model,status,duration_ms) VALUES
            (7,'mcp.delegated_task.finished','agy','model','completed',10),
            (8,'mcp.delegated_task.finished','agy','model','failed',100),
            (8,'mcp.delegated_task.finished','agy','model','completed',NULL),
            (8,'other','agy','model','failed',999);
            INSERT INTO live_events(ts_ms,harness,event,tool_name,duration_ms,wait_ms) VALUES
            (8,'agy','PermissionRequest','Read',NULL,200),(9,'agy','stop','Bash',100,NULL),
            (9,'codex','permission-request','other',300,NULL)").unwrap();
        let result = friction(&db, DAY, 1, Some("agy"), 1).unwrap();
        let parsed: Value = serde_json::from_str(&result.to_string()).unwrap();
        let f = &parsed["sections"];
        assert_eq!(f["guard_blocks"][0]["blocks"], 2);
        assert_eq!(f["denied_sessions"][0]["denies"], 2);
        assert_eq!(f["failing_tools"][0]["errors"], 1);
        assert_eq!(f["failing_tools"][0]["calls"], 3);
        assert_eq!(f["slow_tools_avg"][0]["avg_ms"], 55.0);
        assert_eq!(f["slow_tools_p95"][0]["p95_ms"], 100);
        assert_eq!(f["duplicate_reads"][0]["duplicate_reads"], 1);
        assert_eq!(f["cache_busts"][0]["bust_reason"], "cold");
        assert_eq!(
            friction(&db, DAY, 1, Some("agy"), 2).unwrap()["sections"]["cache_busts"][1]
                ["bust_reason"],
            "shape_change"
        );
        assert_eq!(f["auto_compactions"][0]["compactions"], 2);
        assert_eq!(f["turn_depth"][0]["cache_hit_pct"], 90.0);
        assert_eq!(f["turn_depth"][1]["cache_hit_pct"], 20.0);
        assert_eq!(f["turn_depth"][1]["tool_error_pct"], 50.0);
        assert_eq!(f["turn_depth"][1]["api_error_pct"], 100.0);
        assert_eq!(f["delegation_status"][0]["delegations"], 2);
        assert_eq!(f["delegation_models"][0]["median_ms"], 55.0);
        assert_eq!(f["delegation_models"][0]["p95_ms"], 100);
        assert!(
            (f["delegation_models"][0]["non_completed_pct"]
                .as_f64()
                .unwrap()
                - 100.0 / 3.0)
                .abs()
                < 1e-10
        );
        assert_eq!(f["permissions"][0]["requests"], 1);
        assert_eq!(f["slow_live_events"][0]["elapsed_ms"], 200);
        assert_eq!(f["slow_live_events"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn stats_preaggregates_delegations_once_across_all_harnesses_and_windows() {
        let db = crate::db::open_db(Path::new(":memory:")).unwrap();
        db.execute_batch(
            "INSERT INTO t3_events(ts_ms,event,harness,status,duration_ms) VALUES
             (1000,'mcp.delegated_task.finished','claude','completed',100),
             (2000,'mcp.delegated_task.finished','codex','failed',300),
             (86400000,'mcp.delegated_task.finished','claude','completed',200),
             (86400500,'mcp.delegated_task.finished','codex','completed',400),
             (86401000,'mcp.delegated_task.finished','agy','cancelled',600),
             (86401500,'mcp.delegated_task.finished','grok','completed',800),
             (86402000,'provider.turn.trace','agy','completed',9999);",
        )
        .unwrap();

        let res = stats(&db, 2 * DAY, 1, None).unwrap();
        assert_eq!(res["total"]["current"]["delegations"], 4);
        assert_eq!(res["total"]["prior"]["delegations"], 2);
        assert_eq!(res["total"]["delta"]["delegations"], 2);
        assert_eq!(res["total"]["current"]["delegation_median_ms"], 500.0);
        assert_eq!(res["harnesses"]["claude"]["current"]["delegations"], 1);
        assert_eq!(res["harnesses"]["claude"]["prior"]["delegations"], 1);
        assert_eq!(res["harnesses"]["codex"]["current"]["delegations"], 1);
        assert_eq!(res["harnesses"]["agy"]["current"]["delegations"], 1);
        assert_eq!(res["harnesses"]["agy"]["prior"]["delegations"], 0);

        // Prove comparison() reads exclusively from temp.delegation_events rather than re-scanning t3_events.
        let cached_rows: i64 = db
            .query_row("SELECT COUNT(*) FROM temp.delegation_events", [], |r| r.get(0))
            .unwrap();
        assert_eq!(cached_rows, 6);
        db.execute("DELETE FROM t3_events", []).unwrap();
        let after_clear = comparison(&db, DAY, 2 * DAY, DAY, None).unwrap();
        assert_eq!(after_clear["current"]["delegations"], 4);
        assert_eq!(after_clear["prior"]["delegations"], 2);
    }
}
