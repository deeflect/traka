//! Fast SQL-backed analytics reports (v2) and ad-hoc SQL runner over `trace.db`.

use std::path::Path;

use jiff::Timestamp;
use rusqlite::{types::ValueRef, Connection, OpenFlags};
use serde_json::{json, Value};

pub fn run_report(db: &Path, days: u32, harness: Option<&str>, as_json: bool) -> Result<(), String> {
    let conn = open_ro(db)?;
    let cutoff_ms = Timestamp::now().as_millisecond() - i64::from(days.max(1)) * 86_400_000;
    let h_filter = harness.filter(|&h| h != "all");

    if as_json {
        let report = json_report(&conn, cutoff_ms, h_filter, days).map_err(|e| e.to_string())?;
        println!("{report:#}");
        return Ok(());
    }

    println!("# traka report (last {days}d{})", h_filter.map(|h| format!(" · {h}")).unwrap_or_default());
    println!();

    print_harness_summary(&conn, cutoff_ms, h_filter)?;
    print_bust_breakdown(&conn, cutoff_ms, h_filter)?;
    print_prompt_tax(&conn, cutoff_ms, h_filter)?;
    print_top_tools(&conn, cutoff_ms, h_filter)?;
    print_duplicate_reads(&conn, cutoff_ms, h_filter)?;
    print_quota_efficiency(&conn, cutoff_ms)?;
    print_worst_sessions(&conn, cutoff_ms, h_filter)?;
    print_prompt_patterns(&conn, cutoff_ms, h_filter)?;
    print_live_summary(&conn)?;
    Ok(())
}

pub fn run_sql(db: &Path, query: &str, csv: bool, as_json: bool) -> Result<(), String> {
    let conn = open_ro(db)?;
    let mut stmt = conn.prepare(query).map_err(|e| format!("sql: {e}"))?;
    let cols: Vec<String> = stmt.column_names().iter().map(|s| s.to_string()).collect();
    let mut rows = stmt.query([]).map_err(|e| format!("query: {e}"))?;

    let mut all_rows: Vec<Vec<Value>> = Vec::new();
    while let Some(r) = rows.next().map_err(|e| e.to_string())? {
        let mut vals = Vec::with_capacity(cols.len());
        for i in 0..cols.len() {
            let v = match r.get_ref(i).map_err(|e| e.to_string())? {
                ValueRef::Null => Value::Null,
                ValueRef::Integer(n) => json!(n),
                ValueRef::Real(f) => json!(f),
                ValueRef::Text(b) => json!(String::from_utf8_lossy(b).into_owned()),
                ValueRef::Blob(b) => json!(format!("<{}B>", b.len())),
            };
            vals.push(v);
        }
        all_rows.push(vals);
    }

    if as_json {
        let objs: Vec<Value> = all_rows
            .into_iter()
            .map(|r| {
                let mut m = serde_json::Map::new();
                for (c, v) in cols.iter().zip(r) {
                    m.insert(c.clone(), v);
                }
                Value::Object(m)
            })
            .collect();
        println!("{}", serde_json::to_string_pretty(&objs).unwrap_or_default());
        return Ok(());
    }

    if csv {
        println!("{}", cols.join(","));
        for r in all_rows {
            let line: Vec<String> = r
                .iter()
                .map(|v| match v {
                    Value::Null => String::new(),
                    Value::String(s) => format!("\"{}\"", s.replace('"', "\"\"")),
                    other => other.to_string(),
                })
                .collect();
            println!("{}", line.join(","));
        }
        return Ok(());
    }

    let str_rows: Vec<Vec<String>> = all_rows
        .into_iter()
        .map(|r| r.into_iter().map(|v| match v { Value::Null => "NULL".into(), Value::String(s) => s, x => x.to_string() }).collect())
        .collect();
    let h_refs: Vec<&str> = cols.iter().map(String::as_str).collect();
    print_table(&h_refs, &str_rows);
    Ok(())
}

pub(crate) fn open_ro(db: &Path) -> Result<Connection, String> {
    if !db.is_file() {
        return Err(format!("DB not found at {} — run `traka sync` first", db.display()));
    }
    let conn = Connection::open_with_flags(db, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .map_err(|e| format!("open {}: {e}", db.display()))?;
    let _ = conn.pragma_update(None, "mmap_size", 3_000_000_000_i64);
    let _ = conn.pragma_update(None, "temp_store", "MEMORY");
    Ok(conn)
}

fn shorten_sid(sid: &str) -> String {
    if sid.len() > 26 {
        format!("{}…", &sid[..sid.floor_char_boundary(25)])
    } else {
        sid.to_owned()
    }
}

fn print_harness_summary(conn: &Connection, cutoff_ms: i64, h: Option<&str>) -> Result<(), String> {
    let sql = "
        SELECT
            t.harness,
            COUNT(DISTINCT t.session_id) AS sessions,
            COUNT(*) AS turns,
            SUM(t.input_tok + t.cache_read_tok + t.cache_write_5m_tok + t.cache_write_1h_tok + t.output_tok) AS total_tok,
            SUM(t.input_tok) AS uncached_in,
            SUM(t.cache_read_tok) AS cache_read,
            SUM(t.cache_write_5m_tok) AS write_5m,
            SUM(t.cache_write_1h_tok) AS write_1h,
            SUM(t.output_tok) AS out_tok,
            SUM(t.thinking_tok) AS think_tok,
            AVG(t.duration_ms) AS avg_dur_ms,
            AVG(t.ttft_ms) AS avg_ttft_ms,
            (SELECT COUNT(*) FROM compactions c WHERE c.harness = t.harness AND c.ts_ms >= ?1) AS compactions,
            (SELECT SUM(CASE WHEN s.is_subagent = 1 THEN 1 ELSE 0 END) FROM sessions s WHERE s.harness = t.harness AND s.ended_ms >= ?1) AS sub_sessions,
            (SELECT COUNT(*) FROM prompts p WHERE p.harness = t.harness AND p.ts_ms >= ?1 AND p.is_human = 1) AS prompts,
            (SELECT SUM(s.lines_added) FROM sessions s WHERE s.harness = t.harness AND s.ended_ms >= ?1) AS lines_add,
            (SELECT SUM(s.lines_removed) FROM sessions s WHERE s.harness = t.harness AND s.ended_ms >= ?1) AS lines_rem,
            (SELECT SUM(s.api_ms - s.api_no_retry_ms) FROM sessions s WHERE s.harness = t.harness AND s.ended_ms >= ?1 AND s.api_ms >= s.api_no_retry_ms) AS retry_ms,
            (SELECT SUM(s.api_errors) FROM sessions s WHERE s.harness = t.harness AND s.ended_ms >= ?1) AS api_errs
        FROM turns t
        WHERE t.ts_ms >= ?1 AND (?2 IS NULL OR t.harness = ?2)
        GROUP BY t.harness
        ORDER BY total_tok DESC";
    let mut st = conn.prepare(sql).map_err(|e| e.to_string())?;
    let rows = st
        .query_map(rusqlite::params![cutoff_ms, h], |r| {
            let harness: String = r.get(0)?;
            let sessions: i64 = r.get(1)?;
            let turns: i64 = r.get(2)?;
            let total: i64 = r.get(3)?;
            let uncached: i64 = r.get(4)?;
            let cache_read: i64 = r.get(5)?;
            let w5: i64 = r.get(6)?;
            let w1: i64 = r.get(7)?;
            let out: i64 = r.get(8)?;
            let think: i64 = r.get(9)?;
            let dur: Option<f64> = r.get(10)?;
            let ttft: Option<f64> = r.get(11)?;
            let comp: i64 = r.get(12)?;
            let sub: Option<i64> = r.get(13)?;
            let prompts: i64 = r.get::<_, Option<i64>>(14)?.unwrap_or(0);
            let ladd: i64 = r.get::<_, Option<i64>>(15)?.unwrap_or(0);
            let lrem: i64 = r.get::<_, Option<i64>>(16)?.unwrap_or(0);
            let retry_ms: i64 = r.get::<_, Option<i64>>(17)?.unwrap_or(0);
            let api_errs: i64 = r.get::<_, Option<i64>>(18)?.unwrap_or(0);
            let denom = (uncached + cache_read + w5 + w1).max(1) as f64;
            let hit_pct = 100.0 * cache_read as f64 / denom;
            let think_pct = if out > 0 { format!("{:.0}%", 100.0 * think as f64 / out as f64) } else { "—".into() };
            let tpp = if prompts > 0 { format!("{:.1}", turns as f64 / prompts as f64) } else { "—".into() };
            let lines = if ladd + lrem > 0 { format!("+{}/-{}", fmt_tok(ladd), fmt_tok(lrem)) } else { "—".into() };
            let extra = if retry_ms > 0 || api_errs > 0 {
                format!("{:.0}s / {api_errs}", retry_ms as f64 / 1000.0)
            } else {
                "—".into()
            };
            Ok(vec![
                harness,
                format!("{sessions} ({} sub)", sub.unwrap_or(0)),
                format!("{turns} ({tpp}x)"),
                fmt_tok(total),
                format!("{hit_pct:.1}%"),
                fmt_tok(uncached),
                format!("{} / {}", fmt_tok(w5), fmt_tok(w1)),
                format!("{} ({think_pct})", fmt_tok(out)),
                dur.map_or("—".into(), |d| format!("{:.1}s", d / 1000.0)),
                ttft.map_or("—".into(), |d| format!("{:.1}s", d / 1000.0)),
                comp.to_string(),
                lines,
                extra,
            ])
        })
        .map_err(|e| e.to_string())?
        .flatten()
        .collect::<Vec<_>>();
    println!("## 1. Harness Summary");
    print_table(
        &["Harness", "Sessions", "Turns (T/Human Prompt)", "Total Tok", "Cache Hit%", "Uncached In", "Write 5m / 1h", "Output (Think%)", "Avg Dur", "TTFT", "Compacts", "Lines +/-", "Retry/Err"],
        &rows,
    );
    println!();
    Ok(())
}

fn print_bust_breakdown(conn: &Connection, cutoff_ms: i64, h: Option<&str>) -> Result<(), String> {
    let sql = "
        SELECT
            harness,
            COALESCE(bust_reason, 'hit') AS reason,
            COUNT(*) AS turns,
            SUM(input_tok + cache_write_5m_tok + cache_write_1h_tok) AS miss_write_tok,
            AVG(cache_hit_pct) AS avg_hit
        FROM turns
        WHERE ts_ms >= ?1 AND (?2 IS NULL OR harness = ?2)
        GROUP BY harness, reason
        ORDER BY harness, miss_write_tok DESC";
    let mut st = conn.prepare(sql).map_err(|e| e.to_string())?;
    let rows = st
        .query_map(rusqlite::params![cutoff_ms, h], |r| {
            Ok(vec![
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, i64>(2)?.to_string(),
                fmt_tok(r.get::<_, i64>(3)?),
                format!("{:.1}%", r.get::<_, f64>(4)?),
            ])
        })
        .map_err(|e| e.to_string())?
        .flatten()
        .collect::<Vec<_>>();
    println!("## 2. Cache Hit vs Bust Breakdown");
    print_table(&["Harness", "Reason", "Turns", "Uncached+Write Burn", "Avg Hit%"], &rows);
    println!();
    Ok(())
}

fn agy_chat_coverage(conn: &Connection, cutoff_ms: i64) -> rusqlite::Result<(i64, i64, i64)> {
    conn.query_row("
        SELECT COUNT(*), COUNT(chat_tok), COUNT(*) FILTER (
            WHERE chat_tok IS NOT NULL AND NOT EXISTS (
                SELECT 1 FROM turns later WHERE later.session_id = t.session_id AND later.seq > t.seq
            ))
        FROM turns t WHERE harness = 'agy' AND ts_ms >= ?1", [cutoff_ms], |r| {
        Ok((r.get(0)?, r.get(1)?, r.get(2)?))
    })
}

fn print_prompt_tax(conn: &Connection, cutoff_ms: i64, h: Option<&str>) -> Result<(), String> {
    if h.is_none_or(|x| x == "agy") {
        let (turns, sampled, terminal) = agy_chat_coverage(conn, cutoff_ms).map_err(|e| e.to_string())?;
        if turns > 0 {
            println!("## 3. Static Prompt Tax & Shapes");
            println!("AGY chat_tok recorded on {sampled}/{turns} turns. {terminal} of those samples came from the last indexed turn of a session.");
        }
        let sql = "
            SELECT AVG(sys_tok), AVG(tools_tok), AVG(skills_tok), AVG(rules_tok), AVG(mcp_tok), AVG(subagents_tok), AVG(chat_tok)
            FROM turns WHERE harness = 'agy' AND ts_ms >= ?1";
        if let Ok(Some(row)) = conn.query_row(sql, [cutoff_ms], |r| {
            Ok(r.get::<_, Option<f64>>(0)?.map(|sys| {
                vec![
                    fmt_tok(sys.round() as i64),
                    fmt_tok(r.get::<_, Option<f64>>(1).ok().flatten().unwrap_or(0.0).round() as i64),
                    fmt_tok(r.get::<_, Option<f64>>(2).ok().flatten().unwrap_or(0.0).round() as i64),
                    fmt_tok(r.get::<_, Option<f64>>(3).ok().flatten().unwrap_or(0.0).round() as i64),
                    fmt_tok(r.get::<_, Option<f64>>(4).ok().flatten().unwrap_or(0.0).round() as i64),
                    fmt_tok(r.get::<_, Option<f64>>(5).ok().flatten().unwrap_or(0.0).round() as i64),
                    r.get::<_, Option<f64>>(6).ok().flatten().map_or("—".into(), |v| fmt_tok(v.round() as i64)),
                ]
            }))
        }) {
            println!("**AGY average tokens per recorded section**");
            print_table(&["System", "Tools", "Skills", "Rules", "MCP", "Subagents", "Chat History"], &[row]);
            let mut item_st = conn
                .prepare(
                    "SELECT p.category, p.name, ROUND(AVG(p.tokens)) AS avg_tok, COUNT(DISTINCT p.session_id) AS sess
                     FROM prompt_items p
                     JOIN sessions s ON s.id = p.session_id
                     WHERE p.harness = 'agy' AND s.ended_ms >= ?1
                     GROUP BY p.category, p.name
                     ORDER BY avg_tok DESC LIMIT 10",
                )
                .map_err(|e| e.to_string())?;
            let items: Vec<Vec<String>> = item_st
                .query_map([cutoff_ms], |r| {
                    Ok(vec![
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        fmt_tok(r.get::<_, f64>(2)?.round() as i64),
                        r.get::<_, i64>(3)?.to_string(),
                    ])
                })
                .map_err(|e| e.to_string())?
                .flatten()
                .collect();
            if !items.is_empty() {
                println!("\n**AGY top static prompt items (per sampled session):**");
                print_table(&["Category", "Item", "Avg Tok", "Sessions"], &items);
            }
            println!();
        }
    }
    if h.is_none_or(|x| x == "claude") {
        let sql = "
            SELECT COUNT(*), AVG(system_bytes), AVG(tools_count), AVG(mcp_tools_count)
            FROM shapes WHERE harness = 'claude'";
        if let Ok((cnt, sys_b, tools, mcp)) = conn.query_row(sql, [], |r| {
            Ok((r.get::<_, i64>(0)?, r.get::<_, Option<f64>>(1)?, r.get::<_, Option<f64>>(2)?, r.get::<_, Option<f64>>(3)?))
        }) {
            if cnt > 0 {
                println!("**Claude Code `api-request-shape` ({cnt} unique prompt shapes):** avg system `{:.1} KB`, avg tools `{:.1}` (avg `{:.1}` MCP)",
                    sys_b.unwrap_or(0.0) / 1024.0, tools.unwrap_or(0.0), mcp.unwrap_or(0.0));
                println!();
            }
        }
    }
    Ok(())
}

fn print_top_tools(conn: &Connection, cutoff_ms: i64, h: Option<&str>) -> Result<(), String> {
    let sql = "
        SELECT
            harness,
            tool_name,
            COUNT(*) AS calls,
            SUM(is_error) AS errs,
            AVG(result_bytes) AS avg_bytes,
            SUM(COALESCE(result_tok_delta, 0)) AS total_ctx_delta,
            AVG(result_tok_delta) AS avg_ctx_delta,
            AVG(duration_ms) AS avg_dur_ms
        FROM tool_calls
        WHERE ts_ms >= ?1 AND (?2 IS NULL OR harness = ?2)
        GROUP BY harness, tool_name
        ORDER BY total_ctx_delta DESC, calls DESC
        LIMIT 15";
    let mut st = conn.prepare(sql).map_err(|e| e.to_string())?;
    let rows = st
        .query_map(rusqlite::params![cutoff_ms, h], |r| {
            let calls: i64 = r.get(2)?;
            let errs: i64 = r.get(3)?;
            let avg_b: f64 = r.get(4)?;
            let tot_d: i64 = r.get(5)?;
            let avg_d: Option<f64> = r.get(6)?;
            let dur: Option<f64> = r.get(7)?;
            Ok(vec![
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                calls.to_string(),
                format!("{:.1}%", 100.0 * errs as f64 / calls.max(1) as f64),
                format!("{:.1} KB", avg_b / 1024.0),
                fmt_tok(tot_d),
                avg_d.map_or("—".into(), |d| fmt_tok(d.round() as i64)),
                dur.map_or("—".into(), |d| if d >= 1000.0 { format!("{:.1}s", d / 1000.0) } else { format!("{:.0}ms", d) }),
            ])
        })
        .map_err(|e| e.to_string())?
        .flatten()
        .collect::<Vec<_>>();
    println!("## 4. Top Context-Growing Tools");
    print_table(&["Harness", "Tool", "Calls", "Err%", "Avg Result", "Ctx Delta Sum", "Avg Delta", "Avg Dur"], &rows);
    println!();
    Ok(())
}

fn print_duplicate_reads(conn: &Connection, cutoff_ms: i64, h: Option<&str>) -> Result<(), String> {
    let sql = "
        SELECT
            harness,
            COUNT(*) AS repeated_pairs,
            SUM(cnt - 1) AS extra_reads
        FROM (
            SELECT harness, session_id, tool_name, target_hash, COUNT(*) AS cnt
            FROM tool_calls
            WHERE ts_ms >= ?1 AND target_hash IS NOT NULL AND (?2 IS NULL OR harness = ?2)
              AND tool_name IN ('Read', 'read_file', 'view_file', 'cat')
            GROUP BY harness, session_id, tool_name, target_hash
            HAVING cnt > 1
        )
        GROUP BY harness
        ORDER BY extra_reads DESC";
    let mut st = conn.prepare(sql).map_err(|e| e.to_string())?;
    let rows = st
        .query_map(rusqlite::params![cutoff_ms, h], |r| {
            Ok(vec![
                r.get::<_, String>(0)?,
                r.get::<_, i64>(1)?.to_string(),
                r.get::<_, i64>(2)?.to_string(),
            ])
        })
        .map_err(|e| e.to_string())?
        .flatten()
        .collect::<Vec<_>>();
    println!("## 5. Duplicate File Read Churn (same file within same session)");
    print_table(&["Harness", "Repeated File Targets", "Redundant Reads"], &rows);
    println!();
    Ok(())
}

fn print_quota_efficiency(conn: &Connection, cutoff_ms: i64) -> Result<(), String> {
    let sql = "
        WITH deltas AS (
            SELECT
                session_id,
                quota_used_pct - LAG(quota_used_pct) OVER (PARTITION BY session_id ORDER BY seq) AS dq,
                input_tok + cache_write_5m_tok + cache_write_1h_tok AS burn_tok,
                input_tok + cache_read_tok + cache_write_5m_tok + cache_write_1h_tok + output_tok AS all_tok
            FROM turns
            WHERE harness = 'codex' AND ts_ms >= ?1 AND quota_used_pct IS NOT NULL
        )
        SELECT COUNT(*), SUM(dq), SUM(all_tok), SUM(burn_tok)
        FROM deltas WHERE dq > 0 AND dq <= 20";
    if let Ok((samples, Some(pct), Some(tot), Some(burn))) = conn.query_row(sql, [cutoff_ms], |r| {
        Ok((r.get::<_, i64>(0)?, r.get::<_, Option<f64>>(1)?, r.get::<_, Option<i64>>(2)?, r.get::<_, Option<i64>>(3)?))
    }) {
        if pct > 0.0 {
            println!("## 6. Codex Quota Burn Efficiency ({samples} inline quota deltas)");
            println!("- Burned **{pct:.1}%** of 7d quota across tracked deltas -> **{} total tok / 1%** (**{} uncached+write tok / 1%**)",
                fmt_tok((tot as f64 / pct).round() as i64),
                fmt_tok((burn as f64 / pct).round() as i64));
            println!();
        }
    }
    Ok(())
}

fn print_worst_sessions(conn: &Connection, cutoff_ms: i64, h: Option<&str>) -> Result<(), String> {
    let sql = "
        SELECT
            s.harness,
            s.id,
            COALESCE(s.project, '?') AS project,
            COUNT(*) AS turns,
            SUM(CASE WHEN t.bust_reason IS NOT NULL AND t.bust_reason != 'cold' THEN 1 ELSE 0 END) AS busts,
            AVG(t.cache_hit_pct) AS hit_pct,
            SUM(CASE WHEN t.seq > 0 THEN t.input_tok + t.cache_write_5m_tok + t.cache_write_1h_tok ELSE 0 END) AS waste_tok
        FROM turns t
        JOIN sessions s ON s.id = t.session_id
        WHERE t.ts_ms >= ?1 AND (?2 IS NULL OR t.harness = ?2)
        GROUP BY t.session_id
        HAVING turns >= 4
        ORDER BY waste_tok DESC
        LIMIT 8";
    let mut st = conn.prepare(sql).map_err(|e| e.to_string())?;
    let rows = st
        .query_map(rusqlite::params![cutoff_ms, h], |r| {
            let sid: String = r.get(1)?;
            let proj: String = r.get(2)?;
            let short_proj = proj.rsplit('/').next().unwrap_or(&proj).to_string();
            let short_id = shorten_sid(&sid);
            Ok(vec![
                r.get::<_, String>(0)?,
                short_id,
                short_proj,
                r.get::<_, i64>(3)?.to_string(),
                r.get::<_, i64>(4)?.to_string(),
                format!("{:.1}%", r.get::<_, f64>(5)?),
                fmt_tok(r.get::<_, i64>(6)?),
            ])
        })
        .map_err(|e| e.to_string())?
        .flatten()
        .collect::<Vec<_>>();
    println!("## 7. Top 8 Highest Non-Cold Cache-Miss Waste Sessions");
    print_table(&["Harness", "Session", "Project", "Turns", "Busts", "Avg Hit%", "Non-Cold Burn"], &rows);
    println!();
    Ok(())
}

fn print_prompt_patterns(conn: &Connection, cutoff_ms: i64, h: Option<&str>) -> Result<(), String> {
    let total: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM prompts WHERE ts_ms >= ?1 AND is_human = 1 AND (?2 IS NULL OR harness = ?2)",
            rusqlite::params![cutoff_ms, h],
            |r| r.get(0),
        )
        .unwrap_or(0);
    if total == 0 {
        return Ok(());
    }
    let sql = "
        SELECT
            CASE
                WHEN char_len < 40 THEN '1. tiny (<40c)'
                WHEN char_len < 150 THEN '2. short (40-150c)'
                WHEN char_len < 600 THEN '3. medium (150-600c)'
                ELSE '4. long/paste (600c+)'
            END AS bucket,
            COUNT(*) AS n,
            ROUND(AVG(turns_after), 1) AS avg_turns,
            ROUND(AVG(uncached_after)) AS avg_burn,
            ROUND(100.0 * SUM(CASE WHEN tool_errors_after > 0 THEN 1 ELSE 0 END) / COUNT(*), 1) AS err_pct,
            ROUND(100.0 * SUM(CASE WHEN busts_after > 0 THEN 1 ELSE 0 END) / COUNT(*), 1) AS bust_pct
        FROM prompts
        WHERE ts_ms >= ?1 AND is_human = 1 AND (?2 IS NULL OR harness = ?2)
        GROUP BY bucket
        ORDER BY bucket";
    let mut st = conn.prepare(sql).map_err(|e| e.to_string())?;
    let rows = st
        .query_map(rusqlite::params![cutoff_ms, h], |r| {
            Ok(vec![
                r.get::<_, String>(0)?,
                r.get::<_, i64>(1)?.to_string(),
                format!("{:.1}", r.get::<_, f64>(2)?),
                fmt_tok(r.get::<_, f64>(3)?.round() as i64),
                format!("{:.1}%", r.get::<_, f64>(4)?),
                format!("{:.1}%", r.get::<_, f64>(5)?),
            ])
        })
        .map_err(|e| e.to_string())?
        .flatten()
        .collect::<Vec<_>>();
    println!("## 8. Prompt Patterns (Human Sessions · n={total})");
    print_table(&["Length Bucket", "Prompts", "Avg Turns", "Avg Burn", "Has Tool Err%", "Has Bust%"], &rows);

    let sig_sql = "
        SELECT
            SUM(is_slash), SUM(is_question), SUM(has_code), SUM(has_paste), SUM(after_interrupt), SUM(redacted),
            (SELECT COUNT(*) FROM (
                SELECT text_hash FROM prompts
                WHERE ts_ms >= ?1 AND is_human = 1 AND char_len >= 8 AND (?2 IS NULL OR harness = ?2)
                GROUP BY text_hash HAVING COUNT(*) >= 2
            ))
        FROM prompts
        WHERE ts_ms >= ?1 AND is_human = 1 AND (?2 IS NULL OR harness = ?2)";
    if let Ok((slash, q, code, paste, after_int, red, repeats)) = conn.query_row(sig_sql, rusqlite::params![cutoff_ms, h], |r| {
        Ok((
            r.get::<_, Option<i64>>(0)?.unwrap_or(0),
            r.get::<_, Option<i64>>(1)?.unwrap_or(0),
            r.get::<_, Option<i64>>(2)?.unwrap_or(0),
            r.get::<_, Option<i64>>(3)?.unwrap_or(0),
            r.get::<_, Option<i64>>(4)?.unwrap_or(0),
            r.get::<_, Option<i64>>(5)?.unwrap_or(0),
            r.get::<_, Option<i64>>(6)?.unwrap_or(0),
        ))
    }) {
        println!("- slash={slash} · questions={q} · code_blocks={code} · pastes={paste} · after_interrupt={after_int} · scrubbed={red} · repeated_groups={repeats}");
    }
    println!();
    Ok(())
}

fn print_live_summary(conn: &Connection) -> Result<(), String> {
    let counts = live_counts(conn);
    if !counts.is_empty() {
        println!("## 9. Live & Error Store Counts");
        let summary = counts.into_iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join(" · ");
        println!("- {summary}");
    }
    Ok(())
}

fn live_counts(conn: &Connection) -> std::collections::BTreeMap<String, i64> {
    [
        ("prompts", "SELECT COUNT(*) FROM prompts"),
        ("live_events", "SELECT COUNT(*) FROM live_events"),
        ("otel_events", "SELECT COUNT(*) FROM otel_events"),
        ("proxy_traces", "SELECT COUNT(*) FROM proxy_traces"),
        ("harness_errors", "SELECT COUNT(*) FROM harness_errors"),
        ("quota_samples", "SELECT COUNT(*) FROM quota_samples"),
        ("t3_events", "SELECT COUNT(*) FROM t3_events"),
    ]
    .into_iter()
    .map(|(name, q)| (name.to_string(), conn.query_row(q, [], |r| r.get::<_, i64>(0)).unwrap_or(0)))
    .filter(|(_, c)| *c > 0)
    .collect()
}

pub(crate) fn query_rows(conn: &Connection, sql: &str, params: impl rusqlite::Params) -> rusqlite::Result<Vec<Value>> {
    let mut stmt = conn.prepare(sql)?;
    let rows = stmt.query_map(params, |row| {
        let mut obj = serde_json::Map::new();
        for (i, name) in row.as_ref().column_names().into_iter().enumerate() {
            let value = match row.get_ref(i)? {
                ValueRef::Null => Value::Null,
                ValueRef::Integer(n) => json!(n),
                ValueRef::Real(n) => json!(n),
                _ => json!(row.get::<_, String>(i)?),
            };
            obj.insert(name.to_owned(), value);
        }
        Ok(Value::Object(obj))
    })?;
    rows.collect()
}

fn json_report(conn: &Connection, cutoff_ms: i64, h: Option<&str>, days: u32) -> rusqlite::Result<Value> {
    let query = |sql: &str| query_rows(conn, sql, rusqlite::params![cutoff_ms, h]);
    let mut harnesses = query("
        SELECT harness, COUNT(DISTINCT session_id) sessions, COUNT(*) turns,
               SUM(input_tok) input_tok, SUM(cache_read_tok) cache_read_tok,
               SUM(cache_write_5m_tok) cache_write_5m_tok, SUM(cache_write_1h_tok) cache_write_1h_tok,
               SUM(output_tok) output_tok, SUM(thinking_tok) thinking_tok,
               COUNT(CASE WHEN bust_reason != 'cold' THEN 1 END) busts
        FROM turns WHERE ts_ms >= ?1 AND (?2 IS NULL OR harness = ?2) GROUP BY harness")?;
    if let Some(agy) = harnesses.iter_mut().find(|row| row["harness"] == "agy") {
        let (_, sampled, terminal) = agy_chat_coverage(conn, cutoff_ms)?;
        agy["chat_tok_samples"] = json!(sampled);
        agy["chat_tok_terminal_samples"] = json!(terminal);
    }
    let busts = query("
        SELECT bust_reason reason, COUNT(*) count, SUM(cache_write_5m_tok + cache_write_1h_tok) cache_write_tok,
               100.0 * COUNT(*) / SUM(COUNT(*)) OVER () share_pct
        FROM turns WHERE ts_ms >= ?1 AND (?2 IS NULL OR harness = ?2) AND bust_reason != 'cold'
        GROUP BY bust_reason ORDER BY count DESC, reason")?;
    let tools = query("
        SELECT tool_name tool, COUNT(*) calls, COALESCE(AVG(result_tok_delta), 0) avg_delta_tok,
               COALESCE(SUM(result_tok_delta), 0) total_delta_tok, COALESCE(MAX(result_tok_delta), 0) max_delta_tok
        FROM tool_calls WHERE ts_ms >= ?1 AND (?2 IS NULL OR harness = ?2)
        GROUP BY tool_name ORDER BY total_delta_tok DESC, calls DESC, tool LIMIT 15")?;
    // Older indexes contain only target hashes. A report must never migrate the database.
    let path = if crate::db::has_read_path(conn)? { "MAX(read_path)" } else { "NULL" };
    let mut reads = query(&format!("
        WITH repeats AS (
            SELECT target_hash, {path} path, COUNT(*) n, COALESCE(SUM(result_tok_delta), 0) delta
            FROM tool_calls WHERE ts_ms >= ?1 AND (?2 IS NULL OR harness = ?2) AND target_hash IS NOT NULL
              AND tool_name IN ('Read', 'read_file', 'view_file', 'cat')
            GROUP BY harness, session_id, tool_name, target_hash HAVING COUNT(*) > 1
        )
        SELECT MAX(path) path, SUM(n) reads, SUM(delta) total_delta_tok FROM repeats
        GROUP BY target_hash ORDER BY reads DESC, total_delta_tok DESC, target_hash LIMIT 15"))?;
    for row in &mut reads {
        row["basename"] = json!(row["path"].as_str().and_then(|s| s.trim_end_matches(['/', '\\']).rsplit(['/', '\\']).next()));
    }
    let sessions = query("
        SELECT s.harness, s.id session_id, COALESCE(s.project, '?') project, COUNT(*) turns,
               COUNT(CASE WHEN t.bust_reason != 'cold' THEN 1 END) busts,
               SUM(t.cache_write_5m_tok + t.cache_write_1h_tok) cache_write_tok,
               COALESCE(AVG(t.cache_hit_pct), 0) cache_hit_pct
        FROM turns t JOIN sessions s ON s.id = t.session_id
        WHERE t.ts_ms >= ?1 AND (?2 IS NULL OR t.harness = ?2)
        GROUP BY t.session_id HAVING COUNT(*) >= 4
        ORDER BY SUM(CASE WHEN t.seq > 0 THEN t.input_tok + t.cache_write_5m_tok + t.cache_write_1h_tok ELSE 0 END) DESC, s.id LIMIT 8")?;
    Ok(json!({ "days": days, "harnesses": harnesses, "bust_breakdown": busts,
        "top_tools": tools, "duplicate_reads": reads, "worst_sessions": sessions, "live_counts": live_counts(conn) }))
}

pub(crate) fn print_table(headers: &[&str], rows: &[Vec<String>]) {
    if rows.is_empty() {
        println!("(no rows)");
        return;
    }
    let mut widths: Vec<usize> = headers.iter().map(|h| h.chars().count()).collect();
    for r in rows {
        for (i, c) in r.iter().enumerate() {
            if let Some(w) = widths.get_mut(i) {
                *w = (*w).max(c.chars().count());
            }
        }
    }
    let fmt_row = |cols: &[String]| -> String {
        let cells: Vec<String> = cols.iter().enumerate().map(|(i, c)| format!("{:<width$}", c, width = widths[i])).collect();
        format!("| {} |", cells.join(" | "))
    };
    let h_vec: Vec<String> = headers.iter().map(|s| s.to_string()).collect();
    println!("{}", fmt_row(&h_vec));
    let sep: Vec<String> = widths.iter().map(|&w| "-".repeat(w.max(3))).collect();
    println!("| {} |", sep.join(" | "));
    for r in rows {
        println!("{}", fmt_row(r));
    }
}

pub fn fmt_tok(n: i64) -> String {
    let abs = n.unsigned_abs() as f64;
    let sign = if n < 0 { "-" } else { "" };
    if abs >= 1_000_000_000.0 {
        format!("{sign}{:.2}B", abs / 1_000_000_000.0)
    } else if abs >= 1_000_000.0 {
        format!("{sign}{:.1}M", abs / 1_000_000.0)
    } else if abs >= 1_000.0 {
        format!("{sign}{:.1}K", abs / 1_000.0)
    } else {
        format!("{n}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_sections_keep_numeric_metrics_and_support_old_read_only_indexes() {
        let db = std::env::temp_dir().join(format!("traka-report-{}.sqlite", std::process::id()));
        let conn = crate::db::open_db(&db).unwrap();
        conn.execute_batch("
            INSERT INTO sessions (id, harness, project) VALUES ('s', 'claude', '/users/test/project');
            INSERT INTO turns (session_id, seq, harness, ts_ms, input_tok, cache_read_tok,
                cache_write_5m_tok, cache_write_1h_tok, output_tok, thinking_tok, prompt_tok_est, cache_hit_pct, bust_reason)
            SELECT 's', value, 'claude', 1, 5, 4, 3, 2, 1, 0, 14, 28.5, CASE WHEN value = 0 THEN 'cold' ELSE 'ttl_gap' END
            FROM json_each('[0,1,2,3]');
            INSERT INTO tool_calls (session_id, turn_seq, harness, ts_ms, tool_name, target_hash, read_path, result_tok_delta)
            VALUES ('s', 0, 'claude', 1, 'Read', 'hash', '/a/b.rs', 3), ('s', 1, 'claude', 1, 'Read', 'hash', '/a/b.rs', 5);
            INSERT INTO live_events (harness,ts_ms,event) VALUES ('claude', 0, 'stop');
        ").unwrap();
        let ro = open_ro(&db).unwrap();
        let report = json_report(&ro, 0, None, 7).unwrap();
        assert_eq!(report["days"], 7);
        assert_eq!(report["harnesses"][0]["busts"], 3);
        assert_eq!(report["harnesses"][0]["cache_read_tok"], 16);
        assert_eq!(report["bust_breakdown"], json!([{"reason":"ttl_gap","count":3,"cache_write_tok":15,"share_pct":100.0}]));
        assert_eq!(report["top_tools"], json!([{"tool":"Read","calls":2,"avg_delta_tok":4.0,"total_delta_tok":8,"max_delta_tok":5}]));
        assert_eq!(report["duplicate_reads"], json!([{"path":"/a/b.rs","basename":"b.rs","reads":2,"total_delta_tok":8}]));
        assert_eq!(report["worst_sessions"], json!([{"harness":"claude","session_id":"s","project":"/users/test/project","turns":4,"busts":3,"cache_write_tok":20,"cache_hit_pct":28.5}]));
        assert_eq!(report["live_counts"], json!({"live_events":1}));
        conn.execute_batch("ALTER TABLE tool_calls DROP COLUMN read_path").unwrap();
        let legacy = json_report(&ro, 0, Some("claude"), 7).unwrap();
        assert_eq!(legacy["duplicate_reads"][0]["basename"], Value::Null);
        assert_eq!(legacy["duplicate_reads"][0]["reads"], 2);
        assert_eq!(json_report(&ro, 2, None, 7).unwrap()["harnesses"], json!([]));
        conn.execute_batch("
            UPDATE turns SET harness = 'agy', chat_tok = CASE WHEN seq IN (0, 3) THEN 500 END
            WHERE session_id = 's';
        ").unwrap();
        let agy = &json_report(&ro, 0, Some("agy"), 7).unwrap()["harnesses"][0];
        assert_eq!(agy["turns"], 4);
        assert_eq!(agy["chat_tok_samples"], 2);
        assert_eq!(agy["chat_tok_terminal_samples"], 1);
        drop(ro);
        drop(conn);
        std::fs::remove_file(db).unwrap();
    }

    #[test]
    fn non_ascii_sid_over_25_bytes_and_ro_mmap_do_not_panic() {
        // 2-byte, 3-byte, and 4-byte UTF-8 sequences all straddling byte index 25
        for sid in [
            format!("claude:a{}", "é".repeat(10)),
            format!("claude:a{}", "工".repeat(7)),
            format!("claude:{}", "🔧".repeat(5)),
        ] {
            assert!(sid.len() > 26);
            assert!(!sid.is_char_boundary(25));
            let short = shorten_sid(&sid);
            assert!(short.ends_with('…'));
        }

        let db = std::env::temp_dir().join(format!("traka-report-utf8-{}.sqlite", std::process::id()));
        let _ = std::fs::remove_file(&db);
        let conn = crate::db::open_db(&db).unwrap();
        let utf8_sid = format!("claude:a{}", "工".repeat(7));
        conn.execute(
            "INSERT INTO sessions (id, harness, project) VALUES (?1, 'claude', '/w/proj')",
            [&utf8_sid],
        )
        .unwrap();
        for seq in 0..4 {
            conn.execute(
                "INSERT INTO turns (session_id, seq, harness, ts_ms, input_tok, cache_read_tok,
                 cache_write_5m_tok, cache_write_1h_tok, output_tok, thinking_tok, prompt_tok_est, cache_hit_pct, bust_reason)
                 VALUES (?1, ?2, 'claude', 100, 50, 10, 0, 0, 5, 0, 60, 16.6, 'ttl_gap')",
                rusqlite::params![utf8_sid, seq],
            )
            .unwrap();
        }
        let ro = open_ro(&db).unwrap();
        let mmap: i64 = ro.pragma_query_value(None, "mmap_size", |r| r.get(0)).unwrap_or(0);
        assert!(mmap >= 0);
        print_worst_sessions(&ro, 0, None).unwrap();
        drop(ro);
        drop(conn);
        let _ = std::fs::remove_file(&db);
    }
}
