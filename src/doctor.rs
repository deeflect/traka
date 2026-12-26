//! Local installation and index health. All probes are read-only.
use std::fs;
use std::io::{self, ErrorKind};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::time::Duration;

use serde::Serialize;
use serde_json::{json, Value};

use crate::{db, nope, report, t3};

#[derive(Serialize)]
struct Check {
    check: String,
    status: &'static str,
    detail: Value,
}

fn size(path: &Path) -> io::Result<u64> {
    let meta = match fs::symlink_metadata(path) {
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(0),
        other => other?,
    };
    if meta.is_file() {
        return Ok(meta.len());
    }
    let mut bytes = 0;
    if meta.is_dir() {
        for entry in fs::read_dir(path)? {
            bytes += size(&entry?.path())?;
        }
    }
    Ok(bytes)
}

fn inspect(home: &Path, path: &Path) -> Vec<Check> {
    let mut checks = Vec::new();
    let mut add = |name: &str, status, detail| {
        checks.push(Check {
            check: name.into(),
            status,
            detail,
        })
    };
    let bin = home.join(".local/bin/traka");
    let executable =
        fs::metadata(&bin).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0);
    add("binary", if executable { "OK" } else { "FAIL" }, json!(bin));
    match fs::metadata(path) {
        Ok(m) if m.is_file() => {
            add("database", "OK", json!({"path":path,"bytes":m.len()}));
            let mode = m.permissions().mode() & 0o7777;
            add(
                "database permissions",
                if mode == 0o600 { "OK" } else { "FAIL" },
                json!(format!("{mode:04o}")),
            );
            match report::open_ro(path) {
                Err(e) => add("database open", "FAIL", json!(e)),
                Ok(conn) => {
                    match conn.pragma_query_value(None, "user_version", |r| r.get::<_, i64>(0)) {
                        Ok(v) => add(
                            "user_version",
                            if v == db::SCHEMA_VERSION {
                                "OK"
                            } else {
                                "FAIL"
                            },
                            json!(v),
                        ),
                        Err(e) => add("user_version", "FAIL", json!(e.to_string())),
                    }
                    for table in [
                        "sessions",
                        "turns",
                        "tool_calls",
                        "prompts",
                        "t3_events",
                        "live_events",
                        "otel_events",
                        "guard_decisions",
                        "guard_compactions",
                    ] {
                        match conn.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| {
                            r.get::<_, i64>(0)
                        }) {
                            Ok(n) => add(table, "OK", json!(n)),
                            Err(e) => add(table, "FAIL", json!(e.to_string())),
                        }
                    }
                    match conn.query_row("SELECT MAX(indexed_at) FROM files", [], |r| {
                        r.get::<_, Option<i64>>(0)
                    }) {
                        Ok(v) => add(
                            "latest indexed ms",
                            if v.is_some() { "OK" } else { "WARN" },
                            json!(v),
                        ),
                        Err(e) => add("latest indexed ms", "FAIL", json!(e.to_string())),
                    }
                }
            }
        }
        Ok(_) => add(
            "database",
            "FAIL",
            json!(format!("{} is not a file", path.display())),
        ),
        Err(e) => add(
            "database",
            "FAIL",
            json!(format!("{}: {e}", path.display())),
        ),
    }
    let data = home.join(".local/share/traka");
    let mut wal = path.as_os_str().to_owned();
    wal.push("-wal");
    for (name, path) in [
        ("WAL bytes", Path::new(&wal).to_owned()),
        ("archive bytes", data.join("archive")),
    ] {
        match size(&path) {
            Ok(n) => add(name, "OK", json!(n)),
            Err(e) => add(name, "WARN", json!(e.to_string())),
        }
    }
    for name in ["otel", "sync", "compress"] {
        let plist = home.join(format!("Library/LaunchAgents/dev.traka.{name}.plist"));
        add(
            &format!("{name} LaunchAgent"),
            if plist.is_file() { "OK" } else { "WARN" },
            json!(plist),
        );
        let err = data.join(format!("{name}.err"));
        match size(&err) {
            Ok(n) => add(&format!("{name} stderr bytes"), "OK", json!(n)),
            Err(e) => add(
                &format!("{name} stderr bytes"),
                "WARN",
                json!(e.to_string()),
            ),
        }
    }
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 4318));
    let listener = TcpStream::connect_timeout(&addr, Duration::from_millis(200));
    add(
        "OTLP listener",
        if listener.is_ok() { "OK" } else { "WARN" },
        json!(addr.to_string()),
    );

    for name in [
        ".claude/settings.json",
        ".codex/hooks.json",
        ".codex/config.toml",
        ".gemini/config/hooks.json",
    ] {
        match fs::read_to_string(home.join(name)) {
            Ok(text) if text.contains("traka") => add(name, "OK", json!("traka")),
            Ok(text) if name == ".codex/config.toml" && text.contains("http://127.0.0.1:4318") => {
                add(name, "OK", json!("loopback OTLP endpoint"))
            }
            Ok(_) => add(name, "WARN", json!("wiring missing")),
            Err(e) => add(name, "WARN", json!(e.to_string())),
        }
    }
    for path in [
        nope::resolve_decisions_path(home),
        nope::resolve_compactions_path(home),
        t3::resolve_events_path(home),
    ] {
        let name = path.file_name().unwrap().to_string_lossy();
        add(
            &name,
            if path.is_file() { "OK" } else { "INFO" },
            json!(path),
        );
    }
    checks
}

pub fn run(home: &Path, path: &Path, as_json: bool) -> bool {
    let checks = inspect(home, path);
    let ok = checks.iter().all(|c| c.status != "FAIL");
    if as_json {
        println!("{:#}", json!({"ok":ok,"checks":checks}));
    } else {
        let rows = checks
            .iter()
            .map(|c| {
                let detail = match c.detail.as_str() {
                    Some(s) => s.to_owned(),
                    None => c.detail.to_string(),
                };
                vec![c.status.into(), c.check.clone(), detail]
            })
            .collect::<Vec<_>>();
        report::print_table(&["status", "check", "detail"], &rows);
    }
    ok
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn isolated_home_reports_missing_healthy_and_insecure() {
        let home = std::env::temp_dir().join(format!("traka-doctor-{}", std::process::id()));
        let path = db::default_db_path(&home);
        assert!(!run(&home, &path, true));
        assert!(!path.exists());
        let bin = home.join(".local/bin/traka");
        fs::create_dir_all(bin.parent().unwrap()).unwrap();
        fs::write(&bin, b"").unwrap();
        fs::set_permissions(&bin, fs::Permissions::from_mode(0o700)).unwrap();
        let config = home.join(".claude/settings.json");
        fs::create_dir_all(config.parent().unwrap()).unwrap();
        fs::write(config, r#"{"command":"traka hook claude stop"}"#).unwrap();
        let conn = db::open_db(&path).unwrap();
        let archive = path.parent().unwrap().join("archive");
        fs::create_dir(&archive).unwrap();
        fs::write(archive.join("sample"), b"abc").unwrap();
        let checks = inspect(&home, &path);
        let find = |name| checks.iter().find(|c| c.check == name).unwrap();
        assert_eq!(find(".claude/settings.json").status, "OK");
        assert_eq!(find("archive bytes").detail, 3);
        assert_eq!(find("user_version").detail, db::SCHEMA_VERSION);
        assert_eq!(find("guard_compactions").detail, 0);
        assert_eq!(find("decisions.jsonl").status, "INFO");
        assert_eq!(find("compactions.log").status, "INFO");
        assert_eq!(find("t3-events.ndjson").status, "INFO");
        assert!(checks.iter().all(|c| c.status != "FAIL"));
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(!run(&home, &path, false));
        drop(conn);
        fs::remove_dir_all(home).unwrap();
    }
}
