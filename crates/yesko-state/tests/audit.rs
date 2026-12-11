use serde_json::json;
use std::{
    fs,
    path::PathBuf,
    sync::Arc,
    thread,
    time::{SystemTime, UNIX_EPOCH},
};
use yesko_state::audit::*;

struct Temp(PathBuf);
impl Temp {
    fn new() -> Self {
        let p = std::env::temp_dir().join(format!(
            "ud-audit-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        {
            use std::os::unix::fs::DirBuilderExt;
            fs::DirBuilder::new().mode(0o700).create(&p).unwrap();
        }
        Self(p)
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn event(status: &str) -> serde_json::Value {
    json!({"id":"test-id","tool":"run_command","status":status,"reason":"command_failed","startedAt":"2026-10-22T00:00:00.000Z","durationMs":10})
}
#[test]
fn scrub_failure_and_limit() {
    let secrets = vec!["synthetic-known-123456".to_owned()];
    let row = audit_row(
        &event("failed"),
        &json!({"command":"bash","args":["--token", secrets[0],"-c","PASSWORD=hidden-value; curl https://user:pass@example.org/?api_key=hidden-query"],"cwd":"/tmp","timeoutMs":1000}),
        Some(
            &json!({"code":7,"stdout":"token=hidden-output","stderr":format!("lookup failed {} {}", secrets[0], "x".repeat(10000))}),
        ),
        None,
        &secrets,
    );
    for hidden in [
        secrets[0].as_str(),
        "hidden-value",
        "user:pass",
        "hidden-query",
        "hidden-output",
    ] {
        assert!(!row.to_string().contains(hidden));
    }
    assert_eq!(row["diagnostics"]["exitCode"], 7);
    assert_eq!(row["diagnostics"]["args"][1], "[REDACTED]");
    assert_eq!(
        row["diagnostics"]["stderr"]
            .as_str()
            .unwrap()
            .chars()
            .count(),
        4096
    );
    assert_eq!(row["diagnosticsTruncated"], true);
    assert_eq!(
        redact("Authorization: Bearer synthetic123456", &[]),
        "Authorization: [REDACTED]"
    );
    assert!(!redact("private_key=synthetic-value", &[]).contains("synthetic-value"));
}
#[test]
fn omit_payloads() {
    let row = audit_row(
        &event("succeeded"),
        &json!({"command":"echo"}),
        Some(&json!({"code":0,"stdout":"PRIVATE_OUTPUT","stderr":"PRIVATE_STDERR"})),
        None,
        &[],
    );
    assert_eq!(row["diagnostics"]["exitCode"], 0);
    assert!(!row.to_string().contains("PRIVATE_"));
    let row = audit_row(
        &json!({"tool":"write_file","status":"succeeded"}),
        &json!({"content":"PRIVATE_BODY"}),
        Some(&json!({"content":"PRIVATE_RESPONSE"})),
        None,
        &[],
    );
    assert!(row.get("diagnostics").is_none());
    let row = audit_row(
        &event("failed"),
        &json!({}),
        None,
        Some(&json!({"name":"Error","message":"missing pipeline.py"})),
        &[],
    );
    assert_eq!(
        row["diagnostics"]["error"]["message"],
        "missing pipeline.py"
    );
}
#[test]
fn rotate_and_restart() {
    use std::os::unix::fs::PermissionsExt;
    let t = Temp::new();
    let target = t.0.join("tool-history.jsonl");
    let writer = Arc::new(AuditWriter::new(&target, 1000).unwrap());
    writer.append(&json!({"id":"old"})).unwrap();
    let handles: Vec<_> = (0..30)
        .map(|i| {
            let w = writer.clone();
            thread::spawn(move || {
                w.append(&json!({"id":i,"message":"diagnostic text"}))
                    .unwrap()
            })
        })
        .collect();
    for h in handles {
        h.join().unwrap();
    }
    drop(writer);
    let writer = AuditWriter::new(&target, 1000).unwrap();
    writer.append(&json!({"id":"restart"})).unwrap();
    let rows = writer.history().unwrap();
    assert_eq!(rows.len(), 32);
    for i in 0..30 {
        assert_eq!(rows.iter().filter(|r| r["id"] == i).count(), 1);
    }
    assert_eq!(rows.last().unwrap()["id"], "restart");
    for p in [target.clone(), t.0.join("tool-history.jsonl.1")] {
        let meta = fs::metadata(p).unwrap();
        assert!(meta.len() <= 1000);
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    }
    assert_eq!(
        fs::metadata(&t.0).unwrap().permissions().mode() & 0o777,
        0o700
    );
}
#[test]
fn reject_symlink_and_fifo() {
    use std::os::unix::fs::symlink;
    let t = Temp::new();
    let protected = t.0.join("protected");
    fs::write(&protected, "unchanged").unwrap();
    let target = t.0.join("audit");
    symlink(&protected, &target).unwrap();
    let w = AuditWriter::new(&target, 1000).unwrap();
    assert!(w.append(&json!({"id":"test"})).is_err());
    assert_eq!(fs::read_to_string(&protected).unwrap(), "unchanged");
    fs::remove_file(&target).unwrap();
    use std::{ffi::CString, os::unix::ffi::OsStrExt};
    let c = CString::new(target.as_os_str().as_bytes()).unwrap();
    // SAFETY: c is a NUL-terminated path in our synthetic fixture directory.
    assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
    assert!(w.append(&json!({"id":"fifo"})).is_err());
    fs::remove_file(&target).unwrap();
    fs::hard_link(&protected, &target).unwrap();
    assert!(w.append(&json!({"id":"hardlink"})).is_err());
    assert_eq!(fs::read_to_string(protected).unwrap(), "unchanged");
}
#[test]
fn journal_privacy_and_sequence() {
    let t = Temp::new();
    let target = t.0.join("journal.ndjson");
    let w = AuditWriter::new(&target, 8192).unwrap();
    let s1 = w.reserve_seq().unwrap();
    let s2 = AuditWriter::new(&target, 8192)
        .unwrap()
        .reserve_seq()
        .unwrap();
    assert!(s2 > s1);
    let row = journal_row(
        s2,
        "2026-01-01T00:00:00.000Z",
        "observe",
        "screen",
        &json!({"nested":[{"text":"synthetic typed"},{"text":42}],"token":"synthetic-token"}),
        "ok",
        12.34,
        Some("PRIVATE_OBSERVATION"),
        None,
        Some(s1),
        false,
        None,
        None,
        &[],
    );
    assert_eq!(row["args"]["nested"][0]["text"]["redacted"], true);
    assert_eq!(row["args"]["nested"][1]["text"]["chars"], 2);
    assert_eq!(row["parent"], s1);
    assert!(!row.to_string().contains("synthetic typed"));
    assert!(!row.to_string().contains("synthetic-token"));
    assert!(!row.to_string().contains("PRIVATE_OBSERVATION"));
    assert!(!replayable(&row));
    assert!(replayable(
        &json!({"kind":"act","outcome":"ok","tool":"future_tool"})
    ));
    assert!(!replayable(
        &json!({"kind":"act","outcome":"ok","tool":"sequence"})
    ));
    assert!(!replayable(
        &json!({"kind":"act","outcome":"ok","tool":"keyboard","by":"replay"})
    ));
}

#[test]
fn mcp_response_and_history_budget() {
    let response = json!({"content":[{"type":"image"},{"type":"text","text":"{\"code\":7,\"stderr\":\"synthetic failure\"}"}]});
    let row = audit_mcp_row(&event("failed"), &json!({}), Some(&response), None, &[]);
    assert_eq!(row["diagnostics"]["exitCode"], 7);
    let err = json!({"isError":true,"content":[{"type":"text","text":"doctor failed"}]});
    let row = audit_mcp_row(
        &json!({"tool":"developer_route","status":"failed"}),
        &json!({}),
        Some(&err),
        None,
        &[],
    );
    assert_eq!(row["diagnostics"]["error"]["message"], "doctor failed");
    let t = Temp::new();
    let w = AuditWriter::new(t.0.join("history"), 50000).unwrap();
    for i in 0..10 {
        w.append(&json!({"id":i,"message":"x".repeat(200)}))
            .unwrap();
    }
    let page = w.history_page(100, 800).unwrap();
    assert_eq!(page["truncated"], true);
    assert_eq!(page["events"].as_array().unwrap().last().unwrap()["id"], 9);
    assert!(serde_json::to_vec(&page).unwrap().len() <= 800);
}

#[test]
fn configured_lifecycle_and_replay_plan() {
    use yesko_state::journal::*;
    let t = Temp::new();
    let config = JournalConfig::from_lookup(
        |k| match k {
            "OMNIMCP_JOURNAL" => Some("1".into()),
            "XDG_STATE_HOME" => Some(t.0.to_string_lossy().into_owned()),
            "OMNIMCP_DRYRUN" => Some("YES".into()),
            "OMNIMCP_JOURNAL_TEXT" => Some("maybe".into()),
            _ => None,
        },
        Some(&t.0),
    )
    .unwrap();
    assert!(config.dry_run());
    assert!(!config.text_recorded());
    assert!(config.refuse_if_dry("fixture").is_err());
    let j = Journal::new(config, "", "cli");
    j.start("2026-01-01T00:00:00Z", "v1", 1);
    j.start("2026-01-01T00:00:01Z", "v1", 1);
    let parent = j.begin("sequence", "act", &json!({}), None);
    let child = j.begin(
        "pointer",
        "act",
        &json!({"action":"click"}),
        parent.sequence(),
    );
    let child_seq = child.sequence().unwrap();
    j.complete(
        child,
        "2026-01-01T00:00:02Z",
        Outcome::Ok,
        Some("clicked"),
        None,
    );
    j.complete(parent, "2026-01-01T00:00:03Z", Outcome::Ok, None, None);
    j.stop("2026-01-01T00:00:04Z", 1);
    let rows = j.history().unwrap();
    assert_eq!(rows.len(), 4);
    assert_eq!(rows[1]["seq"], child_seq);
    assert_eq!(rows[1]["dry"], true);
    assert_eq!(rows[1]["source"], "cli");
    let plan = replay_plan(&rows).unwrap();
    assert_eq!(plan.len(), 1);
    assert!(
        replay_plan(&[json!({"seq":1,"kind":"act","outcome":"ok","tool":"future","args":{}})])
            .is_err()
    );
    assert!(replay_plan(&[json!({"seq":1,"kind":"act","outcome":"ok","tool":"keyboard","args":{"text":{"redacted":true}}})]).is_err());
}

#[test]
fn journal_best_effort_preserves_result_and_refusals() {
    use yesko_state::journal::*;
    let t = Temp::new();
    let bad = t.0.join("not-a-directory");
    fs::write(&bad, "fixture").unwrap();
    let config = JournalConfig::from_lookup(
        |k| {
            if k == "OMNIMCP_JOURNAL" {
                Some(bad.join("journal").to_string_lossy().into_owned())
            } else {
                None
            }
        },
        Some(&t.0),
    )
    .unwrap();
    let j = Journal::new(config, "", "");
    let result: Result<i32, &str> = j.record_call(
        "pointer",
        "act",
        &json!({}),
        None,
        || Ok(42),
        |_| None,
        |_| false,
    );
    assert_eq!(result, Ok(42));
    let result: Result<i32, &str> = j.record_call(
        "pointer",
        "act",
        &json!({}),
        None,
        || Err("refused"),
        |_| None,
        |_| true,
    );
    assert_eq!(result, Err("refused"));
    assert!(j.had_write_failure());
}

#[test]
fn explicit_text_opt_in_and_safe_directory() {
    let input = json!({"text":"synthetic fixture text","token":"synthetic fixture token"});
    assert!(journal_redact_mode(&input, &[], false)["text"].is_object());
    assert_eq!(
        journal_redact_mode(&input, &[], true)["text"],
        "synthetic fixture text"
    );
    assert_eq!(
        journal_redact_mode(&input, &[], true)["token"],
        "[REDACTED]"
    );
    use std::os::unix::fs::PermissionsExt;
    let t = Temp::new();
    let dir = t.0.join("shared");
    fs::create_dir(&dir).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(AuditWriter::new(dir.join("audit"), 1000).is_err());
    assert_eq!(
        fs::metadata(dir).unwrap().permissions().mode() & 0o777,
        0o755
    );
}

#[test]
fn journal_masks_separate_credential_arguments() {
    let input = json!({"nested":{"argv":["--token","fixture-value-one","--name","safe-name","--password",{"raw":"fixture-value-two"}],"text":"visible fixture"}});
    for text_recorded in [false, true] {
        let row = journal_redact_mode(&input, &[], text_recorded);
        assert_eq!(row["nested"]["argv"][1], "[REDACTED]");
        assert_eq!(row["nested"]["argv"][3], "safe-name");
        assert_eq!(row["nested"]["argv"][5], "[REDACTED]");
        assert!(!row.to_string().contains("fixture-value-one"));
        assert!(!row.to_string().contains("fixture-value-two"));
    }
}
