use super::*;
use serde_json::json;

#[test]
fn normalize_windows_and_fallback_precedence() {
    let zone = Zone::parse("Asia/Ulaanbaatar").unwrap();
    let limits = normalize(
        &json!({
            "rateLimitsByLimitId": {"codex": {"planType":"fixture", "primary": {
                "usedPercent":25, "windowDurationMins":300, "resetsAt":0},
                "secondary":{"usedPercent":12.5,"windowDurationMins":10080}}},
            "rateLimits":{"limitId":"codex", "primary":{"usedPercent":99}}
        }),
        &zone,
    )
    .unwrap();
    assert_eq!(
        limits,
        json!([{"limit_id":"codex","plan_type":"fixture","windows":[
            {"kind":"five_hour","window_minutes":300,"used_percent":25,"remaining_percent":75,
             "resets_at":0,"reset_utc":"1970-01-01T00:00:00+00:00","reset_local":"1970-01-01T07:00:00+07:00"},
            {"kind":"weekly","window_minutes":10080,"used_percent":12.5,"remaining_percent":87.5,
             "resets_at":null,"reset_utc":null,"reset_local":null}
        ]}])
    );
}

#[test]
fn missing_windows_and_unknown_duration() {
    let zone = Zone::parse("UTC").unwrap();
    let limits = normalize(&json!({"rateLimits":{"primary":{"usedPercent":0}}}), &zone).unwrap();
    assert_eq!(limits[0]["limit_id"], "codex");
    assert_eq!(limits[0]["windows"][0]["kind"], "other");
    assert!(limits[0]["windows"][0]["window_minutes"].is_null());
    assert_eq!(
        normalize(&json!({"rateLimits":{}}), &zone).unwrap()[0]["windows"],
        json!([])
    );
    assert_eq!(
        normalize(&json!({}), &zone).unwrap_err().status,
        "unavailable"
    );
}

#[test]
fn rejects_invalid_fields_and_parameters() {
    let zone = Zone::parse("UTC").unwrap();
    for raw in [
        json!(null),
        json!({"rateLimits":[]}),
        json!({"rateLimits":{"primary":{"usedPercent":true}}}),
        json!({"rateLimits":{"primary":{"usedPercent":101}}}),
        json!({"rateLimits":{"primary":{"usedPercent":1,"windowDurationMins":0}}}),
        json!({"rateLimits":{"primary":{"usedPercent":1,"resetsAt":1e30}}}),
        json!({"rateLimits":{"planType":false}}),
    ] {
        assert_eq!(
            normalize(&raw, &zone).unwrap_err().status,
            "invalid_response"
        );
    }
    for seconds in [0.0, -1.0, 61.0, f64::NAN, f64::INFINITY] {
        assert_eq!(read_usage(seconds, "UTC")["status"], "invalid_params");
    }
    assert_eq!(read_usage(25.0, "Not/A_Zone")["status"], "invalid_params");
}

#[cfg(unix)]
mod fixture {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    struct Script(std::path::PathBuf);
    impl Script {
        fn new(body: &str) -> Self {
            let path = loop {
                let p = std::env::temp_dir().join(format!(
                    "ud-codex-fixture-{}-{}",
                    std::process::id(),
                    NEXT.fetch_add(1, Ordering::Relaxed)
                ));
                match std::fs::create_dir(&p) {
                    Ok(()) => break p,
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                    Err(e) => panic!("fixture directory: {e}"),
                }
            };
            let exe = path.join("codex");
            std::fs::write(&exe, format!("#!/bin/sh\nset -eu\n{body}\n")).unwrap();
            std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o700)).unwrap();
            Self(path)
        }
        fn run(&self, secs: f64) -> std::result::Result<Value, UsageError> {
            query(&self.0.join("codex"), Duration::from_secs_f64(secs))
        }
    }
    impl Drop for Script {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    #[test]
    fn path_search_rejects_relative_and_keeps_explicit_absolute() {
        let script = Script::new("exit 0");
        assert_eq!(find_in_path(std::ffi::OsStr::new(".")), None);
        let path = std::env::join_paths([script.0.as_path()]).unwrap();
        assert_eq!(find_in_path(&path), Some(script.0.join("codex")));
    }

    #[test]
    fn executable_busy_retry_obeys_deadline() {
        use std::fs::OpenOptions;
        use std::time::{Duration, Instant};
        let script = Script::new("exit 0");
        let _writer = OpenOptions::new()
            .write(true)
            .open(script.0.join("codex"))
            .unwrap();
        let start = Instant::now();
        let result = script.run(0.035).unwrap_err();
        assert_eq!(result.status, "timeout");
        assert!(start.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn read_only_handshake_and_notification_filter() {
        let script = Script::new(
            r#"
[ "$#" = 2 ] && [ "$1" = app-server ] && [ "$2" = --stdio ] || exit 9
IFS= read -r req
case "$req" in *'"method":"initialize"'*'"experimentalApi":true'*) ;; *) exit 9;; esac
printf '%s\n' '{"method":"notification","params":{"ignored":true}}' '{"id":1,"result":{}}'
IFS= read -r req
[ "$req" = '{"method":"initialized"}' ] || exit 9
IFS= read -r req
[ "$req" = '{"id":2,"method":"account/rateLimits/read"}' ] || exit 9
printf '%s\n' '{"id":999,"error":{"code":401}}' '{"id":2,"result":{"rateLimits":{"primary":{"usedPercent":7}},"ignored":"fixture"}}'
"#,
        );
        assert_eq!(
            script.run(2.0).unwrap()["rateLimits"]["primary"]["usedPercent"],
            7
        );
    }
    #[test]
    fn backend_errors_are_redacted() {
        let script = Script::new(
            r#"IFS= read -r req; printf '%s\n' '{"id":1,"error":{"code":401,"message":"fixture-secret"}}'"#,
        );
        let err = script.run(2.0).unwrap_err();
        assert_eq!(err.status, "auth_required");
        assert!(!err.message.contains("fixture-secret"));
    }
    #[test]
    fn malformed_and_oversize_are_rejected() {
        let script = Script::new("IFS= read -r req; printf '%s\\n' 'not json'");
        assert_eq!(script.run(2.0).unwrap_err().status, "invalid_response");
        let script = Script::new("IFS= read -r req; exec head -c 1048577 /dev/zero");
        assert_eq!(script.run(2.0).unwrap_err().status, "invalid_response");
    }
    #[test]
    fn owned_child_gets_term_and_is_reaped() {
        let script = Script::new(
            r#"
trap 'printf terminated > "$0.terminated"; exit 0' TERM
IFS= read -r req
printf '%s\n' '{"id":1,"result":{}}'
IFS= read -r req
IFS= read -r req
printf '%s\n' '{"id":2,"result":{}}'
while :; do :; done
"#,
        );
        assert_eq!(script.run(2.0).unwrap(), json!({}));
        assert_eq!(
            std::fs::read_to_string(script.0.join("codex.terminated")).unwrap(),
            "terminated"
        );
    }
    #[test]
    fn timeout_and_eof() {
        let script = Script::new("while :; do :; done");
        assert_eq!(script.run(0.05).unwrap_err().status, "timeout");
        let script = Script::new("exit 0");
        assert_eq!(script.run(2.0).unwrap_err().status, "backend_error");
    }
}

#[test]
fn exact_historical_offset_and_fractional_timestamp() {
    let offset = chrono::FixedOffset::east_opt(5 * 3600 + 41 * 60 + 16).unwrap();
    let time = timestamp(-0.25).unwrap();
    assert_eq!(iso(time).unwrap(), "1969-12-31T23:59:59.750000+00:00");
    assert_eq!(
        iso(time.with_timezone(&offset)).unwrap(),
        "1970-01-01T05:41:15.750000+05:41:16"
    );
}
