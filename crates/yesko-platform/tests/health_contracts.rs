use std::{
    fs,
    path::PathBuf,
    time::{Duration, SystemTime},
};
use yesko_platform::{system_health as health, system_metrics as metrics};

#[test]
fn proc_cpu_contract() {
    let (cpu, count, boot) = metrics::parse_stat(
        "cpu 100 20 30 400 5 6 7 8 9 10\ncpu0 1\ncpu1 2\nbtime 1234\n",
        100,
    )
    .unwrap();
    assert_eq!(count, 2);
    assert_eq!(boot, 1234);
    assert_eq!(cpu.user, 1.0);
    assert_eq!(cpu.guest_nice, 0.1);
    assert!(metrics::parse_stat("cpu 1 2\n", 100).is_err());
    assert!(metrics::parse_stat("cpu 1 2 3 4\ncpu0 0\nbtime 1\n", 0).is_err());
}

#[test]
fn memory_contract() {
    let (mem, swap) = metrics::parse_memory("MemTotal: 1000 kB\nMemFree: 200 kB\nMemAvailable: 500 kB\nBuffers: 50 kB\nCached: 100 kB\nSReclaimable: 20 kB\nSwapTotal: 100 kB\nSwapFree: 40 kB\nShmem: 10 kB\nActive: 100 kB\nInactive: 20 kB\n", "pswpin 2\npswpout 3\n", 4096).unwrap();
    assert_eq!(mem.total, 1024000);
    assert_eq!(mem.cached, 122880);
    assert_eq!(mem.used, 645120);
    assert_eq!(mem.percent, 50.0);
    assert_eq!(swap.sin, 8192);
    assert_eq!(swap.percent, 60.0);
    assert!(metrics::parse_memory("MemTotal: 1 kB\n", "", 4096).is_err());
}

#[test]
fn mount_and_machine_wire() {
    assert_eq!(metrics::decode_mount("/a\\040b\\134c").unwrap(), "/a b\\c");
    assert!(metrics::decode_mount("/a\\999").is_err());
    let m = metrics::MachineStatus {
        hostname: "fixture".into(),
        platform: "linux x64".into(),
        release: "test".into(),
        uptime_seconds: 1,
        total_memory_bytes: 100,
        free_memory_bytes: 30,
        configured_root: "/fixture".into(),
    };
    let value = m.mcp_result().unwrap();
    let inner: serde_json::Value =
        serde_json::from_str(value["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(inner["freeMemoryBytes"], 30);
    assert_eq!(inner["configuredRoot"], "/fixture");
    assert_eq!(inner.as_object().unwrap().len(), 7);
}

#[test]
fn health_worker_and_report() {
    assert!(health::worker_result("unsupported", None).1);
    assert!(!health::worker_result("client_timeout", None).1);
    assert!(!health::worker_result("error", Some("private token")).1);
    assert!(!health::worker_result("error", Some("private token"))
        .2
        .contains("token"));
    let rows = health::collect(|name, timeout| {
        assert_eq!(timeout, Duration::from_millis(350));
        if name == "browser" {
            Err(())
        } else {
            Ok((true, "fixture".into()))
        }
    });
    assert_eq!(
        rows.iter().map(|r| r.0.as_str()).collect::<Vec<_>>(),
        ["Hyprland", "Hypr events", "worker", "SQLite", "browser"]
    );
    assert_eq!(health::report(&rows).0, 1);
    assert_eq!(
        serde_json::to_value(&rows[0]).unwrap(),
        serde_json::json!(["Hyprland", true, "fixture"])
    );
}

#[test]
fn cache_ttl_identity_and_validation() {
    let now = SystemTime::UNIX_EPOCH + Duration::from_secs(100);
    assert!(health::fresh(now, now - Duration::from_secs(29)));
    assert!(!health::fresh(now, now - Duration::from_secs(30)));
    assert!(!health::fresh(now, now + Duration::from_secs(1)));
    let a = health::cache_key(&["a", "bc"]);
    assert_ne!(a, health::cache_key(&["ab", "c"]));
    assert_eq!(a.len(), 20);
    assert!(health::decode_cache(b"[]").is_none());
    assert!(health::decode_cache(br#"[["worker",1,"ok"]]"#).is_none());
    assert!(health::decode_cache(br#"[["worker",true,"ok"]]"#).is_none());
}

fn temp() -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "ud-t111-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir(&path).unwrap();
    path
}

#[test]
fn sqlite_readonly_and_cache() {
    let dir = temp();
    let db = dir.join("state.sqlite3");
    assert!(!health::sqlite_check(&db).1);
    {
        let conn = rusqlite::Connection::open(&db).unwrap();
        conn.execute("CREATE TABLE jobs(id INTEGER)", []).unwrap();
    }
    assert!(health::sqlite_check(&db).1);
    let cache = dir.join("private");
    let key = health::cache_key(&["synthetic"]);
    let rows = health::quick_checks(&cache, &key, || {
        health::collect(|_, _| Ok((true, "fixture".into())))
    });
    assert!(rows[0].1);
    let again = health::quick_checks(&cache, &key, || panic!("cache miss"));
    assert_eq!(rows, again);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn readiness_requires_all_checks_exactly_once() {
    let full = health::collect(|_, _| Ok((true, "fixture".into())));
    assert_eq!(health::report(&full).0, 0);
    assert_eq!(
        health::decode_cache(&serde_json::to_vec(&full).unwrap()),
        Some(full.clone())
    );

    let partial = full[..4].to_vec();
    assert_ne!(health::report(&partial).0, 0);
    assert!(health::decode_cache(&serde_json::to_vec(&partial).unwrap()).is_none());

    let mut duplicate = full.clone();
    duplicate[4] = duplicate[0].clone();
    assert_ne!(health::report(&duplicate).0, 0);
    assert!(health::decode_cache(&serde_json::to_vec(&duplicate).unwrap()).is_none());

    let mut unknown = full;
    unknown[4].0 = "unknown".into();
    assert_ne!(health::report(&unknown).0, 0);
    assert!(health::decode_cache(&serde_json::to_vec(&unknown).unwrap()).is_none());
}
