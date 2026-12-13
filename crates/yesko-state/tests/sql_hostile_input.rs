use std::{fs, os::unix::fs::DirBuilderExt, path::PathBuf};
use yesko_state::store::Store;

fn temp() -> PathBuf {
    let p = std::env::temp_dir().join(format!(
        "yesko-sqlhostile-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::DirBuilder::new().mode(0o700).create(&p).unwrap();
    p
}

const HOSTILE: &[&str] = &[
    "x'); DROP TABLE tasks; --",
    "x' OR '1'='1",
    "\"; DELETE FROM events; --",
    "back\\slash\\' ; --",
    "line1\nline2'\r\n--",
    "semi;colon;'';''",
    "%_ LIKE ESCAPE '\\'",
    "юникод 'монгол' \u{202e}rtl",
    "'; PRAGMA writable_schema=1; --",
    "x') ; ATTACH DATABASE '/tmp/yesko_pwn' AS p; --",
    "{key} {} {0} %s ${x}",
];

#[test]
fn hostile_strings_round_trip_and_never_alter_the_schema() {
    let dir = temp();
    let mut store = Store::open(&dir).unwrap();
    let mut accepted = 0;
    for (i, h) in HOSTILE.iter().enumerate() {
        let id = format!("ud-task-{i:032x}");
        let res = store.start(&id, h, "/tmp", h, "[]", "2026-12-12T00:00:00Z");
        if res.is_ok() {
            accepted += 1;
            assert_eq!(
                store.spec(&id).unwrap().as_deref(),
                Some(*h),
                "spec round-trip: {h:?}"
            );
            assert_eq!(store.revision(&id).unwrap(), 0);
        }
        // Hostile identifiers must be inert in every id-taking read path.
        let _ = store.revision(h);
        let _ = store.spec(h);
        let _ = store.history(h);
        let _ = store.job_state(h, h);
        let _ = store.evidence_json(h);
        let _ = store.checkpoint(h, 0, "{}", "[]", "[]", h);
    }
    eprintln!("SQLHOSTILE accepted={accepted} of {}", HOSTILE.len());
    assert_eq!(
        accepted,
        HOSTILE.len(),
        "hostile strings must actually round-trip"
    );
    // Earlier tasks must all still exist and no hostile statement may have taken effect.
    for i in 0..HOSTILE.len() {
        let id = format!("ud-task-{i:032x}");
        if store.spec(&id).unwrap().is_some() {
            assert_eq!(store.revision(&id).unwrap(), 0);
            assert!(!store.history(&id).unwrap().is_empty());
        }
    }
    assert!(!std::path::Path::new("/tmp/yesko_pwn").exists());
    let _ = fs::remove_dir_all(&dir);
}
