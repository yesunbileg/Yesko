use rusqlite::Connection;
use yesko_state::db::{migrate_omni, migrate_workspace};

#[test]
fn omni_legacy_columns_and_null_identity_are_idempotent() {
    let mut db = Connection::open_in_memory().unwrap();
    db.execute_batch("CREATE TABLE jobs(id TEXT PRIMARY KEY,action TEXT,status TEXT,created REAL,updated REAL,result TEXT,progress TEXT); INSERT INTO jobs VALUES('j1','test','running',1,2,NULL,NULL);").unwrap();
    migrate_omni(&mut db).unwrap();
    db.execute_batch("UPDATE jobs SET pid=42 WHERE id='j1';")
        .unwrap();
    for _ in 0..2 {
        migrate_omni(&mut db).unwrap();
    }
    assert_eq!(
        db.query_row(
            "SELECT count(*) FROM processes WHERE job_id='j1' AND pid=42",
            [],
            |r| r.get::<_, i64>(0)
        )
        .unwrap(),
        1
    );
    assert_eq!(
        db.query_row("SELECT status FROM jobs WHERE id='j1'", [], |r| r
            .get::<_, String>(0))
            .unwrap(),
        "running"
    );
}

fn legacy_workspace() -> Connection {
    let db = Connection::open_in_memory().unwrap();
    db.execute_batch(r#"CREATE TABLE tasks(id TEXT PRIMARY KEY,goal TEXT NOT NULL,root TEXT NOT NULL,state TEXT NOT NULL,revision INTEGER NOT NULL DEFAULT 0,checkpoint TEXT NOT NULL DEFAULT '{}',created TEXT NOT NULL,updated TEXT NOT NULL);
        CREATE TABLE events(id TEXT PRIMARY KEY,task_id TEXT NOT NULL REFERENCES tasks(id),tool TEXT NOT NULL,status TEXT NOT NULL,started TEXT NOT NULL,finished TEXT,details TEXT NOT NULL);
        INSERT INTO tasks VALUES('t','synthetic','/fixture','active',7,'{"evidence":["fixture.txt"]}','a','b');
        INSERT INTO events VALUES('e1','t','search_start','succeeded','a','a','{"id":"ud-s-0123456789abcdef","running":true}');
        INSERT INTO events VALUES('e2','t','search_results','succeeded','b','b','{"id":"ud-s-0123456789abcdef","running":false,"exitCode":1}');
        INSERT INTO events VALUES('e3','t','search_results','succeeded','c','c','{"id":"ud-s-0123456789abcdef","running":true}');"#).unwrap();
    db
}

#[test]
fn workspace_preserves_only_existing_checkpoint_and_replays_jobs() {
    let mut db = legacy_workspace();
    migrate_workspace(&mut db).unwrap();
    migrate_workspace(&mut db).unwrap();
    let (rev, kind, snapshot): (i64, String, String) = db
        .query_row(
            "SELECT revision,kind,snapshot FROM workspace_history",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert_eq!(rev, 7);
    assert_eq!(kind, "legacy_checkpoint");
    let v: serde_json::Value = serde_json::from_str(&snapshot).unwrap();
    assert_eq!(v["evidence"][0]["status"], "unverified");
    assert_eq!(
        db.query_row("SELECT state FROM workspace_jobs", [], |r| r
            .get::<_, String>(0))
            .unwrap(),
        "completed"
    );
    assert_eq!(
        db.query_row("SELECT count(*) FROM workspace_history", [], |r| r
            .get::<_, i64>(0))
            .unwrap(),
        1
    );
}

#[test]
fn workspace_bad_checkpoint_rolls_back() {
    let mut db = legacy_workspace();
    db.execute("UPDATE tasks SET checkpoint='not-json'", [])
        .unwrap();
    assert!(migrate_workspace(&mut db).is_err());
    assert_eq!(
        db.query_row(
            "SELECT count(*) FROM sqlite_master WHERE name='workspace_history'",
            [],
            |r| r.get::<_, i64>(0)
        )
        .unwrap(),
        0
    );
}

#[test]
fn databases_are_not_interchangeable() {
    let mut db = legacy_workspace();
    assert!(migrate_omni(&mut db).is_err());
    assert_eq!(
        db.query_row(
            "SELECT count(*) FROM sqlite_master WHERE name='jobs'",
            [],
            |r| r.get::<_, i64>(0)
        )
        .unwrap(),
        0
    );
}

#[cfg(unix)]
#[test]
fn private_open_rejects_hard_linked_db_and_sidecars() {
    use std::{
        fs,
        os::unix::fs::PermissionsExt,
        time::{SystemTime, UNIX_EPOCH},
    };
    use yesko_state::db::{open_private, DatabaseKind};
    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let parent =
        std::env::temp_dir().join(format!("yesko-state-link-{}-{unique}", std::process::id()));
    fs::create_dir(&parent).unwrap();
    struct Cleanup(std::path::PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    let _cleanup = Cleanup(parent.clone());
    fs::set_permissions(&parent, fs::Permissions::from_mode(0o700)).unwrap();
    let victim = parent.join("fixture");
    fs::write(&victim, b"synthetic fixture").unwrap();
    fs::set_permissions(&victim, fs::Permissions::from_mode(0o600)).unwrap();
    for suffix in ["", "-wal", "-shm", "-journal"] {
        let root = parent.join(format!("case{suffix}"));
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let alias = root.join(format!("state.sqlite3{suffix}"));
        fs::hard_link(&victim, &alias).unwrap();
        let err = open_private(&root, DatabaseKind::Omni)
            .err()
            .expect("accepted hard-linked state path");
        assert_eq!(
            err.to_string(),
            "unsafe state path permissions or type",
            "alias {suffix}"
        );
        assert_eq!(fs::read(&victim).unwrap(), b"synthetic fixture");
        fs::remove_file(alias).unwrap();
    }
    let root = parent.join("valid");
    assert!(open_private(&root, DatabaseKind::Omni).is_ok());
}
