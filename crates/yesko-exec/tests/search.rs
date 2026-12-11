use std::{
    fs,
    path::PathBuf,
    thread,
    time::{Duration, Instant},
};
use yesko_exec::search::{
    omni_search_args, parse_matches, SearchKind, SearchRequest, SearchStore, State, LOG_CAP,
};

struct Temp(PathBuf);
impl Temp {
    fn new() -> Self {
        let p = std::env::temp_dir().join(format!(
            "ud-search-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&p).unwrap();
        Self(p)
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn rg_bin() -> PathBuf {
    let default = PathBuf::from("/usr/bin/rg");
    if default.exists() {
        return default;
    }
    if let Some(paths) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&paths) {
            let cand = dir.join("rg");
            if cand.exists() {
                return cand;
            }
        }
    }
    default
}
fn store(t: &Temp) -> SearchStore {
    SearchStore::new(
        &t.0,
        vec![t.0.clone()],
        &t.0.join("state"),
        PathBuf::from(env!("CARGO_BIN_EXE_yesko-search-worker")),
        rg_bin(),
    )
    .unwrap()
}
fn request(t: &Temp, pattern: &str) -> SearchRequest {
    SearchRequest {
        directory: t.0.join("data"),
        pattern: pattern.into(),
        search_type: SearchKind::Content,
        literal: true,
        ignore_case: true,
        file_glob: Some("*.txt".into()),
    }
}
fn wait(s: &SearchStore, id: &str) -> yesko_exec::search::Results {
    let start = Instant::now();
    loop {
        let r = s.search_results(id, 0, 50).unwrap();
        if !r.running {
            return r;
        }
        assert!(start.elapsed() < Duration::from_secs(10));
        thread::sleep(Duration::from_millis(20));
    }
}
#[test]
fn complete_records_only() {
    let data = b"a\nb\npartial";
    assert_eq!(parse_matches(SearchKind::Files, data).len(), 2);
    let json = b"{\"type\":\"match\",\"data\":{\"path\":{\"text\":\"x\"},\"line_number\":2,\"lines\":{\"text\":\"abc\\n\"}}}\n{\"type\":\"summary\"}\n{broken}\n";
    let matches = parse_matches(SearchKind::Content, json);
    assert_eq!(matches.len(), 1);
    assert_eq!(matches[0]["line"], 2);
    assert_eq!(LOG_CAP, 4 * 1024 * 1024);
}
#[test]
fn omni_argument_boundary() {
    let args =
        omni_search_args(std::path::Path::new("/tmp/data"), "--help", "*.txt", true).unwrap();
    assert_eq!(&args[args.len() - 3..], &["--", "--help", "/tmp/data"]);
    assert!(args.contains(&"--fixed-strings".into()));
}
#[test]
fn real_rg_and_retained_page() {
    let t = Temp::new();
    fs::create_dir(t.0.join("data")).unwrap();
    fs::write(t.0.join("data/a.txt"), "HELLO\nhello\n").unwrap();
    fs::write(t.0.join("data/b.bin"), "hello\n").unwrap();
    let s = store(&t);
    let a = s.search_start(request(&t, "hello")).unwrap();
    let r = wait(&s, &a.id);
    assert_eq!(r.total_so_far, 2);
    assert_eq!(r.exit_code.as_deref(), Some("0"));
    let page = s.search_results(&a.id, 0, 1).unwrap();
    assert_eq!(page.next_offset, Some(1));
    assert_eq!(s.search_results(&a.id, 1, 1).unwrap().results.len(), 1);
    let reopened = store(&t);
    let inv = reopened.list_searches(25, 0).unwrap();
    assert_eq!(inv.searches[0].state, State::Succeeded);
    assert_eq!(inv.searches[0].result_count, Some(2));
    let none = s.search_start(request(&t, "not-present")).unwrap();
    assert_eq!(wait(&s, &none.id).exit_code.as_deref(), Some("1"));
}
#[test]
fn invalid_scope_and_offsets() {
    let t = Temp::new();
    fs::create_dir(t.0.join("data")).unwrap();
    let s = store(&t);
    let mut q = request(&t, "x");
    q.directory = PathBuf::from("/");
    assert!(s.search_start(q).is_err());
    assert!(s.search_results("../../escape", 0, 1).is_err());
    assert!(s.list_searches(0, 0).is_err());
}
#[test]
fn filenames_and_unknown_legacy() {
    let t = Temp::new();
    fs::create_dir(t.0.join("data")).unwrap();
    fs::write(t.0.join("data/needle.txt"), "x").unwrap();
    fs::write(t.0.join("data/other.txt"), "x").unwrap();
    let s = store(&t);
    let mut q = request(&t, "needle");
    q.search_type = SearchKind::Files;
    let a = s.search_start(q).unwrap();
    let r = wait(&s, &a.id);
    assert_eq!(r.total_so_far, 1);
    assert!(r.results[0]["path"]
        .as_str()
        .unwrap()
        .ends_with("needle.txt"));
    let id = "ud-s-0000000000000001";
    let meta = serde_json::json!({"id":id,"kind":"search","searchType":"files","directory":t.0.join("data"),"created_at":0});
    fs::write(
        t.0.join("state").join(format!("{id}.json")),
        meta.to_string(),
    )
    .unwrap();
    let rows = s.list_searches(25, 0).unwrap().searches;
    let old = rows.iter().find(|r| r.id == id).unwrap();
    assert_eq!(old.state, State::Unknown);
    assert_eq!(old.result_count, None);
}
#[test]
fn rejects_symlink_log_and_metadata() {
    use std::os::unix::fs::symlink;
    let t = Temp::new();
    fs::create_dir(t.0.join("data")).unwrap();
    let s = store(&t);
    let id = "ud-s-0000000000000002";
    let meta = serde_json::json!({"id":id,"kind":"search","searchType":"files","directory":t.0.join("data"),"created_at":0});
    fs::write(
        t.0.join("state").join(format!("{id}.json")),
        meta.to_string(),
    )
    .unwrap();
    fs::write(t.0.join("outside"), "not a result\n").unwrap();
    symlink(
        t.0.join("outside"),
        t.0.join("state").join(format!("{id}.log")),
    )
    .unwrap();
    assert!(s.search_results(id, 0, 1).is_err());
    assert_eq!(
        s.list_searches(25, 0).unwrap().searches[0].result_count,
        None
    );
}
#[test]
fn cancellation_preserves_observed_state() {
    use std::os::unix::fs::PermissionsExt;
    let t = Temp::new();
    fs::create_dir(t.0.join("data")).unwrap();
    // Synthetic executable, not a real provider or real ripgrep test.
    let fake = t.0.join("fake-rg");
    fs::write(&fake, "#!/bin/sh\nexec /bin/sleep 30\n").unwrap();
    fs::set_permissions(&fake, fs::Permissions::from_mode(0o700)).unwrap();
    let s = SearchStore::new(
        &t.0,
        vec![t.0.clone()],
        &t.0.join("state"),
        PathBuf::from(env!("CARGO_BIN_EXE_yesko-search-worker")),
        fake,
    )
    .unwrap();
    let a = s.search_start(request(&t, "x")).unwrap();
    assert!(s.search_stop(&a.id).unwrap().stopped);
    assert_eq!(
        s.list_searches(25, 0).unwrap().searches[0].state,
        State::Cancelled
    );
    assert!(!s.search_results(&a.id, 0, 50).unwrap().running);
}
