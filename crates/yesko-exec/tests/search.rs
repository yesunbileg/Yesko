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
            "yesko-search-test-{}-{}",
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
    assert_eq!(
        s.search_start(q).unwrap_err().to_string(),
        "Outside desktop root"
    );
    assert_eq!(
        s.search_results("ud-p-0000000000000000", 0, 0)
            .unwrap_err()
            .to_string(),
        "Invalid session ID"
    );
    assert_eq!(
        s.search_results("ud-s-0000000000000000", 0, 0)
            .unwrap_err()
            .to_string(),
        "Unknown session ID"
    );
    assert_eq!(
        s.list_searches(0, 0).unwrap_err().to_string(),
        "Invalid search inventory pagination"
    );
}

#[test]
fn retained_search_continuations_can_reach_all_captured_records() {
    let t = Temp::new();
    fs::create_dir(t.0.join("data")).unwrap();
    let s = store(&t);
    assert!(s.list_searches(25, 0).unwrap().searches.is_empty());
    let id = "yesko-s-0000000000000020";
    let meta = serde_json::json!({
        "id":id,"kind":"search","searchType":"files","directory":t.0.join("data"),"created_at":0
    });
    let state = t.0.join("state");
    fs::write(state.join(format!("{id}.json")), meta.to_string()).unwrap();
    fs::write(
        state.join(format!("{id}.log")),
        b"fixture.txt\n".repeat(100_002),
    )
    .unwrap();
    fs::write(state.join(format!("{id}.exit")), b"0").unwrap();
    let first = s.search_results(id, 100_000, 1).unwrap();
    assert_eq!(first.total_so_far, 100_002);
    assert_eq!(first.next_offset, Some(100_001));
    let last = s.search_results(id, first.next_offset.unwrap(), 1).unwrap();
    assert_eq!(last.results, [serde_json::json!({"path":"fixture.txt"})]);
    assert!(!last.has_more);
    assert_eq!(last.next_offset, None);
}

#[test]
fn missing_search_program_does_not_start_an_empty_job() {
    let t = Temp::new();
    fs::create_dir(t.0.join("data")).unwrap();
    let state = t.0.join("state");
    let store = SearchStore::new(
        &t.0,
        vec![t.0.clone()],
        &state,
        PathBuf::from(env!("CARGO_BIN_EXE_yesko-search-worker")),
        t.0.join("missing-rg"),
    )
    .unwrap();
    let error = store.search_start(request(&t, "needle")).unwrap_err();
    assert_eq!(
        error.to_string(),
        "Search requires an executable ripgrep at the configured path"
    );
    assert!(!state.exists(), "No search record should be created");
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
    q.file_glob = Some("!*.txt".into());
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
    assert!(s.list_searches(25, 0).unwrap().searches.is_empty());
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
    let stop = s.search_stop(&a.id).unwrap();
    if !stop.stopped {
        // A busy machine need not schedule the worker within the stop wait.
        assert!(!wait(&s, &a.id).running);
    }
    assert_eq!(
        s.list_searches(25, 0).unwrap().searches[0].state,
        State::Cancelled
    );
    assert!(!s.search_results(&a.id, 0, 50).unwrap().running);
}

// A controllable stand-in owns a real PID and stays live until the test closes
// its stdin. It cannot acknowledge a stop request, so success must not be
// inferred merely because the cancellation marker was written.
struct HeldWorker(std::process::Child);

impl Drop for HeldWorker {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn search_with_live_worker(t: &Temp, id: &str) -> (SearchStore, HeldWorker) {
    use std::process::{Command, Stdio};

    let data = t.0.join("data");
    let state = t.0.join("state");
    fs::create_dir(&data).unwrap();
    let s = store(t);
    assert!(s.list_searches(25, 0).unwrap().searches.is_empty());
    let child = HeldWorker(
        Command::new("/bin/cat")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let pid = child.0.id();
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
    let ticks: u64 = stat
        .rsplit_once(") ")
        .unwrap()
        .1
        .split_whitespace()
        .nth(19)
        .unwrap()
        .parse()
        .unwrap();
    let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id").unwrap();
    let meta = serde_json::json!({
        "id": id,
        "kind": "search",
        "searchType": "files",
        "directory": data,
        "created_at": 0,
        "processIdentity": {"pid": pid, "startTicks": ticks, "bootId": boot.trim()},
    });
    fs::write(state.join(format!("{id}.json")), meta.to_string()).unwrap();
    fs::write(state.join(format!("{id}.log")), b"retained.txt\n").unwrap();
    assert!(s.search_results(id, 0, 1).unwrap().running);
    (s, child)
}

#[test]
fn stop_keeps_live_worker_visible_until_it_exits() {
    let t = Temp::new();
    let id = "yesko-s-0000000000000010";
    let (s, mut worker) = search_with_live_worker(&t, id);
    assert!(!s.search_stop(id).unwrap().stopped);
    assert!(t.0.join(format!("state/{id}.cancelled")).is_file());
    assert_eq!(
        s.list_searches(25, 0).unwrap().searches[0].state,
        State::Running
    );
    let page = s.search_results(id, 0, 1).unwrap();
    assert!(page.running && page.has_more);
    assert_eq!(page.results, [serde_json::json!({"path": "retained.txt"})]);

    drop(worker.0.stdin.take());
    assert!(worker.0.wait().unwrap().success());
    assert!(s.search_stop(id).unwrap().stopped);
    let page = s.search_results(id, 0, 1).unwrap();
    assert!(!page.running && !page.has_more);
    assert_eq!(page.results, [serde_json::json!({"path": "retained.txt"})]);
    assert_eq!(
        s.list_searches(25, 0).unwrap().searches[0].state,
        State::Cancelled
    );
}

#[test]
fn stop_does_not_claim_control_of_a_live_legacy_search() {
    let t = Temp::new();
    let id = "ud-s-0000000000000010";
    let (s, _worker) = search_with_live_worker(&t, id);
    assert!(!s.search_stop(id).unwrap().stopped);
    assert!(!t.0.join(format!("state/{id}.cancelled")).exists());
    assert!(s.search_results(id, 0, 1).unwrap().running);
}

#[test]
fn retained_logs_respect_inventory_budget_and_live_policy() {
    use serde_json::json;
    let t = Temp::new();
    let data = t.0.join("data");
    let other = t.0.join("other");
    let state = t.0.join("state");
    let policy = state.join("security-policy.json");
    fs::create_dir(&data).unwrap();
    fs::create_dir(&other).unwrap();
    let s = store(&t);
    assert!(!state.exists());
    s.list_searches(25, 0).unwrap();
    let record = |number, created, folder| {
        let id = format!("ud-s-{number:016x}");
        let meta = json!({"id":id,"kind":"search","searchType":"files","directory":folder,"created_at":created});
        let log = state.join(format!("{id}.log"));
        fs::write(state.join(format!("{id}.json")), meta.to_string()).unwrap();
        fs::write(&log, b"complete\r\n").unwrap();
        fs::OpenOptions::new()
            .write(true)
            .open(log)
            .unwrap()
            .set_len(LOG_CAP as u64)
            .unwrap();
        fs::write(state.join(format!("{id}.exit")), b"141\n").unwrap();
        id
    };
    let first = record(1u32, 4, &data);
    let second = record(2, 3, &data);
    let third = record(3, 2, &data);
    let hidden = record(4, 1, &other);
    let restrict_to = |folder| {
        fs::write(
            &policy,
            json!({"allowedDirectories":[folder],"blockedCommands":[]}).to_string(),
        )
        .unwrap();
    };
    restrict_to(&data);
    let page = s.list_searches(100, 0).unwrap();
    assert_eq!(page.next_offset, Some(2));
    assert_eq!(
        page.searches
            .iter()
            .map(|item| &item.id)
            .collect::<Vec<_>>(),
        [&first, &second]
    );
    assert!(page
        .searches
        .iter()
        .all(|item| item.state == State::Truncated && item.result_count == Some(1)));
    let last = s.list_searches(100, page.next_offset.unwrap()).unwrap();
    assert_eq!(last.searches[0].id, third);
    assert_eq!(last.next_offset, None);
    let results = s.search_results(&first, 0, 1).unwrap();
    assert!(results.output_truncated);
    assert_eq!(results.exit_code.as_deref(), Some("141\n"));
    assert_eq!(results.results, [json!({"path":"complete"})]);
    restrict_to(&other);
    assert_eq!(s.list_searches(100, 0).unwrap().searches[0].id, hidden);
    assert_eq!(
        s.search_results(&first, 0, 1).unwrap_err().to_string(),
        "Unknown session ID"
    );
    assert_eq!(
        s.search_start(request(&t, "needle"))
            .unwrap_err()
            .to_string(),
        "Path outside configured allowedDirectories"
    );
    fs::write(
        &policy,
        r#"{"allowedDirectories":["relative"],"blockedCommands":[]}"#,
    )
    .unwrap();
    assert_eq!(
        s.list_searches(100, 0).unwrap_err().to_string(),
        "Invalid remote policy"
    );
}

#[test]
fn worker_records_the_actual_exit_at_or_beyond_the_output_cap() {
    use std::os::unix::fs::PermissionsExt;
    let t = Temp::new();
    fs::create_dir(t.0.join("data")).unwrap();
    let fake = t.0.join("fake-rg");
    let s = SearchStore::new(
        &t.0,
        vec![t.0.clone()],
        &t.0.join("state"),
        PathBuf::from(env!("CARGO_BIN_EXE_yesko-search-worker")),
        fake.clone(),
    )
    .unwrap();
    for (script, expected) in [
        (
            format!("#!/bin/sh\nexec head -c {LOG_CAP} /dev/zero\n"),
            "0",
        ),
        ("#!/bin/sh\nexec yes hit\n".to_owned(), "141"),
    ] {
        fs::write(&fake, script).unwrap();
        fs::set_permissions(&fake, fs::Permissions::from_mode(0o700)).unwrap();
        let started = s.search_start(request(&t, "x")).unwrap();
        let result = wait(&s, &started.id);
        assert!(result.output_truncated);
        assert_eq!(result.exit_code.as_deref(), Some(expected));
    }
}

/// This launches the shipped native search worker; no ripgrep is installed or
/// consulted for these private workspace fixtures.
#[test]
fn confined_worker_lifecycle_keeps_only_scoped_typed_records() {
    use std::os::unix::fs::symlink;
    let t = Temp::new();
    let root = t.0.join("data");
    let narrow = root.join("allowed");
    fs::create_dir_all(&narrow).unwrap();
    fs::write(narrow.join("visible.txt"), "Marker one\nmarker two\n").unwrap();
    fs::write(narrow.join(".env"), "marker reserved fixture\n").unwrap();
    fs::write(
        root.join("not-granted.txt"),
        "marker outside allowed dirs\n",
    )
    .unwrap();
    let outside = t.0.join("outside.txt");
    fs::write(&outside, "marker outside root\n").unwrap();
    symlink(&outside, narrow.join("alias.txt")).unwrap();
    fs::hard_link(&outside, narrow.join("shared-inode.txt")).unwrap();

    let state = t.0.join("private-search-state");
    let worker = PathBuf::from(env!("CARGO_BIN_EXE_yesko-search-worker"));
    let store = SearchStore::new(
        &root,
        vec![narrow.clone()],
        &state,
        worker.clone(),
        t.0.join("not-an-rg-executable"),
    )
    .unwrap()
    .with_confined_workspace()
    .unwrap();
    let mut q = request(&t, "marker");
    assert!(
        store.search_start(q.clone()).is_err(),
        "fixed directories narrow the root"
    );
    q.directory = narrow.clone();
    q.file_glob = Some("!*.txt".into());
    assert!(
        store.search_start(q.clone()).is_err(),
        "unsupported globs fail closed"
    );
    assert!(
        !state.exists(),
        "invalid requests must not create search state"
    );

    q.file_glob = Some("**/*.txt".into());
    let started = store.search_start(q.clone()).unwrap();
    let result = wait(&store, &started.id);
    assert_eq!(result.exit_code.as_deref(), Some("0"));
    assert_eq!(result.total_so_far, 2);
    assert_eq!(result.results[0]["text"], "Marker one");
    assert_eq!(result.results[1]["line"], 2);
    let raw_log = fs::read_to_string(state.join(format!("{}.log", started.id))).unwrap();
    assert_eq!(raw_log.lines().count(), 2);
    assert!(!raw_log.contains(".env"));
    assert!(!raw_log.contains("outside"));
    assert!(!raw_log.contains("alias"));
    assert!(!raw_log.contains("shared-inode"));
    assert_eq!(
        store.search_results(&started.id, 0, 1).unwrap().next_offset,
        Some(1)
    );
    assert_eq!(
        store
            .search_results(&started.id, 1, 1)
            .unwrap()
            .results
            .len(),
        1
    );
    assert!(store.search_stop(&started.id).unwrap().stopped);
    let inventory = store.list_searches(10, 0).unwrap();
    assert_eq!(inventory.searches.len(), 1);
    assert_eq!(inventory.searches[0].result_count, Some(2));
    assert_eq!(inventory.searches[0].state, State::Succeeded);

    let public = SearchStore::new(
        &root,
        vec![root.clone()],
        &state,
        worker,
        t.0.join("not-an-rg-executable"),
    )
    .unwrap();
    assert!(
        public.search_results(&started.id, 0, 20).is_err(),
        "a public search store cannot read private worker logs"
    );
    let fake_legacy = "yesko-s-0000000000000004";
    let meta = serde_json::json!({
        "id": fake_legacy, "kind":"search","searchType":"content",
        "directory":narrow, "created_at":0
    });
    fs::write(state.join(format!("{fake_legacy}.json")), meta.to_string()).unwrap();
    assert!(
        store.search_results(fake_legacy, 0, 10).is_err(),
        "a private search store cannot return legacy ripgrep logs"
    );
}

#[test]
fn owner_root_confined_search_pins_the_selected_ordinary_directory() {
    use std::{
        os::unix::fs::{symlink, DirBuilderExt},
        path::Path,
    };
    let t = Temp::new();
    let folder = t.0.join("ordinary");
    fs::create_dir(&folder).unwrap();
    fs::write(folder.join("visible.txt"), "ordinary synthetic marker\n").unwrap();
    let protected = folder.join(".yesko-web-private");
    fs::create_dir(&protected).unwrap();
    fs::write(protected.join("hidden.txt"), "do not return this marker\n").unwrap();
    let alias = t.0.join("alias");
    symlink(&folder, &alias).unwrap();

    let state = t.0.join(".yesko-web-private/search");
    fs::DirBuilder::new()
        .mode(0o700)
        .create(state.parent().unwrap())
        .unwrap();
    let worker = PathBuf::from(env!("CARGO_BIN_EXE_yesko-search-worker"));
    let store_for = |target: &Path| {
        SearchStore::new(
            Path::new("/"),
            vec!["/".into()],
            target,
            worker.clone(),
            t.0.join("not-an-rg-executable"),
        )
        .unwrap()
        .with_confined_workspace()
    };
    assert!(store_for(&t.0.join("unreserved")).is_err());
    let store = store_for(&state).unwrap();
    let mut q = request(&t, "marker");
    for denied in [Path::new("/proc"), &protected, &alias] {
        q.directory = denied.to_owned();
        assert!(store.search_start(q.clone()).is_err(), "{denied:?}");
    }
    assert!(store.list_searches(10, 0).unwrap().searches.is_empty());
    q.directory = folder.clone();
    let started = store.search_start(q).unwrap();
    let result = wait(&store, &started.id);
    assert_eq!(result.exit_code.as_deref(), Some("0"));
    assert_eq!(result.total_so_far, 1);
    assert_eq!(
        result.results[0]["path"],
        folder.join("visible.txt").to_str().unwrap()
    );
    assert_eq!(result.results[0]["text"], "ordinary synthetic marker");
}
