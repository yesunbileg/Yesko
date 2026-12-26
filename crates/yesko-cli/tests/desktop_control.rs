//! Integration gates for the owner-opt-in desktop expansion. Every executable
//! fixture has a cleared environment, private HOME, and no desktop/session bus.
#![cfg(target_os = "linux")]

use serde_json::{json, Value};
use std::{
    collections::BTreeSet,
    fs::{self, DirBuilder, OpenOptions},
    io::{Cursor, Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use yesko_core::auth::grants::{AuthMethod, Client, Config, OAuth};
use yesko_daemon::{
    dispatch::serve,
    http_policy::TOOLS_SCOPE,
    remote_http::{self, Gateway},
    server::{
        build_web_registry, local_tool_ids, secure_web_tool_ids, web_capability, web_tool_ids,
        ServerConfig,
    },
};

const LEGACY_WEB: &[&str] = &[
    "capture_screenshot",
    "create_directory",
    "delete_file",
    "desktop_zoom",
    "edit_block",
    "get_file_info",
    "list_files",
    "list_searches",
    "move_file",
    "process_input",
    "process_output",
    "process_sessions",
    "process_start",
    "process_stop",
    "read_file",
    "read_multiple_files",
    "run_command",
    "run_long_command",
    "search_results",
    "search_start",
    "search_stop",
    "search_text",
    "view_image",
    "write_file",
];
const NEW_WEB: &[&str] = &[
    "desktop_snapshot",
    "window_action",
    "app_list",
    "app_launch",
    "desktop_wait",
    "desktop_ui",
    "desktop_ui_action",
    "desktop_click",
    "desktop_drag",
    "desktop_keyboard",
];
const LOCAL: &[&str] = &[
    "Blender",
    "Messenger",
    "capture_screenshot",
    "desktop_zoom",
    "desktop_snapshot",
    "window_action",
    "app_list",
    "app_launch",
    "desktop_wait",
    "desktop_ui",
    "desktop_ui_action",
    "desktop_click",
    "desktop_drag",
    "desktop_keyboard",
];
const PRIVATE: &[&str] = &[
    "capture_screenshot",
    "create_directory",
    "delete_file",
    "desktop_zoom",
    "edit_block",
    "get_file_info",
    "list_files",
    "move_file",
    "read_file",
    "read_multiple_files",
    "search_text",
    "view_image",
    "write_file",
];
const LEGACY_DESCRIPTOR_SHA: &str =
    "d3f7d6354422af9f07077504dfab8e0333a30a5b5b2923063ab0a155558a5069";
const RESOURCE: &str = "https://desktop-fixture.example/mcp";
const REDIRECT: &str = "https://client.fixture/callback";
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
const STALE: &str = "w0000000000000000-1";
const STALE_NODE: &str = "u00000000000000000000000000000000-1";

fn names(list: &Value) -> BTreeSet<String> {
    list.as_array()
        .expect("tool list")
        .iter()
        .map(|v| v["name"].as_str().unwrap().to_owned())
        .collect()
}
fn ids(list: &[&str]) -> BTreeSet<String> {
    list.iter().map(|id| (*id).to_owned()).collect()
}
fn rpc(id: u32, method: &str, params: Value) -> Value {
    json!({"jsonrpc":"2.0","id":id,"method":method,"params":params})
}
fn call(id: u32, name: &str, args: Value) -> Value {
    rpc(id, "tools/call", json!({"name":name,"arguments":args}))
}
fn init() -> Value {
    rpc(
        1,
        "initialize",
        json!({
            "protocolVersion":"2025-03-26",
            "clientInfo":{"name":"headless-desktop-fixture","version":"1"},
            "capabilities":{}
        }),
    )
}
fn ready() -> Value {
    json!({"jsonrpc":"2.0","method":"notifications/initialized"})
}
fn wire(frames: &[Value]) -> Vec<u8> {
    let mut result = Vec::new();
    for frame in frames {
        writeln!(result, "{frame}").unwrap();
    }
    result
}
fn rows(bytes: &[u8]) -> Vec<Value> {
    std::str::from_utf8(bytes)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}
fn reply(rows: &[Value], id: usize) -> &Value {
    rows.iter()
        .find(|row| row["id"].as_u64() == Some(id as u64))
        .expect("matching reply")
}
fn sort_json(v: &mut Value) {
    match v {
        Value::Object(map) => {
            for entry in map.values_mut() {
                sort_json(entry);
            }
            map.sort_keys();
        }
        Value::Array(items) => {
            for entry in items {
                sort_json(entry);
            }
        }
        _ => {}
    }
}

#[test]
fn desktop_catalog_preserves_existing_web_descriptors_and_private_allowlist() {
    let expected: BTreeSet<String> = LEGACY_WEB
        .iter()
        .chain(NEW_WEB)
        .map(|s| (*s).to_owned())
        .collect();
    assert_eq!(ids(web_tool_ids()), expected);
    assert_eq!(ids(local_tool_ids()), ids(LOCAL));
    assert_eq!(ids(secure_web_tool_ids()), ids(PRIVATE));
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture.path().canonicalize().unwrap();
    let reg = build_web_registry(ServerConfig::new(&root, &root)).unwrap();
    let mut output = Vec::new();
    serve(
        Cursor::new(wire(&[init(), ready(), rpc(2, "tools/list", json!({}))])),
        &mut output,
        &reg,
    )
    .unwrap();
    let frames = rows(&output);
    let listing = &reply(&frames, 2)["result"]["tools"];
    assert_eq!(names(listing), expected);
    let mut preserved = serde_json::Map::new();
    for item in listing.as_array().unwrap() {
        let id = item["name"].as_str().unwrap();
        if LEGACY_WEB.contains(&id) {
            preserved.insert(
                id.into(),
                json!({"inputSchema":item["inputSchema"],"annotations":item["annotations"]}),
            );
        } else {
            assert_eq!(item["inputSchema"]["type"], "object");
            assert_eq!(item["inputSchema"]["additionalProperties"], false);
            assert!(web_capability(id).is_some());
            let mutation = matches!(
                id,
                "window_action"
                    | "app_launch"
                    | "desktop_ui_action"
                    | "desktop_click"
                    | "desktop_drag"
                    | "desktop_keyboard"
            );
            assert_eq!(item["annotations"]["readOnlyHint"], !mutation, "{id}");
            let props: BTreeSet<String> = item["inputSchema"]["properties"]
                .as_object()
                .map(|p| p.keys().cloned().collect())
                .unwrap_or_default();
            let required = match id {
                "desktop_snapshot" | "app_list" => ids(&[]),
                "window_action" => ids(&["window", "action", "workspace"]),
                "app_launch" => ids(&["id"]),
                "desktop_wait" => ids(&["window", "condition", "timeout_ms"]),
                "desktop_ui" => ids(&["window"]),
                "desktop_ui_action" => ids(&["window", "node"]),
                "desktop_click" => ids(&["window", "x", "y", "button"]),
                "desktop_drag" => ids(&["window", "from", "to", "button"]),
                "desktop_keyboard" => ids(&["window", "action"]),
                _ => panic!("unexpected desktop tool"),
            };
            assert_eq!(props, required, "unexpected raw-input surface on {id}");
        }
    }
    let mut value = Value::Object(preserved);
    sort_json(&mut value);
    assert_eq!(
        yesko_core::platform::file_ops::revision(&serde_json::to_vec(&value).unwrap()),
        LEGACY_DESCRIPTOR_SHA
    );
}

fn headless(command: &mut Command, root: &Path) {
    command
        .env_clear()
        .env("HOME", root)
        .env("XDG_RUNTIME_DIR", root)
        .env("XDG_STATE_HOME", root)
        .env("XDG_DATA_HOME", root)
        .env("XDG_DATA_DIRS", root)
        .current_dir(root);
}

fn bounded_output(mut child: std::process::Child, timeout: Duration) -> std::process::Output {
    let until = Instant::now() + timeout;
    loop {
        if child.try_wait().unwrap().is_some() {
            return child.wait_with_output().unwrap();
        }
        if Instant::now() >= until {
            let _ = child.kill();
            let _ = child.wait();
            panic!("headless fixture did not finish within its deadline");
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn actual_local_mcp_headless_catalog_rejects_raw_inputs_and_unknown_refs() {
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture.path().canonicalize().unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_Yesko"));
    command.arg("mcp");
    headless(&mut command, &root);
    command
        .args(["--root", root.to_str().unwrap()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    // The two groups together exceed the transport's 16 pending calls. Exercise
    // each in an initialized session so admission cannot mask tool validation.
    let mut run = |calls: &[(&str, Value)]| {
        let mut frames = vec![init(), ready(), rpc(2, "tools/list", json!({}))];
        for (index, (name, args)) in calls.iter().enumerate() {
            frames.push(call(3 + index as u32, name, args.clone()));
        }
        let mut child = command.spawn().unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(&wire(&frames))
            .unwrap();
        let output = bounded_output(child, Duration::from_secs(15));
        assert!(output.status.success());
        let replies = rows(&output.stdout);
        assert_eq!(names(&reply(&replies, 2)["result"]["tools"]), ids(LOCAL));
        replies
    };
    let malformed = [
        ("desktop_snapshot", json!({"command":"fixture"})),
        ("window_action", json!({"window":STALE,"action":"custom"})),
        ("app_list", json!({"path":"fixture"})),
        (
            "app_launch",
            json!({"id":"fixture-never-present.desktop","args":["fixture"]}),
        ),
        (
            "desktop_wait",
            json!({"window":STALE,"condition":"active","timeout_ms":5001}),
        ),
        (
            "desktop_wait",
            json!({"window":STALE,"condition":"arbitrary","timeout_ms":1}),
        ),
        ("desktop_ui", json!({"window":STALE,"query":"fixture"})),
        (
            "desktop_ui_action",
            json!({"window":STALE,"node":"fixture","action":"custom"}),
        ),
    ];
    let stale = [
        ("desktop_snapshot", json!({})),
        ("window_action", json!({"window":STALE,"action":"focus"})),
        (
            "desktop_wait",
            json!({"window":STALE,"condition":"active","timeout_ms":250}),
        ),
        ("desktop_ui", json!({"window":STALE})),
        ("desktop_click", json!({"window":STALE,"x":10,"y":10})),
        (
            "desktop_drag",
            json!({"window":STALE,"from":{"x":10,"y":10},"to":{"x":20,"y":20}}),
        ),
        (
            "desktop_keyboard",
            json!({"window":STALE,"action":{"kind":"text","text":"fixture"}}),
        ),
        (
            "desktop_ui_action",
            json!({"window":STALE,"node":STALE_NODE}),
        ),
        ("app_launch", json!({"id":"fixture-never-present.desktop"})),
    ];
    let replies = run(&malformed);
    for index in 0..malformed.len() {
        let result = &reply(&replies, 3 + index)["result"];
        assert_eq!(result["isError"], true);
        assert!(result["content"][0]["text"]
            .as_str()
            .unwrap_or_default()
            .to_ascii_lowercase()
            .contains("invalid"));
    }
    let replies = run(&stale);
    for index in 0..stale.len() {
        let result = &reply(&replies, 3 + index)["result"];
        assert_eq!(
            result["isError"], true,
            "headless unavailable/stale desktop cannot dispatch"
        );
    }
}

#[test]
fn private_stdio_profile_still_rejects_each_new_desktop_capability() {
    // The positive profile must start against this same fixture; negatives
    // therefore cannot accidentally pass only because the root is invalid.
    // All stdin is EOF and no GUI environment is passed to the child.
    if let Some(base) = std::env::var_os("YESKO_TEST_PRIVATE_DESKTOP_FIXTURE") {
        let base = PathBuf::from(base);
        assert!(yesko_daemon::daemon::serve_private_web_stdio(&base.join("legacy.json")).is_ok());
        for id in NEW_WEB {
            assert!(
                yesko_daemon::daemon::serve_private_web_stdio(&base.join(format!("{id}.json")))
                    .is_err(),
                "private direct path accepted {id}"
            );
        }
        return;
    }
    let fixture = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in("/tmp")
        .unwrap();
    let base = fixture.path().canonicalize().unwrap();
    let root = base.join("workspace");
    let state = base.join("state");
    for folder in [&root, &state] {
        DirBuilder::new().mode(0o700).create(folder).unwrap();
    }
    let save = |name: &str, capabilities: &[&str]| {
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(base.join(name))
            .unwrap();
        serde_json::to_writer(
            file,
            &json!({"root":root,"state_dir":state,"capabilities":capabilities}),
        )
        .unwrap();
    };
    save("legacy.json", &["list_files"]);
    for id in NEW_WEB {
        save(&format!("{id}.json"), &["list_files", id]);
    }
    let mut child = Command::new(std::env::current_exe().unwrap());
    headless(&mut child, &base);
    let output = bounded_output(
        child
            .env("YESKO_TEST_PRIVATE_DESKTOP_FIXTURE", &base)
            .args([
                "--exact",
                "private_stdio_profile_still_rejects_each_new_desktop_capability",
                "--nocapture",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
        Duration::from_secs(15),
    );
    assert!(
        output.status.success(),
        "direct profile fixture failed: {} {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn authenticated_owner_opt_in_call_already_cancelled_never_dispatches() {
    use yesko_core::auth::session::{Scope, SessionGrant};
    use yesko_daemon::http_policy::{
        remote_host::{Reply, SharedRemoteHost},
        Admission, Claims, HttpPolicy, Request,
    };
    if std::env::var_os("YESKO_TEST_DESKTOP_CANCEL_HEADLESS").is_none() {
        let fixture = tempfile::tempdir().unwrap();
        let mut process = Command::new(std::env::current_exe().unwrap());
        headless(&mut process, fixture.path());
        let output = bounded_output(
            process
                .env("YESKO_TEST_DESKTOP_CANCEL_HEADLESS", "1")
                .args([
                    "--exact",
                    "authenticated_owner_opt_in_call_already_cancelled_never_dispatches",
                    "--nocapture",
                ])
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap(),
            Duration::from_secs(15),
        );
        assert!(
            output.status.success(),
            "headless cancellation fixture failed: {} {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture.path().canonicalize().unwrap();
    let policy = HttpPolicy::new(RESOURCE, TOOLS_SCOPE, true).unwrap();
    let verify = |token: &str| {
        (token == "synthetic-fixture").then(|| Claims {
            client_id: "fixture-client".into(),
            resource: RESOURCE.into(),
            expires_at: 200.0,
            scopes: vec![TOOLS_SCOPE.into()],
        })
    };
    let allow = |id: &str| id == "fixture-client";
    fn request(body: &[u8]) -> Request<'_> {
        Request {
            peer: "127.0.0.1".parse().unwrap(),
            host: Some("desktop-fixture.example"),
            target: "/mcp",
            origin_present: false,
            method: "POST",
            authorization: Some("Bearer synthetic-fixture"),
            content_type: Some("application/json"),
            body,
        }
    }
    let Admission::Mcp(session) = policy.admit(&request(b"{}"), 100.0, verify, allow).unwrap()
    else {
        panic!("fixture admission")
    };
    let scope = Scope::new(root, RESOURCE).unwrap();
    let grant = SessionGrant::new(
        session.identity("desktop-cancel").unwrap(),
        scope.clone(),
        [web_capability("app_launch").unwrap()],
        150.0,
    )
    .unwrap();
    drop(session);
    let host = SharedRemoteHost::new(policy, "desktop-cancel", scope, grant).unwrap();
    let send = |frame: Value, cancelled: bool| {
        let body = serde_json::to_vec(&frame).unwrap();
        host.handle(
            &request(&body),
            || 101.0,
            verify,
            allow,
            &Arc::new(AtomicBool::new(cancelled)),
        )
    };
    assert!(matches!(send(init(), false).unwrap(), Reply::Json(_)));
    assert!(matches!(send(ready(), false).unwrap(), Reply::NoContent));
    let cancelled = send(
        call(
            2,
            "app_launch",
            json!({"id":"fixture-never-present.desktop"}),
        ),
        true,
    );
    match cancelled {
        Err(rejection) => {
            assert_eq!(rejection.status, 409);
            assert_eq!(rejection.error, "cancelled");
        }
        Ok(Reply::Json(answer)) => assert_eq!(answer["result"]["isError"], true),
        Ok(Reply::NoContent) => panic!("cancelled fixture call did not report rejection"),
    }
}

#[test]
fn persisted_legacy_oauth_state_cannot_silently_acquire_new_desktop_grants() {
    use yesko_daemon::remote_http::WebConfig;
    let fixture = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in("/tmp")
        .unwrap();
    let base = fixture.path().canonicalize().unwrap();
    let root = base.join("workspace");
    let existing = base.join("existing-issuer");
    let fresh = base.join("fresh-issuer");
    for dir in [&root, &existing, &fresh] {
        DirBuilder::new().mode(0o700).create(dir).unwrap();
    }
    let config = |state: &Path, ids: &[&str]| WebConfig {
        resource: RESOURCE.to_owned(),
        scope: TOOLS_SCOPE.to_owned(),
        root: root.clone(),
        state_dir: state.to_owned(),
        clients: vec![("fixture-client".to_owned(), REDIRECT.to_owned())],
        capabilities: ids.iter().map(|id| web_capability(id).unwrap()).collect(),
    };
    // Gateway locates native job worker relative to current_exe; integration
    // test binaries aren't installed releases. Use a non-job legacy selection
    // here; full legacy24 has a separate real authenticated loopback fixture.
    let legacy = &["list_files", "read_file", "capture_screenshot"];
    drop(Gateway::new_web(config(&existing, legacy)).expect("legacy explicit grant startup"));
    let binding = existing.join("web-binding.json");
    // Only synthetic nonsecret binding metadata, never the issuer/token file.
    let before = fs::read(&binding).unwrap();
    let expanded: Vec<&str> = legacy.iter().chain(NEW_WEB).copied().collect();
    let err = Gateway::new_web(config(&existing, &expanded))
        .err()
        .expect("refuse changed issuer binding");
    assert!(err.contains("issuer binding changed"));
    assert_eq!(fs::read(&binding).unwrap(), before);
    drop(Gateway::new_web(config(&existing, legacy)).expect("legacy binding still opens"));
    drop(Gateway::new_web(config(&fresh, &expanded)).expect("fresh owner-selected capability set"));
    let bound: Value =
        serde_json::from_slice(&fs::read(fresh.join("web-binding.json")).unwrap()).unwrap();
    assert_eq!(
        bound["capabilities"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_owned())
            .collect::<BTreeSet<_>>(),
        ids(&expanded)
    );
    // There has been no user authorization or transfer of the old issuer.
    assert!(yesko_daemon::remote_http::owner_pending(&fresh)
        .unwrap()
        .is_empty());
}

struct Loopback {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
    bearer: String,
}
impl Drop for Loopback {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(thread) = self.thread.take() {
            thread.join().unwrap();
        }
    }
}
impl Loopback {
    fn new(root: &Path, selected: &[&str]) -> Self {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let mut oauth = OAuth::open(
            Config::new(RESOURCE, TOOLS_SCOPE, vec![REDIRECT.into()], None).unwrap(),
            None,
            vec![],
            now,
        )
        .unwrap();
        oauth
            .register(
                Client {
                    client_id: "fixture-client".into(),
                    client_secret: None,
                    redirect_uris: vec![REDIRECT.into()],
                    token_endpoint_auth_method: AuthMethod::None,
                    grant_types: vec!["authorization_code".into()],
                    extra: Default::default(),
                },
                now,
            )
            .unwrap();
        let code = oauth
            .authorize(
                "fixture-client",
                REDIRECT,
                CHALLENGE,
                Some(RESOURCE),
                &[TOOLS_SCOPE],
                now,
                |_| true,
            )
            .unwrap();
        let bearer = oauth
            .exchange_code(
                "fixture-client",
                None,
                &code,
                VERIFIER,
                REDIRECT,
                Some(RESOURCE),
                now,
            )
            .unwrap()
            .access_token;
        let caps = selected
            .iter()
            .map(|id| web_capability(id).expect("known configured tool"))
            .collect();
        let gateway = Arc::new(
            Gateway::new(
                RESOURCE,
                TOOLS_SCOPE,
                root.canonicalize().unwrap(),
                vec!["fixture-client".into()],
                caps,
                Arc::new(Mutex::new(oauth)),
            )
            .unwrap(),
        );
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let inner = stop.clone();
        let thread = std::thread::spawn(move || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(async move {
                    remote_http::serve(
                        tokio::net::TcpListener::from_std(listener).unwrap(),
                        gateway,
                        inner,
                    )
                    .await
                    .unwrap();
                });
        });
        Self {
            addr,
            stop,
            thread: Some(thread),
            bearer,
        }
    }
    fn request(
        &self,
        method: &str,
        path: &str,
        authorized: bool,
        session: Option<&str>,
        frame: Option<Value>,
    ) -> (u16, String, Value) {
        let body = frame.map(|v| v.to_string()).unwrap_or_default();
        let mut stream = TcpStream::connect(self.addr).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(8)))
            .unwrap();
        let auth = if authorized {
            format!("Authorization: Bearer {}\r\n", self.bearer)
        } else {
            String::new()
        };
        let context = session
            .map(|s| format!("MCP-Session-Id: {s}\r\nMCP-Protocol-Version: 2025-03-26\r\n"))
            .unwrap_or_default();
        write!(stream, "{method} {path} HTTP/1.1\r\nHost: desktop-fixture.example\r\nConnection: close\r\nAccept: application/json, text/event-stream\r\nContent-Type: application/json\r\n{auth}{context}Content-Length: {}\r\n\r\n{body}", body.len()).unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).unwrap();
        let (headers, body) = response.split_once("\r\n\r\n").unwrap();
        let status = headers.split_whitespace().nth(1).unwrap().parse().unwrap();
        let session = headers
            .lines()
            .find_map(|l| {
                l.split_once(':')
                    .filter(|(k, _)| k.eq_ignore_ascii_case("mcp-session-id"))
                    .map(|(_, v)| v.trim().to_owned())
            })
            .unwrap_or_default();
        let json = if body.is_empty() {
            Value::Null
        } else {
            serde_json::from_str(body).unwrap()
        };
        (status, session, json)
    }
}

fn web_representatives() -> Vec<(&'static str, Value)> {
    vec![
        ("desktop_snapshot", json!({})),
        ("window_action", json!({"window":STALE,"action":"focus"})),
        ("app_list", json!({})),
        ("app_launch", json!({"id":"fixture-never-present.desktop"})),
        (
            "desktop_wait",
            json!({"window":STALE,"condition":"closed","timeout_ms":250}),
        ),
        ("desktop_ui", json!({"window":STALE})),
        ("desktop_click", json!({"window":STALE,"x":10,"y":10})),
        (
            "desktop_drag",
            json!({"window":STALE,"from":{"x":10,"y":10},"to":{"x":20,"y":20}}),
        ),
        (
            "desktop_keyboard",
            json!({"window":STALE,"action":{"kind":"text","text":"fixture"}}),
        ),
        (
            "desktop_ui_action",
            json!({"window":STALE,"node":STALE_NODE}),
        ),
    ]
}
#[test]
fn actual_loopback_oauth_mcp_and_utcp_keep_legacy_grants_separate_from_opt_in() {
    // Run this test body in a new headless test process even on an owner's
    // graphical computer. No real desktop actions/installed apps are used.
    if std::env::var_os("YESKO_TEST_DESKTOP_HEADLESS").is_none() {
        let fixture = tempfile::tempdir().unwrap();
        let mut cmd = Command::new(std::env::current_exe().unwrap());
        headless(&mut cmd, fixture.path());
        let result = bounded_output(
            cmd.env("YESKO_TEST_DESKTOP_HEADLESS", "1")
                .args([
                    "--exact",
                    "actual_loopback_oauth_mcp_and_utcp_keep_legacy_grants_separate_from_opt_in",
                    "--nocapture",
                ])
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap(),
            Duration::from_secs(60),
        );
        assert!(
            result.status.success(),
            "headless Web grant fixture failed: {}",
            String::from_utf8_lossy(&result.stdout)
        );
        return;
    }
    assert!(std::env::var_os("HYPRLAND_INSTANCE_SIGNATURE").is_none());
    assert!(std::env::var_os("WAYLAND_DISPLAY").is_none());
    assert!(std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_none());
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture.path().canonicalize().unwrap();

    let all_new: Vec<&str> = std::iter::once("list_files")
        .chain(NEW_WEB.iter().copied())
        .collect();
    for (selected, opted_in) in [(LEGACY_WEB, false), (all_new.as_slice(), true)] {
        let gateway = Loopback::new(&root, selected);
        assert_eq!(gateway.request("GET", "/utcp", false, None, None).0, 401);
        assert_eq!(
            gateway.request("POST", "/mcp", false, None, Some(init())).0,
            401
        );
        let (status, _, manual) = gateway.request("GET", "/utcp", true, None, None);
        assert_eq!(status, 200);
        let manual_names: BTreeSet<String> = manual["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| {
                v["name"]
                    .as_str()
                    .unwrap()
                    .strip_prefix("yesko.")
                    .unwrap()
                    .to_owned()
            })
            .collect();
        assert_eq!(manual_names, ids(selected));

        let (status, session, init_reply) =
            gateway.request("POST", "/mcp", true, None, Some(init()));
        assert_eq!(status, 200);
        assert_eq!(init_reply["result"]["protocolVersion"], "2025-03-26");
        assert!(!session.is_empty());
        assert_eq!(
            gateway
                .request("POST", "/mcp", true, Some(&session), Some(ready()))
                .0,
            202
        );
        let (status, _, listed) = gateway.request(
            "POST",
            "/mcp",
            true,
            Some(&session),
            Some(rpc(2, "tools/list", json!({}))),
        );
        assert_eq!(status, 200);
        assert_eq!(names(&listed["result"]["tools"]), ids(selected));
        if !opted_in {
            for (index, (name, args)) in web_representatives().into_iter().enumerate() {
                let (status, _, answer) = gateway.request(
                    "POST",
                    "/mcp",
                    true,
                    Some(&session),
                    Some(call(10 + index as u32, name, args)),
                );
                assert_eq!(status, 200);
                let tool = &answer["result"];
                assert_eq!(tool["isError"], true);
                assert!(
                    tool["content"][0]["text"]
                        .as_str()
                        .unwrap_or_default()
                        .to_ascii_lowercase()
                        .contains("permission"),
                    "ungranted desktop call {name}"
                );
            }
        } else {
            let (status, _, answer) = gateway.request(
                "POST",
                "/mcp",
                true,
                Some(&session),
                Some(call(
                    10,
                    "app_launch",
                    json!({"id":"fixture-never-present.desktop","command":"fixture"}),
                )),
            );
            assert_eq!(status, 200);
            assert_eq!(answer["result"]["isError"], true);
            assert!(answer["result"]["content"][0]["text"]
                .as_str()
                .unwrap_or_default()
                .to_ascii_lowercase()
                .contains("invalid"));
        }
    }
}
