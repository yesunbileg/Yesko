//! Synthetic subprocess only: this is not Playwright/provider E2E.
use serde_json::json;
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::time::Duration;
use yesko_core::integrations::browser::{availability, Browser, BrowserBackend, StdioBackend};

const FIXTURE: &str = r#"
import json, sys, time
selected = None
for line in sys.stdin:
    m = json.loads(line)
    method = m['method']
    if method == 'notifications/initialized':
        continue
    p = m['params']
    if method == 'initialize':
        out = {'protocolVersion': '2025-06-18', 'capabilities': {'tools': {}}, 'serverInfo': {'name': 'synthetic', 'version': '1'}}
    elif method == 'tools/list':
        if not p:
            out = {'tools': [{'name': 'browser_tabs', 'inputSchema': {'type': 'object'}}], 'nextCursor': 'page2'}
        else:
            assert p == {'cursor': 'page2'}
            out = {'tools': [{'name': 'browser_click', 'inputSchema': {'type': 'object', 'properties': {'target': {}, 'element': {}}}}, {'name': 'browser_snapshot', 'inputSchema': {'type': 'object'}}]}
    elif method == 'tools/call':
        a = p['arguments']
        if p['name'] == 'browser_tabs':
            selected = a['index']
            out = {'content': [], 'isError': False}
        elif p['name'] == 'browser_click':
            assert selected == 2 and a == {'target': 'e1', 'element': 'button'}
            out = {'content': [{'type': 'text', 'text': 'synthetic'}], 'isError': False}
        elif p['name'] == 'browser_snapshot':
            out = {'content': [{'type': 'text', 'text': 'synthetic failure'}], 'isError': True}
        else:
            raise AssertionError(p)
    else:
        raise AssertionError(m)
    print(json.dumps({'jsonrpc': '2.0', 'id': m['id'], 'result': out}), flush=True)
"#;

#[test]
fn synthetic_stdio_handshake_pagination_target_and_error_mapping() {
    let fixture = format!("import os\nassert 'HOME' not in os.environ\n{FIXTURE}");
    let backend = StdioBackend::new(vec![
        "python3".to_owned(),
        "-u".to_owned(),
        "-c".to_owned(),
        fixture,
    ])
    .with_timeout(Duration::from_secs(5));
    let mut b = Browser::with_backend(backend);
    let r = b
        .invoke(
            "browser.click",
            json!({"tab":2,"ref":"e1","element":"button"}),
        )
        .unwrap();
    assert_eq!(
        r,
        json!({"status":"ok","content":[{"type":"text","text":"synthetic"}]})
    );
    assert_eq!(
        b.invoke("browser.snapshot", json!({})).unwrap()["status"],
        "failed"
    );
    b.close();
}

#[test]
fn synthetic_nonresponding_backend_times_out() {
    let mut b = StdioBackend::new(vec![
        "python3".to_owned(),
        "-u".to_owned(),
        "-c".to_owned(),
        "import time; time.sleep(10)".to_owned(),
    ])
    .with_timeout(Duration::from_millis(150));
    let f = b.call("browser_snapshot", json!({})).unwrap_err();
    assert_eq!(f.code, "timeout");
    b.close();
}

#[test]
fn availability_rejects_missing_path_and_attachment_flags() {
    assert_eq!(availability(&[])["status"], "missing_dependency");
    let exe = std::env::current_exe()
        .unwrap()
        .to_string_lossy()
        .into_owned();
    assert_eq!(
        availability(&[exe.clone(), "--executable-path".to_owned()])["status"],
        "unsupported"
    );
    assert_eq!(
        availability(&[exe.clone(), "--extension".to_owned()])["status"],
        "unsupported"
    );
    assert_eq!(
        availability(&[exe.clone(), "--cdp-endpoint=http://127.0.0.1:1".to_owned()])["status"],
        "unsupported"
    );
    assert_eq!(
        availability(&[exe, "--".to_owned(), "--executable-path".to_owned()])["status"],
        "available"
    );
}

#[test]
fn forwarded_attachment_options_are_rejected() {
    let exe = std::env::current_exe()
        .unwrap()
        .to_string_lossy()
        .into_owned();
    for flag in [
        "--extension",
        "--extension=true",
        "--cdp-endpoint",
        "--cdp-endpoint=http://127.0.0.1:1",
    ] {
        assert_eq!(
            availability(&[exe.clone(), "--".to_owned(), flag.to_owned()])["status"],
            "unsupported"
        );
    }
}

#[test]
fn explicit_child_environment_replaces_inheritance() {
    // Python is a synthetic fixture, not a first-party runtime dependency.
    // PATH is normally present in the harness; it must not leak when omitted.
    let fixture = format!(
        "import os\nassert os.environ.get('T1_BROWSER_FIXTURE') == 'synthetic'\nassert 'PATH' not in os.environ\n{FIXTURE}"
    );
    let environment = BTreeMap::from([(
        OsString::from("T1_BROWSER_FIXTURE"),
        OsString::from("synthetic"),
    )]);
    let backend = StdioBackend::new(vec![
        "python3".to_owned(),
        "-u".to_owned(),
        "-c".to_owned(),
        fixture,
    ])
    .with_environment(environment)
    .with_timeout(Duration::from_secs(5));
    let mut browser = Browser::with_backend(backend);
    let result = browser
        .invoke(
            "browser.click",
            json!({"tab":2,"ref":"e1","element":"button"}),
        )
        .unwrap();
    assert_eq!(result["status"], "ok");
}

#[test]
fn exhausted_deadline_precedes_backend_resolution() {
    // Empty argv would otherwise return missing_dependency; an expired request
    // must be rejected before resolving or starting a subprocess.
    let mut backend = StdioBackend::new(vec![]).with_timeout(Duration::ZERO);
    let fault = backend.call("browser_snapshot", json!({})).unwrap_err();
    assert_eq!(fault.code, "timeout");
}
