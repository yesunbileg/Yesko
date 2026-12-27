use super::*;
use std::{
    fs::{self, Permissions},
    os::unix::fs::{symlink, PermissionsExt},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};
use tempfile::TempDir;

fn invoke_local_at(
    path: Option<&Path>,
    module: &str,
    action: &str,
    arguments: &Value,
    cancelled: &dyn Fn() -> bool,
    timeout: Duration,
) -> Result<Value, &'static str> {
    invoke_at(
        path,
        module,
        action,
        arguments,
        Invocation {
            secure: false,
            is_write: false,
            cancelled,
            timeout,
        },
    )
}

const FIXTURE: &str = r#"
import json,os,sys
assert not any(k in os.environ for k in ['META_MASTER_KEY','BMCP_CONNECT','YESKO_PRIVATE_MODULES_CONFIG'])
for line in sys.stdin:
    q=json.loads(line)
    m=q["method"]
    if m == "initialize":
        r={"protocolVersion":"2024-11-05","capabilities":{"tools":{}},"serverInfo":{"name":"fixture","version":"1"}}
    elif m == "notifications/initialized":
        continue
    elif m == "tools/call":
        assert q["params"] == {"name":"read_canary","arguments":{"fixture":17}}
        r={"content":[{"type":"text","text":"safe fixture","annotations":{"irrelevant":True}}],
           "structuredContent":{"confirmation_required":True},"isError":False,"_meta":{"omit":True}}
    else:
        raise AssertionError(m)
    print(json.dumps({"jsonrpc":"2.0","id":q["id"],"result":r}),flush=True)
"#;

fn test_policy(script_text: &str) -> (TempDir, PathBuf) {
    // The production transport only accepts a private owner directory under sticky /tmp.
    let d = tempfile::Builder::new()
        .permissions(Permissions::from_mode(0o700))
        .tempdir_in("/tmp")
        .unwrap();
    let python = Path::new("/usr/bin/python3").canonicalize().unwrap();
    let script = d.path().join("main.py");
    fs::write(&script, script_text).unwrap();
    let policy = d.path().join("owner.json");
    fs::write(
        &policy,
        json!({"modules":{"messenger":{
            "program":python, "script":script, "cwd":d.path(),
            "actions":["read_canary"]
        }}})
        .to_string(),
    )
    .unwrap();
    fs::set_permissions(&policy, Permissions::from_mode(0o600)).unwrap();
    (d, policy)
}

#[test]
fn only_explicit_local_permission_reaches_the_child() {
    let (d, p) = test_policy("from pathlib import Path\nPath('spawned').write_text('yes')\n");
    assert_eq!(
        actions_at(Some(&p), "messenger", false).unwrap(),
        ["read_canary"]
    );
    assert!(actions_at(None, "messenger", false).unwrap().is_empty());
    assert!(actions_at(Some(&p), "blender", false).unwrap().is_empty());
    assert!(!d.path().join("spawned").exists(), "catalog must not spawn");
    let e = invoke_local_at(
        Some(&p),
        "messenger",
        "other",
        &json!({}),
        &|| false,
        Duration::from_secs(2),
    );
    assert_eq!(e, Err(NOT_ALLOWED));
    assert!(!d.path().join("spawned").exists());
}

#[test]
fn rejects_writable_or_symlink_policy_and_untrusted_fields() {
    let (d, p) = test_policy(FIXTURE);
    let link = d.path().join("link.json");
    symlink(&p, &link).unwrap();
    assert_eq!(actions_at(Some(&link), "messenger", false), Err(BAD_CONFIG));
    fs::set_permissions(&p, Permissions::from_mode(0o644)).unwrap();
    assert_eq!(actions_at(Some(&p), "messenger", false), Err(BAD_CONFIG));
    fs::set_permissions(&p, Permissions::from_mode(0o600)).unwrap();
    let mut policy: Value = serde_json::from_slice(&fs::read(&p).unwrap()).unwrap();
    policy["modules"]["messenger"]["argv"] = json!(["--not-configurable"]);
    fs::write(&p, policy.to_string()).unwrap();
    assert_eq!(actions_at(Some(&p), "messenger", false), Err(BAD_CONFIG));
}

#[test]
fn mcp_handshake_and_content_keep_error_and_confirmation_semantics() {
    let (_d, p) = test_policy(FIXTURE);
    let r = invoke_local_at(
        Some(&p),
        "messenger",
        "read_canary",
        &json!({"fixture":17}),
        &|| false,
        Duration::from_secs(3),
    )
    .unwrap();
    assert_eq!(
        r,
        json!({
            "content":[{"type":"text","text":"safe fixture"}],
            "structuredContent":{"confirmation_required":true},
            "isError":false
        })
    );
}

#[test]
fn malformed_backend_response_does_not_reflect_private_stdout() {
    let (_d, p) = test_policy("print('not valid JSON: private-fixture-marker',flush=True)\n");
    let e = invoke_local_at(
        Some(&p),
        "messenger",
        "read_canary",
        &json!({}),
        &|| false,
        Duration::from_secs(2),
    );
    assert_eq!(e, Err(PROTOCOL));
}

#[test]
fn mismatched_request_id_is_rejected() {
    let (_d, p) = test_policy(
        "import json,sys\nq=json.loads(sys.stdin.readline())\nprint(json.dumps({'jsonrpc':'2.0','id':q['id']+1,'result':{}}),flush=True)\n"
    );
    assert_eq!(
        invoke_local_at(
            Some(&p),
            "messenger",
            "read_canary",
            &json!({}),
            &|| false,
            Duration::from_secs(2)
        ),
        Err(PROTOCOL)
    );
}

#[test]
fn deadline_after_dispatch_is_uncertain_and_not_retried() {
    let sleepy = FIXTURE.replace(
        r#"r={"content":["#,
        r#"__import__('time').sleep(20)
        r={"content":["#,
    );
    let (_d, p) = test_policy(&sleepy);
    let t = Instant::now();
    assert_eq!(
        invoke_local_at(
            Some(&p),
            "messenger",
            "read_canary",
            &json!({"fixture":17}),
            &|| false,
            Duration::from_millis(700)
        ),
        Err(OUTCOME_UNKNOWN)
    );
    assert!(t.elapsed() < Duration::from_secs(3));
}

#[test]
fn cancellation_before_spawn_has_no_effect() {
    let (d, p) = test_policy("from pathlib import Path\nPath('spawned').write_text('yes')\n");
    assert_eq!(
        invoke_local_at(
            Some(&p),
            "messenger",
            "read_canary",
            &json!({}),
            &|| true,
            Duration::from_secs(2)
        ),
        Err(CANCELLED)
    );
    assert!(!d.path().join("spawned").exists());
}

#[test]
fn discovery_does_not_stat_unrelated_or_selected_backend_paths() {
    let (_d, p) = test_policy(FIXTURE);
    let mut policy: Value = serde_json::from_slice(&fs::read(&p).unwrap()).unwrap();
    policy["modules"]["blender"] = json!({
      "program":"/missing/blender-backend", "cwd":"/missing/workspace",
      "pid":42,"pid_start_ticks":123,"actions":["scene"]
    });
    fs::write(&p, policy.to_string()).unwrap();
    assert_eq!(
        actions_at(Some(&p), "messenger", false).unwrap(),
        ["read_canary"]
    );
    assert_eq!(actions_at(Some(&p), "blender", false).unwrap(), ["scene"]);
    assert_eq!(
        invoke_at(
            Some(&p),
            "blender",
            "scene",
            &json!({}),
            Invocation {
                secure: false,
                is_write: true,
                cancelled: &|| false,
                timeout: Duration::from_secs(2)
            }
        ),
        Err(BLENDER_WRITE_NOT_BOUND)
    );
}

#[test]
fn secure_policy_never_accepts_local_path_or_mode() {
    let (_d, p) = test_policy(FIXTURE);
    assert!(actions_at(None, "messenger", true).unwrap().is_empty());
    assert_eq!(actions_at(Some(&p), "messenger", true), Err(BAD_CONFIG));
    fs::set_permissions(&p, Permissions::from_mode(0o644)).unwrap();
    assert_eq!(actions_at(Some(&p), "messenger", false), Err(BAD_CONFIG));
    assert_eq!(actions_at(Some(&p), "messenger", true), Err(BAD_CONFIG));
    assert!(permitted_config_identity(0, 0o644, true, 1000));
    assert!(permitted_config_identity(0, 0o440, true, 1000));
    assert!(!permitted_config_identity(1000, 0o644, true, 1000));
    assert!(!permitted_config_identity(0, 0o664, true, 1000));
    assert!(permitted_config_identity(1000, 0o600, false, 1000));
    assert_eq!(
        invoke_at(
            None,
            "messenger",
            "read_canary",
            &json!({}),
            Invocation {
                secure: true,
                is_write: false,
                cancelled: &|| false,
                timeout: Duration::from_secs(2)
            }
        ),
        Err(NOT_ALLOWED)
    );
}

#[test]
fn donor_error_payload_is_never_forwarded() {
    let e = sanitize_result(json!({
        "isError":true,
        "content":[{"type":"text","text":"only-fixture-secret"}],
        "structuredContent":{"private":"do-not-reflect"}
    }))
    .unwrap();
    assert_eq!(
        e,
        json!({"content":[{"type":"text","text":SAFE_BACKEND_ERROR}],"isError":true})
    );
    assert!(!e.to_string().contains("fixture-secret"));
}

#[test]
fn writes_need_exact_noninteractive_whole_resource_startup_arguments() {
    let script = Path::new("/owned/dedicated/bridge.py");
    let clean =
        b"/apps/blender\0--background\0--factory-startup\0--disable-autoexec\0--python-exit-code\0\
        1\0--python\0/owned/dedicated/bridge.py\0";
    assert!(dedicated_argv(clean, script));
    assert!(dedicated_argv(
        b"blender\0-b\0--factory-startup\0--disable-autoexec\0--python\0/owned/dedicated/bridge.py\0",
        script
    ));
    for unapproved in [
        &b"blender\0--factory-startup\0--disable-autoexec\0--python\0/owned/dedicated/bridge.py\0"[..],
        &b"blender\0-b\0--factory-startup\0--python\0/owned/dedicated/bridge.py\0"[..],
        &b"blender\0-b\0--factory-startup\0--disable-autoexec\0own-scene.blend\0--python\0/owned/dedicated/bridge.py\0"[..],
        &b"blender\0-b\0--factory-startup\0--disable-autoexec\0--python-expr\0bad\0"[..],
        &b"blender\0-b\0--factory-startup\0--disable-autoexec\0--python\0/another/bridge.py\0"[..],
        &b"blender\0--python\0/owned/dedicated/bridge.py\0-b\0--factory-startup\0--disable-autoexec\0"[..],
    ] {
        assert!(!dedicated_argv(unapproved, script));
    }
}

#[test]
fn secure_uses_fixed_root_policy_and_missing_policy_has_no_grant() {
    assert_eq!(
        config_path(true).as_deref(),
        Some(Path::new("/etc/yesko-secure-worker/modules.json"))
    );
    let (d, legacy) = test_policy(FIXTURE);
    let absent = d.path().join("not-provisioned.json");
    assert!(actions_at(Some(&absent), "messenger", true)
        .unwrap()
        .is_empty());
    assert_eq!(
        actions_at(Some(&legacy), "messenger", true),
        Err(BAD_CONFIG)
    );
    assert_eq!(
        invoke_at(
            Some(&absent),
            "messenger",
            "read_canary",
            &json!({}),
            Invocation {
                secure: true,
                is_write: false,
                cancelled: &|| false,
                timeout: Duration::from_secs(2)
            }
        ),
        Err(NOT_ALLOWED)
    );
}

#[test]
fn secure_blender_bundle_requires_adjacent_bridge_binary() {
    let root = Path::new("/usr/local/lib/yesko-modules/blender");
    let program = root.join("bin/rust-blender-mcp");
    let script = root.join("bridge_bootstrap.py");
    let bridge = program.with_file_name("libbmcp_bridge.so");
    let actual = blender_bundle_files(&program, Some(&script));
    assert_eq!(
        actual,
        std::collections::BTreeSet::from([program.clone(), bridge.clone(), script])
    );
    let readonly = blender_bundle_files(&program, None);
    assert_eq!(
        readonly,
        std::collections::BTreeSet::from([program, bridge])
    );
}

#[test]
fn local_default_path_and_explicit_override_have_no_fallback() {
    let (d, fixture) = test_policy(FIXTURE);
    let home = d.path().to_owned();
    let default = home.join(".config/yesko/modules.json");
    assert_eq!(
        local_config_path(None, Some(home.clone())),
        Some(default.clone())
    );
    assert!(actions_at(Some(&default), "messenger", false)
        .unwrap()
        .is_empty());
    fs::create_dir_all(default.parent().unwrap()).unwrap();
    fs::copy(fixture, &default).unwrap();
    fs::set_permissions(&default, Permissions::from_mode(0o600)).unwrap();
    assert_eq!(
        actions_at(Some(&default), "messenger", false).unwrap(),
        ["read_canary"]
    );
    let explicit_missing = home.join("no-policy.json");
    let selected = local_config_path(Some(explicit_missing.clone()), Some(home.clone()));
    assert_eq!(selected.as_deref(), Some(explicit_missing.as_path()));
    assert!(actions_at(selected.as_deref(), "messenger", false)
        .unwrap()
        .is_empty());
    let bad = local_config_path(Some(PathBuf::from("relative.json")), Some(home));
    assert_eq!(
        actions_at(bad.as_deref(), "messenger", false),
        Err(BAD_CONFIG)
    );
    assert!(local_config_path(None, None).is_none());
    assert_eq!(
        config_path(true).as_deref(),
        Some(Path::new("/etc/yesko-secure-worker/modules.json"))
    );
}
