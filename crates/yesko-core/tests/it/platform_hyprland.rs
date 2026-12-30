use serde_json::{json, Value};
use std::collections::VecDeque;
use yesko_core::platform::hyprland::*;

#[test]
fn concatenated_batch_and_provider() {
    assert_eq!(
        decode_batch("[]\n{} {\"x\":1}", 3).unwrap(),
        vec![json!([]), json!({}), json!({"x":1})]
    );
    assert!(decode_batch("[] {}", 1).is_err());
    assert!(decode_batch("[] broken", 2).is_err());
    assert_eq!(parse_provider("unknown request"), Provider::Hyprlang);
    assert_eq!(parse_provider(r#"{"configProvider":"lua"}"#), Provider::Lua);
}

#[test]
fn lua_literals_cannot_escape() {
    assert_eq!(
        lua_string("\"\\\n9é").unwrap(),
        r#""\034\092\0109\195\169""#
    );
    assert!(lua_string("\0").is_err());
    assert_eq!(
        WindowAction::Focus.argv(Provider::Lua, "0xabc").unwrap(),
        vec!["dispatch", "hl.dsp.focus({ window = \"address:0xabc\" })"]
    );
    assert_eq!(
        WindowAction::Close
            .argv(Provider::Hyprlang, "0xabc")
            .unwrap(),
        vec!["dispatch", "closewindow", "address:0xabc"]
    );
    assert!(WindowAction::Close
        .argv(Provider::Lua, "0xabc;bad")
        .is_err());
    assert!(WindowAction::Close.argv(Provider::Hyprlang, "0x").is_err());
}

#[test]
fn logical_geometry_and_special_workspace() {
    let monitors = json!([{"name":"DP-1","x":-800,"y":0,"width":1600,"height":1200,
        "scale":2.0,"transform":1,"activeWorkspace":{"id":1,"name":"1"},
        "specialWorkspace":{"name":"special:vault"}}]);
    assert_eq!(logical_rect(&monitors[0]).unwrap(), [-800, 0, 600, 800]);
    assert!(contains([-800, 0, 600, 800], -201.0, 799.0));
    assert!(!contains([-800, 0, 600, 800], -200.0, 799.0));
    assert_eq!(workspace_ref(&json!({"id":0,"name":""})), Value::Null);
    let state = snapshot_from(&monitors, &json!([{"name":"special:vault"},{"id":1,"name":"1"}]),
        &json!([{"address":"0x1","mapped":false},{"address":"0x2","workspace":{"name":"special:vault"},"fullscreen":2}]),
        &json!({"address":"0x2"}), &json!({"x":1,"y":2}), &json!({})).unwrap();
    assert_eq!(state["workspaces"][0]["id"], json!(1));
    assert_eq!(state["workspaces"][1]["visible"], json!(true));
    assert_eq!(state["windows"].as_array().unwrap().len(), 1);
    assert_eq!(state["windows"][0]["fullscreen"], json!(true));
}

#[test]
fn stale_reference_and_process_birth() {
    let mut refs = WindowRefs::new("synthetic-session").unwrap();
    let c = json!({"address":"0x1","pid":7,"stableId":1});
    let r = refs.remember(&c, |_| None).unwrap();
    assert_eq!(refs.remember(&c, |_| None).unwrap(), r);
    assert!(refs
        .resolve(&r, &[json!({"address":"0x1","pid":7,"stableId":2})], |_| {
            None
        })
        .is_err());
    let old = json!({"address":"0x2","pid":7});
    assert!(refs.remember(&old, |_| None).is_err());
    let r = refs.remember(&old, |_| Some(10)).unwrap();
    assert!(refs
        .resolve(&r, std::slice::from_ref(&old), |_| Some(11))
        .is_err());
    assert_eq!(refs.resolve(&r, &[old], |_| Some(10)).unwrap(), "0x2");
}

struct Mock {
    replies: VecDeque<Result<String, Error>>,
    calls: Vec<Vec<String>>,
}
impl Runner for Mock {
    fn session(&self) -> Option<&str> {
        Some("test")
    }
    fn run(&mut self, argv: &[String]) -> Result<String, Error> {
        self.calls.push(argv.to_vec());
        self.replies.pop_front().expect("unexpected IPC call")
    }
}
fn mock(replies: &[&str]) -> Mock {
    Mock {
        replies: replies.iter().map(|x| Ok((*x).to_owned())).collect(),
        calls: vec![],
    }
}
const CLIENT: &str = r#"[{"address":"0x1","pid":7,"stableId":1}]"#;
fn fixture_ref() -> (WindowRefs, String) {
    let mut refs = WindowRefs::new("test").unwrap();
    let r = refs
        .remember(&serde_json::from_str::<Value>(CLIENT).unwrap()[0], |_| None)
        .unwrap();
    (refs, r)
}

#[test]
fn dry_run_never_calls_ipc_and_focus_requires_readback() {
    let (refs, r) = fixture_ref();
    let mut h = Hyprland::new(mock(&[]));
    assert!(matches!(
        h.act(&refs, &r, WindowAction::Focus, true, |_| None),
        Err(Error::DryRun)
    ));
    assert!(h.into_runner().calls.is_empty());
    let mut h = Hyprland::new(mock(&[
        "unknown request",
        CLIENT,
        "ok",
        r#"{"address":"0x2"}"#,
        CLIENT,
    ]));
    assert!(
        !h.act(&refs, &r, WindowAction::Focus, false, |_| None)
            .unwrap()
            .verified
    );
    let mut h = Hyprland::new(mock(&[
        r#"{"configProvider":"lua"}"#,
        CLIENT,
        "ok",
        r#"{"address":"0x1"}"#,
        CLIENT,
    ]));
    assert!(
        h.act(&refs, &r, WindowAction::Focus, false, |_| None)
            .unwrap()
            .verified
    );
}

#[test]
fn close_ack_does_not_prove_destruction_and_failed_dispatch_is_not_repeated() {
    let (refs, r) = fixture_ref();
    let mut h = Hyprland::new(mock(&["unknown request", CLIENT, "ok", CLIENT]));
    let still_mapped = h
        .act(&refs, &r, WindowAction::Close, false, |_| None)
        .unwrap();
    assert!(!still_mapped.verified);
    assert_eq!(still_mapped.status, "verification_failed");
    let mut h = Hyprland::new(mock(&["unknown request", CLIENT, "ok", "[]"]));
    let observation = h
        .act(&refs, &r, WindowAction::Close, false, |_| None)
        .unwrap();
    assert!(!observation.verified);
    assert_eq!(observation.status, "unmapped");
    let envelope = observation.desktop_response(WindowAction::Close, &r);
    assert_eq!(envelope["status"], "unmapped");
    assert_eq!(envelope["result"]["status"], "ok");
    assert_eq!(envelope["verified"], false);
    let calls = h.into_runner().calls;
    assert_eq!(calls.len(), 4);
    assert!(!calls.iter().flatten().any(|arg| arg.contains("ja/clients")));
    let explicit_unmap = r#"[{"address":"0x1","pid":7,"stableId":1,"mapped":false}]"#;
    let mut h = Hyprland::new(mock(&["unknown request", CLIENT, "ok", explicit_unmap]));
    let observation = h
        .act(&refs, &r, WindowAction::Close, false, |_| None)
        .unwrap();
    assert_eq!(observation.status, "unmapped");
    assert!(!observation.verified);
    let mut h = Hyprland::new(mock(&["unknown request", CLIENT, "dispatch failed"]));
    assert!(h
        .act(&refs, &r, WindowAction::Close, false, |_| None)
        .is_err());
    assert_eq!(h.into_runner().calls.len(), 3);
}

#[test]
fn layer_records_do_not_claim_visibility() {
    let raw = json!({"DP-1":{"levels":{"0":[{"namespace":"wallpaper"}],"3":[{"namespace":"shell-polkit","x":0,"y":0,"w":10,"h":10}]}}});
    let layers = parse_layers(&raw).unwrap();
    assert_eq!(layers.len(), 1);
    assert_eq!(layers[0]["kind"], json!("auth"));
    assert!(layers[0].get("visible").is_none());
}

#[test]
fn malformed_inventory_cannot_verify_close() {
    let (refs, r) = fixture_ref();
    let mut h = Hyprland::new(mock(&["unknown request", CLIENT, "ok", "[{}]"]));
    assert!(matches!(
        h.act(&refs, &r, WindowAction::Close, false, |_| None),
        Err(Error::Json)
    ));
}

#[test]
fn snapshot_retires_absent_refs_without_rewriting_titles() {
    let mut refs = WindowRefs::new("test").unwrap();
    let client = json!({"address":"0x1","pid":7,"stableId":1});
    let old = refs.remember(&client, |_| None).unwrap();
    let mut state = json!({"windows":[],"active_window":null});
    refs.shorten_snapshot(&mut state, &[], |_| None).unwrap();
    assert!(refs
        .resolve(&old, std::slice::from_ref(&client), |_| None)
        .is_err());
    let mut state = json!({"windows":[{"address":"0x1","title":"0x1"}],"active_window":"0x1"});
    refs.shorten_snapshot(&mut state, std::slice::from_ref(&client), |_| None)
        .unwrap();
    assert_ne!(state["active_window"], json!(old));
    assert_eq!(state["windows"][0]["address"], state["active_window"]);
    assert_eq!(state["windows"][0]["title"], json!("0x1"));
}

#[test]
fn duplicate_inventory_and_unmapped_targets_fail_closed() {
    let (refs, r) = fixture_ref();
    let client = serde_json::from_str::<Value>(CLIENT).unwrap()[0].clone();
    assert!(refs
        .resolve(&r, &[client.clone(), client.clone()], |_| None)
        .is_err());
    let mut hidden = client.clone();
    hidden["mapped"] = json!(false);
    assert!(refs.resolve(&r, &[hidden], |_| None).is_err());
    let mut h = Hyprland::new(mock(&[
        "unknown request",
        r#"[{"address":"0x1","stableId":1,"pid":7},{"address":"0x1","stableId":1,"pid":7}]"#,
    ]));
    assert!(h
        .act(&refs, &r, WindowAction::Close, false, |_| None)
        .is_err());
    assert_eq!(h.into_runner().calls.len(), 2);
}

#[test]
fn sessionless_runner_cannot_act() {
    struct NoSession;
    impl Runner for NoSession {
        fn run(&mut self, _: &[String]) -> Result<String, Error> {
            panic!("unexpected IPC")
        }
    }
    let (refs, r) = fixture_ref();
    let mut h = Hyprland::new(NoSession);
    assert!(matches!(
        h.act(&refs, &r, WindowAction::Close, false, |_| None),
        Err(Error::StaleReference)
    ));
}

#[test]
fn focus_and_close_envelopes_preserve_registry_keys() {
    let (refs, r) = fixture_ref();
    let mut h = Hyprland::new(mock(&[
        "unknown request",
        CLIENT,
        "ok",
        r#"{"address":"0x1"}"#,
        CLIENT,
    ]));
    let result = h
        .act(&refs, &r, WindowAction::Focus, false, |_| None)
        .unwrap();
    let envelope = result.desktop_response(WindowAction::Focus, &r);
    assert_eq!(envelope["status"], json!("ok"));
    assert_eq!(envelope["verified"], json!(true));
    assert_eq!(envelope["window"], json!(r));
    assert_eq!(envelope["result"]["verified"], json!(false));
    assert!(result
        .desktop_response(WindowAction::Close, &r)
        .get("window")
        .is_none());
}

#[test]
fn malformed_snapshot_does_not_partially_retire_references() {
    let (mut refs, r) = fixture_ref();
    let client = serde_json::from_str::<Value>(CLIENT).unwrap()[0].clone();
    let mut state = json!({"windows":[],"active_window":null});
    assert!(refs
        .shorten_snapshot(&mut state, &[json!({"address":"bad"})], |_| None)
        .is_err());
    assert_eq!(refs.resolve(&r, &[client], |_| None).unwrap(), "0x1");
}

#[test]
fn typed_move_and_float_dispatch_and_readback() {
    assert_eq!(
        WindowAction::MoveSilent(3)
            .argv(Provider::Hyprlang, "0x1")
            .unwrap(),
        vec!["dispatch", "movetoworkspacesilent", "3,address:0x1"]
    );
    assert_eq!(
        WindowAction::MoveSilent(3)
            .argv(Provider::Lua, "0x1")
            .unwrap(),
        vec![
            "dispatch",
            "hl.dsp.window.move({ workspace = \"3\", window = \"address:0x1\", follow = false })"
        ]
    );
    assert_eq!(
        WindowAction::ToggleFloating
            .argv(Provider::Lua, "0x1")
            .unwrap(),
        vec![
            "dispatch",
            "hl.dsp.window.float({ action = \"toggle\", window = \"address:0x1\" })"
        ]
    );
    assert!(WindowAction::MoveSilent(0)
        .argv(Provider::Lua, "0x1")
        .is_err());
    let (refs, r) = fixture_ref();
    let before =
        r#"[{"address":"0x1","pid":7,"stableId":1,"workspace":{"id":1},"floating":false}]"#;
    let after = r#"[{"address":"0x1","pid":7,"stableId":1,"workspace":{"id":3},"floating":true}]"#;
    let mut h = Hyprland::new(mock(&["unknown request", before, "ok", after]));
    assert!(
        h.act(&refs, &r, WindowAction::MoveSilent(3), false, |_| None)
            .unwrap()
            .verified
    );
    let mut h = Hyprland::new(mock(&["unknown request", before, "ok", after]));
    assert!(
        h.act(&refs, &r, WindowAction::ToggleFloating, false, |_| None)
            .unwrap()
            .verified
    );
    let mut h = Hyprland::new(mock(&["unknown request", before, "ok", before]));
    assert!(
        !h.act(&refs, &r, WindowAction::ToggleFloating, false, |_| None)
            .unwrap()
            .verified
    );
    let mut h = Hyprland::new(mock(&["unknown request", CLIENT]));
    assert!(h
        .act(&refs, &r, WindowAction::ToggleFloating, false, |_| None)
        .is_err());
    assert_eq!(h.into_runner().calls.len(), 2);
}
