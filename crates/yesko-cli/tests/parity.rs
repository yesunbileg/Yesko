use serde_json::json;
use yesko_core::contract::cli::{parse_gpt, parse_omni, rpc_exit, Cli, Gpt, Worker};
use yesko_tui::terminal::{dispatch_input, render, Input};
use yesko_tui::tui::{Effect, Page, State};

fn args(s: &[&str]) -> Vec<String> {
    s.iter().map(|s| (*s).to_owned()).collect()
}

#[test]
fn compact_rpc_defaults_and_overrides() {
    assert_eq!(
        parse_omni(&args(&["discover", "needle"]), true).unwrap(),
        Cli::Rpc(json!({
            "op":"discover", "readonly":true, "query":"needle", "action":"", "offset":0, "limit":30
        }))
    );
    assert_eq!(
        parse_omni(
            &args(&[
                "act",
                "old",
                "--action=new",
                "--params",
                "{\"a\":1}",
                "--sync",
                "--auth-retry"
            ]),
            false
        )
        .unwrap(),
        Cli::Rpc(json!({
            "op":"act", "readonly":false, "action":"new", "params":{"a":1}, "background":false, "auth_retry":true
        }))
    );
    assert_eq!(
        parse_omni(
            &args(&[
                "observe",
                "x",
                "--fields",
                "[\"a\"]",
                "--filter",
                "{\"b\":2}",
                "--offset",
                "3"
            ]),
            false
        )
        .unwrap(),
        Cli::Rpc(json!({
            "op":"observe", "readonly":false, "action":"x", "params":{}, "fields":["a"], "filter":{"b":2}, "offset":3, "limit":30
        }))
    );
}

#[test]
fn remaining_compact_operations() {
    for (tokens, expected) in [
        (
            vec!["workflow", "--steps", "[]", "--timeout", "2.5"],
            json!({"op":"workflow","readonly":false,"steps":[],"timeout_s":2.5}),
        ),
        (
            vec!["job", "j1", "--cancel"],
            json!({"op":"job","readonly":false,"job_id":"j1","cancel":true,"offset":0,"limit":30}),
        ),
        (
            vec!["events", "--since", "9", "--kind", "task"],
            json!({"op":"events","readonly":false,"since":9,"kind":"task","limit":30}),
        ),
        (
            vec!["artifact", "a1", "--length", "10", "--binary"],
            json!({"op":"artifact","readonly":false,"ref":"a1","offset":0,"length":10,"binary":true}),
        ),
    ] {
        assert_eq!(
            parse_omni(&args(&tokens), false).unwrap(),
            Cli::Rpc(expected)
        );
    }
}

#[test]
fn rejects_invalid_and_routes_without_implicit_execution() {
    for tokens in [
        vec!["act", "--params", "{"],
        vec!["job", "--offset", "wat"],
        vec!["events", "--bogus"],
        vec!["workflow", "--timeout", "NaN"],
        vec!["worker", "unknown"],
    ] {
        assert!(parse_omni(&args(&tokens), false).is_err());
    }
    assert_eq!(parse_omni(&[], false).unwrap(), Cli::Serve);
    assert_eq!(parse_omni(&args(&["--help"]), false).unwrap(), Cli::Help);
    assert_eq!(
        parse_omni(&args(&["act", "--help"]), false).unwrap(),
        Cli::CommandHelp("act".into())
    );
    assert_eq!(
        parse_omni(&args(&["doctor", "--quick"]), false).unwrap(),
        Cli::Legacy(args(&["doctor", "--quick"]))
    );
    assert!(parse_omni(&args(&["worker", "prune", "--apply"]), true).is_err());
    assert_eq!(
        parse_omni(&args(&["worker", "prune"]), false).unwrap(),
        Cli::Worker(Worker::Prune {
            older_than_days: 30.0,
            max_bytes: 1_073_741_824,
            apply: false
        })
    );
    assert_eq!(
        parse_omni(&args(&["worker", "stop-all"]), false).unwrap(),
        Cli::Worker(Worker::StopAll)
    );
    assert_eq!(rpc_exit(&json!({"status":"queued"})), 0);
    assert_eq!(rpc_exit(&json!({"status":"error"})), 1);
}

#[test]
fn gpt_aliases() {
    assert_eq!(parse_gpt(&[]).unwrap(), Gpt::Dashboard);
    for alias in ["s", "stop"] {
        assert_eq!(parse_gpt(&args(&[alias])).unwrap(), Gpt::Stop);
    }
    for alias in ["r", "reset"] {
        assert_eq!(parse_gpt(&args(&[alias])).unwrap(), Gpt::Reset);
    }
    assert_eq!(parse_gpt(&args(&["tunnel"])).unwrap(), Gpt::Tunnel);
    assert!(parse_gpt(&args(&["bogus"])).is_err());
}

#[test]
fn dashboard_and_overlay_keys_are_distinct() {
    let mut state = State::default();
    assert_eq!(state.key(' '), Effect::Redraw);
    assert_eq!(state.page(), Page::Home);
    assert_eq!(state.key('4'), Effect::Redraw);
    assert_eq!(state.page(), Page::Tools);
    assert_eq!(state.key('S'), Effect::StopTunnel);
    assert_eq!(state.key('R'), Effect::RestartEngine);
    assert_eq!(state.key('q'), Effect::Redraw);
    assert_eq!(state.page(), Page::Dashboard);
    assert_eq!(state.key('q'), Effect::ExitDashboard);
}

#[test]
fn connection_generation_and_copy_are_guarded() {
    let mut state = State::default();
    let Effect::RefreshConnection(id) = state.key('c') else {
        panic!("expected generation")
    };
    assert_eq!(state.key('c'), Effect::None);
    assert_eq!(state.key('y'), Effect::None);
    state.connection_finished(id, true);
    let mut snapshot = json!({
        "webUrl":"https://owner.example.ts.net/mcp",
        "canCopyWebUrl":true, "canPairWeb":true, "pendingApprovals":0
    });
    let inactive = render(&state, &snapshot, 80, 24);
    assert_eq!(
        dispatch_input(&mut state, &inactive, Input::Key('u')),
        Effect::CopyUrl(id),
    );
    for key in ['v', 'y', 'b', 'p'] {
        assert_eq!(
            dispatch_input(&mut state, &inactive, Input::Key(key)),
            Effect::None,
            "{key:?} is hidden with no active pairing code"
        );
    }
    snapshot["pairingExpiresInSeconds"] = json!(540);
    let active = render(&state, &snapshot, 80, 24);
    assert_eq!(
        dispatch_input(&mut state, &active, Input::Key('v')),
        Effect::ToggleReveal(id)
    );
    let show = active.hits.iter().find(|hit| hit.key == 'v').unwrap();
    assert_eq!(state.key('\u{1b}'), Effect::Redraw);
    let Effect::RefreshConnection(current) = state.key('c') else {
        panic!("expected fresh generation")
    };
    assert_ne!(id, current);
    assert_eq!(state.connection_finished(id, true), Effect::None);
    assert!(state.connection_pending()); // stale callback did not replace the new pending request
    assert_eq!(
        dispatch_input(
            &mut state,
            &active,
            Input::Click {
                x: show.x1,
                y: show.y
            }
        ),
        Effect::None,
    );
    assert_eq!(
        dispatch_input(&mut state, &active, Input::Key('y')),
        Effect::None,
    );
}
