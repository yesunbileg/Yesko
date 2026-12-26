use serde_json::json;
use yesko_core::contract::cli::frontdoor::{dispatch, Host, Policy, Route};
use yesko_core::contract::cli::{parse_omni, Cli, Worker};
use yesko_tui::terminal::{dispatch_input, render, Decoder, Frame, Input};
use yesko_tui::tui::{Effect, State};

#[test]
fn native_dispatch_propagates_status_and_blocks_dryrun_delete() {
    struct Fake {
        calls: Vec<Route>,
    }
    impl Host for Fake {
        fn run(&mut self, route: Route) -> Result<serde_json::Value, String> {
            self.calls.push(route);
            Ok(json!({"status":"error"}))
        }
    }
    let mut host = Fake { calls: vec![] };
    let cli = parse_omni(&["worker".into(), "prune".into(), "--apply".into()], false).unwrap();
    assert!(dispatch(
        cli,
        Policy {
            readonly: false,
            dry_run: true
        },
        &mut host
    )
    .is_err());
    assert!(host.calls.is_empty());
    let result = dispatch(Cli::Worker(Worker::StopAll), Policy::default(), &mut host).unwrap();
    assert_eq!(result.exit_code, 1);
    assert_eq!(host.calls, vec![Route::Worker(Worker::StopAll)]);
}

#[test]
fn input_is_streamed_and_mouse_release_is_ignored() {
    let mut d = Decoder::default();
    assert_eq!(d.feed(b"R\x1b[<0;"), vec![Input::Key('R')]);
    assert!(d.waiting());
    assert_eq!(
        d.feed(b"4;5M\x1b[<0;4;5m\x1b[Aq"),
        vec![Input::Click { x: 4, y: 5 }, Input::Key('q')]
    );
    assert_eq!(d.feed(b"\x1b"), vec![]);
    assert_eq!(d.flush(), vec![Input::Key('\u{1b}')]);
}

#[test]
fn dashboard_renders_status_and_never_trusts_terminal_controls() {
    let s = State::default();
    let snapshot = json!({"host":"fixture\u{1b}[2J\nmalicious", "tunnelStatus":"ready", "events":[{"tool":"run_command","status":"timedOut","mayHavePartiallyCompleted":true}]});
    let f = render(&s, &snapshot, 80, 18);
    assert!(f.rows.iter().any(|s| s.contains("FUNNEL LOCAL OK")));
    assert!(f.rows.iter().any(|s| s.contains("verify before retry")));
    assert!(f
        .rows
        .iter()
        .all(|s| !s.chars().any(char::is_control) && s.chars().count() <= 80));
    assert!(f.rows.len() <= 18);
}

#[test]
fn overlay_clicks_only_use_current_connection_hits() {
    let mut s = State::default();
    let Effect::RefreshConnection(id) = s.key('c') else {
        panic!()
    };
    s.connection_finished(id, true);
    let f = render(
        &s,
        &json!({"webUrl":"https://fixture.example.ts.net/mcp","pendingApprovals":0,"canCopyWebUrl":true}),
        80,
        24,
    );
    let hit = f.hits.iter().find(|h| h.key == 'u').unwrap();
    let click = Input::Click {
        x: hit.x1,
        y: hit.y,
    };
    assert_eq!(dispatch_input(&mut s, &f, click), Effect::CopyUrl(id));
    s.key('q');
    assert_eq!(dispatch_input(&mut s, &f, click), Effect::None);
    assert!(render(&s, &json!({}), 0, 0).rows.is_empty());
    let _ = Frame::default();
}

#[test]
fn bracketed_paste_never_dispatches_dashboard_hotkeys() {
    let stream = b"\x1b[200~sRcY\x1b[<0;4;5M\x1b[201~q";
    for split in 0..=stream.len() {
        let mut d = Decoder::default();
        let mut inputs = d.feed(&stream[..split]);
        inputs.extend(d.feed(&stream[split..]));
        assert_eq!(inputs, vec![Input::Key('q')], "split {split}");
        assert!(!d.waiting());
    }
}

#[test]
fn paste_survives_flush_and_false_end_delimiters() {
    let mut d = Decoder::default();
    assert!(d.feed(b"\x1b[200~s\x1b[201xR\x1b[20").is_empty());
    assert!(d.waiting());
    assert!(d.flush().is_empty());
    assert!(d.feed(b"1").is_empty());
    assert!(d.flush().is_empty());
    assert_eq!(d.feed(b"~R"), vec![Input::Key('R')]);
    assert!(!d.waiting());
}
