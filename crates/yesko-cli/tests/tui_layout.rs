use serde_json::json;
use yesko_cli::terminal::render;
use yesko_cli::tui::{Effect, State};

#[test]
fn control_room_keeps_donor_panels_and_shortcuts_at_each_width() {
    let state = State::default();
    let stats = json!({
        "host": "fixture-device",
        "platform": "linux/x86_64",
        "requests": 41,
        "succeeded": 40,
        "failed": 1,
        "toolCalls": {"read_file": 40, "run_command": 1},
        "events": [{"tool": "run_command", "reason": "command_timeout",
          "status": "timedOut", "durationMs": 1483, "mayHavePartiallyCompleted": true}],
        "tunnelStatus": "ready",
        "daemonStatus": "connected",
        "uptimeSeconds": 65,
    });
    for (width, height, panel) in [
        (132, 30, "REQUEST SUMMARY"),
        (88, 24, "SESSION"),
        (54, 15, "RECENT ACTIVITY"),
    ] {
        let frame = render(&state, &stats, width, height);
        let screen = frame.rows.join("\n");
        for label in [
            "LOCAL CONTROL ROOM",
            "TUNNEL ONLINE",
            panel,
            "Q close",
            "? help",
        ] {
            assert!(
                screen.contains(label),
                "{width}x{height}: missing {label:?}\n{screen}"
            );
        }
        assert_eq!(frame.rows.len(), height);
        assert!(frame.rows.iter().all(|row| row.chars().count() <= width));
        assert!(screen.contains("╭"));
    }
    let wide = render(&state, &stats, 132, 30).rows.join("\n");
    assert!(wide.contains("TOOL REQUESTS") && wide.contains("CONNECTED DEVICE"));
    assert!(wide.contains("COMMAND TIMEOUT") && wide.contains("1.5s"));
}

#[test]
fn short_overlay_keeps_heading_and_pages_without_losing_back_key() {
    let mut state = State::default();
    state.key('?');
    let first = render(&state, &json!({}), 54, 13).rows.join("\n");
    assert!(first.contains("KEYBOARD HELP"));
    assert!(first.contains("Tab 1/"));
    assert!(first.contains("Esc/Q back"));
    assert_eq!(state.key('\t'), Effect::Redraw);
    let second = render(&state, &json!({}), 54, 13).rows.join("\n");
    assert!(second.contains("KEYBOARD HELP"));
    assert!(second.contains("Tab 2/"));
    assert_ne!(first, second);
    state.key('\u{1b}');
    assert!(render(&state, &json!({}), 54, 13)
        .rows
        .join("\n")
        .contains("Q close"));
}

#[test]
fn controls_always_fit_extreme_terminal_sizes() {
    let mut state = State::default();
    let snapshot = json!({"host":"a\u{1b}[2J\n\u{9b}b", "notice":"\u{1b}]unsafe"});
    for key in [' ', '1', ' ', '4', '?', '\u{1b}', 'c'] {
        state.key(key);
        for width in [0, 1, 2, 18, 28, 54, 72, 120, 8192] {
            for height in [0, 1, 2, 7, 13, 18, 46] {
                let frame = render(&state, &snapshot, width, height);
                assert!(frame.rows.len() <= height.min(256));
                assert!(frame
                    .rows
                    .iter()
                    .all(|row| row.chars().count() <= width.min(512)
                        && !row.chars().any(char::is_control)));
                for hit in frame.hits {
                    assert!((1..=width).contains(&hit.x1) && (hit.x1..=width).contains(&hit.x2));
                    assert!((1..=frame.rows.len()).contains(&hit.y));
                }
            }
        }
    }
}

#[test]
fn web_help_points_to_the_single_foreground_daemon() {
    let mut state = State::default();
    state.key(' ');
    state.key('1');
    let screen = render(&state, &json!({}), 132, 30).rows.join("\n");
    assert!(screen.contains("yeskod with --web-config"));
    assert!(!screen.contains("run yesko-web"));
}

#[test]
fn compact_activity_puts_full_measured_counts_and_duration_on_screen() {
    let stats = json!({
        "requests": 255, "succeeded": 250, "failed": 2, "blocked": 1, "interrupted": 2,
        "active": 0, "averageDurationMs": 405,
        "events": [{
            "tool": "very_long_synthetic_tool_name",
            "status": "timedOut",
            "reason": "command_timeout",
            "durationMs": 1483,
            "arguments": "private fixture never rendered",
        }],
    });
    let frame = render(&State::default(), &stats, 80, 24);
    for wanted in [
        "REQUESTS 255",
        "SUCCEEDED 250",
        "ATTENTION 5",
        "IN FLIGHT 0",
        "AVG 405ms",
    ] {
        assert!(
            frame.rows.iter().any(|line| line.contains(wanted)),
            "missing {wanted}"
        );
    }
    assert!(frame
        .rows
        .iter()
        .any(|line| line.contains("TIMEOUT") && line.contains("1.5s")));
    assert!(!frame.rows.join("\n").contains("private fixture"));
    assert!(frame.rows.iter().all(|line| line.chars().count() == 80));
}

#[test]
fn unobserved_activity_is_not_zero_activity() {
    let state = State::default();
    let unavailable = render(&state, &json!({}), 80, 24).rows.join("\n");
    assert!(unavailable.contains("Activity feed not attached"));
    assert!(!unavailable.contains("No requests yet") && !unavailable.contains("REQUESTS 0"));

    let empty = json!({"requests":0, "succeeded":0, "failed":0, "blocked":0, "interrupted":0, "active":0, "events":[]});
    let observed = render(&state, &empty, 80, 24).rows.join("\n");
    assert!(observed.contains("REQUESTS 0") && observed.contains("No requests yet"));
    assert!(!observed.contains("Activity feed not attached"));
}

#[test]
fn local_and_tunnel_states_are_independent_and_actions_require_support() {
    let state = State::default();
    let managed = json!({
        "daemonStatus":"offline", "tunnelStatus":"ready", "canRestartEngine":true,
        "canStopTunnel":false,
    });
    let screen = render(&state, &managed, 80, 24).rows.join("\n");
    assert!(screen.contains("LOCAL OFFLINE") && screen.contains("TUNNEL ONLINE"));
    assert!(screen.contains("R restart engine"));
    assert!(!screen.contains("S stop tunnel") && !screen.contains("R refresh"));

    let unmanaged = json!({"daemonStatus":"unmanaged", "tunnelStatus":"unmanaged"});
    let screen = render(&state, &unmanaged, 80, 24).rows.join("\n");
    assert!(screen.contains("LOCAL UNMANAGED") && screen.contains("TUNNEL NOT MANAGED"));
    assert!(screen.contains("R unavailable") && !screen.contains("R restart engine"));
    assert!(!screen.contains("S stop tunnel") && !screen.contains("TUNNEL ONLINE"));

    let unknown = render(&state, &json!({}), 80, 24).rows.join("\n");
    assert!(unknown.contains("LOCAL NOT CHECKED") && unknown.contains("TUNNEL NOT CHECKED"));
    assert!(!unknown.contains("TUNNEL OFFLINE") && !unknown.contains("CONNECTED DEVICE"));
}
