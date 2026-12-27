use serde_json::json;
use yesko_tui::terminal::{dispatch_input, render, Input};
use yesko_tui::tui::{Effect, State};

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
            "FUNNEL LOCAL OK",
            panel,
            "Q close",
            "? keyboard help",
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
    assert!(wide.contains("TOOL REQUESTS") && wide.contains("LOCAL DEVICE"));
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
fn roomy_overlays_keep_the_donor_rules_and_insets_without_losing_controls() {
    let cases = [
        (&[' '][..], "MODULES", "1 Remote Desktop"),
        (&[' ', '1'][..], "REMOTE DESKTOP", "Press C for native Web"),
        (
            &['d'][..],
            "DEVELOPER TOOLS",
            "Web built-in capabilities (34)",
        ),
        (&['?'][..], "KEYBOARD HELP", "Yesko tui"),
    ];
    for (keys, heading, content) in cases {
        let mut state = State::default();
        for &key in keys {
            state.key(key);
        }
        let frame = render(&state, &json!({}), 132, 30);
        // Original UD @095911c tui-overlay.mjs: a one-cell inset rule,
        // three-cell inset brand header, matching rule, blank section row.
        let inset_rule = format!("│  {}", "─".repeat(98));
        assert!(frame.rows[4].starts_with(&inset_rule), "{heading}");
        assert!(frame.rows[5].starts_with(&format!("│    YESKO / {heading}")));
        assert!(frame.rows[6].starts_with(&inset_rule), "{heading}");
        assert_eq!(frame.rows[7].trim_matches(['│', ' ']), "");
        let screen = frame.rows.join("\n");
        assert!(screen.contains(content), "{screen}");
        assert!(screen.contains("Esc/Q back"), "{screen}");
    }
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
    assert!(screen.contains("Yesko daemon with --web-config"));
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
        "AVG RESPONSE 405 ms",
    ] {
        assert!(
            frame.rows.iter().any(|line| {
                line.split('│').nth(1).is_some_and(|panel| {
                    panel.split_whitespace().collect::<Vec<_>>().join(" ") == wanted
                })
            }),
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
    assert!(
        observed.lines().any(|line| {
            line.split('│').nth(1).is_some_and(|panel| {
                panel.split_whitespace().collect::<Vec<_>>() == ["REQUESTS", "0"]
            })
        }) && observed.contains("No requests yet")
    );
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
    assert!(screen.contains("LOCAL OFFLINE") && screen.contains("FUNNEL LOCAL OK"));
    assert!(!screen.contains("TUNNEL ONLINE"));
    assert!(screen.contains("R restart Local"));
    assert!(!screen.contains("S stop tunnel") && !screen.contains("R refresh"));

    let unmanaged = json!({"daemonStatus":"unmanaged", "tunnelStatus":"unmanaged"});
    let screen = render(&state, &unmanaged, 80, 24).rows.join("\n");
    assert!(screen.contains("LOCAL UNMANAGED") && screen.contains("TUNNEL NOT MANAGED"));
    assert!(screen.contains("R unavailable") && !screen.contains("R restart Local"));
    assert!(!screen.contains("S stop tunnel") && !screen.contains("FUNNEL LOCAL OK"));

    let unknown = render(&state, &json!({}), 80, 24).rows.join("\n");
    assert!(unknown.contains("LOCAL NOT CHECKED") && unknown.contains("TUNNEL NOT CHECKED"));
    assert!(!unknown.contains("TUNNEL OFFLINE") && !unknown.contains("CONNECTED DEVICE"));

    let mut state = State::default();
    state.key(' ');
    state.key('1');
    let remote = render(&state, &managed, 132, 30).rows.join("\n");
    assert!(
        remote.contains("Public reachability not tested."),
        "{remote}"
    );
}

#[test]
fn user_donor_main_grid_matches_panel_origins_height_and_blank_rows() {
    let state = State::default();
    let stats = json!({"host":"fixture-host","platform":"linux/x86_64 · Local MCP",
        "daemonStatus":"connected","tunnelStatus":"ready","canRestartEngine":true,
        "requests":261,"succeeded":256,"blocked":2,"failed":2,"interrupted":1,"active":0,
        "averageDurationMs":397,"engineUptimeSeconds":6450,"uptimeSeconds":31,
        "toolCalls":{"run_command":170},
        "events":[{"tool":"run_command","status":"succeeded","durationMs":143,"ageSeconds":15}]});
    // First: reference pixels 15/591/1167 at 16 px per cell imply indices 0/36/72.
    for (w, h, panel_row, panel_columns, panel_bottom) in [
        (118, 28, 4, [0, 36, 72], 19),
        (132, 30, 7, [0, 26, 58], 23),
        (80, 24, 4, [0, 25, 50], 17),
    ] {
        let frame = render(&state, &stats, w, h);
        let top: Vec<_> = frame.rows[panel_row]
            .chars()
            .enumerate()
            .filter_map(|(i, c)| (c == '╭').then_some(i))
            .collect();
        assert_eq!(top, panel_columns, "panel columns at {w}x{h}");
        assert!(frame.rows[panel_bottom].starts_with('╰'));
        assert!(frame.rows[panel_bottom + 1..h - 6]
            .iter()
            .all(|line| line.trim().is_empty()));
        assert!(frame.rows[1].starts_with("│ ◉─◇─◉ YESKO"));
        assert!(
            frame.rows[2].starts_with("│ LOCAL CONTROL ROOM   ● FUNNEL LOCAL OK   fixture-host")
        );
        assert!(frame.rows[h - 5].trim_end().ends_with("01:47:30│"));
        assert!(!frame.rows[h - 5].contains("UPTIME"));
        assert!(frame.rows[h - 3].contains("dashboard · engine stays on   R restart Local"));
        assert!(frame.rows[h - 2].contains("Space modules   C Web connection   ? keyboard help"));
        assert!(!frame.rows[h - 3].contains("stop tunnel"));
        assert_eq!(frame.rows.len(), h);
        assert!(frame.rows.iter().all(|line| line.chars().count() == w));
    }
    let screen = render(&state, &stats, 118, 28);
    assert!(screen.rows[4].trim_end().ends_with("15s ago╮"));
    assert!(screen.rows[5].starts_with("│CONNECTED MACHINE"));
    assert!(screen.rows[9].starts_with(&format!("│{:<30}261│", "REQUESTS")));
    assert!(screen.rows[5].contains("✓ UNKNOWN Terminal command  SUCCEEDED  143ms"));
    assert!(screen.rows[15].contains("TOOL CALLS"));
    assert!(screen.rows[18].contains("DELETE 0  TERM 170"));
}

#[test]
fn donor_missing_observation_does_not_fake_age_uptime_or_live_status() {
    let screen = render(
        &State::default(),
        &json!({"uptimeSeconds": 39,"daemonStatus":"unverified","tunnelStatus":"unmanaged"}),
        118,
        28,
    );
    assert!(screen.rows[23].contains("--:--:--"));
    assert!(!screen.rows[23].contains("00:00:39"));
    assert!(!screen.rows[4].contains("ago"));
    assert!(screen.rows[2].contains("TUNNEL NOT MANAGED"));
    assert!(screen.rows[10].contains("LOCAL NOT VERIFIED"));
    assert!(!screen.rows.join("\n").contains("FUNNEL LOCAL OK"));
}

#[test]
fn connection_only_enables_actions_for_the_exact_visible_request() {
    let mut state = State::default();
    state.key('c');
    let id = state.connection_generation().unwrap();
    state.connection_finished(id, true);
    let values = json!({
        "webUrl":"https://owner.example.ts.net/mcp","canCopyWebUrl":true,
        "pendingApprovals":1,"approvalIndex":0,"canResolveApprovals":true,
        "approvalRows":[{
            "clientId":"owner-opencode","redirectUri":"http://127.0.0.1:7890/callback",
            "scope":"yesko:tools","workspace":"/","capabilityCount":2,"expiresInSeconds":140,
            "requestRef":"abcd1200","capabilities":["read_file","list_files"],
            "proof":"hidden-proof", "requestId":"internal-id"
        }]
    });
    let frame = render(&state, &values, 118, 28);
    let screen = frame.rows.join("\n");
    for text in [
        "https://owner.example.ts.net/mcp",
        "Pending owner approvals: 1",
        "owner-opencode",
        "http://127.0.0.1:7890/callback",
        "yesko:tools",
        "Workspace: /",
        "2 capabilities",
        "ID …abcd1200",
        "Tools: read_file, list_files",
        "Expires 02:20",
        "[A] Allow",
        "[D] Deny",
    ] {
        assert!(screen.contains(text), "missing {text:?}");
    }
    for hidden in ["hidden-proof", "internal-id", "PAIRING CODE"] {
        assert!(!screen.contains(hidden));
    }
    assert!(frame.approval_actions_visible());
    assert!(frame.hits.iter().any(|hit| hit.key == 'u'));
    assert!(frame.hits.iter().any(|hit| hit.key == 'c'));
    assert!(!frame.hits.iter().any(|hit| matches!(hit.key, 'a' | 'd')));
    let tiny = render(&state, &values, 35, 10);
    assert!(!tiny.approval_actions_visible());
    assert!(!tiny.rows.join("\n").contains("[A] Allow"));

    let mut unavailable = values.clone();
    unavailable["webUrl"] = json!("https://owner.example.ts.net/mcp?token=not-public");
    unavailable["approvalRows"][0]["redirectUri"] = serde_json::Value::Null;
    let safe = render(&state, &unavailable, 118, 28);
    assert!(!safe.approval_actions_visible());
    assert!(!safe.hits.iter().any(|hit| hit.key == 'u'));
    assert!(!safe.rows.join("\n").contains("not-public"));
}

#[test]
fn donor_sized_connection_can_review_the_full_owner_web_profile() {
    let mut state = State::default();
    state.key('c');
    state.connection_finished(state.connection_generation().unwrap(), true);
    let capabilities = [
        "capture_screenshot",
        "create_directory",
        "delete_file",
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
    let mut values = json!({"webUrl":"https://owner.example.ts.net/mcp",
        "canCopyWebUrl":true,"pendingApprovals":1,"approvalIndex":0,"canResolveApprovals":true,
        "approvalRows":[{"clientId":"owner-chat-client","redirectUri":"https://chat.example/client/oauth/callback",
        "scope":"yesko:tools","workspace":"/","capabilityCount":capabilities.len(),
        "capabilities":capabilities,"expiresInSeconds":120,"requestRef":"abcd1200"}]});
    let frame = render(&state, &values, 118, 28);
    assert!(
        frame.approval_actions_visible(),
        "{}",
        frame.rows.join("\n")
    );
    for capability in capabilities {
        assert!(
            frame.rows.join("\n").contains(capability),
            "missing {capability}"
        );
    }
    values["approvalIndex"] = serde_json::Value::Null;
    assert!(!render(&state, &values, 118, 28).approval_actions_visible());
}

#[test]
fn inactive_pairing_advertises_only_actions_that_can_work() {
    use yesko_tui::terminal::{dispatch_input, Input};

    let mut state = State::default();
    let snapshot = json!({
        "webUrl": "https://owner.example.ts.net/mcp",
        "pendingApprovals": 0,
        "canCopyWebUrl": true,
        "canPairWeb": true
    });
    let dashboard = render(&state, &snapshot, 118, 28);
    assert_eq!(
        dispatch_input(&mut state, &dashboard, Input::Key('p')),
        Effect::None
    );
    let Effect::RefreshConnection(id) = state.key('c') else {
        panic!("opening C must refresh connection")
    };
    state.connection_finished(id, true);
    let card = render(&state, &snapshot, 118, 28);
    let rows = card.rows.join("\n");
    assert!(rows.contains("[C] New code"));
    assert!(rows.contains("[U] Copy URL"));
    assert!(!rows.contains("Code:"));
    assert!(!card.hits.iter().any(|hit| hit.key == 'p'));
    assert_eq!(
        dispatch_input(&mut state, &card, Input::Key('V')),
        Effect::None
    );

    let small = render(&state, &snapshot, 35, 14);
    assert!(!small.rows.join("\n").contains("[C] New code"));
    assert_eq!(
        dispatch_input(&mut state, &small, Input::Key('p')),
        Effect::None
    );
    state.key('\u{1b}');
    assert_eq!(
        dispatch_input(&mut state, &card, Input::Key('p')),
        Effect::None
    );
}

#[test]
fn pairing_frame_contains_only_a_slot_not_credentials() {
    let mut state = State::default();
    let Effect::RefreshConnection(id) = state.key('c') else {
        panic!("opening C must refresh connection")
    };
    state.connection_finished(id, true);
    let snapshot = json!({
        "webUrl": "https://owner.example.ts.net/mcp",
        "pendingApprovals": 0,
        "canPairWeb": true,
        "pairingExpiresInSeconds": 540,
        "pairingRevealed": true,
        "pairingCode": "fixture-not-renderable-secret"
    });
    let card = render(&state, &snapshot, 118, 28);
    let rows = card.rows.join("\n");
    assert!(rows.contains("PAIRING CODE") || rows.contains("Code:"));
    assert!(rows.contains("09:00"));
    assert!(rows.contains("[P] Cancel code"));
    assert!(!format!("{card:?}").contains("fixture-not-renderable-secret"));
    let mut expired = snapshot;
    expired["pairingExpiresInSeconds"] = json!(0);
    let expired_card = render(&state, &expired, 118, 28);
    assert!(!expired_card.rows.join("\n").contains("Code:"));
    assert!(!expired_card
        .hits
        .iter()
        .any(|hit| matches!(hit.key, 'v' | 'y' | 'b' | 'p')));
}

#[test]
fn compact_pairing_actions_have_real_hit_targets() {
    use yesko_tui::terminal::{dispatch_input, Input};
    let mut state = State::default();
    let Effect::RefreshConnection(id) = state.key('c') else {
        panic!("C must open the connection card")
    };
    state.connection_finished(id, true);
    let fixture = json!({
        "webUrl": "https://owner.example.ts.net/mcp",
        "pendingApprovals": 0,
        "canCopyWebUrl": true,
        "canPairWeb": true,
        "pairingExpiresInSeconds": 540
    });
    for (width, height) in [(38, 11), (46, 11), (46, 12), (46, 15), (46, 17), (46, 18)] {
        let card = render(&state, &fixture, width, height);
        let screen = card.rows.join("\n");
        assert!(
            screen.contains("09:00") && screen.contains("••"),
            "{screen}"
        );
        for key in ['v', 'u', 'y', 'b', 'p'] {
            let hit = card
                .hits
                .iter()
                .find(|hit| hit.key == key)
                .unwrap_or_else(|| panic!("missing {key} in {screen}"));
            assert_ne!(
                dispatch_input(
                    &mut state,
                    &card,
                    Input::Click {
                        x: hit.x1,
                        y: hit.y
                    },
                ),
                Effect::None
            );
        }
    }
    let old = render(&state, &fixture, 46, 11);
    let c = old.hits.iter().find(|hit| hit.key == 'c').unwrap();
    assert_ne!(
        dispatch_input(&mut state, &old, Input::Click { x: c.x1, y: c.y },),
        Effect::None
    );
    assert_eq!(
        dispatch_input(&mut state, &old, Input::Key('y')),
        Effect::None
    );
}

#[test]
fn unavailable_pairing_explains_why_without_advertising_secret_actions() {
    let mut state = State::default();
    let Effect::RefreshConnection(id) = state.key('c') else {
        panic!("C must open the connection card")
    };
    state.connection_finished(id, false);
    let frame = render(&state, &json!({ "pendingApprovals": 1 }), 118, 28);
    let screen = frame.rows.join("\n");
    assert!(
        screen.contains("Pairing unavailable") && screen.contains("Web"),
        "{screen}"
    );
    assert!(screen.contains("Pending owner approvals: 1"), "{screen}");
    assert!(!frame
        .hits
        .iter()
        .any(|hit| matches!(hit.key, 'v' | 'y' | 'b')));
}

#[test]
fn connection_shows_canonical_alternate_funnel_ports_but_never_non_funnel_urls() {
    let mut state = State::default();
    let Effect::RefreshConnection(id) = state.key('c') else {
        panic!("C opens connection");
    };
    state.connection_finished(id, true);
    for url in [
        "https://owner.example.ts.net/mcp",
        "https://owner.example.ts.net:8443/mcp",
        "https://owner.example.ts.net:10000/mcp",
    ] {
        let frame = render(
            &state,
            &json!({"webUrl":url,"pendingApprovals":0,"canCopyWebUrl":true,"canPairWeb":true}),
            80,
            24,
        );
        assert!(frame.rows.join("\n").contains(url), "{url} was not painted");
        assert!(frame.hits.iter().any(|hit| hit.key == 'u'));
    }
    for url in [
        "https://owner.example.ts.net:443/mcp", // noncanonical explicit default
        "https://owner.example.ts.net:4000/mcp",
        "https://owner.example.ts.net:08443/mcp",
        "https://owner.example.ts.net:8443/mcp?token=no-display",
        "https://owner.example.ts.net:8443/mcp#no-display",
        "https://user@owner.example.ts.net:8443/mcp",
        "https://not-a-funnel.example:8443/mcp",
    ] {
        let frame = render(
            &state,
            &json!({"webUrl":url,"pendingApprovals":0,"canCopyWebUrl":true,"canPairWeb":true}),
            80,
            24,
        );
        assert!(!frame.rows.join("\n").contains(url), "{url} was painted");
        assert!(!frame.hits.iter().any(|hit| hit.key == 'u'));
    }
}

#[test]
fn unverified_connection_does_not_suggest_an_unavailable_url_or_approval() {
    let mut state = State::default();
    let Effect::RefreshConnection(id) = state.key('c') else {
        panic!("C opens connection");
    };
    state.connection_finished(id, false);
    let frame = render(&state, &json!({}), 80, 24);
    let screen = frame.rows.join("\n");
    assert!(screen.contains("Web endpoint not verified"), "{screen}");
    assert!(screen.contains("[C] Retry"), "{screen}");
    assert!(
        !screen.contains("Add the URL"),
        "do not suggest an action that needs an unavailable URL:\n{screen}"
    );
    assert!(!screen.contains("[A] Allow"), "{screen}");
    assert!(!screen.contains("[D] Deny"), "{screen}");
}

#[test]
fn secure_route_recent_poll_timeout_is_visible_without_declaring_remote_down() {
    let state = State::default();
    for (width, height) in [(132, 30), (80, 18), (54, 15)] {
        for (age, show_timeout) in [
            (json!(0), true),
            (json!(300), true),
            (json!(301), false),
            (json!(-1), false),
            (json!(0.5), false),
            (json!("5"), false),
            (json!(null), false),
        ] {
            let snapshot = json!({
                "daemonStatus": "connected",
                "tunnelStatus": "ready",
                "secureTunnelServiceActive": true,
                "securePollTimeoutAgeSeconds": age,
            });
            let screen = render(&state, &snapshot, width, height).rows.join("\n");
            assert_eq!(
                screen.contains("SEC POLL TIMEOUT"),
                show_timeout,
                "{width}x{height}, age={age}:\n{screen}"
            );
            assert!(screen.contains("LOCAL CONNECTED"), "{screen}");
            assert!(screen.contains("FUNNEL LOCAL OK"), "{screen}");
            assert!(!screen.contains("SECURE DOWN"), "{screen}");
            assert!(!screen.contains("CHATGPT CONNECTED"), "{screen}");
        }
    }
}

#[test]
fn secure_route_poll_timeout_cannot_override_stale_or_nonisolated_state() {
    for (stale, active, mode, label) in [
        (true, true, "isolated", "SEC PROBE STALE"),
        (false, false, "isolated", "SECURE UNVERIFIED"),
        (false, true, "canary", "SECURE SVC LOCAL"),
    ] {
        let snapshot = json!({
            "engineProbeStale": stale,
            "secureTunnelServiceActive": active,
            "secureTunnelMode": mode,
            "securePollTimeoutAgeSeconds": 6,
        });
        let text = render(&State::default(), &snapshot, 132, 30)
            .rows
            .join("\n");
        assert!(text.contains(label), "{label}\n{text}");
        assert!(!text.contains("SEC POLL TIMEOUT"), "{text}");
    }
}

#[test]
fn secure_route_remote_guide_keeps_admin_recovery_complete() {
    let mut state = State::default();
    state.key(' ');
    state.key('1');
    let snapshot = json!({
        "secureTunnelServiceActive": true,
        "secureTunnelMode": "isolated",
        "securePollTimeoutAgeSeconds": 3,
    });
    let screen = render(&state, &snapshot, 132, 32).rows.join("\n");
    for statement in [
        "sudo systemctl try-restart yesko-secure-tunnel.service",
        "can interrupt active SEC sessions",
        "ChatGPT access not tested.",
        "R: Local engine only",
    ] {
        assert!(screen.contains(statement), "{statement}\n{screen}");
    }
    assert!(!screen.contains("SECURE DOWN"), "{screen}");
}

#[test]
fn secure_route_web_diagnostics_do_not_mean_unmanaged_or_ready() {
    let state = State::default();
    for (status, label) in [
        ("unverified", "FUNNEL NOT VERIFIED"),
        ("unavailable", "FUNNEL UNAVAILABLE"),
    ] {
        let snapshot = json!({"daemonStatus": "connected", "tunnelStatus": status});
        let screen = render(&state, &snapshot, 132, 30).rows.join("\n");
        assert!(screen.contains(label), "{status}\n{screen}");
        assert!(!screen.contains("FUNNEL LOCAL OK"), "{screen}");
        assert!(!screen.contains("TUNNEL NOT MANAGED"), "{screen}");
    }
}

#[test]
fn secure_service_and_tailscale_have_independent_local_statuses() {
    let snapshot = json!({
        "daemonStatus": "unverified",
        "tunnelStatus": "unmanaged",
        "secureTunnelServiceActive": true,
    });
    let dashboard = render(&State::default(), &snapshot, 80, 24).rows.join("\n");
    assert!(dashboard.contains("LOCAL NOT VERIFIED"), "{dashboard}");
    assert!(dashboard.contains("SECURE SVC LOCAL"), "{dashboard}");
    assert!(dashboard.contains("TAILSCALE UNVERIFIED"), "{dashboard}");
    assert!(!dashboard.contains("CHATGPT CONNECTED"), "{dashboard}");
    for (width, height, tailscale) in [
        (72, 24, "TAILSCALE UNKNOWN"),
        (80, 18, "TAILSCALE UNVERIFIED"),
        (132, 18, "TAILSCALE UNVERIFIED"),
        (54, 15, "TUNNEL NOT MANAGED"),
    ] {
        let compact = render(&State::default(), &snapshot, width, height)
            .rows
            .join("\n");
        assert!(compact.contains("SECURE SVC LOCAL"), "{compact}");
        assert!(compact.contains(tailscale), "{compact}");
    }

    let mut state = State::default();
    state.key(' ');
    state.key('1');
    let overlay = render(&state, &snapshot, 132, 30).rows.join("\n");
    assert!(
        overlay.contains("ChatGPT: Secure MCP Tunnel (private stdio)"),
        "{overlay}"
    );
    assert!(
        overlay.contains("Local service running; ChatGPT access not tested."),
        "{overlay}"
    );
    let admin = overlay
        .find("Admin approval: local desktop only.")
        .expect(&overlay);
    let tailscale = overlay
        .find("Claude: Tailscale HTTPS with OAuth")
        .expect(&overlay);
    assert!(admin < tailscale, "{overlay}");
    assert!(overlay.contains("14 default capabilities"), "{overlay}");

    let opposite = json!({
        "daemonStatus": "connected",
        "tunnelStatus": "ready",
        "secureTunnelServiceActive": false,
    });
    let dashboard = render(&State::default(), &opposite, 80, 24).rows.join("\n");
    assert!(dashboard.contains("SECURE UNVERIFIED"), "{dashboard}");
    assert!(dashboard.contains("TAILSCALE LOCAL OK"), "{dashboard}");
    assert!(!dashboard.contains("SECURE SVC LOCAL"), "{dashboard}");
}

#[test]
fn dashboard_combines_observed_activity_without_mixing_connection_state() {
    let active = json!({
        "daemonStatus": "connected", "tunnelStatus": "ready",
        "requests": 2, "succeeded": 1, "blocked": 0, "failed": 1,
        "interrupted": 0, "active": 0, "averageDurationMs": 32,
        "toolCalls": {"list_files": 1, "run_command": 1},
        "events": [{"tool": "run_command", "status": "failed", "reason": "command_failed",
            "durationMs": 78, "ageSeconds": 9}],
        "secureTunnelServiceActive": true, "secureTunnelMode": "isolated",
        "secureTunnelWorkerActive": true,
        "secureActivity": {"requests": 11, "succeeded": 9, "blocked": 1, "failed": 0,
            "interrupted": 0, "active": 1, "averageDurationMs": 13,
            "toolCalls": {"list_files": 5, "run_command": 6},
            "events": [
                {"tool": "run_command", "status": "succeeded", "durationMs": 16, "ageSeconds": 1},
                {"tool": "list_files", "status": "succeeded", "durationMs": 1, "ageSeconds": 3,
                    "jobState": "not-renderable"},
                {"tool": "not-renderable", "status": "succeeded", "durationMs": 1, "ageSeconds": 5}
            ]}
    });
    let dashboard = render(&State::default(), &active, 80, 24).rows.join("\n");
    for wanted in [
        "SECURE SVCS LOCAL",
        "TAILSCALE LOCAL OK",
        "SECURE REQ 11",
        "SEC Terminal",
        "SEC List files",
    ] {
        assert!(dashboard.contains(wanted), "{wanted}\n{dashboard}");
    }
    for wanted in [
        "REQUESTS 13",
        "SUCCEEDED 10",
        "ATTENTION 2",
        "IN FLIGHT 1",
        "AVG RESPONSE 16 ms",
        "LIST 6 TERM 7",
    ] {
        assert!(
            dashboard.lines().any(|line| {
                line.split('│').nth(1).is_some_and(|panel| {
                    panel.split_whitespace().collect::<Vec<_>>().join(" ") == wanted
                })
            }),
            "{wanted}\n{dashboard}"
        );
    }
    let wide = render(&State::default(), &active, 132, 30).rows.join("\n");
    let command = wide
        .find("SEC Terminal command  SUCCEEDED  16ms")
        .expect(&wide);
    let list = wide.find("SEC List files  SUCCEEDED  1ms").expect(&wide);
    let daemon = wide
        .find("UNKNOWN Terminal command  COMMAND FAILED  78ms")
        .expect(&wide);
    assert!(command < list && list < daemon, "{wide}");
    assert!(!wide.contains("not-renderable"), "{wide}");

    let mut state = State::default();
    state.key(' ');
    state.key('1');
    let overlay = render(&state, &active, 132, 30).rows.join("\n");
    assert!(overlay.contains("ChatGPT access not tested."), "{overlay}");
    assert!(
        overlay.contains("Private worker: requests 11 | OK 9 | attention 1 | active 1 | avg 13 ms"),
        "{overlay}"
    );

    let mut idle = active.clone();
    idle["secureTunnelWorkerActive"] = json!(false);
    let overlay = render(&state, &idle, 132, 30).rows.join("\n");
    assert!(overlay.contains("private worker idle"), "{overlay}");
    assert!(
        !overlay.contains("Private worker: requests 11"),
        "{overlay}"
    );
    let dashboard = render(&State::default(), &idle, 54, 15).rows.join("\n");
    assert!(
        dashboard.contains("REQUESTS 2  OK 1  ATTENTION 1"),
        "{dashboard}"
    );
    assert!(!dashboard.contains("SEC Terminal"), "{dashboard}");

    let mut secure_only = active;
    for key in [
        "requests",
        "succeeded",
        "blocked",
        "failed",
        "interrupted",
        "active",
        "averageDurationMs",
        "toolCalls",
        "events",
    ] {
        secure_only[key] = serde_json::Value::Null;
    }
    let dashboard = render(&State::default(), &secure_only, 54, 15)
        .rows
        .join("\n");
    assert!(
        dashboard.contains("REQUESTS 11  OK 9  ATTENTION 1"),
        "{dashboard}"
    );
    assert!(dashboard.contains("SEC Terminal"), "{dashboard}");
    let wide = render(&State::default(), &secure_only, 132, 30)
        .rows
        .join("\n");
    assert!(
        wide.lines().any(|line| {
            line.split('│').nth(1).is_some_and(|panel| {
                panel.split_whitespace().collect::<Vec<_>>() == ["SNAPSHOT", "--"]
            })
        }),
        "{wide}"
    );
    // The newly opt-in Web snapshot capability can show a real secure count.
    // Absence must remain unknown for the older 24-name profile.
    let mut expanded_receipt = secure_only.clone();
    expanded_receipt["secureActivity"]["toolCalls"]["desktop_snapshot"] = json!(2);
    let wide = render(&State::default(), &expanded_receipt, 132, 30)
        .rows
        .join("\n");
    assert!(
        wide.lines().any(|line| {
            line.split('│').nth(1).is_some_and(|panel| {
                panel.split_whitespace().collect::<Vec<_>>() == ["SNAPSHOT", "2"]
            })
        }),
        "{wide}"
    );
    // Older verified receipts have counts but no recent rows.
    secure_only["secureActivity"]["events"] = serde_json::Value::Null;
    let dashboard = render(&State::default(), &secure_only, 80, 24)
        .rows
        .join("\n");
    assert!(
        dashboard.contains("No recent requests observed"),
        "{dashboard}"
    );
    assert!(!dashboard.contains("No requests yet"), "{dashboard}");
}

#[test]
fn developer_tools_distinguishes_built_in_local_and_web_without_claiming_access() {
    let mut state = State::default();
    state.key('d');
    let screen = render(&state, &json!({}), 132, 30).rows.join("\n");
    let local = screen
        .find("Local default capabilities (14)")
        .expect(&screen);
    let secure = screen
        .find("Secure Tunnel eligible capabilities (max 36)")
        .expect(&screen);
    let web = screen
        .find("Web built-in capabilities (34)")
        .expect(&screen);
    assert!(local < secure && secure < web, "{screen}");
    assert!(screen.contains("not a live tools/list count"), "{screen}");
    assert!(!screen.contains("Local MCP tools (14)"), "{screen}");
    assert!(
        screen[secure..web].contains("App groups: Blender, Messenger"),
        "{screen}"
    );
    for id in [
        "Blender",
        "Messenger",
        "window_action",
        "desktop_click",
        "desktop_drag",
        "desktop_keyboard",
    ] {
        assert!(screen[local..secure].contains(id), "{screen}");
    }
    assert!(!screen[local..secure].contains("run_command"), "{screen}");
    assert!(
        screen[secure..web].contains("owner-configured subset"),
        "{screen}"
    );
    assert!(!screen[secure..web].contains("run_command"), "{screen}");
    assert!(screen[web..].contains("run_command"), "{screen}");
    assert!(screen[web..].contains("window_action"), "{screen}");
    assert!(screen[web..].contains("OAuth grant"), "{screen}");
}

#[test]
fn donor_connection_card_also_fits_the_standard_80_by_24_terminal() {
    let mut state = State::default();
    let Effect::RefreshConnection(id) = state.key('c') else {
        panic!("C opens connection");
    };
    state.connection_finished(id, true);
    let frame = render(
        &state,
        &json!({
            "webUrl":"https://owner.example.ts.net/mcp",
            "pendingApprovals":0, "canCopyWebUrl":true, "canPairWeb":true,
            "pairingExpiresInSeconds":540
        }),
        80,
        24,
    );
    let title = frame
        .rows
        .iter()
        .position(|r| r.contains("CONNECT AN AI CLIENT"))
        .unwrap();
    let prefix = frame.rows[title].find("│ CONNECT AN AI CLIENT").unwrap();
    let column = frame.rows[title][..prefix].chars().count();
    // Original UD @095911c, connectionPanel(76, 14, {...}); card only, no Yesko shell.
    let expected = [
        "╭──────────────────────────────────────────────────────────────────────╮",
        "│ CONNECT AN AI CLIENT                                                 │",
        "│ MCP URL + one-time authorization                                     │",
        "│                                                                      │",
        "│ SERVER URL                                                           │",
        "│ https://owner.example.ts.net/mcp                       [U] Copy URL  │",
        "│                                                                      │",
        "│ PAIRING CODE                                           Expires 09:00 │",
        "│ ••••••••••••••••••••••••••••••••                      [Y] Copy code  │",
        "│                                                                      │",
        "│  [V] Show code    [C] New code    [B] Copy both                      │",
        "│ Keep this code private. Valid for one use.                           │",
        "╰──────────────────────────────────────────────────────────────────────╯",
    ];
    for (i, row) in expected.into_iter().enumerate() {
        let card: String = frame.rows[title - 1 + i]
            .chars()
            .skip(column)
            .take(72)
            .collect();
        assert_eq!(card, row, "Donor card row {}", i + 1);
    }
    let cancel = frame
        .hits
        .iter()
        .find(|hit| hit.key == 'p')
        .expect("visible cancel");
    assert!(frame.rows[cancel.y - 1].contains("[P] Cancel code"));
    assert_eq!(
        dispatch_input(
            &mut state,
            &frame,
            Input::Click {
                x: cancel.x1,
                y: cancel.y
            }
        ),
        Effect::TogglePairing(id),
    );
}

#[test]
fn donor_connection_card_keeps_original_visual_order_and_alignment() {
    let mut state = State::default();
    let Effect::RefreshConnection(id) = state.key('c') else {
        panic!("C opens connection");
    };
    state.connection_finished(id, true);
    let frame = render(
        &state,
        &json!({
            "webUrl":"https://owner.example.ts.net/mcp",
            "pendingApprovals":0, "canCopyWebUrl":true, "canPairWeb":true,
            "pairingExpiresInSeconds":540
        }),
        118,
        28,
    );
    let title = frame
        .rows
        .iter()
        .position(|r| r.contains("CONNECT AN AI CLIENT"))
        .unwrap();
    // Exact text/spacing reference rendered by UD connection-panel.mjs @095911c.
    let donor_rows = [
        "╭────────────────────────────────────────────────────────────────────────────╮",
        "│ CONNECT AN AI CLIENT                                                       │",
        "│ MCP URL + one-time authorization                                           │",
        "│                                                                            │",
        "│ SERVER URL                                                                 │",
        "│ https://owner.example.ts.net/mcp                             [U] Copy URL  │",
        "│                                                                            │",
        "│ PAIRING CODE                                                 Expires 09:00 │",
        "│ ••••••••••••••••••••••••••••••••                            [Y] Copy code  │",
        "│                                                                            │",
        "│  [V] Show code    [C] New code    [B] Copy both                            │",
        "│ Keep this code private. Valid for one use.                                 │",
        "╰────────────────────────────────────────────────────────────────────────────╯",
    ];
    let start_byte = frame.rows[title].find("│ CONNECT AN AI CLIENT").unwrap();
    let start_col = frame.rows[title][..start_byte].chars().count();
    for (actual, expected) in frame.rows[title - 1..title - 1 + donor_rows.len()]
        .iter()
        .zip(donor_rows)
    {
        let card: String = actual.chars().skip(start_col).take(78).collect();
        assert_eq!(card, expected);
    }

    assert!(frame.rows[title + 1].contains("MCP URL + one-time authorization"));
    assert!(frame.rows[title + 3].contains("SERVER URL"));
    let url = &frame.rows[title + 4];
    assert!(url.contains("https://owner.example.ts.net/mcp") && url.contains("[U] Copy URL"));
    let label = &frame.rows[title + 6];
    assert!(label.contains("PAIRING CODE") && label.contains("Expires 09:00"));
    let code = &frame.rows[title + 7];
    assert!(code.contains(&"•".repeat(32)) && code.contains("[Y] Copy code"));
    let actions = &frame.rows[title + 9];
    let v = actions.find("[V] Show code").unwrap();
    let c = actions.find("[C] New code").unwrap();
    let b = actions.find("[B] Copy both").unwrap();
    assert!(v < c && c < b);
    assert!(frame.rows[title + 10].contains("Keep this code private. Valid for one use."));
    assert!(!frame.rows[title..title + 11]
        .iter()
        .any(|r| r.contains("Pending owner approvals")));
    assert!(frame
        .rows
        .iter()
        .any(|r| r.contains("Add the URL in your AI client, then paste the pairing code.")));
}

#[test]
fn native_only_activity_routes_are_explicit_and_legacy_is_unknown() {
    let snapshot = json!({
        "daemonStatus":"connected","tunnelStatus":"ready","requests":4,
        "succeeded":4,"blocked":0,"failed":0,"interrupted":0,"active":0,
        "events":[
            {"tool":"app_list","route":"local","status":"succeeded","durationMs":1},
            {"tool":"app_list","route":"tailscale","status":"succeeded","durationMs":2},
            {"tool":"app_list","status":"succeeded","durationMs":3},
            {"tool":"app_list","route":"unknown-client-value","fromSecureWorker":true,"status":"succeeded","durationMs":4}
        ]
    });
    let wide = render(&State::default(), &snapshot, 132, 30)
        .rows
        .join("\n");
    for route in ["LOCAL", "WEB/TS", "UNKNOWN"] {
        assert!(
            wide.contains(&format!("{route} List apps")),
            "{route}\n{wide}"
        );
    }
    assert!(
        !wide.contains("L/T") && !wide.contains("SEC List apps"),
        "{wide}"
    );
    for (index, route) in [(0, "LOCAL"), (1, "WEB/TS"), (2, "UNKNOWN")] {
        let mut one = snapshot.clone();
        one["events"] = json!([snapshot["events"][index].clone()]);
        let compact = render(&State::default(), &one, 54, 15).rows.join("\n");
        assert!(compact.contains(&format!("{route} List apps")), "{compact}");
    }
}

#[test]
fn verified_worker_merge_preserves_three_routes_without_trusting_native_markers() {
    let snapshot = json!({
        "daemonStatus":"connected","tunnelStatus":"ready","requests":4,
        "succeeded":4,"blocked":0,"failed":0,"interrupted":0,"active":0,
        "events":[
            {"tool":"app_list","route":"local","status":"succeeded","durationMs":1,"ageSeconds":2},
            {"tool":"app_list","route":"tailscale","status":"succeeded","durationMs":2,"ageSeconds":3},
            {"tool":"app_list","status":"succeeded","durationMs":3,"ageSeconds":4},
            {"tool":"app_list","route":"secure","fromSecureWorker":true,"status":"succeeded","durationMs":4,"ageSeconds":5}
        ],
        "secureTunnelServiceActive":true,"secureTunnelMode":"isolated","secureTunnelWorkerActive":true,
        "secureActivity":{
            "requests":1,"succeeded":1,"failed":0,"blocked":0,"interrupted":0,"active":0,
            "events":[{"tool":"list_files","status":"succeeded","durationMs":8,"ageSeconds":1}]
        }
    });
    let wide = render(&State::default(), &snapshot, 132, 30)
        .rows
        .join("\n");
    for wanted in ["LOCAL List apps", "WEB/TS List apps", "SEC List files"] {
        assert!(wide.contains(wanted), "{wanted}\n{wide}");
    }
    assert_eq!(wide.matches("UNKNOWN List apps").count(), 2, "{wide}");
    assert!(
        !wide.contains("SEC List apps") && !wide.contains("L/T"),
        "{wide}"
    );
}
