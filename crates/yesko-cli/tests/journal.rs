use serde_json::json;
use yesko_core::contract::cli::{
    frontdoor::{dispatch, Host, Policy, Route},
    journal::{self, JournalOptions, ReplayOptions},
    parse_omni,
};

fn args(a: &[&str]) -> Vec<String> {
    a.iter().map(|v| (*v).to_owned()).collect()
}

#[test]
fn journal_filters_before_tail_and_counts_all_entries() {
    let entries = vec![
        json!({"seq":1,"kind":"act","outcome":"refused"}),
        json!({"seq":2,"kind":"observe","outcome":"ok"}),
        json!({"seq":3,"kind":"act","outcome":"refused","dry":true}),
    ];
    let opts = JournalOptions::parse(&args(&["-n", "1", "--acts", "--refused"])).unwrap();
    assert_eq!(journal::select(&entries, &opts), vec![&entries[2]]);
    let counts = journal::counts(&entries);
    assert_eq!(
        (
            counts.actions,
            counts.observations,
            counts.refused,
            counts.dry
        ),
        (2, 1, 2, 1)
    );
    assert!(!journal::safe("a\x1b[2J\nb").chars().any(char::is_control));
    assert_eq!(
        journal::format_args(&json!({"x":0,"text":{"redacted":true,"chars":7}})),
        "text=<7 chars> x=0"
    );
}

#[test]
fn replay_preflight_rejects_whole_plan_and_never_executes() {
    let entries = vec![
        json!({"seq":1,"tool":"pointer","args":{"window":"0x1","then":"desktop","x":0}}),
        json!({"seq":2,"tool":"click_ui","args":{"mark":1}}),
        json!({"seq":3,"tool":"keyboard","args":{"text":{"redacted":true}}}),
    ];
    let opts = ReplayOptions::parse(&args(&["--execute", "--skip-missing"])).unwrap();
    let plan = journal::plan(
        &entries,
        &opts,
        Policy::default(),
        &[],
        false,
        |_| true,
        |tool| ["pointer", "click_ui", "keyboard"].contains(&tool),
        |v| v.get("redacted").and_then(|x| x.as_bool()) == Some(true),
    );
    assert!(!plan.can_execute());
    assert_eq!(plan.skipped, vec![1]);
    assert_eq!(plan.steps.len(), 2);
    assert_eq!(plan.blockers.len(), 2);
    let dry = ReplayOptions::parse(&args(&["--from", "1", "--to", "1"])).unwrap();
    let plan = journal::plan(
        &entries,
        &dry,
        Policy::default(),
        &["0x1".into()],
        false,
        |_| true,
        |_| true,
        |_| false,
    );
    assert!(!plan.can_execute());
    assert!(plan.blockers.is_empty());
    assert_eq!(plan.steps[0].args, json!({"window":"0x1","x":0}));
}

#[test]
fn typed_owner_dispatch_and_policy() {
    struct Fake(Vec<Route>);
    impl Host for Fake {
        fn run(&mut self, route: Route) -> Result<serde_json::Value, String> {
            self.0.push(route);
            Ok(json!({"status":"ok"}))
        }
    }
    let mut h = Fake(vec![]);
    let cmd = parse_omni(&args(&["journal", "-v", "--tail=0"]), false).unwrap();
    dispatch(cmd, Policy::default(), &mut h).unwrap();
    assert!(matches!(&h.0[0],Route::Journal(o) if o.verbose && o.tail == 0));
    let cmd = parse_omni(&args(&["replay", "--execute"]), false).unwrap();
    assert!(dispatch(
        cmd,
        Policy {
            readonly: true,
            dry_run: false
        },
        &mut h
    )
    .is_err());
    assert_eq!(h.0.len(), 1);
    assert!(ReplayOptions::parse(&args(&["--speed", "NaN"])).is_err());
}

#[test]
fn human_journal_report_shows_session_refusal_and_selected_results() {
    let entries = vec![
        json!({"seq":1,"kind":"session","event":"start","version":"1","pid":12,"mode":{"readonly":true,"dry":false},"ts":"valid"}),
        json!({"seq":2,"kind":"act","tool":"pointer","args":{"x":0},"outcome":"refused","error":"bad\u{1b}[2J\ninput","dry":true,"source":"replay","by":"agent"}),
        json!({"seq":3,"kind":"observe","tool":"desktop","outcome":"ok","result":"details"}),
    ];
    let clock = |ts: &str| (ts == "valid").then(|| "13:02:03".into());
    let opts = JournalOptions::parse(&args(&["-n", "0"])).unwrap();
    let report = journal::format_report("fixture", &entries, &opts, clock);
    assert!(report.contains("fixture  (3 entries)"));
    assert!(report.contains("13:02:03  session start pid 12 1 readonly=true"));
    assert!(report.contains("(dry)  (replay)  (by agent)"));
    assert!(report.contains("REFUSED  bad.[2J.input"));
    assert!(!report.contains("details"));
    assert!(!report.contains('\u{1b}'));
    assert!(
        report.contains("1 actions (1 dry), 1 observations, 1 refused by a trust layer, 0 errors")
    );
    let opts = JournalOptions::parse(&args(&["-v", "-n", "1"])).unwrap();
    let report = journal::format_report("fixture", &entries, &opts, |_| None);
    assert!(report.contains("--:--:--"));
    assert!(report.contains("details"));
    assert!(!report.contains("session start"));
    assert!(report.contains("1 actions (1 dry)"));
    assert!(
        journal::format_entry(&entries[0], false, |_| Some("99:99:99".into())).contains("--:--:--")
    );
}

#[test]
fn replay_schedule_uses_selected_steps_and_caps_before_speed() {
    let entries = vec![
        json!({"seq":1,"tool":"pointer","args":{"x":1},"ts":"100","ms":500}),
        json!({"seq":2,"tool":"pointer","args":{"window":"0xdead"},"ts":"101","ms":10}),
        json!({"seq":3,"tool":"pointer","args":{"x":2},"ts":"104","ms":"1000"}),
        json!({"seq":4,"tool":"pointer","args":{"x":3},"ts":"105","ms":2000}),
        json!({"seq":5,"tool":"pointer","args":{"x":4},"ts":"bad"}),
    ];
    let opts = ReplayOptions::parse(&args(&[
        "--execute",
        "--skip-missing",
        "--speed",
        "2",
        "--max-gap",
        "2",
    ]))
    .unwrap();
    let plan = journal::plan(
        &entries,
        &opts,
        Policy::default(),
        &[],
        false,
        |_| true,
        |_| true,
        |_| false,
    );
    assert!(plan.can_execute());
    assert_eq!(plan.skipped, vec![2]);
    let epoch = |s: &str| s.parse::<f64>().ok();
    assert_eq!(
        plan.replay_delays(&opts, epoch).unwrap(),
        vec![0.0, 1.0, 0.0, 0.0]
    );
    assert_eq!(plan.countdown_seconds(&opts), Some(3));
    let yes = ReplayOptions::parse(&args(&["--execute", "--yes", "--max-gap", "-1"])).unwrap();
    assert_eq!(plan.countdown_seconds(&yes), None);
    assert_eq!(plan.replay_delays(&yes, epoch).unwrap(), vec![0.0; 4]);
    let dry = ReplayOptions::parse(&[]).unwrap();
    assert_eq!(plan.countdown_seconds(&dry), None);
}
