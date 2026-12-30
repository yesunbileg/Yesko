use serde_json::{json, Value};
use std::{
    cell::Cell,
    collections::VecDeque,
    time::{Duration, Instant},
};
use yesko_core::platform::hyprland::*;
const BATCH: &str = "j/locked ; j/clients ; j/activewindow ; j/layers ; j/locked";
struct Fixture {
    replies: VecDeque<String>,
    calls: usize,
    last_batch: Option<String>,
}
impl Runner for Fixture {
    fn session(&self) -> Option<&str> {
        Some("test")
    }
    fn run(&mut self, argv: &[String]) -> Result<String, Error> {
        assert_eq!(argv.len(), 2);
        assert_eq!(argv[0], "--batch");
        assert_eq!(argv[1], BATCH, "never request all compositor clients");
        self.last_batch = Some(argv[1].clone());
        self.calls += 1;
        Ok(self
            .replies
            .pop_front()
            .expect("unexpected compositor call"))
    }
}
fn setup() -> (WindowRefs, String, Value) {
    let c = json!({"address":"0x1","stableId":"7","pid":std::process::id(),"mapped":true,"hidden":false,"visible":true,"acceptsInput":true,"at":[10,10],"size":[100,100]});
    let mut refs = WindowRefs::new("test").unwrap();
    let r = refs.remember(&c, process_birth).unwrap();
    (refs, r, c)
}
fn receipt(
    locked: Value,
    clients: Value,
    active: Value,
    layers: Value,
    end_locked: Value,
) -> String {
    format!(
        "{} {} {} {} {}",
        json!({"locked":locked}),
        clients,
        active,
        layers,
        json!({"locked":end_locked})
    )
}
fn fixture(replies: impl IntoIterator<Item = String>) -> Hyprland<Fixture> {
    Hyprland::new(Fixture {
        replies: replies.into_iter().collect(),
        calls: 0,
        last_batch: None,
    })
}
fn one(c: &Value, active: Value, locked: Value) -> Hyprland<Fixture> {
    fixture([receipt(
        locked.clone(),
        json!([c]),
        active,
        json!({}),
        locked,
    )])
}
fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(1)
}
#[test]
fn guard_uses_exact_reference_and_real_birth() {
    let (refs, r, c) = setup();
    let mut h = one(&c, c.clone(), json!(false));
    let p = h
        .foreground_window(&refs, &r, deadline(), process_birth)
        .unwrap();
    assert_eq!(p.window, r);
    assert_eq!(p.pid, std::process::id());
    assert_eq!(p.owner_uid, unsafe { libc::geteuid() });
    assert_eq!(p.process_birth, process_birth(p.pid.into()).unwrap());
    let observed = h.into_runner();
    assert_eq!(observed.calls, 1);
    assert_eq!(observed.last_batch.as_deref(), Some(BATCH));
}
#[test]
fn lock_hidden_invisible_no_input_and_wrong_target_are_refused() {
    let (refs, r, c) = setup();
    for lock in [json!(true), Value::Null] {
        let mut h = one(&c, c.clone(), lock);
        assert!(h
            .foreground_window(&refs, &r, deadline(), process_birth)
            .is_err());
    }
    for (key, value) in [
        ("hidden", json!(true)),
        ("mapped", json!(false)),
        ("visible", json!(false)),
        ("acceptsInput", json!(false)),
        ("stableId", json!("8")),
    ] {
        let mut row = c.clone();
        row[key] = value;
        let mut h = one(&row, row.clone(), json!(false));
        assert!(
            h.foreground_window(&refs, &r, deadline(), process_birth)
                .is_err(),
            "accepted {key}"
        );
    }
    let mut h = one(&c, json!({}), json!(false));
    assert!(h
        .foreground_window(&refs, &r, deadline(), process_birth)
        .is_err());
    let mut h = one(&c, c.clone(), json!(false));
    assert!(h
        .foreground_window(&refs, &r, deadline(), |_| Some(1))
        .is_err());
}
#[test]
fn missing_or_invalid_stable_identity_never_admitted() {
    let (_, _, c) = setup();
    for stable in [Value::Null, json!(""), json!("0"), json!("invalid-hex")] {
        let mut row = c.clone();
        row["stableId"] = stable;
        let mut refs = WindowRefs::new("test").unwrap();
        let r = refs.remember(&row, process_birth).unwrap();
        let mut h = fixture([]);
        assert!(h
            .foreground_window(&refs, &r, deadline(), process_birth)
            .is_err());
        assert_eq!(h.into_runner().calls, 0);
    }
}
#[test]
fn known_auth_and_overlapping_overlay_refused() {
    let (refs, r, c) = setup();
    for layer in [
        json!({"namespace":"shell-polkit","x":200,"y":200,"w":10,"h":10}),
        json!({"namespace":"unknown","x":15,"y":15,"w":10,"h":10}),
    ] {
        let layers = json!({"DP-1":{"levels":{"3":[layer]}}});
        let mut h = fixture([receipt(
            json!(false),
            json!([c.clone()]),
            c.clone(),
            layers,
            json!(false),
        )]);
        assert!(h
            .foreground_window(&refs, &r, deadline(), process_birth)
            .is_err());
    }
}
#[test]
fn wait_matches_active_but_absent_mapped_inventory_is_not_closed() {
    let (refs, r, c) = setup();
    let mut h = one(&c, c.clone(), json!(false));
    assert_eq!(
        h.wait_for_window(
            &refs,
            &r,
            WindowCondition::Active,
            Duration::from_secs(1),
            || false,
            process_birth
        )
        .unwrap(),
        WaitOutcome::Matched
    );
    assert_eq!(h.into_runner().calls, 1);
    let mut h = fixture([receipt(
        json!(false),
        json!([]),
        json!({}),
        json!({}),
        json!(false),
    )]);
    let observed = h
        .wait_for_window(
            &refs,
            &r,
            WindowCondition::Closed,
            Duration::from_secs(1),
            || false,
            process_birth,
        )
        .unwrap();
    assert_eq!(observed, WaitOutcome::Unmapped);
    let runner = h.into_runner();
    assert_eq!(runner.calls, 1);
    assert_eq!(runner.last_batch.as_deref(), Some(BATCH));
}
#[test]
fn wait_timeout_unmapped_not_closed_and_stale_reuse_refused() {
    let (refs, r, c) = setup();
    let mut h = one(&c, json!({}), json!(false));
    assert_eq!(
        h.wait_for_window(
            &refs,
            &r,
            WindowCondition::Active,
            Duration::from_millis(80),
            || false,
            process_birth
        )
        .unwrap(),
        WaitOutcome::TimedOut
    );
    let mut h = one(&c, json!({}), json!(false));
    assert_eq!(
        h.wait_for_window(
            &refs,
            &r,
            WindowCondition::Closed,
            Duration::from_millis(80),
            || false,
            process_birth
        )
        .unwrap(),
        WaitOutcome::TimedOut
    );
    let mut unmapped = c.clone();
    unmapped["mapped"] = json!(false);
    let mut h = one(&unmapped, json!({}), json!(false));
    assert_eq!(
        h.wait_for_window(
            &refs,
            &r,
            WindowCondition::Closed,
            Duration::from_millis(80),
            || false,
            process_birth
        )
        .unwrap(),
        WaitOutcome::Unmapped
    );
    let mut reused = c.clone();
    reused["stableId"] = json!("8");
    let mut h = one(&reused, json!({}), json!(false));
    assert!(matches!(
        h.wait_for_window(
            &refs,
            &r,
            WindowCondition::Closed,
            Duration::from_secs(1),
            || false,
            process_birth
        ),
        Err(Error::StaleReference)
    ));
}
#[test]
fn cancel_before_and_after_ipc_is_not_a_match() {
    let (refs, r, c) = setup();
    let mut h = fixture([]);
    assert!(matches!(
        h.wait_for_window(
            &refs,
            &r,
            WindowCondition::Active,
            Duration::from_secs(1),
            || true,
            process_birth
        ),
        Err(Error::Cancelled)
    ));
    assert_eq!(h.into_runner().calls, 0);
    let counter = Cell::new(0);
    let mut h = one(&c, c.clone(), json!(false));
    assert!(matches!(
        h.wait_for_window(
            &refs,
            &r,
            WindowCondition::Active,
            Duration::from_secs(1),
            || {
                let n = counter.get();
                counter.set(n + 1);
                n > 0
            },
            process_birth
        ),
        Err(Error::Cancelled)
    ));
    assert_eq!(h.into_runner().calls, 1);
}
#[test]
fn expiry_and_second_lock_are_refused() {
    let (refs, r, c) = setup();
    let mut h = fixture([]);
    assert!(matches!(
        h.foreground_window(&refs, &r, Instant::now(), process_birth),
        Err(Error::Timeout)
    ));
    assert_eq!(h.into_runner().calls, 0);
    let mut h = fixture([receipt(
        json!(false),
        json!([c.clone()]),
        c,
        json!({}),
        json!(true),
    )]);
    assert!(matches!(
        h.foreground_window(&refs, &r, deadline(), process_birth),
        Err(Error::Locked)
    ));
}

#[test]
fn native_entry_paths_do_not_contain_all_client_queries() {
    let bad = ["ja/", "clients"].concat();
    // Include only production source; test fixtures may deliberately send
    // unsupported commands to prove the socket allowlist refuses them.
    for source in [
        include_str!("../../src/platform/hyprland.rs"),
        include_str!("../../src/platform/hyprland/socket.rs"),
    ] {
        let production = source.split("#[cfg(test)]").next().unwrap();
        assert!(
            !production.contains(&bad),
            "unsafe all-client query is back"
        );
    }
}
