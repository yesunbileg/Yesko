use std::{
    num::NonZeroU32,
    sync::{Arc, Barrier},
    thread,
    time::Duration,
};
use yesko_auth::admission::{
    McpAdmission, OAuthAdmission, OAuthRoute, RateLimit, RateLimitDecision, MCP_MAX_ACTIVE,
};

fn limit(count: u32, seconds: u64) -> RateLimit {
    RateLimit::new(
        NonZeroU32::new(count).unwrap(),
        Duration::from_secs(seconds),
    )
    .unwrap()
}

#[test]
fn eight_active_requests_and_ninth_is_busy() {
    let gate = McpAdmission::default();
    assert_eq!(MCP_MAX_ACTIVE, 8);
    let mut permits: Vec<_> = (0..8).map(|_| gate.try_acquire().unwrap()).collect();
    let busy = gate.try_acquire().unwrap_err();
    assert_eq!(busy.http_status(), 429);
    assert_eq!(busy.error_code(), "busy");
    assert_eq!(gate.active(), 8);
    drop(permits.pop());
    permits.push(gate.try_acquire().unwrap());
    drop(permits);
    assert_eq!(gate.active(), 0);
}

#[test]
fn permit_released_when_request_unwinds() {
    let gate = McpAdmission::default();
    let result = std::panic::catch_unwind(|| {
        let _permit = gate.try_acquire().unwrap();
        panic!("synthetic request failure");
    });
    assert!(result.is_err());
    assert_eq!(gate.active(), 0);
}

#[test]
fn simultaneous_requests_never_exceed_cap() {
    let gate = Arc::new(McpAdmission::default());
    let barrier = Arc::new(Barrier::new(17));
    let finish = Arc::new(Barrier::new(17));
    let workers: Vec<_> = (0..16)
        .map(|_| {
            let (gate, barrier, finish) = (
                Arc::clone(&gate),
                Arc::clone(&barrier),
                Arc::clone(&finish),
            );
            thread::spawn(move || {
                let permit = gate.try_acquire().ok();
                barrier.wait();
                finish.wait();
                permit.is_some()
            })
        })
        .collect();
    barrier.wait();
    let active = gate.active();
    finish.wait();
    let accepted = workers
        .into_iter()
        .map(|w| w.join().unwrap())
        .filter(|accepted| *accepted)
        .count();
    assert_eq!(active, 8);
    assert_eq!(accepted, 8);
    assert_eq!(gate.active(), 0);
}

#[test]
fn oauth_limits_are_global_per_route_and_independent_of_mcp() {
    let gate = McpAdmission::default();
    let _permits: Vec<_> = (0..8).map(|_| gate.try_acquire().unwrap()).collect();
    let oauth = OAuthAdmission::new(limit(1, 60), limit(2, 60), limit(3, 60), limit(4, 60));
    assert_eq!(oauth.check(OAuthRoute::Register).unwrap(), RateLimitDecision::Allowed);
    assert!(matches!(
        oauth.check(OAuthRoute::Register).unwrap(),
        RateLimitDecision::Limited { .. }
    ));
    for route in [OAuthRoute::Authorize, OAuthRoute::Token, OAuthRoute::Revoke] {
        assert_eq!(oauth.check(route).unwrap(), RateLimitDecision::Allowed);
    }
    assert_eq!(gate.active(), 8);
}

#[test]
fn zero_duration_is_rejected() {
    assert!(RateLimit::new(NonZeroU32::new(1).unwrap(), Duration::ZERO).is_none());
}

#[test]
fn cloned_mcp_gate_shares_capacity() {
    let gate = McpAdmission::default();
    let cloned = gate.clone();
    let permits: Vec<_> = (0..8).map(|_| gate.try_acquire().unwrap()).collect();
    assert!(cloned.try_acquire().is_err());
    drop(permits);
    assert!(cloned.try_acquire().is_ok());
}

#[test]
fn simultaneous_oauth_requests_share_one_quota() {
    let gate = Arc::new(OAuthAdmission::new(
        limit(4, 60),
        limit(4, 60),
        limit(4, 60),
        limit(4, 60),
    ));
    let barrier = Arc::new(Barrier::new(16));
    let workers: Vec<_> = (0..16)
        .map(|_| {
            let (gate, barrier) = (Arc::clone(&gate), Arc::clone(&barrier));
            thread::spawn(move || {
                barrier.wait();
                gate.check(OAuthRoute::Token).unwrap()
            })
        })
        .collect();
    let accepted = workers
        .into_iter()
        .map(|w| w.join().unwrap())
        .filter(|decision| *decision == RateLimitDecision::Allowed)
        .count();
    assert_eq!(accepted, 4);
}
