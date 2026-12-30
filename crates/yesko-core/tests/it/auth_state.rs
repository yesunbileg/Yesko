use std::time::Duration;
use yesko_core::auth::privileged::{state::*, *};
#[test]
fn restores_owned_and_seat_without_preserving_stale_state() {
    let mut p = Policy::default();
    p.scope = Scope::Launched;
    p.strict_seat = true;
    let mut s = TrustState::default();
    assert!(s.note_launched(&mut p, "a", "Editor", true).is_some());
    let seat = Seat {
        cursor: (1, 2),
        active: Some("a".into()),
    };
    s.remember_seat(&p, Some(seat.clone()));
    let snapshot = s.snapshot(&p);
    let mut p2 = Policy::default();
    p2.strict_seat = true;
    p2.scope = Scope::Launched;
    let mut s2 = TrustState::default();
    s2.restore(&mut p2, Some(snapshot));
    assert!(p2
        .guard_client(
            &Client {
                address: "a",
                ..Client::default()
            },
            false
        )
        .is_ok());
    assert_eq!(s2.guard_seat(&p2, None), Err(Denial::SeatUnknown));
    assert!(s2.guard_seat(&p2, Some(&seat)).is_ok());
    s2.restore(&mut p2, None);
    assert!(p2.owned().is_empty());
    assert!(s2.seat.is_none());
}
#[test]
fn capture_notice_rate_limit_and_clock_reset() {
    let mut s = TrustState::default();
    assert!(s.notify_capture(false, Duration::from_secs(10)).is_none());
    assert!(s.notify_capture(true, Duration::from_secs(10)).is_some());
    assert!(s.notify_capture(true, Duration::from_secs(12)).is_none());
    assert!(s.notify_capture(true, Duration::from_secs(13)).is_some());
    assert!(s.notify_capture(true, Duration::from_secs(1)).is_some());
}
