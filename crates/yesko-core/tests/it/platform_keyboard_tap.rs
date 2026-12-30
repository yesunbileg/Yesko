//! Exact keyboard transaction fixtures. No live compositor, keyboard, window,
//! user files, environment variables, or IPC are accessed.
#[path = "../../src/platform/desktop_input/keyboard_tap.rs"]
mod keyboard_tap;

use keyboard_tap::{Error, NavigationKey, OwnerTap, Proof, TapLane, Transport, TransportError};
use std::{
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    time::Instant,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Event {
    Down(NavigationKey),
    Up(NavigationKey),
    DeviceClosed,
}

struct Compositor {
    proof: Proof,
    own_held: Option<NavigationKey>,
    // Another input device is deliberately left untouched by every cleanup.
    unrelated_held: NavigationKey,
    trace: Vec<Event>,
    cancel_after_down: bool,
    stop_after_down: bool,
    shift_focus_after_proof: bool,
    lose_down_ack: bool,
    lose_release: bool,
    lose_close: bool,
}

struct Fake {
    compositor: Arc<Mutex<Compositor>>,
    cancelled: Arc<AtomicBool>,
    stopped: Arc<AtomicBool>,
}

impl Transport for Fake {
    fn prepare(&mut self, deadline: Instant) -> Result<Proof, TransportError> {
        assert!(Instant::now() < deadline);
        let mut c = self.compositor.lock().unwrap();
        let proof = c.proof.clone();
        if c.shift_focus_after_proof {
            c.proof.foreground_serial += 1;
        }
        Ok(proof)
    }

    fn press(
        &mut self,
        key: NavigationKey,
        focus: u64,
        deadline: Instant,
    ) -> Result<(), TransportError> {
        assert!(Instant::now() < deadline);
        let mut c = self.compositor.lock().unwrap();
        if focus != c.proof.foreground_serial || c.own_held.is_some() {
            return Err(TransportError);
        }
        c.own_held = Some(key);
        c.trace.push(Event::Down(key));
        if c.cancel_after_down {
            self.cancelled.store(true, Ordering::Release);
        }
        if c.stop_after_down {
            self.stopped.store(true, Ordering::Release);
        }
        if c.lose_down_ack {
            Err(TransportError)
        } else {
            Ok(())
        }
    }

    fn release(&mut self, key: NavigationKey, deadline: Instant) -> Result<(), TransportError> {
        assert!(Instant::now() < deadline);
        let mut c = self.compositor.lock().unwrap();
        if c.lose_release {
            return Err(TransportError);
        }
        if let Some(held) = c.own_held.take() {
            assert_eq!(held, key);
            c.trace.push(Event::Up(key));
        }
        Ok(())
    }

    fn close_own_device(&mut self, deadline: Instant) -> Result<(), TransportError> {
        assert!(Instant::now() < deadline);
        let mut c = self.compositor.lock().unwrap();
        if c.lose_close {
            return Err(TransportError);
        }
        c.own_held.take();
        c.trace.push(Event::DeviceClosed);
        Ok(())
    }
}

struct Fixture {
    lane: TapLane<Fake>,
    compositor: Arc<Mutex<Compositor>>,
    cancelled: Arc<AtomicBool>,
    stopped: Arc<AtomicBool>,
}

impl Fixture {
    fn new(enabled: bool) -> Self {
        let compositor = Arc::new(Mutex::new(Compositor {
            proof: Proof {
                peer_uid: 1001,
                seat: "owner-seat".into(),
                single_exact_seat: true,
                seat_and_focus_enforced: true,
                isolated_device_cleanup: true,
                foreground_serial: 77,
            },
            own_held: None,
            unrelated_held: NavigationKey::Left,
            trace: Vec::new(),
            cancel_after_down: false,
            stop_after_down: false,
            shift_focus_after_proof: false,
            lose_down_ack: false,
            lose_release: false,
            lose_close: false,
        }));
        let cancelled = Arc::new(AtomicBool::new(false));
        let stopped = Arc::new(AtomicBool::new(false));
        let backend = Fake {
            compositor: Arc::clone(&compositor),
            cancelled: Arc::clone(&cancelled),
            stopped: Arc::clone(&stopped),
        };
        Self {
            lane: TapLane::new(enabled, 1001, "owner-seat", backend).unwrap(),
            compositor,
            cancelled,
            stopped,
        }
    }

    fn tap(&self, foreground_serial: u64) -> Result<(), Error> {
        self.lane.tap(
            OwnerTap {
                key: NavigationKey::Right,
                foreground_serial,
            },
            &self.cancelled,
            &self.stopped,
        )
    }

    fn assert_scoped_released(&self, trace: &[Event]) {
        let c = self.compositor.lock().unwrap();
        assert_eq!(c.trace, trace);
        assert_eq!(c.own_held, None);
        assert_eq!(c.unrelated_held, NavigationKey::Left);
    }
}

#[test]
fn only_individual_navigation_keys_are_admitted() {
    for (name, key) in [
        ("up", NavigationKey::Up),
        ("down", NavigationKey::Down),
        ("left", NavigationKey::Left),
        ("right", NavigationKey::Right),
        ("home", NavigationKey::Home),
        ("end", NavigationKey::End),
        ("page-up", NavigationKey::PageUp),
        ("page-down", NavigationKey::PageDown),
        ("tab", NavigationKey::Tab),
        ("escape", NavigationKey::Escape),
    ] {
        assert_eq!(NavigationKey::try_from(name), Ok(key));
    }
    for denied in [
        "",
        "enter",
        "a",
        "секрет",
        "ctrl+v",
        "shift+tab",
        "F4",
        "28",
        "tab\nright",
    ] {
        assert_eq!(NavigationKey::try_from(denied), Err(Error::InvalidKey));
    }
}

#[test]
fn opt_in_owner_seat_foreground_and_cleanup_proofs_are_required() {
    let disabled = Fixture::new(false);
    assert_eq!(disabled.tap(77), Err(Error::Disabled));
    disabled.assert_scoped_released(&[]);
    let f = Fixture::new(true);
    assert_eq!(f.tap(78), Err(Error::ForegroundChanged));
    let invalid_proofs: [fn(&mut Proof); 5] = [
        |p: &mut Proof| p.peer_uid = 1002,
        |p: &mut Proof| p.seat = "another-seat".into(),
        |p: &mut Proof| p.single_exact_seat = false,
        |p: &mut Proof| p.seat_and_focus_enforced = false,
        |p: &mut Proof| p.isolated_device_cleanup = false,
    ];
    for invalid in invalid_proofs {
        let f = Fixture::new(true);
        invalid(&mut f.compositor.lock().unwrap().proof);
        assert_eq!(f.tap(77), Err(Error::UnverifiedCompositor));
        f.assert_scoped_released(&[]);
    }
}

#[test]
fn focus_changed_after_proof_never_causes_hidden_retargeting() {
    let f = Fixture::new(true);
    f.compositor.lock().unwrap().shift_focus_after_proof = true;
    assert_eq!(f.tap(77), Err(Error::DeliveryUncertain));
    f.assert_scoped_released(&[]);
    assert_eq!(f.compositor.lock().unwrap().proof.foreground_serial, 78);
}

#[test]
fn normal_tap_is_a_balanced_pair_and_does_not_touch_another_device() {
    let f = Fixture::new(true);
    assert_eq!(f.tap(77), Ok(()));
    f.assert_scoped_released(&[
        Event::Down(NavigationKey::Right),
        Event::Up(NavigationKey::Right),
    ]);
}

#[test]
fn cancel_before_press_is_inert_but_cancel_or_stop_during_press_still_releases() {
    let f = Fixture::new(true);
    f.cancelled.store(true, Ordering::Release);
    assert_eq!(f.tap(77), Err(Error::Cancelled));
    f.assert_scoped_released(&[]);
    for stopped in [false, true] {
        let f = Fixture::new(true);
        {
            let mut c = f.compositor.lock().unwrap();
            c.stop_after_down = stopped;
            c.cancel_after_down = !stopped;
        }
        assert_eq!(f.tap(77), Err(Error::CancelledAfterPress));
        f.assert_scoped_released(&[
            Event::Down(NavigationKey::Right),
            Event::Up(NavigationKey::Right),
        ]);
    }
}

#[test]
fn uncertain_press_is_not_replayed_and_release_still_runs() {
    let f = Fixture::new(true);
    f.compositor.lock().unwrap().lose_down_ack = true;
    assert_eq!(f.tap(77), Err(Error::DeliveryUncertain));
    f.assert_scoped_released(&[
        Event::Down(NavigationKey::Right),
        Event::Up(NavigationKey::Right),
    ]);
}

#[test]
fn failing_release_closes_only_this_device_and_failing_both_poison_the_lane() {
    let f = Fixture::new(true);
    f.compositor.lock().unwrap().lose_release = true;
    assert_eq!(f.tap(77), Err(Error::DeliveryUncertain));
    f.assert_scoped_released(&[Event::Down(NavigationKey::Right), Event::DeviceClosed]);

    let f = Fixture::new(true);
    {
        let mut c = f.compositor.lock().unwrap();
        c.lose_release = true;
        c.lose_close = true;
    }
    assert_eq!(f.tap(77), Err(Error::CleanupUnconfirmed));
    assert_eq!(f.tap(77), Err(Error::CleanupUnconfirmed));
    assert_eq!(
        f.compositor.lock().unwrap().trace,
        [Event::Down(NavigationKey::Right)]
    );
}
