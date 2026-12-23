use super::*;
use std::{
    io::{Read, Write},
    os::unix::net::UnixStream,
    sync::atomic::AtomicBool,
    thread,
    time::{Duration, Instant},
};

static CANCEL: AtomicBool = AtomicBool::new(false);
const A: Point = Point {
    x: 20,
    y: 30,
    width: 1920,
    height: 1080,
};
const B: Point = Point {
    x: 300,
    y: 240,
    ..A
};

#[derive(Debug, PartialEq, Eq)]
enum Event {
    Move([u32; 4]),
    Button(u32, bool),
    Frame,
    Destroy,
    DestroyFenced,
}

fn word(bytes: &[u8], at: usize) -> u32 {
    u32::from_ne_bytes(bytes[at..at + 4].try_into().unwrap())
}

fn words(values: &[u32]) -> Vec<u8> {
    values.iter().flat_map(|v| v.to_ne_bytes()).collect()
}

fn string(s: &str) -> Vec<u8> {
    let n = s.len() + 1;
    let mut bytes = words(&[n as u32]);
    bytes.extend_from_slice(s.as_bytes());
    bytes.resize(4 + n.next_multiple_of(4), 0);
    bytes
}

fn send(s: &mut UnixStream, id: u32, opcode: u16, body: &[u8]) {
    let mut packet = words(&[id, ((8 + body.len() as u32) << 16) | u32::from(opcode)]);
    packet.extend_from_slice(body);
    s.write_all(&packet).unwrap();
}

fn global(s: &mut UnixStream, id: u32, global: u32, name: &str, version: u32) {
    let mut b = words(&[global]);
    b.extend(string(name));
    b.extend(words(&[version]));
    send(s, id, 0, &b);
}

#[derive(Clone, Copy, Default)]
struct Mode {
    extra_seat: bool,
    no_output: bool,
    remove_after_motion: bool,
}

fn server(mode: Mode) -> (UnixStream, thread::JoinHandle<Vec<Event>>) {
    let (client, mut s) = UnixStream::pair().unwrap();
    s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    s.set_write_timeout(Some(Duration::from_secs(3))).unwrap();
    let job = thread::spawn(move || {
        let mut events = Vec::new();
        let mut registry = 0;
        let mut manager = 0;
        let mut output = 0;
        let mut seat = 0;
        let mut pointer = 0;
        let mut removed = false;
        let mut destroyed = false;
        let mut next_object_id = 2;
        let mut expect_new_id = |id| {
            assert_eq!(id, next_object_id, "Wayland new_id gaps are invalid");
            next_object_id += 1;
        };
        loop {
            let mut h = [0; 8];
            if let Err(e) = s.read_exact(&mut h) {
                assert!(
                    matches!(
                        e.kind(),
                        std::io::ErrorKind::UnexpectedEof | std::io::ErrorKind::ConnectionReset
                    ),
                    "{e}"
                );
                break;
            }
            let id = word(&h, 0);
            let tag = word(&h, 4);
            let opcode = tag as u16;
            let mut bytes = vec![0; (tag >> 16) as usize - 8];
            s.read_exact(&mut bytes).unwrap();
            match (id, opcode) {
                (1, 1) => {
                    registry = word(&bytes, 0);
                    expect_new_id(registry);
                    global(&mut s, registry, 12, "wl_output", 4);
                    global(&mut s, registry, 23, "wl_output", 4);
                    global(&mut s, registry, 34, "wl_seat", 9);
                    if mode.extra_seat {
                        global(&mut s, registry, 45, "wl_seat", 9);
                    }
                    global(&mut s, registry, 56, "zwlr_virtual_pointer_manager_v1", 2);
                }
                (1, 0) => {
                    let cb = word(&bytes, 0);
                    expect_new_id(cb);
                    if destroyed {
                        events.push(Event::DestroyFenced);
                    }
                    // Write callback and delete_id together to avoid a fixture
                    // race when the client closes immediately after the fence.
                    let mut response = words(&[cb, 12 << 16, 123]);
                    response.extend(words(&[1, (12 << 16) | 1, cb]));
                    s.write_all(&response).unwrap();
                }
                (r, 0) if r == registry => {
                    let global_id = word(&bytes, 0);
                    let len = word(&bytes, 4) as usize;
                    let off = 8 + len.next_multiple_of(4);
                    let version = word(&bytes, off);
                    let object = word(&bytes, off + 4);
                    expect_new_id(object);
                    match global_id {
                        12 => {
                            assert_eq!(version, 4);
                            send(
                                &mut s,
                                object,
                                4,
                                &string(if mode.no_output { "OTHER" } else { "eDP-1" }),
                            );
                            send(&mut s, object, 2, &[]);
                            output = object;
                        }
                        23 => {
                            send(&mut s, object, 4, &string("HDMI-A-1"));
                            send(&mut s, object, 2, &[]);
                        }
                        34 => {
                            seat = object;
                            send(&mut s, object, 0, &words(&[3]));
                            if version >= 2 {
                                send(&mut s, object, 1, &string("seat0"));
                            }
                        }
                        56 => {
                            assert_eq!(version, 2);
                            manager = object;
                        }
                        _ => panic!("unexpected bind"),
                    }
                }
                (m, 2) if m == manager => {
                    assert_ne!(seat, 0);
                    assert_ne!(output, 0);
                    assert_eq!(word(&bytes, 0), seat);
                    assert_eq!(word(&bytes, 4), output);
                    pointer = word(&bytes, 8);
                    expect_new_id(pointer);
                }
                (p, 1) if p == pointer => {
                    events.push(Event::Move([
                        word(&bytes, 4),
                        word(&bytes, 8),
                        word(&bytes, 12),
                        word(&bytes, 16),
                    ]));
                    if mode.remove_after_motion && !removed {
                        send(&mut s, registry, 1, &words(&[12]));
                        removed = true;
                    }
                }
                (p, 2) if p == pointer => {
                    events.push(Event::Button(word(&bytes, 4), word(&bytes, 8) == 1))
                }
                (p, 4) if p == pointer => events.push(Event::Frame),
                (p, 8) if p == pointer => {
                    events.push(Event::Destroy);
                    destroyed = true;
                }
                (m, 1) if m == manager => {}
                _ => panic!("unexpected request: {id}/{opcode}"),
            }
        }
        events
    });
    (client, job)
}

fn attach(stream: UnixStream, cancel: &AtomicBool) -> Result<Pointer<'_>, PointerError> {
    Pointer::from_verified_stream(
        stream,
        "eDP-1",
        Instant::now() + Duration::from_secs(2),
        cancel,
    )
}

#[test]
fn click_binds_named_output_then_presses_only_after_verified_motion() {
    let (s, j) = server(Mode::default());
    let mut pointer = attach(s, &CANCEL).unwrap();
    let mut phases = Vec::new();
    pointer
        .click(A, Button::Left, |phase, at| {
            assert_eq!(at, A);
            phases.push(phase);
            Ok(())
        })
        .unwrap();
    drop(pointer);
    assert_eq!(
        phases,
        [
            GuardPhase::BeforeMove,
            GuardPhase::AtPoint,
            GuardPhase::AfterRelease
        ]
    );
    let events = j.join().unwrap();
    assert!(matches!(
        events.as_slice(),
        [
            Event::Move(_),
            Event::Frame,
            Event::Button(272, true),
            Event::Frame,
            Event::Button(272, false),
            Event::Frame,
            Event::Destroy,
            Event::DestroyFenced,
        ]
    ));
}

#[test]
fn missing_named_output_and_multiple_seats_refuse_before_pointer_mutation() {
    for mode in [
        Mode {
            no_output: true,
            ..Mode::default()
        },
        Mode {
            extra_seat: true,
            ..Mode::default()
        },
    ] {
        let (s, j) = server(mode);
        assert!(attach(s, &CANCEL).is_err());
        assert!(j.join().unwrap().is_empty());
    }
}

#[test]
fn output_removal_before_press_is_not_replayed_or_clicked() {
    let (s, j) = server(Mode {
        remove_after_motion: true,
        ..Mode::default()
    });
    let mut pointer = attach(s, &CANCEL).unwrap();
    assert_eq!(
        pointer.click(A, Button::Left, |_, _| Ok(())),
        Err(PointerError::OutputUnavailable)
    );
    drop(pointer);
    let events = j.join().unwrap();
    assert_eq!(
        events
            .iter()
            .filter(|e| matches!(e, Event::Move(_)))
            .count(),
        1
    );
    assert!(!events.iter().any(|e| matches!(e, Event::Button(_, _))));
}

#[test]
fn stale_cursor_rejects_click_after_moving_but_before_press() {
    let (s, j) = server(Mode::default());
    let mut pointer = attach(s, &CANCEL).unwrap();
    assert_eq!(
        pointer.click(A, Button::Right, |phase, _| {
            if phase == GuardPhase::AtPoint {
                Err(PointerError::TargetChanged)
            } else {
                Ok(())
            }
        }),
        Err(PointerError::TargetChanged)
    );
    drop(pointer);
    assert!(!j
        .join()
        .unwrap()
        .iter()
        .any(|e| matches!(e, Event::Button(_, _))));
}

#[test]
fn drag_has_one_hold_and_multiple_fenced_steps_and_release() {
    let (s, j) = server(Mode::default());
    let mut pointer = attach(s, &CANCEL).unwrap();
    pointer.drag(A, B, Button::Middle, |_, _| Ok(())).unwrap();
    drop(pointer);
    let events = j.join().unwrap();
    let buttons: Vec<_> = events
        .iter()
        .filter(|e| matches!(e, Event::Button(_, _)))
        .collect();
    assert_eq!(
        buttons,
        [&Event::Button(274, true), &Event::Button(274, false)]
    );
    let moves: Vec<_> = events
        .iter()
        .filter_map(|e| match e {
            Event::Move(p) => Some(*p),
            _ => None,
        })
        .collect();
    assert!(moves.len() >= 3 && moves.len() <= 17);
    assert_eq!(moves[0][0] / 2, A.x);
    assert_eq!(moves.last().unwrap()[0] / 2, B.x);
}

#[test]
fn cancel_during_drag_releases_even_though_guard_cannot_continue() {
    let (s, j) = server(Mode::default());
    let cancel = AtomicBool::new(false);
    let mut pointer = attach(s, &cancel).unwrap();
    assert_eq!(
        pointer.drag(A, B, Button::Left, |phase, p| {
            if phase == GuardPhase::AtPoint && p != A {
                cancel.store(true, std::sync::atomic::Ordering::Release);
            }
            Ok(())
        }),
        Err(PointerError::Uncertain)
    );
    drop(pointer);
    let events = j.join().unwrap();
    let buttons: Vec<_> = events
        .iter()
        .filter(|e| matches!(e, Event::Button(_, _)))
        .collect();
    assert_eq!(
        buttons,
        [&Event::Button(272, true), &Event::Button(272, false)]
    );
}

#[test]
fn invalid_and_cancelled_inputs_never_move_or_press() {
    for mode in 0..3 {
        let (s, j) = server(Mode::default());
        let cancel = AtomicBool::new(false);
        let mut pointer = attach(s, &cancel).unwrap();
        match mode {
            0 => assert_eq!(
                pointer.click(Point { x: 1920, ..A }, Button::Left, |_, _| Ok(())),
                Err(PointerError::InvalidPoint)
            ),
            1 => assert_eq!(
                pointer.drag(A, Point { width: 1800, ..B }, Button::Left, |_, _| Ok(())),
                Err(PointerError::InvalidPoint)
            ),
            _ => {
                cancel.store(true, std::sync::atomic::Ordering::Release);
                assert_eq!(
                    pointer.click(A, Button::Left, |_, _| Ok(())),
                    Err(PointerError::Cancelled)
                );
            }
        }
        drop(pointer);
        assert!(!j
            .join()
            .unwrap()
            .iter()
            .any(|e| matches!(e, Event::Move(_) | Event::Button(_, _))));
    }
}

#[test]
fn same_owner_different_peer_is_not_the_selected_compositor() {
    let (a, _b) = UnixStream::pair().unwrap();
    let pid = std::process::id();
    assert_eq!(verify_compositor_pid(&a, pid), Ok(()));
    assert_eq!(
        verify_compositor_pid(&a, pid.wrapping_add(1)),
        Err(PointerError::UntrustedCompositor)
    );
}

#[test]
fn silent_server_fails_with_bounded_timeout() {
    let (a, _b) = UnixStream::pair().unwrap();
    let now = Instant::now();
    assert!(matches!(
        Pointer::from_verified_stream(a, "eDP-1", now + Duration::from_millis(30), &CANCEL),
        Err(PointerError::Timeout)
    ));
    assert!(now.elapsed() < Duration::from_millis(300));
}

#[test]
fn a_consumed_action_is_not_replayed_even_after_application_state_changed() {
    let (s, j) = server(Mode::default());
    let mut pointer = attach(s, &CANCEL).unwrap();
    assert_eq!(
        pointer.click(A, Button::Right, |phase, _| {
            if phase == GuardPhase::AfterRelease {
                Err(PointerError::TargetChanged)
            } else {
                Ok(())
            }
        }),
        Err(PointerError::Uncertain)
    );
    assert_eq!(
        pointer.click(A, Button::Right, |_, _| Ok(())),
        Err(PointerError::AlreadyUsed)
    );
    drop(pointer);
    let events = j.join().unwrap();
    let buttons: Vec<_> = events
        .iter()
        .filter(|e| matches!(e, Event::Button(_, _)))
        .collect();
    assert_eq!(
        buttons,
        [&Event::Button(273, true), &Event::Button(273, false)]
    );
}

#[test]
fn fence_cancelled_before_send_does_not_skip_a_new_object_id() {
    let (client, _server) = UnixStream::pair().unwrap();
    let flag = AtomicBool::new(true);
    let mut wire = Wire::new(client);
    let before = wire.next_id;
    assert_eq!(
        wire.fence(
            Control {
                deadline: Instant::now() + Duration::from_secs(1),
                cancel: Some(&flag),
            },
            |_| Ok(())
        ),
        Err(PointerError::Cancelled)
    );
    assert_eq!(
        wire.next_id, before,
        "unsent callback ID must remain available for cleanup"
    );
}
