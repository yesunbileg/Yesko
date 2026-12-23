use super::*;
use std::{
    io::{Read, Write},
    os::unix::net::UnixStream,
    thread,
};

#[test]
fn text_is_bounded_and_cannot_turn_into_a_control_key() {
    for text in ["", "a\n", "a\u{1b}", "a\u{85}", "a\0"] {
        assert!(matches!(KeyboardAction::text(text), Err(Error::Invalid)));
    }
    assert!(KeyboardAction::text(&"x".repeat(512)).is_ok());
    assert!(KeyboardAction::text(&"🙂".repeat(256)).is_ok());
    assert!(matches!(
        KeyboardAction::text(&"🙂".repeat(257)),
        Err(Error::Invalid)
    ));
    assert!(KeyboardAction::text("Сайн байна!").is_ok());
}

#[test]
fn only_one_typed_chord_and_no_common_system_shortcuts() {
    let action = KeyboardAction::chord("Ctrl+Shift+a").unwrap();
    assert!(matches!(
        action.0,
        Kind::Chord {
            key: 30,
            modifiers: 5
        }
    ));
    assert!(matches!(
        KeyboardAction::chord("Page_Down").unwrap().0,
        Kind::Chord {
            key: 109,
            modifiers: 0
        }
    ));
    for chord in [
        "",
        "Super+q",
        "Alt+Tab",
        "Alt+F4",
        "Ctrl+Alt+F1",
        "Ctrl+Alt+Delete",
        "Ctrl++a",
        "Ctrl+Ctrl+a",
        "a+b",
        "Ctrl+Shift",
        "Ctrl+-e",
        "ctrl+sleep",
        "Ctrl+e\n",
    ] {
        assert!(
            matches!(KeyboardAction::chord(chord), Err(Error::Invalid)),
            "{chord}"
        );
    }
}

#[test]
fn generated_text_keymap_uses_no_control_keycodes() {
    let batch = TextBatch::new("AаӨ🙂z-").unwrap();
    assert_eq!(batch.codes.len(), 6);
    assert!(batch
        .codes
        .iter()
        .all(|code| PRINTABLE_CODES.contains(code)));
    assert!(batch.keymap.contains("U0410") || batch.keymap.contains("U0430"));
    assert!(batch.keymap.contains("U04E8"));
    assert!(batch.keymap.contains("U1F642"));
    assert!(!batch.keymap.contains('🙂'));
    assert_eq!(batch.keymap.as_bytes().last(), Some(&0));
}

fn fixture(mut server: UnixStream, seats: &[u32], mut on_message: impl FnMut(u32, u16, &[u8])) {
    let mut announced = false;
    // libwayland-server rejects client new IDs that skip an unallocated
    // lower object ID. Mirror that rule in every protocol unit fixture;
    // never recycle a callback ID (even after its delete_id event).
    let mut next_new_id = 2;
    let mut allocate = |id| {
        assert_eq!(id, next_new_id, "Wayland new_id must allocate sequentially");
        next_new_id += 1;
    };
    loop {
        let mut header = [0u8; 8];
        if server.read_exact(&mut header).is_err() {
            break;
        }
        let object = word(&header, 0).unwrap();
        let op_len = word(&header, 4).unwrap();
        let op = op_len as u16;
        let mut body = vec![0; (op_len >> 16) as usize - 8];
        server.read_exact(&mut body).unwrap();
        if object == DISPLAY && op == 1 {
            let registry = word(&body, 0).unwrap();
            allocate(registry);
            assert_eq!(registry, REGISTRY);
            for ((name, interface), version) in seats
                .iter()
                .map(|id| ((*id, SEAT_NAME), 9u32))
                .chain([((99, MANAGER_NAME), 1)])
            {
                let mut payload = name.to_ne_bytes().to_vec();
                string_arg(&mut payload, interface);
                payload.extend(version.to_ne_bytes());
                let mut packet = Vec::new();
                message(&mut packet, REGISTRY, 0, &payload);
                if server.write_all(&packet).is_err() {
                    return;
                }
            }
            announced = true;
        } else if object == DISPLAY && op == 0 {
            assert!(announced);
            let callback = word(&body, 0).unwrap();
            allocate(callback);
            let mut packet = Vec::new();
            message(&mut packet, callback, 0, &0u32.to_ne_bytes());
            // A real compositor deletes every one-shot callback after done.
            message(&mut packet, DISPLAY, 1, &callback.to_ne_bytes());
            if server.write_all(&packet).is_err() {
                break;
            }
        } else {
            if (object == REGISTRY && op == 0) || (object == MANAGER && op == 0) {
                allocate(word(&body, body.len() - 4).unwrap());
            }
            on_message(object, op, &body);
        }
    }
}

#[test]
fn chord_sends_key_down_up_and_mod_reset_then_destroys_device() {
    let (client, server) = UnixStream::pair().unwrap();
    let peer = thread::spawn(move || {
        let mut captured = Vec::new();
        fixture(server, &[6], |object, opcode, body| {
            if object == KEYBOARD {
                captured.push((opcode, body.to_vec()));
            }
        });
        captured
    });
    let action = KeyboardAction::chord("Ctrl+Shift+a").unwrap();
    send_connected(client, &action, &AtomicBool::new(false), |_| true).unwrap();
    let captured = peer.join().unwrap();
    assert_eq!(
        captured.iter().map(|(op, _)| *op).collect::<Vec<_>>(),
        [0, 2, 1, 1, 2, 3]
    );
    assert_eq!(word(&captured[1].1, 0), Some(5));
    assert_eq!(word(&captured[2].1, 4), Some(30));
    assert_eq!(word(&captured[2].1, 8), Some(1));
    assert_eq!(word(&captured[3].1, 8), Some(0));
    assert_eq!(word(&captured[4].1, 0), Some(0));
}

#[test]
fn ambiguous_seat_or_refused_guard_deliver_no_keys() {
    for seats in [&[5, 6][..], &[5][..]] {
        let (client, server) = UnixStream::pair().unwrap();
        let peer = thread::spawn(move || {
            fixture(server, seats, |object, op, _| {
                assert!(object != KEYBOARD || !matches!(op, 1 | 2));
            })
        });
        let action = KeyboardAction::text("Z").unwrap();
        assert!(matches!(
            send_connected(client, &action, &AtomicBool::new(false), |_| false),
            Err(Error::Unverified | Error::Refused)
        ));
        peer.join().unwrap();
    }
}

#[test]
fn fatal_wire_error_closes_connection_without_followup_requests() {
    let (client, mut server) = UnixStream::pair().unwrap();
    let server_thread = thread::spawn(move || {
        let mut request = [0u8; 12];
        server.read_exact(&mut request).unwrap();
        assert_eq!(word(&request, 0), Some(DISPLAY));
        let mut response = Vec::new();
        // Any wl_display.error invalidates the connection. Fake peer
        // deliberately remains open and detects follow-on writes.
        message(&mut response, DISPLAY, 0, &[0; 12]);
        server.write_all(&response).unwrap();
        let mut later = Vec::new();
        server.read_to_end(&mut later).unwrap();
        later
    });
    // Directly exercise the wire after registry handshake.
    let mut wire = Wire {
        stream: client,
        next: 7,
        seat: Some(1),
        manager: Some(2),
        discovering: false,
        broken: false,
    };
    assert!(wire
        .sync(Vec::new(), Instant::now() + Duration::from_millis(500))
        .is_err());
    assert!(wire.destroy().is_err());
    drop(wire);
    let appended = server_thread.join().unwrap();
    assert!(
        appended.is_empty(),
        "request appended after fatal wire error"
    );
}

#[test]
fn partial_write_timeout_does_not_append_destroy_to_truncated_packet() {
    use std::sync::mpsc::channel;
    let (client, mut server) = UnixStream::pair().unwrap();
    let sndbuf: libc::c_int = 1024;
    // SAFETY: the live socket and valid scalar option buffer belong to test.
    assert_eq!(
        unsafe {
            libc::setsockopt(
                client.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_SNDBUF,
                (&sndbuf as *const libc::c_int).cast(),
                size_of::<libc::c_int>() as libc::socklen_t,
            )
        },
        0
    );
    let (drain_tx, drain_rx) = channel();
    let (ready_tx, ready_rx) = channel();
    let (count_tx, count_rx) = channel();
    let server_thread = thread::spawn(move || {
        // Keep receive buffer full until the client actually times out.
        drain_rx.recv().unwrap();
        server.set_nonblocking(true).unwrap();
        let mut prefix: Vec<u8> = Vec::new();
        let mut buf = [0; 4096];
        loop {
            match server.read(&mut buf) {
                Ok(0) => panic!("client closed before prefix was captured"),
                Ok(n) => prefix.extend(&buf[..n]),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) => panic!("{e:?}"),
            }
        }
        assert!(prefix.iter().all(|&b| b == 0xAB));
        count_tx.send(prefix.len()).unwrap();
        server.set_nonblocking(false).unwrap();
        ready_tx.send(()).unwrap();
        let mut later = Vec::new();
        server.read_to_end(&mut later).unwrap();
        later
    });
    let mut wire = Wire {
        stream: client,
        next: 7,
        seat: Some(1),
        manager: Some(2),
        discovering: false,
        broken: false,
    };
    // Deliberately exceed the queue capacity, forcing incomplete write.
    let total = 1024 * 1024;
    assert!(wire
        .sync(
            vec![0xAB; total],
            Instant::now() + Duration::from_millis(30)
        )
        .is_err());
    drain_tx.send(()).unwrap();
    let count = count_rx.recv().unwrap();
    assert!(
        count > 0 && count < total,
        "fault fixture did not force a partial write"
    );
    ready_rx.recv().unwrap();
    assert!(wire.destroy().is_err());
    drop(wire);
    let appended = server_thread.join().unwrap();
    assert!(
        appended.is_empty(),
        "destroy was appended after a truncated frame"
    );
}
