use std::time::Duration;
use yesko_core::platform::desktop_input::*;

#[derive(Default)]
struct Fake {
    seat: Option<Seat>,
    events: Vec<String>,
    fail_move: bool,
    fail_press: bool,
    fail_release: bool,
    moves: usize,
}
impl Backend for Fake {
    fn seat(&mut self) -> Result<Seat> {
        self.seat.clone().ok_or(Error::Backend("seat unavailable"))
    }
    fn validate_button(&self, button: &str) -> Result<()> {
        if ["left", "middle", "right"].contains(&button) {
            Ok(())
        } else {
            Err(Error::Invalid("unknown button"))
        }
    }
    fn move_named(&mut self, x: f64, y: f64) -> Result<()> {
        self.move_default(x, y)
    }
    fn move_default(&mut self, x: f64, y: f64) -> Result<()> {
        self.moves += 1;
        if self.fail_move && self.moves > 1 {
            return Err(Error::Backend("move failed"));
        }
        self.events.push(format!("move:{x},{y}"));
        Ok(())
    }
    fn button(&mut self, button: &str, pressed: bool) -> Result<()> {
        self.events.push(format!("{button}:{pressed}"));
        if (pressed && self.fail_press) || (!pressed && self.fail_release) {
            Err(Error::Backend("button failed"))
        } else {
            Ok(())
        }
    }
    fn type_named(&mut self, text: &str) -> Result<()> {
        self.events.push(format!("named:{text}"));
        Ok(())
    }
    fn type_default(&mut self, text: &str) -> Result<()> {
        self.events.push(format!("default:{text}"));
        Ok(())
    }
    fn delay(&mut self, _: Duration) {}
}
fn default_backend() -> Fake {
    Fake {
        seat: Some(Seat::Default),
        ..Fake::default()
    }
}
#[test]
fn combo_parity() {
    assert_eq!(
        parse_combo("ctrl+shift+t").unwrap(),
        (vec!["ctrl", "shift"], Some("t".into()))
    );
    assert_eq!(
        parse_combo("super+enter").unwrap(),
        (vec!["logo"], Some("Return".into()))
    );
    assert_eq!(
        parse_combo("Alt+f4").unwrap(),
        (vec!["alt"], Some("F4".into()))
    );
    assert_eq!(parse_combo("super").unwrap(), (vec!["logo"], None));
    assert_eq!(
        parse_combo("XF86AudioPlay").unwrap(),
        (vec![], Some("XF86AudioPlay".into()))
    );
    assert!(parse_combo("").is_err());
    assert!(parse_combo("banana+t").is_err());
}
#[test]
fn rounding_and_dry_run() {
    assert_eq!(
        normalize_point(Some(639.6), Some(4.5), false).unwrap(),
        Some((640., 4.))
    );
    assert_eq!(
        normalize_point(Some(639.6), Some(4.5), true).unwrap(),
        Some((639.6, 4.5))
    );
    assert_eq!(normalize_point(None, None, false).unwrap(), None);
    assert!(normalize_point(Some(1.), None, false).is_err());
    let input = Input::new(default_backend(), None, true);
    assert!(input.click(None, None, "left", false).is_err());
    assert!(input.type_text("test").is_err());
    assert!(input.into_backend().unwrap().events.is_empty());
}
#[test]
fn named_seat_fails_closed_and_default_text_fallback() {
    for seat in [None, Some(Seat::Default), Some(Seat::Named("other".into()))] {
        let input = Input::new(
            Fake {
                seat,
                ..Fake::default()
            },
            Some("agent".into()),
            false,
        );
        assert!(input.type_text("test").is_err());
        assert!(input.click(Some(1.), Some(2.), "left", false).is_err());
        assert!(input.into_backend().unwrap().events.is_empty());
    }
    let input = Input::new(Fake::default(), None, false);
    input.type_text("test").unwrap();
    assert_eq!(input.into_backend().unwrap().events, ["default:test"]);
}
#[test]
fn drag_release_on_failure_and_normal_path() {
    for (fail_move, fail_press) in [(false, false), (true, false), (false, true)] {
        let input = Input::new(
            Fake {
                fail_move,
                fail_press,
                ..default_backend()
            },
            None,
            false,
        );
        assert_eq!(
            input.drag((0., 0.), (10., 10.), "left").is_err(),
            fail_move || fail_press
        );
        let b = input.into_backend().unwrap();
        assert_eq!(b.events.last().unwrap(), "left:false");
        if !fail_move && !fail_press {
            assert_eq!(b.moves, 13);
        }
    }
}
#[test]
fn concurrent_drags_are_serialized() {
    let input = Input::new(default_backend(), None, false);
    std::thread::scope(|scope| {
        for _ in 0..4 {
            let i = &input;
            scope.spawn(move || i.drag((0., 0.), (5., 5.), "left").unwrap());
        }
    });
    let events = input.into_backend().unwrap().events;
    let buttons: Vec<_> = events
        .iter()
        .filter(|e| e.starts_with("left:"))
        .map(String::as_str)
        .collect();
    assert_eq!(buttons, ["left:true", "left:false"].repeat(4));
}
#[test]
fn failed_release_blocks_until_cleanup() {
    let input = Input::new(
        Fake {
            fail_release: true,
            ..default_backend()
        },
        None,
        false,
    );
    assert!(input.drag((0., 0.), (1., 1.), "left").is_err());
    assert!(input.type_text("blocked").is_err());
    assert!(input.release_held().is_err());
}
#[test]
fn keymap_levels_and_controls() {
    let mut map = Keymap::default();
    map.add_level("ampersand", 0, Some('&'));
    map.add_level("ampersand", 1, Some('1'));
    map.add_level("e", 2, Some('€'));
    assert_eq!(map.chord('1'), Some(("SHIFT", "ampersand")));
    assert_eq!(map.chord('€'), Some(("MOD5", "e")));
    assert_eq!(map.chord('\n'), Some(("", "Return")));
    assert_eq!(
        map.chord_for_key("ampersand", Some('&')),
        Some(("", "ampersand"))
    );
    assert_eq!(map.chord_for_key("KP_1", Some('1')), None);
}
#[derive(Default)]
struct Clip {
    calls: Vec<String>,
    response: Option<CommandOutput>,
}
impl ClipboardRunner for Clip {
    fn paste(&mut self, timeout: Duration) -> Result<CommandOutput> {
        assert_eq!(timeout, Duration::from_secs(5));
        self.calls.push("paste".into());
        self.response
            .take()
            .ok_or(Error::Backend("missing fixture"))
    }
    fn copy(&mut self, bytes: &[u8], timeout: Duration) -> Result<i32> {
        assert_eq!(timeout, Duration::from_secs(5));
        self.calls.push(String::from_utf8(bytes.to_vec()).unwrap());
        Ok(0)
    }
}
#[test]
fn clipboard_opt_in_dry_run_and_text_only() {
    let mut c = Clipboard::new(Clip::default(), false, false);
    assert!(c.read().is_err());
    assert!(c.write("a").is_err());
    assert!(c.into_runner().calls.is_empty());
    let mut c = Clipboard::new(Clip::default(), true, true);
    assert!(c.write("a").is_err());
    assert!(c.into_runner().calls.is_empty());
    for (code, stdout, stderr, expected) in [
        (0, vec![255], vec![], None),
        (1, vec![], b"Nothing is copied".to_vec(), Some("")),
        (0, b"hello\n".to_vec(), vec![], Some("hello\n")),
    ] {
        let mut c = Clipboard::new(
            Clip {
                response: Some(CommandOutput {
                    code,
                    stdout,
                    stderr,
                }),
                ..Clip::default()
            },
            true,
            false,
        );
        assert_eq!(c.read().ok().as_deref(), expected);
    }
    let mut c = Clipboard::new(Clip::default(), true, false);
    c.write("Unicode: €").unwrap();
    assert_eq!(c.into_runner().calls, ["Unicode: €"]);
}
