use std::collections::VecDeque;
use std::sync::atomic::AtomicBool;
use yesko_core::platform::screenshot::*;

fn rect(x: i32, y: i32, w: u32, h: u32) -> Rect {
    Rect::new(x, y, w, h).unwrap()
}
fn png(w: u32, h: u32, bytes: usize) -> Vec<u8> {
    let mut out = b"\x89PNG\r\n\x1a\n\0\0\0\x0dIHDR".to_vec();
    out.extend(w.to_be_bytes());
    out.extend(h.to_be_bytes());
    out.resize(bytes.max(24), 0);
    out
}
fn jpeg(w: u16, h: u16, bytes: usize) -> Vec<u8> {
    let mut out = vec![0xff, 0xd8, 0xff, 0xc0, 0, 11, 8];
    out.extend(h.to_be_bytes());
    out.extend(w.to_be_bytes());
    out.extend([1, 1, 0x11, 0]);
    out.resize(bytes.max(out.len()), 0);
    out
}
#[derive(Default)]
struct Fake {
    frames: VecDeque<Result<Vec<u8>, Error>>,
    calls: Vec<Vec<String>>,
}
impl Backend for Fake {
    fn grab(&mut self, args: &[String], _: usize, _: &AtomicBool) -> Result<Vec<u8>, Error> {
        self.calls.push(args.to_vec());
        self.frames.pop_front().expect("unexpected capture")
    }
}
fn fake(frames: Vec<Result<Vec<u8>, Error>>) -> Fake {
    Fake {
        frames: frames.into(),
        ..Fake::default()
    }
}
fn scale_arg(args: &[String]) -> Option<f64> {
    args.windows(2)
        .find(|p| p[0] == "-s")
        .map(|p| p[1].parse().unwrap())
}
fn unlocked_window(visible: bool) -> Window {
    Window {
        geometry: rect(10, 20, 1000, 600),
        stable_id: Some("1800002a".into()),
        own_scale: 2.0,
        screen_scale: 2.0,
        visible,
        popup_over: false,
        lock: LockState::Unlocked,
    }
}
#[test]
fn region_parsing_and_zoom() {
    assert_eq!(parse_region("-5, -7, 8x9").unwrap(), rect(-5, -7, 8, 9));
    assert_eq!(
        parse_region("10,20 300x400").unwrap(),
        rect(10, 20, 300, 400)
    );
    for bad in [
        "",
        "10,20",
        "10,20,0x50",
        "10;20;3x4",
        "10,20 3 4x5",
        "10,20,,3x4",
    ] {
        assert!(parse_region(bad).is_err(), "{bad}");
    }
    assert_eq!(
        clamp_box(0.0, 0.0, 480, 360, rect(-10, -10, 100, 100)).unwrap(),
        rect(-10, -10, 100, 100)
    );
}
#[test]
fn mixed_dpi_uses_max_intersecting_logical_scale() {
    let monitors = [
        (rect(0, 0, 1920, 1080), 1.0),
        (rect(1920, 0, 1920, 1080), 2.0),
    ];
    assert_eq!(
        scale_for_rect(rect(1800, 100, 300, 100), &monitors).unwrap(),
        2.0
    );
    assert_eq!(
        scale_for_rect(rect(100, 100, 300, 100), &monitors).unwrap(),
        1.0
    );
    assert_eq!(
        scale_for_rect(rect(-100, -100, 20, 20), &monitors).unwrap(),
        1.0
    );
}
#[test]
fn header_bounds_and_format() {
    assert_eq!(
        image_size(&png(320, 240, 24)).unwrap(),
        (Format::Png, 320, 240)
    );
    assert_eq!(
        image_size(&jpeg(320, 240, 15)).unwrap(),
        (Format::Jpeg, 320, 240)
    );
    for bad in [
        b"\x89PNG\r\n\x1a\n".to_vec(),
        png(0, 2, 24),
        png(u32::MAX, u32::MAX, 24),
        vec![0xff, 0xd8, 0xff, 0xc0, 0, 40, 8, 0, 2, 0, 2],
    ] {
        assert!(image_size(&bad).is_err());
    }
}
#[test]
fn screenshot_requires_explicit_bounded_target_and_exact_region() {
    let cancel = AtomicBool::new(false);
    let mut b = fake(vec![Ok(png(99, 100, 24))]);
    assert!(capture_screenshot(&mut b, &ScreenshotTarget::Output("-all".into()), &cancel).is_err());
    assert!(capture_screenshot(
        &mut b,
        &ScreenshotTarget::Region(rect(0, 0, 8192, 8192)),
        &cancel
    )
    .is_err());
    assert!(b.calls.is_empty());
    assert_eq!(
        capture_screenshot(
            &mut b,
            &ScreenshotTarget::Region(rect(-5, 0, 100, 100)),
            &cancel
        ),
        Err(Error::GeometryMismatch)
    );
    assert_eq!(
        b.calls[0],
        ["-t", "png", "-s", "1", "-l", "1", "-g", "-5,0 100x100", "-"].map(String::from)
    );
}
#[test]
fn region_scale_absolute_and_window_scale_relative() {
    let cancel = AtomicBool::new(false);
    let opts = Options {
        max_edge: Some(1568),
        ..Options::default()
    };
    let mut b = fake(vec![Ok(jpeg(1568, 941, 15)), Ok(jpeg(1568, 941, 15))]);
    let window = capture_omni(
        &mut b,
        &Target::Window(unlocked_window(false)),
        opts,
        &cancel,
    )
    .unwrap();
    let region = capture_omni(
        &mut b,
        &Target::Region {
            geometry: rect(10, 20, 1000, 600),
            base_scale: 2.0,
        },
        opts,
        &cancel,
    )
    .unwrap();
    assert!((scale_arg(&b.calls[0]).unwrap() - 0.784).abs() < 1e-9);
    assert!((scale_arg(&b.calls[1]).unwrap() - 1.568).abs() < 1e-9);
    assert_eq!(window.scale, 1.568);
    let (x, y) = window.global_point(156.8, 156.8);
    assert!((x - 110.0).abs() < 1e-9 && (y - 120.0).abs() < 1e-9);
    assert_eq!(region.scale, window.scale);
    assert!(!window.visible);
}
#[test]
fn budget_degrades_quality_before_resolution() {
    let cancel = AtomicBool::new(false);
    let opts = Options {
        max_bytes: 100,
        lossless: true,
        ..Options::default()
    };
    let mut b = fake(vec![
        Ok(png(100, 100, 101)),
        Ok(jpeg(100, 100, 101)),
        Ok(jpeg(100, 100, 90)),
    ]);
    let target = Target::Region {
        geometry: rect(0, 0, 100, 100),
        base_scale: 1.0,
    };
    let frame = capture_omni(&mut b, &target, opts, &cancel).unwrap();
    assert_eq!(frame.format, Format::Jpeg);
    assert_eq!(frame.scale, 1.0);
    assert!(b.calls[1].windows(2).any(|p| p[0] == "-q" && p[1] == "90"));
    assert!(b.calls[2].windows(2).any(|p| p[0] == "-q" && p[1] == "75"));
}
#[test]
fn no_hidden_screen_fallback_and_no_locked_capture() {
    let cancel = AtomicBool::new(false);
    let mut b = fake(vec![]);
    let mut window = unlocked_window(false);
    window.lock = LockState::Unknown;
    assert_eq!(
        capture_omni(
            &mut b,
            &Target::Window(window.clone()),
            Options::default(),
            &cancel
        ),
        Err(Error::Refused)
    );
    window.lock = LockState::Unlocked;
    window.stable_id = None;
    assert_eq!(
        capture_omni(&mut b, &Target::Window(window), Options::default(), &cancel),
        Err(Error::Refused)
    );
    assert!(b.calls.is_empty());
}
#[test]
fn visible_fallback_but_never_hidden_fallback() {
    let cancel = AtomicBool::new(false);
    let mut b = fake(vec![
        Err(Error::BackendFailed),
        Ok(jpeg(2000, 1200, 15)),
        Err(Error::BackendFailed),
    ]);
    let f = capture_omni(
        &mut b,
        &Target::Window(unlocked_window(true)),
        Options::default(),
        &cancel,
    )
    .unwrap();
    assert_eq!(f.source, Source::Screen);
    assert!(b.calls[0].contains(&"-T".into()));
    assert!(b.calls[1].contains(&"-g".into()));
    assert_eq!(
        capture_omni(
            &mut b,
            &Target::Window(unlocked_window(false)),
            Options::default(),
            &cancel
        ),
        Err(Error::Refused)
    );
    assert_eq!(b.calls.len(), 3);
}
#[test]
fn stable_never_certifies_hidden_or_refused_frame() {
    let cancel = AtomicBool::new(false);
    let t = Target::Window(unlocked_window(false));
    let mut b = fake(vec![Ok(jpeg(2000, 1200, 15))]);
    let hidden = capture_stable(
        || capture_omni(&mut b, &t, Options::default(), &cancel),
        std::time::Duration::ZERO,
        std::time::Duration::from_millis(100),
        &cancel,
    )
    .unwrap();
    assert_eq!(hidden.stable, None);
    assert_eq!(b.calls.len(), 1);
    let mut b = fake(vec![Ok(jpeg(2000, 1200, 15)), Err(Error::Refused)]);
    let shown = Target::Window(unlocked_window(true));
    assert_eq!(
        capture_stable(
            || capture_omni(&mut b, &shown, Options::default(), &cancel),
            std::time::Duration::ZERO,
            std::time::Duration::from_millis(100),
            &cancel
        ),
        Err(Error::Refused)
    );
}
#[test]
fn cancellation_precedes_backend() {
    let cancel = AtomicBool::new(true);
    let mut b = Fake::default();
    assert_eq!(
        capture_screenshot(&mut b, &ScreenshotTarget::Output("eDP-1".into()), &cancel),
        Err(Error::Cancelled)
    );
    assert!(b.calls.is_empty());
}
#[test]
fn screenshot_busy_is_enforced_through_validation() {
    let cancel = AtomicBool::new(false);
    let target = ScreenshotTarget::Output("eDP-1".into());
    let capture = ScreenshotCapture::new(fake(vec![Ok(png(10, 10, 24))]));
    let result = capture.capture(&target, &cancel, |bytes| {
        assert_eq!(capture.capture(&target, &cancel, Ok), Err(Error::Busy));
        assert_eq!(bytes.len(), 24);
        Err::<Vec<u8>, _>(Error::InvalidImage)
    });
    assert_eq!(result, Err(Error::InvalidImage));
}

use yesko_core::platform::screenshot::snapshot::*;
fn state() -> Snapshot {
    Snapshot {
        monitors: vec![
            Monitor {
                id: 1,
                name: "eDP-1".into(),
                rect: rect(0, 0, 1000, 800),
                scale: 1.0,
                focused: true,
                workspaces: vec!["1".into(), "special:notes".into()],
            },
            Monitor {
                id: 2,
                name: "DP-1".into(),
                rect: rect(1000, 0, 1000, 800),
                scale: 2.0,
                focused: false,
                workspaces: vec!["2".into()],
            },
        ],
        clients: vec![Client {
            address: "0x1".into(),
            stable_id: Some("123".into()),
            rect: rect(900, 0, 200, 100),
            monitor: 1,
            workspace: "special:notes".into(),
            hidden: false,
            floating: false,
            pinned: false,
            fullscreen: false,
            accepts_input: true,
            xwayland: false,
            mapped: true,
        }],
        active: Some("0x1".into()),
        lock: LockState::Unlocked,
    }
}
#[test]
fn snapshot_resolves_targets_and_distinct_scales() {
    let s = state();
    assert!(matches!(s.target("", "").unwrap(), Target::Monitor { name, .. } if name == "eDP-1"));
    assert!(
        matches!(s.target("", "900,0 200x100").unwrap(), Target::Region { base_scale, .. } if base_scale == 2.0)
    );
    assert!(
        matches!(s.target("active", "").unwrap(), Target::Window(w) if w.visible && w.own_scale == 1.0 && w.screen_scale == 2.0)
    );
    assert!(matches!(s.target("absent", ""), Err(Error::Refused)));
    assert!(matches!(
        s.target("active", "0,0 10x10"),
        Err(Error::InvalidTarget)
    ));
}
#[test]
fn snapshot_hidden_reasons_and_zoom() {
    let mut s = state();
    assert_eq!(
        s.zoom_region(1500.0, 400.0, "", "").unwrap(),
        rect(1260, 220, 480, 360)
    );
    assert_eq!(
        s.zoom_region(-100.0, -100.0, "", "").unwrap(),
        rect(0, 0, 480, 360)
    );
    assert_eq!(
        s.zoom_region(950.0, 20.0, "", "active").unwrap(),
        s.clients[0].rect
    );
    s.clients[0].rect = rect(1100, 0, 100, 100);
    assert_eq!(
        s.hidden_reason(&s.clients[0]),
        Some(HiddenReason::OffMonitor)
    );
    assert_eq!(
        s.zoom_region(1100.0, 0.0, "", "active"),
        Err(Error::Refused)
    );
    s.clients[0].floating = true;
    assert_eq!(s.hidden_reason(&s.clients[0]), None);
    s.clients[0].rect = rect(2200, 0, 100, 100);
    assert_eq!(
        s.hidden_reason(&s.clients[0]),
        Some(HiddenReason::OffLayout)
    );
    s.clients[0].rect = rect(900, 0, 200, 100);
    s.clients[0].hidden = true;
    assert_eq!(s.hidden_reason(&s.clients[0]), Some(HiddenReason::Group));
    s.clients[0].workspace = "hidden".into();
    assert_eq!(
        s.hidden_reason(&s.clients[0]),
        Some(HiddenReason::Workspace)
    );
}
#[test]
fn snapshot_fullscreen_and_xwayland_popup() {
    let mut s = state();
    s.clients[0].xwayland = true;
    let mut other = s.clients[0].clone();
    other.address = "0x2".into();
    other.fullscreen = true;
    s.clients.push(other);
    s.clients[0].accepts_input = false;
    assert_eq!(
        s.hidden_reason(&s.clients[0]),
        Some(HiddenReason::Fullscreen)
    );
    s.clients[0].accepts_input = true;
    let mut b = fake(vec![Ok(jpeg(400, 200, 15))]);
    let result = capture_omni(
        &mut b,
        &s.target("active", "").unwrap(),
        Options::default(),
        &AtomicBool::new(false),
    )
    .unwrap();
    assert_eq!(result.source, Source::Screen);
    assert!(b.calls[0].contains(&"-g".into()));
}
#[test]
fn hidden_animation_retries_with_fresh_snapshot_and_pinned_address() {
    let mut s = state();
    s.clients[0].workspace = "hidden".into();
    let mut refreshed = s.clone();
    refreshed.clients[0].rect = rect(900, 0, 300, 100);
    refreshed.active = Some("different".into());
    let mut states = VecDeque::from([s, refreshed]);
    let mut b = fake(vec![Ok(jpeg(50, 50, 15)), Ok(jpeg(300, 100, 15))]);
    let f = capture_snapshot(
        &mut b,
        || states.pop_front().ok_or(Error::Refused),
        "active",
        "",
        Options::default(),
        &AtomicBool::new(false),
    )
    .unwrap();
    assert_eq!(f.image, (300, 100));
    assert!(!f.visible);
    assert!(b
        .calls
        .iter()
        .all(|args| args.contains(&"-T".into()) && args.contains(&"123".into())));
}
#[test]
fn retry_refuses_newly_locked_session() {
    let mut s = state();
    s.clients[0].hidden = true;
    let mut locked = s.clone();
    locked.lock = LockState::Locked;
    let mut states = VecDeque::from([s, locked]);
    let mut b = fake(vec![Ok(jpeg(50, 50, 15))]);
    assert_eq!(
        capture_snapshot(
            &mut b,
            || states.pop_front().ok_or(Error::Refused),
            "active",
            "",
            Options::default(),
            &AtomicBool::new(false)
        ),
        Err(Error::Refused)
    );
    assert_eq!(b.calls.len(), 1);
}

#[test]
fn retry_refuses_reused_window_address() {
    let mut s = state();
    s.clients[0].hidden = true;
    let mut replacement = s.clone();
    replacement.clients[0].stable_id = Some("456".into());
    let mut states = VecDeque::from([s, replacement]);
    let mut b = fake(vec![Ok(jpeg(50, 50, 15))]);
    assert_eq!(
        capture_snapshot(
            &mut b,
            || states.pop_front().ok_or(Error::Refused),
            "active",
            "",
            Options::default(),
            &AtomicBool::new(false)
        ),
        Err(Error::Refused)
    );
    assert_eq!(b.calls.len(), 1);
}

#[test]
fn snapshot_refuses_duplicate_window_address() {
    let mut s = state();
    s.clients.push(s.clients[0].clone());
    let mut b = fake(vec![]);
    assert_eq!(
        capture_snapshot(
            &mut b,
            || Ok(s.clone()),
            "active",
            "",
            Options::default(),
            &AtomicBool::new(false)
        ),
        Err(Error::Refused)
    );
    assert!(b.calls.is_empty());
}

#[test]
fn desktop_zoom_captures_native_scale_under_the_existing_capture_gate() {
    let cancel = AtomicBool::new(false);
    let capture = ScreenshotCapture::new(fake(vec![Ok(png(600, 450, 24))]));
    let geometry = rect(-1000, 30, 400, 300);
    let checked = capture
        .capture_native_region(geometry, 1.5, &cancel, |frame| {
            assert_eq!(frame.geometry, geometry);
            assert_eq!(frame.image, (600, 450));
            assert_eq!(frame.scale, 1.5);
            assert_eq!(frame.global_point(300.0, 150.0), (-800.0, 130.0));
            // A competing capture cannot start while this frame is checked.
            assert_eq!(
                capture.capture(&ScreenshotTarget::Region(geometry), &cancel, Ok),
                Err(Error::Busy)
            );
            Ok(frame.format)
        })
        .unwrap();
    assert_eq!(checked, Format::Png);
}
