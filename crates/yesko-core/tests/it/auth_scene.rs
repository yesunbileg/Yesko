use yesko_core::auth::privileged::{scene::*, *};
fn rect(x: f64, w: f64) -> Rect {
    Rect {
        x,
        y: 0.0,
        w,
        h: 100.0,
    }
}
fn window<'a>(address: &'a str, class: &'a str) -> Window<'a> {
    Window {
        client: Client {
            address,
            class,
            ..Client::default()
        },
        bounds: rect(0.0, 200.0),
        monitor: 0,
        workspace: "one",
        special: false,
        mapped: true,
        visible: true,
        pinned: false,
        floating: false,
        fullscreen: false,
        grouped: &[],
    }
}
#[test]
fn layer_order_and_keyboard_priority() {
    let a = Surface {
        kind: Layer::Lock,
        bounds: rect(0.0, 100.0),
        level: 1,
        keyboard_grab: true,
    };
    let b = Surface {
        kind: Layer::Launcher,
        level: 2,
        ..a
    };
    let c = Surface {
        kind: Layer::Auth,
        ..b
    };
    assert_eq!(topmost(&[a, b, c], 50.0, 1.0), Layer::Auth);
    assert_eq!(topmost(&[a, b, c], 100.0, 1.0), Layer::Clear);
    assert_eq!(keyboard_layer(&[a, b, c]), Layer::Lock);
    assert_eq!(
        Policy::default().check_keyboard_layers(Some(&[a, b, c]), InputTarget::Window, false),
        Err(Denial::WrongRecipient)
    );
}
#[test]
fn click_rejects_priority_auth_and_cross_monitor_tiled() {
    let target = window("a", "editor");
    let dialog = window("b", "hyprland-dialog");
    let monitors = [
        Monitor {
            id: 0,
            bounds: rect(0.0, 100.0),
            regular: "one",
            special: None,
        },
        Monitor {
            id: 1,
            bounds: rect(100.0, 100.0),
            regular: "two",
            special: None,
        },
    ];
    let windows = [dialog];
    let scene = Scene {
        monitors: &monitors,
        windows: &windows,
        special_fallthrough: Some(false),
    };
    let click = Click {
        target: &target,
        x: 20.0,
        y: 10.0,
        focused: true,
        allow_auth: false,
    };
    assert_eq!(
        Policy::default().check_click(click, Some(scene), Some(&[])),
        Err(Denial::Authentication)
    );
    assert_eq!(
        Policy::default().check_click(Click { x: 120.0, ..click }, Some(scene), Some(&[])),
        Err(Denial::WrongRecipient)
    );
    assert_eq!(
        Policy::default().check_click(
            Click {
                x: f64::NAN,
                ..click
            },
            Some(scene),
            Some(&[])
        ),
        Err(Denial::WrongRecipient)
    );
}
#[test]
fn compositor_lock_beats_process_heuristic() {
    let p = Policy::default();
    assert_eq!(
        p.check_lock_observation(Some(true), false, InputTarget::Window, false),
        Err(Denial::WrongRecipient)
    );
    assert_eq!(
        p.check_lock_observation(Some(false), true, InputTarget::Window, false),
        Ok(Delivery::NoKnownInterception)
    );
    assert_eq!(
        p.check_lock_observation(None, true, InputTarget::Window, false),
        Err(Denial::WrongRecipient)
    );
}
#[test]
fn pointer_uses_cursor_and_rejects_auth_under_other_layer() {
    let monitors = [Monitor {
        id: 0,
        bounds: rect(0.0, 100.0),
        regular: "one",
        special: None,
    }];
    let scene = Scene {
        monitors: &monitors,
        windows: &[],
        special_fallthrough: None,
    };
    let auth = Surface {
        kind: Layer::Auth,
        bounds: rect(0.0, 100.0),
        level: 0,
        keyboard_grab: true,
    };
    let other = Surface {
        kind: Layer::Other,
        level: 1,
        ..auth
    };
    let p = Policy::default();
    assert_eq!(
        p.check_pointer(
            None,
            Some((1.0, 1.0)),
            Some(scene),
            Some(&[auth, other]),
            false
        ),
        Err(Denial::Authentication)
    );
    assert_eq!(
        p.check_pointer(None, None, Some(scene), Some(&[]), false),
        Err(Denial::WrongRecipient)
    );
}
