use yesko_core::auth::privileged::{
    validate_admin_request, AdminRequest, AuthMode, Client, Denial, InputTarget, Layer, Policy,
    Scope, Seat, Update,
};

#[test]
fn override_requires_owner_opt_in_even_for_normal_windows() {
    let policy = Policy::default();
    assert_eq!(
        policy.guard_client(&Client::default(), true),
        Err(Denial::OverrideDisabled)
    );
}

#[test]
fn known_auth_classes_and_strict_password_are_refused() {
    let mut policy = Policy::default();
    let client = Client {
        class: "HYPRLAND-DIALOG",
        ..Client::default()
    };
    assert_eq!(
        policy.guard_client(&client, false),
        Err(Denial::Authentication)
    );
    policy.auth = AuthMode::Strict;
    assert_eq!(
        policy.guard_password(Some(true), false),
        Err(Denial::Password)
    );
    assert!(policy.guard_password(None, false).is_ok());
}

#[test]
fn malformed_scope_does_not_disable_guard() {
    for value in ["class:", "workspace: , ", "unknown:foo"] {
        assert_eq!(Scope::parse(value), Err(Denial::MalformedScope));
    }
}

#[test]
fn background_and_explicit_scope_intersect() {
    let mut policy = Policy::default();
    policy.scope = Scope::parse("class:editor").unwrap();
    policy.background = true;
    let mut client = Client {
        class: "editor",
        ..Client::default()
    };
    assert_eq!(
        policy.guard_client(&client, false),
        Err(Denial::Confinement)
    );
    client.agent_workspace = true;
    assert!(policy.guard_client(&client, false).is_ok());
    client.class = "browser";
    assert_eq!(
        policy.guard_client(&client, false),
        Err(Denial::Confinement)
    );
}

#[test]
fn locked_or_covered_target_is_never_reported_as_window_delivery() {
    let mut policy = Policy::default();
    policy.owner_allows_override = true;
    assert_eq!(
        policy.guard_session_lock(true, InputTarget::Window, true),
        Err(Denial::WrongRecipient)
    );
    assert_eq!(
        policy.guard_layer(Some(Layer::Launcher), InputTarget::Window, true),
        Err(Denial::WrongRecipient)
    );
    assert_eq!(
        policy.guard_layer(None, InputTarget::Window, false),
        Err(Denial::LayerUnknown)
    );
    assert_eq!(
        policy.guard_session_lock(true, InputTarget::Untargeted, false),
        Err(Denial::Authentication)
    );
}

#[test]
fn strict_seat_refuses_unknown_or_changed_observation() {
    let mut policy = Policy::default();
    policy.strict_seat = true;
    let seat = Seat {
        cursor: (1, 2),
        active: Some("a".into()),
    };
    assert_eq!(
        policy.guard_seat(Some(&seat), None),
        Err(Denial::SeatUnknown)
    );
    let other = Seat {
        cursor: (2, 2),
        ..seat.clone()
    };
    assert_eq!(
        policy.guard_seat(Some(&seat), Some(&other)),
        Err(Denial::SeatChanged)
    );
    assert!(policy.guard_seat(Some(&seat), Some(&seat)).is_ok());
}

#[test]
fn admin_requires_exact_canonical_allowlist_and_excludes_control_paths() {
    let revision = "a".repeat(64);
    let request = |path| AdminRequest {
        path,
        expected_revision: &revision,
        update: Update::Text("new".into()),
    };
    assert!(
        validate_admin_request(&request("/etc/example.conf"), &["/etc/example.conf"], 100).is_ok()
    );
    for path in [
        "/etc/../etc/example.conf",
        "/etc//example.conf",
        "/etc/example.conf/",
        "//etc/example.conf",
    ] {
        assert_eq!(
            validate_admin_request(&request(path), &[path], 100),
            Err(Denial::InvalidRequest),
            "{path}"
        );
    }
    for path in [
        "/etc/yesko/allowed-configs.json",
        "/var/lib/yesko/backups/x",
        "/usr/local/libexec/yesko-file-helper",
        "/etc/omnimcp/policy",
        "/var/lib/omnimcp/backups/x",
        "/usr/local/libexec/omnimcp-file-helper",
    ] {
        assert_eq!(
            validate_admin_request(&request(path), &[path], 100),
            Err(Denial::ControlPath),
            "{path}"
        );
    }
    assert_eq!(
        validate_admin_request(
            &request("/etc/example.conf"),
            &["/etc/example.conf.bak"],
            100
        ),
        Err(Denial::NotAllowlisted)
    );
    assert_eq!(
        validate_admin_request(
            &request("/etc/example.conf"),
            &["/etc/example.conf"],
            1024 * 1024 + 1
        ),
        Err(Denial::InvalidRequest)
    );
}

#[test]
fn restore_token_and_revision_are_validated() {
    let revision = "a".repeat(64);
    let mut request = AdminRequest {
        path: "/etc/example.conf",
        expected_revision: &revision,
        update: Update::Restore("../escape".into()),
    };
    assert_eq!(
        validate_admin_request(&request, &[request.path], 100),
        Err(Denial::InvalidRequest)
    );
    request.update = Update::Restore("b".repeat(32));
    assert!(validate_admin_request(&request, &[request.path], 100).is_ok());
    request.expected_revision = "bad";
    assert_eq!(
        validate_admin_request(&request, &[request.path], 100),
        Err(Denial::InvalidRequest)
    );
}
