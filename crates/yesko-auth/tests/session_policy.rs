use serde_json::json;
use yesko_auth::session::*;

fn identity(client: &str, token: &str, session: &str) -> SessionIdentity {
    SessionIdentity::new(
        Principal::verified_remote(client, "https://synthetic.example/mcp", token).unwrap(),
        session,
    )
    .unwrap()
}
fn scope(workspace: &str) -> Scope {
    Scope::new(workspace, "https://synthetic.example/mcp").unwrap()
}
fn cap(id: &str, effect: Effect) -> Capability {
    Capability::new(id, effect).unwrap()
}

#[test]
fn default_deny_identity_scope_effect_expiry_and_revocation() {
    let id = identity("client-a", "synthetic-token-a", "session-a");
    let workspace = scope("/synthetic/a");
    let read = cap("file.read", Effect::Read);
    let grant = SessionGrant::new(id.clone(), workspace.clone(), [read.clone()], 200.0).unwrap();
    let action = Action::new(workspace.clone(), read.clone(), json!({"path":"a"})).unwrap();
    assert_eq!(grant.authorize(&id, &action, 100.0, None), Ok(()));
    for other in [
        identity("client-b", "synthetic-token-a", "session-a"),
        identity("client-a", "synthetic-token-b", "session-a"),
        identity("client-a", "synthetic-token-a", "session-b"),
        SessionIdentity::new(Principal::local("client-a").unwrap(), "session-a").unwrap(),
    ] {
        assert_eq!(
            grant.authorize(&other, &action, 100.0, None),
            Err(Denial::Identity)
        );
    }
    assert_eq!(
        grant.permits(&id, &scope("/synthetic/b"), &read, 100.0),
        Err(Denial::Scope)
    );
    assert_eq!(
        grant.permits(&id, &workspace, &cap("file.read", Effect::Write), 100.0),
        Err(Denial::Capability)
    );
    assert_eq!(
        grant.permits(&id, &workspace, &cap("file.write", Effect::Write), 100.0),
        Err(Denial::Capability)
    );
    assert_eq!(
        grant.authorize(&id, &action, 200.0, None),
        Err(Denial::Expired)
    );
    assert_eq!(
        grant.authorize(&id, &action, f64::NAN, None),
        Err(Denial::Expired)
    );
    grant.revoke();
    assert_eq!(
        grant.authorize(&id, &action, 100.0, None),
        Err(Denial::Revoked)
    );
}

#[test]
fn exact_action_approval_is_single_use_and_grant_bound() {
    let id = identity("client-a", "synthetic-token-a", "session-a");
    let workspace = scope("/synthetic/a");
    let write = cap("file.write", Effect::Write);
    let grant = SessionGrant::new(id.clone(), workspace.clone(), [write.clone()], 200.0).unwrap();
    let other_grant =
        SessionGrant::new(id.clone(), workspace.clone(), [write.clone()], 200.0).unwrap();
    let action = Action::new(
        workspace.clone(),
        write.clone(),
        json!({"path":"a","content":"one"}),
    )
    .unwrap();
    let different = Action::new(workspace, write, json!({"path":"a","content":"two"})).unwrap();
    assert_eq!(
        grant.authorize(&id, &action, 100.0, None),
        Err(Denial::ApprovalRequired)
    );
    assert!(matches!(
        grant.approve_action(&id, &action, 100.0, 110.0, |_| false),
        Err(Denial::ApprovalRequired)
    ));
    let approval = grant
        .approve_action(&id, &action, 100.0, 110.0, |_| true)
        .unwrap();
    assert_eq!(
        grant.authorize(&id, &different, 101.0, Some(&approval)),
        Err(Denial::ApprovalRequired)
    );
    assert_eq!(
        other_grant.authorize(&id, &action, 101.0, Some(&approval)),
        Err(Denial::ApprovalRequired)
    );
    assert_eq!(
        grant.authorize(&id, &action, 110.0, Some(&approval)),
        Err(Denial::ApprovalRequired)
    );
    assert_eq!(
        grant.authorize(&id, &action, 101.0, Some(&approval)),
        Ok(())
    );
    assert_eq!(
        grant.authorize(&id, &action, 101.0, Some(&approval)),
        Err(Denial::ApprovalRequired)
    );
}

#[test]
fn invalid_grants_and_scopes_fail_closed() {
    let id = identity("client-a", "synthetic-token-a", "session-a");
    let read = cap("file.read", Effect::Read);
    assert!(Scope::new("relative", "resource").is_err());
    assert!(Scope::new("/synthetic/../outside", "resource").is_err());
    assert!(SessionGrant::new(
        id.clone(),
        Scope::new("/synthetic/a", "wrong").unwrap(),
        [read.clone()],
        200.0
    )
    .is_err());
    assert!(SessionGrant::new(
        id.clone(),
        scope("/synthetic/a"),
        [read.clone(), read.clone()],
        200.0
    )
    .is_err());
    let grant = SessionGrant::new(id.clone(), scope("/synthetic/a"), [], 200.0).unwrap();
    assert_eq!(
        grant.permits(&id, &scope("/synthetic/a"), &read, 100.0),
        Err(Denial::Capability)
    );
}
