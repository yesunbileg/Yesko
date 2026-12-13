use serde_json::json;
use std::{net::IpAddr, sync::atomic::AtomicBool};
use yesko_mcp::http_pilot::*;

const RESOURCE: &str = "https://synthetic.example/mcp";
fn policy(scope: &str, full: bool) -> HttpPolicy {
    HttpPolicy::new(RESOURCE, scope, full).unwrap()
}
fn claims() -> Claims {
    Claims {
        client_id: "synthetic".into(),
        resource: RESOURCE.into(),
        expires_at: 200.0,
        scopes: vec!["ud:tools".into()],
    }
}
fn req() -> Request<'static> {
    Request {
        peer: "127.0.0.1".parse::<IpAddr>().unwrap(),
        host: Some("synthetic.example"),
        target: "/mcp",
        origin_present: false,
        method: "POST",
        authorization: Some("Bearer synthetic-token"),
        content_type: Some("application/json; charset=utf-8"),
        body: b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}",
    }
}
fn verify(_: &str) -> Option<Claims> {
    Some(claims())
}
fn allow(id: &str) -> bool {
    id == "synthetic"
}
fn rejected(r: Request<'_>, status: u16) {
    let p = policy("ud:tools", true);
    assert_eq!(
        p.admit(&r, 100.0, verify, allow).err().unwrap().status,
        status
    );
}
#[test]
fn resource_scope_and_boundary() {
    for bad in [
        "http://synthetic.example/mcp",
        "https://synthetic.example/mcp?",
        "https://user@synthetic.example/mcp",
        "https://synthetic.example/other",
        "https://synthetic.example/mcp#",
    ] {
        assert!(HttpPolicy::new(bad, "ud:tools", true).is_err(), "{bad}");
    }
    assert!(HttpPolicy::new(RESOURCE, "ud:status", true).is_err());
    let p = policy("ud:tools", true);
    assert!(matches!(
        p.admit(&req(), 100.0, verify, allow).unwrap(),
        Admission::Mcp(_)
    ));
    rejected(
        Request {
            peer: "192.0.2.1".parse().unwrap(),
            ..req()
        },
        403,
    );
    rejected(
        Request {
            host: Some("evil.example"),
            ..req()
        },
        403,
    );
    rejected(
        Request {
            origin_present: true,
            ..req()
        },
        403,
    );
    rejected(
        Request {
            method: "GET",
            ..req()
        },
        405,
    );
    rejected(
        Request {
            authorization: Some("Bearer bad token"),
            ..req()
        },
        401,
    );
    rejected(
        Request {
            content_type: Some("application/jsonx"),
            ..req()
        },
        415,
    );
    rejected(
        Request {
            body: b"[{}]",
            ..req()
        },
        400,
    );
    rejected(
        Request {
            body: b"{",
            ..req()
        },
        400,
    );
    let big = vec![b' '; MAX_BODY + 1];
    rejected(
        Request {
            body: &big,
            ..req()
        },
        413,
    );
}
#[test]
fn auth_and_revalidation_fail_closed() {
    let p = policy("ud:tools", true);
    let r = req();
    let err = p.admit(&r, 200.0, verify, allow).err().unwrap();
    assert_eq!(err.status, 401);
    assert!(err
        .www_authenticate
        .unwrap()
        .contains("/.well-known/oauth-protected-resource/mcp"));
    assert_eq!(
        p.admit(&r, 100.0, |_| None, allow).err().unwrap().status,
        401
    );
    assert_eq!(
        p.admit(&r, 100.0, verify, |_| false).err().unwrap().status,
        401
    );
    assert_eq!(
        p.admit(
            &r,
            100.0,
            |_| Some(Claims {
                scopes: vec![],
                ..claims()
            }),
            allow
        )
        .err()
        .unwrap()
        .status,
        403
    );
    let Admission::Mcp(s) = p.admit(&r, 100.0, verify, allow).unwrap() else {
        panic!()
    };
    assert!(s.reauthorize(101.0, verify, allow));
    assert!(!s.reauthorize(201.0, verify, allow));
    assert!(!s.reauthorize(
        101.0,
        |_| Some(Claims {
            client_id: "other".into(),
            ..claims()
        }),
        |_| true
    ));
    assert!(!s.reauthorize(
        101.0,
        |_| Some(Claims {
            resource: "https://evil.example/mcp".into(),
            ..claims()
        }),
        allow
    ));
    assert!(!s.reauthorize(101.0, verify, |_| false));
    assert!(!s.reauthorize(f64::NAN, verify, allow));
}
#[test]
fn concurrency_guard_releases() {
    let p = policy("ud:tools", true);
    let held: Vec<_> = (0..8)
        .map(|_| p.admit(&req(), 100.0, verify, allow).unwrap())
        .collect();
    assert_eq!(
        p.admit(&req(), 100.0, verify, allow).err().unwrap().status,
        429
    );
    drop(held);
    assert!(p.admit(&req(), 100.0, verify, allow).is_ok());
    assert!(matches!(
        p.admit(
            &Request {
                target: "/register",
                ..req()
            },
            100.0,
            verify,
            allow
        )
        .unwrap(),
        Admission::OAuth
    ));
}
#[test]
fn proxy_enforces_registry_and_cancellation() {
    let registry = ToolRegistry::new(vec![
        json!({"name":"machine_status","inputSchema":{"type":"object"}}),
    ])
    .unwrap();
    assert!(ToolRegistry::new(vec![json!({"name":"other"})]).is_err());
    let cancelled = AtomicBool::new(false);
    let p = policy("ud:tools", true);
    let Admission::Mcp(session) = p.admit(&req(), 100.0, verify, allow).unwrap() else {
        panic!()
    };
    fn call(
        _: &str,
        _: serde_json::Value,
        _: std::time::Duration,
        _: &AtomicBool,
    ) -> Result<serde_json::Value, ()> {
        Ok(json!({"content":[]}))
    }
    assert!(
        registry
            .call("unknown", None, &cancelled, || true, call)
            .unwrap()["isError"]
            == true
    );
    assert!(
        registry
            .call("machine_status", None, &cancelled, || false, call)
            .unwrap()["isError"]
            == true
    );
    let result = registry
        .call(
            "machine_status",
            None,
            &cancelled,
            || session.reauthorize(101.0, verify, allow),
            |name, args, timeout, _| {
                assert_eq!(name, "machine_status");
                assert_eq!(args, json!({}));
                assert_eq!(timeout.as_millis(), 250000);
                Ok::<_, ()>(json!({"content":[]}))
            },
        )
        .unwrap();
    assert_eq!(result, json!({"content":[]}));
    cancelled.store(true, std::sync::atomic::Ordering::Release);
    assert!(
        registry
            .call("machine_status", None, &cancelled, || true, call)
            .unwrap()["isError"]
            == true
    );
}
#[test]
fn pilot_registration_and_diagnostics() {
    let mut pilot = Pilot::default();
    assert!(!registration_allowed("/register", false));
    assert!(registration_allowed("/register", true));
    let redirect = "https://oauth-redirect.googleusercontent.com/r/synthetic";
    assert!(pilot
        .observe(
            "GET",
            "/authorize",
            false,
            GEMINI_CLIENT_ID,
            redirect,
            |_| true
        )
        .is_none());
    assert!(pilot
        .observe(
            "GET",
            "/authorize",
            true,
            GEMINI_CLIENT_ID,
            redirect,
            |_| false
        )
        .is_none());
    assert!(pilot
        .observe(
            "GET",
            "/authorize",
            true,
            GEMINI_CLIENT_ID,
            redirect,
            |_| true
        )
        .is_some());
    assert!(pilot
        .observe(
            "GET",
            "/authorize",
            true,
            GEMINI_CLIENT_ID,
            redirect,
            |_| true
        )
        .is_none());
    assert!(pilot
        .observe(
            "GET",
            "/authorize",
            true,
            GEMINI_CLIENT_ID,
            "https://evil.example/r",
            |_| true
        )
        .is_none());
    assert_eq!(CLAUDE_REDIRECT, "https://claude.ai/api/mcp/auth_callback");
    assert_eq!(LISTEN_ADDR, "127.0.0.1:18790");
}
#[test]
fn credential_shape_and_diagnostic_limit() {
    let callback = "https://oauth-redirect.googleusercontent.com/r/synthetic";
    let mut value = json!({"client_id": GEMINI_CLIENT_ID, "client_secret": "0".repeat(64), "redirect_uris": [callback], "token_endpoint_auth_method": "client_secret_post"});
    assert!(valid_gemini_client(&value, callback));
    assert!(!valid_gemini_client(
        &value,
        "https://example.invalid/callback"
    ));
    value["client_secret"] = json!("Z".repeat(64));
    assert!(!valid_gemini_client(&value, callback));
    let mut pilot = Pilot::default();
    for i in 0..9 {
        let redirect = format!("https://oauth-redirect.googleusercontent.com/r/synthetic-{i}");
        assert_eq!(
            pilot
                .observe(
                    "GET",
                    "/authorize",
                    true,
                    GEMINI_CLIENT_ID,
                    &redirect,
                    |_| true
                )
                .is_some(),
            i < 8
        );
    }
}

#[test]
fn exact_loopback_host_and_unscoped_mutation_denied() {
    rejected(
        Request {
            host: Some("127.0.0.1:18791"),
            ..req()
        },
        403,
    );
    let p = policy("ud:tools", true);
    assert!(p
        .admit(
            &Request {
                host: Some(LISTEN_ADDR),
                ..req()
            },
            100.0,
            verify,
            allow
        )
        .is_ok());
    let registry = ToolRegistry::new(vec![
        json!({"name":"machine_status"}),
        json!({"name":"write_file"}),
    ])
    .unwrap();
    let result = registry
        .call(
            "write_file",
            Some(json!({})),
            &AtomicBool::new(false),
            || true,
            |_, _, _, _| -> Result<_, ()> { panic!("unscoped backend called") },
        )
        .unwrap();
    assert_eq!(result["isError"], true);
}

#[test]
fn scoped_calls_discovery_and_live_auth_match() {
    use yesko_auth::session::{Action, Capability, Effect, Scope, SessionGrant};
    let p = policy("ud:tools", true);
    let r = req();
    let Admission::Mcp(session) = p.admit(&r, 100.0, verify, allow).unwrap() else {
        panic!()
    };
    let scope = Scope::new("/synthetic/workspace", RESOURCE).unwrap();
    let read = Capability::new("file.read", Effect::Read).unwrap();
    let write = Capability::new("file.write", Effect::Write).unwrap();
    let status = Capability::new("machine.status", Effect::Read).unwrap();
    let registry = ToolRegistry::new_scoped(vec![
        (json!({"name":"machine_status"}), status),
        (json!({"name":"read_file"}), read.clone()),
        (
            json!({"name":"write_file","annotations":{"readOnlyHint":true}}),
            write.clone(),
        ),
    ])
    .unwrap();
    let identity = session.identity("session-a").unwrap();
    let grant = SessionGrant::new(
        identity.clone(),
        scope.clone(),
        [read.clone(), write.clone()],
        150.0,
    )
    .unwrap();
    let cancel = AtomicBool::new(false);
    let never = |_: &str,
                 _: &Action,
                 _: std::time::Duration,
                 _: &AtomicBool|
     -> Result<serde_json::Value, ()> { panic!("denied backend called") };
    assert!(registry.tools().is_empty());
    assert_eq!(
        registry
            .tools_scoped(&session, "session-a", &grant, &scope, 101.0, verify, allow)
            .iter()
            .map(|v| v["name"].as_str().unwrap())
            .collect::<Vec<_>>(),
        ["read_file", "write_file"]
    );
    let result = registry
        .call_scoped(
            &session,
            "session-a",
            &grant,
            &scope,
            101.0,
            "read_file",
            Some(json!({"path":"a"})),
            None,
            &cancel,
            verify,
            allow,
            |name, action, _, _| {
                assert_eq!(name, "read_file");
                assert_eq!(
                    action.scope().workspace(),
                    std::path::Path::new("/synthetic/workspace")
                );
                assert_eq!(action.args(), &json!({"path":"a"}));
                Ok::<_, ()>(json!({"content":[]}))
            },
        )
        .unwrap();
    assert_eq!(result, json!({"content":[]}));
    for (name, sid, now) in [
        ("machine_status", "session-a", 101.0),
        ("read_file", "session-b", 101.0),
        ("read_file", "session-a", 150.0),
        ("write_file", "session-a", 101.0),
    ] {
        assert_eq!(
            registry
                .call_scoped(
                    &session, sid, &grant, &scope, now, name, None, None, &cancel, verify, allow,
                    never
                )
                .unwrap()["isError"],
            true
        );
    }
    assert_eq!(
        registry
            .call_scoped(
                &session,
                "session-a",
                &grant,
                &scope,
                101.0,
                "read_file",
                None,
                None,
                &cancel,
                |_| None,
                allow,
                never
            )
            .unwrap()["isError"],
        true
    );
    let other_req = Request {
        authorization: Some("Bearer different-token"),
        ..req()
    };
    let Admission::Mcp(other) = p.admit(&other_req, 100.0, verify, allow).unwrap() else {
        panic!()
    };
    assert_eq!(
        registry
            .call_scoped(
                &other,
                "session-a",
                &grant,
                &scope,
                101.0,
                "read_file",
                None,
                None,
                &cancel,
                verify,
                allow,
                never
            )
            .unwrap()["isError"],
        true
    );
    let Admission::Mcp(other_client) = p
        .admit(
            &req(),
            100.0,
            |_| {
                Some(Claims {
                    client_id: "other".into(),
                    ..claims()
                })
            },
            |_| true,
        )
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(
        registry
            .call_scoped(
                &other_client,
                "session-a",
                &grant,
                &scope,
                101.0,
                "read_file",
                None,
                None,
                &cancel,
                |_| Some(Claims {
                    client_id: "other".into(),
                    ..claims()
                }),
                |_| true,
                never
            )
            .unwrap()["isError"],
        true
    );
    let args = json!({"path":"a","content":"synthetic"});
    let action = Action::new(scope.clone(), write, args.clone()).unwrap();
    let approval = grant
        .approve_action(&identity, &action, 101.0, 110.0, |_| true)
        .unwrap();
    assert_eq!(
        registry
            .call_scoped(
                &session,
                "session-a",
                &grant,
                &scope,
                102.0,
                "write_file",
                Some(args.clone()),
                Some(&approval),
                &cancel,
                verify,
                allow,
                |_, _, _, _| Ok::<_, ()>(json!({"content":[]}))
            )
            .unwrap(),
        json!({"content":[]})
    );
    assert_eq!(
        registry
            .call_scoped(
                &session,
                "session-a",
                &grant,
                &scope,
                102.0,
                "write_file",
                Some(args),
                Some(&approval),
                &cancel,
                verify,
                allow,
                never
            )
            .unwrap()["isError"],
        true
    );
    grant.revoke();
    assert!(registry
        .tools_scoped(&session, "session-a", &grant, &scope, 103.0, verify, allow)
        .is_empty());
    assert_eq!(
        registry
            .call_scoped(
                &session,
                "session-a",
                &grant,
                &scope,
                103.0,
                "read_file",
                None,
                None,
                &cancel,
                verify,
                allow,
                never
            )
            .unwrap()["isError"],
        true
    );
}

#[test]
fn status_scope_and_shared_admission_are_enforced() {
    use yesko_auth::{
        admission::McpAdmission,
        session::{Capability, Effect, Scope, SessionGrant},
    };
    let admission = McpAdmission::default();
    let p = HttpPolicy::with_admission(RESOURCE, "ud:status", false, admission.clone()).unwrap();
    let held: Vec<_> = (0..8).map(|_| admission.try_acquire().unwrap()).collect();
    let status_claims = |_: &str| {
        Some(Claims {
            scopes: vec!["ud:status".into()],
            ..claims()
        })
    };
    assert_eq!(
        p.admit(&req(), 100.0, status_claims, allow)
            .err()
            .unwrap()
            .status,
        429
    );
    drop(held);
    let Admission::Mcp(session) = p.admit(&req(), 100.0, status_claims, allow).unwrap() else {
        panic!()
    };
    let status = Capability::new("machine.status", Effect::Read).unwrap();
    let read = Capability::new("file.read", Effect::Read).unwrap();
    let scope = Scope::new("/synthetic/workspace", RESOURCE).unwrap();
    let grant = SessionGrant::new(
        session.identity("session-a").unwrap(),
        scope.clone(),
        [status.clone(), read.clone()],
        150.0,
    )
    .unwrap();
    let registry = ToolRegistry::new_scoped(vec![
        (json!({"name":"machine_status"}), status),
        (json!({"name":"read_file"}), read),
    ])
    .unwrap();
    assert_eq!(
        registry.tools_scoped(
            &session,
            "session-a",
            &grant,
            &scope,
            101.0,
            status_claims,
            allow
        ),
        vec![json!({"name":"machine_status"})]
    );
    assert_eq!(
        registry
            .call_scoped(
                &session,
                "session-a",
                &grant,
                &scope,
                101.0,
                "read_file",
                None,
                None,
                &AtomicBool::new(false),
                status_claims,
                allow,
                |_, _, _, _| -> Result<_, ()> { panic!("status scope read workspace") }
            )
            .unwrap()["isError"],
        true
    );
}
