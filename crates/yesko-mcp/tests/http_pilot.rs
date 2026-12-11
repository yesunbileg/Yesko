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
