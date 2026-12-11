use super::*;
use serde_json::json;
use std::cell::Cell;

fn request<'a>(prompt: &'a str) -> Turn<'a> {
    Turn {
        model: "fixture-model",
        prompt,
        timeout_s: 30,
        previous_response_id: None,
        store: false,
    }
}

fn completed() -> Vec<u8> {
    serde_json::to_vec(&json!({
        "id": "resp_fixture", "status": "completed",
        "output": [
            {"type": "reasoning", "summary": [{"text": "hidden"}]},
            {"type": "message", "role": "assistant", "status": "completed", "content": [
                {"type": "output_text", "text": "first"},
                {"type": "output_text", "text": "second"}
            ]}
        ]
    }))
    .unwrap()
}

#[test]
fn invalid_input_never_submits() {
    let calls = Cell::new(0);
    for turn in [
        request(" "),
        request("a\0b"),
        Turn {
            timeout_s: 0,
            ..request("hi")
        },
        Turn {
            timeout_s: 3601,
            ..request("hi")
        },
        Turn {
            previous_response_id: Some("resp_fixture"),
            ..request("hi")
        },
        Turn {
            previous_response_id: Some("legacy-uuid"),
            store: true,
            ..request("hi")
        },
    ] {
        let error = execute(turn, |_, _| {
            calls.set(calls.get() + 1);
            unreachable!()
        })
        .unwrap_err();
        assert_eq!(error.kind, FaultKind::InvalidParams);
        assert_eq!(error.submission, Submission::NotAttempted);
    }
    assert_eq!(calls.get(), 0);
}

#[test]
fn public_api_payload_and_final_text() {
    let result = execute(request("hi"), |body, timeout| {
        assert_eq!(timeout, Duration::from_secs(30));
        assert_eq!(
            body,
            &json!({"model":"fixture-model", "input":"hi", "stream":false,"store":false})
        );
        Ok((200, completed()))
    })
    .unwrap();
    assert_eq!(result.response_id, "resp_fixture");
    assert_eq!(result.text, "first\nsecond");
}

#[test]
fn continuation_requires_explicit_storage() {
    let turn = Turn {
        previous_response_id: Some("resp_prior"),
        store: true,
        ..request("next")
    };
    execute(turn, |body, _| {
        assert_eq!(body["previous_response_id"], "resp_prior");
        assert_eq!(body["store"], true);
        Ok((200, completed()))
    })
    .unwrap();
}

#[test]
fn ambiguous_transport_failure_never_replays() {
    let calls = Cell::new(0);
    let error = execute(request("hi"), |_, _| {
        calls.set(calls.get() + 1);
        Err(FaultKind::Timeout)
    })
    .unwrap_err();
    assert_eq!(calls.get(), 1);
    assert_eq!(error.submission, Submission::Unknown);
    assert_eq!(error.kind, FaultKind::Timeout);
}

#[test]
fn errors_are_redacted_and_never_replayed() {
    for (status, expected) in [
        (401, FaultKind::AuthenticationRequired),
        (403, FaultKind::PermissionDenied),
        (429, FaultKind::RateLimited),
        (500, FaultKind::RemoteError),
        (302, FaultKind::RemoteError),
    ] {
        let calls = Cell::new(0);
        let error = execute(request("hi"), |_, _| {
            calls.set(calls.get() + 1);
            Ok((status, b"fixture-sensitive-response".to_vec()))
        })
        .unwrap_err();
        assert_eq!(calls.get(), 1);
        assert_eq!(error.kind, expected);
        assert_eq!(error.submission, Submission::Unknown);
        assert!(!format!("{error:?}").contains("fixture-sensitive-response"));
    }
}

#[test]
fn malformed_or_incomplete_output_is_not_success() {
    for body in [
        b"invalid".to_vec(),
        serde_json::to_vec(&json!({"id":"resp_fixture", "status":"incomplete", "output":[]})).unwrap(),
        serde_json::to_vec(&json!({"id":"resp_fixture", "status":"completed", "output":[]})).unwrap(),
        serde_json::to_vec(&json!({"id":"resp_fixture", "status":"completed", "output":[{"type":"message","role":"user","status":"completed","content":[{"type":"output_text","text":"not assistant"}]}]})).unwrap(),
    ] {
        assert!(execute(request("hi"), |_, _| Ok((200, body))).is_err());
    }
}

#[test]
fn output_and_input_limits() {
    let long = "x".repeat(MAX_PROMPT + 1);
    assert_eq!(
        execute(request(&long), |_, _| unreachable!())
            .unwrap_err()
            .kind,
        FaultKind::InvalidParams
    );
    assert_eq!(
        execute(request("hi"), |_, _| Ok((
            200,
            vec![b'x'; MAX_RESPONSE + 1]
        )))
        .unwrap_err()
        .kind,
        FaultKind::OutputLimit
    );
}

#[test]
fn invalid_key_is_redacted() {
    assert_eq!(
        Provider::new("bad\nsecret").err().unwrap().kind,
        FaultKind::AuthenticationRequired
    );
}
