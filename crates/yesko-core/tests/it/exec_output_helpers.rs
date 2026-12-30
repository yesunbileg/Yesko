use serde_json::json;
use yesko_core::exec::{
    complete_json, require_ok, Capture, CommandResult, CompleteJsonError, Outcome,
};

fn result(bytes: &[u8]) -> CommandResult {
    CommandResult {
        outcome: Outcome::Ok,
        pid: None,
        code: Some(0),
        signal: None,
        stdout: bytes.to_vec(),
        stderr: Vec::new(),
        stdout_tail: Vec::new(),
        stderr_tail: Vec::new(),
        total_bytes: bytes.len(),
        dropped_bytes: 0,
        truncated: false,
        still_running: false,
        may_have_partially_completed: false,
        capture: Capture::Merged,
    }
}

#[test]
fn json_values_and_utf8_bom() {
    let r = result(br#"{"items":[1,true,null,"ok"]}"#);
    assert_eq!(
        complete_json(&r).unwrap(),
        json!({"items":[1,true,null,"ok"]})
    );
    assert_eq!(
        result(b"\xef\xbb\xbf 42\n").complete_json().unwrap(),
        json!(42)
    );
    assert_eq!(
        result(b"123456789012345678901234567890")
            .complete_json()
            .unwrap()
            .to_string(),
        "123456789012345678901234567890"
    );
}

#[test]
fn truncated_valid_prefix_is_output_limit_not_json() {
    let mut r = result(b"{}");
    r.truncated = true;
    assert!(matches!(
        r.complete_json(),
        Err(CompleteJsonError::OutputLimit {
            limit_bytes: 100_000,
            limit_lines: 1_000
        })
    ));
    r.stdout = b"{".to_vec();
    assert_eq!(r.complete_json().unwrap_err().code(), "output_limit");
}

#[test]
fn malformed_json_is_distinct_from_truncation() {
    for bytes in [b"{".as_slice(), b"{} trailing", b"\xff", b""] {
        assert!(matches!(
            result(bytes).complete_json(),
            Err(CompleteJsonError::InvalidJson(_))
        ));
    }
}

#[test]
fn incomplete_and_separate_capture_are_not_parsed() {
    let mut r = result(b"{}");
    r.still_running = true;
    assert_eq!(r.complete_json().unwrap_err().code(), "incomplete_capture");
    r.still_running = false;
    r.capture = Capture::Separate;
    assert_eq!(r.complete_json().unwrap_err().code(), "unsupported_capture");
}

#[test]
fn require_ok_returns_original_result_even_if_output_truncated() {
    let mut r = result(b"{}");
    r.code = Some(7); // accepted exit code determined by the runner
    r.truncated = true;
    assert!(std::ptr::eq(require_ok(&r).unwrap(), &r));
}

#[test]
fn require_ok_maps_every_non_success_and_preserves_result() {
    for (outcome, code) in [
        (Outcome::Failed, "failed"),
        (Outcome::Timeout, "timeout"),
        (Outcome::Cancelled, "cancelled"),
        (Outcome::TimeoutPending, "timeout_pending"),
        (Outcome::CancellationPending, "cancellation_pending"),
        (Outcome::BackendError, "backend_error"),
    ] {
        let mut r = result(b"{}");
        r.outcome = outcome;
        let fault = r.require_ok().unwrap_err();
        assert_eq!(fault.code, code);
        assert!(std::ptr::eq(fault.result, &r));
        assert_eq!(
            fault.to_string(),
            format!("Backend command did not succeed. ({code})")
        );
        // JSON completeness and command success are separate checks.
        assert_eq!(r.complete_json().unwrap(), json!({}));
    }
}

#[test]
fn command_debug_never_exposes_captured_stdout_or_stderr() {
    let mut r = result(b"private prompt fixture");
    r.stderr = b"sensitive diagnostic fixture".to_vec();
    r.total_bytes += r.stderr.len();
    r.capture = Capture::Separate;
    r.outcome = Outcome::Failed;
    r.code = Some(7);

    let stdout_bytes = format!("{:?}", r.stdout);
    let stderr_bytes = format!("{:?}", r.stderr);
    let fault = r.require_ok().unwrap_err();
    for diagnostic in [format!("{r:?}"), format!("{fault:?}"), fault.to_string()] {
        assert!(!diagnostic.contains("private prompt fixture"));
        assert!(!diagnostic.contains("sensitive diagnostic fixture"));
        assert!(
            !diagnostic.contains(&stdout_bytes),
            "stdout leaked to diagnostics"
        );
        assert!(
            !diagnostic.contains(&stderr_bytes),
            "stderr leaked to diagnostics"
        );
    }

    // Explicit access still returns the streams for the authorized caller.
    assert_eq!(fault.result.stdout, b"private prompt fixture");
    assert_eq!(fault.result.stderr, b"sensitive diagnostic fixture");
}
