use super::*;
use crate::server::{build_local_registry, build_web_registry, web_capability, ServerConfig};
use std::{
    os::unix::fs::PermissionsExt,
    sync::{mpsc::Receiver, RwLock},
};

#[derive(Debug, Eq, PartialEq)]
enum Trace {
    Start(String),
    End(String),
}

fn fixture(acknowledge: bool) -> (tempfile::TempDir, ServerConfig, Receiver<Trace>) {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    let (tx, trace) = mpsc::channel();
    let mut cfg = ServerConfig::new(&root, &root);
    cfg.shared_gate = Some(Arc::new(RwLock::new(())));
    cfg.local_clipboard = Some(Arc::new(LocalClipboard::new(move |text, cancel, ready| {
        tx.send(Trace::Start(text.to_owned())).unwrap();
        if text == "refuse" {
            return Err(ClipboardError::SeatUnavailable);
        }
        if acknowledge {
            ready.send(()).unwrap();
        }
        let until = Instant::now() + Duration::from_secs(3);
        while !cancel.load(Ordering::Acquire) && Instant::now() < until {
            thread::sleep(Duration::from_millis(1));
        }
        tx.send(Trace::End(text.to_owned())).unwrap();
        if acknowledge {
            Ok(OfferEnd::Cancelled)
        } else {
            Err(ClipboardError::Cancelled)
        }
    })));
    (dir, cfg, trace)
}

const TRACE_TIMEOUT: Duration = Duration::from_secs(2);

#[test]
fn local_clipboard_is_opt_in_and_web_cannot_discover_or_grant_it() {
    let (_dir, cfg, trace) = fixture(true);
    let mut default = cfg.clone();
    default.local_clipboard = None;
    let local = build_local_registry(default).unwrap();
    let tools = local.descriptors();
    assert_eq!(tools.len(), 14);
    assert!(!tools.iter().any(|d| d["name"] == ID));
    assert!(web_capability(ID).is_none());

    let local = build_local_registry(cfg.clone()).unwrap();
    let tools = local.descriptors();
    assert_eq!(tools.len(), 15);
    let clipboard = tools.iter().find(|d| d["name"] == ID).unwrap();
    assert_eq!(clipboard["annotations"]["readOnlyHint"], false);
    assert_eq!(clipboard["annotations"]["destructiveHint"], true);
    let grouped = crate::grouped::catalog(true, local.descriptors());
    assert_eq!(grouped.len(), 5);
    assert!(grouped.contains(clipboard));
    let web = build_web_registry(cfg).unwrap();
    assert_eq!(web.descriptors().len(), 34);
    assert!(!web.descriptors().iter().any(|d| d["name"] == ID));
    assert!(trace.try_recv().is_err());
}

#[test]
fn local_clipboard_validates_before_shared_mutation_dispatch() {
    let (_dir, cfg, trace) = fixture(true);
    let gate = cfg.shared_gate.as_ref().unwrap().clone();
    let local = build_local_registry(cfg).unwrap();
    for invalid in [
        json!({"text":""}),
        json!({"text":"canary\u{0000}hidden"}),
        json!({"text":"é".repeat(MAX_TEXT_BYTES)}),
        json!({"text":"valid","seat":"other"}),
        json!({"text":"valid","action":"read"}),
    ] {
        assert_eq!(
            local.invoke_tool(ID, invalid, Arc::new(AtomicBool::new(false))),
            Err(ToolFailure::InvalidArguments)
        );
    }

    let exclusive = gate.read().unwrap();
    assert_eq!(
        local.invoke_tool(
            ID,
            json!({"text":"valid"}),
            Arc::new(AtomicBool::new(false))
        ),
        Err(ToolFailure::External("Yesko execution is busy."))
    );
    assert!(trace.try_recv().is_err());
    drop(exclusive);
}

#[test]
fn local_clipboard_source_survives_sessions_and_is_joined_on_replacement_or_stop() {
    let (_dir, cfg, trace) = fixture(true);
    let call = |session: &Registry, text| {
        session.invoke_tool(ID, json!({"text":text}), Arc::new(AtomicBool::new(false)))
    };
    let first = build_local_registry(cfg.clone()).unwrap();
    let result = call(&first, "original").unwrap();
    assert!(!result.to_string().contains("original"));
    assert_eq!(
        trace.recv_timeout(TRACE_TIMEOUT),
        Ok(Trace::Start("original".into()))
    );
    drop(first);
    assert!(
        trace.try_recv().is_err(),
        "session end must not discard the source"
    );

    let second = build_local_registry(cfg.clone()).unwrap();
    assert!(call(&second, "refuse").is_err());
    assert_eq!(
        trace.recv_timeout(TRACE_TIMEOUT),
        Ok(Trace::Start("refuse".into()))
    );
    assert!(
        trace.try_recv().is_err(),
        "failed replacement must leave the old source"
    );

    call(&second, "replacement").unwrap();
    assert_eq!(
        trace.recv_timeout(TRACE_TIMEOUT),
        Ok(Trace::Start("replacement".into()))
    );
    assert_eq!(
        trace.recv_timeout(TRACE_TIMEOUT),
        Ok(Trace::End("original".into()))
    );
    drop(second);
    assert!(trace.try_recv().is_err());
    drop(cfg);
    assert_eq!(
        trace.recv_timeout(TRACE_TIMEOUT),
        Ok(Trace::End("replacement".into()))
    );
}

#[test]
fn local_clipboard_cancel_before_ack_joins_pending_worker() {
    let (_dir, cfg, trace) = fixture(false);
    let local = build_local_registry(cfg).unwrap();
    let cancel = Arc::new(AtomicBool::new(false));
    let request_cancel = Arc::clone(&cancel);
    let request =
        thread::spawn(move || local.invoke_tool(ID, json!({"text":"pending"}), request_cancel));
    assert_eq!(
        trace.recv_timeout(TRACE_TIMEOUT),
        Ok(Trace::Start("pending".into()))
    );
    cancel.store(true, Ordering::Release);
    assert_eq!(request.join().unwrap(), Err(ToolFailure::PossiblyCompleted));
    assert_eq!(
        trace.recv_timeout(TRACE_TIMEOUT),
        Ok(Trace::End("pending".into()))
    );
}

#[test]
fn local_clipboard_config_is_owner_only_and_rejects_extra_fields() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().canonicalize().unwrap().join("clipboard.json");
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let valid = r#"{"runtime_dir":"/run/user/1000","display":"wayland-1","seat":"seat0"}"#;
    std::fs::write(&path, valid).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert!(LocalClipboard::from_file(&path).is_ok());
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
    assert!(LocalClipboard::from_file(&path).is_err());
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(LocalClipboard::from_file(&path).is_err());
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let extra = valid.replace("}", ",\"allow_read\":true}");
    std::fs::write(&path, extra).unwrap();
    assert!(LocalClipboard::from_file(&path).is_err());
}
