//! This source can only be exposed through an owner-configured Local daemon.
//! Its worker outlives the requesting session, not the daemon. No paste/read.
use crate::dispatch::{CallContext, Registry, Tool, ToolFailure};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    io::{self, Read},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc::{self, RecvTimeoutError, Sender},
        Arc, Mutex,
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};
use yesko_core::auth::private_paths::{open_private_file, verify_private_parent};
use yesko_core::contract::mcp::text_result;
use yesko_core::platform::clipboard::{
    Error as ClipboardError, NativeClipboard, OfferEnd, MAX_TEXT_BYTES,
};

pub(crate) const ID: &str = "clipboard_write";
const CONFIG_LIMIT: u64 = 4096;
const ACK_TIMEOUT: Duration = Duration::from_secs(4);
const POLL: Duration = Duration::from_millis(10);

type Launcher =
    dyn Fn(&str, Arc<AtomicBool>, Sender<()>) -> Result<OfferEnd, ClipboardError> + Send + Sync;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfigFile {
    runtime_dir: PathBuf,
    display: String,
    seat: String,
}

pub(crate) struct LocalClipboard {
    launch: Arc<Launcher>,
    retained: Mutex<Option<Offer>>,
}

impl std::fmt::Debug for LocalClipboard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalClipboard").finish_non_exhaustive()
    }
}

struct Offer {
    cancel: Arc<AtomicBool>,
    job: Option<JoinHandle<Result<OfferEnd, ClipboardError>>>,
}

impl Drop for Offer {
    fn drop(&mut self) {
        if let Some(job) = self.job.take() {
            self.cancel.store(true, Ordering::Release);
            let _ = job.join();
        }
    }
}

impl Offer {
    fn unacknowledged(mut self) -> ToolFailure {
        // The readiness sender is already disconnected. Read only static
        // result codes, not text or compositor diagnostics.
        match self.job.take().and_then(|job| job.join().ok()) {
            Some(Err(err)) => backend_failure(err),
            _ => ToolFailure::PossiblyCompleted,
        }
    }
}

impl LocalClipboard {
    fn new(
        launch: impl Fn(&str, Arc<AtomicBool>, Sender<()>) -> Result<OfferEnd, ClipboardError>
            + Send
            + Sync
            + 'static,
    ) -> Self {
        Self {
            launch: Arc::new(launch),
            retained: Mutex::new(None),
        }
    }

    pub(crate) fn from_file(path: &Path) -> io::Result<Self> {
        if !path.is_absolute() {
            return Err(invalid("Local clipboard config path must be absolute"));
        }
        verify_private_parent(path)?;
        let mut bytes = Vec::new();
        open_private_file(path, libc::O_RDONLY, 0o600)?
            .take(CONFIG_LIMIT + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() as u64 > CONFIG_LIMIT {
            return Err(invalid("Local clipboard config is too large"));
        }
        let cfg: ConfigFile = serde_json::from_slice(&bytes)
            .map_err(|_| invalid("invalid Local clipboard config"))?;
        NativeClipboard::new(&cfg.runtime_dir, &cfg.display, &cfg.seat)
            .map_err(|_| invalid("invalid owner-configured Local clipboard endpoint"))?;

        // Each source owns its data-control connection. There is only one
        // retained source and at most one replacement being established.
        Ok(Self::new(move |text, cancel, ready| {
            NativeClipboard::new(&cfg.runtime_dir, &cfg.display, &cfg.seat)?
                .offer_text(text, cancel, ready)
        }))
    }

    fn write(&self, text: String, context: &CallContext) -> Result<(), ToolFailure> {
        let mut current = self
            .retained
            .try_lock()
            .map_err(|_| ToolFailure::External("Local clipboard is busy."))?;
        if context.is_cancelled() {
            return Err(ToolFailure::PossiblyCompleted);
        }

        let (ready, receive) = mpsc::channel();
        let cancel = context.shared_cancellation();
        let worker_cancel = Arc::clone(&cancel);
        let launch = Arc::clone(&self.launch);
        let job = thread::Builder::new()
            .name("yesko-local-clipboard".into())
            .spawn(move || launch(&text, worker_cancel, ready))
            .map_err(|_| ToolFailure::Backend)?;
        let offer = Offer {
            cancel,
            job: Some(job),
        };
        let deadline = Instant::now() + ACK_TIMEOUT;
        loop {
            if context.is_cancelled() || Instant::now() >= deadline {
                // Drop signals cancellation and waits for the bounded worker.
                return Err(ToolFailure::PossiblyCompleted);
            }
            match receive.recv_timeout(POLL) {
                Ok(()) => break,
                Err(RecvTimeoutError::Timeout) => continue,
                Err(RecvTimeoutError::Disconnected) => return Err(offer.unacknowledged()),
            }
        }
        if context.is_cancelled() {
            return Err(ToolFailure::PossiblyCompleted);
        }
        // Replace only after the compositor processed the new source. The old
        // connection closes without ever clearing the new clipboard selection.
        drop(current.replace(offer));
        Ok(())
    }
}

fn invalid(detail: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, detail)
}

fn backend_failure(err: ClipboardError) -> ToolFailure {
    match err {
        ClipboardError::InvalidText => ToolFailure::InvalidArguments,
        ClipboardError::Uncertain | ClipboardError::Cancelled => ToolFailure::PossiblyCompleted,
        ClipboardError::UntrustedDisplay | ClipboardError::InvalidEndpoint => {
            ToolFailure::External("The configured Local Wayland clipboard display is unavailable.")
        }
        ClipboardError::SeatUnavailable | ClipboardError::ProtocolUnavailable => {
            ToolFailure::External(
                "The configured Local clipboard seat or data-control is unavailable.",
            )
        }
        ClipboardError::Timeout => ToolFailure::External("Local clipboard setup timed out."),
        ClipboardError::Busy => ToolFailure::External("Local clipboard is busy."),
        ClipboardError::Protocol => ToolFailure::Backend,
    }
}

fn text(args: &Value) -> Result<&str, ToolFailure> {
    args.as_object()
        .filter(|obj| obj.len() == 1)
        .and_then(|obj| obj.get("text"))
        .and_then(Value::as_str)
        .filter(|text| !text.is_empty() && text.len() <= MAX_TEXT_BYTES && !text.contains('\0'))
        .ok_or(ToolFailure::InvalidArguments)
}

pub(crate) fn register(
    registry: &mut Registry,
    clipboard: Arc<LocalClipboard>,
) -> Result<(), &'static str> {
    registry.register(Tool::new(
        json!({
            "name":ID,
            "description":"Replace the owner-configured Local regular clipboard with explicit UTF-8 text (up to 4096 bytes). Does not read the clipboard or paste.",
            "annotations":{"readOnlyHint":false,"destructiveHint":true,"idempotentHint":false,"openWorldHint":false},
            "inputSchema":{
                "type":"object","additionalProperties":false,"required":["text"],
                "properties":{"text":{"type":"string","minLength":1,"maxLength":MAX_TEXT_BYTES}}
            }
        }),
        |args| text(args).map(|_| ()),
        move |args, context| {
            clipboard.write(text(&args)?.to_owned(), context)?;
            Ok(text_result("Clipboard text offered to the configured Local seat for up to 60 seconds."))
        },
    )?)
}

#[cfg(test)]
mod tests;
