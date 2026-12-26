//! Explicit lifecycle; signal handling must be installed by the owning runtime.
use crate::auth::private_paths;
use serde::{Deserialize, Serialize};
use std::{
    io::{self, Read},
    path::PathBuf,
    time::{SystemTime, UNIX_EPOCH},
};
#[derive(Serialize, Deserialize)]
struct State {
    pid: u32,
    create_time: f64,
    started: f64,
    last_action: String,
    last_ts: f64,
}
fn now() -> io::Result<f64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .map_err(io::Error::other)
}
pub fn sanitize_action(action: &str) -> String {
    action
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(*c, ':' | '_' | '.' | '-'))
        .take(64)
        .collect()
}
pub struct Beacon {
    path: Option<PathBuf>,
    state: State,
    cleanups: Vec<Box<dyn FnOnce() + Send>>,
}
impl Beacon {
    /// The caller supplies verified process creation time (not startup time).
    pub fn init(path: PathBuf, create_time: f64) -> io::Result<Self> {
        let mut b = Self::arm(create_time)?;
        b.path = Some(path);
        b.write()?;
        Ok(b)
    }
    pub fn arm(create_time: f64) -> io::Result<Self> {
        if !create_time.is_finite() || create_time < 0.0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Invalid process creation time",
            ));
        }
        Ok(Self {
            path: None,
            state: State {
                pid: std::process::id(),
                create_time,
                started: now()?,
                last_action: String::new(),
                last_ts: 0.0,
            },
            cleanups: Vec::new(),
        })
    }
    pub fn on_shutdown(&mut self, f: impl FnOnce() + Send + 'static) {
        self.cleanups.push(Box::new(f));
    }
    fn write(&self) -> io::Result<()> {
        if let Some(path) = &self.path {
            private_paths::atomic_write_private(
                path,
                &serde_json::to_vec(&self.state).map_err(io::Error::other)?,
            )?;
        }
        Ok(())
    }
    pub fn touch(&mut self, action: &str) -> io::Result<()> {
        if self.path.is_some() {
            self.state.last_action = sanitize_action(action);
            self.state.last_ts = now()?;
            self.write()?;
        }
        Ok(())
    }
    pub fn shutdown(&mut self) -> io::Result<()> {
        while let Some(f) = self.cleanups.pop() {
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f));
        }
        if let Some(path) = self.path.take() {
            let mut bytes = Vec::new();
            match private_paths::open_private_file(&path, libc::O_RDONLY, 0o600) {
                Ok(f) => {
                    f.take(16384).read_to_end(&mut bytes)?;
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
                Err(e) => return Err(e),
            }
            let value: serde_json::Value = match serde_json::from_slice(&bytes) {
                Ok(v) => v,
                Err(_) => return Ok(()),
            };
            if value.get("pid").and_then(serde_json::Value::as_u64)
                == Some(u64::from(self.state.pid))
                && value.get("create_time").and_then(serde_json::Value::as_f64)
                    == Some(self.state.create_time)
            {
                match std::fs::remove_file(path) {
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                    r => r?,
                }
            }
        }
        Ok(())
    }
}
impl Drop for Beacon {
    fn drop(&mut self) {
        let _ = self.shutdown();
    }
}
