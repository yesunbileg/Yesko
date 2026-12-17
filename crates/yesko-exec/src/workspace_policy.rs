use serde_json::Value;
use std::{
    fs::OpenOptions,
    io::{self, Read},
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
};

pub const PRIVATE_WEB_STATE: &str = ".yesko-web-private";

pub fn is_private_web_state(path: &Path) -> bool {
    path.components()
        .any(|part| part.as_os_str() == PRIVATE_WEB_STATE)
}

pub fn state_can_be_inside_root(root: &Path, state: &Path) -> bool {
    root == Path::new("/") && is_private_web_state(state)
}

pub struct WorkspacePolicy {
    pub allowed_directories: Vec<PathBuf>,
    pub blocked_commands: Vec<String>,
}

pub fn configured_path() -> Option<PathBuf> {
    // Keep an explicitly configured policy active across upgrades.
    ["YESKO_WORKSPACE_POLICY_FILE", "UD_SHARED_POLICY_FILE"]
        .into_iter()
        .find_map(|key| std::env::var_os(key).filter(|p| !p.is_empty()))
        .map(PathBuf::from)
}

impl WorkspacePolicy {
    pub fn read(path: &Path) -> io::Result<Option<Self>> {
        const CAP: u64 = 256 * 1024;
        let invalid = || io::Error::new(io::ErrorKind::InvalidData, "Invalid workspace policy");
        let file = match OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(path)
        {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        let metadata = file.metadata()?;
        if !metadata.is_file() || metadata.len() > CAP {
            return Err(invalid());
        }
        let mut bytes = Vec::new();
        file.take(CAP + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > CAP {
            return Err(invalid());
        }
        let policy: Value = serde_json::from_slice(&bytes).map_err(|_| invalid())?;
        let allowed_directories = policy["allowedDirectories"]
            .as_array()
            .filter(|items| (1..=8).contains(&items.len()))
            .ok_or_else(invalid)?
            .iter()
            .map(|item| {
                item.as_str()
                    .map(PathBuf::from)
                    .filter(|p| p.is_absolute())
                    .ok_or_else(invalid)
            })
            .collect::<io::Result<_>>()?;
        let blocked_commands = policy["blockedCommands"]
            .as_array()
            .ok_or_else(invalid)?
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect();
        Ok(Some(Self {
            allowed_directories,
            blocked_commands,
        }))
    }
}
