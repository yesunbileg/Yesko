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

/// Keep the Local IPC endpoint outside a normal Web workspace. Filesystem-root
/// Web has no outside path; permit only the exact directory that the Web
/// file and search surfaces already exclude by component. This is a lexical
/// admission rule, not a Unix permission or shell sandbox. The host must still
/// verify owner-private, nonsymlink ancestors and the socket peer separately.
pub fn web_allows_local_socket(workspace: &Path, socket: &Path) -> bool {
    if !workspace.is_absolute()
        || !socket.is_absolute()
        || socket.file_name().is_none()
        || [workspace, socket].iter().any(|path| {
            path.components()
                .any(|part| part == std::path::Component::ParentDir)
        })
    {
        return false;
    }
    if workspace == Path::new("/") {
        return socket.parent().and_then(Path::file_name)
            == Some(std::ffi::OsStr::new(PRIVATE_WEB_STATE));
    }
    !socket.starts_with(workspace)
}

#[derive(Debug)]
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
        Self::parse(&bytes).map(Some)
    }

    pub fn parse(bytes: &[u8]) -> io::Result<Self> {
        let invalid = || io::Error::new(io::ErrorKind::InvalidData, "Invalid workspace policy");
        let policy: Value = serde_json::from_slice(bytes).map_err(|_| invalid())?;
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
        Ok(Self {
            allowed_directories,
            blocked_commands,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn root_web_socket_requires_the_exact_reserved_parent() {
        let root = Path::new("/");
        for candidate in [
            "/run/user/1000/yesko.sock",
            "/run/user/1000/.yesko-web-private-copy/yesko.sock",
            "/run/user/1000/.YESKO-WEB-PRIVATE/yesko.sock",
            "/run/user/1000/.yesko-web-private",
            "/run/user/1000/.yesko-web-private/subdir/yesko.sock",
            "/run/user/1000/.yesko-web-private/../yesko.sock",
            ".yesko-web-private/yesko.sock",
        ] {
            assert!(!web_allows_local_socket(root, Path::new(candidate)));
        }
        let socket = Path::new("/run/user/1000/.yesko-web-private/yesko.sock");
        assert!(web_allows_local_socket(root, socket));
        assert!(is_private_web_state(socket));
    }

    #[test]
    fn root_web_socket_keeps_narrow_workspace_disjointness() {
        let root = Path::new("/workspace");
        assert!(web_allows_local_socket(
            root,
            Path::new("/runtime/yesko.sock")
        ));
        for candidate in [
            "/workspace/yesko.sock",
            "/workspace/.yesko-web-private/yesko.sock",
            "/other/../workspace/yesko.sock",
        ] {
            assert!(!web_allows_local_socket(root, Path::new(candidate)));
        }
        assert!(!web_allows_local_socket(
            Path::new("workspace"),
            Path::new("/runtime/yesko.sock"),
        ));
    }
}
