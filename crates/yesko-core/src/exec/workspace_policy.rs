use serde_json::Value;
use std::{
    fs::OpenOptions,
    io::{self, Read},
    os::unix::fs::OpenOptionsExt,
    path::{Component, Path, PathBuf},
};

pub const PRIVATE_WEB_STATE: &str = ".yesko-web-private";

pub fn is_private_web_state(path: &Path) -> bool {
    path.components()
        .any(|part| part.as_os_str() == PRIVATE_WEB_STATE)
}

pub fn state_can_be_inside_root(root: &Path, state: &Path) -> bool {
    root == Path::new("/") && is_private_web_state(state)
}

/// Lexical deny policy for logical paths in the isolated owner filesystem-root
/// profile. Callers must also verify canonical names and filesystem identity.
/// This filters typed path operations and explicit working directories; it
/// is not a sandbox for programs running as the desktop account.
pub fn is_isolated_owner_private_path(path: &Path) -> bool {
    const PROTECTED: &[&str] = &[
        "/etc/yesko-secure-tunnel",
        "/etc/yesko-secure-worker",
        "/etc/systemd/system/yesko-secure-tunnel.service",
        "/etc/systemd/system/yesko-secure-tunnel.socket",
        "/etc/systemd/system/yesko-secure-worker.service",
        "/etc/systemd/user/yesko-secure-tunnel.socket",
        "/etc/systemd/user/yesko-secure-worker.service",
        "/etc/tmpfiles.d/yesko-secure-tunnel.conf",
        "/usr/local/libexec/yesko-secure-tunnel",
        "/run/yesko-secure-tunnel",
        "/run/yesko-secure-supervisor",
        "/run/credentials",
        "/proc",
        "/sys",
        "/dev",
    ];
    !path.is_absolute()
        || path.components().any(|part| part == Component::ParentDir)
        || PROTECTED.iter().any(|prefix| path.starts_with(prefix))
        || crate::exec::search::is_sensitive_workspace_path(path)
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
    fn isolated_owner_private_paths_use_exact_components_and_keep_ordinary_paths() {
        for blocked in [
            "/etc/yesko-secure-tunnel",
            "/etc/yesko-secure-worker/profile.json",
            "/etc/systemd/system/yesko-secure-worker.service",
            "/usr/local/libexec/yesko-secure-tunnel/Yesko",
            "/run/yesko-secure-supervisor/health-url",
            "/run/yesko-secure-tunnel/worker.sock",
            "/run/credentials/example",
            "/proc",
            "/dev/null",
            "/sys/kernel",
            "/home/owner/.yesko-web-private/socket",
            "/home/owner/.config/gh/hosts.yml",
            "/tmp/../dev/null",
            "ordinary-relative",
        ] {
            assert!(
                is_isolated_owner_private_path(Path::new(blocked)),
                "{blocked}"
            );
        }
        for ordinary in [
            "/",
            "/mnt/work",
            "/home/owner/projects/demo.txt",
            "/etc/yesko-secure-tunnel-notes",
            "/run/yesko-secure-tunnelized",
            "/devlog",
        ] {
            assert!(
                !is_isolated_owner_private_path(Path::new(ordinary)),
                "{ordinary}"
            );
        }
    }

    #[test]
    fn migrated_user_service_and_bootstrap_paths_stay_private_without_hiding_neighbors() {
        for blocked in [
            "/etc/systemd/user/yesko-secure-tunnel.socket",
            "/etc/systemd/user/yesko-secure-worker.service",
            "/etc/tmpfiles.d/yesko-secure-tunnel.conf",
            "/etc/yesko-secure-worker/transport.json",
            "/run/yesko-secure-tunnel/owner/mcp.sock",
            "/etc/systemd/system/yesko-secure-tunnel.socket",
            "/etc/systemd/system/yesko-secure-worker.service",
            "/etc/systemd/system/yesko-secure-tunnel.service",
        ] {
            assert!(
                is_isolated_owner_private_path(Path::new(blocked)),
                "{blocked}"
            );
        }
        for ordinary in [
            "/etc/systemd/user/ordinary.service",
            "/etc/tmpfiles.d/ordinary.conf",
            "/etc/systemd/user/yesko-secure-tunnel.socket-notes",
            "/etc/systemd/user/yesko-secure-worker.service-notes",
            "/etc/tmpfiles.d/yesko-secure-tunnel.conf-notes",
        ] {
            assert!(
                !is_isolated_owner_private_path(Path::new(ordinary)),
                "{ordinary}"
            );
        }
    }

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
