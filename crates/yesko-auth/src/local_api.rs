use crate::private_paths;
use std::{
    io::{self, Read},
    path::{Path, PathBuf},
};
use subtle::ConstantTimeEq;
pub fn token_path(home: &Path, node_env: Option<&str>, test_root: Option<&Path>) -> PathBuf {
    let base = if node_env == Some("test") {
        test_root.filter(|p| !p.as_os_str().is_empty())
    } else {
        None
    };
    base.map(Path::to_path_buf)
        .unwrap_or_else(|| home.join(".local/state/universal-developer"))
        .join("local-api-token")
}
fn valid(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
pub fn local_api_token(path: &Path, create: bool) -> io::Result<String> {
    if create {
        private_paths::private_dir_recursive(
            path.parent().ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "Missing token parent")
            })?,
        )?;
        let mut bytes = [0u8; 32];
        getrandom::getrandom(&mut bytes)
            .map_err(|_| io::Error::other("OS randomness unavailable"))?;
        let mut value = String::with_capacity(65);
        use std::fmt::Write;
        for b in bytes {
            write!(&mut value, "{b:02x}")
                .map_err(|_| io::Error::other("Credential encoding failed"))?;
        }
        value.push('\n');
        private_paths::publish_private(path, value.as_bytes())?;
    }
    let mut data = String::new();
    private_paths::open_private_file(path, libc::O_RDONLY, 0o600)?
        .take(4097)
        .read_to_string(&mut data)?;
    let key = data.trim();
    if data.len() > 4096 || !valid(key) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Invalid local API credential",
        ));
    }
    Ok(key.into())
}
pub fn has_local_api_token(header: &str, expected: &str) -> bool {
    valid(header) && valid(expected) && bool::from(header.as_bytes().ct_eq(expected.as_bytes()))
}
