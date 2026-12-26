use serde_json::Value;
use std::{
    io,
    path::{Path, PathBuf},
};
pub fn shared_policy_file(module_file: &Path) -> io::Result<PathBuf> {
    let root = module_file
        .parent()
        .and_then(Path::parent)
        .and_then(Path::parent)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "Missing repository root"))?;
    Ok(root.join("runtime/remote-workflows/security-policy.json"))
}
pub fn remote_mcp_resource(status: &Value) -> io::Result<String> {
    let failure = || io::Error::new(io::ErrorKind::NotConnected, "Tailscale must be connected");
    if status.get("BackendState").and_then(Value::as_str) != Some("Running") {
        return Err(failure());
    }
    let dns = status
        .pointer("/Self/DNSName")
        .and_then(Value::as_str)
        .ok_or_else(failure)?;
    let dns = dns.strip_suffix('.').unwrap_or(dns);
    let labels: Vec<_> = dns.split('.').collect();
    if labels.len() != 4
        || labels[2..] != ["ts", "net"]
        || !labels[..2].iter().all(|s| {
            !s.is_empty()
                && s.bytes()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
        })
    {
        return Err(failure());
    }
    Ok(format!("https://{dns}/mcp"))
}
