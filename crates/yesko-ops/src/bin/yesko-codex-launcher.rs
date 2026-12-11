//! Linux Codex plugin launcher. The selected runtime replaces this process.
use std::env;
use std::fs::{self, File, Metadata};
use std::io::{self, Read};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{self, Command};

// Inode identity catches aliases, but not a launcher installed by copying it.
// Compare only equal-sized files, in bounded chunks; never load a runtime into memory.
fn identical_bytes(path: &Path, own_path: &Path, len: u64) -> io::Result<bool> {
    let mut candidate = File::open(path)?;
    let mut launcher = File::open(own_path)?;
    let mut left = len;
    let mut a = [0_u8; 8192];
    let mut b = [0_u8; 8192];
    while left != 0 {
        let n = left.min(a.len() as u64) as usize;
        candidate.read_exact(&mut a[..n])?;
        launcher.read_exact(&mut b[..n])?;
        if a[..n] != b[..n] {
            return Ok(false);
        }
        left -= n as u64;
    }
    // Verify both files end at the observed size.
    Ok(candidate.read(&mut a[..1])? == 0 && launcher.read(&mut b[..1])? == 0)
}

fn executable(path: &Path, own_path: &Path, own: &Metadata) -> bool {
    fs::metadata(path).is_ok_and(|metadata| {
        metadata.is_file()
            && metadata.permissions().mode() & 0o111 != 0
            && (metadata.dev(), metadata.ino()) != (own.dev(), own.ino())
            // A same-size file we cannot compare is not safe to select: it may
            // be an unreadable copy of this launcher. Fail closed in that case.
            && (metadata.len() != own.len()
                || identical_bytes(path, own_path, own.len()).is_ok_and(|same| !same))
    })
}

fn absolute(path: &Path) -> io::Result<PathBuf> {
    if path.is_absolute() {
        Ok(path.to_owned())
    } else {
        Ok(env::current_dir()?.join(path))
    }
}

fn select_runtime(own_path: &Path, own: &Metadata) -> Result<PathBuf, &'static str> {
    if let Some(value) = env::var_os("OMNIMCP_BIN").filter(|value| !value.is_empty()) {
        let error = "OMNIMCP_BIN must name a runtime executable, not this launcher";
        let path = absolute(Path::new(&value)).map_err(|_| error)?;
        return executable(&path, own_path, own)
            .then_some(path)
            .ok_or(error);
    }

    let path = env::var_os("PATH").unwrap_or_else(|| "/usr/bin:/bin".into());
    for name in ["OmniMCP", "omnimcp"] {
        for directory in env::split_paths(&path) {
            if let Ok(candidate) = absolute(&directory.join(name)) {
                if executable(&candidate, own_path, own) {
                    return Ok(candidate);
                }
            }
        }
    }
    Err("install OmniMCP or set OMNIMCP_BIN to its executable")
}

fn fail(message: &str, code: i32) -> ! {
    eprintln!("OmniMCP plugin: {message}");
    process::exit(code);
}

fn main() {
    let own_path = env::current_exe()
        .unwrap_or_else(|error| fail(&format!("cannot identify launcher: {error}"), 127));
    let own = fs::metadata(&own_path)
        .unwrap_or_else(|error| fail(&format!("cannot identify launcher: {error}"), 127));
    let runtime = select_runtime(&own_path, &own).unwrap_or_else(|message| fail(message, 127));
    // No shell parsing, output framing, environment rewriting or proxy process.
    let error = Command::new(runtime).args(env::args_os().skip(1)).exec();
    let code = if error.kind() == io::ErrorKind::NotFound {
        127
    } else {
        126
    };
    fail(&format!("cannot execute runtime: {error}"), code);
}
