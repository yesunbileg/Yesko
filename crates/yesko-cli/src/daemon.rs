//! Foreground Yesko core process. No automatic tunnel or service changes.
use std::{
    ffi::OsString,
    io,
    path::PathBuf,
    process::ExitCode,
    sync::atomic::{AtomicBool, Ordering},
};
use yesko_daemon::{
    daemon::{prepare_default_socket, Daemon},
    server::{admit_mcp_root, ServerConfig},
};

const HELP: &str = "Yesko native daemon
Usage: Yesko daemon --root ABSOLUTE_DIRECTORY [--socket ABSOLUTE_SOCKET] [--web-config PRIVATE_JSON] [--clipboard-config PRIVATE_JSON]
The optional clipboard config requires native-clipboard at build time and enables only Local write.
Local only unless Web config is supplied; Web remains authenticated and loopback-only.
Default Local socket: $XDG_RUNTIME_DIR/.yesko-web-private/yesko.sock.";

static STOP: AtomicBool = AtomicBool::new(false);

extern "C" fn stop_daemon(_: libc::c_int) {
    STOP.store(true, Ordering::Release);
}

fn install_stop_handlers() -> io::Result<()> {
    // SAFETY: sigaction is a valid zeroed C struct; sigemptyset initializes
    // the mask and all installed handlers only store to a lock-free flag.
    unsafe {
        let mut action: libc::sigaction = std::mem::zeroed();
        action.sa_sigaction = stop_daemon as *const () as libc::sighandler_t;
        if libc::sigemptyset(&mut action.sa_mask) != 0 {
            return Err(io::Error::last_os_error());
        }
        for signal in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
            if libc::sigaction(signal, &action, std::ptr::null_mut()) != 0 {
                return Err(io::Error::last_os_error());
            }
        }
    }
    Ok(())
}

fn run(mut args: impl Iterator<Item = OsString>) -> Result<(), String> {
    let mut root = None;
    let mut socket = None;
    let mut web = None;
    let mut clipboard = None;
    while let Some(flag) = args.next() {
        if flag == "--help" || flag == "-h" {
            println!("{HELP}");
            return Ok(());
        }
        let value = args.next().map(PathBuf::from).ok_or(HELP)?;
        if !value.is_absolute() {
            return Err("all directory, socket, and config paths must be absolute".into());
        }
        match flag.to_str() {
            Some("--root") if root.is_none() => root = Some(value),
            Some("--socket") if socket.is_none() => socket = Some(value),
            Some("--web-config") if web.is_none() => web = Some(value),
            Some("--clipboard-config") if clipboard.is_none() => clipboard = Some(value),
            _ => return Err(HELP.into()),
        }
    }
    let root = admit_mcp_root(&root.ok_or(HELP)?)?;
    let socket = match socket {
        Some(path) => path,
        None => prepare_default_socket().map_err(|e| e.to_string())?,
    };
    install_stop_handlers().map_err(|e| e.to_string())?;
    let config = ServerConfig::local(root);
    let daemon = match clipboard {
        Some(path) => Daemon::bind_with_local_clipboard(config, &socket, web.as_deref(), &path),
        None => Daemon::bind(config, &socket, web.as_deref()),
    }
    .map_err(|e| e.to_string())?;
    if let Some(addr) = daemon.web_addr().map_err(|e| e.to_string())? {
        eprintln!("LISTEN {addr}");
    }
    daemon.run(&STOP).map_err(|e| e.to_string())
}

pub(super) fn main(args: impl Iterator<Item = OsString>) -> ExitCode {
    match run(args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("Yesko daemon: {error}");
            ExitCode::FAILURE
        }
    }
}
