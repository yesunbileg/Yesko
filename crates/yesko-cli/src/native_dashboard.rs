//! Native, read-only Yesko operator dashboard for Rust MCP, OmniMCP and UD.
//! Service status is observed via systemd; it does not imply a live MCP handshake.
//! Never starts, stops, modifies or authenticates a service.
use serde_json::{json, Value};
use std::{
    io::{self, Write},
    os::fd::AsRawFd,
    process::Command,
    time::{Duration, Instant},
};

const OMNI: &str = "omnimcp.service";
const UD_REMOTE: &str = "universal-developer-remote.service";
const UD_TUNNEL: &str = "universal-developer-personal-tunnel.service";

fn service_status(unit: &str) -> String {
    // Fixed unit constants only. No user arguments or shell interpretation.
    match Command::new("systemctl")
        .args(["--user", "is-active", unit])
        .output()
    {
        Ok(result) => {
            let value = String::from_utf8_lossy(&result.stdout);
            let word = value.trim();
            match word {
                "active" | "inactive" | "failed" | "activating" | "deactivating" => word.to_owned(),
                _ => "unknown".into(),
            }
        }
        Err(_) => "unavailable".into(),
    }
}

#[derive(Clone, Debug)]
pub struct Status {
    pub omnimcp: String,
    pub ud_remote: String,
    pub ud_tunnel: String,
}

impl Status {
    pub fn probe() -> Self {
        Self {
            omnimcp: service_status(OMNI),
            ud_remote: service_status(UD_REMOTE),
            ud_tunnel: service_status(UD_TUNNEL),
        }
    }
    pub fn json(&self) -> Value {
        json!({
            "product": "Yesko",
            "runtime": "Rust",
            "mcp": { "entrypoint": "Yesko mcp", "mode": "read-only preview", "production_deployed": false },
            "omnimcp": { "unit": OMNI, "service_state": self.omnimcp },
            "ud": {
                "remote": { "unit": UD_REMOTE, "service_state": self.ud_remote },
                "tunnel": { "unit": UD_TUNNEL, "service_state": self.ud_tunnel },
                "connection_verified": false
            },
            "note": "Service activity does not prove a live MCP or cloud connection."
        })
    }
    pub fn text(&self) -> String {
        format!(
            "Yesko | Rust MCP + OmniMCP + UD\n\
             Rust MCP   : read-only preview (Yesko mcp)\n\
             OmniMCP    : {} [{}]\n\
             UD remote  : {} [{}]\n\
             UD tunnel  : {} [{}]\n\
             Connection : not verified (service states only)\n\
             Production : unchanged\n",
            self.omnimcp, OMNI, self.ud_remote, UD_REMOTE, self.ud_tunnel, UD_TUNNEL
        )
    }
}

#[derive(Clone, Copy)]
enum Page {
    Home,
    Rust,
    Omni,
    Ud,
    Help,
}

fn content(page: Page, s: &Status) -> Vec<String> {
    let mut lines = vec![
        " YESKO   |   RUST / OMNIMCP / UNIVERSAL DEVELOPER ".into(),
        " ------------------------------------------------- ".into(),
    ];
    match page {
        Page::Home => {
            lines.extend([
                String::from(""),
                String::from("  [1] Rust MCP      native, read-only preview"),
                format!("  [2] OmniMCP       service: {}", s.omnimcp),
                format!(
                    "  [3] Universal Dev remote: {}  tunnel: {}",
                    s.ud_remote, s.ud_tunnel
                ),
                String::from(""),
                String::from("  Service status is not a live client handshake."),
                String::from("  Nothing is started, stopped, or replaced."),
            ]);
        }
        Page::Rust => {
            lines.extend([
                String::from(""),
                String::from(" RUST MCP  |  ready to launch, not a deployed service"),
                String::from(" Command: Yesko mcp --root /absolute/directory"),
                String::from(" Tools: machine_status, list_files, read_file, codex_usage"),
                String::from(" Mode: READ ONLY, no execute/write/delegate"),
                String::from(" Native operator dashboard: Yesko"),
            ]);
        }
        Page::Omni => {
            lines.extend([
                String::from(""),
                format!(" OMNIMCP SERVICE  |  {}", s.omnimcp),
                format!(" Unit: {OMNI}"),
                String::from(" Legacy worker remains in its existing runtime."),
                String::from(" Rust migration has NOT replaced this process."),
            ]);
        }
        Page::Ud => {
            lines.extend([
                String::from(""),
                format!(" UD REMOTE SERVICE  |  {}", s.ud_remote),
                format!(" Unit: {UD_REMOTE}"),
                String::from(""),
                format!(" UD PERSONAL TUNNEL |  {}", s.ud_tunnel),
                format!(" Unit: {UD_TUNNEL}"),
                String::from(""),
                String::from(" Cloud MCP connection not tested by this dashboard."),
                String::from(" Existing UD bridge remains untouched."),
            ]);
        }
        Page::Help => {
            lines.extend([
                String::from(""),
                String::from("  1   Rust MCP"),
                String::from("  2   OmniMCP service"),
                String::from("  3   Universal Developer services"),
                String::from("  r   Refresh observed status"),
                String::from("  h/? Help"),
                String::from("  0   Home"),
                String::from("  q   Exit"),
                String::from(""),
                String::from("  Yesko status --json    machine-readable status"),
                String::from("  Yesko mcp --root DIR  Rust MCP stdio entrypoint"),
            ]);
        }
    };
    lines.extend([
        String::new(),
        String::from(" 1 Rust | 2 OmniMCP | 3 UD | 0 Home | r Refresh | ? Help | q Exit"),
    ]);
    lines
}

fn draw(page: Page, status: &Status) -> io::Result<()> {
    let mut size: libc::winsize = unsafe { std::mem::zeroed() };
    let width = if unsafe { libc::ioctl(1, libc::TIOCGWINSZ, &mut size) } == 0 {
        usize::from(size.ws_col).max(30)
    } else {
        80
    };
    let height = usize::from(size.ws_row).max(8);
    let mut buffer = String::from("\x1b[H\x1b[2J");
    for row in content(page, status).into_iter().take(height) {
        let clean: String = row
            .chars()
            .take(width.saturating_sub(1))
            .map(|c| {
                if c.is_ascii_graphic() || c == ' ' {
                    c
                } else {
                    ' '
                }
            })
            .collect();
        buffer.push_str(&clean);
        buffer.push_str("\r\n");
    }
    io::stdout().write_all(buffer.as_bytes())?;
    io::stdout().flush()
}

struct TerminalGuard(libc::termios);
impl TerminalGuard {
    fn enter() -> io::Result<Self> {
        let fd = io::stdin().as_raw_fd();
        let mut original: libc::termios = unsafe { std::mem::zeroed() };
        if unsafe { libc::tcgetattr(fd, &mut original) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let mut raw = original;
        unsafe { libc::cfmakeraw(&mut raw) };
        if unsafe { libc::tcsetattr(fd, libc::TCSAFLUSH, &raw) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // Alternate screen avoids overwriting the user's terminal scrollback.
        if let Err(err) = io::stdout().write_all(b"\x1b[?1049h\x1b[?25l") {
            unsafe { libc::tcsetattr(fd, libc::TCSAFLUSH, &original) };
            return Err(err);
        }
        Ok(Self(original))
    }
}
impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = io::stdout().write_all(b"\x1b[?25h\x1b[?1049l");
        let _ = io::stdout().flush();
        unsafe { libc::tcsetattr(io::stdin().as_raw_fd(), libc::TCSAFLUSH, &self.0) };
    }
}

pub fn run() -> io::Result<()> {
    if unsafe { libc::isatty(io::stdin().as_raw_fd()) } != 1
        || unsafe { libc::isatty(io::stdout().as_raw_fd()) } != 1
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Yesko dashboard needs a terminal (TTY); use Yesko status for scripts",
        ));
    }
    let _guard = TerminalGuard::enter()?;
    let mut status = Status::probe();
    let mut page = Page::Home;
    let mut last_probe = Instant::now();
    draw(page, &status)?;
    loop {
        let mut fd = libc::pollfd {
            fd: 0,
            events: libc::POLLIN,
            revents: 0,
        };
        let rc = unsafe { libc::poll(&mut fd, 1, 500) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() != io::ErrorKind::Interrupted {
                return Err(err);
            }
        } else if rc > 0 && fd.revents & libc::POLLIN != 0 {
            let mut ch = [0u8; 1];
            if unsafe { libc::read(0, ch.as_mut_ptr().cast(), 1) } != 1 {
                break;
            }
            page = match ch[0] {
                b'q' | 3 => break,
                b'0' => Page::Home,
                b'1' => Page::Rust,
                b'2' => Page::Omni,
                b'3' => Page::Ud,
                b'?' | b'h' => Page::Help,
                b'r' => {
                    status = Status::probe();
                    last_probe = Instant::now();
                    page
                }
                _ => page,
            };
            draw(page, &status)?;
        } else if rc > 0 && (fd.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)) != 0 {
            break;
        }
        if last_probe.elapsed() >= Duration::from_secs(5) {
            status = Status::probe();
            last_probe = Instant::now();
            draw(page, &status)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn render_is_read_only_and_distinguishes_service_from_connection() {
        let s = Status {
            omnimcp: "active".into(),
            ud_remote: "inactive".into(),
            ud_tunnel: "failed".into(),
        };
        let home = content(Page::Home, &s).join("\n");
        assert!(home.contains("OmniMCP") && home.contains("Universal Dev"));
        let ud = content(Page::Ud, &s).join("\n");
        assert!(ud.contains("Cloud MCP connection not tested"));
        let result = s.json();
        assert_eq!(result["ud"]["connection_verified"], false);
        assert_eq!(result["mcp"]["production_deployed"], false);
    }
}
