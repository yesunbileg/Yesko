//! Read-only proof of the installed owner's exact Tailscale Funnel mapping.
//! Never starts/stops Funnel, reaches the public URL, or sends credentials.
use serde_json::Value;
use std::{
    io::{self, Read},
    net::{SocketAddr, TcpStream},
    os::fd::AsRawFd,
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

const BUDGET: Duration = Duration::from_millis(1500);
const ORIGIN_BUDGET: Duration = Duration::from_millis(250);
const MAX_STATUS: usize = 64 * 1024;

struct Expected {
    authority: String,
    port: String,
    listen: SocketAddr,
    proxy: String,
}

fn expected(resource: &str, listen: &str) -> Option<Expected> {
    let authority = resource.strip_prefix("https://")?.strip_suffix("/mcp")?;
    let (host, port) = authority.rsplit_once(':').unwrap_or((authority, "443"));
    if !matches!(port, "443" | "8443" | "10000")
        || host.len() > 253
        || !host
            .strip_suffix(".ts.net")
            .is_some_and(|prefix| prefix.contains('.'))
        || !host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
    {
        return None;
    }
    let addr = listen.parse::<SocketAddr>().ok()?;
    if !addr.ip().is_loopback() || addr.port() == 0 {
        return None;
    }
    Some(Expected {
        authority: format!("{host}:{port}"),
        port: port.into(),
        listen: addr,
        proxy: format!("http://{addr}"),
    })
}

/// Conservative baseline: the active configuration must show a single
/// root proxy for this HTTPS host, with no competing handler or foreground
/// configuration whose precedence we have not independently verified.
fn configured(status: &Value, wanted: &Expected) -> bool {
    if status
        .get("Foreground")
        .is_some_and(|v| !v.as_object().is_some_and(serde_json::Map::is_empty))
        || status["AllowFunnel"][wanted.authority.as_str()] != true
    {
        return false;
    }
    let tls = status["TCP"][wanted.port.as_str()].as_object();
    if !tls.is_some_and(|fields| {
        fields.len() == 1 && fields.get("HTTPS").and_then(Value::as_bool) == Some(true)
    }) {
        return false;
    }
    let handlers = status["Web"][wanted.authority.as_str()]["Handlers"].as_object();
    handlers.is_some_and(|handlers| {
        handlers.len() == 1
            && handlers
                .get("/")
                .and_then(Value::as_object)
                .is_some_and(|handler| {
                    handler.len() == 1
                        && handler.get("Proxy").and_then(Value::as_str)
                            == Some(wanted.proxy.as_str())
                })
    })
}

fn loopback_ready(wanted: &Expected, deadline: Instant) -> bool {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|left| !left.is_zero())
        .is_some_and(|left| {
            TcpStream::connect_timeout(&wanted.listen, left.min(ORIGIN_BUDGET)).is_ok()
        })
}

/// True proves the expected local Funnel mapping and TCP origin only. It
/// does not prove external reachability, Web authentication or tool access.
pub(super) fn funnel_matches(resource: &str, listen: &str) -> bool {
    let Some(wanted) = expected(resource, listen) else {
        return false;
    };
    let deadline = Instant::now() + BUDGET;
    let Ok(output) = read_status(deadline) else {
        return false;
    };
    serde_json::from_slice::<Value>(&output)
        .is_ok_and(|status| configured(&status, &wanted) && loopback_ready(&wanted, deadline))
}

struct ChildGuard(Option<Child>);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let Some(mut child) = self.0.take() else {
            return;
        };
        if matches!(child.try_wait(), Ok(None)) {
            let _ = child.kill();
            if matches!(child.try_wait(), Ok(None)) {
                // Don't block the observer's deadline waiting for a wedged helper.
                let _ = thread::Builder::new()
                    .name("yesko-funnel-probe-reap".into())
                    .spawn(move || {
                        let _ = child.wait();
                    });
            }
        }
    }
}

fn read_status(deadline: Instant) -> io::Result<Vec<u8>> {
    let mut guard = ChildGuard(Some(
        Command::new("/usr/bin/tailscale")
            .args(["funnel", "status", "--json"])
            .env_clear()
            .env("LC_ALL", "C")
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .stdout(Stdio::piped())
            .spawn()?,
    ));
    let child = guard.0.as_mut().expect("new probe child");
    let mut stdout = child
        .stdout
        .take()
        .ok_or_else(|| io::Error::other("no Funnel status pipe"))?;
    let fd = stdout.as_raw_fd();
    // SAFETY: the stdout pipe owns fd; this only changes file status flags.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut out = Vec::new();
    let mut buf = [0; 4096];
    let mut eof = false;
    loop {
        let left = deadline
            .checked_duration_since(Instant::now())
            .filter(|remaining| !remaining.is_zero())
            .ok_or_else(|| io::Error::from(io::ErrorKind::TimedOut))?;
        if !eof {
            match stdout.read(&mut buf) {
                Ok(0) => eof = true,
                Ok(n) => {
                    if n > MAX_STATUS - out.len() {
                        return Err(io::Error::other("Funnel status exceeds byte limit"));
                    }
                    out.extend_from_slice(&buf[..n]);
                    continue;
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                Err(error) => return Err(error),
            }
        }
        if let (true, Some(exit)) = (eof, child.try_wait()?) {
            return if exit.success() {
                Ok(out)
            } else {
                Err(io::Error::other("Funnel status unavailable"))
            };
        }
        thread::sleep(Duration::from_millis(10).min(left));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::net::TcpListener;

    const HOST: &str = "example.owner-tail.ts.net";
    const RESOURCE: &str = "https://example.owner-tail.ts.net/mcp";

    fn fixture(port: u16, target: &str) -> Value {
        let external = format!("{HOST}:{port}");
        json!({
            "TCP": {(port.to_string()): {"HTTPS": true}},
            "Web": {(external.clone()): {"Handlers": {"/": {"Proxy": target}}}},
            "AllowFunnel": {(external): true}
        })
    }

    #[test]
    fn exact_https_public_host_and_root_loopback_route_match() {
        let direct = expected(RESOURCE, "127.0.0.1:18790").unwrap();
        let ordinary = fixture(443, "http://127.0.0.1:18790");
        assert!(configured(&ordinary, &direct));
        assert!(!configured(
            &ordinary,
            &expected(RESOURCE, "127.0.0.1:18791").unwrap()
        ));
        assert!(!configured(
            &ordinary,
            &expected("https://other.owner-tail.ts.net/mcp", "127.0.0.1:18790").unwrap()
        ));
        let custom = expected("https://example.owner-tail.ts.net:8443/mcp", "[::1]:18790").unwrap();
        assert!(configured(&fixture(8443, "http://[::1]:18790"), &custom));
    }

    #[test]
    fn serve_only_wrong_tls_alias_or_competing_paths_fail_closed() {
        let direct = expected(RESOURCE, "127.0.0.1:18790").unwrap();
        let exact = fixture(443, "http://127.0.0.1:18790");
        let key = "example.owner-tail.ts.net:443";
        let mut serve_only = exact.clone();
        serve_only["AllowFunnel"][key] = json!(false);
        let mut clear_tcp = exact.clone();
        clear_tcp["TCP"]["443"] = json!({"TCPForward":"127.0.0.1:18790"});
        let mut override_mcp = exact.clone();
        override_mcp["Web"][key]["Handlers"]["/mcp"] = json!({"Proxy":"http://127.0.0.1:18791"});
        let mut foreground = exact;
        foreground["Foreground"] = json!({"other-session":{}});
        for value in [
            serve_only,
            clear_tcp,
            override_mcp,
            foreground,
            fixture(443, "http://localhost:18790"),
            fixture(443, "https+insecure://127.0.0.1:18790"),
            fixture(443, "http://127.0.0.1:18790/elsewhere"),
            fixture(443, "http://127.0.0.1:18790?secret=fixture"),
        ] {
            assert!(!configured(&value, &direct), "{value}");
        }
    }

    #[test]
    fn public_and_origin_inputs_cannot_select_an_arbitrary_target() {
        for resource in [
            "http://example.owner-tail.ts.net/mcp",
            "https://user@example.owner-tail.ts.net/mcp",
            "https://example.owner-tail.ts.net.evil.invalid/mcp",
            "https://example.owner-tail.ts.net:444/mcp",
            "https://example.owner-tail.ts.net:00443/mcp",
            "https://example.owner-tail.ts.net/mcp?not-an-origin=1",
            "https://example.owner-tail.ts.net/mcp/",
            "https://example.owner-tail.ts.net/.well-known/",
        ] {
            assert!(expected(resource, "127.0.0.1:18790").is_none());
        }
        for listen in [
            "0.0.0.0:18790",
            "[::]:18790",
            "127.0.0.1:0",
            "localhost:18790",
            "192.0.2.2:18790",
        ] {
            assert!(expected(RESOURCE, listen).is_none());
        }
    }

    #[test]
    fn synthetic_loopback_fixture_is_reachable_within_the_deadline() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let direct = expected(RESOURCE, &addr.to_string()).unwrap();
        let config = fixture(443, &format!("http://{addr}"));
        assert!(configured(&config, &direct));
        assert!(loopback_ready(
            &direct,
            Instant::now() + Duration::from_secs(1)
        ));
        assert!(!loopback_ready(
            &direct,
            Instant::now() - Duration::from_millis(1)
        ));
    }
}
