//! Read-only proof of the installed owner's exact Tailscale Funnel mapping.
//! Never starts/stops Funnel, reaches the public URL, or sends credentials.
use serde_json::Value;
use std::{
    io::{self, Read, Write},
    net::{SocketAddr, TcpStream},
    os::fd::AsRawFd,
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

const BUDGET: Duration = Duration::from_millis(1500);
const ORIGIN_BUDGET: Duration = Duration::from_millis(250);
const MAX_STATUS: usize = 64 * 1024;
const MAX_ORIGIN_HEADERS: usize = 4096;

struct Expected {
    authority: String,
    port: String,
    listen: SocketAddr,
    proxy: String,
    metadata: String,
}

fn expected(resource: &str, listen: &str) -> Option<Expected> {
    let origin = resource.strip_suffix("/mcp")?;
    let authority = origin.strip_prefix("https://")?;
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
        metadata: format!("{origin}/.well-known/oauth-protected-resource/mcp"),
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
    let deadline = deadline.min(Instant::now() + ORIGIN_BUDGET);
    probe_origin(wanted, deadline).unwrap_or(false)
}

fn probe_origin(wanted: &Expected, deadline: Instant) -> io::Result<bool> {
    let remaining = || {
        deadline
            .checked_duration_since(Instant::now())
            .filter(|left| !left.is_zero())
            .ok_or_else(|| io::Error::from(io::ErrorKind::TimedOut))
    };
    let mut stream = TcpStream::connect_timeout(&wanted.listen, remaining()?)?;
    stream.set_write_timeout(Some(remaining()?))?;
    // HEAD never sends credentials or invokes a tool. Do not follow redirects
    // or use the public URL as a destination, even if a header supplies it.
    write!(
        stream,
        "HEAD /mcp HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
        wanted.listen
    )?;
    let mut headers = [0; MAX_ORIGIN_HEADERS];
    let mut used = 0;
    while used < headers.len() {
        stream.set_read_timeout(Some(remaining()?))?;
        let n = stream.read(&mut headers[used..])?;
        if n == 0 {
            break;
        }
        used += n;
        if let Some(end) = headers[..used].windows(4).position(|v| v == b"\r\n\r\n") {
            return Ok(matches_oauth_challenge(&headers[..end], &wanted.metadata));
        }
    }
    Ok(false)
}

fn matches_oauth_challenge(headers: &[u8], metadata: &str) -> bool {
    let Ok(headers) = std::str::from_utf8(headers) else {
        return false;
    };
    let mut lines = headers.split("\r\n");
    if !lines.next().is_some_and(|line| {
        let mut status = line.split_ascii_whitespace();
        status.next() == Some("HTTP/1.1") && status.next() == Some("401")
    }) {
        return false;
    }
    let challenge = format!("Bearer error=\"invalid_token\", resource_metadata=\"{metadata}\"");
    let mut values = lines.filter_map(|line| {
        let (name, value) = line.split_once(':')?;
        name.eq_ignore_ascii_case("www-authenticate")
            .then(|| value.trim_matches([' ', '\t']))
    });
    values.next() == Some(challenge.as_str()) && values.next().is_none()
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum FunnelObservation {
    Ready,
    NotVerified,
    DiagnosticsUnavailable,
}

/// Read-only local observation. Ready verifies exact Funnel configuration
/// and the loopback origin's OAuth challenge, not public reachability, login,
/// tool access, or whether an administrator enabled or disabled anything.
pub(super) fn funnel_observation(resource: &str, listen: &str) -> FunnelObservation {
    let Some(wanted) = expected(resource, listen) else {
        return FunnelObservation::NotVerified;
    };
    let deadline = Instant::now() + BUDGET;
    observe_status(read_status(deadline), &wanted, || {
        loopback_ready(&wanted, deadline)
    })
}

fn observe_status(
    output: io::Result<Vec<u8>>,
    wanted: &Expected,
    probe_origin: impl FnOnce() -> bool,
) -> FunnelObservation {
    let Some(status) = output
        .ok()
        .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
        .filter(Value::is_object)
    else {
        return FunnelObservation::DiagnosticsUnavailable;
    };
    if configured(&status, wanted) && probe_origin() {
        FunnelObservation::Ready
    } else {
        FunnelObservation::NotVerified
    }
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
    fn an_open_tcp_port_without_mcp_discovery_is_not_ready() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let direct = expected(RESOURCE, &addr.to_string()).unwrap();
        let config = fixture(443, &format!("http://{addr}"));
        assert!(configured(&config, &direct));
        assert!(!loopback_ready(
            &direct,
            Instant::now() + Duration::from_secs(1)
        ));
        assert!(!loopback_ready(
            &direct,
            Instant::now() - Duration::from_millis(1)
        ));
    }

    fn serve_fixture(status: &str, metadata: &str) -> bool {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let direct = expected(RESOURCE, &addr.to_string()).unwrap();
        let response = format!(
            "HTTP/1.1 {status}\r\nContent-Length: 0\r\nWWW-Authenticate: Bearer error=\"invalid_token\", resource_metadata=\"{metadata}\"\r\n\r\n"
        );
        let serve = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(1)))
                .unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") && request.len() < 1024 {
                let mut byte = [0];
                if stream.read_exact(&mut byte).is_err() {
                    return false;
                }
                request.push(byte[0]);
            }
            let expected_request =
                format!("HEAD /mcp HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
            stream.write_all(response.as_bytes()).is_ok() && request == expected_request.as_bytes()
        });
        let ready = loopback_ready(&direct, Instant::now() + Duration::from_secs(1));
        assert!(
            serve.join().unwrap(),
            "expected a credential-free loopback HEAD probe"
        );
        ready
    }

    #[test]
    fn unavailable_funnel_diagnostics_are_not_a_negative_mapping_verdict() {
        let wanted = expected(RESOURCE, "127.0.0.1:18790").unwrap();
        for status in [
            Err(io::ErrorKind::PermissionDenied.into()),
            Err(io::ErrorKind::NotFound.into()),
            Err(io::ErrorKind::TimedOut.into()),
            Ok(b"{invalid".to_vec()),
            Ok(b"null".to_vec()),
        ] {
            assert_eq!(
                observe_status(status, &wanted, || panic!("no trusted mapping to probe")),
                FunnelObservation::DiagnosticsUnavailable,
            );
        }
    }

    #[test]
    fn exact_mapping_and_origin_are_both_required_for_local_readiness() {
        let wanted = expected(RESOURCE, "127.0.0.1:18790").unwrap();
        let exact = fixture(443, "http://127.0.0.1:18790");
        let status = || Ok(serde_json::to_vec(&exact).unwrap());
        assert_eq!(
            observe_status(status(), &wanted, || true),
            FunnelObservation::Ready,
        );
        assert_eq!(
            observe_status(status(), &wanted, || false),
            FunnelObservation::NotVerified,
        );
        let mismatch = fixture(443, "http://127.0.0.1:18791");
        assert_eq!(
            observe_status(
                Ok(serde_json::to_vec(&mismatch).unwrap()),
                &wanted,
                || panic!("mismatched mapping must not probe"),
            ),
            FunnelObservation::NotVerified,
        );
    }

    #[test]
    fn unsupported_configuration_does_not_run_diagnostics() {
        assert_eq!(
            funnel_observation("http://example.owner-tail.ts.net/mcp", "127.0.0.1:18790"),
            FunnelObservation::NotVerified,
        );
    }

    #[test]
    fn requires_401_with_the_exact_configured_oauth_metadata() {
        let metadata = "https://example.owner-tail.ts.net/.well-known/oauth-protected-resource/mcp";
        assert!(serve_fixture("401 Unauthorized", metadata));
        assert!(!serve_fixture("200 OK", metadata));
        assert!(!serve_fixture(
            "401 Unauthorized",
            "https://other.owner-tail.ts.net/.well-known/oauth-protected-resource/mcp"
        ));
    }
}
