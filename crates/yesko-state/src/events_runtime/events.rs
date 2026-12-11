//! Hyprland socket2 event parsing and bounded-deadline consumption.
use std::{
    collections::{BTreeMap, HashSet},
    io::{self, Read},
    os::unix::net::UnixStream,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

pub type Payload = BTreeMap<String, String>;
pub type Event = (String, Payload);
pub type Matcher<'a> = dyn Fn(&str, &Payload) -> bool + 'a;

pub fn parse_event(line: &str) -> Option<Event> {
    let (name, data) = line.split_once(">>")?;
    let fields: &[&str] = match name {
        "openwindow" => &["address", "workspace", "class", "title"],
        "closewindow" | "activewindowv2" | "windowtitle" | "urgent" => &["address"],
        "movewindow" => &["address", "workspace"],
        "workspace" => &["name"],
        "windowtitlev2" => &["address", "title"],
        "openlayer" | "closelayer" => &["namespace"],
        "screencast" => &["state", "owner"],
        _ => return Some((name.into(), BTreeMap::from([("data".into(), data.into())]))),
    };
    let payload = fields
        .iter()
        .zip(data.splitn(fields.len(), ','))
        .map(|(&key, value)| {
            let v = if key == "address" && !value.is_empty() && !value.starts_with("0x") {
                format!("0x{value}")
            } else {
                value.to_owned()
            };
            (key.to_owned(), v)
        })
        .collect();
    Some((name.into(), payload))
}
pub fn socket_path() -> io::Result<PathBuf> {
    let root = std::env::var_os("XDG_RUNTIME_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(format!("/run/user/{}", unsafe { libc::getuid() })));
    let signature = std::env::var_os("HYPRLAND_INSTANCE_SIGNATURE")
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                "HYPRLAND_INSTANCE_SIGNATURE not set",
            )
        })?;
    if Path::new(&signature).components().count() != 1
        || !matches!(
            Path::new(&signature).components().next(),
            Some(std::path::Component::Normal(_))
        )
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Invalid Hyprland signature",
        ));
    }
    Ok(root.join("hypr").join(signature).join(".socket2.sock"))
}
pub struct EventStream {
    sock: UnixStream,
    buffer: Vec<u8>,
}
impl EventStream {
    pub fn connect() -> io::Result<Self> {
        Ok(Self::from_stream(UnixStream::connect(socket_path()?)?))
    }
    pub fn from_stream(sock: UnixStream) -> Self {
        Self {
            sock,
            buffer: Vec::new(),
        }
    }
    fn next(&mut self, deadline: Instant) -> io::Result<Option<Event>> {
        loop {
            if let Some(end) = self.buffer.iter().position(|b| *b == b'\n') {
                let line: Vec<u8> = self.buffer.drain(..=end).collect();
                if let Some(event) = parse_event(&String::from_utf8_lossy(&line[..end])) {
                    return Ok(Some(event));
                }
                continue;
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Ok(None);
            }
            self.sock
                .set_read_timeout(Some(left.min(Duration::from_secs(1))))?;
            let mut chunk = [0; 4096];
            match self.sock.read(&mut chunk) {
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "Event socket closed by compositor",
                    ))
                }
                Ok(n) => {
                    self.buffer.extend_from_slice(&chunk[..n]);
                    if self.buffer.len() > 1024 * 1024 {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "Event buffer exceeds 1 MiB",
                        ));
                    }
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock
                            | io::ErrorKind::TimedOut
                            | io::ErrorKind::Interrupted
                    ) =>
                {
                    continue
                }
                Err(e) => return Err(e),
            }
        }
    }
    fn deadline(timeout: Duration) -> io::Result<Instant> {
        Instant::now()
            .checked_add(timeout)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "Invalid timeout"))
    }
    pub fn wait_for(
        &mut self,
        names: &HashSet<&str>,
        matcher: Option<&Matcher<'_>>,
        timeout: Duration,
    ) -> io::Result<Option<Event>> {
        let deadline = Self::deadline(timeout)?;
        while Instant::now() < deadline {
            let Some((name, payload)) = self.next(deadline)? else {
                break;
            };
            if names.contains(name.as_str()) && matcher.map_or(true, |f| f(&name, &payload)) {
                return Ok(Some((name, payload)));
            }
        }
        Ok(None)
    }
    pub fn drain(&mut self, settle: Duration) -> io::Result<Vec<Event>> {
        let deadline = Self::deadline(settle)?;
        let mut out = Vec::new();
        while Instant::now() < deadline {
            let Some(event) = self.next(deadline)? else {
                break;
            };
            out.push(event);
        }
        Ok(out)
    }
}
