//! Limited little-endian native D-Bus transport for the AT-SPI methods above.
//! No subprocesses, no retry after a potentially delivered mutation.
use crate::accessibility::{Error, Object, Transport, Value};
use std::io::{Read, Write};
use std::os::linux::net::SocketAddrExt;
use std::os::unix::net::{SocketAddr, UnixStream};
use std::time::{Duration, Instant};

const MAX_MESSAGE: usize = 1 << 27;
const BUS: &str = "org.freedesktop.DBus";
fn proto(s: &'static str) -> Error {
    Error::Protocol(s)
}
fn io_error(e: std::io::Error) -> Error {
    Error::Transport(e.to_string())
}
fn align(n: usize, a: usize) -> usize {
    (n + a - 1) & !(a - 1)
}
fn alignment(t: &str) -> Result<usize, Error> {
    match t.as_bytes().first() {
        Some(b'y' | b'g' | b'v') => Ok(1),
        Some(b'i' | b'u' | b'b' | b's' | b'o' | b'a') => Ok(4),
        Some(b'(' | b'd') => Ok(8),
        _ => Err(proto("unsupported signature")),
    }
}
fn type_end(s: &[u8], i: usize, depth: usize) -> Result<usize, Error> {
    if depth > 32 {
        return Err(proto("signature nesting"));
    }
    match s.get(i) {
        Some(b'a') => type_end(s, i + 1, depth + 1),
        Some(b'(') => {
            let mut j = i + 1;
            while s.get(j) != Some(&b')') {
                j = type_end(s, j, depth + 1)?;
            }
            if j == i + 1 {
                return Err(proto("empty struct"));
            }
            Ok(j + 1)
        }
        Some(b'y' | b'g' | b'v' | b'i' | b'u' | b'b' | b's' | b'o' | b'd') => Ok(i + 1),
        _ => Err(proto("invalid or unsupported signature")),
    }
}
fn types(sig: &str) -> Result<Vec<&str>, Error> {
    if sig.len() > 255 || !sig.is_ascii() {
        return Err(proto("invalid signature"));
    }
    let mut out = Vec::new();
    let mut i = 0;
    while i < sig.len() {
        let j = type_end(sig.as_bytes(), i, 0)?;
        out.push(&sig[i..j]);
        i = j;
    }
    Ok(out)
}
fn pad(buf: &mut Vec<u8>, a: usize) {
    buf.resize(align(buf.len(), a), 0);
}
fn put_str(buf: &mut Vec<u8>, s: &str, signature: bool) -> Result<(), Error> {
    if s.contains('\0') {
        return Err(proto("NUL in string"));
    }
    if signature {
        types(s)?;
        buf.push(u8::try_from(s.len()).map_err(|_| proto("signature too long"))?);
    } else {
        pad(buf, 4);
        buf.extend(
            u32::try_from(s.len())
                .map_err(|_| proto("string too long"))?
                .to_le_bytes(),
        );
    }
    buf.extend(s.as_bytes());
    buf.push(0);
    Ok(())
}
fn encode(t: &str, v: &Value, b: &mut Vec<u8>) -> Result<(), Error> {
    pad(b, alignment(t)?);
    match (t, v) {
        ("u", Value::U32(n)) => b.extend(n.to_le_bytes()),
        ("i", Value::I32(n)) => b.extend(n.to_le_bytes()),
        ("b", Value::Bool(n)) => b.extend(u32::from(*n).to_le_bytes()),
        ("d", Value::F64(n)) => b.extend(n.to_le_bytes()),
        ("s", Value::String(s)) | ("o", Value::Path(s)) => put_str(b, s, false)?,
        _ => return Err(proto("unsupported argument or mismatched signature")),
    }
    Ok(())
}
struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}
impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        let end = self.at.checked_add(n).ok_or(proto("length overflow"))?;
        let x = self
            .bytes
            .get(self.at..end)
            .ok_or(proto("truncated message"))?;
        self.at = end;
        Ok(x)
    }
    fn align(&mut self, a: usize) -> Result<(), Error> {
        let n = align(self.at, a) - self.at;
        if self.take(n)?.iter().any(|b| *b != 0) {
            return Err(proto("nonzero padding"));
        }
        Ok(())
    }
    fn byte(&mut self) -> Result<u8, Error> {
        Ok(self.take(1)?[0])
    }
    fn u32(&mut self) -> Result<u32, Error> {
        self.align(4)?;
        Ok(u32::from_le_bytes(
            self.take(4)?.try_into().map_err(|_| proto("u32"))?,
        ))
    }
    fn string(&mut self, g: bool) -> Result<String, Error> {
        let n = if g {
            self.byte()? as usize
        } else {
            self.u32()? as usize
        };
        let s = self.take(n)?;
        if self.byte()? != 0 || s.contains(&0) {
            return Err(proto("invalid terminator"));
        }
        let out = std::str::from_utf8(s)
            .map_err(|_| proto("invalid UTF-8"))?
            .to_owned();
        if g {
            types(&out)?;
        }
        Ok(out)
    }
    fn value(&mut self, t: &str, depth: usize) -> Result<Value, Error> {
        if depth > 32 {
            return Err(proto("value nesting"));
        }
        self.align(alignment(t)?)?;
        match t {
            "u" => Ok(Value::U32(self.u32()?)),
            "i" => Ok(Value::I32(self.u32()? as i32)),
            "y" => Ok(Value::U32(self.byte()? as u32)),
            "b" => match self.u32()? {
                0 => Ok(Value::Bool(false)),
                1 => Ok(Value::Bool(true)),
                _ => Err(proto("invalid bool")),
            },
            "d" => Ok(Value::F64(f64::from_le_bytes(
                self.take(8)?.try_into().map_err(|_| proto("double"))?,
            ))),
            "s" | "g" => Ok(Value::String(self.string(t == "g")?)),
            "o" => Ok(Value::Path(self.string(false)?)),
            "v" => {
                let sig = self.string(true)?;
                if types(&sig)?.len() != 1 {
                    return Err(proto("invalid variant"));
                }
                self.value(&sig, depth + 1)
            }
            _ if t.starts_with('a') => {
                let n = self.u32()? as usize;
                let item = &t[1..];
                self.align(alignment(item)?)?;
                let end = self.at.checked_add(n).ok_or(proto("array overflow"))?;
                if end > self.bytes.len() {
                    return Err(proto("truncated array"));
                }
                let mut values = Vec::new();
                while self.at < end {
                    if values.len() >= 1_000_000 {
                        return Err(proto("array item limit"));
                    }
                    values.push(self.value(item, depth + 1)?);
                }
                if self.at != end {
                    return Err(proto("array boundary"));
                }
                Ok(Value::Array(values))
            }
            _ if t.starts_with('(') => {
                let values = types(&t[1..t.len() - 1])?
                    .iter()
                    .map(|s| self.value(s, depth + 1))
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(Value::Struct(values))
            }
            _ => Err(proto("unsupported value")),
        }
    }
}
fn header_field(buf: &mut Vec<u8>, code: u8, t: &str, s: &str) -> Result<(), Error> {
    pad(buf, 8);
    buf.push(code);
    put_str(buf, t, true)?;
    put_str(buf, s, t == "g")
}
fn request(
    obj: &Object,
    iface: &str,
    member: &str,
    sig: &str,
    args: &[Value],
    serial: u32,
) -> Result<Vec<u8>, Error> {
    let ts = types(sig)?;
    if ts.len() != args.len() {
        return Err(proto("argument count"));
    }
    let mut body = Vec::new();
    for (t, v) in ts.iter().zip(args) {
        encode(t, v, &mut body)?;
    }
    if body.len() > MAX_MESSAGE {
        return Err(proto("message too large"));
    }
    let mut msg = vec![b'l', 1, 0, 1];
    msg.extend((body.len() as u32).to_le_bytes());
    msg.extend(serial.to_le_bytes());
    msg.extend(0u32.to_le_bytes());
    header_field(&mut msg, 1, "o", &obj.path)?;
    header_field(&mut msg, 2, "s", iface)?;
    header_field(&mut msg, 3, "s", member)?;
    header_field(&mut msg, 6, "s", &obj.service)?;
    if !sig.is_empty() {
        header_field(&mut msg, 8, "g", sig)?;
    }
    let n = u32::try_from(msg.len() - 16).map_err(|_| proto("header too large"))?;
    msg[12..16].copy_from_slice(&n.to_le_bytes());
    pad(&mut msg, 8);
    msg.extend(body);
    if msg.len() > MAX_MESSAGE {
        return Err(proto("message too large"));
    }
    Ok(msg)
}
fn percent(s: &str) -> Result<Vec<u8>, Error> {
    let mut out = Vec::new();
    let mut it = s.bytes();
    while let Some(b) = it.next() {
        if b == b'%' {
            let h = it
                .next()
                .and_then(|x| (x as char).to_digit(16))
                .ok_or(proto("bad address escape"))?;
            let l = it
                .next()
                .and_then(|x| (x as char).to_digit(16))
                .ok_or(proto("bad address escape"))?;
            out.push((h * 16 + l) as u8);
        } else {
            out.push(b);
        }
    }
    Ok(out)
}
fn socket(address: &str) -> Result<UnixStream, Error> {
    use std::os::unix::ffi::OsStrExt;
    for entry in address.split(';') {
        if let Some(rest) = entry.strip_prefix("unix:") {
            for field in rest.split(',') {
                if let Some(v) = field.strip_prefix("path=") {
                    return UnixStream::connect(std::path::Path::new(std::ffi::OsStr::from_bytes(
                        &percent(v)?,
                    )))
                    .map_err(io_error);
                }
                if let Some(v) = field.strip_prefix("abstract=") {
                    let addr = SocketAddr::from_abstract_name(percent(v)?).map_err(io_error)?;
                    return UnixStream::connect_addr(&addr).map_err(io_error);
                }
            }
        }
    }
    Err(Error::Transport("no Unix bus address".into()))
}
fn read_deadline(s: &mut UnixStream, mut bytes: &mut [u8], deadline: Instant) -> Result<(), Error> {
    while !bytes.is_empty() {
        let left = deadline
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or_else(|| Error::Transport("reply deadline expired".into()))?;
        s.set_read_timeout(Some(left)).map_err(io_error)?;
        let n = s.read(bytes).map_err(io_error)?;
        if n == 0 {
            return Err(Error::Transport("bus closed".into()));
        }
        bytes = &mut bytes[n..];
    }
    Ok(())
}
fn uid_hex() -> Result<String, Error> {
    let status = std::fs::read_to_string("/proc/self/status").map_err(io_error)?;
    let uid = status
        .lines()
        .find_map(|l| l.strip_prefix("Uid:"))
        .and_then(|l| l.split_whitespace().next())
        .ok_or(proto("UID missing"))?;
    if !uid.bytes().all(|b| b.is_ascii_digit()) {
        return Err(proto("invalid UID"));
    }
    Ok(uid
        .bytes()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(""))
}
pub struct NativeBus {
    stream: Option<UnixStream>,
    serial: u32,
    timeout: Duration,
}
impl NativeBus {
    pub fn connect(address: &str, timeout: Duration) -> Result<Self, Error> {
        if timeout.is_zero() || timeout > Duration::from_secs(300) {
            return Err(proto("invalid timeout"));
        }
        let mut stream = socket(address)?;
        stream.set_write_timeout(Some(timeout)).map_err(io_error)?;
        let auth = format!("\0AUTH EXTERNAL {}\r\n", uid_hex()?);
        stream.write_all(auth.as_bytes()).map_err(io_error)?;
        let deadline = Instant::now() + timeout;
        let mut line = Vec::new();
        while !line.ends_with(b"\r\n") {
            if line.len() >= 16384 {
                return Err(proto("authentication line limit"));
            }
            let mut b = [0];
            read_deadline(&mut stream, &mut b, deadline)?;
            line.push(b[0]);
        }
        if !line.starts_with(b"OK ") {
            return Err(Error::Transport("bus authentication refused".into()));
        }
        stream.write_all(b"BEGIN\r\n").map_err(io_error)?;
        let mut bus = Self {
            stream: Some(stream),
            serial: 0,
            timeout,
        };
        match bus.call(
            &Object::new(BUS, "/org/freedesktop/DBus"),
            BUS,
            "Hello",
            "",
            &[],
        )? {
            Value::String(_) => Ok(bus),
            _ => Err(proto("invalid Hello reply")),
        }
    }
    pub fn accessibility(session_address: &str, timeout: Duration) -> Result<Self, Error> {
        let mut session = Self::connect(session_address, timeout)?;
        let addr = match session.call(
            &Object::new("org.a11y.Bus", "/org/a11y/bus"),
            "org.a11y.Bus",
            "GetAddress",
            "",
            &[],
        )? {
            Value::String(s) if !s.is_empty() => s,
            _ => return Err(proto("missing accessibility bus address")),
        };
        Self::connect(&addr, timeout)
    }
    pub fn is_closed(&self) -> bool {
        self.stream.is_none()
    }
}
fn reply(s: &mut UnixStream, serial: u32, deadline: Instant) -> Result<Value, Error> {
    loop {
        let mut fixed = [0u8; 16];
        read_deadline(s, &mut fixed, deadline)?;
        if fixed[0] != b'l' || fixed[3] != 1 {
            return Err(proto("unsupported message format"));
        }
        let body_len =
            u32::from_le_bytes(fixed[4..8].try_into().map_err(|_| proto("body length"))?) as usize;
        let field_len = u32::from_le_bytes(
            fixed[12..16]
                .try_into()
                .map_err(|_| proto("field length"))?,
        ) as usize;
        let body_at = align(16 + field_len, 8);
        let total = body_at
            .checked_add(body_len)
            .ok_or(proto("message overflow"))?;
        if total > MAX_MESSAGE {
            return Err(proto("message limit"));
        }
        let mut msg = vec![0; total];
        msg[..16].copy_from_slice(&fixed);
        read_deadline(s, &mut msg[16..], deadline)?;
        let mut r = Reader {
            bytes: &msg[..16 + field_len],
            at: 16,
        };
        let mut response = None;
        let mut sig = String::new();
        let mut error_name = String::new();
        while r.at < r.bytes.len() {
            r.align(8)?;
            let code = r.byte()?;
            let val = r.value("v", 0)?;
            match (code, val) {
                (5, Value::U32(n)) => response = Some(n),
                (8, Value::String(s)) => sig = s,
                (4, Value::String(s)) => error_name = s,
                _ => {}
            }
        }
        if !matches!(fixed[1], 2 | 3) || response != Some(serial) {
            continue;
        }
        if fixed[1] == 3 {
            if error_name.is_empty()
                || matches!(
                    error_name.as_str(),
                    "org.freedesktop.DBus.Error.NoReply"
                        | "org.freedesktop.DBus.Error.Timeout"
                        | "org.freedesktop.DBus.Error.Disconnected"
                )
            {
                return Err(Error::Transport("uncertain method completion".into()));
            }
            return Err(Error::Refused(error_name));
        }
        let ts = types(&sig)?;
        if ts.len() != 1 {
            return Err(proto("expected single reply argument"));
        }
        let mut r = Reader {
            bytes: &msg,
            at: body_at,
        };
        let v = r.value(ts[0], 0)?;
        if r.at != total {
            return Err(proto("trailing reply bytes"));
        }
        return Ok(v);
    }
}
impl Transport for NativeBus {
    fn call(
        &mut self,
        obj: &Object,
        interface: &str,
        member: &str,
        signature: &str,
        args: &[Value],
    ) -> Result<Value, Error> {
        self.serial = self
            .serial
            .checked_add(1)
            .ok_or(proto("serial exhausted"))?;
        let message = request(obj, interface, member, signature, args, self.serial)?;
        let stream = self
            .stream
            .as_mut()
            .ok_or_else(|| Error::Transport("closed bus".into()))?;
        let deadline = Instant::now() + self.timeout;
        let result = stream
            .write_all(&message)
            .map_err(io_error)
            .and_then(|_| reply(stream, self.serial, deadline));
        if result.is_err() && !matches!(&result, Err(Error::Refused(_))) {
            self.stream = None;
        }
        result
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn request_header_and_body() {
        let msg = request(
            &Object::new(":1.2", "/x"),
            "org.example.Test",
            "Method",
            "isi",
            &[Value::I32(1), Value::String("é".into()), Value::I32(2)],
            7,
        )
        .unwrap();
        assert_eq!(&msg[..4], b"l\x01\x00\x01");
        let n = u32::from_le_bytes(msg[12..16].try_into().unwrap()) as usize;
        let mut r = Reader {
            bytes: &msg,
            at: align(16 + n, 8),
        };
        assert_eq!(r.value("i", 0).unwrap(), Value::I32(1));
        assert_eq!(r.value("s", 0).unwrap(), Value::String("é".into()));
        assert_eq!(r.value("i", 0).unwrap(), Value::I32(2));
    }
    #[test]
    fn invalid_inputs() {
        assert!(types("a(").is_err());
        assert!(types("()").is_err());
        assert!(percent("bad%G0").is_err());
        assert!(Reader {
            bytes: &[2, 0, 0, 0],
            at: 0
        }
        .value("b", 0)
        .is_err());
    }
}
