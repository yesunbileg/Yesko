//! One ephemeral Wayland virtual keyboard for a guarded owner desktop action.
//! Focus is observed, not controlled: Wayland's virtual keyboard is a seat
//! device, so no application-target or compositor-binding guarantee is made.
use crate::platform::hyprland::{connect_same_user, verify_private_runtime_dir};
use std::{
    collections::HashMap,
    fmt::Write as _,
    fs::File,
    io::{self, Read, Write},
    mem::{size_of, zeroed},
    os::{
        fd::{AsRawFd, FromRawFd, RawFd},
        unix::net::UnixStream,
    },
    path::Path,
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};

const DISPLAY: u32 = 1;
const REGISTRY: u32 = 2;
const SEAT_OBJECT: u32 = 4;
const MANAGER: u32 = 5;
const KEYBOARD: u32 = 6;
const SEAT_NAME: &str = "wl_seat";
const MANAGER_NAME: &str = "zwp_virtual_keyboard_manager_v1";
const MAX_EVENTS_PER_SYNC: usize = 512;
const MAX_EVENT_BYTES: usize = 8_192;
const ACTION_BUDGET: Duration = Duration::from_secs(5);
const IO_BUDGET: Duration = Duration::from_millis(300);
const GUARD_BUDGET: Duration = Duration::from_millis(200);
const CLEANUP_BUDGET: Duration = Duration::from_millis(300);
const MAX_TEXT_UTF16: usize = 512;
const TEXT_CHUNK: usize = 32;
const SHIFT: u32 = 1;
const CTRL: u32 = 4;
const ALT: u32 = 8;
const ALTGR: u32 = 128;
const PRINTABLE_CODES: &[u32] = &[
    2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 30, 31,
    32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 43, 44, 45, 46, 47, 48, 49, 50, 51, 52, 53, 57,
];
const ASCII_CODES: &[(char, char, u32)] = &[
    ('1', '!', 2),
    ('2', '@', 3),
    ('3', '#', 4),
    ('4', '$', 5),
    ('5', '%', 6),
    ('6', '^', 7),
    ('7', '&', 8),
    ('8', '*', 9),
    ('9', '(', 10),
    ('0', ')', 11),
    ('-', '_', 12),
    ('=', '+', 13),
    ('q', 'Q', 16),
    ('w', 'W', 17),
    ('e', 'E', 18),
    ('r', 'R', 19),
    ('t', 'T', 20),
    ('y', 'Y', 21),
    ('u', 'U', 22),
    ('i', 'I', 23),
    ('o', 'O', 24),
    ('p', 'P', 25),
    ('[', '{', 26),
    (']', '}', 27),
    ('a', 'A', 30),
    ('s', 'S', 31),
    ('d', 'D', 32),
    ('f', 'F', 33),
    ('g', 'G', 34),
    ('h', 'H', 35),
    ('j', 'J', 36),
    ('k', 'K', 37),
    ('l', 'L', 38),
    (';', ':', 39),
    ('\'', '"', 40),
    ('`', '~', 41),
    ('\\', '|', 43),
    ('z', 'Z', 44),
    ('x', 'X', 45),
    ('c', 'C', 46),
    ('v', 'V', 47),
    ('b', 'B', 48),
    ('n', 'N', 49),
    ('m', 'M', 50),
    (',', '<', 51),
    ('.', '>', 52),
    ('/', '?', 53),
    (' ', ' ', 57),
];
const FUNCTION_KEYS: [u32; 24] = [
    59, 60, 61, 62, 63, 64, 65, 66, 67, 68, 87, 88, 183, 184, 185, 186, 187, 188, 189, 190, 191,
    192, 193, 194,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Invalid,
    Unverified,
    Refused,
    Cancelled,
    Unavailable,
    DeliveryUncertain,
}

/// Private validated representation. Text is never put in external command-line
/// arguments, diagnostics, or a temporary file visible to other processes.
pub struct KeyboardAction(Kind);

enum Kind {
    Text(String),
    Chord { key: u32, modifiers: u32 },
}

impl KeyboardAction {
    pub fn text(text: &str) -> Result<Self, Error> {
        if text.is_empty()
            || text.len() > 3 * MAX_TEXT_UTF16
            || text.encode_utf16().count() > MAX_TEXT_UTF16
            || text.chars().any(char::is_control)
        {
            return Err(Error::Invalid);
        }
        Ok(Self(Kind::Text(text.to_owned())))
    }

    pub fn chord(chord: &str) -> Result<Self, Error> {
        if chord.is_empty()
            || chord.len() > 64
            || !chord
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_+".contains(&b))
        {
            return Err(Error::Invalid);
        }
        let mut parts = chord.split('+').peekable();
        let mut modifiers = 0;
        while let Some(part) = parts.next() {
            let name = part.to_ascii_lowercase();
            if parts.peek().is_none() {
                let key = key_code(&name).ok_or(Error::Invalid)?;
                // Reject common compositor/session switches. A custom
                // compositor binding can still intercept an ordinary chord.
                if (modifiers & ALT != 0
                    && (matches!(key, 1 | 15 | 62)
                        || (modifiers & CTRL != 0 && (key == 111 || FUNCTION_KEYS.contains(&key)))))
                    || (modifiers & CTRL != 0 && modifiers & SHIFT != 0 && key == 1)
                {
                    return Err(Error::Invalid);
                }
                return Ok(Self(Kind::Chord { key, modifiers }));
            }
            let modifier = match name.as_str() {
                "ctrl" | "control" => CTRL,
                "shift" => SHIFT,
                "alt" => ALT,
                "altgr" => ALTGR,
                _ => return Err(Error::Invalid),
            };
            if modifiers & modifier != 0 {
                return Err(Error::Invalid);
            }
            modifiers |= modifier;
        }
        Err(Error::Invalid)
    }
}

fn printable_code(ch: char) -> Option<u32> {
    ASCII_CODES
        .iter()
        .find(|(lower, upper, _)| ch == *lower || ch == *upper)
        .map(|(_, _, code)| *code)
}

fn key_code(name: &str) -> Option<u32> {
    if name.len() == 1 {
        let ch = name.chars().next()?;
        return printable_code(ch);
    }
    if let Some(number) = name.strip_prefix('f') {
        if number.starts_with('0') {
            return None;
        }
        if let Some(code) = number
            .parse::<usize>()
            .ok()
            .and_then(|index| index.checked_sub(1))
            .and_then(|index| FUNCTION_KEYS.get(index))
        {
            return Some(*code);
        }
    }
    let (code, printable) = match name {
        "esc" | "escape" => (1, None),
        "backspace" => (14, None),
        "tab" => (15, None),
        "enter" | "return" => (28, None),
        "home" => (102, None),
        "up" => (103, None),
        "pageup" | "page_up" | "pgup" => (104, None),
        "left" => (105, None),
        "right" => (106, None),
        "end" => (107, None),
        "down" => (108, None),
        "pagedown" | "page_down" | "pgdn" => (109, None),
        "insert" => (110, None),
        "delete" | "del" => (111, None),
        "space" => (0, Some(' ')),
        "minus" => (0, Some('-')),
        "equal" => (0, Some('=')),
        "bracketleft" => (0, Some('[')),
        "bracketright" => (0, Some(']')),
        "semicolon" => (0, Some(';')),
        "apostrophe" => (0, Some('\'')),
        "grave" => (0, Some('`')),
        "backslash" => (0, Some('\\')),
        "comma" => (0, Some(',')),
        "period" => (0, Some('.')),
        "slash" => (0, Some('/')),
        _ => return None,
    };
    printable.map_or(Some(code), printable_code)
}

struct TextBatch {
    codes: Vec<u32>,
    keymap: String,
}
impl TextBatch {
    fn new(text: &str) -> Result<Self, Error> {
        let chars: Vec<_> = text.chars().collect();
        if chars.is_empty() || chars.len() > TEXT_CHUNK {
            return Err(Error::Invalid);
        }
        let mut chosen = HashMap::new();
        let mut entries = Vec::new();
        // Give each distinct ASCII symbol its physical printable key when
        // possible, before assigning unused printable codes to other symbols.
        for ch in chars.iter().copied() {
            let Some(code) = printable_code(ch) else {
                continue;
            };
            if chosen.contains_key(&ch) || entries.iter().any(|&(used, _)| used == code) {
                continue;
            }
            chosen.insert(ch, code);
            entries.push((code, ch));
        }
        for ch in chars.iter().copied() {
            if chosen.contains_key(&ch) {
                continue;
            }
            let Some(&code) = PRINTABLE_CODES
                .iter()
                .find(|&&code| entries.iter().all(|&(used, _)| used != code))
            else {
                return Err(Error::Invalid);
            };
            chosen.insert(ch, code);
            entries.push((code, ch));
        }
        let mut keymap = "xkb_keymap { xkb_keycodes { minimum = 8; maximum = 255;\n".to_owned();
        for (code, _) in &entries {
            writeln!(keymap, "<K{code}> = {};", code + 8).unwrap();
        }
        keymap.push_str("}; xkb_types { include \"complete\" }; xkb_compatibility { include \"complete\" }; xkb_symbols {\n");
        for (code, ch) in entries {
            writeln!(
                keymap,
                "key <K{code}> {{ type = \"ONE_LEVEL\", [ U{:04X} ] }};",
                ch as u32
            )
            .unwrap();
        }
        keymap.push_str("}; };\0");
        Ok(Self {
            codes: chars.into_iter().map(|ch| chosen[&ch]).collect(),
            keymap,
        })
    }
}

const STANDARD_KEYMAP: &str = concat!(
    "xkb_keymap { xkb_keycodes { include \"evdev+aliases(qwerty)\" };",
    " xkb_types { include \"complete\" }; xkb_compatibility { include \"complete\" };",
    " xkb_symbols { include \"pc+us+inet(evdev)\" }; };\0",
);

fn remaining(deadline: Instant) -> Result<Duration, Error> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    (!remaining.is_zero())
        .then_some(remaining)
        .ok_or(Error::Unavailable)
}

fn word(bytes: &[u8], pos: usize) -> Option<u32> {
    Some(u32::from_ne_bytes(
        bytes.get(pos..pos.checked_add(4)?)?.try_into().ok()?,
    ))
}

fn string_arg(buf: &mut Vec<u8>, value: &str) {
    buf.extend(((value.len() + 1) as u32).to_ne_bytes());
    buf.extend(value.as_bytes());
    buf.push(0);
    buf.resize(buf.len().next_multiple_of(4), 0);
}

fn message(buf: &mut Vec<u8>, object: u32, opcode: u16, payload: &[u8]) {
    buf.extend(object.to_ne_bytes());
    buf.extend((((payload.len() as u32 + 8) << 16) | u32::from(opcode)).to_ne_bytes());
    buf.extend(payload);
}

fn words(buf: &mut Vec<u8>, object: u32, opcode: u16, body: &[u32]) {
    buf.extend(object.to_ne_bytes());
    buf.extend(((((body.len() * 4 + 8) as u32) << 16) | u32::from(opcode)).to_ne_bytes());
    for &value in body {
        buf.extend(value.to_ne_bytes());
    }
}

fn bind(buf: &mut Vec<u8>, id: u32, interface: &str, object: u32) {
    let mut args = id.to_ne_bytes().to_vec();
    string_arg(&mut args, interface);
    args.extend(1u32.to_ne_bytes());
    args.extend(object.to_ne_bytes());
    message(buf, REGISTRY, 0, &args);
}

fn event_read(
    stream: &mut UnixStream,
    mut bytes: &mut [u8],
    deadline: Instant,
) -> Result<(), Error> {
    while !bytes.is_empty() {
        stream
            .set_read_timeout(Some(remaining(deadline)?))
            .map_err(|_| Error::Unavailable)?;
        match stream.read(bytes) {
            Ok(0) => return Err(Error::Unavailable),
            Ok(n) => {
                bytes = &mut bytes[n..];
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(Error::Unavailable),
        }
    }
    Ok(())
}

fn bounded_write(
    stream: &mut UnixStream,
    mut bytes: &[u8],
    deadline: Instant,
) -> Result<(), Error> {
    while !bytes.is_empty() {
        stream
            .set_write_timeout(Some(remaining(deadline)?))
            .map_err(|_| Error::Unavailable)?;
        match stream.write(bytes) {
            Ok(0) => return Err(Error::Unavailable),
            Ok(n) => {
                bytes = &bytes[n..];
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(Error::Unavailable),
        }
    }
    Ok(())
}

fn fd_write(
    stream: &mut UnixStream,
    packet: &[u8],
    fd: RawFd,
    deadline: Instant,
) -> Result<(), Error> {
    let mut iov = libc::iovec {
        iov_base: packet.as_ptr().cast_mut().cast(),
        iov_len: packet.len(),
    };
    // The usize array provides proper cmsghdr alignment and lives throughout sendmsg.
    let mut control = [0usize; 8];
    // SAFETY: msghdr is a POD initialized to valid empty fields before assignment.
    let mut header: libc::msghdr = unsafe { zeroed() };
    header.msg_iov = &mut iov;
    header.msg_iovlen = 1;
    header.msg_control = control.as_mut_ptr().cast();
    // SAFETY: Control provides aligned storage; the CMSG size checked below
    // covers precisely one SCM_RIGHTS record containing one live descriptor.
    unsafe {
        let size = size_of::<RawFd>() as u32;
        header.msg_controllen = libc::CMSG_SPACE(size) as usize;
        if header.msg_controllen > size_of_val(&control) {
            return Err(Error::Unavailable);
        }
        let cmsg = libc::CMSG_FIRSTHDR(&header);
        if cmsg.is_null() {
            return Err(Error::Unavailable);
        }
        (*cmsg).cmsg_level = libc::SOL_SOCKET;
        (*cmsg).cmsg_type = libc::SCM_RIGHTS;
        (*cmsg).cmsg_len = libc::CMSG_LEN(size) as usize;
        libc::CMSG_DATA(cmsg).cast::<RawFd>().write_unaligned(fd);
    }
    loop {
        stream
            .set_write_timeout(Some(remaining(deadline)?))
            .map_err(|_| Error::Unavailable)?;
        // SAFETY: Header, iovec and control buffer point to live allocations
        // for this syscall. The fd and socket are owned by the caller here.
        let n = unsafe { libc::sendmsg(stream.as_raw_fd(), &header, libc::MSG_NOSIGNAL) };
        if n > 0 {
            return bounded_write(stream, &packet[n as usize..], deadline);
        }
        if n < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
            continue;
        }
        return Err(Error::Unavailable);
    }
}

fn sealed_map(bytes: &[u8]) -> Result<File, Error> {
    // SAFETY: c string is static; a nonnegative returned fd is exclusively owned.
    let raw = unsafe {
        libc::memfd_create(
            c"yesko-wayland-keymap".as_ptr(),
            libc::MFD_ALLOW_SEALING | libc::MFD_CLOEXEC,
        )
    };
    if raw < 0 {
        return Err(Error::Unavailable);
    }
    // SAFETY: newly allocated valid fd, owned exactly here.
    let mut file = unsafe { File::from_raw_fd(raw) };
    file.write_all(bytes).map_err(|_| Error::Unavailable)?;
    // SAFETY: raw is still live; this fcntl opcode takes a scalar mask.
    if unsafe {
        libc::fcntl(
            raw,
            libc::F_ADD_SEALS,
            libc::F_SEAL_SEAL | libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_WRITE,
        )
    } != 0
    {
        return Err(Error::Unavailable);
    }
    Ok(file)
}

struct Wire {
    stream: UnixStream,
    next: u32,
    seat: Option<u32>,
    manager: Option<u32>,
    discovering: bool,
    // A partial write may leave an unterminated request. Never append a
    // release/destructor frame after a fatal transport or protocol error;
    // dropping the sole connection removes the isolated virtual device.
    broken: bool,
}

impl Wire {
    fn new(stream: UnixStream, deadline: Instant) -> Result<Self, Error> {
        let mut wire = Self {
            stream,
            // The registry is allocated as object 2 below. libwayland
            // rejects any new_id that skips an unallocated object ID.
            // Its first discovery callback must therefore be object 3.
            next: REGISTRY + 1,
            seat: None,
            manager: None,
            discovering: true,
            broken: false,
        };
        let mut out = Vec::new();
        words(&mut out, DISPLAY, 1, &[REGISTRY]);
        wire.sync(out, deadline)?;
        let (seat, manager) = (
            wire.seat.ok_or(Error::Unverified)?,
            wire.manager.ok_or(Error::Unverified)?,
        );
        wire.discovering = false;
        // This request buffer allocates 4, 5 and 6 in order (seat,
        // manager, keyboard) before the next callback. Never recycle
        // callback IDs after wl_display.delete_id; this action is bounded.
        wire.next = KEYBOARD + 1;
        let mut out = Vec::new();
        bind(&mut out, seat, SEAT_NAME, SEAT_OBJECT);
        bind(&mut out, manager, MANAGER_NAME, MANAGER);
        words(&mut out, MANAGER, 0, &[SEAT_OBJECT, KEYBOARD]);
        wire.sync(out, deadline)?;
        Ok(wire)
    }

    fn global(&mut self, body: &[u8]) -> Result<(), Error> {
        let (name, len) = (
            word(body, 0).ok_or(Error::Unverified)?,
            word(body, 4).ok_or(Error::Unverified)? as usize,
        );
        let text = body
            .get(8..8usize.checked_add(len).ok_or(Error::Unverified)?)
            .ok_or(Error::Unverified)?;
        let interface = std::str::from_utf8(text.strip_suffix(&[0]).ok_or(Error::Unverified)?)
            .map_err(|_| Error::Unverified)?;
        let version = word(body, 8 + len.next_multiple_of(4)).ok_or(Error::Unverified)?;
        let target = match interface {
            SEAT_NAME => &mut self.seat,
            MANAGER_NAME => &mut self.manager,
            _ => return Ok(()),
        };
        if !self.discovering || version == 0 || name == 0 || target.replace(name).is_some() {
            return Err(Error::Unverified);
        }
        Ok(())
    }

    fn sync(&mut self, out: Vec<u8>, deadline: Instant) -> Result<(), Error> {
        if self.broken {
            return Err(Error::Unavailable);
        }
        let result = self.sync_inner(out, deadline);
        if result.is_err() {
            self.broken = true;
        }
        result
    }

    fn sync_inner(&mut self, mut out: Vec<u8>, deadline: Instant) -> Result<(), Error> {
        let deadline = deadline.min(Instant::now() + IO_BUDGET);
        let callback = self.next;
        self.next = self.next.checked_add(1).ok_or(Error::Unavailable)?;
        words(&mut out, DISPLAY, 0, &[callback]);
        bounded_write(&mut self.stream, &out, deadline)?;
        for _ in 0..MAX_EVENTS_PER_SYNC {
            let mut head = [0; 8];
            event_read(&mut self.stream, &mut head, deadline)?;
            let object = word(&head, 0).ok_or(Error::Unverified)?;
            let tag = word(&head, 4).ok_or(Error::Unverified)?;
            let (len, op) = ((tag >> 16) as usize, tag as u16);
            if !(8..=MAX_EVENT_BYTES).contains(&len) || len % 4 != 0 {
                return Err(Error::Unverified);
            }
            let mut body = vec![0; len - 8];
            event_read(&mut self.stream, &mut body, deadline)?;
            match (object, op) {
                (DISPLAY, 0) => return Err(Error::Unavailable), // wl_display.error
                (REGISTRY, 0) => self.global(&body)?,
                (REGISTRY, 1) if [self.seat, self.manager].contains(&word(&body, 0)) => {
                    return Err(Error::Unverified)
                }
                (id, 0) if id == callback && len == 12 => return Ok(()),
                _ => {}
            }
        }
        Err(Error::Unverified)
    }

    fn keymap(&mut self, keymap: &str, deadline: Instant) -> Result<(), Error> {
        if self.broken {
            return Err(Error::Unavailable);
        }
        let f = sealed_map(keymap.as_bytes())?;
        let mut out = Vec::new();
        words(&mut out, KEYBOARD, 0, &[1, keymap.len() as u32]);
        if let Err(e) = fd_write(
            &mut self.stream,
            &out,
            f.as_raw_fd(),
            deadline.min(Instant::now() + IO_BUDGET),
        ) {
            self.broken = true;
            return Err(e);
        }
        self.sync(Vec::new(), deadline)
    }

    fn tap(&mut self, key: u32, modifiers: u32, deadline: Instant) -> Result<(), Error> {
        // SAFETY: timespec is POD; clock_gettime fills the valid writable buffer.
        let mut time: libc::timespec = unsafe { zeroed() };
        if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut time) } != 0 {
            return Err(Error::Unavailable);
        }
        let now = ((time.tv_sec as u64)
            .wrapping_mul(1000)
            .wrapping_add(time.tv_nsec as u64 / 1_000_000)) as u32;
        let mut out = Vec::new();
        if modifiers != 0 {
            words(&mut out, KEYBOARD, 2, &[modifiers, 0, 0, 0]);
        }
        words(&mut out, KEYBOARD, 1, &[now, key, 1]);
        words(&mut out, KEYBOARD, 1, &[now, key, 0]);
        if modifiers != 0 {
            words(&mut out, KEYBOARD, 2, &[0, 0, 0, 0]);
        }
        // Once any mutation is attempted, do not retry the key. A dead
        // connection also destroys this isolated virtual input device.
        self.sync(out, deadline)
            .map_err(|_| Error::DeliveryUncertain)
    }

    fn destroy(&mut self) -> Result<(), Error> {
        let mut out = Vec::new();
        words(&mut out, KEYBOARD, 3, &[]);
        self.sync(out, Instant::now() + CLEANUP_BUDGET)
    }
}

fn check(
    cancelled: &AtomicBool,
    guard: &mut impl FnMut(Instant) -> bool,
    deadline: Instant,
) -> Result<(), Error> {
    remaining(deadline)?;
    if cancelled.load(Ordering::Acquire) {
        return Err(Error::Cancelled);
    }
    if !guard(deadline.min(Instant::now() + GUARD_BUDGET)) {
        return Err(Error::Refused);
    }
    if cancelled.load(Ordering::Acquire) {
        return Err(Error::Cancelled);
    }
    remaining(deadline)?;
    Ok(())
}

fn send_connected(
    stream: UnixStream,
    action: &KeyboardAction,
    cancelled: &AtomicBool,
    mut guard: impl FnMut(Instant) -> bool,
) -> Result<(), Error> {
    let deadline = Instant::now() + ACTION_BUDGET;
    // Refuse before creating devices when already cancelled.
    if cancelled.load(Ordering::Acquire) {
        return Err(Error::Cancelled);
    }
    let mut wire = Wire::new(stream, deadline)?;
    let mut effect = false;
    let result = (|| {
        check(cancelled, &mut guard, deadline)?;
        match &action.0 {
            Kind::Chord { key, modifiers } => {
                wire.keymap(STANDARD_KEYMAP, deadline)?;
                check(cancelled, &mut guard, deadline)?;
                effect = true;
                wire.tap(*key, *modifiers, deadline)?;
            }
            Kind::Text(text) => {
                let chars: Vec<_> = text.chars().collect();
                for chunk in chars.chunks(TEXT_CHUNK) {
                    let batch = TextBatch::new(&chunk.iter().collect::<String>())?;
                    wire.keymap(&batch.keymap, deadline)?;
                    for key in batch.codes {
                        check(cancelled, &mut guard, deadline)?;
                        effect = true;
                        wire.tap(key, 0, deadline)?;
                    }
                }
            }
        }
        check(cancelled, &mut guard, deadline)?;
        Ok(())
    })();
    let cleanup = wire.destroy();
    match (result, cleanup, effect) {
        (Ok(()), Ok(()), _) => Ok(()),
        (_, _, true) => Err(Error::DeliveryUncertain),
        (Err(e), _, false) => Err(e),
        (Ok(()), Err(e), false) => Err(e),
    }
}

/// Connect to an exact discovered user-owned Wayland socket. The expected
/// compositor PID is established by the caller through its verified session,
/// never supplied by a remote tool argument. The guard checks the selected
/// foreground surface and lock state before each effect without changing focus.
pub fn send(
    socket: &Path,
    expected_compositor_pid: u32,
    action: &KeyboardAction,
    cancelled: &AtomicBool,
    guard: impl FnMut(Instant) -> bool,
) -> Result<(), Error> {
    if cancelled.load(Ordering::Acquire) {
        return Err(Error::Cancelled);
    }
    if !socket.is_absolute() || expected_compositor_pid == 0 {
        return Err(Error::Unverified);
    }
    verify_private_runtime_dir(socket.parent().ok_or(Error::Unverified)?)
        .map_err(|_| Error::Unverified)?;
    let stream =
        connect_same_user(socket, Instant::now() + IO_BUDGET).map_err(|_| Error::Unverified)?;
    // SAFETY: Linux ucred is POD; getsockopt writes into valid buffers.
    let mut creds: libc::ucred = unsafe { zeroed() };
    let mut len = size_of::<libc::ucred>() as libc::socklen_t;
    if unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut creds as *mut libc::ucred).cast(),
            &mut len,
        )
    } != 0
        || len as usize != size_of::<libc::ucred>()
        || creds.pid <= 0
        || creds.pid as u32 != expected_compositor_pid
    {
        return Err(Error::Unverified);
    }
    send_connected(stream, action, cancelled, guard)
}

#[cfg(test)]
#[path = "keyboard_wayland/tests.rs"]
mod tests;
