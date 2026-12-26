//! Pure little-endian Wayland codecs. No compositor connections or input injection.
use crate::contract::Fault;

pub const DISPLAY_ID: u32 = 1;
pub const REQ_SYNC: u16 = 0;
pub const REQ_GET_REGISTRY: u16 = 1;
pub const EV_ERROR: u16 = 0;
pub const EV_DELETE_ID: u16 = 1;
pub const MGR_CREATE_POINTER: u16 = 0;
pub const MGR_DESTROY: u16 = 1;
pub const PTR_MOTION: u16 = 0;
pub const PTR_MOTION_ABSOLUTE: u16 = 1;
pub const PTR_BUTTON: u16 = 2;
pub const PTR_FRAME: u16 = 4;
pub const PTR_DESTROY: u16 = 8;
pub const MANAGER_INTERFACE: &str = "zwlr_virtual_pointer_manager_v1";
pub const SEAT_INTERFACE: &str = "wl_seat";
pub const SEAT_EV_NAME: u16 = 1;
pub const VK_INTERFACE: &str = "zwp_virtual_keyboard_manager_v1";
pub const VK_CREATE: u16 = 0;
pub const VK_KEYMAP: u16 = 0;
pub const VK_KEY: u16 = 1;
pub const VK_MODIFIERS: u16 = 2;
pub const XKB_KEYMAP_FORMAT_V1: u32 = 1;
pub const PRESSED: u32 = 1;
pub const RELEASED: u32 = 0;

fn malformed() -> Fault {
    Fault::new("wire_error", "Malformed or out-of-range Wayland data.")
}

pub fn wl_string(value: &str) -> Result<Vec<u8>, Fault> {
    if value.contains('\0') {
        return Err(malformed());
    }
    let len = value.len().checked_add(1).ok_or_else(malformed)?;
    let len32 = u32::try_from(len).map_err(|_| malformed())?;
    let padded = len.checked_add(3).ok_or_else(malformed)? & !3;
    let mut result = len32.to_le_bytes().to_vec();
    result.extend_from_slice(value.as_bytes());
    result.resize(padded.checked_add(4).ok_or_else(malformed)?, 0);
    Ok(result)
}

pub fn to_fixed(value: f64) -> Result<i32, Fault> {
    let scaled = value * 256.0;
    let rounded = scaled.round_ties_even();
    if !rounded.is_finite() || rounded < f64::from(i32::MIN) || rounded > f64::from(i32::MAX) {
        return Err(malformed());
    }
    Ok(rounded as i32)
}

pub fn encode_msg(object: u32, opcode: u16, body: &[u8]) -> Result<Vec<u8>, Fault> {
    let size = body.len().checked_add(8).ok_or_else(malformed)?;
    if object == 0 || size > usize::from(u16::MAX) || !size.is_multiple_of(4) {
        return Err(malformed());
    }
    let mut frame = Vec::with_capacity(size);
    frame.extend_from_slice(&object.to_le_bytes());
    frame.extend_from_slice(&(((size as u32) << 16) | u32::from(opcode)).to_le_bytes());
    frame.extend_from_slice(body);
    Ok(frame)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event {
    pub object: u32,
    pub opcode: u16,
    pub body: Vec<u8>,
}

fn uint(bytes: &[u8], offset: usize) -> Result<u32, Fault> {
    let end = offset.checked_add(4).ok_or_else(malformed)?;
    let slice = bytes.get(offset..end).ok_or_else(malformed)?;
    Ok(u32::from_le_bytes(
        slice.try_into().map_err(|_| malformed())?,
    ))
}

pub fn parse_events(mut bytes: &[u8]) -> Result<(Vec<Event>, &[u8]), Fault> {
    let mut events = Vec::new();
    while bytes.len() >= 8 {
        let object = uint(bytes, 0)?;
        let sizeop = uint(bytes, 4)?;
        let size = (sizeop >> 16) as usize;
        if object == 0 || size < 8 || !size.is_multiple_of(4) {
            return Err(malformed());
        }
        if bytes.len() < size {
            break;
        }
        events.push(Event {
            object,
            opcode: (sizeop & 0xffff) as u16,
            body: bytes[8..size].to_vec(),
        });
        bytes = &bytes[size..];
    }
    Ok((events, bytes))
}

fn read_string(bytes: &[u8], offset: usize) -> Result<(&[u8], usize), Fault> {
    let len = uint(bytes, offset)? as usize;
    if len == 0 {
        return Err(malformed());
    }
    let start = offset.checked_add(4).ok_or_else(malformed)?;
    let end = start.checked_add(len).ok_or_else(malformed)?;
    let padded = start
        .checked_add(len.checked_add(3).ok_or_else(malformed)? & !3)
        .ok_or_else(malformed)?;
    let raw = bytes.get(start..end).ok_or_else(malformed)?;
    if bytes.len() < padded || raw.last() != Some(&0) || raw[..len - 1].contains(&0) {
        return Err(malformed());
    }
    Ok((&raw[..len - 1], padded))
}

pub fn parse_global(body: &[u8]) -> Result<(u32, String, u32), Fault> {
    let name = uint(body, 0)?;
    let (raw, next) = read_string(body, 4)?;
    let interface = std::str::from_utf8(raw)
        .map_err(|_| malformed())?
        .to_owned();
    let version = uint(body, next)?;
    if next.checked_add(4) != Some(body.len()) {
        return Err(malformed());
    }
    Ok((name, interface, version))
}

pub fn parse_error(body: &[u8]) -> Result<(u32, u32, String), Fault> {
    let object = uint(body, 0)?;
    let code = uint(body, 4)?;
    let (raw, next) = read_string(body, 8)?;
    if next != body.len() {
        return Err(malformed());
    }
    Ok((object, code, String::from_utf8_lossy(raw).into_owned()))
}
