//! Verified image previews and screenshot dimensions.
use base64::{engine::general_purpose::STANDARD, Engine};
use serde::Serialize;
use std::{
    io::Write,
    path::{Path, PathBuf},
    process::Stdio,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Mutex,
    },
    thread,
    time::{Duration, Instant},
};

pub const MAX_IMAGE_BYTES: usize = 2 * 1024 * 1024;
const MAX_PIXELS: u64 = 16 * 1024 * 1024;
const MAX_FRAMES: u32 = 64;
const PNG: &[u8] = b"\x89PNG\r\n\x1a\n";
static PENDING: AtomicUsize = AtomicUsize::new(0);
static CODEC: Mutex<()> = Mutex::new(());

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImageError {
    Input,
    Empty,
    TooLarge,
    Unsupported,
    Invalid,
    Dimensions,
    Busy,
    DecoderUnavailable,
    ResourceLimit,
}
impl ImageError {
    pub fn code(self) -> &'static str {
        match self {
            Self::Input => "IMAGE_INPUT",
            Self::Empty => "IMAGE_EMPTY",
            Self::TooLarge => "IMAGE_TOO_LARGE",
            Self::Unsupported => "IMAGE_UNSUPPORTED",
            Self::Invalid => "IMAGE_INVALID",
            Self::Dimensions => "IMAGE_DIMENSIONS",
            Self::Busy => "IMAGE_BUSY",
            Self::DecoderUnavailable => "IMAGE_DECODER_UNAVAILABLE",
            Self::ResourceLimit => "IMAGE_RESOURCE_LIMIT",
        }
    }
}
impl std::fmt::Display for ImageError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Input => "Expected image bytes or a byte reader.",
            Self::Empty => "The image is empty.",
            Self::TooLarge => "Image exceeds 2 MiB. Use a smaller copy.",
            Self::Unsupported => "Unsupported image format. Use PNG, JPEG or WebP.",
            Self::Invalid => "Invalid, damaged or truncated image.",
            Self::Dimensions => "Image dimensions or frame count exceed the decoded pixel budget.",
            Self::Busy => "Image decoder is busy. Retry shortly.",
            Self::DecoderUnavailable => "Image decoder unavailable.",
            Self::ResourceLimit => {
                "Image decoding exceeded its time or memory budget. Use a smaller copy."
            }
        })
    }
}
impl std::error::Error for ImageError {}
type Result<T> = std::result::Result<T, ImageError>;
#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct ImageContent {
    #[serde(rename = "type")]
    pub kind: &'static str,
    #[serde(rename = "mimeType")]
    pub mime_type: &'static str,
    pub data: String,
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum Format {
    Png,
    Jpeg,
    Webp,
}
impl Format {
    fn mime(self) -> &'static str {
        match self {
            Self::Png => "image/png",
            Self::Jpeg => "image/jpeg",
            Self::Webp => "image/webp",
        }
    }
}
fn detect(b: &[u8]) -> Result<Format> {
    if b.starts_with(PNG) {
        Ok(Format::Png)
    } else if b.starts_with(&[255, 216]) {
        Ok(Format::Jpeg)
    } else if b.starts_with(b"RIFF") && b.get(8..12) == Some(b"WEBP") {
        Ok(Format::Webp)
    } else {
        Err(ImageError::Unsupported)
    }
}
fn checked_input(b: &[u8]) -> Result<Format> {
    if b.is_empty() {
        return Err(ImageError::Empty);
    }
    if b.len() > MAX_IMAGE_BYTES {
        return Err(ImageError::TooLarge);
    }
    detect(b)
}
struct Permit;
impl Permit {
    fn acquire() -> Result<Self> {
        PENDING
            .try_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                (n < 4).then_some(n + 1)
            })
            .map(|_| Self)
            .map_err(|_| ImageError::Busy)
    }
}
impl Drop for Permit {
    fn drop(&mut self) {
        PENDING.fetch_sub(1, Ordering::AcqRel);
    }
}
#[derive(Clone)]
pub struct Decoder {
    worker: PathBuf,
}
impl Decoder {
    /// Worker must be an absolute path to the trusted, installed companion binary.
    pub fn new(worker: &Path) -> Self {
        Self {
            worker: worker.to_owned(),
        }
    }
    pub fn image_content(&self, bytes: &[u8]) -> Result<ImageContent> {
        let _permit = Permit::acquire()?;
        self.encode(bytes)
    }
    /// Reader must enforce a bounded, authorized read; admission precedes invocation.
    pub fn image_content_from(
        &self,
        read: impl FnOnce() -> Result<Vec<u8>>,
    ) -> Result<ImageContent> {
        let _permit = Permit::acquire()?;
        self.encode(&read()?)
    }
    fn encode(&self, bytes: &[u8]) -> Result<ImageContent> {
        let format = checked_input(bytes)?;
        let serial = CODEC.lock().map_err(|_| ImageError::DecoderUnavailable)?;
        self.run_worker(bytes)?;
        drop(serial);
        Ok(ImageContent {
            kind: "image",
            mime_type: format.mime(),
            data: STANDARD.encode(bytes),
        })
    }
    fn run_worker(&self, bytes: &[u8]) -> Result<()> {
        if !self.worker.is_absolute() {
            return Err(ImageError::DecoderUnavailable);
        }
        let mut child = crate::worker_command(&self.worker, "image")
            .env_clear()
            .current_dir("/")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| ImageError::DecoderUnavailable)?;
        let mut stdin = child.stdin.take().expect("piped stdin");
        let deadline = Instant::now() + Duration::from_secs(8);
        thread::scope(|scope| {
            let writer = scope.spawn(move || stdin.write_all(bytes));
            let status = loop {
                match child.try_wait() {
                    Ok(Some(status)) => break Ok(status),
                    Ok(None) if Instant::now() < deadline => {
                        thread::sleep(Duration::from_millis(10))
                    }
                    result => {
                        let _ = child.kill();
                        let _ = child.wait();
                        break Err(if result.is_err() {
                            ImageError::DecoderUnavailable
                        } else {
                            ImageError::ResourceLimit
                        });
                    }
                }
            };
            let written = writer.join().map_err(|_| ImageError::DecoderUnavailable)?;
            let status = status?;
            if let Err(e) = written {
                if e.kind() != std::io::ErrorKind::BrokenPipe {
                    return Err(ImageError::DecoderUnavailable);
                }
            }
            match status.code() {
                Some(0) => Ok(()),
                Some(2) => Err(ImageError::Invalid),
                Some(3) => Err(ImageError::Dimensions),
                Some(4) => Err(ImageError::ResourceLimit),
                _ => {
                    #[cfg(target_os = "linux")]
                    {
                        use std::os::unix::process::ExitStatusExt;
                        if matches!(
                            status.signal(),
                            Some(libc::SIGXCPU | libc::SIGKILL | libc::SIGABRT)
                        ) {
                            return Err(ImageError::ResourceLimit);
                        }
                    }
                    Err(ImageError::DecoderUnavailable)
                }
            }
        })
    }
}
fn require(ok: bool) -> Result<()> {
    if ok {
        Ok(())
    } else {
        Err(ImageError::Invalid)
    }
}
fn be32(b: &[u8]) -> u32 {
    u32::from_be_bytes(b.try_into().expect("four bytes"))
}
fn le32(b: &[u8]) -> u32 {
    u32::from_le_bytes(b.try_into().expect("four bytes"))
}
fn be16(b: &[u8]) -> u32 {
    u32::from(u16::from_be_bytes(b.try_into().expect("two bytes")))
}
fn le24(b: &[u8]) -> u32 {
    le32(&[b[0], b[1], b[2], 0])
}
fn budget(w: u32, h: u32, frames: u32) -> Result<()> {
    let pixels = u64::from(w) * u64::from(h);
    if w == 0
        || h == 0
        || w > 16384
        || h > 16384
        || frames == 0
        || frames > MAX_FRAMES
        || pixels > MAX_PIXELS
        || pixels * u64::from(frames) > 2 * MAX_PIXELS
    {
        return Err(ImageError::Dimensions);
    }
    Ok(())
}
#[derive(Clone, Copy)]
struct Meta {
    w: u32,
    h: u32,
    frames: u32,
    animated: bool,
}
fn png_meta(b: &[u8]) -> Result<Meta> {
    let mut p = 8;
    let mut meta = Meta {
        w: 0,
        h: 0,
        frames: 1,
        animated: false,
    };
    let mut raster = false;
    let mut frames = 0;
    while b.len() - p >= 12 {
        let n = be32(&b[p..p + 4]) as usize;
        require(n <= b.len() - p - 12)?;
        let end = p + 8 + n;
        let kind = &b[p + 4..p + 8];
        let data = &b[p + 8..end];
        require(crc32fast::hash(&b[p + 4..end]) == be32(&b[end..end + 4]))?;
        if p == 8 {
            require(kind == b"IHDR" && n == 13)?;
            meta.w = be32(&data[..4]);
            meta.h = be32(&data[4..8]);
            budget(meta.w, meta.h, 1)?;
        } else {
            require(kind != b"IHDR")?;
        }
        match kind {
            b"acTL" => {
                require(n == 8 && !meta.animated && !raster)?;
                meta.frames = be32(&data[..4]);
                meta.animated = true;
                budget(meta.w, meta.h, meta.frames)?;
            }
            b"fcTL" => {
                require(n == 26 && meta.animated)?;
                frames += 1;
                require(frames <= meta.frames)?;
                let w = be32(&data[4..8]);
                let h = be32(&data[8..12]);
                budget(w, h, 1)?;
                require(
                    u64::from(be32(&data[12..16])) + u64::from(w) <= u64::from(meta.w)
                        && u64::from(be32(&data[16..20])) + u64::from(h) <= u64::from(meta.h),
                )?;
            }
            b"IDAT" => raster = true,
            b"IEND" => {
                require(
                    n == 0
                        && raster
                        && end + 4 == b.len()
                        && (!meta.animated || frames == meta.frames),
                )?;
                return Ok(meta);
            }
            _ => {}
        }
        p = end + 4;
    }
    Err(ImageError::Invalid)
}
fn sof(mark: u8) -> bool {
    matches!(mark,0xc0..=0xc3|0xc5..=0xc7|0xc9..=0xcb|0xcd..=0xcf)
}
fn jpeg_meta(b: &[u8], header_only: bool) -> Result<Meta> {
    let mut p = 2;
    let mut meta = Meta {
        w: 0,
        h: 0,
        frames: 1,
        animated: false,
    };
    let mut scans = 0;
    let mut progressive = false;
    while p < b.len() {
        require(b[p] == 255)?;
        while b.get(p) == Some(&255) {
            p += 1;
        }
        let mark = *b.get(p).ok_or(ImageError::Invalid)?;
        p += 1;
        if mark == 0xd9 {
            require(scans > 0 && meta.w > 0 && p == b.len())?;
            return Ok(meta);
        }
        require(mark != 0 && mark != 0xd8 && !(0xd0..=0xd7).contains(&mark))?;
        if mark == 1 {
            continue;
        }
        require(b.len() - p >= 2)?;
        let n = be16(&b[p..p + 2]) as usize;
        require(n >= 2 && n <= b.len() - p)?;
        if sof(mark) {
            progressive = mark == 0xc2;
            require(n >= 8 && meta.w == 0)?;
            meta.h = be16(&b[p + 3..p + 5]);
            meta.w = be16(&b[p + 5..p + 7]);
            if header_only {
                require(meta.w > 0 && meta.h > 0)?;
                return Ok(meta);
            }
            budget(meta.w, meta.h, 1)?;
        }
        p += n;
        if mark == 0xda {
            scans += 1;
            require(meta.w > 0)?;
            let sos_start = p;
            let mut any = false;
            loop {
                let v = *b.get(p).ok_or(ImageError::Invalid)?;
                if v != 255 {
                    any = true;
                    p += 1;
                    continue;
                }
                let start = p;
                while b.get(p) == Some(&255) {
                    p += 1;
                }
                let esc = *b.get(p).ok_or(ImageError::Invalid)?;
                if esc == 0 || (0xd0..=0xd7).contains(&esc) {
                    any |= esc == 0;
                    p += 1;
                } else {
                    require(any && (progressive || start.saturating_sub(sos_start) >= 2))?;
                    p = start;
                    break;
                }
            }
        }
    }
    Err(ImageError::Invalid)
}
fn webp_raster(kind: &[u8], d: &[u8]) -> Result<(u32, u32)> {
    if kind == b"VP8L" {
        require(d.len() >= 5 && d[0] == 0x2f)?;
        let v = le32(&d[1..5]);
        Ok((1 + (v & 0x3fff), 1 + ((v >> 14) & 0x3fff)))
    } else {
        require(d.len() >= 10 && d[3..6] == [157, 1, 42])?;
        Ok((
            u32::from(u16::from_le_bytes([d[6], d[7]]) & 0x3fff),
            u32::from(u16::from_le_bytes([d[8], d[9]]) & 0x3fff),
        ))
    }
}
fn webp_meta(b: &[u8]) -> Result<Meta> {
    require(b.len() >= 20 && le32(&b[4..8]) as u64 + 8 == b.len() as u64)?;
    let mut p = 12;
    let mut meta = Meta {
        w: 0,
        h: 0,
        frames: 0,
        animated: false,
    };
    let mut canvas = false;
    let mut raster = false;
    while b.len() - p >= 8 {
        let kind = &b[p..p + 4];
        let n = le32(&b[p + 4..p + 8]) as usize;
        require(n <= b.len() - p - 8 && (n & 1) <= b.len() - p - 8 - n)?;
        let end = p + 8 + n;
        let d = &b[p + 8..end];
        match kind {
            b"VP8X" => {
                require(p == 12 && n == 10)?;
                canvas = true;
                meta.animated = d[0] & 2 != 0;
                meta.w = 1 + le24(&d[4..7]);
                meta.h = 1 + le24(&d[7..10]);
                budget(meta.w, meta.h, 1)?;
            }
            b"VP8 " | b"VP8L" => {
                require(!raster && !meta.animated)?;
                let (w, h) = webp_raster(kind, d)?;
                budget(w, h, 1)?;
                if canvas {
                    require(w == meta.w && h == meta.h)?;
                } else {
                    meta.w = w;
                    meta.h = h;
                }
                raster = true;
            }
            b"ANMF" => {
                require(canvas && meta.animated && n >= 16)?;
                let w = 1 + le24(&d[6..9]);
                let h = 1 + le24(&d[9..12]);
                budget(w, h, 1)?;
                require(
                    2 * u64::from(le24(&d[..3])) + u64::from(w) <= u64::from(meta.w)
                        && 2 * u64::from(le24(&d[3..6])) + u64::from(h) <= u64::from(meta.h),
                )?;
                meta.frames += 1;
                budget(meta.w, meta.h, meta.frames)?;
            }
            _ => {}
        }
        p = end + (n & 1);
    }
    require(
        p == b.len()
            && if meta.animated {
                meta.frames > 0
            } else {
                raster
            },
    )?;
    if !meta.animated {
        meta.frames = 1;
    }
    Ok(meta)
}
/// Header metadata only, not a trust or image-validation boundary. No preview byte cap.
pub fn image_size(b: &[u8]) -> Result<(u32, u32)> {
    match detect(b)? {
        Format::Png => {
            require(b.len() >= 24 && &b[12..16] == b"IHDR" && be32(&b[8..12]) == 13)?;
            let w = be32(&b[16..20]);
            let h = be32(&b[20..24]);
            require(w > 0 && h > 0)?;
            Ok((w, h))
        }
        Format::Jpeg => {
            let m = jpeg_meta(b, true)?;
            Ok((m.w, m.h))
        }
        Format::Webp => Err(ImageError::Unsupported),
    }
}
fn codec_error(e: image::ImageError) -> ImageError {
    if matches!(e, image::ImageError::Limits(_)) {
        ImageError::ResourceLimit
    } else {
        ImageError::Invalid
    }
}
// Validate the default image (IDAT) even when it is separate from APNG frames.
// Consume every row of every Adam7 pass, but never assemble a disposable canvas.
fn decode_png_default(bytes: &[u8], m: Meta) -> Result<()> {
    let png_error = |err| match err {
        png::DecodingError::LimitsExceeded => ImageError::ResourceLimit,
        _ => ImageError::Invalid,
    };
    let mut decoder = png::Decoder::new(std::io::Cursor::new(bytes));
    decoder.set_transformations(png::Transformations::EXPAND);
    let mut reader = decoder.read_info().map_err(png_error)?;
    require(reader.info().size() == (m.w, m.h))?;
    require(reader.info().animation_control.is_some() == m.animated)?;
    while reader.next_row().map_err(png_error)?.is_some() {}
    Ok(())
}
fn decode_static(d: impl image::ImageDecoder, m: Meta) -> Result<()> {
    require(d.dimensions() == (m.w, m.h))?;
    let n = usize::try_from(d.total_bytes()).map_err(|_| ImageError::ResourceLimit)?;
    let mut pixels = Vec::new();
    pixels
        .try_reserve_exact(n)
        .map_err(|_| ImageError::ResourceLimit)?;
    pixels.resize(n, 0);
    d.read_image(&mut pixels).map_err(codec_error)
}
fn decode_frames(frames: image::Frames<'_>, m: Meta) -> Result<()> {
    let mut count = 0;
    for frame in frames {
        let frame = frame.map_err(codec_error)?;
        count += 1;
        budget(m.w, m.h, count)?;
        require(frame.buffer().dimensions() == (m.w, m.h) && count <= m.frames)?;
    }
    require(count == m.frames)
}
/// Internal worker entry point; invoke only after setting process resource limits.
#[doc(hidden)]
pub fn validate_in_worker(bytes: &[u8]) -> Result<()> {
    use image::{AnimationDecoder, ImageDecoder};
    use std::io::Cursor;
    match checked_input(bytes)? {
        Format::Png => {
            let m = png_meta(bytes)?;
            decode_png_default(bytes, m)?;
            if !m.animated {
                return Ok(());
            }
            let d = image::codecs::png::PngDecoder::new(Cursor::new(bytes)).map_err(codec_error)?;
            require(d.dimensions() == (m.w, m.h))?;
            decode_frames(d.apng().map_err(codec_error)?.into_frames(), m)
        }
        Format::Jpeg => {
            let m = jpeg_meta(bytes, false)?;
            let options = zune_core::options::DecoderOptions::default()
                .set_strict_mode(true)
                .set_use_unsafe(false);
            let mut d = zune_jpeg::JpegDecoder::new_with_options(
                zune_core::bytestream::ZCursor::new(bytes),
                options,
            );
            let decoded = d.decode().map_err(|_| ImageError::Invalid)?;
            require(!decoded.is_empty() && d.dimensions() == Some((m.w as usize, m.h as usize)))
        }
        Format::Webp => {
            let m = webp_meta(bytes)?;
            let d =
                image::codecs::webp::WebPDecoder::new(Cursor::new(bytes)).map_err(codec_error)?;
            require(d.dimensions() == (m.w, m.h) && d.has_animation() == m.animated)?;
            if m.animated {
                decode_frames(d.into_frames(), m)
            } else {
                decode_static(d, m)
            }
        }
    }
}
