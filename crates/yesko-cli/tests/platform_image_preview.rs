use base64::{engine::general_purpose::STANDARD, Engine};
use std::{
    path::Path,
    sync::{Arc, Barrier},
    thread,
};
use yesko_core::platform::image_preview::{image_size, Decoder, ImageError, MAX_IMAGE_BYTES};

fn decoder() -> Decoder {
    Decoder::new(Path::new(env!("CARGO_BIN_EXE_Yesko")))
}
const PNG: &[u8] = include_bytes!("../../yesko-core/tests/fixtures/png");
const JPEG: &[u8] = include_bytes!("../../yesko-core/tests/fixtures/jpeg");
const LOSSLESS: &[u8] = include_bytes!("../../yesko-core/tests/fixtures/lossless");
const LOSSY: &[u8] = include_bytes!("../../yesko-core/tests/fixtures/lossy");

#[test]
fn source_regressions() {
    let d = decoder();
    for (mime, bytes) in [
        ("image/png", PNG),
        ("image/jpeg", JPEG),
        (
            "image/jpeg",
            include_bytes!("../../yesko-core/tests/fixtures/progressive").as_slice(),
        ),
        ("image/webp", LOSSLESS),
        ("image/webp", LOSSY),
        (
            "image/webp",
            include_bytes!("../../yesko-core/tests/fixtures/animatedWebp").as_slice(),
        ),
        (
            "image/png",
            include_bytes!("../../yesko-core/tests/fixtures/animatedPng").as_slice(),
        ),
    ] {
        let block = d.image_content(bytes).unwrap();
        assert_eq!(
            serde_json::to_value(block).unwrap(),
            serde_json::json!({"type":"image", "mimeType":mime,"data":STANDARD.encode(bytes)})
        );
    }
    assert_eq!(image_size(PNG), Ok((3, 2)));
    assert_eq!(image_size(JPEG), Ok((3, 2)));
    assert_eq!(d.image_content(&[]), Err(ImageError::Empty));
    assert_eq!(
        d.image_content(b"<svg>DO_NOT_ECHO</svg>"),
        Err(ImageError::Unsupported)
    );
    for bytes in [PNG, JPEG, LOSSY] {
        assert_eq!(
            d.image_content(&bytes[..bytes.len() - 1]),
            Err(ImageError::Invalid)
        );
        assert_eq!(
            d.image_content(&[bytes, bytes].concat()),
            Err(ImageError::Invalid)
        );
    }
    for bytes in [
        include_bytes!("../../yesko-core/tests/fixtures/badPng").as_slice(),
        include_bytes!("../../yesko-core/tests/fixtures/lastFrameBad").as_slice(),
    ] {
        assert_eq!(d.image_content(bytes), Err(ImageError::Invalid));
    }
    for bytes in [
        include_bytes!("../../yesko-core/tests/fixtures/over").as_slice(),
        include_bytes!("../../yesko-core/tests/fixtures/tooManyFrames").as_slice(),
        include_bytes!("../../yesko-core/tests/fixtures/zero").as_slice(),
    ] {
        assert_eq!(d.image_content(bytes), Err(ImageError::Dimensions));
    }
    let mut corrupt = PNG.to_vec();
    let n = corrupt.len();
    corrupt[n - 13] ^= 1;
    assert_eq!(d.image_content(&corrupt), Err(ImageError::Invalid));
    let mut corrupt = LOSSLESS.to_vec();
    corrupt[25..].fill(255);
    assert_eq!(d.image_content(&corrupt), Err(ImageError::Invalid));
    let mut corrupt = JPEG.to_vec();
    let dht = corrupt.windows(2).position(|x| x == [255, 196]).unwrap();
    corrupt[dht + 5] = 250;
    assert_eq!(d.image_content(&corrupt), Err(ImageError::Invalid));
    let sos = JPEG.windows(2).position(|x| x == [255, 218]).unwrap();
    let start = sos + 2 + usize::from(u16::from_be_bytes([JPEG[sos + 2], JPEG[sos + 3]]));
    for len in [0, 1] {
        assert_eq!(
            d.image_content(&[&JPEG[..start + len], &JPEG[JPEG.len() - 2..]].concat()),
            Err(ImageError::Invalid)
        );
    }
    let mut oversized = JPEG.to_vec();
    let sof = oversized.windows(2).position(|x| x == [255, 192]).unwrap();
    oversized[sof + 5..sof + 7].copy_from_slice(&5000u16.to_be_bytes());
    oversized[sof + 7..sof + 9].copy_from_slice(&5000u16.to_be_bytes());
    assert_eq!(d.image_content(&oversized), Err(ImageError::Dimensions));
    let mut oversized = include_bytes!("../../yesko-core/tests/fixtures/animatedWebp").to_vec();
    oversized[24..27].copy_from_slice(&4999u32.to_le_bytes()[..3]);
    oversized[27..30].copy_from_slice(&4999u32.to_le_bytes()[..3]);
    assert_eq!(d.image_content(&oversized), Err(ImageError::Dimensions));
    let mut limit = LOSSLESS.to_vec();
    limit[4..8].copy_from_slice(&((MAX_IMAGE_BYTES - 8) as u32).to_le_bytes());
    let padding = MAX_IMAGE_BYTES - limit.len() - 8;
    limit.extend_from_slice(b"JUNK");
    limit.extend_from_slice(&(padding as u32).to_le_bytes());
    limit.resize(MAX_IMAGE_BYTES, 0);
    assert_eq!(
        d.image_content(&limit).unwrap().data,
        STANDARD.encode(&limit)
    );
    limit.push(0);
    assert_eq!(d.image_content(&limit), Err(ImageError::TooLarge));
    let entered = Arc::new(Barrier::new(5));
    let release = Arc::new(Barrier::new(5));
    thread::scope(|s| {
        let mut jobs = Vec::new();
        for i in 0..4 {
            let (entered, release, d) = (entered.clone(), release.clone(), d.clone());
            jobs.push(s.spawn(move || {
                d.image_content_from(|| {
                    entered.wait();
                    release.wait();
                    if i == 0 {
                        Err(ImageError::Input)
                    } else {
                        Ok(PNG.to_vec())
                    }
                })
            }));
        }
        entered.wait();
        let result = d.image_content_from(|| panic!("overload invoked reader"));
        let direct = d.image_content(PNG);
        release.wait();
        assert_eq!(result, Err(ImageError::Busy));
        assert_eq!(direct, Err(ImageError::Busy));
        for (i, job) in jobs.into_iter().enumerate() {
            let result = job.join().unwrap();
            if i == 0 {
                assert_eq!(result, Err(ImageError::Input));
            } else {
                assert!(result.is_ok());
            }
        }
    });
    assert!(d.image_content(PNG).is_ok());
    assert_eq!(
        Decoder::new(Path::new("/nonexistent/yesko-image-worker")).image_content(PNG),
        Err(ImageError::DecoderUnavailable)
    );
}

#[test]
fn png_validates_through_the_last_scanline_and_adam7_pass() {
    use yesko_core::platform::image_preview::validate_in_worker;

    // A one-column, two-row image with no filtering has identical scanlines
    // in plain order and in Adam7 passes 1 and 7.
    let mut bytes = Vec::new();
    {
        let mut encoder = png::Encoder::new(&mut bytes, 1, 2);
        encoder.set_depth(png::BitDepth::Sixteen);
        encoder.set_color(png::ColorType::Rgba);
        encoder.set_filter(png::Filter::NoFilter);
        let mut writer = encoder.write_header().unwrap();
        writer.write_image_data(&[42; 16]).unwrap();
    }
    for interlaced in [0, 1] {
        bytes[28] = interlaced;
        for height in [2u32, 3] {
            // Recompute IHDR CRC so only decoding can detect the missing row.
            bytes[20..24].copy_from_slice(&height.to_be_bytes());
            let crc = crc32fast::hash(&bytes[12..29]);
            bytes[29..33].copy_from_slice(&crc.to_be_bytes());
            assert_eq!(image_size(&bytes), Ok((1, height)));
            let expected = if height == 2 {
                Ok(())
            } else {
                Err(ImageError::Invalid)
            };
            assert_eq!(validate_in_worker(&bytes), expected);
        }
    }
}
