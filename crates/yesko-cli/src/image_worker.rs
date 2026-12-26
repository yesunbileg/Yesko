use std::io::Read;
use yesko_core::platform::image_preview::{validate_in_worker, ImageError, MAX_IMAGE_BYTES};

#[cfg(target_os = "linux")]
fn limit(kind: std::ffi::c_int, soft: libc::rlim_t, hard: libc::rlim_t) -> bool {
    let mut old = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: valid pointers to initialized rlimit structures, no aliased references.
    unsafe {
        if libc::getrlimit(kind as _, &mut old) != 0 {
            return false;
        }
        let max = hard.min(old.rlim_max);
        let new = libc::rlimit {
            rlim_cur: soft.min(max).min(old.rlim_cur),
            rlim_max: max,
        };
        libc::setrlimit(kind as _, &new) == 0
    }
}
#[cfg(target_os = "linux")]
fn limits() -> bool {
    limit(libc::RLIMIT_CPU as _, 4, 5)
        && limit(libc::RLIMIT_AS as _, 384 << 20, 384 << 20)
        && limit(libc::RLIMIT_CORE as _, 0, 0)
        && limit(libc::RLIMIT_FSIZE as _, 0, 0)
}
#[cfg(not(target_os = "linux"))]
fn limits() -> bool {
    false
}
pub(super) fn main() -> ! {
    if !limits() {
        std::process::exit(78);
    }
    let mut bytes = Vec::new();
    if std::io::stdin()
        .take((MAX_IMAGE_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .is_err()
    {
        std::process::exit(78);
    }
    let status = match validate_in_worker(&bytes) {
        Ok(()) => 0,
        Err(ImageError::Dimensions) => 3,
        Err(ImageError::ResourceLimit) => 4,
        Err(ImageError::DecoderUnavailable) => 78,
        Err(_) => 2,
    };
    std::process::exit(status);
}
