use std::panic::{catch_unwind, AssertUnwindSafe};
use yesko_core::platform::image_preview::{image_size, validate_in_worker};

const FIXTURES: &[(&str, &[u8])] = &[
    ("png", include_bytes!("../fixtures/png")),
    ("animatedPng", include_bytes!("../fixtures/animatedPng")),
    ("jpeg", include_bytes!("../fixtures/jpeg")),
    ("progressive", include_bytes!("../fixtures/progressive")),
    ("lossless", include_bytes!("../fixtures/lossless")),
    ("lossy", include_bytes!("../fixtures/lossy")),
    ("animatedWebp", include_bytes!("../fixtures/animatedWebp")),
];

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

fn mutants(src: &[u8], rng: &mut Rng) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    for cut in 0..src.len() {
        out.push(src[..cut].to_vec());
    }
    for _ in 0..3000 {
        let mut m = src.to_vec();
        for _ in 0..1 + rng.next() % 4 {
            let i = (rng.next() as usize) % m.len();
            m[i] = rng.next() as u8;
        }
        out.push(m);
    }
    out
}

#[test]
fn metadata_parsers_never_panic_on_mutated_images() {
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    std::panic::set_hook(Box::new(|_| {}));
    let (mut size_panics, mut validate_panics, mut total) = (Vec::new(), Vec::new(), 0usize);
    for (name, src) in FIXTURES {
        for m in mutants(src, &mut rng) {
            total += 1;
            if catch_unwind(AssertUnwindSafe(|| {
                let _ = image_size(&m);
            }))
            .is_err()
            {
                size_panics.push((*name, m.len()));
            }
            if catch_unwind(AssertUnwindSafe(|| {
                let _ = validate_in_worker(&m);
            }))
            .is_err()
            {
                validate_panics.push((*name, m.len()));
            }
        }
    }
    let _ = std::panic::take_hook();
    eprintln!(
        "FUZZ total={total} image_size_panics={} validate_in_worker_panics={}",
        size_panics.len(),
        validate_panics.len()
    );
    eprintln!(
        "first image_size panics: {:?}",
        &size_panics[..size_panics.len().min(5)]
    );
    eprintln!(
        "first validate panics: {:?}",
        &validate_panics[..validate_panics.len().min(5)]
    );
    assert!(size_panics.is_empty() && validate_panics.is_empty());
}
