#![cfg(target_os = "linux")]

use std::fs;
use std::os::unix::{fs::symlink, net::UnixListener};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use yesko_core::platform::file_identity::*;

static NEXT: AtomicU64 = AtomicU64::new(0);
struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!(
            "yesko-file-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&root).unwrap();
        Self(fs::canonicalize(root).unwrap())
    }
    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
    fn policy(&self, path: &Path) -> Result<PathBuf> {
        if path.starts_with(&self.0) {
            Ok(path.to_path_buf())
        } else {
            Err(FileError::Denied)
        }
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn bounded_and_revision_page() {
    let f = Fixture::new();
    let p = f.path("text");
    fs::write(&p, b"abc").unwrap();
    let reader = VerifiedFiles::new(|p| f.policy(p));
    assert_eq!(reader.read_bounded_file(&p, 3).unwrap(), b"abc");
    assert!(matches!(
        reader.read_bounded_file(&p, 2),
        Err(FileError::TooLarge { .. })
    ));
    let page = reader.read_revision_page(&p, 1, 1).unwrap();
    assert_eq!(page.text, "b");
    assert_eq!(page.next, Some(2));
    assert_eq!(
        page.revision,
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(reader.read_revision_page(&p, 99, 1).unwrap().next, None);
    assert_eq!(reader.get_info(&p).unwrap().size_bytes, Some(3));
    assert_eq!(reader.get_info(&f.0).unwrap().size_bytes, None);
}

#[test]
fn rejects_symlink_socket_and_directory() {
    let f = Fixture::new();
    let p = f.path("text");
    fs::write(&p, b"abc").unwrap();
    let link = f.path("link");
    symlink(&p, &link).unwrap();
    let socket = f.path("socket");
    let _listener = UnixListener::bind(&socket).unwrap();
    let reader = VerifiedFiles::new(|p| f.policy(p));
    assert!(matches!(
        reader.read_bounded_file(&link, 10),
        Err(FileError::Symlink)
    ));
    assert!(matches!(
        reader.read_bounded_file(&socket, 10),
        Err(FileError::Unsupported)
    ));
    assert!(matches!(
        reader.read_bounded_file(&f.0, 10),
        Err(FileError::Unsupported)
    ));
    assert!(matches!(
        reader.read_bounded_file(&f.path("missing"), 10),
        Err(FileError::NotFound)
    ));
}

#[test]
fn range_and_batch_contracts() {
    let f = Fixture::new();
    let p = f.path("text");
    let binary = f.path("binary");
    let small = f.path("small");
    fs::write(&p, b"a\r\nb\n").unwrap();
    fs::write(&binary, b"\0").unwrap();
    fs::write(&small, b"x").unwrap();
    let reader = VerifiedFiles::new(|p| f.policy(p));
    let page = reader.read_text_range(&p, -1, 100, 10).unwrap();
    assert_eq!(
        (page.offset, page.total_lines, page.text.as_str()),
        (1, 2, "b\n")
    );
    assert_eq!(page.next_offset, None);
    let batch = reader
        .read_multiple_files(&[p.clone(), binary, p, small], 6)
        .unwrap();
    assert_eq!(batch.total_bytes, 6);
    assert!(batch.results[0].result.is_ok());
    assert!(batch.results[1].result.is_err());
    assert!(batch.results[2].result.is_err());
    assert_eq!(batch.results[3].result.as_deref().unwrap(), "x");
}

#[test]
fn replacement_during_policy_recheck_is_rejected() {
    use std::cell::Cell;
    let f = Fixture::new();
    let p = f.path("text");
    let other = f.path("other");
    fs::write(&p, b"original").unwrap();
    fs::write(&other, b"replacement").unwrap();
    let calls = Cell::new(0);
    let reader = VerifiedFiles::new(|candidate: &Path| {
        calls.set(calls.get() + 1);
        if calls.get() == 2 {
            fs::rename(&other, &p).unwrap();
        }
        f.policy(candidate)
    });
    assert!(matches!(
        reader.read_bounded_file(&p, 100),
        Err(FileError::StaleRevision)
    ));
}

#[test]
fn mutation_at_final_policy_check_is_rejected() {
    use std::cell::Cell;
    let f = Fixture::new();
    let p = f.path("text");
    fs::write(&p, b"abc").unwrap();
    let calls = Cell::new(0);
    let reader = VerifiedFiles::new(|candidate: &Path| {
        calls.set(calls.get() + 1);
        if calls.get() == 4 {
            fs::write(&p, b"different").unwrap();
        }
        f.policy(candidate)
    });
    assert!(matches!(
        reader.read_revision_page(&p, 0, 1),
        Err(FileError::StaleRevision)
    ));
}

#[test]
fn rejects_escape_and_device() {
    let f = Fixture::new();
    let link = f.path("parent");
    symlink("/dev", &link).unwrap();
    let reader = VerifiedFiles::new(|p| f.policy(p));
    assert!(matches!(
        reader.read_bounded_file(&link.join("null"), 10),
        Err(FileError::Unsupported) | Err(FileError::StaleRevision)
    ));
    assert!(matches!(
        reader.read_bounded_file(Path::new("/dev/null"), 10),
        Err(FileError::Denied)
    ));
}

#[test]
fn disappearance_at_final_check_is_stale() {
    use std::cell::Cell;
    let f = Fixture::new();
    let p = f.path("text");
    fs::write(&p, b"abc").unwrap();
    let calls = Cell::new(0);
    let reader = VerifiedFiles::new(|candidate: &Path| {
        calls.set(calls.get() + 1);
        if calls.get() == 4 {
            fs::remove_file(&p).unwrap();
        }
        f.policy(candidate)
    });
    assert!(matches!(
        reader.read_revision_page(&p, 0, 1),
        Err(FileError::StaleRevision)
    ));
}

#[test]
fn empty_and_invalid_utf8_behavior() {
    let f = Fixture::new();
    let p = f.path("empty");
    fs::write(&p, b"").unwrap();
    let reader = VerifiedFiles::new(|p| f.policy(p));
    assert!(reader.read_bounded_file(&p, 0).unwrap().is_empty());
    assert_eq!(reader.read_text_range(&p, 0, 1, 0).unwrap().total_lines, 0);
    fs::write(&p, [0xff]).unwrap();
    assert_eq!(
        reader.read_revision_page(&p, 0, 1).unwrap().text,
        "\u{fffd}"
    );
    assert!(matches!(
        reader.read_text_range(&p, 0, 1, 1),
        Err(FileError::InvalidText)
    ));
    let device = Path::new("/dev/null");
    let device_reader = VerifiedFiles::new(|p: &Path| {
        if p == device {
            Ok(p.to_path_buf())
        } else {
            Err(FileError::Denied)
        }
    });
    assert!(matches!(
        device_reader.read_bounded_file(device, 1),
        Err(FileError::Unsupported)
    ));
}

#[test]
fn current_snapshot_and_missing_contract() {
    let f = Fixture::new();
    let path = f.path("text");
    let reader = VerifiedFiles::new(|p| f.policy(p));
    let missing = reader.current(&path, 3).unwrap();
    assert_eq!(missing.revision, "missing");
    assert!(missing.bytes.is_empty());
    assert!(missing.metadata.is_none());

    fs::write(&path, b"abc").unwrap();
    let snapshot = reader.current(&path, 3).unwrap();
    assert_eq!(snapshot.bytes, b"abc");
    assert_eq!(
        snapshot.revision,
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(snapshot.metadata.unwrap().len(), 3);
    assert!(matches!(
        reader.current(&path, 2),
        Err(FileError::TooLarge { .. })
    ));
    assert!(matches!(
        reader.current(Path::new("/dev/null"), 3),
        Err(FileError::Denied)
    ));

    let link = f.path("link");
    symlink(&path, &link).unwrap();
    assert!(matches!(reader.current(&link, 3), Err(FileError::Symlink)));
}

#[test]
fn current_does_not_treat_disappearance_as_missing() {
    use std::cell::Cell;
    let f = Fixture::new();
    let path = f.path("text");
    fs::write(&path, b"abc").unwrap();
    let calls = Cell::new(0);
    let reader = VerifiedFiles::new(|candidate: &Path| {
        calls.set(calls.get() + 1);
        if calls.get() == 4 {
            fs::remove_file(&path).unwrap();
        }
        f.policy(candidate)
    });
    assert!(matches!(
        reader.current(&path, 3),
        Err(FileError::StaleRevision)
    ));
}

#[test]
fn legacy_text_retains_lossy_decoding() {
    let f = Fixture::new();
    let path = f.path("text");
    fs::write(&path, [0xef, 0xbb, 0xbf, 0xff, 0]).unwrap();
    let reader = VerifiedFiles::new(|p| f.policy(p));
    assert_eq!(reader.read_text(&path, 5).unwrap(), "\u{feff}\u{fffd}\0");
    assert!(matches!(
        reader.read_text_range(&path, 0, 1, 5),
        Err(FileError::InvalidText)
    ));
}

#[test]
fn current_recheck_not_found_is_stale() {
    use std::cell::Cell;
    let f = Fixture::new();
    let path = f.path("text");
    fs::write(&path, b"abc").unwrap();
    let calls = Cell::new(0);
    let reader = VerifiedFiles::new(|candidate: &Path| {
        calls.set(calls.get() + 1);
        if calls.get() == 4 {
            return Err(FileError::NotFound);
        }
        f.policy(candidate)
    });
    assert!(matches!(
        reader.current(&path, 3),
        Err(FileError::StaleRevision)
    ));
}

#[test]
fn long_line_pages_resume_by_byte_offset_and_terminate() {
    let f = Fixture::new();
    let p = f.path("longline");
    let content = "aaaaaaaaaa\nb\nccccccccccccccc\n";
    fs::write(&p, content.as_bytes()).unwrap();
    let reader = VerifiedFiles::new(|p| f.policy(p));

    let first = reader.read_line_range(&p, 1, None, 4, None).unwrap();
    assert_eq!(first.text, "aaaa");
    assert_eq!(first.next_byte_offset, Some(4));

    let mut out = String::new();
    let (mut start, mut off) = (1_usize, None);
    for _ in 0..100 {
        let page = reader.read_line_range(&p, start, None, 4, off).unwrap();
        out.push_str(&page.text);
        if let Some(o) = page.next_byte_offset {
            start = page.end_line;
            off = Some(o);
        } else if let Some(n) = page.next_line {
            start = n;
            off = None;
        } else {
            break;
        }
    }
    assert_eq!(out, content);

    let unicode = f.path("unicode");
    fs::write(&unicode, "a\né!\n").unwrap();
    // The byte budget cuts the first character of line two in half.
    let page = reader.read_line_range(&unicode, 1, None, 3, None).unwrap();
    assert_eq!(page.text, "a\n");
    assert_eq!(page.end_line, 1);
    assert_eq!(page.next_line, Some(2));
    assert_eq!(page.next_byte_offset, None);
}

#[test]
fn settled_file_pages_reuse_cached_revision_and_stay_correct() {
    let f = Fixture::new();
    let p = f.path("settled");
    let content: String = (1..=80_000).map(|i| format!("line {i}\n")).collect();
    fs::write(&p, content.as_bytes()).unwrap();
    std::thread::sleep(std::time::Duration::from_millis(2300));
    let reader = VerifiedFiles::new(|p| f.policy(p));
    let digest = reader.read_revision_page(&p, 0, 1).unwrap().revision;

    let miss = reader.read_line_range(&p, 1, Some(3), 4096, None).unwrap();
    assert_eq!(miss.revision, digest);
    let hit = reader
        .read_line_range(&p, 70_000, Some(2), 4096, None)
        .unwrap();
    assert_eq!(hit.revision, digest);
    assert_eq!(hit.total_lines, 80_000);
    assert_eq!(hit.text, "line 70000\nline 70001\n");
    assert_eq!(hit.next_line, Some(70_002));

    fs::write(&p, b"changed\n").unwrap();
    let after = reader.read_line_range(&p, 1, None, 4096, None).unwrap();
    assert_ne!(after.revision, digest);
    assert_eq!(after.total_lines, 1);
    assert_eq!(after.text, "changed\n");
}
