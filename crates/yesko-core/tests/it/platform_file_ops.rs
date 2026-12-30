#![cfg(target_os = "linux")]
use std::{
    fs,
    os::unix::fs::{symlink, MetadataExt, PermissionsExt},
    path::Path,
};
use yesko_core::platform::file_ops::{revision, Backup, FaultCode, FileOps};

#[test]
fn revision_is_sha256() {
    assert_eq!(
        revision(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
}

#[test]
fn exact_edit_and_stale_revision() {
    let dir = tempfile::tempdir().unwrap();
    let ops = FileOps::new(dir.path()).unwrap();
    fs::write(dir.path().join("a"), b"\xef\xbb\xbfx\r\nx\r\n").unwrap();
    let old = fs::read(dir.path().join("a")).unwrap();
    let rev = revision(&old);
    let mut backup = None;
    let mut save = |b: &Backup| {
        backup = Some(b.clone());
        Ok("fixture-backup".to_string())
    };
    assert_eq!(
        ops.patch(Path::new("a"), "x", "y", &rev, 1, false, &mut save, &|| {
            false
        })
        .unwrap_err()
        .code,
        FaultCode::Conflict
    );
    let preview = ops
        .patch(Path::new("a"), "x", "y", &rev, 2, true, &mut save, &|| {
            false
        })
        .unwrap();
    assert!(preview.preview);
    assert_eq!(fs::read(dir.path().join("a")).unwrap(), old);
    let receipt = ops
        .patch(Path::new("a"), "x", "y", &rev, 2, false, &mut save, &|| {
            false
        })
        .unwrap();
    assert!(receipt.verified);
    assert_eq!(
        fs::read(dir.path().join("a")).unwrap(),
        b"\xef\xbb\xbfy\r\ny\r\n"
    );
    assert_eq!(
        ops.write(Path::new("a"), "stale", &rev, false, &mut save, &|| false)
            .unwrap_err()
            .code,
        FaultCode::StaleRevision
    );
    assert_eq!(backup.unwrap().bytes, old);
}

#[test]
fn move_is_atomic_no_replace_and_preserves_inode() {
    let dir = tempfile::tempdir().unwrap();
    let ops = FileOps::new(dir.path()).unwrap();
    let a = dir.path().join("a");
    let b = dir.path().join("日本語");
    fs::write(&a, "source").unwrap();
    fs::set_permissions(&a, fs::Permissions::from_mode(0o640)).unwrap();
    let ino = fs::metadata(&a).unwrap().ino();
    symlink("absent", &b).unwrap();
    assert_eq!(
        ops.move_file(Path::new("a"), &b, None, &|| false)
            .unwrap_err()
            .code,
        FaultCode::Conflict
    );
    assert!(a.exists());
    fs::remove_file(&b).unwrap();
    let result = ops
        .move_file(&a, &b, Some(&revision(b"source")), &|| false)
        .unwrap();
    assert!(result.verified);
    assert!(!a.exists());
    assert_eq!(fs::metadata(&b).unwrap().ino(), ino);
    assert_eq!(fs::metadata(&b).unwrap().mode() & 0o777, 0o640);
}

#[test]
fn policy_and_cancellation_fail_closed() {
    let dir = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let ops = FileOps::new(dir.path()).unwrap();
    symlink(outside.path(), dir.path().join("alias")).unwrap();
    let mut save = |_: &Backup| Ok("fixture-backup".to_string());
    for p in [
        Path::new("../outside"),
        Path::new("alias/file"),
        outside.path(),
    ] {
        assert!(ops
            .write(p, "no", "missing", false, &mut save, &|| false)
            .is_err());
    }
    assert_eq!(
        ops.write(Path::new("a"), "no", "missing", false, &mut save, &|| true)
            .unwrap_err()
            .code,
        FaultCode::Cancelled
    );
    assert!(!dir.path().join("a").exists());
    assert!(!outside.path().join("file").exists());
}

#[test]
fn creation_and_overwrite_revision_guards() {
    let dir = tempfile::tempdir().unwrap();
    let ops = FileOps::new(dir.path()).unwrap();
    let mut save = |_: &Backup| Ok("fixture-backup".to_string());
    let p = Path::new("a");
    let result = ops
        .write(p, "first", "missing", false, &mut save, &|| false)
        .unwrap();
    assert!(result.verified);
    assert_eq!(
        fs::metadata(dir.path().join(p)).unwrap().mode() & 0o777,
        0o600
    );
    assert_eq!(
        ops.write(p, "second", "missing", false, &mut save, &|| false)
            .unwrap_err()
            .code,
        FaultCode::StaleRevision
    );
    fs::set_permissions(dir.path().join(p), fs::Permissions::from_mode(0o640)).unwrap();
    ops.write(p, "second", &result.revision, false, &mut save, &|| false)
        .unwrap();
    assert_eq!(
        fs::metadata(dir.path().join(p)).unwrap().mode() & 0o777,
        0o640
    );
}

#[test]
fn rejects_fifo_and_invalid_utf8_edits() {
    use std::{ffi::CString, os::unix::ffi::OsStrExt};
    let dir = tempfile::tempdir().unwrap();
    let ops = FileOps::new(dir.path()).unwrap();
    let fifo = CString::new(dir.path().join("fifo").as_os_str().as_bytes()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
    assert_eq!(
        ops.move_file(Path::new("fifo"), Path::new("dest"), None, &|| false)
            .unwrap_err()
            .code,
        FaultCode::Unsupported
    );
    fs::write(dir.path().join("binary"), [0xff, 0]).unwrap();
    let mut save = |_: &Backup| Ok("fixture-backup".to_string());
    assert_eq!(
        ops.patch(
            Path::new("binary"),
            "x",
            "y",
            &revision(&[0xff, 0]),
            1,
            false,
            &mut save,
            &|| false
        )
        .unwrap_err()
        .code,
        FaultCode::Unsupported
    );
}

#[test]
fn nested_creation_holds_root_lock_after_descending() {
    use std::{cell::Cell, os::fd::AsRawFd};
    let root = tempfile::tempdir().unwrap();
    let ops = FileOps::new(root.path()).unwrap();
    let other = fs::File::open(root.path()).unwrap();
    let parent = root.path().join("parent");
    let checked = Cell::new(false);
    ops.create_directory(Path::new("parent/child"), &|| {
        if parent.exists() {
            // SAFETY: other remains open throughout this nonblocking lock attempt.
            let result = unsafe { libc::flock(other.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
            assert_eq!(result, -1);
            assert_eq!(
                std::io::Error::last_os_error().kind(),
                std::io::ErrorKind::WouldBlock
            );
            checked.set(true);
        }
        false
    })
    .unwrap();
    assert!(checked.get());
    assert!(parent.join("child").is_dir());
}

#[test]
fn create_directory_bounds_and_reports_partial_cancellation() {
    use std::os::unix::fs::symlink;

    let dir = tempfile::tempdir().unwrap();
    let ops = FileOps::new(dir.path()).unwrap();
    let too_deep = "first/".to_owned() + &"a/".repeat(64);
    assert!(ops
        .create_directory(Path::new(&too_deep), &|| false)
        .is_err());
    let first = dir.path().join("first");
    assert!(!first.exists());
    let error = ops
        .create_directory(Path::new("first/second"), &|| first.exists())
        .unwrap_err();
    assert_eq!(error.code, FaultCode::Cancelled);
    assert!(error.mutation_completed);
    assert!(!first.join("second").exists());
    assert!(ops
        .create_directory(Path::new("first/second"), &|| false)
        .unwrap());
    assert!(!ops
        .create_directory(Path::new("first/second"), &|| false)
        .unwrap());
    symlink(&first, dir.path().join("alias")).unwrap();
    assert!(ops
        .create_directory(Path::new("alias/other"), &|| false)
        .is_err());
    assert!(!first.join("other").exists());
    std::thread::scope(|threads| {
        let call = || {
            ops.create_directory(Path::new("racing/sub"), &|| false)
                .unwrap()
        };
        let first = threads.spawn(call);
        let second = threads.spawn(call);
        assert_ne!(first.join().unwrap(), second.join().unwrap());
    });
}

#[test]
fn delete_requires_a_regular_leaf_but_not_read_permission() {
    use std::os::unix::fs::{symlink, PermissionsExt};

    let dir = tempfile::tempdir().unwrap();
    let ops = FileOps::new(dir.path()).unwrap();
    let path = dir.path().join("locked");
    fs::write(&path, b"fixture").unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o000)).unwrap();
    symlink(&path, dir.path().join("alias")).unwrap();
    assert!(ops.delete_file(Path::new("alias"), &|| false).is_err());
    assert!(path.exists());
    assert_eq!(
        ops.delete_file(Path::new("locked"), &|| false).unwrap(),
        path
    );
    assert!(!path.exists());
    assert!(fs::symlink_metadata(dir.path().join("alias"))
        .unwrap()
        .is_symlink());
}

#[test]
fn independent_writer_during_backup_is_not_overwritten() {
    let dir = tempfile::tempdir().unwrap();
    let ops = FileOps::new(dir.path()).unwrap();
    let file = dir.path().join("a");
    let mut save = |_: &Backup| {
        fs::write(&file, b"independent writer").unwrap();
        Ok("fixture-backup".to_string())
    };
    let error = ops
        .write(
            Path::new("a"),
            "candidate",
            "missing",
            false,
            &mut save,
            &|| false,
        )
        .unwrap_err();
    assert_eq!(error.code, FaultCode::StaleRevision);
    assert_eq!(fs::read(&file).unwrap(), b"independent writer");
}

#[test]
fn simultaneous_moves_have_one_winner() {
    let dir = tempfile::tempdir().unwrap();
    let ops = FileOps::new(dir.path()).unwrap();
    fs::write(dir.path().join("one"), b"one").unwrap();
    fs::write(dir.path().join("two"), b"two").unwrap();
    let (a, b) = std::thread::scope(|s| {
        let a =
            s.spawn(|| ops.move_file(Path::new("one"), Path::new("destination"), None, &|| false));
        let b =
            s.spawn(|| ops.move_file(Path::new("two"), Path::new("destination"), None, &|| false));
        (a.join().unwrap(), b.join().unwrap())
    });
    assert_ne!(a.is_ok(), b.is_ok());
    let retained = if a.is_ok() { "two" } else { "one" };
    assert_eq!(
        fs::read(dir.path().join(retained)).unwrap(),
        retained.as_bytes()
    );
}

#[test]
fn backup_failure_does_not_publish() {
    let dir = tempfile::tempdir().unwrap();
    let ops = FileOps::new(dir.path()).unwrap();
    let mut save = |_: &Backup| Err(std::io::Error::other("fixture backup failure").into());
    assert!(ops
        .write(Path::new("a"), "no", "missing", false, &mut save, &|| false)
        .is_err());
    assert!(!dir.path().join("a").exists());
}
