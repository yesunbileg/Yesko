#![cfg(target_os = "linux")]
use std::{
    fs,
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::Path,
};
use yesko_core::platform::file_ops::{revision, Backup, FaultCode, FileOps};

#[test]
fn preview_and_write_return_diff_without_preview_backup() {
    let dir = tempfile::tempdir().unwrap();
    let ops = FileOps::new(dir.path()).unwrap();
    fs::write(dir.path().join("a"), b"one\ntwo\nthree\n").unwrap();
    let rev = revision(b"one\ntwo\nthree\n");
    let mut no_save = |_: &Backup| panic!("preview must not save backup");
    let p = ops
        .write(
            Path::new("a"),
            "one\nTWO\nthree\n",
            &rev,
            true,
            &mut no_save,
            &|| false,
        )
        .unwrap();
    assert!(p.diff.contains("@@ -1,3 +1,3 @@\n"));
    assert!(p.diff.contains("-two\n+TWO\n"));
    assert_eq!(p.revision, rev);
    assert_eq!(
        fs::read(dir.path().join("a")).unwrap(),
        b"one\ntwo\nthree\n"
    );
    let mut save = |_: &Backup| Ok("saved".into());
    let written = ops
        .write(
            Path::new("a"),
            "one\nTWO\nthree\n",
            &rev,
            false,
            &mut save,
            &|| false,
        )
        .unwrap();
    assert_eq!(p.diff, written.diff);
    assert!(written.verified);
}

#[test]
fn restore_original_bytes_and_mode_and_save_reverse_backup() {
    let dir = tempfile::tempdir().unwrap();
    let ops = FileOps::new(dir.path()).unwrap();
    let file = dir.path().join("a");
    fs::write(&file, [0xff, 0, 1]).unwrap();
    fs::set_permissions(&file, fs::Permissions::from_mode(0o640)).unwrap();
    let mut saved = None;
    let r = ops
        .write(
            &file,
            "new",
            &revision(&[0xff, 0, 1]),
            false,
            &mut |b: &Backup| {
                saved = Some(b.clone());
                Ok("old".into())
            },
            &|| false,
        )
        .unwrap();
    fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
    let mut reverse = None;
    let restored = ops
        .restore(
            &file,
            &saved.unwrap(),
            &r.revision,
            &mut |b: &Backup| {
                reverse = Some(b.clone());
                Ok("reverse".into())
            },
            &|| false,
        )
        .unwrap();
    assert_eq!(fs::read(&file).unwrap(), [0xff, 0, 1]);
    assert_eq!(fs::metadata(&file).unwrap().mode() & 0o777, 0o640);
    assert_eq!(restored.backup.as_deref(), Some("reverse"));
    assert_eq!(reverse.unwrap().bytes, b"new");
}

#[test]
fn restore_rejects_wrong_path_corruption_and_stale_revision() {
    let dir = tempfile::tempdir().unwrap();
    let ops = FileOps::new(dir.path()).unwrap();
    let a = dir.path().join("a");
    fs::write(&a, b"now").unwrap();
    let mut backup = Backup {
        path: dir.path().join("b"),
        bytes: b"old".to_vec(),
        revision: revision(b"old"),
        mode: 0o600,
    };
    let mut no_save = |_: &Backup| panic!("invalid restore must not save");
    assert_eq!(
        ops.restore(&a, &backup, &revision(b"now"), &mut no_save, &|| false)
            .unwrap_err()
            .code,
        FaultCode::InvalidParams
    );
    backup.path = a.clone();
    backup.bytes.push(9);
    assert_eq!(
        ops.restore(&a, &backup, &revision(b"now"), &mut no_save, &|| false)
            .unwrap_err()
            .code,
        FaultCode::VerificationFailed
    );
    backup.bytes.pop();
    assert_eq!(
        ops.restore(&a, &backup, &revision(b"stale"), &mut no_save, &|| false)
            .unwrap_err()
            .code,
        FaultCode::StaleRevision
    );
    assert_eq!(fs::read(&a).unwrap(), b"now");
}

#[test]
fn creation_undo_checks_revision_and_removes_only_verified_file() {
    let dir = tempfile::tempdir().unwrap();
    let ops = FileOps::new(dir.path()).unwrap();
    let a = dir.path().join("a");
    let mut saved = None;
    let r = ops
        .write(
            &a,
            "new",
            "missing",
            false,
            &mut |b: &Backup| {
                saved = Some(b.clone());
                Ok("creation".into())
            },
            &|| false,
        )
        .unwrap();
    let saved = saved.unwrap();
    let mut no_save = |_: &Backup| panic!("creation undo must not create replacement backup");
    assert_eq!(
        ops.restore(&a, &saved, "missing", &mut no_save, &|| false)
            .unwrap_err()
            .code,
        FaultCode::StaleRevision
    );
    assert_eq!(
        ops.restore(&a, &saved, &r.revision, &mut no_save, &|| true)
            .unwrap_err()
            .code,
        FaultCode::Cancelled
    );
    let removed = ops
        .restore(&a, &saved, &r.revision, &mut no_save, &|| false)
        .unwrap();
    assert_eq!(removed.revision, "missing");
    assert_eq!(
        removed.removed_revision.as_deref(),
        Some(r.revision.as_str())
    );
    assert!(removed.verified);
    assert!(!a.exists());
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
}

#[test]
fn move_large_sparse_file_without_write_size_limit() {
    let dir = tempfile::tempdir().unwrap();
    let ops = FileOps::new(dir.path()).unwrap();
    let a = dir.path().join("a");
    let file = fs::File::create(&a).unwrap();
    file.set_len(65 * 1024 * 1024).unwrap();
    let inode = file.metadata().unwrap().ino();
    let r = ops.move_file(&a, Path::new("b"), None, &|| false).unwrap();
    assert!(r.verified);
    assert_eq!(fs::metadata(dir.path().join("b")).unwrap().ino(), inode);
}

#[test]
fn root_lock_wait_is_cancellable_across_independent_descriptors() {
    use std::os::fd::AsRawFd;
    let dir = tempfile::tempdir().unwrap();
    let ops = FileOps::new(dir.path()).unwrap();
    let held = fs::File::open(dir.path()).unwrap();
    assert_eq!(
        unsafe { libc::flock(held.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
        0
    );
    let mut checks = 0;
    let cancelled = std::cell::Cell::new(0);
    let mut no_save = |_: &Backup| panic!("lock wait must not mutate");
    let e = ops
        .write(
            Path::new("a"),
            "no",
            "missing",
            false,
            &mut no_save,
            &|| {
                let n = cancelled.get();
                cancelled.set(n + 1);
                n >= 2
            },
        )
        .unwrap_err();
    checks += cancelled.get();
    assert!(checks >= 3);
    assert_eq!(e.code, FaultCode::Cancelled);
    assert!(!dir.path().join("a").exists());
}

#[test]
fn unversioned_move_does_not_require_read_permission() {
    let dir = tempfile::tempdir().unwrap();
    let ops = FileOps::new(dir.path()).unwrap();
    let a = dir.path().join("a");
    let b = dir.path().join("b");
    fs::write(&a, b"fixture").unwrap();
    let ino = fs::metadata(&a).unwrap().ino();
    fs::set_permissions(&a, fs::Permissions::from_mode(0o000)).unwrap();
    let r = ops
        .move_file_unversioned(Path::new("a"), Path::new("b"), &|| false)
        .unwrap();
    assert!(r.moved);
    assert_eq!(r.source, Path::new("a"));
    assert_eq!(r.destination, Path::new("b"));
    assert_eq!(fs::metadata(&b).unwrap().ino(), ino);
    assert_eq!(fs::metadata(&b).unwrap().mode() & 0o777, 0);
    assert!(!a.exists());
    fs::set_permissions(&b, fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(fs::read(&b).unwrap(), b"fixture");
}

#[test]
fn root_lock_child_fixture() {
    let Some(root) = std::env::var_os("YESKO_FILEOPS_TEST_LOCK_ROOT") else {
        return;
    };
    let ops = FileOps::new(Path::new(&root)).unwrap();
    let n = std::cell::Cell::new(0);
    let err = ops
        .write(
            Path::new("a"),
            "no",
            "missing",
            false,
            &mut |_| panic!("lock must not publish"),
            &|| {
                let i = n.get();
                n.set(i + 1);
                i >= 3
            },
        )
        .unwrap_err();
    assert_eq!(err.code, FaultCode::Cancelled);
}

#[test]
fn cooperating_process_lock_is_enforced() {
    use std::{os::fd::AsRawFd, process::Command};
    let dir = tempfile::tempdir().unwrap();
    let held = fs::File::open(dir.path()).unwrap();
    assert_eq!(
        unsafe { libc::flock(held.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
        0
    );
    let output = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "root_lock_child_fixture"])
        .env("YESKO_FILEOPS_TEST_LOCK_ROOT", dir.path())
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "child failed: {}",
        String::from_utf8_lossy(&output.stdout)
    );
    assert!(!dir.path().join("a").exists());
}
