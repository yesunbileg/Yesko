#![cfg(unix)]
use std::{
    fs,
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};
use yesko_auth::privileged::skill::*;
static ID: AtomicU64 = AtomicU64::new(0);
struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        let p = std::env::temp_dir().join(format!(
            "yesko-auth-skill-test-{}-{}",
            std::process::id(),
            ID.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&p).unwrap();
        Self(p)
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
#[test]
fn installs_links_copies_and_preserves_foreign_targets() {
    let f = Fixture::new();
    let home = f.0.join("home");
    let src = f.0.join("package");
    fs::create_dir(&home).unwrap();
    fs::create_dir(&src).unwrap();
    fs::write(src.join("SKILL.md"), "---\nname: omnimcp\n---\n").unwrap();
    let foreign = home.join(".cursor/skills/omnimcp");
    fs::create_dir_all(&foreign).unwrap();
    fs::write(foreign.join("SKILL.md"), "name: foreign\n").unwrap();
    let r = install(&home, &src, &["codex", "cursor"], false).unwrap();
    let canonical = home.join(".agents/skills/omnimcp");
    let linked = home.join(".codex/skills/omnimcp");
    assert_eq!(fs::read_link(&linked).unwrap(), canonical);
    assert_eq!(r.skipped, vec![foreign.clone()]);
    install(&home, &src, &["codex"], true).unwrap();
    assert!(fs::symlink_metadata(&linked).unwrap().is_dir());
    assert_eq!(
        fs::read(linked.join("SKILL.md")).unwrap(),
        fs::read(src.join("SKILL.md")).unwrap()
    );
    let r = uninstall(&home).unwrap();
    assert_eq!(r.removed.len(), 2);
    assert!(foreign.exists());
    assert!(!canonical.exists());
    assert!(!linked.exists());
}
#[test]
fn rejects_unknown_agent_and_symlink_parent() {
    let f = Fixture::new();
    let home = f.0.join("home");
    let src = f.0.join("package");
    fs::create_dir(&home).unwrap();
    fs::create_dir(&src).unwrap();
    fs::write(src.join("SKILL.md"), "name: omnimcp\n").unwrap();
    assert!(install(&home, &src, &["invalid"], false).is_err());
    assert!(!home.join(".agents").exists());
    std::os::unix::fs::symlink(&src, home.join(".agents")).unwrap();
    assert!(install(&home, &src, &["codex"], false).is_err());
    assert!(!src.join("skills").exists());
}
