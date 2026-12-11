//! User-skill lifecycle, with an explicit caller-supplied home and package directory.
//! Never operates as root or invokes a shell; callers must authorize the home.
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

pub const NAME: &str = "omnimcp";
pub const AGENTS: &[(&str, &[&str])] = &[
    (
        "antigravity",
        &[".gemini/antigravity/skills", ".gemini/config/skills"],
    ),
    ("claude-code", &[".claude/skills"]),
    ("codex", &[".codex/skills"]),
    ("copilot", &[".copilot/skills"]),
    ("cursor", &[".cursor/skills"]),
    ("gemini", &[".gemini/skills"]),
    ("hermes", &[".hermes/skills"]),
    ("openclaw", &[".openclaw/skills"]),
    ("opencode", &[".config/opencode/skills"]),
    ("pi", &[".pi/agent/skills"]),
];
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Receipt {
    pub installed: Vec<PathBuf>,
    pub removed: Vec<PathBuf>,
    pub skipped: Vec<PathBuf>,
}
fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}
fn meta(path: &Path) -> io::Result<Option<fs::Metadata>> {
    match fs::symlink_metadata(path) {
        Ok(m) => Ok(Some(m)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}
fn directory(path: &Path) -> io::Result<bool> {
    Ok(meta(path)?.is_some_and(|m| m.is_dir() && !m.file_type().is_symlink()))
}
fn checked_dir(home: &Path, relative: &Path, create: bool) -> io::Result<Option<PathBuf>> {
    if !directory(home)? {
        return Err(invalid("home is not a real directory"));
    }
    let mut p = home.to_path_buf();
    for part in relative.components() {
        let std::path::Component::Normal(name) = part else {
            return Err(invalid("non-normal skill path"));
        };
        p.push(name);
        match meta(&p)? {
            Some(m) if m.is_dir() && !m.file_type().is_symlink() => {}
            Some(_) => return Err(invalid("unsafe skill directory")),
            None if create => fs::create_dir(&p)?,
            None => return Ok(None),
        }
    }
    Ok(Some(p))
}
fn ours(path: &Path) -> io::Result<bool> {
    if !directory(path)? {
        return Ok(false);
    }
    let file = path.join("SKILL.md");
    if !meta(&file)?.is_some_and(|m| m.is_file() && !m.file_type().is_symlink()) {
        return Ok(false);
    }
    let mut bytes = Vec::new();
    fs::File::open(file)?.take(4000).read_to_end(&mut bytes)?;
    Ok(String::from_utf8_lossy(&bytes)
        .lines()
        .any(|l| l.strip_prefix("name:").is_some_and(|s| s.trim() == NAME)))
}
fn link_to(path: &Path, canonical: &Path) -> io::Result<bool> {
    if !meta(path)?.is_some_and(|m| m.file_type().is_symlink()) {
        return Ok(false);
    }
    Ok(fs::read_link(path)? == canonical)
}
fn remove_ours(path: &Path, canonical: &Path) -> io::Result<bool> {
    if link_to(path, canonical)? && path != canonical {
        fs::remove_file(path)?;
        return Ok(true);
    }
    if ours(path)? {
        fs::remove_dir_all(path)?;
        return Ok(true);
    }
    Ok(false)
}
fn copy_tree(src: &Path, dest: &Path) -> io::Result<()> {
    if !directory(src)? {
        return Err(invalid("invalid source skill directory"));
    }
    fs::create_dir(dest)?;
    let result = (|| {
        for entry in fs::read_dir(src)? {
            let e = entry?;
            let ty = e.file_type()?;
            let out = dest.join(e.file_name());
            if ty.is_dir() {
                copy_tree(&e.path(), &out)?;
            } else if ty.is_file() {
                fs::copy(e.path(), out)?;
            } else {
                return Err(invalid("non-regular packaged skill entry"));
            }
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_dir_all(dest);
    }
    result
}
pub fn packaged_dir(module_dir: &Path, checkout_root: &Path) -> Option<PathBuf> {
    [
        module_dir.join("skill"),
        checkout_root.join("skills").join(NAME),
    ]
    .into_iter()
    .find(|p| ours(p).unwrap_or(false))
}
fn agent_dirs(home: &Path, agents: &[&str]) -> io::Result<Vec<PathBuf>> {
    if agents.iter().any(|a| !AGENTS.iter().any(|(n, _)| a == n)) {
        return Err(invalid("unknown agent"));
    }
    let mut paths = Vec::new();
    for (name, dirs) in AGENTS {
        if !agents.is_empty() && !agents.contains(name) {
            continue;
        }
        paths.extend(dirs.iter().map(|d| PathBuf::from(*d)));
        if *name == "hermes" {
            if let Some(p) = checked_dir(home, Path::new(".hermes/profiles"), false)? {
                for entry in fs::read_dir(p)? {
                    let e = entry?;
                    if e.file_type()?.is_dir() {
                        paths.push(
                            PathBuf::from(".hermes/profiles")
                                .join(e.file_name())
                                .join("skills"),
                        );
                    }
                }
            }
        }
    }
    paths.sort();
    paths.dedup();
    Ok(paths)
}
/// Install canonical copy, then per-agent copies or links. A non-owned target is preserved.
/// Intended for a trusted, non-concurrently-modified home tree; not a privileged file helper.
#[cfg(unix)]
pub fn install(home: &Path, source: &Path, agents: &[&str], copy: bool) -> io::Result<Receipt> {
    if !home.is_absolute() || !ours(source)? {
        return Err(invalid("invalid home or missing packaged skill"));
    }
    let dirs = agent_dirs(home, agents)?;
    let base = checked_dir(home, Path::new(".agents/skills"), true)?
        .ok_or_else(|| invalid("missing canonical base"))?;
    let canonical = base.join(NAME);
    let source_absolute = source.canonicalize()?;
    let canonical_absolute = base.canonicalize()?.join(NAME);
    if source_absolute.starts_with(&canonical_absolute)
        || canonical_absolute.starts_with(&source_absolute)
    {
        return Err(invalid("source overlaps canonical skill"));
    }
    if meta(&canonical)?.is_some() && !ours(&canonical)? {
        return Err(invalid("canonical target is not owned"));
    }
    // Stage the new canonical copy before touching the existing copy.
    let stage = base.join(".omnimcp-stage");
    copy_tree(source, &stage)?;
    let old = base.join(".omnimcp-old");
    if meta(&old)?.is_some() {
        fs::remove_dir_all(&stage)?;
        return Err(invalid("previous installation recovery directory exists"));
    }
    let had_old = meta(&canonical)?.is_some();
    if had_old {
        if let Err(e) = fs::rename(&canonical, &old) {
            let _ = fs::remove_dir_all(&stage);
            return Err(e);
        }
    }
    if let Err(e) = fs::rename(&stage, &canonical) {
        if had_old {
            let _ = fs::rename(&old, &canonical);
        }
        let _ = fs::remove_dir_all(&stage);
        return Err(e);
    }
    if had_old {
        fs::remove_dir_all(old)?;
    }
    let mut receipt = Receipt {
        installed: vec![canonical.clone()],
        ..Receipt::default()
    };
    for relative in dirs {
        if agents.is_empty()
            && checked_dir(
                home,
                relative
                    .parent()
                    .ok_or_else(|| invalid("missing agent parent"))?,
                false,
            )?
            .is_none()
        {
            continue;
        }
        let base =
            checked_dir(home, &relative, true)?.ok_or_else(|| invalid("missing agent base"))?;
        let target = base.join(NAME);
        if meta(&target)?.is_some() {
            if !copy && link_to(&target, &canonical)? {
                receipt.installed.push(target);
                continue;
            }
            if !remove_ours(&target, &canonical)? {
                receipt.skipped.push(target);
                continue;
            }
        }
        if copy {
            copy_tree(&canonical, &target)?;
        } else {
            std::os::unix::fs::symlink(&canonical, &target)?;
        }
        receipt.installed.push(target);
    }
    Ok(receipt)
}
pub fn uninstall(home: &Path) -> io::Result<Receipt> {
    if !home.is_absolute() {
        return Err(invalid("home must be absolute"));
    }
    let dirs = agent_dirs(home, &[])?;
    let canonical = home.join(".agents/skills").join(NAME);
    let mut receipt = Receipt::default();
    for relative in dirs
        .into_iter()
        .chain(std::iter::once(PathBuf::from(".agents/skills")))
    {
        if let Some(base) = checked_dir(home, &relative, false)? {
            let target = base.join(NAME);
            if meta(&target)?.is_some() {
                if remove_ours(&target, &canonical)? {
                    receipt.removed.push(target);
                } else {
                    receipt.skipped.push(target);
                }
            }
        }
    }
    Ok(receipt)
}
