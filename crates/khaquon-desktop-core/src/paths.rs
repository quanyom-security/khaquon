//! Path checks and atomic writes for user-picked and app-owned files.

use crate::error::{io, DesktopError, Result};
use std::io::Write;
use std::path::{Component, Path, PathBuf, Prefix};

/// Accept only an existing, absolute, local path. UNC and device paths are
/// refused before any file access: opening `\\host\share` sends the user's
/// NTLM credentials to that host.
pub fn check_local_path(path: &Path) -> Result<PathBuf> {
    let refuse = |why: &str| Err(DesktopError::Denied(format!("Path refused: {why}.")));
    let text = path.to_string_lossy();
    if text.chars().any(char::is_control) {
        return refuse("it contains control characters");
    }
    if text.starts_with("\\\\") || text.starts_with("//") {
        return refuse("network and device paths are not supported");
    }
    if !path.is_absolute() {
        return refuse("it is not absolute");
    }
    for part in path.components() {
        match part {
            Component::ParentDir => return refuse("it contains '..'"),
            Component::Prefix(p) if !matches!(p.kind(), Prefix::Disk(_)) => {
                return refuse("network and device paths are not supported")
            }
            // A colon in a name addresses an NTFS alternate data stream.
            Component::Normal(name) if cfg!(windows) && name.to_string_lossy().contains(':') => {
                return refuse("alternate data streams are not supported")
            }
            _ => {}
        }
    }
    let meta = std::fs::symlink_metadata(path).map_err(|e| io(format!("Cannot open path: {e}")))?;
    if meta.file_type().is_symlink() {
        return refuse("it is a symbolic link");
    }
    Ok(path.to_path_buf())
}

/// Replace `path` atomically so a crash never leaves a half-written file.
pub fn write_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    let dir = path.parent().ok_or_else(|| io("path has no parent"))?;
    std::fs::create_dir_all(dir).map_err(io)?;
    let mut tmp = tempfile::NamedTempFile::new_in(dir).map_err(io)?;
    tmp.write_all(bytes).map_err(io)?;
    tmp.as_file().sync_all().map_err(io)?;
    tmp.persist(path).map_err(io)?;
    Ok(())
}

/// Create `<parent>/<stem>`, adding a counter instead of touching an existing entry.
pub fn create_new_dir(parent: &Path, stem: &str) -> Result<PathBuf> {
    for n in 0..100 {
        let name = if n == 0 {
            stem.to_string()
        } else {
            format!("{stem}-{n}")
        };
        let dir = parent.join(name);
        match std::fs::create_dir(&dir) {
            Ok(()) => return Ok(dir),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(io(format!("Cannot create folder: {e}"))),
        }
    }
    Err(io("Too many existing export folders."))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refuses_network_relative_traversal_and_missing_paths() {
        for bad in [
            r"\\evil.example\share\x",
            r"\\?\C:\Windows",
            r"\\.\pipe\x",
            "//evil.example/share",
            "relative/file",
            "",
            "C:\\a\n",
        ] {
            assert!(check_local_path(Path::new(bad)).is_err(), "{bad:?}");
        }
        let dir = tempfile::tempdir().unwrap();
        assert!(check_local_path(&dir.path().join("..")).is_err());
        assert!(check_local_path(&dir.path().join("missing")).is_err());
        assert!(check_local_path(dir.path()).is_ok());
        #[cfg(windows)]
        assert!(check_local_path(&dir.path().join("f.txt:hidden")).is_err());
    }

    #[test]
    fn new_dir_never_reuses_an_existing_one() {
        let dir = tempfile::tempdir().unwrap();
        let a = create_new_dir(dir.path(), "pack").unwrap();
        let b = create_new_dir(dir.path(), "pack").unwrap();
        assert_ne!(a, b);
    }
}
