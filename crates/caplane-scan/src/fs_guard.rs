use crate::model::{Result, ScanError};
use std::fs::{self, File, OpenOptions};
use std::io::Read;
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

pub const DEFAULT_MAX_FILE_BYTES: u64 = 2 * 1024 * 1024;
pub const DEFAULT_MAX_FILES: usize = 10_000;
pub const DEFAULT_MAX_JSON_DEPTH: usize = 64;
const MAX_WALK_DEPTH: usize = 64;
const MAX_WALK_ENTRIES: usize = 100_000;

#[cfg(windows)]
fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    meta.file_type().is_symlink() || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
}

#[cfg(not(windows))]
fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
    meta.file_type().is_symlink()
}

fn open_nofollow_regular(path: &Path) -> Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        const O_NOFOLLOW: i32 = 0x20000;
        const O_NONBLOCK: i32 = 0x800;
        opts.custom_flags(O_NOFOLLOW | O_NONBLOCK);
    }
    opts.open(path)
        .map_err(|e| ScanError::Io(format!("open {}: {e}", path.display())))
}

/// Open a regular non-symlink file once and read at most `max_bytes`.
pub fn read_file_bounded(path: &Path, max_bytes: u64) -> Result<String> {
    let sym_meta = fs::symlink_metadata(path)
        .map_err(|e| ScanError::Io(format!("stat {}: {e}", path.display())))?;
    if is_symlink_or_reparse(&sym_meta) {
        return Err(ScanError::PathRejected(format!(
            "refusing symlink or reparse point: {}",
            path.display()
        )));
    }
    if !sym_meta.is_file() {
        return Err(ScanError::PathRejected(format!(
            "not a regular file: {}",
            path.display()
        )));
    }
    let file = open_nofollow_regular(path)?;
    let meta = file
        .metadata()
        .map_err(|e| ScanError::Io(format!("fstat {}: {e}", path.display())))?;
    if !meta.is_file() || is_symlink_or_reparse(&meta) {
        return Err(ScanError::PathRejected(format!(
            "not a regular file after open: {}",
            path.display()
        )));
    }
    let mut buf = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| ScanError::Io(format!("read {}: {e}", path.display())))?;
    if (buf.len() as u64) > max_bytes {
        return Err(ScanError::Limit(format!(
            "file exceeds max size ({max_bytes} bytes): {}",
            path.display()
        )));
    }
    String::from_utf8(buf)
        .map_err(|_| ScanError::Parse(format!("non-utf8 content skipped: {}", path.display())))
}

/// Check JSON nesting depth iteratively before handing untrusted text to `serde_json`.
pub fn check_json_depth_bounded(input: &str, max_depth: usize) -> Result<()> {
    let bytes = input.as_bytes();
    let mut i = 0usize;
    let mut depth = 0usize;
    let mut in_str = false;
    let mut escape = false;
    while let Some(&b) = bytes.get(i) {
        i += 1;
        if in_str {
            if escape {
                escape = false;
            } else if b == b'\\' {
                escape = true;
            } else if b == b'"' {
                in_str = false;
            }
            continue;
        }
        match b {
            b'"' => in_str = true,
            b'{' | b'[' => {
                depth = depth.saturating_add(1);
                if depth > max_depth {
                    return Err(ScanError::Limit(format!(
                        "json nesting exceeds max depth {max_depth}"
                    )));
                }
            }
            b'}' | b']' => {
                depth = depth.saturating_sub(1);
            }
            _ => {}
        }
    }
    Ok(())
}

/// Write UTF-8 without BOM, newline terminated, refusing symlinks and directories.
/// `None` prints to stdout.
pub fn write_output_utf8(output_path: Option<&str>, content: &str) -> Result<()> {
    match output_path {
        None => {
            if content.ends_with('\n') {
                print!("{content}");
            } else {
                println!("{content}");
            }
            Ok(())
        }
        Some(p) => {
            if p.is_empty() {
                return Err(ScanError::Usage("--output path cannot be empty".into()));
            }
            let path = Path::new(p);
            if let Ok(meta) = std::fs::symlink_metadata(path) {
                if meta.file_type().is_symlink() || meta.is_dir() {
                    return Err(ScanError::PathRejected(
                        "--output refuses symlinks or directories".into(),
                    ));
                }
            }
            let mut normalized = content.to_string();
            if !normalized.ends_with('\n') {
                normalized.push('\n');
            }
            std::fs::write(path, normalized.as_bytes())
                .map_err(|e| ScanError::Io(format!("write {p}: {e}")))
        }
    }
}

/// Canonicalize root path and collect non-symlink regular files bounded by `max_files`.
/// Skips symlinks and verifies every candidate resolves within `canon_root`.
pub fn collect_files(
    root: &Path,
    max_files: usize,
) -> Result<(PathBuf, Vec<PathBuf>, Vec<String>)> {
    let sym_meta = fs::symlink_metadata(root)
        .map_err(|e| ScanError::Io(format!("stat {}: {e}", root.display())))?;
    if is_symlink_or_reparse(&sym_meta) {
        return Err(ScanError::PathRejected(format!(
            "refusing symlink or reparse root: {}",
            root.display()
        )));
    }
    let canon_root = fs::canonicalize(root)
        .map_err(|e| ScanError::Io(format!("canonicalize {}: {e}", root.display())))?;
    let mut files = Vec::new();
    let mut skipped = Vec::new();

    if canon_root.is_file() {
        files.push(canon_root.clone());
        return Ok((canon_root, files, skipped));
    }

    let root_for_filter = canon_root.clone();
    let walker = WalkDir::new(&canon_root)
        .follow_links(false)
        .max_depth(MAX_WALK_DEPTH)
        .into_iter()
        .filter_entry(move |e| {
            let Ok(rel) = e.path().strip_prefix(&root_for_filter) else {
                return false;
            };
            if rel.as_os_str().is_empty() {
                return true;
            }
            if let Ok(meta) = fs::symlink_metadata(e.path()) {
                if is_symlink_or_reparse(&meta) {
                    return false;
                }
            }
            if e.file_type().is_dir() {
                let name = e.file_name().to_string_lossy();
                if matches!(name.as_ref(), ".git" | "target" | "node_modules") {
                    return false;
                }
            }
            true
        });

    let mut seen_entries = 0usize;
    for entry_res in walker {
        seen_entries += 1;
        if seen_entries > MAX_WALK_ENTRIES {
            skipped.push(format!(
                "max_walk_entries limit ({MAX_WALK_ENTRIES}) reached"
            ));
            break;
        }
        let entry = match entry_res {
            Ok(e) => e,
            Err(err) => {
                skipped.push(format!("walk error: {err}"));
                continue;
            }
        };
        let path = entry.path();
        if entry.file_type().is_symlink() {
            skipped.push(format!("symlink skipped: {}", path.display()));
            continue;
        }
        if !entry.file_type().is_file() {
            continue;
        }
        let canon = match fs::canonicalize(path) {
            Ok(c) => c,
            Err(e) => {
                skipped.push(format!("canonicalize failed {}: {e}", path.display()));
                continue;
            }
        };
        if !canon.starts_with(&canon_root) {
            skipped.push(format!("escape skipped: {}", path.display()));
            continue;
        }
        if files.len() >= max_files {
            skipped.push(format!("max_files limit ({max_files}) reached"));
            break;
        }
        files.push(canon);
    }

    files.sort();
    Ok((canon_root, files, skipped))
}

/// Produce a forward-slash relative display path under `root`.
pub fn rel_display(root: &Path, file: &Path) -> String {
    if root == file {
        return file
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| file.display().to_string());
    }
    file.strip_prefix(root)
        .unwrap_or(file)
        .to_string_lossy()
        .replace('\\', "/")
}
