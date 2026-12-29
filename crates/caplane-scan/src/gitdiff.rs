//! Scan only what a change introduces, for pre-commit gating. Configuration files are
//! judged whole (their findings have no meaningful line); other files by added lines.
//! Content that cannot be checked is an error, or is named in the report: it is never
//! passed silently.

use crate::model::{Result, ScanError, ScanReport};
use crate::scanner::{run_scan, ScanOptions};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::process::Command;

const MAX_DIFF_BYTES: u64 = 8 * 1024 * 1024;
const MAX_FILE_BYTES: u64 = 1024 * 1024;

/// Added lines per file: number in the new file and text.
pub type Added = BTreeMap<String, Vec<(usize, String)>>;

const MAX_LINE_NUMBER: usize = 200_000;
/// Directories the normal scan skips. A change inside one is still checked.
const SKIPPED_DIRS: [&str; 3] = [".git", "target", "node_modules"];

fn safe_relative(path: &str) -> bool {
    !path.is_empty()
        && Path::new(path)
            .components()
            .all(|c| matches!(c, Component::Normal(_)))
}

/// Read the added lines. Hunk headers say how many lines follow, so a following
/// file header is never mistaken for content, with or without `diff --git` lines.
pub fn parse_unified_diff(diff: &str) -> Result<Added> {
    let mut added = Added::new();
    let mut seen = BTreeSet::new();
    let (mut file, mut line) = (None::<String>, 0usize);
    let (mut old_left, mut new_left) = (0usize, 0usize);
    let range = |part: &str| -> (usize, usize) {
        let mut numbers = part.split(',').map(|n| n.parse().unwrap_or(0));
        (numbers.next().unwrap_or(0), numbers.next().unwrap_or(1))
    };
    for text in diff.lines() {
        if old_left > 0 || new_left > 0 {
            let broken = || {
                Err(ScanError::Parse(
                    "the diff has lines that are not plain unified diff content".into(),
                ))
            };
            if let Some(body) = text.strip_prefix('+') {
                if new_left == 0 {
                    return broken();
                }
                if let Some(f) = &file {
                    added
                        .entry(f.clone())
                        .or_default()
                        .push((line, body.to_string()));
                }
                line = line.saturating_add(1);
                new_left -= 1;
            } else if text.starts_with('-') {
                if old_left == 0 {
                    return broken();
                }
                old_left -= 1;
            } else if text.starts_with(' ') || text.is_empty() {
                // Word diffs and colour put changes inside lines that look unchanged.
                let marked = ["{+", "[-", "\u{1b}"].iter().any(|m| text.contains(m));
                if old_left == 0 || new_left == 0 || marked {
                    return broken();
                }
                line = line.saturating_add(1);
                old_left -= 1;
                new_left -= 1;
            } else if !text.starts_with('\\') {
                return broken();
            }
        } else if let Some(path) = text.strip_prefix("+++ ") {
            let path = path.split('\t').next().unwrap_or(path).trim_end();
            if path.starts_with('"') {
                return Err(ScanError::Parse(format!(
                    "quoted path in diff cannot be checked: {path}"
                )));
            }
            let path = path.strip_prefix("b/").unwrap_or(path);
            if path == "/dev/null" {
                file = None;
            } else if !seen.insert(path.to_string()) {
                return Err(ScanError::Parse(format!(
                    "{path} appears more than once; check one commit at a time"
                )));
            } else if safe_relative(path) {
                file = Some(path.to_string());
            } else {
                return Err(ScanError::Parse(format!(
                    "unsupported path in diff: {path:?}"
                )));
            }
        } else if let Some(header) = text.strip_prefix("@@ -") {
            let mut parts = header.split(' ');
            old_left = range(parts.next().unwrap_or("")).1;
            (line, new_left) = range(parts.next().unwrap_or("").trim_start_matches('+'));
            if line.saturating_add(new_left) > MAX_LINE_NUMBER {
                return Err(ScanError::Limit(
                    "changed lines past 200,000 cannot be checked".into(),
                ));
            }
        } else if text.starts_with("@@@") {
            return Err(ScanError::Parse(
                "combined merge diffs cannot be checked".into(),
            ));
        } else if text.starts_with("Binary files ") || text.starts_with("GIT binary patch") {
            return Err(ScanError::Parse(
                "the diff has binary content that cannot be checked".into(),
            ));
        }
    }
    if old_left > 0 || new_left > 0 {
        return Err(ScanError::Parse("the diff is cut off".into()));
    }
    Ok(added)
}

const NULL_DEVICE: &str = if cfg!(windows) { "NUL" } else { "/dev/null" };

/// Run git so that nothing the repository configures is executed: no monitor, hooks,
/// lazy fetch or transport. `overrides` are passed through the environment so a key
/// may contain `=`.
fn command(repo: &Path, overrides: &[(String, &str)], args: &[&str]) -> Command {
    let mut all: Vec<(String, &str)> = vec![
        ("core.fsmonitor".into(), "false"),
        ("core.quotepath".into(), "off"),
        ("core.hooksPath".into(), NULL_DEVICE),
        ("protocol.allow".into(), "never"),
    ];
    all.extend(overrides.iter().cloned());
    let mut command = Command::new("git");
    command
        .arg("-C")
        .arg(repo)
        .env("GIT_CONFIG_COUNT", all.len().to_string())
        .env("GIT_NO_LAZY_FETCH", "1")
        .env("GIT_ALLOW_PROTOCOL", "none")
        .env("GIT_OPTIONAL_LOCKS", "0");
    for (i, (key, value)) in all.iter().enumerate() {
        command.env(format!("GIT_CONFIG_KEY_{i}"), key);
        command.env(format!("GIT_CONFIG_VALUE_{i}"), value);
    }
    command.args(args);
    command
}

fn git_bytes(repo: &Path, overrides: &[(String, &str)], args: &[&str]) -> Result<Vec<u8>> {
    let out = command(repo, overrides, args)
        .output()
        .map_err(|e| ScanError::Io(format!("run git: {e}")))?;
    if !out.status.success() || out.stdout.len() as u64 > MAX_DIFF_BYTES {
        return Err(ScanError::Io(
            "git failed or produced too much output".into(),
        ));
    }
    Ok(out.stdout)
}

fn git(repo: &Path, overrides: &[(String, &str)], args: &[&str]) -> Result<String> {
    git_bytes(repo, overrides, args).map(|out| String::from_utf8_lossy(&out).into_owned())
}

/// Names configured under `section.<name>.*`. Listing the config runs nothing.
fn configured(repo: &Path, section: &str) -> Result<BTreeSet<String>> {
    let pattern = format!("^{section}\\.");
    let out = command(
        repo,
        &[],
        &["config", "-z", "--name-only", "--get-regexp", &pattern],
    )
    .output()
    .map_err(|e| ScanError::Io(format!("run git: {e}")))?;
    // Exit 1 means none is configured. Anything else must not be ignored.
    if !matches!(out.status.code(), Some(0 | 1)) {
        return Err(ScanError::Io(format!("cannot list git {section} settings")));
    }
    // A name that is not UTF-8 could not be overridden exactly, so stop here.
    let listed = String::from_utf8(out.stdout)
        .map_err(|_| ScanError::Io(format!("a git {section} name is not valid UTF-8")))?;
    Ok(listed
        .split('\0')
        .filter_map(|key| {
            key.strip_prefix(section)?
                .strip_prefix('.')?
                .rsplit_once('.')
                .map(|(name, _)| name.to_string())
        })
        .collect())
}

/// Filters and hooks are programs the repository's own config can name, and
/// `git diff` would run them. Switch every one of them off.
fn programs_off(repo: &Path) -> Result<Vec<(String, &'static str)>> {
    let mut off = Vec::new();
    for n in configured(repo, "filter")? {
        off.push((format!("filter.{n}.clean"), ""));
        off.push((format!("filter.{n}.process"), ""));
        off.push((format!("filter.{n}.required"), "false"));
    }
    for n in configured(repo, "hook")? {
        off.push((format!("hook.{n}.enabled"), "false"));
    }
    Ok(off)
}

fn is_whole_file(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path).to_ascii_lowercase();
    name.ends_with(".json") || name.ends_with(".md")
}

fn scan_contents(contents: &BTreeMap<String, String>, added: &Added) -> Result<ScanReport> {
    let dir = tempfile::tempdir().map_err(|e| ScanError::Io(e.to_string()))?;
    // Temporary names, so directories the scan skips are still read.
    let mut renamed = BTreeMap::new();
    for (path, body) in contents {
        let text = body.trim_start_matches('\u{feff}');
        if is_structured_config(path) && serde_json::from_str::<serde_json::Value>(text).is_err() {
            return Err(ScanError::Parse(format!(
                "cannot check {path}: it is not strict JSON"
            )));
        }
        if body.len() as u64 > MAX_FILE_BYTES {
            return Err(ScanError::Limit(format!(
                "changed file too large to check: {path}"
            )));
        }
        let local: Vec<String> = path
            .split('/')
            .map(|part| {
                if SKIPPED_DIRS.contains(&part) {
                    format!("checked-{part}")
                } else {
                    part.to_string()
                }
            })
            .collect();
        let local = local.join("/");
        let target: PathBuf = dir.path().join(&local);
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent).map_err(|e| ScanError::Io(e.to_string()))?;
        }
        std::fs::write(target, body).map_err(|e| ScanError::Io(e.to_string()))?;
        renamed.insert(local, path.clone());
    }
    let mut report = run_scan(&ScanOptions {
        target: dir.path().to_path_buf(),
        ..Default::default()
    })?;
    if report.files_skipped > 0 || report.files_scanned < contents.len() {
        return Err(ScanError::Limit(format!(
            "not every changed file could be checked: {}",
            report.skipped_reasons.join("; ")
        )));
    }
    if let Some(f) = report.findings.iter().find(|f| f.rule_id == "KHAQ-CFG-000") {
        let file = renamed.get(&f.file).unwrap_or(&f.file);
        return Err(ScanError::Parse(format!(
            "cannot check {file}: the config is not strict JSON"
        )));
    }
    for finding in &mut report.findings {
        if let Some(original) = renamed.get(&finding.file) {
            finding.file.clone_from(original);
        }
    }
    let lines: BTreeMap<&str, BTreeSet<usize>> = added
        .iter()
        .map(|(f, l)| (f.as_str(), l.iter().map(|(n, _)| *n).collect()))
        .collect();
    report.findings.retain(|f| {
        is_whole_file(&f.file)
            || lines
                .get(f.file.as_str())
                .is_none_or(|set| set.contains(&f.line))
    });
    report.target = "git diff".into();
    Ok(report)
}

/// Binary formats that are named in the report and not scanned.
const BINARY_EXTENSIONS: [&str; 24] = [
    "png", "jpg", "jpeg", "gif", "ico", "bmp", "webp", "pdf", "zip", "gz", "tgz", "7z", "exe",
    "dll", "pdb", "wasm", "woff", "woff2", "ttf", "otf", "mp3", "mp4", "msi", "class",
];

fn is_binary_name(path: &str) -> bool {
    path.rsplit_once('.')
        .is_some_and(|(_, e)| BINARY_EXTENSIONS.contains(&e.to_ascii_lowercase().as_str()))
}

/// Read one changed file from the working tree. `None` comes with the reason.
fn read_worktree(root: &Path, path: &str) -> Result<std::result::Result<Vec<u8>, String>> {
    let full = root.join(path);
    let meta = std::fs::symlink_metadata(&full).map_err(|e| ScanError::Io(e.to_string()))?;
    if !meta.file_type().is_file() {
        return Ok(Err(format!("{path}: a link or not a regular file")));
    }
    if meta.len() > MAX_FILE_BYTES {
        return Err(ScanError::Limit(format!(
            "changed file too large to check: {path}"
        )));
    }
    let mut raw = Vec::new();
    std::fs::File::open(&full)
        .and_then(|f| f.take(MAX_FILE_BYTES).read_to_end(&mut raw))
        .map_err(|e| ScanError::Io(e.to_string()))?;
    Ok(Ok(raw))
}

/// Scan the working tree changes (untracked files included, ignored ones not), or the
/// staged ones, of the repository at `repo`.
pub fn scan_repo(repo: &Path, staged: bool) -> Result<ScanReport> {
    let root = PathBuf::from(git(repo, &[], &["rev-parse", "--show-toplevel"])?.trim());
    let off = programs_off(&root)?;
    let born = git(&root, &off, &["rev-parse", "--verify", "-q", "HEAD"]).is_ok();
    let against = if staged || !born { "--cached" } else { "HEAD" };
    // `--text` so attributes or a stray NUL cannot hide content, and no rename
    // detection so a file moved to a config name is read as new.
    let diff = [
        "diff",
        "--no-ext-diff",
        "--no-textconv",
        "--no-color",
        "--text",
        "--no-renames",
        "--ignore-submodules=all",
        "--src-prefix=a/",
        "--dst-prefix=b/",
        against,
    ];
    let listed = |args: &[&str]| -> Result<Vec<String>> {
        Ok(git(&root, &off, args)?
            .split('\0')
            .filter(|p| !p.is_empty())
            .map(str::to_string)
            .collect())
    };
    let mut names = diff.to_vec();
    names.extend(["--name-only", "-z", "--diff-filter=d"]);
    let mut paths: BTreeSet<String> = listed(&names)?.into_iter().collect();
    let mut full = diff.to_vec();
    full.push("--unified=0");
    let mut added = parse_unified_diff(&git(&root, &off, &full)?)?;
    if !staged && !born {
        // The diff describes the index, but the working tree is what is read, so
        // its line numbers do not apply. Judge those files whole.
        added.clear();
    }

    let mut unchecked = Vec::new();
    // Submodule commits are not descended into; say so.
    let raw = git(
        &root,
        &off,
        &[
            "diff",
            "--raw",
            "-z",
            "--no-renames",
            "--ignore-submodules=dirty",
            against,
        ],
    )?;
    let mut entries = raw.split('\0');
    while let (Some(meta), Some(path)) = (entries.next(), entries.next()) {
        if meta.split(' ').nth(1) == Some("160000") {
            unchecked.push(format!("{path}: submodule change"));
            paths.remove(path);
        }
    }
    if !staged {
        paths.extend(listed(&[
            "ls-files",
            "--others",
            "--exclude-standard",
            "-z",
        ])?);
        // Files git is told to assume unchanged never appear in a diff.
        for entry in listed(&["ls-files", "-v", "-z"])? {
            if let Some((tag, path)) = entry.split_once(' ') {
                let hidden = tag == "S" || tag.chars().all(|c| c.is_ascii_lowercase());
                if hidden && root.join(path).exists() {
                    paths.insert(path.to_string());
                    added.remove(path);
                }
            }
        }
    }

    let mut contents = BTreeMap::new();
    for path in &paths {
        // An untracked nested repository is listed as a directory.
        if path.ends_with('/') {
            unchecked.push(format!("{path}: nested repository"));
            continue;
        }
        if !safe_relative(path) {
            return Err(ScanError::Parse(format!(
                "unsupported changed path: {path:?}"
            )));
        }
        if is_binary_name(path) {
            unchecked.push(format!("{path}: binary file"));
            continue;
        }
        let raw = if staged {
            git_bytes(&root, &off, &["show", &format!(":0:{path}")])?
        } else {
            match read_worktree(&root, path)? {
                Ok(raw) => raw,
                Err(reason) => {
                    unchecked.push(reason);
                    continue;
                }
            }
        };
        let body = String::from_utf8(raw)
            .ok()
            .filter(|text| !text.contains('\0'))
            .ok_or_else(|| {
                ScanError::Parse(format!("cannot check {path}: it is not UTF-8 text"))
            })?;
        contents.insert(path.clone(), body);
    }
    let mut report = scan_contents(&contents, &added)?;
    report.files_skipped = unchecked.len();
    report.skipped_reasons = unchecked;
    Ok(report)
}

fn is_structured_config(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    crate::scanner::is_mcp_config_path(path)
        || name.eq_ignore_ascii_case("package.json")
        || name.eq_ignore_ascii_case("package-lock.json")
}

/// Refuse a piped diff whose content is not all there to be checked.
fn require_checkable(diff: &str) -> Result<()> {
    let refuse = |why: &str| {
        Err(ScanError::Parse(format!(
            "{why}; scan the repository with --staged instead"
        )))
    };
    if diff.trim().is_empty() {
        return Ok(());
    }
    let mut recognized = false;
    let mut config = false;
    for line in diff.lines() {
        if line.starts_with('\u{1b}') {
            return refuse("the diff is coloured");
        }
        if line.starts_with("rename to ") || line.starts_with("copy to ") {
            return refuse("a renamed or copied file has no content in this diff");
        }
        if let Some(path) = line.strip_prefix("+++ ") {
            let path = path.split('\t').next().unwrap_or(path).trim_end();
            config = is_structured_config(path.strip_prefix("b/").unwrap_or(path));
            recognized = true;
        } else if line.starts_with("diff --git ") {
            config = false;
            recognized = true;
        } else if config && line.starts_with("@@ ") && !line.starts_with("@@ -0,0 ") {
            return refuse("an edited config cannot be judged from the diff alone");
        }
    }
    if recognized {
        Ok(())
    } else {
        refuse("the input is not a unified diff")
    }
}

/// Scan a diff on its own: only the added lines exist, at their new line numbers.
pub fn scan_diff_text(diff: &str) -> Result<ScanReport> {
    require_checkable(diff)?;
    let added = parse_unified_diff(diff)?;
    let contents = added
        .iter()
        .map(|(path, lines)| {
            let last = lines
                .iter()
                .map(|(n, _)| *n)
                .max()
                .unwrap_or(0)
                .min(MAX_LINE_NUMBER);
            let mut body = vec![""; last];
            for (n, text) in lines {
                if let Some(slot) = n.checked_sub(1).and_then(|i| body.get_mut(i)) {
                    *slot = text;
                }
            }
            (path.clone(), body.join("\n"))
        })
        .collect();
    scan_contents(&contents, &added)
}
