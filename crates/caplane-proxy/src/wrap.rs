//! Put `caplane-proxy` in front of the stdio servers in an MCP client config, and
//! take it out again. Nothing is written without `apply`. The original, which may
//! hold `env` secrets, is backed up in a per-user directory, not beside the config.
//! `env` values are never printed or put into arguments.

use crate::vault::SecretlessVault;
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_CONFIG_BYTES: u64 = 1024 * 1024;

#[derive(Debug, Clone)]
pub struct WrapOptions {
    /// Absolute path of the proxy executable written into the config.
    pub proxy: PathBuf,
    /// Absolute path of the policy the wrapped servers use. Unused when unwrapping.
    pub policy: PathBuf,
    pub mode: String,
    pub unwrap: bool,
    pub apply: bool,
    /// Where backups go. `None` is `khaquon/backups` in the user's data directory.
    pub backup_dir: Option<PathBuf>,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct WrapReport {
    /// One line per server, safe to print: names and programs, never arguments or env.
    pub lines: Vec<String>,
    pub changed: usize,
    pub backup: Option<PathBuf>,
}

fn is_wrapper(command: &str, args: &[String]) -> bool {
    Path::new(command)
        .file_stem()
        .is_some_and(|s| s.eq_ignore_ascii_case("caplane-proxy"))
        && args.first().is_some_and(|a| a == "--stdio")
        && args.iter().any(|a| a == "--")
}

fn strings(value: Option<&Value>) -> Result<Vec<String>, String> {
    match value {
        None => Ok(Vec::new()),
        Some(Value::Array(items)) => items
            .iter()
            .map(|v| {
                v.as_str()
                    .map(str::to_string)
                    .ok_or_else(|| "args must be strings".to_string())
            })
            .collect(),
        Some(_) => Err("args must be a list".into()),
    }
}

/// Transform parsed config in memory and describe what changed.
pub fn transform(config: &mut Value, options: &WrapOptions) -> Result<WrapReport, String> {
    let keys: Vec<&str> = ["mcpServers", "servers"]
        .into_iter()
        .filter(|k| config.get(k).is_some_and(Value::is_object))
        .collect();
    if keys.is_empty() {
        return Err("no mcpServers or servers object in this file".into());
    }
    let mut report = WrapReport::default();
    let nested = config["projects"]
        .as_object()
        .is_some_and(|p| p.values().any(|v| v.get("mcpServers").is_some()));
    if nested {
        report
            .lines
            .push("NOT handled: servers under projects.*.mcpServers".into());
    }
    for key in keys {
        let servers = config[key]
            .as_object_mut()
            .ok_or("servers must be an object")?;
        for (name, server) in servers.iter_mut() {
            transform_server(name, server, options, &mut report)?;
        }
    }
    Ok(report)
}

fn transform_server(
    name: &str,
    server: &mut Value,
    options: &WrapOptions,
    report: &mut WrapReport,
) -> Result<(), String> {
    let Some(server) = server.as_object_mut() else {
        report
            .lines
            .push(format!("{name:?}: NOT handled, not an object"));
        return Ok(());
    };
    let Some(command) = server
        .get("command")
        .and_then(Value::as_str)
        .map(str::to_string)
    else {
        report.lines.push(format!(
            "{name:?}: NOT handled, no command (remote servers are not wrapped)"
        ));
        return Ok(());
    };
    let args = strings(server.get("args")).map_err(|e| format!("{name:?}: {e}"))?;
    let wrapped = is_wrapper(&command, &args);
    let original: Vec<String> = if wrapped {
        let start = args
            .iter()
            .position(|a| a == "--")
            .map_or(args.len(), |i| i + 1);
        args[start..].to_vec()
    } else {
        std::iter::once(command.clone())
            .chain(args.clone())
            .collect()
    };
    let Some((program, rest)) = original.split_first() else {
        return Err(format!("{name:?}: wrapper has no upstream command"));
    };
    if options.unwrap {
        if !wrapped {
            report
                .lines
                .push(format!("{name:?}: not wrapped, left alone"));
            return Ok(());
        }
        server.insert("command".into(), json!(program));
        if rest.is_empty() {
            server.remove("args");
        } else {
            server.insert("args".into(), json!(rest));
        }
        report
            .lines
            .push(format!("{name:?}: restore command {program:?}"));
        report.changed += 1;
        return Ok(());
    }
    // A bare name (the desktop preview) matches any install of the proxy.
    let same_proxy = Path::new(&command) == options.proxy
        || options
            .proxy
            .parent()
            .is_some_and(|p| p.as_os_str().is_empty());
    if wrapped && !same_proxy {
        // Some other program calling itself caplane-proxy is not to be trusted silently.
        report.lines.push(format!(
            "{name:?}: NOT changed, wrapped by a different proxy: {command:?}"
        ));
        return Ok(());
    }
    let mut new_args = vec![
        "--stdio".to_string(),
        "--mode".into(),
        options.mode.clone(),
        "--policy".into(),
        options.policy.to_string_lossy().into_owned(),
    ];
    // The proxy clears the upstream's environment, so name the variables this
    // server was configured with. Only names are written.
    let mut passed = Vec::new();
    // Options added by hand, such as --receipt-log, survive a re-wrap.
    if wrapped {
        let mut old = args.iter().take_while(|a| *a != "--").skip(1);
        while let Some(option) = old.next() {
            match option.as_str() {
                "--mode" | "--policy" | "--pass-env" => {
                    old.next();
                }
                other => new_args.push(other.to_string()),
            }
        }
    }
    if let Some(env) = server.get("env").and_then(Value::as_object) {
        for variable in env.keys() {
            if variable.is_empty() || variable.starts_with('-') || variable.contains('=') {
                return Err(format!("{name:?}: unusable env variable name {variable:?}"));
            }
            if SecretlessVault::refuses_pass_env(variable) {
                // Wrapping it would stop the server from starting.
                report.lines.push(format!(
                    "{name:?}: NOT wrapped, the proxy does not forward env {variable:?}"
                ));
                return Ok(());
            }
            new_args.extend(["--pass-env".to_string(), variable.clone()]);
            passed.push(variable.as_str());
        }
    }
    let note = if passed.is_empty() {
        String::new()
    } else {
        format!(", passing env {}", passed.join(", "))
    };
    new_args.push("--".into());
    new_args.extend(original.iter().cloned());
    if wrapped && new_args == args {
        report.lines.push(format!("{name:?}: already wrapped"));
        return Ok(());
    }
    server.insert("command".into(), json!(options.proxy.to_string_lossy()));
    server.insert("args".into(), json!(new_args));
    let verb = if wrapped {
        "update wrapper of"
    } else {
        "wrap command"
    };
    report
        .lines
        .push(format!("{name:?}: {verb} {program:?}{note}"));
    report.changed += 1;
    Ok(())
}

fn default_backup_dir() -> Result<PathBuf, String> {
    let base = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/share")))
        .ok_or("no user data directory for the backup")?;
    Ok(base.join("khaquon").join("backups"))
}

fn read_config(path: &Path) -> Result<(Value, Vec<u8>), String> {
    let meta = std::fs::symlink_metadata(path).map_err(|e| format!("read config: {e}"))?;
    if !meta.file_type().is_file() {
        return Err("config must be a regular file, not a link or directory".into());
    }
    let mut raw = Vec::new();
    std::fs::File::open(path)
        .and_then(|f| f.take(MAX_CONFIG_BYTES + 1).read_to_end(&mut raw))
        .map_err(|e| format!("read config: {e}"))?;
    if raw.len() as u64 > MAX_CONFIG_BYTES {
        return Err("config exceeds 1 MiB".into());
    }
    let text = raw.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(&raw);
    let value = serde_json::from_slice(text)
        .map_err(|e| format!("config is not strict JSON (comments are not supported): {e}"))?;
    Ok((value, raw))
}

fn create_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.open(path)?;
    file.write_all(bytes)?;
    file.sync_all()
}

/// Read, transform and, when `options.apply`, back up and replace the file atomically.
pub fn wrap_config(path: &Path, options: &WrapOptions) -> Result<WrapReport, String> {
    let (mut config, original) = read_config(path)?;
    let mut report = transform(&mut config, options)?;
    if !options.apply || report.changed == 0 {
        return Ok(report);
    }
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let sibling = |suffix: &str| {
        let mut name = path.file_name().unwrap_or_default().to_os_string();
        name.push(format!(".khaquon-{suffix}-{stamp}"));
        path.with_file_name(name)
    };
    let backups = match &options.backup_dir {
        Some(dir) => dir.clone(),
        None => default_backup_dir()?,
    };
    std::fs::create_dir_all(&backups).map_err(|e| format!("create backup directory: {e}"))?;
    let mut backup_name = path.file_name().unwrap_or_default().to_os_string();
    // The clock can repeat within one tick, so a counter keeps names apart.
    static BACKUPS: AtomicU64 = AtomicU64::new(0);
    let serial = BACKUPS.fetch_add(1, Ordering::Relaxed);
    backup_name.push(format!(".{stamp}-{}-{serial}.backup", std::process::id()));
    let backup = backups.join(backup_name);
    create_private(&backup, &original).map_err(|e| format!("write backup: {e}"))?;
    let temp = sibling("tmp");
    let mut text = serde_json::to_string_pretty(&config).map_err(|e| e.to_string())?;
    text.push('\n');
    let replaced =
        create_private(&temp, text.as_bytes()).and_then(|()| std::fs::rename(&temp, path));
    if let Err(e) = replaced {
        let _ = std::fs::remove_file(&temp);
        return Err(format!("replace config: {e}"));
    }
    report.backup = Some(backup);
    Ok(report)
}
