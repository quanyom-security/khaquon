use crate::adapters::{ProxyError, Result};
use std::collections::{BTreeMap, BTreeSet};
use std::process::Command;
use zeroize::Zeroizing;

fn is_valid_header_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

fn is_forbidden_egress_header(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "host"
            | "content-length"
            | "transfer-encoding"
            | "connection"
            | "keep-alive"
            | "te"
            | "upgrade"
    )
}

fn is_blocked_env_key(key: &str) -> bool {
    let u = key.to_ascii_uppercase();
    matches!(
        u.as_str(),
        "LD_PRELOAD"
            | "LD_LIBRARY_PATH"
            | "LD_AUDIT"
            | "DYLD_INSERT_LIBRARIES"
            | "DYLD_LIBRARY_PATH"
            | "NODE_OPTIONS"
            | "PYTHONPATH"
            | "PYTHONSTARTUP"
            | "RUBYOPT"
            | "PERL5OPT"
            | "JAVA_TOOL_OPTIONS"
            | "BASH_ENV"
            | "ENV"
            | "IFS"
            | "GIT_SSH_COMMAND"
            | "PGPASSFILE"
            | "MYSQL_PWD"
            | "KUBECONFIG"
            | "DOCKER_AUTH_CONFIG"
            | "GOOGLE_APPLICATION_CREDENTIALS"
            | "DATABASE_URL"
            | "REDIS_URL"
            | "AUTHORIZATION"
            | "COOKIE"
    ) || u.contains("SECRET")
        || u.contains("TOKEN")
        || u.contains("PASS")
        || u.contains("API_KEY")
        || u.contains("APIKEY")
        || u.contains("KEY_ID")
        || u.contains("PRIVATE_KEY")
        || u.contains("PRIVKEY")
        || u.contains("CREDENTIAL")
        || u.contains("AUTH")
}

/// Non-secret parent environment keys required by the host OS to locate and start
/// ordinary child processes (DLL/search paths, `cmd.exe`, temporary directories).
/// These are propagated even when the caller's allowlist is empty; secrets and
/// injection vectors are still rejected by `is_blocked_env_key`.
fn runtime_env_keys() -> &'static [&'static str] {
    #[cfg(windows)]
    {
        &[
            "SystemRoot",
            "WINDIR",
            "ComSpec",
            "PATHEXT",
            "PATH",
            "TEMP",
            "TMP",
        ]
    }
    #[cfg(not(windows))]
    {
        &["PATH"]
    }
}

/// Externalized secretless credential vault proxy.
/// Secrets held by the vault are kept in zeroized memory and never placed in child
/// environments. The one exception to secret stripping is a variable the operator
/// names with `--pass-env` (see `forward_named`).
#[derive(Default)]
pub struct SecretlessVault {
    egress_headers: BTreeMap<String, Vec<(String, Zeroizing<String>)>>,
    allowlisted_egress_hosts: BTreeSet<String>,
}

impl SecretlessVault {
    pub fn allow_host(&mut self, host: &str) {
        let h = host.trim().to_ascii_lowercase();
        if !h.is_empty() {
            self.allowlisted_egress_hosts.insert(h);
        }
    }

    pub fn put_egress_header(
        &mut self,
        host: &str,
        header_name: &str,
        secret_value: String,
    ) -> Result<()> {
        let h = host.trim().to_ascii_lowercase();
        if !self.allowlisted_egress_hosts.contains(&h) {
            return Err(ProxyError::Forbidden(format!(
                "cannot bind secret header to non-allowlisted host: {h}"
            )));
        }
        if !is_valid_header_name(header_name) || is_forbidden_egress_header(header_name) {
            return Err(ProxyError::BadRequest(
                "invalid or forbidden egress header name".into(),
            ));
        }
        if secret_value.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return Err(ProxyError::BadRequest(
                "egress header value contains control characters".into(),
            ));
        }
        let list = self.egress_headers.entry(h).or_default();
        list.retain(|(k, _)| !k.eq_ignore_ascii_case(header_name));
        list.push((header_name.to_string(), Zeroizing::new(secret_value)));
        Ok(())
    }

    /// Return scoped credential headers ONLY if `target_host` is explicitly allowlisted.
    pub fn headers_for_host(&self, target_host: &str) -> Result<Vec<(String, String)>> {
        let h = target_host.trim().to_ascii_lowercase();
        if !self.allowlisted_egress_hosts.contains(&h) {
            return Err(ProxyError::Forbidden(format!(
                "egress credential injection denied for host: {h}"
            )));
        }
        Ok(self
            .egress_headers
            .get(&h)
            .map(|v| {
                v.iter()
                    .map(|(k, val)| (k.clone(), val.as_str().to_string()))
                    .collect()
            })
            .unwrap_or_default())
    }

    /// Build a sanitized child `Command` with `env_clear()` and only explicitly allowlisted
    /// non-secret, non-injection env keys plus minimal host runtime keys propagated from the
    /// parent environment. Secret-looking and injection keys are always rejected, even when
    /// present in `env_allowlist` or inherited from the host.
    pub fn build_sanitized_command(
        program: &str,
        args: &[String],
        env_allowlist: &[&str],
    ) -> Command {
        #[cfg(windows)]
        let program = resolve_windows_program(program, std::env::var_os("PATH"));
        let mut cmd = Command::new(program);
        cmd.args(args);
        cmd.env_clear();
        let mut seen = BTreeSet::new();
        for key in runtime_env_keys()
            .iter()
            .copied()
            .chain(env_allowlist.iter().copied())
        {
            let upper = key.to_ascii_uppercase();
            if !seen.insert(upper) || is_blocked_env_key(key) {
                continue;
            }
            if let Ok(val) = std::env::var(key) {
                cmd.env(key, val);
            }
        }
        cmd
    }

    /// Forward variables an operator named one by one (`--pass-env`), as the server
    /// got them before it was wrapped. Loader and interpreter injection variables
    /// and Khaquon's own signing key are still refused.
    /// True for variables `--pass-env` will not forward.
    pub fn refuses_pass_env(name: &str) -> bool {
        let upper = name.to_ascii_uppercase();
        is_injection_key(&upper) || upper.starts_with("KHAQUON_")
    }

    pub fn forward_named(cmd: &mut Command, names: &[&str]) -> std::result::Result<(), String> {
        for name in names {
            if Self::refuses_pass_env(name) {
                return Err(format!("--pass-env {name:?} is not allowed"));
            }
            if let Some(value) = std::env::var_os(name) {
                cmd.env(name, value);
            }
        }
        Ok(())
    }
}

fn is_injection_key(upper: &str) -> bool {
    matches!(
        upper,
        "LD_PRELOAD"
            | "LD_LIBRARY_PATH"
            | "LD_AUDIT"
            | "DYLD_INSERT_LIBRARIES"
            | "DYLD_LIBRARY_PATH"
            | "NODE_OPTIONS"
            | "PYTHONPATH"
            | "PYTHONSTARTUP"
            | "RUBYOPT"
            | "PERL5OPT"
            | "JAVA_TOOL_OPTIONS"
            | "BASH_ENV"
            | "ENV"
            | "IFS"
            | "GIT_SSH_COMMAND"
            | "PATH"
            | "COMSPEC"
    )
}

/// Resolve a bare name such as `npx` to `npx.exe`, `npx.cmd` or `npx.bat` on `PATH`.
/// Windows appends only `.exe` by itself. The file is started directly, never through a
/// `cmd /C` string: std escapes batch-file arguments and refuses those it cannot escape.
/// Relative `PATH` entries are skipped, so the working directory cannot supply the program.
#[cfg(windows)]
fn resolve_windows_program(program: &str, path: Option<std::ffi::OsString>) -> std::ffi::OsString {
    let bare = !program.is_empty() && !program.contains(['/', '\\', ':', '.']);
    path.filter(|_| bare)
        .and_then(|path| {
            std::env::split_paths(&path)
                .filter(|dir| dir.is_absolute())
                .flat_map(|dir| {
                    ["exe", "cmd", "bat"].map(|ext| dir.join(format!("{program}.{ext}")))
                })
                .find(|candidate| candidate.is_file())
        })
        .map_or_else(|| program.into(), Into::into)
}

#[cfg(all(test, windows))]
mod windows_tests {
    use super::*;

    #[test]
    fn bare_names_resolve_to_shims_and_arguments_are_not_interpreted() {
        let dir = std::env::temp_dir().join(format!("khaquon-shim-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let shim = dir.join("khqshim.cmd");
        std::fs::write(&shim, "@echo off\r\necho [%*]\r\n").unwrap();
        let path = std::env::join_paths([std::path::Path::new("."), &dir]).unwrap();

        let resolved = resolve_windows_program("khqshim", Some(path.clone()));
        assert_eq!(resolved, shim.as_os_str());
        for unchanged in ["missing", "khqshim.cmd", ".\\khqshim", "C:khqshim", ""] {
            let got = resolve_windows_program(unchanged, Some(path.clone()));
            assert_eq!(got, unchanged, "{unchanged:?}");
        }

        let marker = dir.join("injected");
        let arg = format!("a&echo x>{}", marker.display());
        let out = SecretlessVault::build_sanitized_command(&shim.to_string_lossy(), &[arg], &[])
            .output()
            .unwrap();
        assert!(String::from_utf8_lossy(&out.stdout).contains("a&echo x>"));
        assert!(!marker.exists(), "argument was run as a command");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
