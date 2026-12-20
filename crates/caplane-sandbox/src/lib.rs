#![forbid(unsafe_code)]

pub mod kvm;
pub mod wasm;

use caplane_core::scan_hidden_unicode;
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum SandboxError {
    #[error("isolation insufficient: required {required:?}, got {actual:?}")]
    InsufficientIsolation {
        required: IsolationLevel,
        actual: IsolationLevel,
    },
    #[error("sandbox unavailable: {0}")]
    Unavailable(String),
    #[error("invalid sandbox config: {0}")]
    InvalidConfig(String),
    #[error("unsafe execution request: {0}")]
    UnsafeRequest(String),
    #[error("execution failed: {0}")]
    ExecutionFailed(String),
}

pub type Result<T> = std::result::Result<T, SandboxError>;

/// Ordered isolation hierarchy (weakest -> strongest).
/// Callers must pass `enforce_min_isolation` and NEVER silently downgrade.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum IsolationLevel {
    NoneUnavailable = 0,
    OsRestricted = 1,
    WasmCapability = 2,
    HardwareKvm = 3,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SandboxRequest {
    pub program: String,
    pub args: Vec<String>,
    pub wall_clock_ms: u64,
    pub memory_limit_bytes: u64,
    pub allow_egress_hosts: Vec<String>,
}

const MAX_ARGS_COUNT: usize = 256;
const MAX_ARG_BYTES: usize = 16 * 1024;
const MAX_TOTAL_ARGS_BYTES: usize = 128 * 1024;
const MAX_EGRESS_ALLOWLIST: usize = 128;

/// Strict fail-closed egress host validator shared by `SandboxRequest` and `FirecrackerConfig`.
/// Rejects whitespace (never trims), control/hidden Unicode, wildcards, schemes/paths/ports,
/// trailing dots, shorthand integer/hex/octal IPv4, loopback, RFC1918, link-local, metadata
/// endpoints, and DNS-rebinding suffixes.
pub fn validate_egress_host(host: &str) -> Result<()> {
    if host.is_empty() || host.len() > 253 {
        return Err(SandboxError::InvalidConfig(
            "invalid egress host length".into(),
        ));
    }
    if host.chars().any(|c| c.is_whitespace() || c.is_control())
        || scan_hidden_unicode(host).is_some()
        || !host.is_ascii()
    {
        return Err(SandboxError::InvalidConfig(format!(
            "unsafe characters in egress host: {host}"
        )));
    }
    if host.contains('*')
        || host.contains('/')
        || host.contains('\\')
        || host.contains('@')
        || host.contains('?')
        || host.contains('#')
        || host.ends_with('.')
    {
        return Err(SandboxError::InvalidConfig(format!(
            "forbidden syntax in egress host: {host}"
        )));
    }
    let lower = host.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "localhost"
            | "localhost.localdomain"
            | "metadata"
            | "metadata.google.internal"
            | "metadata.goog"
            | "metadata.azure.internal"
    ) || lower.ends_with(".localhost")
        || lower.ends_with(".nip.io")
        || lower.ends_with(".sslip.io")
        || lower.ends_with(".localtest.me")
    {
        return Err(SandboxError::InvalidConfig(format!(
            "forbidden egress host: {host}"
        )));
    }
    let stripped = lower.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = stripped.parse::<std::net::IpAddr>() {
        if is_blocked_sandbox_ip(ip) {
            return Err(SandboxError::InvalidConfig(format!(
                "forbidden egress IP: {host}"
            )));
        }
        return Ok(());
    }
    if lower.contains(':') || lower.contains('[') || lower.contains(']') {
        return Err(SandboxError::InvalidConfig(format!(
            "invalid IPv6 or port in egress host: {host}"
        )));
    }
    // Reject hex, octal, or single-integer IPv4 shorthand (e.g. 0xA9FEA9FE, 2852039166, 0251.0376...).
    let labels: Vec<&str> = lower.split('.').collect();
    if labels.iter().any(|l| l.is_empty()) {
        return Err(SandboxError::InvalidConfig(format!(
            "empty label in egress host: {host}"
        )));
    }
    if labels
        .iter()
        .all(|l| l.starts_with("0x") || l.bytes().all(|b| b.is_ascii_digit()))
    {
        return Err(SandboxError::InvalidConfig(format!(
            "numeric/shorthand IPv4 literal forbidden in egress host: {host}"
        )));
    }
    Ok(())
}

fn is_blocked_sandbox_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            let o = v4.octets();
            o[0] == 0
                || o[0] == 10
                || o[0] == 127
                || (o[0] == 100 && (64..=127).contains(&o[1]))
                || (o[0] == 169 && o[1] == 254)
                || (o[0] == 172 && (16..=31).contains(&o[1]))
                || (o[0] == 192 && o[1] == 168)
                || (o[0] == 192 && o[1] == 0 && (o[2] == 0 || o[2] == 2))
                || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
                || (o[0] == 198 && o[1] == 51 && o[2] == 100)
                || (o[0] == 203 && o[1] == 0 && o[2] == 113)
                || o[0] >= 224
        }
        std::net::IpAddr::V6(v6) => {
            if let Some(m) = v6.to_ipv4_mapped() {
                return is_blocked_sandbox_ip(std::net::IpAddr::V4(m));
            }
            let s = v6.segments();
            if s[0..6] == [0, 0, 0, 0, 0, 0] {
                let compat = std::net::Ipv4Addr::from(((s[6] as u32) << 16) | (s[7] as u32));
                return is_blocked_sandbox_ip(std::net::IpAddr::V4(compat));
            }
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (s[0] & 0xfe00) == 0xfc00 // ULA incl. fd00:ec2::254
                || (s[0] & 0xffc0) == 0xfe80 // link-local
                || (s[0] == 0x0064 && s[1] == 0xff9b) // NAT64
                || s[0] == 0x2002 // 6to4
                || (s[0] == 0x2001 && s[1] == 0x0000) // Teredo
        }
    }
}

impl SandboxRequest {
    /// Validate argv-only execution request (zero shell interpolation, strict bounds).
    pub fn validate(&self) -> Result<()> {
        if self.program.is_empty() {
            return Err(SandboxError::UnsafeRequest("empty program".into()));
        }
        if self.program.contains('\0')
            || !self.program.is_ascii()
            || self.program.chars().any(char::is_control)
            || scan_hidden_unicode(&self.program).is_some()
            || self.program.starts_with(char::is_whitespace)
            || self.program.ends_with(['/', '\\', '.', ' ', '\t', ':'])
            || self.program.contains("..")
            || self.program.contains('~')
        {
            return Err(SandboxError::UnsafeRequest(
                "unsafe chars in program".into(),
            ));
        }
        let raw_base = self
            .program
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or(&self.program)
            .to_ascii_lowercase();
        let base = raw_base.strip_suffix(".exe").unwrap_or(&raw_base);
        if matches!(
            base,
            "sh" | "bash"
                | "zsh"
                | "dash"
                | "ash"
                | "ksh"
                | "mksh"
                | "csh"
                | "tcsh"
                | "fish"
                | "busybox"
                | "nu"
                | "wsl"
                | "cmd"
                | "command.com"
                | "powershell"
                | "pwsh"
                | "mshta"
                | "wscript"
                | "cscript"
                | "rundll32"
                | "env"
                | "xargs"
                | "nohup"
                | "nice"
                | "timeout"
                | "setsid"
                | "stdbuf"
                | "sudo"
                | "su"
                | "doas"
                | "python"
                | "python3"
                | "perl"
                | "ruby"
                | "node"
                | "deno"
                | "bun"
                | "php"
                | "lua"
        ) {
            return Err(SandboxError::UnsafeRequest(
                "direct shell/interpreter/trampoline rejected; pass explicit binary".into(),
            ));
        }
        if self.args.len() > MAX_ARGS_COUNT {
            return Err(SandboxError::InvalidConfig("too many argv entries".into()));
        }
        let mut total_arg_bytes = 0usize;
        for arg in &self.args {
            if arg.len() > MAX_ARG_BYTES {
                return Err(SandboxError::InvalidConfig("argv entry too large".into()));
            }
            total_arg_bytes = total_arg_bytes.saturating_add(arg.len());
            if total_arg_bytes > MAX_TOTAL_ARGS_BYTES {
                return Err(SandboxError::InvalidConfig(
                    "total argv size too large".into(),
                ));
            }
            if arg.contains('\0')
                || arg.chars().any(char::is_control)
                || scan_hidden_unicode(arg).is_some()
            {
                return Err(SandboxError::UnsafeRequest("unsafe chars in argv".into()));
            }
        }
        if self.wall_clock_ms == 0 || self.wall_clock_ms > 300_000 {
            return Err(SandboxError::InvalidConfig(
                "wall_clock_ms must be 1..=300000".into(),
            ));
        }
        if self.memory_limit_bytes == 0 || self.memory_limit_bytes > 16 * 1024 * 1024 * 1024 {
            return Err(SandboxError::InvalidConfig(
                "memory_limit_bytes out of bounds".into(),
            ));
        }
        if self.allow_egress_hosts.len() > MAX_EGRESS_ALLOWLIST {
            return Err(SandboxError::InvalidConfig(
                "egress allowlist too large".into(),
            ));
        }
        for host in &self.allow_egress_hosts {
            validate_egress_host(host)?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SandboxOutput {
    pub exit_code: i32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub isolation: IsolationLevel,
}

pub trait SandboxBackend: Send + Sync {
    fn name(&self) -> &'static str;
    fn isolation_level(&self) -> IsolationLevel;
    fn is_available(&self) -> bool;
    fn execute(&self, req: &SandboxRequest) -> Result<SandboxOutput>;
}

/// Fail-closed isolation gate: never silently downgrades to a weaker sandbox or raw shell.
pub fn enforce_min_isolation(
    backend: &dyn SandboxBackend,
    min_required: IsolationLevel,
) -> Result<()> {
    if min_required == IsolationLevel::NoneUnavailable {
        return Err(SandboxError::InvalidConfig(
            "min_required isolation cannot be NoneUnavailable".into(),
        ));
    }
    if !backend.is_available() {
        return Err(SandboxError::Unavailable(format!(
            "backend '{}' is unavailable (fail closed; no downgrade)",
            backend.name()
        )));
    }
    let actual = backend.isolation_level();
    if actual < min_required {
        return Err(SandboxError::InsufficientIsolation {
            required: min_required,
            actual,
        });
    }
    Ok(())
}
