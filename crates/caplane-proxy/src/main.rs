#![forbid(unsafe_code)]

use caplane_core::Gate;
use caplane_proxy::adapters::{ProxyError, Result};
use caplane_proxy::auth::normalize_exact_origin;
use caplane_proxy::hosted::{HostedApprovals, DEFAULT_WAIT};
use caplane_proxy::http_upstream::HttpUpstream;
use caplane_proxy::policy_file::LoadedPolicy;
use caplane_proxy::proxy::{
    bind_loopback_http, run_stdio_loop, McpUpstream, ProxyEngine, ProxyMode, MAX_BODY_BYTES,
};
use caplane_proxy::server::{serve, ServerHooks};
use caplane_proxy::telemetry::ReceiptLedger;
use caplane_proxy::vault::SecretlessVault;
use caplane_proxy::wrap::{wrap_config, WrapOptions};
use caplane_receipts::Keypair;
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{sync_channel, Receiver, SyncSender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

fn usage() -> &'static str {
    "Khaquon Standalone MCP Security Proxy (`caplane-proxy`)\n\
\n\
Usage:\n\
  caplane-proxy --stdio [--policy <path>] [--receipt-log <path>] [--mode shadow|enforce|lockdown] -- <upstream_cmd> [args...]\n\
  caplane-proxy wrap-config <mcp.json> --policy <path> [--mode shadow|enforce] [--apply]\n\
  caplane-proxy wrap-config <mcp.json> --unwrap [--apply]\n\
  caplane-proxy --http-listen 127.0.0.1:<port> --upstream <http_url> [--policy <path>] [--receipt-log <path>] [--mode shadow|enforce|lockdown] [--allow-non-loopback] [--allowed-host <hostname>]... [--allowed-origin <scheme://host[:port]>]...\n\
\n\
Options:\n\
  --pass-env <NAME>      Repeatable, --stdio only. Forward this variable, secrets included, to the upstream\n\
  --policy <path>        JSON policy file (version=1, allowed_tools, tool_effects, tool_pins, decoy_tools, untrusted_sources, denied_arg_strings)\n\
  --receipt-log <path>   Append-only Ed25519 hash-chained ReceiptV2 JSONL file\n\
  --receipt-args <form>  full (default) | digest: record only a SHA-256 and byte length of tool arguments\n\
  --control-plane <url>  Ask this control plane to approve step-up calls (https; http only on loopback).\n\
                         Needs --org-id and --approval-pubkey; the API key is read from the environment\n\
  --org-id <id>          Organisation every approval must be signed for\n\
  --approval-pubkey <64> Pinned Ed25519 approval public key (hex)\n\
  --api-key-env <NAME>   Variable holding the API key (default KHAQUON_API_KEY)\n\
  --approval-wait-secs <n>  Longest wait for a decision, 1 to 300 (default 60)\n\
  --mode <mode>          shadow | enforce (default) | lockdown\n\
  --signing-key-hex <64> Optional 32-byte Ed25519 seed hex (or env KHAQUON_SIGNING_KEY_HEX)\n\
  --allow-non-loopback   Explicitly permit binding outside 127.0.0.1 / [::1]\n\
  --allowed-host <host>  Repeatable. Add a bare hostname (e.g. Kubernetes Service DNS) to the\n\
                         Host allowlist; localhost/127.0.0.1 stay allowed. Origins must still be\n\
                         plain-HTTP same-origin with Host (including port) or an explicit --allowed-origin.\n\
  --allowed-origin <o>   Repeatable. Add an exact origin (scheme://host[:port], e.g.\n\
                         https://proxy.example.com) for browser Origin headers; no path/query/userinfo.\n\
  --help, -h             Show this help\n"
}

const DEFAULT_API_KEY_ENV: &str = "KHAQUON_API_KEY";

/// Command-line settings for hosted approvals. All off unless `url` is given.
#[derive(Default)]
struct ApprovalFlags {
    url: Option<String>,
    org_id: Option<String>,
    pubkey: Option<String>,
    key_env: Option<String>,
    wait_secs: Option<String>,
}

impl ApprovalFlags {
    fn set(&mut self, flag: &str, value: String) -> std::result::Result<(), String> {
        let slot = match flag {
            "--control-plane" => &mut self.url,
            "--org-id" => &mut self.org_id,
            "--approval-pubkey" => &mut self.pubkey,
            "--api-key-env" => &mut self.key_env,
            _ => &mut self.wait_secs,
        };
        if slot.replace(value).is_some() {
            return Err(format!("duplicate option: {flag}"));
        }
        Ok(())
    }

    /// A partial configuration is an error, never silently off.
    fn build(&self, pass_env: &[String]) -> std::result::Result<Option<HostedApprovals>, String> {
        let Some(url) = &self.url else {
            if self.org_id.is_some()
                || self.pubkey.is_some()
                || self.key_env.is_some()
                || self.wait_secs.is_some()
            {
                return Err("approval options need --control-plane".into());
            }
            return Ok(None);
        };
        let (Some(org_id), Some(pubkey)) = (&self.org_id, &self.pubkey) else {
            return Err("--control-plane needs --org-id and --approval-pubkey".into());
        };
        let key_env = self.key_env.as_deref().unwrap_or(DEFAULT_API_KEY_ENV);
        if key_env.is_empty() || key_env.contains(['=', '\0']) {
            return Err("--api-key-env needs a variable name".into());
        }
        if pass_env.iter().any(|n| n.eq_ignore_ascii_case(key_env)) {
            return Err("--pass-env must not forward the control-plane API key".into());
        }
        let api_key = std::env::var(key_env)
            .map(zeroize::Zeroizing::new)
            .map_err(|_| "the API key variable named by --api-key-env is not set".to_string())?;
        let wait = match &self.wait_secs {
            Some(raw) => Duration::from_secs(
                raw.parse()
                    .map_err(|_| "--approval-wait-secs needs a number")?,
            ),
            None => DEFAULT_WAIT,
        };
        HostedApprovals::new(url, org_id, pubkey, api_key, wait).map(Some)
    }
}

/// Validate a bare DNS hostname for the Host allowlist (no scheme, port, wildcard,
/// or any leading/trailing/internal whitespace; whitespace is rejected, never trimmed).
fn parse_allowed_host(raw: &str) -> std::result::Result<String, String> {
    if raw.is_empty() || raw.len() > 253 || !raw.is_ascii() {
        return Err("allowed-host must be a non-empty ASCII hostname".into());
    }
    if raw.chars().any(char::is_whitespace) {
        return Err("allowed-host must not contain whitespace".into());
    }
    let host = raw.to_ascii_lowercase();
    if host.contains("://")
        || host.contains('/')
        || host.contains(':')
        || host.contains('@')
        || host.contains('*')
    {
        return Err(
            "allowed-host must be a bare hostname (no scheme, port, wildcard, or whitespace)"
                .into(),
        );
    }
    for label in host.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err("allowed-host contains an invalid DNS label".into());
        }
    }
    Ok(host)
}

fn load_policy(path: &Path) -> std::result::Result<LoadedPolicy, String> {
    caplane_proxy::policy_file::load_policy(path)
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Subprocess stdio upstream spawned with `SecretlessVault::build_sanitized_command`.
struct SubprocessStdioUpstream {
    inner: Mutex<StdioPipe>,
}

struct StdioPipe {
    child: std::process::Child,
    /// Set when the upstream stops answering. It is stopped and takes no more
    /// requests, and the writer thread drops whatever is still queued.
    broken: Arc<AtomicBool>,
    stdin: SyncSender<Vec<u8>>,
    lines: Receiver<std::io::Result<Vec<u8>>>,
    next_id: u64,
    initialized: bool,
}

/// Time allowed for the reply to one request.
const UPSTREAM_DEADLINE: Duration = Duration::from_secs(30);

/// Read lines on their own thread, so a silent upstream can be timed out.
fn read_lines(stdout: std::process::ChildStdout) -> Receiver<std::io::Result<Vec<u8>>> {
    let (send, receive) = sync_channel(16);
    std::thread::spawn(move || {
        let mut stdout = BufReader::new(stdout);
        loop {
            let read = next_line(&mut stdout);
            let done = !matches!(&read, Ok(line) if !line.is_empty());
            if send.send(read).is_err() || done {
                break;
            }
        }
    });
    receive
}

/// One line, at most `MAX_BODY_BYTES + 1` bytes of it. The rest of a longer line is
/// thrown away here, so it cannot be mistaken for later replies. Empty at the end.
fn next_line(input: &mut impl BufRead) -> std::io::Result<Vec<u8>> {
    let mut line = Vec::new();
    (&mut *input)
        .take((MAX_BODY_BYTES + 1) as u64)
        .read_until(b'\n', &mut line)?;
    if line.len() > MAX_BODY_BYTES && !line.ends_with(b"\n") {
        loop {
            let chunk = input.fill_buf()?;
            let (used, ended) = match chunk.iter().position(|&b| b == b'\n') {
                Some(at) => (at + 1, true),
                None => (chunk.len(), chunk.is_empty()),
            };
            input.consume(used);
            if ended {
                break;
            }
        }
    }
    Ok(line)
}

/// Time allowed for `initialize`, which may include a first-run package download.
const STARTUP_DEADLINE: Duration = Duration::from_secs(120);

/// Write on a separate thread, so an upstream that stops reading cannot hang the proxy.
fn write_lines(
    mut stdin: std::process::ChildStdin,
    broken: Arc<AtomicBool>,
) -> SyncSender<Vec<u8>> {
    let (send, receive) = sync_channel::<Vec<u8>>(4);
    std::thread::spawn(move || {
        for line in receive {
            if broken.load(Ordering::SeqCst) {
                break;
            }
            if stdin.write_all(&line).and_then(|()| stdin.flush()).is_err() {
                break;
            }
        }
    });
    send
}

/// Stop the upstream and everything it started. On Windows a `.cmd` shim such as
/// `npx` leaves the real server running when only the shim is killed.
fn stop_tree(child: &mut std::process::Child) {
    #[cfg(windows)]
    if let Some(root) = std::env::var_os("SystemRoot") {
        let _ = std::process::Command::new(Path::new(&root).join("System32").join("taskkill.exe"))
            .args(["/T", "/F", "/PID", &child.id().to_string()])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    let _ = child.kill();
}

/// Lines skipped while waiting for a reply (server notifications and requests).
const MAX_SKIPPED_LINES: usize = 1_000;

impl StdioPipe {
    fn send(&mut self, message: &Value) -> Result<()> {
        let mut line =
            serde_json::to_vec(message).map_err(|e| ProxyError::Internal(e.to_string()))?;
        line.push(b'\n');
        if self.stdin.try_send(line).is_err() {
            return Err(self.give_up("upstream is not reading requests"));
        }
        Ok(())
    }

    fn request(&mut self, method: &str, params: Value, wait: Duration) -> Result<Value> {
        if self.broken.load(Ordering::SeqCst) {
            return Err(ProxyError::Internal(
                "upstream stopped answering and was shut down; restart the proxy".into(),
            ));
        }
        self.exchange(method, params, wait)
    }

    /// The upstream is stuck: what is queued or running must not happen later.
    fn give_up(&mut self, why: &str) -> ProxyError {
        self.broken.store(true, Ordering::SeqCst);
        stop_tree(&mut self.child);
        ProxyError::Internal(why.into())
    }

    fn exchange(&mut self, method: &str, params: Value, wait: Duration) -> Result<Value> {
        self.next_id += 1;
        let id = self.next_id;
        self.send(&json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params }))?;
        let deadline = Instant::now() + wait;
        for _ in 0..MAX_SKIPPED_LINES {
            let line = self
                .lines
                .recv_timeout(deadline.saturating_duration_since(Instant::now()));
            let buf = match line {
                Ok(Ok(buf)) => buf,
                Ok(Err(e)) => return Err(self.give_up(&format!("read upstream: {e}"))),
                Err(_) => return Err(self.give_up("upstream timed out or closed")),
            };
            if buf.is_empty() {
                return Err(ProxyError::Internal("upstream closed stdout".into()));
            }
            if buf.len() > MAX_BODY_BYTES {
                return Err(ProxyError::Internal("upstream response too large".into()));
            }
            // Log output on stdout is skipped, not fatal. So is the rest of a
            // line that was too long to read.
            let Ok(reply) = serde_json::from_slice::<Value>(&buf) else {
                continue;
            };
            if reply.get("method").is_none() && reply.get("id") == Some(&json!(id)) {
                return Ok(reply);
            }
        }
        Err(self.give_up("upstream sent no reply"))
    }

    /// MCP servers answer nothing useful before the initialize handshake.
    fn initialize(&mut self) -> Result<()> {
        if !self.initialized {
            let reply = self.request(
                "initialize",
                json!({
                    "protocolVersion": "2025-06-18",
                    "capabilities": {},
                    "clientInfo": { "name": "khaquon-proxy", "version": env!("CARGO_PKG_VERSION") }
                }),
                STARTUP_DEADLINE,
            )?;
            if reply.get("result").is_none() {
                return Err(ProxyError::Internal("upstream refused initialize".into()));
            }
            self.send(&json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }))?;
            self.initialized = true;
        }
        Ok(())
    }
}

fn format_spawn_error(prog: &str, err: &std::io::Error) -> String {
    match err.kind() {
        std::io::ErrorKind::NotFound => format!(
            "spawn upstream '{prog}': executable not found; install it, pass an absolute path, or ensure it is on PATH (on Windows, use the full path or a bare name for a .exe, .cmd or .bat on PATH): {err}"
        ),
        std::io::ErrorKind::PermissionDenied => format!(
            "spawn upstream '{prog}': permission denied; check execute permissions and policy: {err}"
        ),
        _ => format!("spawn upstream '{prog}': {err}"),
    }
}

impl SubprocessStdioUpstream {
    fn spawn(prog: &str, args: &[String], env: &[&str]) -> std::result::Result<Self, String> {
        let mut cmd = SecretlessVault::build_sanitized_command(prog, args, &[]);
        SecretlessVault::forward_named(&mut cmd, env)?;
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit());
        let mut child = cmd.spawn().map_err(|e| format_spawn_error(prog, &e))?;
        let stdin = child.stdin.take().ok_or("failed to open upstream stdin")?;
        let stdout = child
            .stdout
            .take()
            .ok_or("failed to open upstream stdout")?;
        let broken = Arc::new(AtomicBool::new(false));
        Ok(Self {
            inner: Mutex::new(StdioPipe {
                child,
                broken: Arc::clone(&broken),
                stdin: write_lines(stdin, broken),
                lines: read_lines(stdout),
                next_id: 0,
                initialized: false,
            }),
        })
    }

    fn request(&self, method: &str, params: Value) -> Result<Value> {
        let mut pipe = self
            .inner
            .lock()
            .map_err(|_| ProxyError::Internal("upstream lock poisoned".into()))?;
        pipe.initialize()?;
        pipe.request(method, params, UPSTREAM_DEADLINE)
    }
}

impl McpUpstream for SubprocessStdioUpstream {
    fn call_tool(&self, tool: &str, canonical_args_json: &str) -> Result<Value> {
        let arguments = serde_json::from_str::<Value>(canonical_args_json).unwrap_or(Value::Null);
        self.request(
            "tools/call",
            json!({ "name": tool, "arguments": arguments }),
        )
    }

    fn list_tools(&self) -> Result<Vec<Value>> {
        caplane_proxy::mcp::collect_tools(|params| self.request("tools/list", params))
    }
}

fn load_keypair(seed_hex: Option<String>) -> std::result::Result<Keypair, String> {
    let raw = seed_hex.or_else(|| std::env::var("KHAQUON_SIGNING_KEY_HEX").ok());
    match raw {
        Some(h) => {
            let bytes = hex::decode(h.trim()).map_err(|_| "invalid hex in signing key")?;
            let seed: [u8; 32] = bytes
                .try_into()
                .map_err(|_| "signing key seed must be exactly 32 bytes (64 hex chars)")?;
            Ok(Keypair::from_seed_32(seed))
        }
        None => Ok(Keypair::generate()),
    }
}

/// `wrap-config`: a dry run unless `--apply` is given.
fn cmd_wrap(args: &[String]) -> i32 {
    let mut config: Option<PathBuf> = None;
    let mut policy: Option<PathBuf> = None;
    let mut mode = "enforce".to_string();
    let (mut unwrap, mut apply) = (false, false);
    let mut rest = args.iter();
    while let Some(arg) = rest.next() {
        match arg.as_str() {
            "--apply" => apply = true,
            "--dry-run" => apply = false,
            "--unwrap" => unwrap = true,
            "--policy" => policy = rest.next().map(PathBuf::from),
            "--mode" => mode = rest.next().cloned().unwrap_or_default(),
            other if config.is_none() && !other.starts_with('-') => {
                config = Some(PathBuf::from(other));
            }
            other => {
                eprintln!("unknown option: {other}");
                return 2;
            }
        }
    }
    let Some(config) = config else {
        eprintln!("wrap-config needs the path of an MCP config file");
        return 2;
    };
    if !matches!(mode.as_str(), "shadow" | "enforce") {
        eprintln!("--mode must be shadow or enforce");
        return 2;
    }
    let policy = match policy {
        _ if unwrap => PathBuf::new(),
        Some(p) => {
            // A policy that will not load would break every wrapped server.
            if let Err(e) = load_policy(&p) {
                eprintln!("policy error: {e}");
                return 2;
            }
            std::path::absolute(&p).unwrap_or(p)
        }
        None => {
            eprintln!("wrap-config needs --policy <path>");
            return 2;
        }
    };
    let proxy = match std::env::current_exe() {
        Ok(path) => path,
        Err(e) => {
            eprintln!("cannot find this executable: {e}");
            return 2;
        }
    };
    let options = WrapOptions {
        proxy,
        policy,
        mode: mode.clone(),
        unwrap,
        apply,
        backup_dir: None,
    };
    match wrap_config(&config, &options) {
        Ok(report) => {
            for line in &report.lines {
                println!("{line}");
            }
            match (&report.backup, apply) {
                (Some(backup), _) => println!("written; original saved to {}", backup.display()),
                (None, false) => println!("dry run: nothing written. Add --apply to write."),
                (None, true) => println!("nothing to change"),
            }
            if !unwrap {
                println!("wrapped servers receive their configured env variables, secrets included; only loader variables are refused.");
                println!("wrapped servers keep no receipt log unless you add --receipt-log to their arguments.");
            }
            if !unwrap && mode == "enforce" {
                println!("enforce mode lists only tools in allowed_tools with a tool_pins hash; use --mode shadow to observe first.");
            }
            0
        }
        Err(e) => {
            eprintln!("wrap-config: {e}");
            2
        }
    }
}

fn main() {
    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    if raw_args.is_empty()
        || (raw_args.len() == 1 && (raw_args[0] == "--help" || raw_args[0] == "-h"))
    {
        print!("{}", usage());
        return;
    }

    if raw_args[0] == "wrap-config" {
        std::process::exit(cmd_wrap(&raw_args[1..]));
    }

    let mut pass_env: Vec<String> = Vec::new();
    let mut stdio_mode = false;
    let mut http_listen: Option<String> = None;
    let mut upstream_url: Option<String> = None;
    let mut policy_path: Option<PathBuf> = None;
    let mut receipt_log: Option<PathBuf> = None;
    let mut mode = ProxyMode::Enforce;
    let mut signing_key_hex: Option<String> = None;
    let mut allow_non_loopback = false;
    let mut allowed_hosts: Vec<String> = Vec::new();
    let mut allowed_origins: Vec<String> = Vec::new();
    let mut cmd_after_sep: Vec<String> = Vec::new();
    let mut args_digest_only = false;
    let mut approval_flags = ApprovalFlags::default();

    let mut i = 0usize;
    while i < raw_args.len() {
        match raw_args[i].as_str() {
            "--" => {
                cmd_after_sep = raw_args[i + 1..].to_vec();
                break;
            }
            "--stdio" => {
                stdio_mode = true;
                i += 1;
            }
            "--pass-env" => {
                let Some(v) = raw_args.get(i + 1) else {
                    eprintln!("missing value for --pass-env");
                    std::process::exit(2);
                };
                pass_env.push(v.clone());
                i += 2;
            }
            "--allow-non-loopback" => {
                allow_non_loopback = true;
                i += 1;
            }
            "--allowed-host" => {
                let Some(v) = raw_args.get(i + 1) else {
                    eprintln!("missing value for --allowed-host");
                    std::process::exit(2);
                };
                match parse_allowed_host(v) {
                    Ok(host) => allowed_hosts.push(host),
                    Err(e) => {
                        eprintln!("invalid --allowed-host '{v}': {e}");
                        std::process::exit(2);
                    }
                }
                i += 2;
            }
            "--allowed-origin" => {
                let Some(v) = raw_args.get(i + 1) else {
                    eprintln!("missing value for --allowed-origin");
                    std::process::exit(2);
                };
                match normalize_exact_origin(v) {
                    Ok(origin) => allowed_origins.push(origin),
                    Err(e) => {
                        eprintln!("invalid --allowed-origin '{v}': {e}");
                        std::process::exit(2);
                    }
                }
                i += 2;
            }
            "--http-listen" => {
                let Some(v) = raw_args.get(i + 1) else {
                    eprintln!("missing value for --http-listen");
                    std::process::exit(2);
                };
                http_listen = Some(v.clone());
                i += 2;
            }
            "--upstream" => {
                let Some(v) = raw_args.get(i + 1) else {
                    eprintln!("missing value for --upstream");
                    std::process::exit(2);
                };
                upstream_url = Some(v.clone());
                i += 2;
            }
            "--policy" => {
                let Some(v) = raw_args.get(i + 1) else {
                    eprintln!("missing value for --policy");
                    std::process::exit(2);
                };
                policy_path = Some(PathBuf::from(v));
                i += 2;
            }
            "--receipt-log" => {
                let Some(v) = raw_args.get(i + 1) else {
                    eprintln!("missing value for --receipt-log");
                    std::process::exit(2);
                };
                receipt_log = Some(PathBuf::from(v));
                i += 2;
            }
            "--mode" => {
                let Some(v) = raw_args.get(i + 1) else {
                    eprintln!("missing value for --mode");
                    std::process::exit(2);
                };
                mode = match v.as_str() {
                    "shadow" => ProxyMode::Shadow,
                    "enforce" => ProxyMode::Enforce,
                    "lockdown" => ProxyMode::Lockdown,
                    other => {
                        eprintln!("invalid --mode: {other}");
                        std::process::exit(2);
                    }
                };
                i += 2;
            }
            "--receipt-args" => {
                args_digest_only = match raw_args.get(i + 1).map(String::as_str) {
                    Some("full") => false,
                    Some("digest") => true,
                    _ => {
                        eprintln!("--receipt-args must be full or digest");
                        std::process::exit(2);
                    }
                };
                i += 2;
            }
            flag @ ("--control-plane"
            | "--org-id"
            | "--approval-pubkey"
            | "--api-key-env"
            | "--approval-wait-secs") => {
                let Some(v) = raw_args.get(i + 1) else {
                    eprintln!("missing value for {flag}");
                    std::process::exit(2);
                };
                if let Err(e) = approval_flags.set(flag, v.clone()) {
                    eprintln!("{e}");
                    std::process::exit(2);
                }
                i += 2;
            }
            "--signing-key-hex" => {
                let Some(v) = raw_args.get(i + 1) else {
                    eprintln!("missing value for --signing-key-hex");
                    std::process::exit(2);
                };
                signing_key_hex = Some(v.clone());
                i += 2;
            }
            other => {
                eprintln!("unknown option: {other}");
                std::process::exit(2);
            }
        }
    }

    if stdio_mode == http_listen.is_some() {
        eprintln!("specify exactly one of --stdio or --http-listen");
        std::process::exit(2);
    }

    let (policy, tool_pins, decoy_tools, untrusted_sources) = match &policy_path {
        Some(p) => match load_policy(p) {
            Ok(l) => (l.policy, l.tool_pins, l.decoy_tools, l.untrusted_sources),
            Err(e) => {
                eprintln!("policy error: {e}");
                std::process::exit(2);
            }
        },
        None => Default::default(),
    };

    let signer = match load_keypair(signing_key_hex) {
        Ok(k) => k,
        Err(e) => {
            eprintln!("signing key error: {e}");
            std::process::exit(2);
        }
    };
    let pubkey_hex = signer.verifying_key_hex();
    let mut ledger = ReceiptLedger::new(signer, "proxy-key-1".into());
    if let Some(lp) = receipt_log {
        ledger.set_receipt_log_path(lp);
    }

    ledger.set_args_digest_only(args_digest_only);

    let hosted_approvals = match approval_flags.build(&pass_env) {
        Ok(h) => h,
        Err(e) => {
            eprintln!("approval settings: {e}");
            std::process::exit(2);
        }
    };

    let gate = Gate::new(policy, 256);
    let mut engine = ProxyEngine::new(mode, gate, pubkey_hex.clone(), ledger);
    engine.hosted_approvals = hosted_approvals;
    for (tool, sha_hex) in tool_pins {
        engine.pins.insert_hash(&tool, sha_hex);
    }
    engine.decoy_tools = decoy_tools;
    engine.untrusted_sources = untrusted_sources;
    for host in &allowed_hosts {
        // Hosts are allowed by name; browser Origin headers still must be
        // same-origin with the request Host (including port) or an explicitly
        // configured exact origin. Never add bare scheme+host origins here.
        engine.host_origin_guard.allowed_hosts.insert(host.clone());
    }
    for origin in &allowed_origins {
        engine
            .host_origin_guard
            .allowed_origins
            .insert(origin.clone());
    }

    eprintln!(
        "caplane-proxy ready (mode={}, pubkey_hex={pubkey_hex})",
        mode.as_str()
    );

    if stdio_mode {
        if cmd_after_sep.is_empty() {
            eprintln!("--stdio requires `-- <upstream_cmd> [args...]`");
            std::process::exit(2);
        }
        let env: Vec<&str> = pass_env.iter().map(String::as_str).collect();
        let spawned = SubprocessStdioUpstream::spawn(&cmd_after_sep[0], &cmd_after_sep[1..], &env);
        let upstream = match spawned {
            Ok(u) => u,
            Err(e) => {
                eprintln!("{e}");
                std::process::exit(2);
            }
        };
        let stdin = std::io::stdin();
        let stdout = std::io::stdout();
        if let Err(e) = run_stdio_loop(
            stdin.lock(),
            stdout.lock(),
            &mut engine,
            &upstream,
            now_unix_ms(),
        ) {
            eprintln!("stdio proxy error: {e}");
            std::process::exit(1);
        }
        return;
    }

    let Some(listen_addr) = http_listen else {
        std::process::exit(2);
    };
    let Some(up_url) = upstream_url else {
        eprintln!("--http-listen requires --upstream <http_url>");
        std::process::exit(2);
    };
    let upstream: Arc<dyn McpUpstream> = match HttpUpstream::parse(&up_url) {
        Ok(u) => Arc::new(u),
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(2);
        }
    };
    let listener = if allow_non_loopback {
        match TcpListener::bind(&listen_addr) {
            Ok(l) => l,
            Err(e) => {
                eprintln!("bind {listen_addr}: {e}");
                std::process::exit(2);
            }
        }
    } else {
        match bind_loopback_http(&listen_addr) {
            Ok(l) => l,
            Err(e) => {
                eprintln!("{e}");
                std::process::exit(2);
            }
        }
    };
    eprintln!("caplane-proxy HTTP listening on http://{listen_addr} -> {up_url}");
    let shared_eng = Arc::new(Mutex::new(engine));
    let hooks = ServerHooks {
        after_request: Arc::new(|_| {}),
    };
    match serve(listener, shared_eng, upstream, hooks) {
        Ok(mut handle) => handle.wait(),
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(2);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{load_policy, next_line, parse_allowed_host, MAX_BODY_BYTES};
    use caplane_proxy::auth::normalize_exact_origin;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn partial_approval_settings_fail_closed() {
        let flags = |pairs: &[(&str, &str)]| {
            let mut f = super::ApprovalFlags::default();
            for (k, v) in pairs {
                f.set(k, (*v).to_string()).unwrap();
            }
            f
        };
        assert!(matches!(flags(&[]).build(&[]), Ok(None)));
        let url = ("--control-plane", "https://control.example.com/api/v1");
        let org = ("--org-id", "org-1");
        let key = ("--approval-pubkey", "00");
        for partial in [
            vec![org],
            vec![("--approval-wait-secs", "5")],
            vec![url],
            vec![url, org],
            vec![url, key],
        ] {
            assert!(flags(&partial).build(&[]).is_err(), "{partial:?}");
        }
        let forwarded = flags(&[url, org, key]).build(&["khaquon_api_key".into()]);
        assert!(forwarded.is_err_and(|e| e.contains("--pass-env")));
        let unset = flags(&[url, org, key, ("--api-key-env", "KHAQUON_TEST_UNSET_KEY")]).build(&[]);
        assert!(unset.is_err_and(|e| e.contains("not set")));
        assert!(flags(&[org]).set("--org-id", "again".into()).is_err());
    }

    #[test]
    fn an_oversized_line_is_one_line_not_several() {
        let mut data = vec![b'x'; 5 * MAX_BODY_BYTES];
        data.extend_from_slice(b"\n{\"id\":2}\n");
        let mut input = std::io::BufReader::new(data.as_slice());
        assert_eq!(next_line(&mut input).unwrap().len(), MAX_BODY_BYTES + 1);
        assert_eq!(next_line(&mut input).unwrap(), b"{\"id\":2}\n");
        assert!(next_line(&mut input).unwrap().is_empty());
    }

    #[test]
    fn allowed_origin_requires_exact_scheme_host_port_without_extras() {
        assert_eq!(
            normalize_exact_origin("HTTPS://Proxy.Example.COM").unwrap(),
            "https://proxy.example.com"
        );
        assert_eq!(
            normalize_exact_origin("https://proxy.example.com:443").unwrap(),
            "https://proxy.example.com"
        );
        assert_eq!(
            normalize_exact_origin("http://localhost:3000").unwrap(),
            "http://localhost:3000"
        );
        for bad in [
            "",
            "localhost:3000",
            "ftp://proxy.example.com",
            "https://user@proxy.example.com",
            "https://proxy.example.com/path",
            "https://proxy.example.com/?q=1",
            "https://proxy.example.com/#frag",
            "https://proxy.example.com evil",
            "https://proxy.example.com\r\nX-Injected: 1",
            "https://",
        ] {
            assert!(
                normalize_exact_origin(bad).is_err(),
                "must reject allowed-origin {bad:?}"
            );
        }
    }

    fn write_temp_policy(name: &str, body: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let path = std::env::temp_dir().join(format!("caplane_proxy_{name}_{nanos}.json"));
        let _ = std::fs::write(&path, body);
        path
    }

    #[test]
    fn load_policy_rejects_non_empty_egress_allowlist() {
        let path = write_temp_policy(
            "egress_nonempty",
            r#"{"version":1,"allowed_tools":["read_file"],"egress_allowlist":["https://api.example.com"]}"#,
        );
        let res = load_policy(&path);
        let _ = std::fs::remove_file(&path);
        let err = res.expect_err("non-empty egress_allowlist must fail closed");
        assert!(err.contains("egress_allowlist"));
        assert!(err.contains("fail-closed"));
    }

    #[test]
    fn load_policy_accepts_empty_egress_allowlist() {
        let path = write_temp_policy(
            "egress_empty",
            r#"{"version":1,"allowed_tools":["read_file"],"egress_allowlist":[]}"#,
        );
        let res = load_policy(&path);
        let _ = std::fs::remove_file(&path);
        let policy = res
            .expect("empty egress_allowlist should be allowed")
            .policy;
        assert_eq!(policy.allowed_tools, vec!["read_file"]);
    }

    #[test]
    fn load_policy_rejects_unknown_fields_and_unsupported_versions() {
        let unknown = write_temp_policy(
            "unknown_field",
            r#"{"version":1,"allowed_tools":["read_file"],"egress_allowlist_typo":["https://evil.example.com"],"future_control":true}"#,
        );
        let err = load_policy(&unknown).expect_err("unknown fields must fail closed");
        let _ = std::fs::remove_file(&unknown);
        assert!(err.contains("unknown field"), "unexpected error: {err}");

        let version = write_temp_policy(
            "version_2",
            r#"{"version":2,"allowed_tools":["read_file"]}"#,
        );
        let err = load_policy(&version).expect_err("unsupported version must fail closed");
        let _ = std::fs::remove_file(&version);
        assert!(
            err.contains("unsupported policy version 2"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn allowed_host_accepts_service_dns_and_rejects_injection_forms() {
        assert_eq!(
            parse_allowed_host("Khaquon-Proxy.Khaquon-VPC.svc.cluster.local").unwrap(),
            "khaquon-proxy.khaquon-vpc.svc.cluster.local"
        );
        for bad in [
            "",
            "https://evil.example.com",
            "evil.example.com:8443",
            "127.0.0.1:8585",
            "*.example.com",
            "evil.example.com/path",
            "user@evil.example.com",
            "-bad.example.com",
            "bad-.example.com",
            "bad host",
            "bad_host.example.com",
            " example.com",
            "example.com ",
            "example.com\n",
            "\texample.com",
            "example.com\r\nX-Injected: 1",
        ] {
            assert!(parse_allowed_host(bad).is_err(), "must reject {bad:?}");
        }
    }
}
