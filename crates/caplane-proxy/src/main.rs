#![forbid(unsafe_code)]

use caplane_core::{Gate, Policy, ToolEffect};
use caplane_proxy::adapters::{ProxyError, Result};
use caplane_proxy::auth::normalize_exact_origin;
use caplane_proxy::proxy::{
    bind_loopback_http, handle_http_connection, run_stdio_loop, McpUpstream, ProxyEngine,
    ProxyMode, MAX_BODY_BYTES,
};
use caplane_proxy::telemetry::ReceiptLedger;
use caplane_proxy::vault::SecretlessVault;
use caplane_receipts::Keypair;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

fn usage() -> &'static str {
    "Khaquon Standalone MCP Security Proxy (`caplane-proxy`)\n\
\n\
Usage:\n\
  caplane-proxy --stdio [--policy <path>] [--receipt-log <path>] [--mode shadow|enforce|lockdown] -- <upstream_cmd> [args...]\n\
  caplane-proxy --http-listen 127.0.0.1:<port> --upstream <http_url> [--policy <path>] [--receipt-log <path>] [--mode shadow|enforce|lockdown] [--allow-non-loopback] [--allowed-host <hostname>]... [--allowed-origin <scheme://host[:port]>]...\n\
\n\
Options:\n\
  --policy <path>        JSON policy file (version=1, allowed_tools, tool_effects, tool_pins, denied_arg_strings)\n\
  --receipt-log <path>   Append-only Ed25519 hash-chained ReceiptV2 JSONL file\n\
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

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyFile {
    #[serde(default = "default_version")]
    version: u32,
    #[serde(default)]
    allowed_tools: Vec<String>,
    #[serde(default)]
    denied_arg_strings: Vec<String>,
    #[serde(default = "default_true")]
    deny_path_traversal_and_absolute: bool,
    #[serde(default)]
    tool_effects: BTreeMap<String, String>,
    #[serde(default = "default_true")]
    taint_unknown_sources: bool,
    #[serde(default)]
    roots: BTreeMap<String, String>,
    #[serde(default)]
    tool_pins: BTreeMap<String, String>,
    #[serde(default)]
    egress_allowlist: Vec<String>,
}

fn default_version() -> u32 {
    1
}

fn default_true() -> bool {
    true
}

fn parse_tool_effect(s: &str) -> std::result::Result<ToolEffect, String> {
    match s.to_ascii_lowercase().as_str() {
        "readtrusted" | "read_trusted" => Ok(ToolEffect::ReadTrusted),
        "readuntrusted" | "read_untrusted" => Ok(ToolEffect::ReadUntrusted),
        "mutating" => Ok(ToolEffect::Mutating),
        "bulkread" | "bulk_read" => Ok(ToolEffect::BulkRead),
        "egress" => Ok(ToolEffect::Egress),
        other => Err(format!("unknown tool_effect: {other}")),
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

fn load_policy(path: &PathBuf) -> std::result::Result<(Policy, BTreeMap<String, String>), String> {
    let raw = std::fs::read_to_string(path).map_err(|e| format!("read policy: {e}"))?;
    if raw.len() > MAX_BODY_BYTES {
        return Err("policy file exceeds 1 MiB".into());
    }
    let pf: PolicyFile = serde_json::from_str(&raw).map_err(|e| format!("parse policy: {e}"))?;
    if pf.version != 1 {
        return Err(format!(
            "unsupported policy version {} (expected 1)",
            pf.version
        ));
    }
    let mut effects = BTreeMap::new();
    for (tool, eff) in pf.tool_effects {
        effects.insert(tool, parse_tool_effect(&eff)?);
    }
    let policy = Policy {
        version: pf.version,
        allowed_tools: pf.allowed_tools,
        denied_arg_strings: pf.denied_arg_strings,
        deny_path_traversal_and_absolute: pf.deny_path_traversal_and_absolute,
        tool_arg_schemas: BTreeMap::new(),
        tool_effects: effects,
        taint_unknown_sources: pf.taint_unknown_sources,
        roots: pf.roots,
    };
    if !pf.egress_allowlist.is_empty() {
        return Err(
            "policy field 'egress_allowlist' is not yet enforced by standalone caplane-proxy; refusing to start fail-closed (remove it or enforce egress in your network/proxy policy)"
                .into(),
        );
    }
    Ok((policy, pf.tool_pins))
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Subprocess stdio upstream spawned with `SecretlessVault::build_sanitized_command`.
struct SubprocessStdioUpstream {
    inner: Mutex<(
        std::process::ChildStdin,
        BufReader<std::process::ChildStdout>,
    )>,
}

fn format_spawn_error(prog: &str, err: &std::io::Error) -> String {
    match err.kind() {
        std::io::ErrorKind::NotFound => format!(
            "spawn upstream '{prog}': executable not found; install it, pass an absolute path, or ensure it is on PATH (on Windows use the full path or a .exe/.cmd wrapper): {err}"
        ),
        std::io::ErrorKind::PermissionDenied => format!(
            "spawn upstream '{prog}': permission denied; check execute permissions and policy: {err}"
        ),
        _ => format!("spawn upstream '{prog}': {err}"),
    }
}

impl SubprocessStdioUpstream {
    fn spawn(prog: &str, args: &[String]) -> std::result::Result<Self, String> {
        let mut cmd = SecretlessVault::build_sanitized_command(prog, args, &[]);
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit());
        let mut child = cmd.spawn().map_err(|e| format_spawn_error(prog, &e))?;
        let stdin = child.stdin.take().ok_or("failed to open upstream stdin")?;
        let stdout = child
            .stdout
            .take()
            .ok_or("failed to open upstream stdout")?;
        Ok(Self {
            inner: Mutex::new((stdin, BufReader::new(stdout))),
        })
    }
}

impl McpUpstream for SubprocessStdioUpstream {
    fn call_tool(&self, tool: &str, canonical_args_json: &str) -> Result<Value> {
        let req = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": { "name": tool, "arguments": serde_json::from_str::<Value>(canonical_args_json).unwrap_or(Value::Null) }
        });
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| ProxyError::Internal("upstream lock poisoned".into()))?;
        let line = serde_json::to_string(&req).map_err(|e| ProxyError::Internal(e.to_string()))?;
        guard
            .0
            .write_all(line.as_bytes())
            .and_then(|_| guard.0.write_all(b"\n"))
            .and_then(|_| guard.0.flush())
            .map_err(|e| ProxyError::Internal(format!("write upstream: {e}")))?;

        let mut buf = Vec::new();
        let n = (&mut guard.1)
            .take((MAX_BODY_BYTES + 1) as u64)
            .read_until(b'\n', &mut buf)
            .map_err(|e| ProxyError::Internal(format!("read upstream: {e}")))?;
        if n == 0 {
            return Err(ProxyError::Internal("upstream closed stdout".into()));
        }
        if buf.len() > MAX_BODY_BYTES {
            return Err(ProxyError::Internal("upstream response too large".into()));
        }
        let s = std::str::from_utf8(&buf)
            .map_err(|_| ProxyError::Internal("invalid utf-8 from upstream".into()))?;
        serde_json::from_str(s.trim())
            .map_err(|e| ProxyError::Internal(format!("invalid upstream json: {e}")))
    }
}

/// Bounded HTTP/1.1 upstream forwarding client (`http://host:port/path`).
struct HttpUpstream {
    host_header: String,
    connect_addr: String,
    path: String,
}

impl HttpUpstream {
    fn parse(raw_url: &str) -> std::result::Result<Self, String> {
        let u = url::Url::parse(raw_url).map_err(|e| format!("invalid upstream url: {e}"))?;
        if u.scheme() != "http" {
            return Err(
                "only http:// upstream URLs are supported directly (terminate TLS via sidecar)"
                    .into(),
            );
        }
        let host = u.host_str().ok_or("upstream url missing host")?;
        let port = u.port().unwrap_or(80);
        let connect_addr = if host.contains(':') {
            format!("[{host}]:{port}")
        } else {
            format!("{host}:{port}")
        };
        let host_header = if u.port().is_some() {
            format!("{host}:{port}")
        } else {
            host.to_string()
        };
        let path = if u.path().is_empty() {
            "/".to_string()
        } else {
            u.path().to_string()
        };
        Ok(Self {
            host_header,
            connect_addr,
            path,
        })
    }
}

impl McpUpstream for HttpUpstream {
    fn call_tool(&self, tool: &str, canonical_args_json: &str) -> Result<Value> {
        let args_val: Value = serde_json::from_str(canonical_args_json).unwrap_or(Value::Null);
        let body = serde_json::to_string(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": { "name": tool, "arguments": args_val }
        }))
        .map_err(|e| ProxyError::Internal(e.to_string()))?;

        let mut stream = TcpStream::connect(&self.connect_addr)
            .map_err(|e| ProxyError::Internal(format!("connect upstream: {e}")))?;
        let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
        let req = format!(
            "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            self.path,
            self.host_header,
            body.len(),
            body
        );
        stream
            .write_all(req.as_bytes())
            .and_then(|_| stream.flush())
            .map_err(|e| ProxyError::Internal(format!("send upstream: {e}")))?;

        let mut resp = Vec::new();
        stream
            .take((MAX_BODY_BYTES + 16_384) as u64)
            .read_to_end(&mut resp)
            .map_err(|e| ProxyError::Internal(format!("read upstream: {e}")))?;
        let text = std::str::from_utf8(&resp)
            .map_err(|_| ProxyError::Internal("invalid utf-8 from upstream".into()))?;
        let Some((_hdrs, resp_body)) = text.split_once("\r\n\r\n") else {
            return Err(ProxyError::Internal(
                "malformed upstream http response".into(),
            ));
        };
        serde_json::from_str(resp_body.trim())
            .map_err(|e| ProxyError::Internal(format!("upstream json error: {e}")))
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

fn main() {
    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    if raw_args.is_empty()
        || (raw_args.len() == 1 && (raw_args[0] == "--help" || raw_args[0] == "-h"))
    {
        print!("{}", usage());
        return;
    }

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

    let (policy, tool_pins) = match &policy_path {
        Some(p) => match load_policy(p) {
            Ok(res) => res,
            Err(e) => {
                eprintln!("policy error: {e}");
                std::process::exit(2);
            }
        },
        None => (Policy::default(), BTreeMap::new()),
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

    let gate = Gate::new(policy, 256);
    let mut engine = ProxyEngine::new(mode, gate, pubkey_hex.clone(), ledger);
    for (tool, sha_hex) in tool_pins {
        engine.pins.insert_hash(&tool, sha_hex);
    }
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
        let upstream = match SubprocessStdioUpstream::spawn(&cmd_after_sep[0], &cmd_after_sep[1..])
        {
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
    let active = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    const MAX_CONNS: usize = 32;
    for stream in listener.incoming().flatten() {
        let cur = active.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if cur >= MAX_CONNS {
            active.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
            drop(stream);
            continue;
        }
        let e = Arc::clone(&shared_eng);
        let u = Arc::clone(&upstream);
        let a = Arc::clone(&active);
        std::thread::spawn(move || {
            handle_http_connection(stream, &e, &u);
            a.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
        });
    }
}

#[cfg(test)]
mod tests {
    use super::{load_policy, parse_allowed_host};
    use caplane_proxy::auth::normalize_exact_origin;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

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
        let (policy, _) = res.expect("empty egress_allowlist should be allowed");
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
