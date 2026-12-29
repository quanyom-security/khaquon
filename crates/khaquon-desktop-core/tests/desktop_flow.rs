#![forbid(unsafe_code)]
//! Real sockets: a fake MCP upstream behind the desktop proxy controller.

use caplane_proxy::policy_file::parse_policy_str;
use caplane_proxy::proxy::ProxyMode;
use caplane_receipts::Keypair;
use khaquon_desktop_core::proxy::{ProxyController, StartConfig};
use khaquon_desktop_core::{audit, evidence, receipts, redteam};
use serde_json::json;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

const SCHEMA: &str = r#"{"type":"object"}"#;

/// Answers every request with `{"ok":true}` after `delay`.
fn upstream(delay: Duration) -> (String, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/mcp", listener.local_addr().unwrap());
    let calls = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&calls);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let mut request = [0u8; 8192];
            let n = stream.read(&mut request).unwrap_or(0);
            // Count tool executions; the proxy also asks for the tool list.
            if !String::from_utf8_lossy(&request[..n]).contains("tools/list") {
                counter.fetch_add(1, Ordering::SeqCst);
            }
            std::thread::sleep(delay);
            let body = r#"{"ok":true}"#;
            let _ = write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
        }
    });
    (url, calls)
}

fn config(upstream_url: &str, log: PathBuf, seed: u8, mode: ProxyMode) -> StartConfig {
    let pin = caplane_receipts::sha256_hex(SCHEMA.as_bytes());
    let policy = json!({
        "allowed_tools": ["fs.read"],
        "tool_effects": { "fs.read": "read_trusted" },
        "tool_pins": { "fs.read": pin, "shell.exec": pin },
    });
    StartConfig {
        port: 0,
        upstream_url: upstream_url.into(),
        mode,
        policy: Some(parse_policy_str(&policy.to_string()).unwrap()),
        signer: Keypair::from_seed_32([seed; 32]),
        receipt_log: log,
    }
}

fn call(listen: &str, tool: &str) -> String {
    let addr = listen
        .trim_start_matches("http://")
        .trim_end_matches("/mcp");
    let body = json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": { "agent_id": "agent-a", "session_id": "s1", "tool": tool,
                    "schema_json": SCHEMA, "args_json": "{}" } })
    .to_string();
    let mut s = TcpStream::connect(addr).unwrap();
    write!(
        s,
        "POST /mcp HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .unwrap();
    let mut out = String::new();
    let _ = s.read_to_string(&mut out);
    out
}

fn wait_for(what: &str, done: impl Fn() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !done() {
        assert!(Instant::now() < deadline, "timed out: {what}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn pubkey(seed: u8) -> String {
    Keypair::from_seed_32([seed; 32]).verifying_key_hex()
}

fn flip_byte(path: &Path, needle: &str) {
    let mut bytes = std::fs::read(path).unwrap();
    let text = String::from_utf8(bytes.clone()).unwrap();
    let at = text.find(needle).unwrap();
    bytes[at] ^= 1;
    std::fs::write(path, bytes).unwrap();
}

#[test]
fn allow_deny_receipts_and_tamper_detection() {
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("receipts").join("run.jsonl");
    let (url, calls) = upstream(Duration::ZERO);
    let ctl = ProxyController::default();
    let status = ctl
        .start(config(&url, log.clone(), 5, ProxyMode::Enforce))
        .unwrap();
    let listen = status.listen.unwrap();

    assert!(call(&listen, "fs.read").contains("ok"));
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    call(&listen, "shell.exec");
    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "denied call reached upstream"
    );
    ctl.stop().unwrap();

    let events = ctl.events();
    assert_eq!(events[0].decision, "deny");
    assert!(events.iter().any(|e| e.decision == "allow"), "{events:?}");
    assert!(ctl.status().audited_calls >= 2);

    let ok = receipts::verify_file(&log, &pubkey(5)).unwrap();
    assert_eq!(ok.rc, 0, "{}", ok.message);
    assert!(ok.sessions.iter().all(|s| s.tail_checked));
    assert_eq!(receipts::verify_file(&log, &pubkey(6)).unwrap().rc, 2);
    assert!(receipts::verify_file(&log, "nope").is_err());

    // Dropping the last receipt is caught by the checkpoint.
    let original = std::fs::read_to_string(&log).unwrap();
    let mut lines: Vec<_> = original.lines().collect();
    lines.pop();
    std::fs::write(&log, lines.join("\n")).unwrap();
    assert_eq!(receipts::verify_file(&log, &pubkey(5)).unwrap().rc, 2);

    std::fs::write(&log, &original).unwrap();
    flip_byte(&log, "fs.read");
    assert_eq!(receipts::verify_file(&log, &pubkey(5)).unwrap().rc, 2);
}

#[test]
fn emergency_stop_is_immediate_even_during_a_slow_call() {
    let dir = tempfile::tempdir().unwrap();
    let (url, calls) = upstream(Duration::from_millis(1200));
    let ctl = Arc::new(ProxyController::default());
    // Shadow mode forwards even policy denials, so only the stop can block.
    let status = ctl
        .start(config(
            &url,
            dir.path().join("a.jsonl"),
            5,
            ProxyMode::Shadow,
        ))
        .unwrap();
    let listen = status.listen.unwrap();

    let slow = {
        let listen = listen.clone();
        std::thread::spawn(move || call(&listen, "fs.read"))
    };
    wait_for("slow call to reach upstream", || {
        calls.load(Ordering::SeqCst) == 1
    });
    let queued = {
        let listen = listen.clone();
        std::thread::spawn(move || call(&listen, "fs.read"))
    };
    let begun = Instant::now();
    assert!(ctl.kill().killed);
    assert!(begun.elapsed() < Duration::from_millis(500));
    slow.join().unwrap();
    queued.join().unwrap();
    call(&listen, "fs.read");
    assert_eq!(calls.load(Ordering::SeqCst), 1, "a call passed the stop");

    // A restart does not clear the stop; an explicit reset does.
    ctl.stop().unwrap();
    let again = |name: &str| config(&url, dir.path().join(name), 5, ProxyMode::Shadow);
    assert!(ctl.start(again("b.jsonl")).is_err());
    ctl.reset_kill();
    let listen = ctl.start(again("c.jsonl")).unwrap().listen.unwrap();
    call(&listen, "fs.read");
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    ctl.stop().unwrap();
}

#[test]
fn refuses_non_loopback_upstreams_and_double_start() {
    let dir = tempfile::tempdir().unwrap();
    let ctl = ProxyController::default();
    for bad in [
        "http://10.0.0.1:80",
        "http://localhost:9",
        "https://127.0.0.1:9",
    ] {
        let cfg = config(bad, dir.path().join("x.jsonl"), 5, ProxyMode::Enforce);
        assert!(ctl.start(cfg).is_err(), "{bad}");
    }
    let (url, _) = upstream(Duration::ZERO);
    let cfg = |n: &str| config(&url, dir.path().join(n), 5, ProxyMode::Enforce);
    ctl.start(cfg("a.jsonl")).unwrap();
    assert!(ctl.start(cfg("b.jsonl")).is_err());
    ctl.stop().unwrap();
    assert!(!ctl.status().running);
}

#[test]
fn evidence_pack_is_complete_and_checksummed() {
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("target");
    std::fs::create_dir(&target).unwrap();
    std::fs::write(target.join("a.py"), "import hashlib\nhashlib.md5(b'x')\n").unwrap();
    let report = audit::scan(&target, false).unwrap();
    let suite = redteam::run().unwrap();
    let out = evidence::export(dir.path(), &target, &report, &suite, None, 1).unwrap();
    let sums = std::fs::read_to_string(out.join("SHA256SUMS")).unwrap();
    assert!(!sums.contains('\r'));
    // SARIF, CBOM, red-team, PQC status, summary and the two dossier files.
    assert_eq!(sums.lines().count(), 7);
    assert!(sums.contains("dossier.html") && sums.contains("dossier.json"));
    for line in sums.lines() {
        let (sha, name) = line.split_once("  ").unwrap();
        let bytes = std::fs::read(out.join(name)).unwrap();
        assert_eq!(caplane_receipts::sha256_hex(&bytes), sha, "{name}");
    }
    let summary = std::fs::read_to_string(out.join("SUMMARY.md")).unwrap();
    assert!(summary.contains("16/16") && summary.contains("not a\n"));
}
