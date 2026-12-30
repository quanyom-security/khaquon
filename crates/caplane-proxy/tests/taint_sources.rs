#![forbid(unsafe_code)]
//! The `untrusted_sources` policy setting: a forwarded read of a declared source
//! taints that session, through either `tools/call` shape.

use caplane_core::Gate;
use caplane_proxy::adapters::{ProxyError, Result};
use caplane_proxy::controls::ToolPinStore;
use caplane_proxy::policy_file::parse_policy_str;
use caplane_proxy::proxy::{McpUpstream, ProxyEngine, ProxyMode};
use caplane_proxy::telemetry::ReceiptLedger;
use caplane_receipts::Keypair;
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Source read, mutating, egress and harmless local read.
const TOOLS: [&str; 4] = ["page.open", "row.delete", "mail.out", "fs.read"];

fn definition(name: &str) -> Value {
    json!({ "name": name, "inputSchema": { "type": "object" } })
}

fn policy(extra: Value) -> Value {
    let pins: serde_json::Map<String, Value> = TOOLS
        .iter()
        .map(|t| {
            let sha = ToolPinStore::sha256_schema(&definition(t).to_string());
            (t.to_string(), Value::String(sha))
        })
        .collect();
    let mut policy = json!({
        "version": 1,
        "allowed_tools": TOOLS,
        "tool_effects": {
            "page.open": "read_untrusted",
            "row.delete": "mutating",
            "mail.out": "egress",
            "fs.read": "read_trusted"
        },
        "tool_pins": pins,
    });
    for (key, value) in extra.as_object().unwrap() {
        policy[key] = value.clone();
    }
    policy
}

fn declared() -> Value {
    json!({ "untrusted_sources": { "page.open": "web" } })
}

#[derive(Default)]
struct Upstream {
    called: Mutex<Vec<String>>,
    fail: bool,
}

impl Upstream {
    fn called(&self) -> Vec<String> {
        self.called.lock().unwrap().clone()
    }
}

impl McpUpstream for Upstream {
    fn call_tool(&self, tool: &str, _args: &str) -> Result<Value> {
        self.called.lock().unwrap().push(tool.to_string());
        if self.fail {
            return Err(ProxyError::Internal("upstream broke".into()));
        }
        Ok(json!({ "result": { "content": [{ "type": "text", "text": tool }] } }))
    }

    fn list_tools(&self) -> Result<Vec<Value>> {
        Ok(TOOLS.iter().map(|t| definition(t)).collect())
    }
}

fn engine(mode: ProxyMode, extra: Value) -> ProxyEngine {
    let loaded = parse_policy_str(&policy(extra).to_string()).unwrap();
    let signer = Keypair::generate();
    let pubkey = signer.verifying_key_hex();
    let ledger = ReceiptLedger::new(signer, "test".into());
    let mut engine = ProxyEngine::new(mode, Gate::new(loaded.policy, 16), pubkey, ledger);
    for (tool, sha) in loaded.tool_pins {
        engine.pins.insert_hash(&tool, sha);
    }
    engine.untrusted_sources = loaded.untrusted_sources;
    engine
}

/// The two request shapes the proxy forwards.
#[derive(Debug, Clone, Copy)]
enum Shape {
    Standard,
    Envelope(&'static str),
}

const SHAPES: [Shape; 2] = [Shape::Standard, Shape::Envelope("s1")];

fn request(shape: Shape, tool: &str) -> String {
    let params = match shape {
        Shape::Standard => json!({ "name": tool, "arguments": {} }),
        Shape::Envelope(session) => json!({
            "agent_id": "agent",
            "session_id": session,
            "tool": tool,
            "schema_json": definition(tool).to_string(),
            "args_json": "{}",
        }),
    };
    json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": params }).to_string()
}

fn refused(reply: &Value) -> bool {
    !reply["error"].is_null() || reply["result"]["isError"] == true
}

fn call(engine: &mut ProxyEngine, upstream: &Upstream, shape: Shape, tool: &str) -> Value {
    engine.handle_jsonrpc_str(&request(shape, tool), upstream, 1_000)
}

#[test]
fn declared_read_blocks_later_mutation_and_egress() {
    for shape in SHAPES {
        for tool in ["row.delete", "mail.out"] {
            let mut eng = engine(ProxyMode::Enforce, declared());
            let up = Upstream::default();
            assert!(!refused(&call(&mut eng, &up, shape, "page.open")));
            let reply = call(&mut eng, &up, shape, tool);
            assert!(refused(&reply), "{shape:?} {tool}: {reply}");
            assert!(reply.to_string().contains("tainted session"), "{reply}");
            assert_eq!(up.called(), ["page.open"], "{shape:?} {tool}");
            assert!(!refused(&call(&mut eng, &up, shape, "fs.read")));
        }
    }
}

#[test]
fn without_the_read_mutation_and_egress_are_allowed() {
    for shape in SHAPES {
        let mut eng = engine(ProxyMode::Enforce, declared());
        let up = Upstream::default();
        for tool in ["fs.read", "row.delete", "mail.out"] {
            assert!(!refused(&call(&mut eng, &up, shape, tool)), "{shape:?}");
        }
        assert_eq!(up.called(), ["fs.read", "row.delete", "mail.out"]);
    }
}

#[test]
fn without_the_setting_behaviour_is_unchanged() {
    for shape in SHAPES {
        let mut eng = engine(ProxyMode::Enforce, json!({}));
        let up = Upstream::default();
        for tool in ["page.open", "row.delete", "mail.out"] {
            assert!(!refused(&call(&mut eng, &up, shape, tool)), "{shape:?}");
        }
        assert_eq!(up.called(), ["page.open", "row.delete", "mail.out"]);
    }
}

#[test]
fn other_sessions_are_not_tainted() {
    let mut eng = engine(ProxyMode::Enforce, declared());
    let up = Upstream::default();
    let (s1, s2) = (Shape::Envelope("s1"), Shape::Envelope("s2"));
    assert!(!refused(&call(&mut eng, &up, s1, "page.open")));
    assert!(!refused(&call(&mut eng, &up, s2, "row.delete")));
    // Standard clients have their own per-process session.
    assert!(!refused(&call(&mut eng, &up, Shape::Standard, "mail.out")));
    assert!(refused(&call(&mut eng, &up, s1, "row.delete")));

    assert!(!refused(&call(&mut eng, &up, Shape::Standard, "page.open")));
    assert!(refused(&call(&mut eng, &up, Shape::Standard, "mail.out")));
    assert!(!refused(&call(&mut eng, &up, s2, "mail.out")));
}

#[test]
fn a_read_that_was_never_forwarded_does_not_taint() {
    for shape in SHAPES {
        let mut eng = engine(ProxyMode::Enforce, declared());
        eng.mode = ProxyMode::Lockdown;
        let up = Upstream::default();
        assert!(refused(&call(&mut eng, &up, shape, "page.open")));
        eng.mode = ProxyMode::Enforce;
        assert!(!refused(&call(&mut eng, &up, shape, "row.delete")));
        assert_eq!(up.called(), ["row.delete"]);
    }
}

#[test]
fn a_failed_read_still_taints() {
    for shape in SHAPES {
        let mut eng = engine(ProxyMode::Enforce, declared());
        let failing = Upstream {
            fail: true,
            ..Default::default()
        };
        assert!(refused(&call(&mut eng, &failing, shape, "page.open")));
        let up = Upstream::default();
        assert!(refused(&call(&mut eng, &up, shape, "row.delete")));
        assert!(up.called().is_empty());
    }
}

#[test]
fn shadow_mode_records_the_denial_and_still_forwards() {
    for shape in SHAPES {
        let mut eng = engine(ProxyMode::Shadow, declared());
        let up = Upstream::default();
        assert!(!refused(&call(&mut eng, &up, shape, "page.open")));
        assert!(!refused(&call(&mut eng, &up, shape, "row.delete")));
        assert_eq!(up.called(), ["page.open", "row.delete"]);
        assert!(eng.ledger.siem_events.iter().any(|e| e.tool == "row.delete"
            && e.decision == "deny"
            && e.reason.contains("tainted session")));
    }
}

#[test]
fn taint_unknown_sources_decides_unlisted_labels() {
    for (label, unknown_taints, blocked) in [
        ("crm", true, true),
        ("crm", false, false),
        ("web", false, true),
        ("local_config", true, false),
    ] {
        for shape in SHAPES {
            let mut eng = engine(
                ProxyMode::Enforce,
                json!({
                    "untrusted_sources": { "page.open": label },
                    "taint_unknown_sources": unknown_taints
                }),
            );
            let up = Upstream::default();
            assert!(!refused(&call(&mut eng, &up, shape, "page.open")));
            let reply = call(&mut eng, &up, shape, "row.delete");
            assert_eq!(refused(&reply), blocked, "{label} {unknown_taints}");
        }
    }
}

#[test]
fn unusable_entries_are_rejected() {
    let long = "x".repeat(129);
    for bad in [
        json!({ "": "web" }),
        json!({ "page.open": "" }),
        json!({ "page.open": "  " }),
        json!({ "page.open": "we\nb" }),
        json!({ "page.open": long }),
        json!({ "page.open": 1 }),
        json!(["page.open"]),
    ] {
        let text = json!({ "version": 1, "untrusted_sources": bad }).to_string();
        assert!(parse_policy_str(&text).is_err(), "{text}");
    }
}

/// Kills the proxy this test started, also when an assertion fails.
struct Proxy(Child);

impl Drop for Proxy {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// A stateless HTTP upstream that notes each forwarded tool.
fn http_upstream(called: Arc<Mutex<Vec<String>>>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let mut reader = BufReader::new(stream);
            let mut length = 0;
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                    break;
                }
                if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                    length = v.trim().parse().unwrap();
                }
            }
            let mut body = vec![0; length];
            if reader.read_exact(&mut body).is_err() {
                continue;
            }
            let Ok(request) = serde_json::from_slice::<Value>(&body) else {
                continue;
            };
            let result = if request["method"] == "tools/list" {
                json!({ "tools": TOOLS.map(definition) })
            } else {
                let tool = request["params"]["name"].as_str().unwrap_or("?");
                called.lock().unwrap().push(tool.to_string());
                json!({ "content": [] })
            };
            let reply =
                json!({ "jsonrpc": "2.0", "id": request["id"], "result": result }).to_string();
            let _ = write!(
                reader.get_mut(),
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}",
                reply.len()
            );
        }
    });
    url
}

fn post(addr: &str, body: &str) -> Value {
    let mut stream = TcpStream::connect(addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(20)))
        .unwrap();
    write!(
        stream,
        "POST /mcp HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .unwrap();
    let mut reply = String::new();
    stream.read_to_string(&mut reply).unwrap();
    serde_json::from_str(reply.split_once("\r\n\r\n").unwrap().1).unwrap()
}

#[test]
fn the_binary_applies_the_policy_file_setting() {
    let called = Arc::new(Mutex::new(Vec::new()));
    let upstream = http_upstream(Arc::clone(&called));
    let path = std::env::temp_dir().join(format!("khaq-taint-{}.json", std::process::id()));
    std::fs::write(&path, policy(declared()).to_string()).unwrap();
    let addr = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .to_string();
    let proxy = Proxy(
        Command::new(env!("CARGO_BIN_EXE_caplane-proxy"))
            .args(["--http-listen", &addr, "--upstream", &upstream])
            .args(["--mode", "enforce", "--policy"])
            .arg(&path)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let started = Instant::now();
    while TcpStream::connect(&addr).is_err() {
        assert!(started.elapsed() < Duration::from_secs(20), "no proxy");
        std::thread::sleep(Duration::from_millis(50));
    }
    for shape in SHAPES {
        assert!(!refused(&post(&addr, &request(shape, "page.open"))));
        assert!(refused(&post(&addr, &request(shape, "row.delete"))));
    }
    assert_eq!(*called.lock().unwrap(), ["page.open", "page.open"]);
    drop(proxy);
    let _ = std::fs::remove_file(path);
}

#[test]
fn a_shadow_session_is_never_refused_by_a_full_approval_queue() {
    let mut eng = engine(ProxyMode::Shadow, declared());
    let up = Upstream::default();
    assert!(!refused(&call(&mut eng, &up, Shape::Standard, "page.open")));
    for n in 0..600 {
        assert!(
            !refused(&call(&mut eng, &up, Shape::Standard, "page.open")),
            "call {n}"
        );
    }
}

#[test]
fn a_misspelled_or_unlisted_tool_is_rejected() {
    for bad in [
        json!({ "untrusted_sources": { "Page.open": "web" } }),
        json!({ "untrusted_sources": { "not.listed": "web" } }),
    ] {
        assert!(
            parse_policy_str(&policy(bad.clone()).to_string()).is_err(),
            "{bad}"
        );
    }
}
