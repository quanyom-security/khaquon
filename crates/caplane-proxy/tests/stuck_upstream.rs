#![forbid(unsafe_code)]
//! One upstream that never answers must not take the whole proxy with it.

use caplane_core::{Gate, Policy};
use caplane_proxy::adapters::Result;
use caplane_proxy::proxy::{bind_loopback_http, McpUpstream, ProxyEngine, ProxyMode};
use caplane_proxy::server::{serve, ServerHooks};
use caplane_proxy::telemetry::ReceiptLedger;
use caplane_receipts::Keypair;
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

struct Stuck;
impl McpUpstream for Stuck {
    fn call_tool(&self, _: &str, _: &str) -> Result<Value> {
        std::thread::sleep(Duration::from_secs(40));
        Ok(json!({}))
    }
    fn list_tools(&self) -> Result<Vec<Value>> {
        std::thread::sleep(Duration::from_secs(40));
        Ok(Vec::new())
    }
}

fn request(addr: SocketAddr, head: &str, body: &str) -> String {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(45))).unwrap();
    // Over its connection cap the proxy closes without reading, so sending can
    // fail. That leaves an empty reply, which the assertions treat as dropped.
    let _ = write!(s, "{head} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}", body.len());
    let mut out = String::new();
    let _ = s.read_to_string(&mut out);
    out
}

#[test]
fn health_answers_and_queued_calls_give_up_while_one_call_is_stuck() {
    let signer = Keypair::generate();
    let pubkey = signer.verifying_key_hex();
    let engine = ProxyEngine::new(
        ProxyMode::Shadow,
        Gate::new(Policy::default(), 16),
        pubkey,
        ReceiptLedger::new(signer, "t".into()),
    );
    let listener = bind_loopback_http("127.0.0.1:0").unwrap();
    let handle = serve(
        listener,
        Arc::new(Mutex::new(engine)),
        Arc::new(Stuck),
        ServerHooks {
            after_request: Arc::new(|_| {}),
        },
    )
    .unwrap();
    let addr = handle.local_addr();
    let call =
        json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": { "name": "x" } })
            .to_string();

    let first = call.clone();
    std::thread::spawn(move || request(addr, "POST /mcp", &first));
    std::thread::sleep(Duration::from_millis(500));

    let started = Instant::now();
    let health = request(addr, "GET /health", "");
    assert!(health.starts_with("HTTP/1.1 200"), "{health}");
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "{:?}",
        started.elapsed()
    );

    let queued = request(addr, "POST /mcp", &call);
    assert!(queued.starts_with("HTTP/1.1 503"), "{queued}");
    assert!(started.elapsed() < Duration::from_secs(40));
}

struct Slow;
impl McpUpstream for Slow {
    fn call_tool(&self, _: &str, _: &str) -> Result<Value> {
        std::thread::sleep(Duration::from_secs(18));
        Ok(json!({ "result": { "content": [] } }))
    }
    fn list_tools(&self) -> Result<Vec<Value>> {
        Ok(Vec::new())
    }
}

#[test]
fn a_full_queue_leaves_health_up_and_a_slow_call_does_not_fail_the_next_one() {
    let signer = Keypair::generate();
    let pubkey = signer.verifying_key_hex();
    let engine = ProxyEngine::new(
        ProxyMode::Shadow,
        Gate::new(Policy::default(), 16),
        pubkey,
        ReceiptLedger::new(signer, "t".into()),
    );
    let listener = bind_loopback_http("127.0.0.1:0").unwrap();
    let handle = serve(
        listener,
        Arc::new(Mutex::new(engine)),
        Arc::new(Slow),
        ServerHooks {
            after_request: Arc::new(|_| {}),
        },
    )
    .unwrap();
    let addr = handle.local_addr();
    let call =
        json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": { "name": "x" } })
            .to_string();
    let ping = json!({ "jsonrpc": "2.0", "id": 2, "method": "ping" }).to_string();

    std::thread::spawn(move || request(addr, "POST /mcp", &call));
    std::thread::sleep(Duration::from_millis(300));
    let next = {
        let ping = ping.clone();
        std::thread::spawn(move || request(addr, "POST /mcp", &ping))
    };
    std::thread::sleep(Duration::from_millis(300));
    let crowd: Vec<_> = (0..40)
        .map(|_| {
            let ping = ping.clone();
            std::thread::spawn(move || request(addr, "POST /mcp", &ping))
        })
        .collect();
    std::thread::sleep(Duration::from_secs(1));
    let started = Instant::now();
    assert!(request(addr, "GET /health", "").starts_with("HTTP/1.1 200"));
    assert!(started.elapsed() < Duration::from_secs(2));
    let next = next.join().unwrap();
    assert!(next.starts_with("HTTP/1.1 200"), "{next}");
    let refused = crowd
        .into_iter()
        .map(|t| t.join().unwrap())
        .filter(|r| r.starts_with("HTTP/1.1 503"))
        .collect::<Vec<_>>();
    assert!(!refused.is_empty() && refused.iter().all(|r| r.contains("\"jsonrpc\"")));
}
