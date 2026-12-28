#![forbid(unsafe_code)]

use caplane_core::{Gate, Policy};
use caplane_proxy::proxy::{bind_loopback_http, McpUpstream, ProxyEngine, ProxyMode};
use caplane_proxy::server::{serve, ServerHooks};
use caplane_proxy::telemetry::ReceiptLedger;
use caplane_receipts::Keypair;
use serde_json::Value;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

struct NullUpstream;

impl McpUpstream for NullUpstream {
    fn call_tool(&self, _: &str, _: &str) -> caplane_proxy::adapters::Result<Value> {
        Ok(Value::Null)
    }
}

#[test]
fn serves_then_stops_and_frees_the_port() {
    let engine = ProxyEngine::new(
        ProxyMode::Enforce,
        Gate::new(Policy::default(), 8),
        Keypair::generate().verifying_key_hex(),
        ReceiptLedger::new(Keypair::generate(), "k".into()),
    );
    let served = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&served);
    let mut handle = serve(
        bind_loopback_http("127.0.0.1:0").unwrap(),
        Arc::new(Mutex::new(engine)),
        Arc::new(NullUpstream),
        ServerHooks {
            after_request: Arc::new(move |_| {
                counter.fetch_add(1, Ordering::SeqCst);
            }),
        },
    )
    .unwrap();
    let addr = handle.local_addr();

    let mut stream = TcpStream::connect(addr).unwrap();
    // A pause between connect and send must not trip a non-blocking read.
    std::thread::sleep(Duration::from_millis(150));
    stream
        .write_all(format!("GET /health HTTP/1.1\r\nHost: {addr}\r\n\r\n").as_bytes())
        .unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).unwrap();
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");

    handle.request_stop();
    assert!(handle.join_timeout(Duration::from_secs(10)));
    assert_eq!(served.load(Ordering::SeqCst), 1);
    TcpListener::bind(addr).expect("port is free after stop");
}
