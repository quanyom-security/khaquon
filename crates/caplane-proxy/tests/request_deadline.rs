#![forbid(unsafe_code)]
//! A client that trickles its request must not hold a worker past the deadline.

use caplane_core::{Gate, Policy};
use caplane_proxy::adapters::{ProxyError, Result};
use caplane_proxy::proxy::{bind_loopback_http, McpUpstream, ProxyEngine, ProxyMode};
use caplane_proxy::server::{serve, ServerHooks};
use caplane_proxy::telemetry::ReceiptLedger;
use caplane_receipts::Keypair;
use serde_json::Value;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

struct Never;
impl McpUpstream for Never {
    fn call_tool(&self, _: &str, _: &str) -> Result<Value> {
        Err(ProxyError::Internal("unused".into()))
    }
}

/// Send `head`, then one byte a second, and report when the server hangs up.
fn trickle(head: &str) -> Duration {
    let signer = Keypair::generate();
    let pubkey = signer.verifying_key_hex();
    let engine = ProxyEngine::new(
        ProxyMode::Enforce,
        Gate::new(Policy::default(), 16),
        pubkey,
        ReceiptLedger::new(signer, "t".into()),
    );
    let listener = bind_loopback_http("127.0.0.1:0").unwrap();
    let handle = serve(
        listener,
        Arc::new(Mutex::new(engine)),
        Arc::new(Never),
        ServerHooks {
            after_request: Arc::new(|_| {}),
        },
    )
    .unwrap();
    let mut stream = TcpStream::connect(handle.local_addr()).unwrap();
    stream.write_all(head.as_bytes()).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(1)))
        .unwrap();
    let started = Instant::now();
    while started.elapsed() < Duration::from_secs(25) {
        let _ = stream.write_all(b"x");
        match stream.read(&mut [0u8; 256]) {
            Ok(0) => break,
            Err(e)
                if !matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                break
            }
            _ => {}
        }
    }
    started.elapsed()
}

#[test]
fn a_trickled_body_is_cut_off_even_for_a_request_that_will_be_refused() {
    // Foreign Host (403) and a 1 MiB body that never arrives.
    let took = trickle("POST /mcp HTTP/1.1\r\nHost: evil.example\r\nContent-Type: text/plain\r\nContent-Length: 1048576\r\n\r\n");
    assert!(took < Duration::from_secs(15), "{took:?}");
}

#[test]
fn trickled_headers_are_cut_off() {
    let took = trickle("POST /mcp HTTP/1.1\r\nX-Slow: ");
    assert!(took < Duration::from_secs(15), "{took:?}");
}
