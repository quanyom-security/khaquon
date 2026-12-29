#![forbid(unsafe_code)]

use caplane_core::{ArgSchema, Gate, Policy, ToolEffect};
use caplane_proxy::proxy::{
    bind_loopback_http, handle_http_connection, McpUpstream, ProxyEngine, ProxyMode,
};
use caplane_proxy::telemetry::ReceiptLedger;
use caplane_receipts::Keypair;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

struct MockUpstream;

impl McpUpstream for MockUpstream {
    fn call_tool(
        &self,
        tool: &str,
        _canonical_args_json: &str,
    ) -> caplane_proxy::adapters::Result<Value> {
        Ok(json!({ "ok": true, "tool": tool }))
    }

    /// Answered in process: the figures include the pin check, not a network trip
    /// to a real server for its tool list.
    fn list_tools(&self) -> caplane_proxy::adapters::Result<Vec<Value>> {
        Ok(vec![
            json!({ "name": "db.query", "inputSchema": { "type": "object" } }),
        ])
    }
}

fn pct(sorted_us: &[u128], p: f64) -> u128 {
    if sorted_us.is_empty() {
        return 0;
    }
    let idx = (((sorted_us.len() - 1) as f64) * p).round() as usize;
    sorted_us[idx.min(sorted_us.len() - 1)]
}

fn main() {
    let iters: usize = std::env::args()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(500)
        .clamp(50, 20_000);

    let mut effects = BTreeMap::new();
    effects.insert("db.query".into(), ToolEffect::ReadTrusted);
    let mut schemas = BTreeMap::new();
    let mut args_map = BTreeMap::new();
    args_map.insert(
        "sql".into(),
        ArgSchema::SqlGuard {
            read_only: true,
            max_rows: 100,
        },
    );
    schemas.insert("db.query".into(), args_map);
    let policy = Policy {
        allowed_tools: vec!["db.query".into()],
        tool_arg_schemas: schemas,
        tool_effects: effects,
        ..Default::default()
    };
    let gate = Gate::new(policy, 128);
    let approver = Keypair::from_seed_32([1u8; 32]);
    let ledger = ReceiptLedger::new(Keypair::from_seed_32([2u8; 32]), "bench-k1".into());
    let mut eng = ProxyEngine::new(
        ProxyMode::Enforce,
        gate,
        approver.verifying_key_hex(),
        ledger,
    );
    eng.pins.pin("db.query", r#"{"type":"object"}"#);
    eng.controls.max_calls_per_window = iters * 2 + 100;
    eng.controls.max_identical_calls = iters * 2 + 100;
    eng.max_checks_per_minute = iters * 2 + 100;

    // 1. Direct end-to-end pipeline benchmark (canonicalize + typed SQL guard + Gate + Ed25519 V2 receipt sign)
    let up = MockUpstream;
    let payload_direct = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "agent_id": "bench-agent",
            "session_id": "bench-sess",
            "tool": "db.query",
            "schema_json": "{\"type\":\"object\"}",
            "args_json": "{\"sql\":\"SELECT id FROM items LIMIT 10\"}",
            "est_tokens": 10,
            "est_microusd": 1
        }
    })
    .to_string();
    let now_base = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(1_700_000_000_000);

    let mut direct_us = Vec::with_capacity(iters);
    let t0_direct = Instant::now();
    for i in 0..iters {
        let s = Instant::now();
        let resp = eng.handle_jsonrpc_str(&payload_direct, &up, now_base + i as u64);
        let d = s.elapsed().as_micros();
        if resp.get("result").is_none() {
            eprintln!("direct bench error at {i}: {resp}");
            std::process::exit(1);
        }
        direct_us.push(d);
    }
    let total_direct = t0_direct.elapsed().as_secs_f64();
    direct_us.sort_unstable();

    // 2. Full loopback HTTP round-trip benchmark (TCP connect + HTTP/1.1 parse + Host/Origin + pipeline + JSON response)
    let listener = match bind_loopback_http("127.0.0.1:0") {
        Ok(l) => l,
        Err(e) => {
            eprintln!("bind failed: {e}");
            std::process::exit(1);
        }
    };
    let addr = match listener.local_addr() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("local_addr failed: {e}");
            std::process::exit(1);
        }
    };
    let shared = Arc::new(Mutex::new(eng));
    let up_arc: Arc<dyn McpUpstream> = Arc::new(MockUpstream);
    let eng_srv = Arc::clone(&shared);
    let up_srv = Arc::clone(&up_arc);
    let srv_thread = thread::spawn(move || {
        for _ in 0..iters {
            if let Ok((stream, _)) = listener.accept() {
                handle_http_connection(stream, &eng_srv, &up_srv);
            }
        }
    });

    let http_req = format!(
        "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
        addr.port(),
        payload_direct.len(),
        payload_direct
    );
    let mut http_us = Vec::with_capacity(iters);
    let t0_http = Instant::now();
    for i in 0..iters {
        let s = Instant::now();
        let Ok(mut stream) = TcpStream::connect(addr) else {
            eprintln!("connect failed at {i}");
            std::process::exit(1);
        };
        if stream.write_all(http_req.as_bytes()).is_err() {
            eprintln!("write failed at {i}");
            std::process::exit(1);
        }
        let mut resp = String::new();
        if stream.read_to_string(&mut resp).is_err() || !resp.contains("\"ok\":true") {
            eprintln!("http bench error at {i}: {resp}");
            std::process::exit(1);
        }
        http_us.push(s.elapsed().as_micros());
    }
    let total_http = t0_http.elapsed().as_secs_f64();
    let _ = srv_thread.join();
    http_us.sort_unstable();

    let report = json!({
        "os": std::env::consts::OS,
        "arch": std::env::consts::ARCH,
        "iterations_per_mode": iters,
        "in_process_pipeline": {
            "p50_us": pct(&direct_us, 0.50),
            "p95_us": pct(&direct_us, 0.95),
            "p99_us": pct(&direct_us, 0.99),
            "throughput_rps": (iters as f64 / total_direct).round(),
            "total_ms": (total_direct * 1000.0).round()
        },
        "loopback_http_roundtrip": {
            "p50_us": pct(&http_us, 0.50),
            "p95_us": pct(&http_us, 0.95),
            "p99_us": pct(&http_us, 0.99),
            "throughput_rps": (iters as f64 / total_http).round(),
            "total_ms": (total_http * 1000.0).round()
        }
    });
    println!(
        "{}",
        serde_json::to_string_pretty(&report).unwrap_or_default()
    );
}
