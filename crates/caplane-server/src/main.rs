#![forbid(unsafe_code)]

use caplane_server::security::Role;
use caplane_server::server::{bind_loopback, handle_connection};
use caplane_server::state::ControlPlaneState;
use std::env;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

fn usage() -> &'static str {
    "Khaquon Local Control Plane (`khaquon serve`)\n\
\n\
Usage:\n\
  khaquon serve [--bind 127.0.0.1:8484]\n"
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || (args.len() == 1 && (args[0] == "--help" || args[0] == "-h")) {
        print!("{}", usage());
        return;
    }
    if args[0] != "serve" {
        eprintln!("unknown subcommand: {}", args[0]);
        std::process::exit(2);
    }
    let mut bind_addr = "127.0.0.1:8484".to_string();
    let mut i = 1usize;
    while i < args.len() {
        if args[i] == "--bind" {
            let Some(val) = args.get(i + 1) else {
                eprintln!("missing value for --bind");
                std::process::exit(2);
            };
            bind_addr = val.clone();
            i += 2;
        } else {
            eprintln!("unknown option: {}", args[i]);
            std::process::exit(2);
        }
    }

    let listener = match bind_loopback(&bind_addr) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("failed to start server: {e}");
            std::process::exit(2);
        }
    };
    let mut st = ControlPlaneState::default();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let (_meta, bootstrap_key) = st.auth.mint_api_key("bootstrap-admin", Role::Admin, now);
    // Printed once to stdout for local loopback operator only; never logged/persisted plaintext.
    println!("Khaquon listening on http://{bind_addr} (loopback only)");
    println!("Bootstrap Admin key (shown once): {bootstrap_key}");
    let shared = Arc::new(Mutex::new(st));
    let active = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    const MAX_CONCURRENT_CONNS: usize = 32;
    for stream in listener.incoming().flatten() {
        let cur = active.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if cur >= MAX_CONCURRENT_CONNS {
            active.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
            drop(stream);
            continue;
        }
        let s = Arc::clone(&shared);
        let a = Arc::clone(&active);
        std::thread::spawn(move || {
            handle_connection(stream, &s);
            a.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
        });
    }
}
