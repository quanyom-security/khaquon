//! Stoppable accept loop for the Streamable HTTP proxy.

use crate::adapters::{ProxyError, Result};
use crate::proxy::{handle_connection, McpUpstream, Outside, ProxyEngine};
use std::net::{SocketAddr, TcpListener};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

const MAX_CONNS: usize = 32;
const POLL: Duration = Duration::from_millis(50);

/// Function run after each request.
pub type AfterRequest = Arc<dyn Fn(&Arc<Mutex<ProxyEngine>>) + Send + Sync>;

/// Callbacks run on the worker thread.
pub struct ServerHooks {
    pub after_request: AfterRequest,
}

/// Running accept loop. Dropping it requests a stop without waiting.
pub struct ProxyServerHandle {
    local_addr: SocketAddr,
    stop: Arc<AtomicBool>,
    active: Arc<AtomicUsize>,
    accept: Option<JoinHandle<()>>,
}

/// Releases a connection slot even if the worker panics.
struct Slot(Arc<AtomicUsize>);

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

pub fn serve(
    listener: TcpListener,
    engine: Arc<Mutex<ProxyEngine>>,
    upstream: Arc<dyn McpUpstream>,
    hooks: ServerHooks,
) -> Result<ProxyServerHandle> {
    let io = |e: std::io::Error| ProxyError::Internal(format!("start listener: {e}"));
    let local_addr = listener.local_addr().map_err(io)?;
    listener.set_nonblocking(true).map_err(io)?;
    // Read once, before serving: configure the guard before calling `serve`.
    let outside = engine
        .lock()
        .map_err(|_| ProxyError::Internal("start listener: lock poisoned".into()))?
        .host_origin_guard
        .clone();
    let outside = Arc::new(Outside {
        guard: outside,
        waiting: AtomicUsize::new(0),
    });
    let stop = Arc::new(AtomicBool::new(false));
    let active = Arc::new(AtomicUsize::new(0));
    let (stop_flag, slots) = (Arc::clone(&stop), Arc::clone(&active));
    let accept = std::thread::Builder::new()
        .name("caplane-accept".into())
        .spawn(move || {
            while !stop_flag.load(Ordering::SeqCst) {
                let Ok((stream, _)) = listener.accept() else {
                    std::thread::sleep(POLL);
                    continue;
                };
                // Accepted sockets can inherit non-blocking mode.
                if stream.set_nonblocking(false).is_err() {
                    continue;
                }
                if slots.fetch_add(1, Ordering::SeqCst) >= MAX_CONNS {
                    slots.fetch_sub(1, Ordering::SeqCst);
                    continue;
                }
                let slot = Slot(Arc::clone(&slots));
                let engine = Arc::clone(&engine);
                let upstream = Arc::clone(&upstream);
                let after = Arc::clone(&hooks.after_request);
                let outside = Arc::clone(&outside);
                // A failed spawn drops the closure, releasing the slot and socket.
                let _ = std::thread::Builder::new().spawn(move || {
                    let _slot = slot;
                    // The hook locks the engine. A request that never ran it must not
                    // wait behind a stuck call; that call's own hook catches up.
                    let ran = handle_connection(stream, &engine, &upstream, Some(&outside));
                    if ran || engine.try_lock().is_ok() {
                        after(&engine);
                    }
                });
            }
        })
        .map_err(io)?;
    Ok(ProxyServerHandle {
        local_addr,
        stop,
        active,
        accept: Some(accept),
    })
}

impl ProxyServerHandle {
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Stop accepting. Never touches the engine lock.
    pub fn request_stop(&self) {
        self.stop.store(true, Ordering::SeqCst);
    }

    /// Block until the accept loop ends.
    pub fn wait(&mut self) {
        if let Some(t) = self.accept.take() {
            let _ = t.join();
        }
    }

    /// True once the listener is closed and no worker is running.
    pub fn join_timeout(&mut self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        loop {
            let accept_done = self.accept.as_ref().is_none_or(|t| t.is_finished());
            if accept_done && self.active.load(Ordering::SeqCst) == 0 {
                self.wait();
                return true;
            }
            if Instant::now() >= deadline {
                return false;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

impl Drop for ProxyServerHandle {
    fn drop(&mut self) {
        self.request_stop();
    }
}
