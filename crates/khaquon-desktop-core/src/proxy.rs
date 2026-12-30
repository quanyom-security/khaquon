//! Start, stop and emergency-stop the in-process loopback proxy.

use crate::error::{invalid, io, DesktopError, Result};
use crate::paths::write_atomic;
use crate::receipts::checkpoint_path;
use caplane_core::{Gate, KillScope, Policy};
use caplane_proxy::adapters::ProxyError;
use caplane_proxy::http_upstream::HttpUpstream;
use caplane_proxy::policy_file::LoadedPolicy;
use caplane_proxy::proxy::{bind_loopback_http, McpUpstream, ProxyEngine, ProxyMode};
use caplane_proxy::server::{serve, ProxyServerHandle, ServerHooks};
use caplane_proxy::telemetry::{ReceiptLedger, SiemEvent};
use caplane_receipts::v2::ChainCheckpoint;
use caplane_receipts::Keypair;
use serde::Serialize;
use serde_json::Value;
use std::collections::{BTreeMap, VecDeque};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

const MAX_EVENTS: usize = 500;
/// Longer than a standard MCP call: a listing (up to 25 s) and the call (10 s).
const STOP_WAIT: Duration = Duration::from_secs(40);

pub struct StartConfig {
    pub port: u16,
    pub upstream_url: String,
    pub mode: ProxyMode,
    /// `None` runs the default policy, which allows no tool.
    pub policy: Option<LoadedPolicy>,
    pub signer: Keypair,
    pub receipt_log: PathBuf,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProxyStatus {
    pub running: bool,
    pub killed: bool,
    pub listen: Option<String>,
    pub upstream: Option<String>,
    pub mode: Option<String>,
    pub receipt_log: Option<String>,
    pub audited_calls: u64,
    pub quarantined_replies: u64,
}

struct Running {
    handle: ProxyServerHandle,
    engine: Arc<Mutex<ProxyEngine>>,
    checkpoints: Arc<Mutex<BTreeMap<String, ChainCheckpoint>>>,
    upstream: String,
    mode: ProxyMode,
    receipt_log: PathBuf,
}

#[derive(Default)]
pub struct ProxyController {
    running: Mutex<Option<Running>>,
    killed: Arc<AtomicBool>,
    events: Arc<Mutex<VecDeque<SiemEvent>>>,
    audited: Arc<AtomicU64>,
    quarantined: Arc<AtomicU64>,
}

/// Checks the emergency stop right before every upstream call. The engine is
/// locked while a call runs, so the flag must not depend on that lock.
struct KillableUpstream {
    inner: HttpUpstream,
    killed: Arc<AtomicBool>,
}

impl McpUpstream for KillableUpstream {
    fn call_tool(&self, tool: &str, args: &str) -> caplane_proxy::adapters::Result<Value> {
        if self.killed.load(Ordering::SeqCst) {
            return Err(ProxyError::Forbidden("emergency stop active".into()));
        }
        self.inner.call_tool(tool, args)
    }

    fn list_tools(&self) -> caplane_proxy::adapters::Result<Vec<Value>> {
        if self.killed.load(Ordering::SeqCst) {
            return Err(ProxyError::Forbidden("emergency stop active".into()));
        }
        self.inner.list_tools()
    }
}

/// These locks guard plain data, so a panicked holder leaves them usable.
fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl ProxyController {
    pub fn start(&self, cfg: StartConfig) -> Result<ProxyStatus> {
        let mut running = lock(&self.running);
        if running.is_some() {
            return Err(invalid("The proxy is already running."));
        }
        if self.killed.load(Ordering::SeqCst) {
            return Err(DesktopError::Denied(
                "Emergency stop is active. Reset it before starting the proxy.".into(),
            ));
        }
        let inner = HttpUpstream::parse_loopback(&cfg.upstream_url).map_err(invalid)?;
        let addr = format!("127.0.0.1:{}", cfg.port);
        if inner.connect_addr() == addr {
            return Err(invalid("The upstream cannot be the proxy itself."));
        }
        let listener = bind_loopback_http(&addr).map_err(invalid)?;
        // Fail before serving if receipts cannot be written.
        if let Some(dir) = cfg.receipt_log.parent() {
            std::fs::create_dir_all(dir).map_err(io)?;
        }
        std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&cfg.receipt_log)
            .map_err(|e| io(format!("Cannot create receipt log: {e}")))?;

        let pubkey = cfg.signer.verifying_key_hex();
        let mut ledger = ReceiptLedger::new(cfg.signer, "khaquon-desktop".into());
        ledger.set_receipt_log_path(cfg.receipt_log.clone());
        let (policy, pins, decoys, sources) = cfg.policy.map_or_else(
            || {
                (
                    Policy::default(),
                    BTreeMap::new(),
                    Default::default(),
                    BTreeMap::new(),
                )
            },
            |l| (l.policy, l.tool_pins, l.decoy_tools, l.untrusted_sources),
        );
        let mut engine = ProxyEngine::new(cfg.mode, Gate::new(policy, 256), pubkey, ledger);
        for (tool, sha) in pins {
            engine.pins.insert_hash(&tool, sha);
        }
        engine.decoy_tools = decoys;
        engine.untrusted_sources = sources;
        let engine = Arc::new(Mutex::new(engine));
        let checkpoints = Arc::new(Mutex::new(BTreeMap::new()));
        let handle = serve(
            listener,
            Arc::clone(&engine),
            Arc::new(KillableUpstream {
                inner,
                killed: Arc::clone(&self.killed),
            }),
            ServerHooks {
                after_request: self.drain_hook(Arc::clone(&checkpoints)),
            },
        )
        .map_err(io)?;
        lock(&self.events).clear();
        self.audited.store(0, Ordering::SeqCst);
        self.quarantined.store(0, Ordering::SeqCst);
        *running = Some(Running {
            handle,
            engine,
            checkpoints,
            upstream: cfg.upstream_url,
            mode: cfg.mode,
            receipt_log: cfg.receipt_log,
        });
        drop(running);
        Ok(self.status())
    }

    /// Move the ledger's in-memory rows into a bounded buffer. The signed
    /// receipts themselves are already on disk.
    fn drain_hook(
        &self,
        checkpoints: Arc<Mutex<BTreeMap<String, ChainCheckpoint>>>,
    ) -> caplane_proxy::server::AfterRequest {
        let (events, audited) = (Arc::clone(&self.events), Arc::clone(&self.audited));
        let quarantined = Arc::clone(&self.quarantined);
        Arc::new(move |engine| {
            let mut engine = lock(engine);
            engine.ledger.spans.clear();
            audited.fetch_add(engine.ledger.receipts.len() as u64, Ordering::SeqCst);
            engine.ledger.receipts.clear();
            let new = std::mem::take(&mut engine.ledger.siem_events);
            let held = new
                .iter()
                .filter(|e| e.decision == "block_response")
                .count();
            quarantined.fetch_add(held as u64, Ordering::SeqCst);
            let mut checkpoints = lock(&checkpoints);
            for e in &new {
                if let Some(cp) = engine.ledger.checkpoint_for_session(&e.session_id) {
                    checkpoints.insert(e.session_id.clone(), cp);
                }
            }
            let mut ring = lock(&events);
            ring.extend(new);
            let excess = ring.len().saturating_sub(MAX_EVENTS);
            ring.drain(..excess);
        })
    }

    /// Stop accepting, wait for in-flight calls and write the checkpoint file.
    pub fn stop(&self) -> Result<ProxyStatus> {
        let taken = lock(&self.running).take();
        if let Some(mut r) = taken {
            r.handle.request_stop();
            // A partial checkpoint would make a valid log look tampered with.
            if !r.handle.join_timeout(STOP_WAIT) {
                return Err(io(
                    "The proxy stopped, but a call is still finishing. No checkpoint was written.",
                ));
            }
            let checkpoints = lock(&r.checkpoints);
            if !checkpoints.is_empty() {
                let bytes = serde_json::to_vec_pretty(&*checkpoints).map_err(invalid)?;
                write_atomic(&checkpoint_path(&r.receipt_log), &bytes)?;
            }
        }
        Ok(self.status())
    }

    /// Block every further tool call at once, in every mode. Returns without
    /// waiting for a call that is already in progress.
    pub fn kill(&self) -> ProxyStatus {
        self.killed.store(true, Ordering::SeqCst);
        self.sync_gate();
        self.status()
    }

    pub fn reset_kill(&self) -> ProxyStatus {
        self.killed.store(false, Ordering::SeqCst);
        self.sync_gate();
        self.status()
    }

    /// Mirror the flag into the engine so denials get their usual receipt. The
    /// engine lock may be held for a whole upstream call, so wait elsewhere.
    fn sync_gate(&self) {
        let Some(engine) = lock(&self.running).as_ref().map(|r| Arc::clone(&r.engine)) else {
            return;
        };
        let killed = Arc::clone(&self.killed);
        std::thread::spawn(move || {
            let mut engine = lock(&engine);
            // Read under the lock, so the last writer always wins.
            if killed.load(Ordering::SeqCst) {
                engine.gate.activate_kill(KillScope::Global);
            } else {
                engine.gate.deactivate_kill(&KillScope::Global);
            }
        });
    }

    pub fn status(&self) -> ProxyStatus {
        let running = lock(&self.running);
        let r = running.as_ref();
        ProxyStatus {
            running: r.is_some(),
            killed: self.killed.load(Ordering::SeqCst),
            listen: r.map(|r| format!("http://{}/mcp", r.handle.local_addr())),
            upstream: r.map(|r| r.upstream.clone()),
            mode: r.map(|r| r.mode.as_str().to_string()),
            receipt_log: r.map(|r| r.receipt_log.display().to_string()),
            audited_calls: self.audited.load(Ordering::SeqCst),
            quarantined_replies: self.quarantined.load(Ordering::SeqCst),
        }
    }

    /// Newest first.
    pub fn events(&self) -> Vec<SiemEvent> {
        lock(&self.events).iter().rev().cloned().collect()
    }
}
