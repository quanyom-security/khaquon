use crate::a2a::{A2aDelegationVerifier, SignedA2aEnvelope};
use crate::adapters::{ProxyError, Result};
use crate::approvals::{ApprovalManager, ApprovalToken, PendingApproval};
use crate::auth::HostOriginGuard;
use crate::controls::{
    is_memory_write_tool, memory_write_fingerprint, screen_memory_write, MemoryQuarantineLedger,
    RateAndCircuitControls, ToolPinStore,
};
use crate::hosted::{ApprovalQuery, HostedApprovals};
use crate::telemetry::ReceiptLedger;
use caplane_core::{canonicalize_json_str, DecisionKind, Gate, RequestContext};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const MCP_PROTOCOL_VERSION: &str = "2026-07-28";
pub const MAX_BODY_BYTES: usize = 1024 * 1024;
pub const MAX_JSON_DEPTH: usize = 64;
pub const MAX_HEADER_BYTES: usize = 16 * 1024;

fn check_json_depth(input: &str, max_depth: usize) -> bool {
    let mut depth = 0usize;
    let mut in_str = false;
    let mut escape = false;
    for &b in input.as_bytes() {
        if in_str {
            if escape {
                escape = false;
            } else if b == b'\\' {
                escape = true;
            } else if b == b'"' {
                in_str = false;
            }
            continue;
        }
        match b {
            b'"' => in_str = true,
            b'{' | b'[' => {
                depth = depth.saturating_add(1);
                if depth > max_depth {
                    return false;
                }
            }
            b'}' | b']' => {
                depth = depth.saturating_sub(1);
            }
            _ => {}
        }
    }
    true
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProxyMode {
    Shadow,
    Enforce,
    Lockdown,
}

impl ProxyMode {
    pub fn as_str(self) -> &'static str {
        match self {
            ProxyMode::Shadow => "shadow",
            ProxyMode::Enforce => "enforce",
            ProxyMode::Lockdown => "lockdown",
        }
    }
}

pub trait McpUpstream: Send + Sync {
    fn call_tool(&self, tool: &str, canonical_args_json: &str) -> Result<Value>;

    /// Tool definitions for standard MCP clients. Upstreams that cannot list
    /// their tools refuse, so those clients see an error rather than a guess.
    fn list_tools(&self) -> Result<Vec<Value>> {
        Err(ProxyError::Stubbed("upstream cannot list tools".into()))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolCallEnvelope {
    pub agent_id: String,
    pub session_id: String,
    pub tool: String,
    pub schema_json: String,
    pub args_json: String,
    #[serde(default)]
    pub approval_token: Option<ApprovalToken>,
    #[serde(default)]
    pub nonce: String,
    #[serde(default)]
    pub est_tokens: u64,
    #[serde(default)]
    pub est_microusd: u64,
}

/// Receipt numbers must never repeat within a log, so they are always generated here.
pub(crate) fn fresh_nonce(counter: &mut u64) -> String {
    *counter = counter.saturating_add(1);
    format!("n-{counter}")
}

pub struct ProxyEngine {
    pub mode: ProxyMode,
    pub gate: Gate,
    pub pins: ToolPinStore,
    pub controls: RateAndCircuitControls,
    pub approvals: ApprovalManager,
    /// Opt-in: step-up calls without a local token wait for a signed decision
    /// from a control plane. The engine is busy while it waits.
    pub hosted_approvals: Option<HostedApprovals>,
    pub ledger: ReceiptLedger,
    pub memory_quarantine: MemoryQuarantineLedger,
    pub host_origin_guard: HostOriginGuard,
    /// Trap tools no honest task needs. A call is blocked and freezes the session.
    pub decoy_tools: BTreeSet<String>,
    /// Tool name to source label. Forwarding a call to one of these marks the
    /// session as having read that source (see `Gate::record_read`).
    pub untrusted_sources: BTreeMap<String, String>,
    /// Upstream tool definitions last seen by standard MCP clients.
    pub(crate) tool_definitions: BTreeMap<String, String>,
    /// Session identity shared by standard MCP clients of this process.
    pub(crate) mcp_session: String,
    /// Replies withheld (or, in shadow mode, flagged) by response screening.
    pub quarantined: u64,
    /// Set by a decoy call. Held for the whole process, so a new session or
    /// agent name does not get around it.
    pub(crate) frozen: bool,
    /// Recent upstream `tools/list` requests, for their own rate limit.
    pub(crate) listing_times: VecDeque<u64>,
    /// Listings made to check a definition before a call, limited separately so
    /// one client's `tools/list` cannot block calls.
    pub(crate) check_times: VecDeque<u64>,
    pub max_checks_per_minute: usize,
    pub(crate) nonce_counter: u64,
}

impl ProxyEngine {
    pub fn new(
        mode: ProxyMode,
        gate: Gate,
        approver_pubkey_hex: String,
        ledger: ReceiptLedger,
    ) -> Self {
        Self {
            mode,
            gate,
            pins: ToolPinStore::default(),
            controls: RateAndCircuitControls::default(),
            approvals: ApprovalManager::new(approver_pubkey_hex),
            hosted_approvals: None,
            ledger,
            memory_quarantine: MemoryQuarantineLedger::default(),
            host_origin_guard: HostOriginGuard::default(),
            decoy_tools: BTreeSet::new(),
            untrusted_sources: BTreeMap::new(),
            tool_definitions: BTreeMap::new(),
            mcp_session: format!("mcp-{:016x}", rand::random::<u64>()),
            quarantined: 0,
            frozen: false,
            listing_times: VecDeque::new(),
            check_times: VecDeque::new(),
            max_checks_per_minute: crate::mcp::MAX_CHECKS_PER_MINUTE,
            nonce_counter: 0,
        }
    }

    /// Execute a tool call authorized by a signed A2A delegation hop.
    ///
    /// Binds the delegation envelope to the concrete call before consuming its
    /// single-use nonce: `target_agent == agent_id`, matching `session_id`,
    /// signed `tool == env.tool`, and canonical tool args must equal the signed
    /// `canonical_payload`. Any failure returns without invoking the upstream.
    pub fn handle_delegated_tool_call(
        &mut self,
        verifier: &mut A2aDelegationVerifier,
        delegation: &SignedA2aEnvelope,
        env: &ToolCallEnvelope,
        upstream: &dyn McpUpstream,
        now_unix_ms: u64,
    ) -> Result<Value> {
        if delegation.target_agent != env.agent_id || delegation.session_id != env.session_id {
            return Err(ProxyError::Forbidden(
                "A2A delegation binding mismatch (target_agent/session_id)".into(),
            ));
        }
        if delegation.tool != env.tool {
            return Err(ProxyError::Forbidden(
                "A2A delegation binding mismatch (tool)".into(),
            ));
        }
        if env.args_json.len() > MAX_BODY_BYTES {
            return Err(ProxyError::BadRequest("payload exceeds max size".into()));
        }
        let canonical_args = canonicalize_json_str(&env.args_json)
            .map_err(|e| ProxyError::BadRequest(format!("canonicalize failed: {e}")))?
            .to_canonical_json();
        if canonical_args != delegation.canonical_payload {
            return Err(ProxyError::Forbidden(
                "A2A delegation payload does not match tool args".into(),
            ));
        }
        verifier.verify_and_consume(delegation, now_unix_ms)?;
        self.handle_tool_call(env, upstream, now_unix_ms)
    }

    /// Execute one stateless 2026-07-28 MCP tool call through the full security pipeline.
    pub fn handle_tool_call(
        &mut self,
        env: &ToolCallEnvelope,
        upstream: &dyn McpUpstream,
        now_unix_ms: u64,
    ) -> Result<Value> {
        let start = Instant::now();
        let mut now_unix_ms = now_unix_ms;
        if env.args_json.len() > MAX_BODY_BYTES || env.schema_json.len() > MAX_BODY_BYTES {
            return Err(ProxyError::BadRequest("payload exceeds max size".into()));
        }
        for id_field in [&env.agent_id, &env.session_id, &env.tool] {
            if id_field.is_empty()
                // Longer than a receipt can hold: refuse before anything runs.
                || id_field.len() > 128
                || id_field.contains('\0')
                || id_field.chars().any(char::is_control)
                || caplane_core::scan_hidden_unicode(id_field).is_some()
            {
                return Err(ProxyError::BadRequest(
                    "invalid or unsafe agent_id/session_id/tool".into(),
                ));
            }
        }
        let canonical_val = canonicalize_json_str(&env.args_json)
            .map_err(|e| ProxyError::BadRequest(format!("canonicalize failed: {e}")))?;
        let canonical_args = canonical_val.to_canonical_json();

        // Persistent memory-write screening (evaluated up front so every receipt
        // for a rejected memory payload is redacted, including shadow-mode paths).
        let memory_rejection = if is_memory_write_tool(&env.tool) {
            screen_memory_write(&canonical_args).err()
        } else {
            None
        };
        let memory_fingerprint = memory_rejection
            .as_ref()
            .map(|_| memory_write_fingerprint(&canonical_args));
        // In digest mode the ledger hashes the real arguments and stores neither.
        let digest_only = self.ledger.args_digest_only();
        let args_for_receipt = match (&memory_rejection, &memory_fingerprint) {
            (Some(rejection), Some(fingerprint)) if !digest_only => json!({
                "args_redacted": true,
                "classification": "memory_write_quarantined",
                "reason_code": rejection.code,
                "fingerprint_sha256": fingerprint,
                "args_bytes": canonical_args.len(),
            })
            .to_string(),
            _ => canonical_args.clone(),
        };

        if self.mode == ProxyMode::Lockdown {
            let dur = start.elapsed().as_micros() as u64;
            let _ = self.ledger.record(
                &env.session_id,
                &env.agent_id,
                &env.tool,
                "deny_lockdown",
                "proxy in lockdown mode",
                self.mode.as_str(),
                &args_for_receipt,
                &fresh_nonce(&mut self.nonce_counter),
                now_unix_ms,
                dur,
            );
            return Err(ProxyError::Forbidden("proxy is in lockdown mode".into()));
        }

        // An active kill blocks in every mode. It runs before pins, rate limits
        // and approvals, so a killed call consumes no quota, approval or nonce.
        if self
            .gate
            .is_killed(&env.agent_id, &env.tool, &env.session_id)
        {
            let dur = start.elapsed().as_micros() as u64;
            let _ = self.ledger.record(
                &env.session_id,
                &env.agent_id,
                &env.tool,
                "deny",
                "kill switch active",
                self.mode.as_str(),
                &args_for_receipt,
                &fresh_nonce(&mut self.nonce_counter),
                now_unix_ms,
                dur,
            );
            return Err(ProxyError::Forbidden("kill switch active".into()));
        }

        if self.frozen && self.mode == ProxyMode::Enforce {
            let reason = "proxy frozen after a decoy tool call";
            let dur = start.elapsed().as_micros() as u64;
            let _ = self.ledger.record(
                &env.session_id,
                &env.agent_id,
                &env.tool,
                "deny_decoy",
                reason,
                self.mode.as_str(),
                &args_for_receipt,
                &fresh_nonce(&mut self.nonce_counter),
                now_unix_ms,
                dur,
            );
            return Err(ProxyError::Forbidden(reason.into()));
        }

        // A decoy never reaches the upstream, in any mode.
        if self.decoy_tools.contains(&env.tool) {
            let reason = "decoy tool called";
            self.frozen = true;
            let dur = start.elapsed().as_micros() as u64;
            let _ = self.ledger.record(
                &env.session_id,
                &env.agent_id,
                &env.tool,
                "deny_decoy",
                reason,
                self.mode.as_str(),
                &args_for_receipt,
                &fresh_nonce(&mut self.nonce_counter),
                now_unix_ms,
                dur,
            );
            return Err(ProxyError::Forbidden(reason.into()));
        }

        // Tool-schema SHA-256 hash pinning (rug-pull detection)
        if let Err(err) = self.pins.verify(&env.tool, &env.schema_json) {
            self.controls.record_denial(&env.agent_id, &env.session_id);
            let dur = start.elapsed().as_micros() as u64;
            let _ = self.ledger.record(
                &env.session_id,
                &env.agent_id,
                &env.tool,
                "block_rug_pull",
                &err.to_string(),
                self.mode.as_str(),
                &args_for_receipt,
                &fresh_nonce(&mut self.nonce_counter),
                now_unix_ms,
                dur,
            );
            if self.mode == ProxyMode::Enforce {
                return Err(err);
            }
        }

        // Rate limit, budget cap, and loop/anomaly circuit breaker
        let call_sig = format!("{}:{}", env.tool, canonical_args);
        if let Err(err) = self.controls.check_and_record_call(
            &env.agent_id,
            &env.session_id,
            &call_sig,
            env.est_tokens,
            env.est_microusd,
            now_unix_ms,
        ) {
            let dur = start.elapsed().as_micros() as u64;
            let _ = self.ledger.record(
                &env.session_id,
                &env.agent_id,
                &env.tool,
                "deny_limit",
                &err.to_string(),
                self.mode.as_str(),
                &args_for_receipt,
                &fresh_nonce(&mut self.nonce_counter),
                now_unix_ms,
                dur,
            );
            if self.mode == ProxyMode::Enforce {
                return Err(err);
            }
        }

        if let Some(ref rejection) = memory_rejection {
            self.controls.record_denial(&env.agent_id, &env.session_id);
            self.memory_quarantine.record(
                &canonical_args,
                rejection,
                &env.agent_id,
                &env.session_id,
                &env.tool,
                now_unix_ms,
            );
            let dur = start.elapsed().as_micros() as u64;
            let _ = self.ledger.record(
                &env.session_id,
                &env.agent_id,
                &env.tool,
                "deny_memory_screen",
                &rejection.detail,
                self.mode.as_str(),
                &args_for_receipt,
                &fresh_nonce(&mut self.nonce_counter),
                now_unix_ms,
                dur,
            );
            if self.mode == ProxyMode::Enforce {
                return Err(ProxyError::Forbidden(rejection.detail.clone()));
            }
        }

        // Policy + kill switch + taint + temporal gate
        let req = RequestContext {
            tool: env.tool.clone(),
            args: canonical_val,
        };
        let decision = self
            .gate
            .evaluate(&env.agent_id, &env.session_id, &req)
            .map_err(|e| ProxyError::BadRequest(e.to_string()))?;

        let mut allow_reason = decision.reason.clone();
        match decision.kind {
            DecisionKind::Allow => {
                self.controls.record_allow(&env.agent_id, &env.session_id);
            }
            DecisionKind::Deny => {
                self.controls.record_denial(&env.agent_id, &env.session_id);
                let dur = start.elapsed().as_micros() as u64;
                let _ = self.ledger.record(
                    &env.session_id,
                    &env.agent_id,
                    &env.tool,
                    "deny",
                    &decision.reason,
                    self.mode.as_str(),
                    &args_for_receipt,
                    &fresh_nonce(&mut self.nonce_counter),
                    now_unix_ms,
                    dur,
                );
                if self.mode == ProxyMode::Enforce {
                    return Err(ProxyError::Forbidden(decision.reason));
                }
            }
            DecisionKind::RequireApproval => {
                if let Some(tok) = &env.approval_token {
                    self.approvals.verify_and_consume(
                        tok,
                        &env.agent_id,
                        &env.session_id,
                        &env.tool,
                        &canonical_args,
                        now_unix_ms,
                    )?;
                    self.controls.record_allow(&env.agent_id, &env.session_id);
                } else {
                    let preview_source = if memory_rejection.is_some() {
                        "{\"args_redacted\":true}"
                    } else {
                        canonical_args.as_str()
                    };
                    let preview: String = preview_source.chars().take(200).collect();
                    let server_id = format!("apr-{:016x}", rand::random::<u64>());
                    let pending = PendingApproval {
                        approval_id: server_id,
                        session_id: env.session_id.clone(),
                        agent_id: env.agent_id.clone(),
                        tool: env.tool.clone(),
                        canonical_args_hash: crate::approvals::hash_canonical_args(&canonical_args),
                        canonical_args_preview: preview,
                        reason: decision.reason.clone(),
                        created_unix_ms: now_unix_ms,
                        expires_unix_ms: now_unix_ms.saturating_add(300_000),
                    };
                    // Shadow mode never blocks, so it must not fill the queue and fail on it.
                    // A hosted approval is not decided from the local queue.
                    if self.mode == ProxyMode::Enforce && self.hosted_approvals.is_none() {
                        self.approvals.enqueue(pending)?;
                    }
                    let dur = start.elapsed().as_micros() as u64;
                    let _ = self.ledger.record(
                        &env.session_id,
                        &env.agent_id,
                        &env.tool,
                        "step_up",
                        &decision.reason,
                        self.mode.as_str(),
                        &args_for_receipt,
                        &fresh_nonce(&mut self.nonce_counter),
                        now_unix_ms,
                        dur,
                    );
                    if self.mode == ProxyMode::Enforce {
                        let Some(hosted) = &self.hosted_approvals else {
                            return Err(ProxyError::StepUpRequired(decision.reason));
                        };
                        let waited = Instant::now();
                        let outcome = hosted.obtain(&ApprovalQuery {
                            agent_id: &env.agent_id,
                            session_id: &env.session_id,
                            tool: &env.tool,
                            canonical_args_json: &canonical_args,
                            now_unix_ms,
                        });
                        // Later receipts must not be stamped before the wait.
                        now_unix_ms =
                            now_unix_ms.saturating_add(waited.elapsed().as_millis() as u64);
                        match outcome {
                            Ok(approval_id) => {
                                self.controls.record_allow(&env.agent_id, &env.session_id);
                                allow_reason = format!("hosted approval {approval_id}");
                            }
                            Err(why) => {
                                self.controls.record_denial(&env.agent_id, &env.session_id);
                                let reason = format!("hosted approval not granted: {why}");
                                let _ = self.ledger.record(
                                    &env.session_id,
                                    &env.agent_id,
                                    &env.tool,
                                    "deny",
                                    &reason,
                                    self.mode.as_str(),
                                    &args_for_receipt,
                                    &fresh_nonce(&mut self.nonce_counter),
                                    now_unix_ms,
                                    start.elapsed().as_micros() as u64,
                                );
                                return Err(ProxyError::Forbidden(reason));
                            }
                        }
                    }
                }
            }
        }

        // Every forwarded call passes here. Taint before forwarding: a failed or
        // withheld reply may still have carried untrusted text to the client.
        if let Some(source) = self.untrusted_sources.get(&env.tool) {
            self.gate.record_read(&env.session_id, source);
        }

        // The upstream may have acted even when its reply is unusable, so a
        // failure is receipted too.
        let result = match upstream.call_tool(&env.tool, &canonical_args) {
            Ok(result) => result,
            Err(err) => {
                let dur = start.elapsed().as_micros() as u64;
                // `Forbidden` means it was stopped before leaving the proxy.
                let outcome = match err {
                    ProxyError::Forbidden(_) => "deny",
                    _ => "upstream_error",
                };
                self.ledger.record(
                    &env.session_id,
                    &env.agent_id,
                    &env.tool,
                    outcome,
                    &err.to_string(),
                    self.mode.as_str(),
                    &args_for_receipt,
                    &fresh_nonce(&mut self.nonce_counter),
                    now_unix_ms,
                    dur,
                )?;
                return Err(err);
            }
        };
        let mut result = result;
        let response_bytes = result.to_string();
        let flagged = crate::response::screen(&mut result);
        let dur = start.elapsed().as_micros() as u64;
        self.ledger.record(
            &env.session_id,
            &env.agent_id,
            &env.tool,
            "allow",
            &allow_reason,
            self.mode.as_str(),
            &args_for_receipt,
            &fresh_nonce(&mut self.nonce_counter),
            now_unix_ms,
            dur,
        )?;
        if let Some(phrase) = flagged {
            self.quarantined = self.quarantined.saturating_add(1);
            // Only the digest is kept: the reply itself is attacker text.
            let response_sha256 = hex::encode(Sha256::digest(response_bytes.as_bytes()));
            // Inline receipts have always carried this in `args`. Digest
            // receipts keep `args` for the call and add fields of their own.
            let (args, response) = if digest_only {
                (
                    args_for_receipt.clone(),
                    Some((response_sha256, response_bytes.len())),
                )
            } else {
                let evidence = json!({
                    "response_sha256": response_sha256,
                    "response_bytes": response_bytes.len(),
                });
                (evidence.to_string(), None)
            };
            let reason = format!("override phrase in tool reply: {phrase:?}");
            self.ledger.record_with_evidence(
                &env.session_id,
                &env.agent_id,
                &env.tool,
                "block_response",
                &reason,
                self.mode.as_str(),
                &args,
                &fresh_nonce(&mut self.nonce_counter),
                now_unix_ms,
                dur,
                response,
            )?;
            if self.mode == ProxyMode::Enforce {
                self.controls.record_denial(&env.agent_id, &env.session_id);
                return Err(ProxyError::Forbidden(format!(
                    "tool reply quarantined ({reason})"
                )));
            }
        }
        Ok(result)
    }

    /// Process a single stateless JSON-RPC line (`stdio` or HTTP body).
    pub fn handle_jsonrpc_str(
        &mut self,
        raw_json: &str,
        upstream: &dyn McpUpstream,
        now_unix_ms: u64,
    ) -> Value {
        if raw_json.len() > MAX_BODY_BYTES {
            return json!({
                "jsonrpc": "2.0",
                "id": null,
                "error": { "code": -32600, "message": "payload too large" }
            });
        }
        if !check_json_depth(raw_json, MAX_JSON_DEPTH) {
            return json!({
                "jsonrpc": "2.0",
                "id": null,
                "error": { "code": -32600, "message": "json nesting exceeds max depth" }
            });
        }
        let Ok(v) = serde_json::from_str::<Value>(raw_json) else {
            return json!({
                "jsonrpc": "2.0",
                "id": null,
                "error": { "code": -32700, "message": "parse error" }
            });
        };
        let id = v.get("id").cloned().unwrap_or(Value::Null);
        let method = v.get("method").and_then(|m| m.as_str()).unwrap_or("");
        // Notifications get no reply; `Null` tells the transport to send none.
        if v.get("id").is_none() && method.starts_with("notifications/") {
            return Value::Null;
        }
        match method {
            "ping" => json!({ "jsonrpc": "2.0", "id": id, "result": {} }),
            "tools/list" => self.mcp_list(id, upstream, now_unix_ms),
            "initialize" => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "protocolVersion": crate::mcp::protocol_version(
                        v.pointer("/params/protocolVersion").and_then(Value::as_str),
                    ),
                    "serverInfo": { "name": "khaquon-proxy", "version": env!("CARGO_PKG_VERSION") },
                    "capabilities": { "tools": { "stateless": true } }
                }
            }),
            "tools/call" => {
                let Some(params) = v.get("params") else {
                    return json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": { "code": -32602, "message": "missing params" }
                    });
                };
                // Standard MCP sends `name`; Khaquon's envelope sends `tool`.
                if params.get("tool").is_none() && params.get("name").is_some() {
                    return self.mcp_call(id, params, upstream, now_unix_ms);
                }
                let Ok(env) = serde_json::from_value::<ToolCallEnvelope>(params.clone()) else {
                    return json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": { "code": -32602, "message": "invalid tool call envelope" }
                    });
                };
                if let Err(e) = self.check_current_definition(&env, upstream, now_unix_ms) {
                    return json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": { "code": -32001, "message": e.to_string() }
                    });
                }
                match self.handle_tool_call(&env, upstream, now_unix_ms) {
                    Ok(res) => json!({ "jsonrpc": "2.0", "id": id, "result": res }),
                    Err(e) => json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": { "code": -32001, "message": e.to_string() }
                    }),
                }
            }
            _ => json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": -32601, "message": "method not found" }
            }),
        }
    }
}

/// Read a single LF-terminated line bounded to `max_bytes` raw bytes (prevents OOM).
fn read_line_bounded<R: BufRead>(
    reader: &mut R,
    max_bytes: usize,
) -> std::io::Result<Option<Vec<u8>>> {
    let mut buf = Vec::new();
    let n = reader
        .take((max_bytes.saturating_add(1)) as u64)
        .read_until(b'\n', &mut buf)?;
    if n == 0 {
        return Ok(None);
    }
    if buf.len() > max_bytes {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "line exceeds max length",
        ));
    }
    Ok(Some(buf))
}

/// Stateless stdio JSON-RPC loop wrapper with bounded line reads.
pub fn run_stdio_loop<R: BufRead, W: Write>(
    mut reader: R,
    mut writer: W,
    engine: &mut ProxyEngine,
    upstream: &dyn McpUpstream,
    now_unix_ms: u64,
) -> Result<()> {
    // Time has to advance, or the rate-limit window never slides.
    let started = Instant::now();
    while let Some(raw_line) = read_line_bounded(&mut reader, MAX_BODY_BYTES)
        .map_err(|e| ProxyError::BadRequest(e.to_string()))?
    {
        let line = std::str::from_utf8(&raw_line)
            .map_err(|_| ProxyError::BadRequest("invalid utf-8 in stdio line".into()))?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let now = now_unix_ms.saturating_add(started.elapsed().as_millis() as u64);
        let resp = engine.handle_jsonrpc_str(trimmed, upstream, now);
        if resp.is_null() {
            continue;
        }
        let s = serde_json::to_string(&resp).map_err(|e| ProxyError::Internal(e.to_string()))?;
        writer
            .write_all(s.as_bytes())
            .and_then(|_| writer.write_all(b"\n"))
            .and_then(|_| writer.flush())
            .map_err(|e| ProxyError::Internal(e.to_string()))?;
    }
    Ok(())
}

/// Time allowed to receive a whole request: line, headers and body.
const REQUEST_DEADLINE: Duration = Duration::from_secs(10);

/// A socket whose reads all count against one deadline. A per-read timeout alone
/// lets a client that sends a byte now and then hold a worker indefinitely.
struct DeadlineStream {
    stream: TcpStream,
    deadline: Instant,
}

impl Read for DeadlineStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let left = self
            .deadline
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::TimedOut))?;
        self.stream
            .set_read_timeout(Some(left.min(Duration::from_secs(5))))?;
        self.stream.read(buf)
    }
}

/// Handle a single bounded HTTP/1.1 connection for Streamable HTTP (`POST /mcp`, `GET /health`).
/// Rejects duplicate `Host`/`Origin`/`Content-Length`, any `Transfer-Encoding`, non-digit
/// `Content-Length`, invalid UTF-8 headers, and enforces read/write timeouts.
pub fn handle_http_connection(
    stream: TcpStream,
    engine: &Arc<Mutex<ProxyEngine>>,
    upstream: &Arc<dyn McpUpstream>,
) {
    handle_connection(stream, engine, upstream, None);
}

/// Longest a request waits for the engine while another call holds it.
/// Longer than one stuck call (a listing and the call), so that call's failure does
/// not fail the next one.
const LOCK_WAIT: Duration = Duration::from_secs(30);
/// Requests that may wait at once. The remaining connection slots stay free for
/// `/health` and refusals.
const MAX_WAITING: usize = 16;
const BUSY: &str = r#"{"jsonrpc":"2.0","id":null,"error":{"code":-32000,"message":"proxy busy with an earlier call; nothing was run"}}"#;

/// What the server keeps outside the engine lock.
pub(crate) struct Outside {
    pub guard: HostOriginGuard,
    pub waiting: AtomicUsize,
}

/// As `handle_http_connection`, with the Host/Origin guard copied out of the engine
/// so that refusals and `/health` never wait for it. True if the engine ran.
pub(crate) fn handle_connection(
    stream: TcpStream,
    engine: &Arc<Mutex<ProxyEngine>>,
    upstream: &Arc<dyn McpUpstream>,
    outside: Option<&Outside>,
) -> bool {
    let closing = stream.try_clone();
    let ran = serve_request(stream, engine, upstream, outside);
    if let Ok(closing) = closing {
        close_gracefully(closing);
    }
    ran
}

/// `None` if the engine stays busy or its lock is poisoned.
fn lock_engine<'a>(
    engine: &'a Mutex<ProxyEngine>,
    outside: Option<&Outside>,
) -> Option<std::sync::MutexGuard<'a, ProxyEngine>> {
    if let Ok(guard) = engine.try_lock() {
        return Some(guard);
    }
    struct Waiting<'w>(&'w AtomicUsize);
    impl Drop for Waiting<'_> {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::SeqCst);
        }
    }
    let _waiting = match outside {
        Some(o) => {
            let before = o.waiting.fetch_add(1, Ordering::SeqCst);
            let counted = Waiting(&o.waiting);
            if before >= MAX_WAITING {
                return None;
            }
            Some(counted)
        }
        None => None,
    };
    let deadline = Instant::now() + LOCK_WAIT;
    loop {
        match engine.try_lock() {
            Ok(guard) => return Some(guard),
            Err(std::sync::TryLockError::Poisoned(_)) => return None,
            Err(std::sync::TryLockError::WouldBlock) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(std::sync::TryLockError::WouldBlock) => return None,
        }
    }
}

/// Closing while input is unread makes some systems reset the connection, and the
/// client then loses the reply. So stop sending, and discard what is left for at
/// most one second and 64 KiB.
fn close_gracefully(mut stream: TcpStream) {
    let _ = stream.shutdown(std::net::Shutdown::Write);
    let _ = stream.set_read_timeout(Some(Duration::from_millis(200)));
    let deadline = Instant::now() + Duration::from_secs(1);
    let mut scratch = [0u8; 4096];
    let mut discarded = 0;
    while discarded < 64 * 1024 && Instant::now() < deadline {
        match stream.read(&mut scratch) {
            Ok(n) if n > 0 => discarded += n,
            _ => break,
        }
    }
}

fn serve_request(
    mut stream: TcpStream,
    engine: &Arc<Mutex<ProxyEngine>>,
    upstream: &Arc<dyn McpUpstream>,
    outside: Option<&Outside>,
) -> bool {
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    let mut reader = BufReader::new(match stream.try_clone() {
        Ok(stream) => DeadlineStream {
            stream,
            deadline: Instant::now() + REQUEST_DEADLINE,
        },
        Err(_) => return false,
    });
    let req_bytes = match read_line_bounded(&mut reader, 2048) {
        Ok(Some(b)) => b,
        Ok(None) => return false,
        Err(_) => {
            let _ = write_http(&mut stream, 400, r#"{"error":"bad request line"}"#);
            return false;
        }
    };
    let Ok(req_line) = std::str::from_utf8(&req_bytes) else {
        let _ = write_http(
            &mut stream,
            400,
            r#"{"error":"invalid utf-8 request line"}"#,
        );
        return false;
    };
    let parts: Vec<&str> = req_line.split_whitespace().collect();
    if parts.len() != 3 || !matches!(parts[2], "HTTP/1.1" | "HTTP/1.0") {
        let _ = write_http(&mut stream, 400, r#"{"error":"bad request line"}"#);
        return false;
    }
    let (method, path) = (parts[0], parts[1]);

    let mut header_bytes = 0usize;
    let mut host: Option<String> = None;
    let mut origin: Option<String> = None;
    let mut content_type: Option<String> = None;
    let mut content_len: Option<usize> = None;
    // Answered after the headers are read: closing with unread input can reset the
    // connection before the client sees the status.
    let mut too_large = false;
    loop {
        let h_bytes = match read_line_bounded(&mut reader, MAX_HEADER_BYTES) {
            Ok(Some(b)) => b,
            Ok(None) => break,
            Err(_) => {
                let _ = write_http(&mut stream, 431, r#"{"error":"header line too large"}"#);
                return false;
            }
        };
        if h_bytes == b"\r\n" || h_bytes == b"\n" {
            break;
        }
        header_bytes += h_bytes.len();
        if header_bytes > MAX_HEADER_BYTES {
            let _ = write_http(&mut stream, 431, r#"{"error":"headers too large"}"#);
            return false;
        }
        let Ok(h) = std::str::from_utf8(&h_bytes) else {
            let _ = write_http(&mut stream, 400, r#"{"error":"invalid utf-8 header"}"#);
            return false;
        };
        let Some((k, v)) = h.split_once(':') else {
            let _ = write_http(&mut stream, 400, r#"{"error":"malformed header"}"#);
            return false;
        };
        let kl = k.trim().to_ascii_lowercase();
        let val = v.trim();
        match kl.as_str() {
            "host" => {
                if host.is_some() {
                    let _ = write_http(&mut stream, 400, r#"{"error":"duplicate Host header"}"#);
                    return false;
                }
                host = Some(val.to_string());
            }
            "origin" => {
                if origin.is_some() {
                    let _ = write_http(&mut stream, 400, r#"{"error":"duplicate Origin header"}"#);
                    return false;
                }
                origin = Some(val.to_string());
            }
            "content-type" => {
                if content_type.is_some() {
                    let _ = write_http(
                        &mut stream,
                        400,
                        r#"{"error":"duplicate Content-Type header"}"#,
                    );
                    return false;
                }
                content_type = Some(val.to_string());
            }
            "transfer-encoding" => {
                let _ = write_http(
                    &mut stream,
                    400,
                    r#"{"error":"Transfer-Encoding not supported"}"#,
                );
                return false;
            }
            "content-length" => {
                if content_len.is_some() {
                    let _ = write_http(
                        &mut stream,
                        400,
                        r#"{"error":"duplicate Content-Length header"}"#,
                    );
                    return false;
                }
                if val.is_empty() || !val.bytes().all(|b| b.is_ascii_digit()) {
                    let _ = write_http(&mut stream, 400, r#"{"error":"invalid Content-Length"}"#);
                    return false;
                }
                match val.parse::<usize>() {
                    Ok(l) if l <= MAX_BODY_BYTES => content_len = Some(l),
                    _ => {
                        too_large = true;
                        content_len = Some(0);
                    }
                }
            }
            _ => {}
        }
    }

    if too_large {
        let _ = write_http(&mut stream, 413, r#"{"error":"body too large"}"#);
        return false;
    }

    // The body is read before any refusal: closing with unread input can reset the
    // connection before the client sees the status. It is capped at MAX_BODY_BYTES.
    let mut body = vec![0u8; content_len.unwrap_or(0)];
    if reader.read_exact(&mut body).is_err() {
        let _ = write_http(&mut stream, 400, r#"{"error":"incomplete body"}"#);
        return false;
    }
    let guard_res = match outside {
        Some(outside) => outside.guard.check(host.as_deref(), origin.as_deref()),
        None => {
            let Some(eng) = lock_engine(engine, outside) else {
                let _ = write_http(&mut stream, 503, BUSY);
                return false;
            };
            eng.host_origin_guard
                .check(host.as_deref(), origin.as_deref())
        }
    };
    if let Err(e) = guard_res {
        let body = json!({ "error": e.to_string() }).to_string();
        let _ = write_http(&mut stream, 403, &body);
        return false;
    }

    if method == "GET" && path == "/health" {
        let _ = write_http(
            &mut stream,
            200,
            r#"{"status":"ok","protocol":"2026-07-28"}"#,
        );
        return false;
    }
    // No server-initiated stream and no HTTP sessions.
    if path == "/mcp" && matches!(method, "GET" | "DELETE") {
        let _ = write_http(&mut stream, 405, r#"{"error":"method not allowed"}"#);
        return false;
    }
    if method != "POST" || path != "/mcp" {
        let _ = write_http(&mut stream, 404, r#"{"error":"not found"}"#);
        return false;
    }
    // Reject CORS-simple content types; POST /mcp must be application/json.
    if !content_type.as_deref().is_some_and(is_json_content_type) {
        let _ = write_http(
            &mut stream,
            415,
            r#"{"error":"POST /mcp requires Content-Type: application/json"}"#,
        );
        return false;
    }

    let Ok(body_str) = std::str::from_utf8(&body) else {
        let _ = write_http(&mut stream, 400, r#"{"error":"invalid utf-8"}"#);
        return false;
    };
    let resp_json = {
        let Some(mut eng) = lock_engine(engine, outside) else {
            let _ = write_http(&mut stream, 503, BUSY);
            return false;
        };
        // Stamp under the lock so receipt times never run backwards in a chain
        // when requests are concurrent (chain verification rejects that).
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        eng.handle_jsonrpc_str(body_str, upstream.as_ref(), now_ms)
    };
    let _ = if resp_json.is_null() {
        write_http(&mut stream, 202, "")
    } else {
        write_http(&mut stream, 200, &resp_json.to_string())
    };
    true
}

fn is_json_content_type(ct: &str) -> bool {
    ct.split(';')
        .next()
        .map(str::trim)
        .is_some_and(|mime| mime.eq_ignore_ascii_case("application/json"))
}

fn write_http(stream: &mut TcpStream, status: u16, json_body: &str) -> std::io::Result<()> {
    let reason = match status {
        200 => "OK",
        202 => "Accepted",
        405 => "Method Not Allowed",
        503 => "Service Unavailable",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        413 => "Payload Too Large",
        415 => "Unsupported Media Type",
        431 => "Request Header Fields Too Large",
        _ => "Internal Server Error",
    };
    let hdr = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        json_body.len()
    );
    stream.write_all(hdr.as_bytes())?;
    stream.write_all(json_body.as_bytes())?;
    stream.flush()
}

pub fn bind_loopback_http(addr: &str) -> Result<TcpListener> {
    let sa: std::net::SocketAddr = addr
        .parse()
        .map_err(|_| ProxyError::BadRequest(format!("invalid loopback bind addr: {addr}")))?;
    if !sa.ip().is_loopback() {
        return Err(ProxyError::Forbidden(format!(
            "refusing non-loopback bind addr: {addr}"
        )));
    }
    TcpListener::bind(sa).map_err(|e| ProxyError::Internal(format!("bind {addr}: {e}")))
}
