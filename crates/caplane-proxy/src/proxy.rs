use crate::a2a::{A2aDelegationVerifier, SignedA2aEnvelope};
use crate::adapters::{ProxyError, Result};
use crate::approvals::{ApprovalManager, ApprovalToken, PendingApproval};
use crate::auth::HostOriginGuard;
use crate::controls::{
    is_memory_write_tool, memory_write_fingerprint, screen_memory_write, MemoryQuarantineLedger,
    RateAndCircuitControls, ToolPinStore,
};
use crate::telemetry::ReceiptLedger;
use caplane_core::{canonicalize_json_str, DecisionKind, Gate, RequestContext};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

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

pub struct ProxyEngine {
    pub mode: ProxyMode,
    pub gate: Gate,
    pub pins: ToolPinStore,
    pub controls: RateAndCircuitControls,
    pub approvals: ApprovalManager,
    pub ledger: ReceiptLedger,
    pub memory_quarantine: MemoryQuarantineLedger,
    pub host_origin_guard: HostOriginGuard,
    nonce_counter: u64,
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
            ledger,
            memory_quarantine: MemoryQuarantineLedger::default(),
            host_origin_guard: HostOriginGuard::default(),
            nonce_counter: 0,
        }
    }

    fn next_nonce(&mut self, provided: &str) -> String {
        if !provided.is_empty() {
            return provided.to_string();
        }
        self.nonce_counter = self.nonce_counter.saturating_add(1);
        format!("n-{}", self.nonce_counter)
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
        if env.args_json.len() > MAX_BODY_BYTES || env.schema_json.len() > MAX_BODY_BYTES {
            return Err(ProxyError::BadRequest("payload exceeds max size".into()));
        }
        for id_field in [&env.agent_id, &env.session_id, &env.tool] {
            if id_field.is_empty()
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
        let nonce = self.next_nonce(&env.nonce);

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
        let args_for_receipt = match (&memory_rejection, &memory_fingerprint) {
            (Some(rejection), Some(fingerprint)) => json!({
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
                &nonce,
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
                &nonce,
                now_unix_ms,
                dur,
            );
            return Err(ProxyError::Forbidden("kill switch active".into()));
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
                &nonce,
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
                &nonce,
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
                &nonce,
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
                    &nonce,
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
                        args_for_receipt.as_str()
                    } else {
                        canonical_args.as_str()
                    };
                    let preview: String = preview_source.chars().take(200).collect();
                    let server_id = format!("apr-{:016x}", rand::random::<u64>());
                    self.approvals.enqueue(PendingApproval {
                        approval_id: server_id,
                        session_id: env.session_id.clone(),
                        agent_id: env.agent_id.clone(),
                        tool: env.tool.clone(),
                        canonical_args_hash: crate::approvals::hash_canonical_args(&canonical_args),
                        canonical_args_preview: preview,
                        reason: decision.reason.clone(),
                        created_unix_ms: now_unix_ms,
                        expires_unix_ms: now_unix_ms.saturating_add(300_000),
                    })?;
                    let dur = start.elapsed().as_micros() as u64;
                    let _ = self.ledger.record(
                        &env.session_id,
                        &env.agent_id,
                        &env.tool,
                        "step_up",
                        &decision.reason,
                        self.mode.as_str(),
                        &args_for_receipt,
                        &nonce,
                        now_unix_ms,
                        dur,
                    );
                    if self.mode == ProxyMode::Enforce {
                        return Err(ProxyError::StepUpRequired(decision.reason));
                    }
                }
            }
        }

        let result = upstream.call_tool(&env.tool, &canonical_args)?;
        let dur = start.elapsed().as_micros() as u64;
        self.ledger.record(
            &env.session_id,
            &env.agent_id,
            &env.tool,
            "allow",
            &decision.reason,
            self.mode.as_str(),
            &args_for_receipt,
            &nonce,
            now_unix_ms,
            dur,
        )?;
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
        match method {
            "initialize" => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "protocolVersion": MCP_PROTOCOL_VERSION,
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
                let Ok(env) = serde_json::from_value::<ToolCallEnvelope>(params.clone()) else {
                    return json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": { "code": -32602, "message": "invalid tool call envelope" }
                    });
                };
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
    while let Some(raw_line) = read_line_bounded(&mut reader, MAX_BODY_BYTES)
        .map_err(|e| ProxyError::BadRequest(e.to_string()))?
    {
        let line = std::str::from_utf8(&raw_line)
            .map_err(|_| ProxyError::BadRequest("invalid utf-8 in stdio line".into()))?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let resp = engine.handle_jsonrpc_str(trimmed, upstream, now_unix_ms);
        let s = serde_json::to_string(&resp).map_err(|e| ProxyError::Internal(e.to_string()))?;
        writer
            .write_all(s.as_bytes())
            .and_then(|_| writer.write_all(b"\n"))
            .and_then(|_| writer.flush())
            .map_err(|e| ProxyError::Internal(e.to_string()))?;
    }
    Ok(())
}

/// Handle a single bounded HTTP/1.1 connection for Streamable HTTP (`POST /mcp`, `GET /health`).
/// Rejects duplicate `Host`/`Origin`/`Content-Length`, any `Transfer-Encoding`, non-digit
/// `Content-Length`, invalid UTF-8 headers, and enforces read/write timeouts.
pub fn handle_http_connection(
    mut stream: TcpStream,
    engine: &Arc<Mutex<ProxyEngine>>,
    upstream: &Arc<dyn McpUpstream>,
) {
    let timeout = Some(std::time::Duration::from_secs(5));
    let _ = stream.set_read_timeout(timeout);
    let _ = stream.set_write_timeout(timeout);
    let mut reader = BufReader::new(match stream.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    });
    let req_bytes = match read_line_bounded(&mut reader, 2048) {
        Ok(Some(b)) => b,
        Ok(None) => return,
        Err(_) => {
            let _ = write_http(&mut stream, 400, r#"{"error":"bad request line"}"#);
            return;
        }
    };
    let Ok(req_line) = std::str::from_utf8(&req_bytes) else {
        let _ = write_http(
            &mut stream,
            400,
            r#"{"error":"invalid utf-8 request line"}"#,
        );
        return;
    };
    let parts: Vec<&str> = req_line.split_whitespace().collect();
    if parts.len() != 3 || !matches!(parts[2], "HTTP/1.1" | "HTTP/1.0") {
        let _ = write_http(&mut stream, 400, r#"{"error":"bad request line"}"#);
        return;
    }
    let (method, path) = (parts[0], parts[1]);

    let mut header_bytes = 0usize;
    let mut host: Option<String> = None;
    let mut origin: Option<String> = None;
    let mut content_type: Option<String> = None;
    let mut content_len: Option<usize> = None;
    loop {
        let h_bytes = match read_line_bounded(&mut reader, MAX_HEADER_BYTES) {
            Ok(Some(b)) => b,
            Ok(None) => break,
            Err(_) => {
                let _ = write_http(&mut stream, 431, r#"{"error":"header line too large"}"#);
                return;
            }
        };
        if h_bytes == b"\r\n" || h_bytes == b"\n" {
            break;
        }
        header_bytes += h_bytes.len();
        if header_bytes > MAX_HEADER_BYTES {
            let _ = write_http(&mut stream, 431, r#"{"error":"headers too large"}"#);
            return;
        }
        let Ok(h) = std::str::from_utf8(&h_bytes) else {
            let _ = write_http(&mut stream, 400, r#"{"error":"invalid utf-8 header"}"#);
            return;
        };
        let Some((k, v)) = h.split_once(':') else {
            let _ = write_http(&mut stream, 400, r#"{"error":"malformed header"}"#);
            return;
        };
        let kl = k.trim().to_ascii_lowercase();
        let val = v.trim();
        match kl.as_str() {
            "host" => {
                if host.is_some() {
                    let _ = write_http(&mut stream, 400, r#"{"error":"duplicate Host header"}"#);
                    return;
                }
                host = Some(val.to_string());
            }
            "origin" => {
                if origin.is_some() {
                    let _ = write_http(&mut stream, 400, r#"{"error":"duplicate Origin header"}"#);
                    return;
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
                    return;
                }
                content_type = Some(val.to_string());
            }
            "transfer-encoding" => {
                let _ = write_http(
                    &mut stream,
                    400,
                    r#"{"error":"Transfer-Encoding not supported"}"#,
                );
                return;
            }
            "content-length" => {
                if content_len.is_some() {
                    let _ = write_http(
                        &mut stream,
                        400,
                        r#"{"error":"duplicate Content-Length header"}"#,
                    );
                    return;
                }
                if val.is_empty() || !val.bytes().all(|b| b.is_ascii_digit()) {
                    let _ = write_http(&mut stream, 400, r#"{"error":"invalid Content-Length"}"#);
                    return;
                }
                match val.parse::<usize>() {
                    Ok(l) if l <= MAX_BODY_BYTES => content_len = Some(l),
                    _ => {
                        let _ = write_http(&mut stream, 413, r#"{"error":"body too large"}"#);
                        return;
                    }
                }
            }
            _ => {}
        }
    }

    let guard_res = {
        let Ok(eng) = engine.lock() else {
            let _ = write_http(&mut stream, 500, r#"{"error":"lock poisoned"}"#);
            return;
        };
        eng.host_origin_guard
            .check(host.as_deref(), origin.as_deref())
    };
    if let Err(e) = guard_res {
        let body = json!({ "error": e.to_string() }).to_string();
        let _ = write_http(&mut stream, 403, &body);
        return;
    }

    if method == "GET" && path == "/health" {
        let _ = write_http(
            &mut stream,
            200,
            r#"{"status":"ok","protocol":"2026-07-28"}"#,
        );
        return;
    }
    if method != "POST" || path != "/mcp" {
        let _ = write_http(&mut stream, 404, r#"{"error":"not found"}"#);
        return;
    }
    // Reject CORS-simple content types; POST /mcp must be application/json.
    if !content_type.as_deref().is_some_and(is_json_content_type) {
        let _ = write_http(
            &mut stream,
            415,
            r#"{"error":"POST /mcp requires Content-Type: application/json"}"#,
        );
        return;
    }

    let mut body = vec![0u8; content_len.unwrap_or(0)];
    if reader.read_exact(&mut body).is_err() {
        let _ = write_http(&mut stream, 400, r#"{"error":"incomplete body"}"#);
        return;
    }
    let Ok(body_str) = std::str::from_utf8(&body) else {
        let _ = write_http(&mut stream, 400, r#"{"error":"invalid utf-8"}"#);
        return;
    };
    let resp_json = {
        let Ok(mut eng) = engine.lock() else {
            let _ = write_http(&mut stream, 500, r#"{"error":"lock poisoned"}"#);
            return;
        };
        // Stamp under the lock so receipt times never run backwards in a chain
        // when requests are concurrent (chain verification rejects that).
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        eng.handle_jsonrpc_str(body_str, upstream.as_ref(), now_ms)
    };
    let _ = write_http(&mut stream, 200, &resp_json.to_string());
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
