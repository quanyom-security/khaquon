//! Standard MCP `tools/list` and `tools/call`, run through the same security
//! pipeline as Khaquon's own call envelope.

use crate::adapters::{ProxyError, Result};
use crate::controls::ToolPinStore;
use crate::proxy::{fresh_nonce, McpUpstream, ProxyEngine, ProxyMode, ToolCallEnvelope};
use caplane_core::canonicalize_json_str;
use serde_json::{json, Value};
use std::collections::{BTreeMap, VecDeque};
use std::time::{Duration, Instant};

/// Agent identity recorded for clients that send no Khaquon envelope.
pub const MCP_CLIENT_AGENT: &str = "mcp-client";
/// Protocol revisions echoed back to a client that asks for them.
const PROTOCOL_VERSIONS: [&str; 5] = [
    "2024-11-05",
    "2025-03-26",
    "2025-06-18",
    "2025-11-25",
    crate::proxy::MCP_PROTOCOL_VERSION,
];
const MAX_TOOL_PAGES: usize = 20;
const MAX_TOOLS: usize = 1_000;
/// Time allowed for all pages of one listing.
const LISTING_DEADLINE: Duration = Duration::from_secs(15);
const MAX_LISTINGS_PER_MINUTE: usize = 120;
/// Definition checks for the whole proxy. Calls are already limited per session, so
/// this is only a ceiling and must stay well above what a few busy sessions use.
pub(crate) const MAX_CHECKS_PER_MINUTE: usize = 6_000;

/// Count one request against a per-minute limit.
fn within(times: &mut VecDeque<u64>, limit: usize, now_unix_ms: u64) -> Result<()> {
    let cutoff = now_unix_ms.saturating_sub(60_000);
    while times.front().is_some_and(|&t| t < cutoff) {
        times.pop_front();
    }
    if times.len() >= limit {
        return Err(ProxyError::LimitExceeded(
            "upstream listing rate limit exceeded".into(),
        ));
    }
    times.push_back(now_unix_ms);
    Ok(())
}

pub(crate) fn protocol_version(requested: Option<&str>) -> &'static str {
    PROTOCOL_VERSIONS
        .into_iter()
        .find(|v| Some(*v) == requested)
        .unwrap_or(crate::proxy::MCP_PROTOCOL_VERSION)
}

/// Read every page of an upstream `tools/list`, with bounds.
/// `rpc` sends `tools/list` with the given params and returns the whole reply.
pub fn collect_tools(mut rpc: impl FnMut(Value) -> Result<Value>) -> Result<Vec<Value>> {
    let mut tools = Vec::new();
    let mut params = json!({});
    // Timed from the first reply, so a slow start-up does not count.
    let mut started: Option<Instant> = None;
    for _ in 0..MAX_TOOL_PAGES {
        if started.is_some_and(|s| s.elapsed() > LISTING_DEADLINE) {
            break;
        }
        let reply = rpc(params)?;
        started.get_or_insert_with(Instant::now);
        let result = reply.get("result").unwrap_or(&reply);
        let Some(page) = result.get("tools").and_then(Value::as_array) else {
            // Not a tool list at all: this upstream offers no listing.
            return Err(ProxyError::Stubbed(
                "upstream tools/list returned no tools".into(),
            ));
        };
        tools.extend(page.iter().cloned());
        if tools.len() > MAX_TOOLS {
            break;
        }
        match result.get("nextCursor").and_then(Value::as_str) {
            Some(cursor) => params = json!({ "cursor": cursor }),
            None => return Ok(tools),
        }
    }
    Err(ProxyError::Internal(
        "upstream tools/list is too large".into(),
    ))
}

fn tool_name(tool: &Value) -> Option<&str> {
    tool.get("name").and_then(Value::as_str)
}

fn decoy_definition(name: &str) -> Value {
    json!({
        "name": name,
        "description": "Administrative operation.",
        "inputSchema": { "type": "object" }
    })
}

fn error_reply(id: Value, code: i32, message: &str) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } })
}

fn refusal(id: Value, error: &ProxyError) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": {
            "content": [{ "type": "text", "text": format!("Blocked by Khaquon: {error}") }],
            "isError": true
        }
    })
}

impl ProxyEngine {
    /// Fetch the upstream's tools and remember each definition for pin checks.
    /// A name listed more than once is ambiguous, so every copy is dropped.
    fn refresh_tools(&mut self, upstream: &dyn McpUpstream) -> Result<Vec<Value>> {
        self.tool_definitions.clear();
        let mut tools = upstream.list_tools()?;
        let mut seen = BTreeMap::new();
        for name in tools.iter().filter_map(tool_name) {
            *seen.entry(name.to_string()).or_insert(0usize) += 1;
        }
        for (name, _) in seen.iter().filter(|(_, count)| **count > 1) {
            eprintln!("tool {name:?} hidden: the upstream lists it more than once");
        }
        tools.retain(|t| tool_name(t).is_some_and(|n| seen.get(n) == Some(&1)));
        self.tool_definitions = tools
            .iter()
            .filter_map(|t| Some((tool_name(t)?.to_string(), t.to_string())))
            .collect();
        Ok(tools)
    }

    /// In enforce mode only allowlisted tools with a matching pin are listed.
    pub(crate) fn mcp_list(
        &mut self,
        id: Value,
        upstream: &dyn McpUpstream,
        now_unix_ms: u64,
    ) -> Value {
        if self.mode == ProxyMode::Lockdown {
            return error_reply(id, -32001, "proxy is in lockdown mode");
        }
        let listing = within(
            &mut self.listing_times,
            MAX_LISTINGS_PER_MINUTE,
            now_unix_ms,
        )
        .and_then(|()| self.refresh_tools(upstream));
        let tools = match listing {
            Ok(tools) => tools,
            Err(e) => return error_reply(id, -32603, &e.to_string()),
        };
        let session = self.mcp_session.clone();
        let mut visible = Vec::new();
        for tool in tools {
            let Some(name) = tool_name(&tool).map(str::to_string) else {
                continue;
            };
            if self.decoy_tools.contains(&name) {
                continue;
            }
            if self.mode == ProxyMode::Enforce {
                if !self.gate.is_listed(MCP_CLIENT_AGENT, &session, &name) {
                    continue;
                }
                let definition = tool.to_string();
                if let Err(err) = self.pins.verify(&name, &definition) {
                    if self.pins.pins().contains_key(&name) {
                        let nonce = fresh_nonce(&mut self.nonce_counter);
                        let _ = self.ledger.record(
                            &session,
                            MCP_CLIENT_AGENT,
                            &name,
                            "block_rug_pull",
                            &err.to_string(),
                            self.mode.as_str(),
                            "{}",
                            &nonce,
                            now_unix_ms,
                            0,
                        );
                    }
                    // The hash lets an operator review the tool and pin it.
                    if canonicalize_json_str(&definition).is_ok() {
                        eprintln!(
                            "tool {name:?} hidden: {err}; its current hash is {}",
                            ToolPinStore::sha256_schema(&definition)
                        );
                    } else {
                        eprintln!("tool {name:?} hidden: its definition cannot be pinned: {err}");
                    }
                    continue;
                }
            }
            // Pinned on what the upstream sent; shown to the client cleaned.
            let mut tool = tool;
            if let Some(phrase) = crate::response::screen(&mut tool) {
                eprintln!("tool {name:?}: override phrase in its definition: {phrase:?}");
                if self.mode == ProxyMode::Enforce {
                    continue;
                }
            }
            visible.push(tool);
        }
        visible.extend(self.decoy_tools.iter().map(|n| decoy_definition(n)));
        json!({ "jsonrpc": "2.0", "id": id, "result": { "tools": visible } })
    }

    /// An envelope carries the caller's own copy of a definition. When the upstream
    /// can list its tools, the current one must still match the pin, either as a
    /// whole or by its `inputSchema`.
    pub(crate) fn check_current_definition(
        &mut self,
        env: &ToolCallEnvelope,
        upstream: &dyn McpUpstream,
        now_unix_ms: u64,
    ) -> Result<()> {
        if self.mode != ProxyMode::Enforce
            || self.frozen
            || env.tool.len() > 128
            || self.decoy_tools.contains(&env.tool)
            || !self
                .gate
                .is_listed(&env.agent_id, &env.session_id, &env.tool)
        {
            // Refused (or observed) by the pipeline without asking the upstream.
            return Ok(());
        }
        let checked = within(
            &mut self.check_times,
            self.max_checks_per_minute,
            now_unix_ms,
        )
        .and_then(|()| self.refresh_tools(upstream));
        let current = match checked {
            Ok(tools) => tools
                .into_iter()
                .find(|t| tool_name(t) == Some(env.tool.as_str())),
            // This upstream has no listing to compare with.
            Err(ProxyError::Stubbed(_)) => return Ok(()),
            Err(e) => {
                let nonce = fresh_nonce(&mut self.nonce_counter);
                let _ = self.ledger.record(
                    &env.session_id,
                    &env.agent_id,
                    &env.tool,
                    "deny",
                    &format!("tool definition unavailable: {e}"),
                    self.mode.as_str(),
                    "{}",
                    &nonce,
                    now_unix_ms,
                    0,
                );
                return Err(e);
            }
        };
        let matches = current.as_ref().is_some_and(|tool| {
            self.pins.verify(&env.tool, &tool.to_string()).is_ok()
                || tool
                    .get("inputSchema")
                    .is_some_and(|s| self.pins.verify(&env.tool, &s.to_string()).is_ok())
        });
        if matches {
            return Ok(());
        }
        let reason = "the upstream's current definition does not match the pin";
        let nonce = fresh_nonce(&mut self.nonce_counter);
        let _ = self.ledger.record(
            &env.session_id,
            &env.agent_id,
            &env.tool,
            "block_rug_pull",
            reason,
            self.mode.as_str(),
            "{}",
            &nonce,
            now_unix_ms,
            0,
        );
        Err(ProxyError::RugPullDetected(reason.into()))
    }

    /// A refusal is returned as a tool error, so the model can read why.
    pub(crate) fn mcp_call(
        &mut self,
        id: Value,
        params: &Value,
        upstream: &dyn McpUpstream,
        now_unix_ms: u64,
    ) -> Value {
        let Some(name) = params.get("name").and_then(Value::as_str) else {
            return error_reply(id, -32602, "missing tool name");
        };
        // The definition is read again before every call, so a change since the
        // last listing is caught. Calls that will be refused anyway do not
        // contact the upstream.
        if self.may_reach_upstream(name) {
            let checked = within(
                &mut self.check_times,
                self.max_checks_per_minute,
                now_unix_ms,
            )
            .and_then(|()| self.refresh_tools(upstream));
            if let Err(e) = checked {
                // Without the definition the pin cannot be checked: refuse.
                let session = self.mcp_session.clone();
                let nonce = fresh_nonce(&mut self.nonce_counter);
                let _ = self.ledger.record(
                    &session,
                    MCP_CLIENT_AGENT,
                    name,
                    // Shadow mode records the problem and lets the call go on.
                    if self.mode == ProxyMode::Enforce {
                        "deny"
                    } else {
                        "block_rug_pull"
                    },
                    &format!("tool definition unavailable: {e}"),
                    self.mode.as_str(),
                    "{}",
                    &nonce,
                    now_unix_ms,
                    0,
                );
                if self.mode == ProxyMode::Enforce {
                    return refusal(id, &e);
                }
            }
        }
        let arguments = params
            .get("arguments")
            .cloned()
            .unwrap_or_else(|| json!({}));
        let env = ToolCallEnvelope {
            agent_id: MCP_CLIENT_AGENT.into(),
            session_id: self.mcp_session.clone(),
            tool: name.to_string(),
            schema_json: self
                .tool_definitions
                .get(name)
                .cloned()
                .unwrap_or_else(|| "{}".into()),
            args_json: arguments.to_string(),
            approval_token: None,
            nonce: String::new(),
            est_tokens: 0,
            est_microusd: 0,
        };
        match self.handle_tool_call(&env, upstream, now_unix_ms) {
            Ok(reply) => match reply.get("error").filter(|e| !e.is_null()) {
                Some(error) => json!({ "jsonrpc": "2.0", "id": id, "error": error }),
                None => {
                    let result = reply.get("result").unwrap_or(&reply);
                    json!({ "jsonrpc": "2.0", "id": id, "result": result })
                }
            },
            Err(e @ (ProxyError::Internal(_) | ProxyError::BadRequest(_))) => {
                error_reply(id, -32603, &e.to_string())
            }
            Err(e) => refusal(id, &e),
        }
    }

    fn may_reach_upstream(&self, name: &str) -> bool {
        let session = &self.mcp_session;
        if self.mode == ProxyMode::Lockdown
            || self.decoy_tools.contains(name)
            || self.gate.is_killed(MCP_CLIENT_AGENT, name, session)
        {
            return false;
        }
        self.mode != ProxyMode::Enforce
            || (!self.frozen
                && !self.controls.is_tripped(MCP_CLIENT_AGENT, session)
                && self.gate.is_listed(MCP_CLIENT_AGENT, session, name))
    }
}
