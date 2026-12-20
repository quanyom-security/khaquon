use crate::adapters::{ProxyError, Result};
use caplane_receipts::v2::{
    chain_prev_hash_v2, issue_receipt_v2, ActorKind, ChainCheckpoint, ReceiptV2,
};
use caplane_receipts::Keypair;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OtelSpan {
    pub trace_id: String,
    pub span_name: String,
    pub session_id: String,
    pub agent_id: String,
    pub tool: String,
    pub decision: String,
    pub mode: String,
    pub duration_us: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SiemEvent {
    pub schema: String,
    pub product: String,
    pub timestamp_unix_ms: u64,
    pub event_kind: String,
    pub severity: String,
    pub session_id: String,
    pub agent_id: String,
    pub tool: String,
    pub decision: String,
    pub reason: String,
    pub receipt_event_hash: String,
}

/// Live ReceiptV2 hash-chaining ledger with SIEM JSONL and checkpoint export.
pub struct ReceiptLedger {
    signer: Keypair,
    key_id: String,
    prev_hash_by_session: BTreeMap<String, String>,
    terminal_event_hash_by_session: BTreeMap<String, String>,
    seq_by_session: BTreeMap<String, u64>,
    pub receipts: Vec<ReceiptV2>,
    pub siem_events: Vec<SiemEvent>,
    pub spans: Vec<OtelSpan>,
}

impl ReceiptLedger {
    pub fn new(signer: Keypair, key_id: String) -> Self {
        Self {
            signer,
            key_id,
            prev_hash_by_session: BTreeMap::new(),
            terminal_event_hash_by_session: BTreeMap::new(),
            seq_by_session: BTreeMap::new(),
            receipts: Vec::new(),
            siem_events: Vec::new(),
            spans: Vec::new(),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record(
        &mut self,
        session_id: &str,
        agent_id: &str,
        tool: &str,
        decision: &str,
        reason: &str,
        mode: &str,
        canonical_args_json: &str,
        nonce: &str,
        issued_unix_ms: u64,
        duration_us: u64,
    ) -> Result<ReceiptV2> {
        let prev = self
            .prev_hash_by_session
            .get(session_id)
            .cloned()
            .unwrap_or_else(|| "GENESIS".into());
        let seq = self.seq_by_session.get(session_id).copied().unwrap_or(0) + 1;
        let payload = serde_json::json!({
            "agent": agent_id,
            "args": canonical_args_json,
            "decision": decision,
            "mode": mode,
            "reason": reason,
            "tool": tool,
        })
        .to_string();
        let receipt = issue_receipt_v2(
            &self.signer,
            &self.key_id,
            &prev,
            seq,
            session_id,
            nonce,
            issued_unix_ms,
            ActorKind::Agent,
            &payload,
        )
        .map_err(|e| ProxyError::Internal(e.to_string()))?;

        self.prev_hash_by_session
            .insert(session_id.to_string(), chain_prev_hash_v2(&receipt));
        self.terminal_event_hash_by_session
            .insert(session_id.to_string(), receipt.event_hash.clone());
        self.seq_by_session.insert(session_id.to_string(), seq);

        let severity = if decision.starts_with("deny") || decision.starts_with("block") {
            "high"
        } else if decision == "step_up" {
            "medium"
        } else {
            "low"
        };
        self.siem_events.push(SiemEvent {
            schema: "khaquon.siem.v1".into(),
            product: "Khaquon".into(),
            timestamp_unix_ms: issued_unix_ms,
            event_kind: "mcp_tool_call".into(),
            severity: severity.into(),
            session_id: session_id.to_string(),
            agent_id: agent_id.to_string(),
            tool: tool.to_string(),
            decision: decision.to_string(),
            reason: reason.to_string(),
            receipt_event_hash: receipt.event_hash.clone(),
        });
        self.spans.push(OtelSpan {
            trace_id: receipt.event_hash.chars().take(32).collect(),
            span_name: format!("mcp.tools/call.{tool}"),
            session_id: session_id.to_string(),
            agent_id: agent_id.to_string(),
            tool: tool.to_string(),
            decision: decision.to_string(),
            mode: mode.to_string(),
            duration_us,
        });
        self.receipts.push(receipt.clone());
        Ok(receipt)
    }

    pub fn checkpoint_for_session(&self, session_id: &str) -> Option<ChainCheckpoint> {
        let len = self.seq_by_session.get(session_id).copied()?;
        let term = self.terminal_event_hash_by_session.get(session_id)?.clone();
        Some(ChainCheckpoint {
            expected_len: len as usize,
            expected_terminal_event_hash: term,
        })
    }

    pub fn export_siem_jsonl(&self) -> Result<String> {
        let mut out = String::new();
        for ev in &self.siem_events {
            let line =
                serde_json::to_string(ev).map_err(|e| ProxyError::Internal(e.to_string()))?;
            out.push_str(&line);
            out.push('\n');
        }
        Ok(out)
    }
}
