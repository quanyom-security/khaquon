use crate::adapters::{ProxyError, Result};
use caplane_receipts::v2::{
    chain_prev_hash_v2, issue_receipt_v2, ActorKind, ChainCheckpoint, ReceiptV2,
};
use caplane_receipts::Keypair;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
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

/// Arguments are inlined only up to this payload size.
const MAX_INLINE_PAYLOAD: usize = 32 * 1024;

/// Most SIEM events, and most spans, kept in memory. The oldest are dropped.
pub const MAX_BUFFERED_RECORDS: usize = 10_000;

/// Append, dropping the oldest tenth when full so most appends move nothing.
fn push_capped<T>(buffer: &mut Vec<T>, item: T) {
    if buffer.len() >= MAX_BUFFERED_RECORDS {
        let keep = MAX_BUFFERED_RECORDS - MAX_BUFFERED_RECORDS / 10;
        buffer.drain(..buffer.len() - keep);
    }
    buffer.push(item);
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
    log_path: Option<std::path::PathBuf>,
    args_digest_only: bool,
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
            log_path: None,
            args_digest_only: false,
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
        self.record_with_evidence(
            session_id,
            agent_id,
            tool,
            decision,
            reason,
            mode,
            canonical_args_json,
            nonce,
            issued_unix_ms,
            duration_us,
            None,
        )
    }

    /// Record only a SHA-256 and byte length of the arguments from now on.
    pub fn set_args_digest_only(&mut self, on: bool) {
        self.args_digest_only = on;
    }

    pub fn args_digest_only(&self) -> bool {
        self.args_digest_only
    }

    /// As `record`, with the digest and size of a withheld reply as fields of
    /// their own.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn record_with_evidence(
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
        response: Option<(String, usize)>,
    ) -> Result<ReceiptV2> {
        let prev = self
            .prev_hash_by_session
            .get(session_id)
            .cloned()
            .unwrap_or_else(|| "GENESIS".into());
        let seq = self.seq_by_session.get(session_id).copied().unwrap_or(0) + 1;
        let mut body = serde_json::json!({
            "agent": agent_id,
            "args": canonical_args_json,
            "decision": decision,
            "mode": mode,
            "reason": reason,
            "tool": tool,
        });
        if let Some((sha256, bytes)) = response {
            body["response_sha256"] = sha256.into();
            body["response_bytes"] = bytes.into();
        }
        let mut payload = body.to_string();
        // A receipt has a size limit below the proxy's request limit. A call must
        // never go unrecorded, so large arguments are recorded by their digest.
        // The same form is used for every receipt when digests are asked for.
        if self.args_digest_only || payload.len() > MAX_INLINE_PAYLOAD {
            // Separate fields, so a caller's arguments cannot imitate the digest.
            body["args"] = serde_json::Value::Null;
            body["args_sha256"] =
                hex::encode(Sha256::digest(canonical_args_json.as_bytes())).into();
            body["args_bytes"] = canonical_args_json.len().into();
            payload = body.to_string();
        }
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
        let event = SiemEvent {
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
        };
        push_capped(&mut self.siem_events, event);
        let span = OtelSpan {
            trace_id: receipt.event_hash.chars().take(32).collect(),
            span_name: format!("mcp.tools/call.{tool}"),
            session_id: session_id.to_string(),
            agent_id: agent_id.to_string(),
            tool: tool.to_string(),
            decision: decision.to_string(),
            mode: mode.to_string(),
            duration_us,
        };
        push_capped(&mut self.spans, span);
        self.receipts.push(receipt.clone());
        if let Some(ref log_path) = self.log_path {
            append_receipt_jsonl(log_path, &receipt)?;
        }
        Ok(receipt)
    }

    pub fn set_receipt_log_path(&mut self, path: std::path::PathBuf) {
        self.log_path = Some(path);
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

/// Append one signed `ReceiptV2` JSON line with safe Unix permissions (`0o600`) and `sync_all()`.
pub fn append_receipt_jsonl(path: &std::path::Path, receipt: &ReceiptV2) -> Result<()> {
    use std::io::Write;
    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts
        .open(path)
        .map_err(|e| ProxyError::Internal(format!("open receipt log: {e}")))?;
    let line = serde_json::to_string(receipt).map_err(|e| ProxyError::Internal(e.to_string()))?;
    file.write_all(line.as_bytes())
        .and_then(|_| file.write_all(b"\n"))
        .and_then(|_| file.sync_all())
        .map_err(|e| ProxyError::Internal(format!("write receipt log: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use caplane_receipts::v2::verify_chain_with_checkpoint_v2;

    fn record(ledger: &mut ReceiptLedger, nonce: &str) {
        let done = ledger.record(
            "s", "a", "t", "allow", "ok", "enforce", "{}", nonce, 1_000, 1,
        );
        assert!(done.is_ok(), "{done:?}");
    }

    #[test]
    fn full_buffers_drop_the_oldest_and_keep_the_receipt_chain() {
        let signer = Keypair::from_seed_32([7u8; 32]);
        let pubkey = signer.verifying_key_hex();
        let mut ledger = ReceiptLedger::new(signer, "test".into());
        record(&mut ledger, "n-1");
        let (mut event, span) = (ledger.siem_events[0].clone(), ledger.spans[0].clone());
        ledger.siem_events = vec![event.clone(); MAX_BUFFERED_RECORDS];
        ledger.spans = vec![span; MAX_BUFFERED_RECORDS];
        event.reason = "second oldest".into();
        ledger.siem_events[MAX_BUFFERED_RECORDS / 10] = event;

        record(&mut ledger, "n-2");

        let kept = MAX_BUFFERED_RECORDS - MAX_BUFFERED_RECORDS / 10 + 1;
        assert_eq!(ledger.siem_events.len(), kept);
        assert_eq!(ledger.spans.len(), kept);
        assert_eq!(ledger.siem_events[0].reason, "second oldest");
        assert_eq!(
            ledger.siem_events[kept - 1].receipt_event_hash,
            ledger.receipts[1].event_hash
        );
        let checkpoint = ledger.checkpoint_for_session("s");
        assert!(checkpoint.is_some_and(|cp| verify_chain_with_checkpoint_v2(
            &ledger.receipts,
            &pubkey,
            "GENESIS",
            "s",
            &cp
        )
        .is_ok()));
    }
}
