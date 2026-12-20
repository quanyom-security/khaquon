use crate::adapters::{ProxyError, Result};
use caplane_receipts::Keypair;
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use subtle::ConstantTimeEq;

pub const MAX_PENDING_APPROVALS: usize = 512;
const APPROVAL_DOMAIN: &[u8] = b"KHAQUON-APPROVAL-V2\0";
const MAX_NONCE_LEN: usize = 128;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingApproval {
    pub approval_id: String,
    pub session_id: String,
    pub agent_id: String,
    pub tool: String,
    pub canonical_args_hash: String,
    pub canonical_args_preview: String,
    pub reason: String,
    pub created_unix_ms: u64,
    pub expires_unix_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApprovalToken {
    pub agent_id: String,
    pub session_id: String,
    pub tool: String,
    pub canonical_args_hash: String,
    pub nonce: String,
    pub issued_unix_ms: u64,
    pub expires_unix_ms: u64,
    pub signature_hex: String,
}

pub fn hash_canonical_args(canonical_args_json: &str) -> String {
    let mut h = Sha256::new();
    h.update(b"KHAQUON-ARGS-V1\0");
    h.update(canonical_args_json.as_bytes());
    hex::encode(h.finalize())
}

fn approval_preimage(
    agent_id: &str,
    session_id: &str,
    tool: &str,
    args_hash: &str,
    nonce: &str,
    issued_unix_ms: u64,
    expires_unix_ms: u64,
) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(APPROVAL_DOMAIN);
    for field in [agent_id, session_id, tool, args_hash, nonce] {
        out.extend_from_slice(&(field.len() as u64).to_be_bytes());
        out.extend_from_slice(field.as_bytes());
    }
    out.extend_from_slice(&issued_unix_ms.to_be_bytes());
    out.extend_from_slice(&expires_unix_ms.to_be_bytes());
    out
}

#[allow(clippy::too_many_arguments)]
pub fn sign_approval_token(
    signer: &Keypair,
    agent_id: &str,
    session_id: &str,
    tool: &str,
    canonical_args_json: &str,
    nonce: &str,
    issued_unix_ms: u64,
    ttl_ms: u64,
) -> Result<ApprovalToken> {
    if agent_id.is_empty()
        || session_id.is_empty()
        || tool.is_empty()
        || nonce.is_empty()
        || nonce.len() > MAX_NONCE_LEN
        || ttl_ms == 0
    {
        return Err(ProxyError::BadRequest(
            "invalid approval token fields".into(),
        ));
    }
    let expires_unix_ms = issued_unix_ms
        .checked_add(ttl_ms)
        .ok_or_else(|| ProxyError::BadRequest("approval TTL overflow".into()))?;
    let canonical_args_hash = hash_canonical_args(canonical_args_json);
    let msg = approval_preimage(
        agent_id,
        session_id,
        tool,
        &canonical_args_hash,
        nonce,
        issued_unix_ms,
        expires_unix_ms,
    );
    let signature_hex = signer.sign(&msg);
    Ok(ApprovalToken {
        agent_id: agent_id.to_string(),
        session_id: session_id.to_string(),
        tool: tool.to_string(),
        canonical_args_hash,
        nonce: nonce.to_string(),
        issued_unix_ms,
        expires_unix_ms,
        signature_hex,
    })
}

/// Bounded pending approval queue + expiring single-use nonce replay guard.
pub struct ApprovalManager {
    pending: BTreeMap<String, PendingApproval>,
    spent_nonces: BTreeMap<String, u64>,
    approver_pubkey_hex: String,
    max_pending: usize,
    max_spent_nonces: usize,
}

impl ApprovalManager {
    pub fn new(approver_pubkey_hex: String) -> Self {
        Self {
            pending: BTreeMap::new(),
            spent_nonces: BTreeMap::new(),
            approver_pubkey_hex,
            max_pending: MAX_PENDING_APPROVALS,
            max_spent_nonces: 100_000,
        }
    }

    pub fn prune_expired(&mut self, now_unix_ms: u64) {
        self.pending.retain(|_, v| v.expires_unix_ms >= now_unix_ms);
        self.spent_nonces.retain(|_, exp| *exp >= now_unix_ms);
    }

    pub fn enqueue(&mut self, item: PendingApproval) -> Result<()> {
        self.prune_expired(item.created_unix_ms);
        if self.pending.len() >= self.max_pending {
            return Err(ProxyError::LimitExceeded(
                "pending approval queue is full (fail closed)".into(),
            ));
        }
        self.pending.insert(item.approval_id.clone(), item);
        Ok(())
    }

    pub fn pending_count(&self) -> usize {
        self.pending.len()
    }

    /// Consume a single-use approval token bound to exact agent, session, tool,
    /// canonical args hash, nonce, and TTL.
    pub fn verify_and_consume(
        &mut self,
        token: &ApprovalToken,
        agent_id: &str,
        session_id: &str,
        tool: &str,
        canonical_args_json: &str,
        now_unix_ms: u64,
    ) -> Result<()> {
        self.prune_expired(now_unix_ms);
        if token.agent_id != agent_id {
            return Err(ProxyError::Forbidden("approval agent_id mismatch".into()));
        }
        if token.session_id != session_id {
            return Err(ProxyError::Forbidden("approval session_id mismatch".into()));
        }
        if token.tool != tool {
            return Err(ProxyError::Forbidden("approval tool mismatch".into()));
        }
        let expected_hash = hash_canonical_args(canonical_args_json);
        if !bool::from(
            token
                .canonical_args_hash
                .as_bytes()
                .ct_eq(expected_hash.as_bytes()),
        ) {
            return Err(ProxyError::Forbidden(
                "approval canonical args hash mismatch (arg-swap blocked)".into(),
            ));
        }
        if now_unix_ms < token.issued_unix_ms || now_unix_ms > token.expires_unix_ms {
            return Err(ProxyError::Forbidden(
                "approval token expired or not yet valid".into(),
            ));
        }
        if token.nonce.is_empty()
            || token.nonce.len() > MAX_NONCE_LEN
            || self.spent_nonces.contains_key(&token.nonce)
        {
            return Err(ProxyError::Forbidden(
                "approval token nonce invalid or replayed".into(),
            ));
        }
        let pk_bytes = hex::decode(&self.approver_pubkey_hex)
            .map_err(|_| ProxyError::Internal("bad approver pubkey hex".into()))?;
        let pk_arr: [u8; 32] = pk_bytes
            .try_into()
            .map_err(|_| ProxyError::Internal("bad approver pubkey len".into()))?;
        let vk = VerifyingKey::from_bytes(&pk_arr)
            .map_err(|_| ProxyError::Internal("invalid approver pubkey".into()))?;
        let sig_bytes = hex::decode(&token.signature_hex)
            .map_err(|_| ProxyError::Forbidden("bad approval signature hex".into()))?;
        let sig_arr: [u8; 64] = sig_bytes
            .try_into()
            .map_err(|_| ProxyError::Forbidden("bad approval signature len".into()))?;
        let sig = Signature::from_bytes(&sig_arr);
        let msg = approval_preimage(
            &token.agent_id,
            &token.session_id,
            &token.tool,
            &token.canonical_args_hash,
            &token.nonce,
            token.issued_unix_ms,
            token.expires_unix_ms,
        );
        vk.verify_strict(&msg, &sig)
            .map_err(|_| ProxyError::Forbidden("approval token signature invalid".into()))?;
        if self.spent_nonces.len() >= self.max_spent_nonces {
            return Err(ProxyError::LimitExceeded(
                "spent approval nonce store full (fail closed)".into(),
            ));
        }
        self.spent_nonces
            .insert(token.nonce.clone(), token.expires_unix_ms);
        Ok(())
    }
}
