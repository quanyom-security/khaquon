//! Hardened Agent-to-Agent (A2A) delegation verifier (Phase 6 / QYM-053).
//!
//! Enforces fail-closed invariants across multi-agent delegation hops:
//! 1. Ed25519 signature over domain-separated canonical preimage (`CAPLANE-A2A-V1\0`)
//! 2. Trusted caller public-key registry (`agent_id -> lowercase 64-hex Ed25519 pubkey`)
//! 3. Bounded validity window (`issued_at <= now < expires_at`, TTL <= 1 hour)
//! 4. Strict hop limit (`1 <= current_hop <= max_hops <= 8`)
//! 5. Cycle prevention via `lineage`
//! 6. Strict scope attenuation (`scope` non-empty subset of `parent_scope`)
//! 7. Scope-to-tool authorization: at least one granted scope must authorize the
//!    signed `tool` (exact tool name, `tool:<name>`, or `<resource>:<action>` matching
//!    `<resource>.<action>` / shared separator forms)
//! 8. Multi-hop chain linkage: hop > 1 must reference a parent envelope already
//!    verified by this verifier and match its target/scope/lineage/hop/max_hops/TTL
//! 9. Single-use `(session_id, caller_agent, nonce)` replay cache (bounded, fail-closed,
//!    pruned after expiry)
//! 10. Hidden/bidi Unicode and control-character rejection on all identity/scope fields

use crate::adapters::{ProxyError, Result};
use caplane_core::{canonicalize_json_str, scan_hidden_unicode};
use caplane_receipts::Keypair;
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use subtle::ConstantTimeEq;

pub const A2A_DOMAIN: &[u8] = b"CAPLANE-A2A-V1\0";
pub const MAX_A2A_HOPS: u8 = 8;
pub const MAX_A2A_TTL_MS: u64 = 3_600_000;
const MAX_ID_LEN: usize = 128;
const MAX_SCOPES: usize = 64;
const MAX_SEEN_NONCES: usize = 50_000;
const MAX_VERIFIED_ENVELOPES: usize = 50_000;
const MAX_PAYLOAD_LEN: usize = 64 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedA2aEnvelope {
    pub caller_agent: String,
    pub target_agent: String,
    pub session_id: String,
    pub task_id: String,
    pub tool: String,
    pub parent_scope: Vec<String>,
    pub scope: Vec<String>,
    pub lineage: Vec<String>,
    pub max_hops: u8,
    /// SHA-256 hex of the parent envelope's `sig_hex` for hop > 1; `None` only on hop 1.
    pub parent_sig_sha256: Option<String>,
    pub current_hop: u8,
    pub nonce: String,
    pub issued_at_unix_ms: u64,
    pub expires_at_unix_ms: u64,
    pub canonical_payload: String,
    pub payload_sha256: String,
    pub caller_pubkey_hex: String,
    pub sig_hex: String,
}

fn check_clean_field(name: &str, value: &str) -> Result<()> {
    if value.is_empty() || value.len() > MAX_ID_LEN {
        return Err(ProxyError::BadRequest(format!("A2A invalid {name} length")));
    }
    if value.chars().any(char::is_control) || scan_hidden_unicode(value).is_some() {
        return Err(ProxyError::BadRequest(format!(
            "A2A unsafe characters in {name}"
        )));
    }
    Ok(())
}

fn is_lower_hex(s: &str, expected_len: usize) -> bool {
    s.len() == expected_len
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

/// Check whether a granted A2A scope authorizes a concrete tool.
///
/// Accepted forms (fail-closed, no wildcards):
/// - exact tool name (`fs.read` -> `fs.read`)
/// - explicit tool prefix (`tool:fs.read`)
/// - `<resource>:<action>` where the tool splits into the same resource/action
///   on the last `.`, `:`, `/`, `_`, or `-` separator (for example `fs:read`
///   authorizes `fs.read`, `memory:write` authorizes `memory.write`).
pub fn scope_authorizes_tool(scope: &str, tool: &str) -> bool {
    if scope.is_empty() || tool.is_empty() || scope.len() > MAX_ID_LEN || tool.len() > MAX_ID_LEN {
        return false;
    }
    if scope.contains('*') || tool.contains('*') {
        return false;
    }
    if scope == tool || scope == format!("tool:{tool}") {
        return true;
    }
    let Some((scope_resource, scope_action)) = scope.split_once(':') else {
        return false;
    };
    if scope_resource.is_empty() || scope_action.is_empty() || scope_action.contains(':') {
        return false;
    }
    let mut parts = tool.rsplitn(2, ['.', ':', '/', '_', '-']);
    let Some(tool_action) = parts.next() else {
        return false;
    };
    let Some(tool_resource) = parts.next() else {
        return false;
    };
    if tool_resource.is_empty() || tool_action.is_empty() {
        return false;
    }
    scope_resource.eq_ignore_ascii_case(tool_resource)
        && scope_action.eq_ignore_ascii_case(tool_action)
}

/// Length-prefix every field so no two distinct envelopes can share a preimage
/// (for example `scope=["a,b"]` vs `scope=["a","b"]`).
fn push_field(buf: &mut Vec<u8>, label: &str, value: &[u8]) {
    buf.extend_from_slice(label.as_bytes());
    buf.push(b'=');
    buf.extend_from_slice(&(value.len() as u64).to_be_bytes());
    buf.push(b':');
    buf.extend_from_slice(value);
    buf.push(b'\n');
}

fn push_list(buf: &mut Vec<u8>, label: &str, values: &[String], sort: bool) {
    let mut ordered: Vec<&str> = values.iter().map(String::as_str).collect();
    if sort {
        ordered.sort_unstable();
    }
    buf.extend_from_slice(label.as_bytes());
    buf.push(b'=');
    buf.extend_from_slice(&(ordered.len() as u64).to_be_bytes());
    buf.push(b'[');
    for value in ordered {
        buf.extend_from_slice(&(value.len() as u64).to_be_bytes());
        buf.push(b':');
        buf.extend_from_slice(value.as_bytes());
        buf.push(b';');
    }
    buf.push(b']');
    buf.push(b'\n');
}

fn preimage(env: &SignedA2aEnvelope) -> Vec<u8> {
    let mut out = Vec::with_capacity(576);
    out.extend_from_slice(A2A_DOMAIN);
    push_field(&mut out, "caller", env.caller_agent.as_bytes());
    push_field(&mut out, "target", env.target_agent.as_bytes());
    push_field(&mut out, "session", env.session_id.as_bytes());
    push_field(&mut out, "task", env.task_id.as_bytes());
    push_field(&mut out, "tool", env.tool.as_bytes());
    push_list(&mut out, "parent_scope", &env.parent_scope, true);
    push_list(&mut out, "scope", &env.scope, true);
    push_list(&mut out, "lineage", &env.lineage, false);
    push_field(&mut out, "max_hops", &[env.max_hops]);
    match &env.parent_sig_sha256 {
        Some(hash) => push_field(
            &mut out,
            "parent_sig_sha256",
            format!("sha256:{hash}").as_bytes(),
        ),
        None => push_field(&mut out, "parent_sig_sha256", b"none"),
    }
    push_field(&mut out, "current_hop", &[env.current_hop]);
    push_field(&mut out, "nonce", env.nonce.as_bytes());
    push_field(&mut out, "issued_at", &env.issued_at_unix_ms.to_be_bytes());
    push_field(
        &mut out,
        "expires_at",
        &env.expires_at_unix_ms.to_be_bytes(),
    );
    push_field(&mut out, "payload_sha256", env.payload_sha256.as_bytes());
    out
}

/// Stable link value a child envelope must place in `parent_sig_sha256` to chain
/// to a verified parent envelope.
pub fn a2a_envelope_sig_hash(env: &SignedA2aEnvelope) -> String {
    hex::encode(Sha256::digest(env.sig_hex.as_bytes()))
}

/// Sign an A2A delegation envelope with the caller's Ed25519 keypair.
#[allow(clippy::too_many_arguments)]
pub fn sign_a2a_envelope(
    caller_key: &Keypair,
    caller_agent: &str,
    target_agent: &str,
    session_id: &str,
    task_id: &str,
    tool: &str,
    parent_scope: Vec<String>,
    scope: Vec<String>,
    lineage: Vec<String>,
    parent_sig_sha256: Option<&str>,
    max_hops: u8,
    current_hop: u8,
    nonce: &str,
    issued_at_unix_ms: u64,
    expires_at_unix_ms: u64,
    payload_json: &str,
) -> Result<SignedA2aEnvelope> {
    let canonical_payload = canonicalize_json_str(payload_json)
        .map_err(|e| ProxyError::BadRequest(format!("A2A payload canonicalization: {e}")))?
        .to_canonical_json();
    if canonical_payload.len() > MAX_PAYLOAD_LEN {
        return Err(ProxyError::BadRequest(
            "A2A payload exceeds 64 KiB cap".into(),
        ));
    }
    let payload_sha256 = hex::encode(Sha256::digest(canonical_payload.as_bytes()));
    let mut env = SignedA2aEnvelope {
        caller_agent: caller_agent.to_string(),
        target_agent: target_agent.to_string(),
        session_id: session_id.to_string(),
        task_id: task_id.to_string(),
        tool: tool.to_string(),
        parent_scope,
        scope,
        lineage,
        max_hops,
        parent_sig_sha256: parent_sig_sha256.map(str::to_string),
        current_hop,
        nonce: nonce.to_string(),
        issued_at_unix_ms,
        expires_at_unix_ms,
        canonical_payload,
        payload_sha256,
        caller_pubkey_hex: caller_key.verifying_key_hex(),
        sig_hex: String::new(),
    };
    env.sig_hex = caller_key.sign(&preimage(&env));
    Ok(env)
}

#[derive(Debug, Clone)]
struct VerifiedDelegationRecord {
    target_agent: String,
    session_id: String,
    task_id: String,
    scope: Vec<String>,
    lineage: Vec<String>,
    max_hops: u8,
    current_hop: u8,
    issued_at_unix_ms: u64,
    expires_at_unix_ms: u64,
}

/// Stateful fail-closed A2A delegation verifier with trusted caller registry,
/// replay cache, and verified-envelope registry for multi-hop chain linkage.
/// State is process-local: replicas/restarts do not share replay or chain state.
#[derive(Debug, Default)]
pub struct A2aDelegationVerifier {
    trusted_agents: BTreeMap<String, String>,
    /// `(session_id, caller_agent, nonce) -> expires_at_unix_ms`
    seen_nonces: BTreeMap<(String, String, String), u64>,
    verified_envelopes: BTreeMap<String, VerifiedDelegationRecord>,
}

impl A2aDelegationVerifier {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register_agent(&mut self, agent_id: &str, pubkey_hex: &str) -> Result<()> {
        check_clean_field("agent_id", agent_id)?;
        if !is_lower_hex(pubkey_hex, 64) {
            return Err(ProxyError::BadRequest(
                "A2A pubkey must be 64 lowercase hex chars".into(),
            ));
        }
        let bytes = hex::decode(pubkey_hex)
            .map_err(|_| ProxyError::BadRequest("A2A pubkey is not valid hex".into()))?;
        let arr: [u8; 32] = bytes
            .as_slice()
            .try_into()
            .map_err(|_| ProxyError::BadRequest("A2A pubkey must be 32 bytes".into()))?;
        let vk = VerifyingKey::from_bytes(&arr).map_err(|_| {
            ProxyError::BadRequest("A2A pubkey is not a valid Ed25519 point".into())
        })?;
        if vk.is_weak() {
            return Err(ProxyError::BadRequest(
                "A2A pubkey rejected: weak/small-order Ed25519 point".into(),
            ));
        }
        self.trusted_agents
            .insert(agent_id.to_string(), pubkey_hex.to_string());
        Ok(())
    }

    pub fn verify_and_consume(&mut self, env: &SignedA2aEnvelope, now_unix_ms: u64) -> Result<()> {
        check_clean_field("caller_agent", &env.caller_agent)?;
        check_clean_field("target_agent", &env.target_agent)?;
        check_clean_field("session_id", &env.session_id)?;
        check_clean_field("task_id", &env.task_id)?;
        check_clean_field("tool", &env.tool)?;
        check_clean_field("nonce", &env.nonce)?;

        if env.caller_agent == env.target_agent {
            return Err(ProxyError::Forbidden(
                "A2A self-delegation cycle rejected".into(),
            ));
        }
        if env.max_hops == 0 || env.max_hops > MAX_A2A_HOPS || env.current_hop == 0 {
            return Err(ProxyError::Forbidden(
                "A2A delegation hop out of range (1..=8)".into(),
            ));
        }
        if env.current_hop > env.max_hops {
            return Err(ProxyError::Forbidden(
                "A2A delegation hop limit exceeded".into(),
            ));
        }
        if env.lineage.len() > MAX_A2A_HOPS as usize
            || env.lineage.len() != usize::from(env.current_hop)
        {
            return Err(ProxyError::Forbidden(
                "A2A lineage length does not match current_hop".into(),
            ));
        }
        match (env.current_hop, env.parent_sig_sha256.as_deref()) {
            (1, None) => {}
            (1, Some(_)) => {
                return Err(ProxyError::Forbidden(
                    "A2A root hop must not reference a parent envelope".into(),
                ))
            }
            (_, None) => {
                return Err(ProxyError::Forbidden(
                    "A2A multi-hop envelope missing parent_sig_sha256".into(),
                ))
            }
            (_, Some(hash)) if !is_lower_hex(hash, 64) => {
                return Err(ProxyError::BadRequest(
                    "A2A parent_sig_sha256 must be 64 lowercase hex chars".into(),
                ))
            }
            _ => {}
        }
        if env.canonical_payload.len() > MAX_PAYLOAD_LEN {
            return Err(ProxyError::BadRequest(
                "A2A payload exceeds 64 KiB cap".into(),
            ));
        }

        // Validity window & bounded TTL
        if env.issued_at_unix_ms == 0 || env.expires_at_unix_ms <= env.issued_at_unix_ms {
            return Err(ProxyError::Unauthorized(
                "A2A invalid validity window".into(),
            ));
        }
        if env.expires_at_unix_ms - env.issued_at_unix_ms > MAX_A2A_TTL_MS {
            return Err(ProxyError::Unauthorized(
                "A2A TTL exceeds 1 hour cap".into(),
            ));
        }
        if now_unix_ms < env.issued_at_unix_ms || now_unix_ms >= env.expires_at_unix_ms {
            return Err(ProxyError::Unauthorized(
                "A2A delegation expired or not yet valid".into(),
            ));
        }

        // Cycle prevention in lineage
        let mut seen_lineage = BTreeSet::new();
        for hop in &env.lineage {
            check_clean_field("lineage", hop)?;
            if !seen_lineage.insert(hop.as_str()) {
                return Err(ProxyError::Forbidden("A2A lineage contains cycle".into()));
            }
        }
        if seen_lineage.contains(env.target_agent.as_str()) {
            return Err(ProxyError::Forbidden(
                "A2A target already in delegation lineage (cycle)".into(),
            ));
        }
        if env.lineage.last().map(String::as_str) != Some(env.caller_agent.as_str()) {
            return Err(ProxyError::Forbidden(
                "A2A lineage tail must match caller_agent".into(),
            ));
        }

        // Strict scope attenuation (non-empty, clean, unique, subset of parent_scope)
        if env.parent_scope.is_empty()
            || env.scope.is_empty()
            || env.parent_scope.len() > MAX_SCOPES
            || env.scope.len() > MAX_SCOPES
        {
            return Err(ProxyError::Forbidden("A2A invalid scope set".into()));
        }
        let mut parent_set = BTreeSet::new();
        for s in &env.parent_scope {
            check_clean_field("parent_scope", s)?;
            if s.contains('*') {
                return Err(ProxyError::Forbidden(
                    "A2A wildcard scope rejected (fail closed)".into(),
                ));
            }
            if !parent_set.insert(s.as_str()) {
                return Err(ProxyError::BadRequest("A2A duplicate parent scope".into()));
            }
        }
        let mut child_set = BTreeSet::new();
        for s in &env.scope {
            check_clean_field("scope", s)?;
            if !child_set.insert(s.as_str()) {
                return Err(ProxyError::BadRequest("A2A duplicate child scope".into()));
            }
            if !parent_set.contains(s.as_str()) {
                return Err(ProxyError::Forbidden(format!(
                    "A2A scope escalation denied: '{s}' not in parent_scope"
                )));
            }
        }

        // Trusted caller key lookup (constant-time compare)
        let Some(expected_pk) = self.trusted_agents.get(&env.caller_agent) else {
            return Err(ProxyError::Unauthorized(
                "A2A untrusted caller_agent".into(),
            ));
        };
        if !is_lower_hex(&env.caller_pubkey_hex, 64)
            || !is_lower_hex(&env.sig_hex, 128)
            || !bool::from(
                env.caller_pubkey_hex
                    .as_bytes()
                    .ct_eq(expected_pk.as_bytes()),
            )
        {
            return Err(ProxyError::Unauthorized(
                "A2A caller pubkey mismatch".into(),
            ));
        }

        // Canonical payload digest binding
        let canon = canonicalize_json_str(&env.canonical_payload)
            .map_err(|e| ProxyError::BadRequest(format!("A2A non-canonical payload: {e}")))?
            .to_canonical_json();
        if canon != env.canonical_payload {
            return Err(ProxyError::BadRequest("A2A payload not canonical".into()));
        }
        let obs_hash = hex::encode(Sha256::digest(canon.as_bytes()));
        if !is_lower_hex(&env.payload_sha256, 64)
            || !bool::from(obs_hash.as_bytes().ct_eq(env.payload_sha256.as_bytes()))
        {
            return Err(ProxyError::Unauthorized("A2A payload hash mismatch".into()));
        }

        // Ed25519 signature verification
        let pk_bytes = hex::decode(&env.caller_pubkey_hex)
            .map_err(|e| ProxyError::Unauthorized(e.to_string()))?;
        let pk_arr: [u8; 32] = pk_bytes
            .as_slice()
            .try_into()
            .map_err(|_| ProxyError::Unauthorized("A2A bad pubkey len".into()))?;
        let vk = VerifyingKey::from_bytes(&pk_arr)
            .map_err(|e| ProxyError::Unauthorized(e.to_string()))?;
        let sig_bytes =
            hex::decode(&env.sig_hex).map_err(|e| ProxyError::Unauthorized(e.to_string()))?;
        let sig_arr: [u8; 64] = sig_bytes
            .as_slice()
            .try_into()
            .map_err(|_| ProxyError::Unauthorized("A2A bad sig len".into()))?;
        vk.verify_strict(&preimage(env), &Signature::from_bytes(&sig_arr))
            .map_err(|_| ProxyError::Unauthorized("A2A signature invalid".into()))?;

        // Multi-hop chain linkage: a child envelope must point at a parent envelope
        // that THIS verifier already verified, and must match its authority.
        if env.current_hop > 1 {
            let parent_hash = env.parent_sig_sha256.as_deref().unwrap_or("");
            let Some(parent) = self.verified_envelopes.get(parent_hash) else {
                return Err(ProxyError::Unauthorized(
                    "A2A parent delegation unknown or not verified by this verifier".into(),
                ));
            };
            if parent.session_id != env.session_id
                || parent.task_id != env.task_id
                || parent.target_agent != env.caller_agent
            {
                return Err(ProxyError::Forbidden(
                    "A2A parent delegation chain mismatch".into(),
                ));
            }
            if parent.current_hop.checked_add(1) != Some(env.current_hop) {
                return Err(ProxyError::Forbidden(
                    "A2A child hop does not follow parent hop".into(),
                ));
            }
            if env.max_hops > parent.max_hops {
                return Err(ProxyError::Forbidden(
                    "A2A child max_hops exceeds parent max_hops".into(),
                ));
            }
            if env.issued_at_unix_ms < parent.issued_at_unix_ms
                || env.expires_at_unix_ms > parent.expires_at_unix_ms
            {
                return Err(ProxyError::Forbidden(
                    "A2A child validity window exceeds parent delegation window".into(),
                ));
            }
            let parent_scope_set: BTreeSet<&str> =
                parent.scope.iter().map(String::as_str).collect();
            if parent_scope_set != parent_set {
                return Err(ProxyError::Forbidden(
                    "A2A parent_scope does not match verified parent scope".into(),
                ));
            }
            let mut expected_lineage = parent.lineage.clone();
            expected_lineage.push(env.caller_agent.clone());
            if expected_lineage != env.lineage {
                return Err(ProxyError::Forbidden(
                    "A2A lineage does not chain to verified parent".into(),
                ));
            }
        }

        // Scope-to-tool authorization: at least one granted scope must authorize
        // the signed tool name (no signed scope = no call authority).
        if !env
            .scope
            .iter()
            .any(|s| scope_authorizes_tool(s, &env.tool))
        {
            return Err(ProxyError::Forbidden(format!(
                "A2A scope does not authorize delegated tool '{}'",
                env.tool
            )));
        }

        // Prune expired per-process state before bounded replay/ledger checks.
        self.seen_nonces.retain(|_, exp| *exp > now_unix_ms);
        self.verified_envelopes
            .retain(|_, rec| rec.expires_at_unix_ms > now_unix_ms);

        // Single-use nonce replay check and bounded verifier state (fail closed).
        let sig_hash = a2a_envelope_sig_hash(env);
        let nk = (
            env.session_id.clone(),
            env.caller_agent.clone(),
            env.nonce.clone(),
        );
        if self.seen_nonces.contains_key(&nk) {
            return Err(ProxyError::Unauthorized(
                "A2A delegation nonce replayed".into(),
            ));
        }
        let record_is_new = !self.verified_envelopes.contains_key(&sig_hash);
        if self.seen_nonces.len() >= MAX_SEEN_NONCES
            || (record_is_new && self.verified_envelopes.len() >= MAX_VERIFIED_ENVELOPES)
        {
            return Err(ProxyError::LimitExceeded(
                "A2A verifier state cache full (fail closed)".into(),
            ));
        }
        self.seen_nonces.insert(nk, env.expires_at_unix_ms);
        self.verified_envelopes.insert(
            sig_hash,
            VerifiedDelegationRecord {
                target_agent: env.target_agent.clone(),
                session_id: env.session_id.clone(),
                task_id: env.task_id.clone(),
                scope: env.scope.clone(),
                lineage: env.lineage.clone(),
                max_hops: env.max_hops,
                current_hop: env.current_hop,
                issued_at_unix_ms: env.issued_at_unix_ms,
                expires_at_unix_ms: env.expires_at_unix_ms,
            },
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn setup() -> (Keypair, A2aDelegationVerifier) {
        let k = Keypair::generate();
        let mut v = A2aDelegationVerifier::new();
        v.register_agent("agent-a", &k.verifying_key_hex()).unwrap();
        (k, v)
    }

    fn valid_env(k: &Keypair, nonce: &str) -> SignedA2aEnvelope {
        sign_a2a_envelope(
            k,
            "agent-a",
            "agent-b",
            "sess-1",
            "task-1",
            "fs.read",
            vec!["fs:read".into(), "db:read".into()],
            vec!["fs:read".into()],
            vec!["agent-a".into()],
            None,
            4,
            1,
            nonce,
            1_000,
            61_000,
            r#"{"query":"status"}"#,
        )
        .unwrap()
    }

    #[test]
    fn valid_attenuated_delegation_passes_and_replay_fails() {
        let (k, mut v) = setup();
        let env = valid_env(&k, "nonce-1");
        v.verify_and_consume(&env, 5_000).unwrap();
        assert!(v.verify_and_consume(&env, 5_001).is_err());
    }

    #[test]
    fn rejects_scope_escalation_wildcard_cycle_and_tool_tamper() {
        let (k, mut v) = setup();
        let esc = sign_a2a_envelope(
            &k,
            "agent-a",
            "agent-b",
            "sess-1",
            "task-1",
            "fs.read",
            vec!["fs:read".into()],
            vec!["fs:read".into(), "db:write".into()],
            vec!["agent-a".into()],
            None,
            4,
            1,
            "n-esc",
            1_000,
            61_000,
            r#"{"q":1}"#,
        )
        .unwrap();
        assert!(v.verify_and_consume(&esc, 5_000).is_err());

        let wild = sign_a2a_envelope(
            &k,
            "agent-a",
            "agent-b",
            "sess-1",
            "task-1",
            "fs.read",
            vec!["fs:*".into()],
            vec!["fs:*".into()],
            vec!["agent-a".into()],
            None,
            4,
            1,
            "n-wild",
            1_000,
            61_000,
            r#"{"q":1}"#,
        )
        .unwrap();
        assert!(v.verify_and_consume(&wild, 5_000).is_err());

        let cyc = sign_a2a_envelope(
            &k,
            "agent-a",
            "agent-root",
            "sess-1",
            "task-1",
            "fs.read",
            vec!["fs:read".into()],
            vec!["fs:read".into()],
            vec!["agent-root".into(), "agent-a".into()],
            None,
            4,
            1,
            "n-cyc",
            1_000,
            61_000,
            r#"{"q":1}"#,
        )
        .unwrap();
        assert!(v.verify_and_consume(&cyc, 5_000).is_err());

        // Changing the signed tool name invalidates the signature.
        let mut tampered_tool = valid_env(&k, "n-tool-tamper");
        tampered_tool.tool = "fs.write".into();
        assert!(v.verify_and_consume(&tampered_tool, 5_000).is_err());
    }

    #[test]
    fn rejects_expired_excessive_ttl_tampered_and_unicode() {
        let (k, mut v) = setup();
        let env = valid_env(&k, "n-exp");
        assert!(v.verify_and_consume(&env, 61_000).is_err());
        assert!(v.verify_and_consume(&env, 999).is_err());

        let big_ttl = sign_a2a_envelope(
            &k,
            "agent-a",
            "agent-b",
            "sess-1",
            "task-1",
            "fs.read",
            vec!["fs:read".into()],
            vec!["fs:read".into()],
            vec!["agent-a".into()],
            None,
            4,
            1,
            "n-ttl",
            1_000,
            1_000 + MAX_A2A_TTL_MS + 1,
            r#"{"q":1}"#,
        )
        .unwrap();
        assert!(v.verify_and_consume(&big_ttl, 5_000).is_err());

        let mut tampered = valid_env(&k, "n-tamp");
        tampered.scope = vec!["db:read".into()];
        assert!(v.verify_and_consume(&tampered, 5_000).is_err());

        let uni = sign_a2a_envelope(
            &k,
            "agent-a",
            "agent-\u{202E}b",
            "sess-1",
            "task-1",
            "fs.read",
            vec!["fs:read".into()],
            vec!["fs:read".into()],
            vec!["agent-a".into()],
            None,
            4,
            1,
            "n-uni",
            1_000,
            61_000,
            r#"{"q":1}"#,
        )
        .unwrap();
        assert!(v.verify_and_consume(&uni, 5_000).is_err());
    }

    #[test]
    fn rejects_duplicate_parent_scope_lineage_hop_and_parent_link_errors() {
        let (k, mut v) = setup();
        let dup_parent = sign_a2a_envelope(
            &k,
            "agent-a",
            "agent-b",
            "sess-1",
            "task-1",
            "fs.read",
            vec!["fs:read".into(), "fs:read".into()],
            vec!["fs:read".into()],
            vec!["agent-a".into()],
            None,
            4,
            1,
            "n-dup-parent",
            1_000,
            61_000,
            r#"{"q":1}"#,
        )
        .unwrap();
        assert!(v.verify_and_consume(&dup_parent, 5_000).is_err());

        let some_hash = "aa".repeat(32);
        // current_hop=2 but only one lineage entry: depth was not actually traversed.
        let shallow_lineage = sign_a2a_envelope(
            &k,
            "agent-a",
            "agent-b",
            "sess-1",
            "task-1",
            "fs.read",
            vec!["fs:read".into()],
            vec!["fs:read".into()],
            vec!["agent-a".into()],
            Some(&some_hash),
            4,
            2,
            "n-shallow",
            1_000,
            61_000,
            r#"{"q":1}"#,
        )
        .unwrap();
        assert!(v.verify_and_consume(&shallow_lineage, 5_000).is_err());

        // Hop bound is 8, never 9.
        let too_many_hops = sign_a2a_envelope(
            &k,
            "agent-a",
            "agent-b",
            "sess-1",
            "task-1",
            "fs.read",
            vec!["fs:read".into()],
            vec!["fs:read".into()],
            vec!["agent-a".into()],
            None,
            9,
            1,
            "n-hops",
            1_000,
            61_000,
            r#"{"q":1}"#,
        )
        .unwrap();
        assert!(v.verify_and_consume(&too_many_hops, 5_000).is_err());

        // Hop 0 with empty lineage is rejected.
        let hop_zero = sign_a2a_envelope(
            &k,
            "agent-a",
            "agent-b",
            "sess-1",
            "task-1",
            "fs.read",
            vec!["fs:read".into()],
            vec!["fs:read".into()],
            vec![],
            None,
            4,
            0,
            "n-hop0",
            1_000,
            61_000,
            r#"{"q":1}"#,
        )
        .unwrap();
        assert!(v.verify_and_consume(&hop_zero, 5_000).is_err());

        // Hop 1 must not point at a parent.
        let root_with_parent = sign_a2a_envelope(
            &k,
            "agent-a",
            "agent-b",
            "sess-1",
            "task-1",
            "fs.read",
            vec!["fs:read".into()],
            vec!["fs:read".into()],
            vec!["agent-a".into()],
            Some(&some_hash),
            4,
            1,
            "n-root-parent",
            1_000,
            61_000,
            r#"{"q":1}"#,
        )
        .unwrap();
        assert!(v.verify_and_consume(&root_with_parent, 5_000).is_err());

        // Hop > 1 must point at a parent.
        let child_without_parent = sign_a2a_envelope(
            &k,
            "agent-a",
            "agent-b",
            "sess-1",
            "task-1",
            "fs.read",
            vec!["fs:read".into()],
            vec!["fs:read".into()],
            vec!["agent-root".into(), "agent-a".into()],
            None,
            4,
            2,
            "n-child-noparent",
            1_000,
            61_000,
            r#"{"q":1}"#,
        )
        .unwrap();
        assert!(v.verify_and_consume(&child_without_parent, 5_000).is_err());

        // Hop > 1 must carry a well-formed lower-hex parent hash.
        let child_bad_hash = sign_a2a_envelope(
            &k,
            "agent-a",
            "agent-b",
            "sess-1",
            "task-1",
            "fs.read",
            vec!["fs:read".into()],
            vec!["fs:read".into()],
            vec!["agent-root".into(), "agent-a".into()],
            Some("not-hex"),
            4,
            2,
            "n-child-badhash",
            1_000,
            61_000,
            r#"{"q":1}"#,
        )
        .unwrap();
        assert!(v.verify_and_consume(&child_bad_hash, 5_000).is_err());
    }

    #[test]
    fn multi_hop_chain_links_and_rejects_escalation() {
        let ka = Keypair::generate();
        let kb = Keypair::generate();
        let kc = Keypair::generate();
        let mut v = A2aDelegationVerifier::new();
        v.register_agent("agent-a", &ka.verifying_key_hex())
            .unwrap();
        v.register_agent("agent-b", &kb.verifying_key_hex())
            .unwrap();

        let root = sign_a2a_envelope(
            &ka,
            "agent-a",
            "agent-b",
            "sess-chain",
            "task-chain",
            "fs.read",
            vec!["fs:read".into(), "db:read".into()],
            vec!["fs:read".into()],
            vec!["agent-a".into()],
            None,
            4,
            1,
            "n-root",
            1_000,
            61_000,
            r#"{"q":"root"}"#,
        )
        .unwrap();
        v.verify_and_consume(&root, 5_000).unwrap();
        let parent_hash = a2a_envelope_sig_hash(&root);

        // Valid child: parent_scope equals verified parent scope, lineage extends it.
        let child = sign_a2a_envelope(
            &kb,
            "agent-b",
            "agent-c",
            "sess-chain",
            "task-chain",
            "fs.read",
            vec!["fs:read".into()],
            vec!["fs:read".into()],
            vec!["agent-a".into(), "agent-b".into()],
            Some(&parent_hash),
            4,
            2,
            "n-child",
            1_000,
            61_000,
            r#"{"q":"child"}"#,
        )
        .unwrap();
        v.verify_and_consume(&child, 5_000).unwrap();

        // Escalated child claims a different parent_scope/scope: rejected.
        let escalated = sign_a2a_envelope(
            &kb,
            "agent-b",
            "agent-c",
            "sess-chain",
            "task-chain",
            "fs.write",
            vec!["db:write".into(), "admin:write".into()],
            vec!["db:write".into()],
            vec!["agent-a".into(), "agent-b".into()],
            Some(&parent_hash),
            4,
            2,
            "n-escalated",
            1_000,
            61_000,
            r#"{"q":"escalated"}"#,
        )
        .unwrap();
        let err = v.verify_and_consume(&escalated, 5_000).unwrap_err();
        assert!(
            err.to_string().contains("parent_scope"),
            "unexpected error: {err}"
        );

        // Unknown/unverified parent link is rejected.
        let unknown_parent = "bb".repeat(32);
        let orphan = sign_a2a_envelope(
            &kb,
            "agent-b",
            "agent-c",
            "sess-chain",
            "task-chain",
            "fs.read",
            vec!["fs:read".into()],
            vec!["fs:read".into()],
            vec!["agent-a".into(), "agent-b".into()],
            Some(&unknown_parent),
            4,
            2,
            "n-orphan",
            1_000,
            61_000,
            r#"{"q":"orphan"}"#,
        )
        .unwrap();
        assert!(v.verify_and_consume(&orphan, 5_000).is_err());

        // Child cannot raise max_hops above its parent's authority.
        let extended_hops = sign_a2a_envelope(
            &kb,
            "agent-b",
            "agent-c",
            "sess-chain",
            "task-chain",
            "fs.read",
            vec!["fs:read".into()],
            vec!["fs:read".into()],
            vec!["agent-a".into(), "agent-b".into()],
            Some(&parent_hash),
            8,
            2,
            "n-ext-hops",
            1_000,
            61_000,
            r#"{"q":"hops"}"#,
        )
        .unwrap();
        assert!(v.verify_and_consume(&extended_hops, 5_000).is_err());

        // Child lineage must extend the verified parent lineage.
        let wrong_lineage = sign_a2a_envelope(
            &kb,
            "agent-b",
            "agent-c",
            "sess-chain",
            "task-chain",
            "fs.read",
            vec!["fs:read".into()],
            vec!["fs:read".into()],
            vec!["agent-x".into(), "agent-b".into()],
            Some(&parent_hash),
            4,
            2,
            "n-wrong-lineage",
            1_000,
            61_000,
            r#"{"q":"lineage"}"#,
        )
        .unwrap();
        assert!(v.verify_and_consume(&wrong_lineage, 5_000).is_err());

        // A child signed by a different key (agent-c) cannot claim agent-b chain.
        let wrong_caller = sign_a2a_envelope(
            &kc,
            "agent-b",
            "agent-d",
            "sess-chain",
            "task-chain",
            "fs.read",
            vec!["fs:read".into()],
            vec!["fs:read".into()],
            vec!["agent-a".into(), "agent-b".into()],
            Some(&parent_hash),
            4,
            2,
            "n-wrong-key",
            1_000,
            61_000,
            r#"{"q":"key"}"#,
        )
        .unwrap();
        assert!(v.verify_and_consume(&wrong_caller, 5_000).is_err());
    }

    #[test]
    fn chain_accepts_eight_hops_and_rejects_nine() {
        let agents: Vec<String> = (0..=8).map(|i| format!("agent-{i}")).collect();
        let keys: Vec<Keypair> = (0..9).map(|_| Keypair::generate()).collect();
        let mut v = A2aDelegationVerifier::new();
        for i in 0..8 {
            v.register_agent(&agents[i], &keys[i].verifying_key_hex())
                .unwrap();
        }

        let mut prev: Option<SignedA2aEnvelope> = None;
        for hop in 1..=8usize {
            let parent_sig = prev.as_ref().map(a2a_envelope_sig_hash);
            let lineage: Vec<String> = agents[..hop].to_vec();
            let env = sign_a2a_envelope(
                &keys[hop - 1],
                &agents[hop - 1],
                &agents[hop],
                "sess-hops",
                "task-hops",
                "fs.read",
                vec!["fs:read".into()],
                vec!["fs:read".into()],
                lineage,
                parent_sig.as_deref(),
                8,
                hop as u8,
                &format!("n-hop-{hop}"),
                1_000,
                61_000,
                r#"{"q":"hop"}"#,
            )
            .unwrap();
            v.verify_and_consume(&env, 5_000)
                .unwrap_or_else(|e| panic!("hop {hop} failed: {e}"));
            prev = Some(env);
        }

        // Hop 9 cannot be signed within max_hops=8 and is rejected, even with a
        // valid parent hash and distinct lineage.
        let parent_hash = a2a_envelope_sig_hash(prev.as_ref().unwrap());
        let hop9 = sign_a2a_envelope(
            &keys[8],
            &agents[8],
            "agent-9",
            "sess-hops",
            "task-hops",
            "fs.read",
            vec!["fs:read".into()],
            vec!["fs:read".into()],
            agents[..=8].to_vec(),
            Some(&parent_hash),
            8,
            9,
            "n-hop-9",
            1_000,
            61_000,
            r#"{"q":"hop"}"#,
        )
        .unwrap();
        assert!(v.verify_and_consume(&hop9, 5_000).is_err());

        // max_hops above 8 is rejected even on hop 1.
        let hop1_nine = sign_a2a_envelope(
            &keys[0],
            &agents[0],
            &agents[1],
            "sess-hops",
            "task-hops",
            "fs.read",
            vec!["fs:read".into()],
            vec!["fs:read".into()],
            vec![agents[0].clone()],
            None,
            9,
            1,
            "n-hop-1-nine",
            1_000,
            61_000,
            r#"{"q":"hop"}"#,
        )
        .unwrap();
        assert!(v.verify_and_consume(&hop1_nine, 5_000).is_err());
    }

    #[test]
    fn rejects_untrusted_caller_wrong_key_and_oversized_payload() {
        let (k, mut v) = setup();
        let rogue = Keypair::generate();

        // Signer claims agent-a but signs with a key not registered for agent-a.
        let spoofed = sign_a2a_envelope(
            &rogue,
            "agent-a",
            "agent-b",
            "sess-1",
            "task-1",
            "fs.read",
            vec!["fs:read".into()],
            vec!["fs:read".into()],
            vec!["agent-a".into()],
            None,
            4,
            1,
            "n-spoof",
            1_000,
            61_000,
            r#"{"q":1}"#,
        )
        .unwrap();
        assert!(v.verify_and_consume(&spoofed, 5_000).is_err());

        // Untrusted caller id never registered.
        let untrusted = sign_a2a_envelope(
            &rogue,
            "agent-unknown",
            "agent-b",
            "sess-1",
            "task-1",
            "fs.read",
            vec!["fs:read".into()],
            vec!["fs:read".into()],
            vec!["agent-unknown".into()],
            None,
            4,
            1,
            "n-untrusted",
            1_000,
            61_000,
            r#"{"q":1}"#,
        )
        .unwrap();
        assert!(v.verify_and_consume(&untrusted, 5_000).is_err());

        // Payload over the 64 KiB cap is refused at signing time.
        let huge = format!(r#"{{"blob":"{}"}}"#, "a".repeat(70_000));
        assert!(sign_a2a_envelope(
            &k,
            "agent-a",
            "agent-b",
            "sess-1",
            "task-1",
            "fs.read",
            vec!["fs:read".into()],
            vec!["fs:read".into()],
            vec!["agent-a".into()],
            None,
            4,
            1,
            "n-huge",
            1_000,
            61_000,
            &huge,
        )
        .is_err());
    }

    #[test]
    fn comma_ambiguity_does_not_reuse_signature_across_scope_split() {
        let (k, mut v) = setup();
        let signed = sign_a2a_envelope(
            &k,
            "agent-a",
            "agent-b",
            "sess-1",
            "task-1",
            "fs.read",
            vec!["fs:read".into(), "docs:read,extra".into()],
            vec!["fs:read".into()],
            vec!["agent-a".into()],
            None,
            4,
            1,
            "n-comma",
            1_000,
            61_000,
            r#"{"q":1}"#,
        )
        .unwrap();

        // Attacker reinterprets the joined scope string as two distinct scopes.
        let mut ambiguous = signed.clone();
        ambiguous.parent_scope = vec!["fs:read".into(), "docs:read".into(), "extra".into()];
        assert!(v.verify_and_consume(&ambiguous, 5_000).is_err());

        // Original envelope still verifies (length-prefixed preimage, single-use nonce).
        v.verify_and_consume(&signed, 5_000).unwrap();
    }

    #[test]
    fn scope_must_authorize_the_signed_tool() {
        let (k, mut v) = setup();
        // A signed delegation for fs.write with only a docs:read scope is rejected
        // before nonce consumption (F-01).
        let mismatch = sign_a2a_envelope(
            &k,
            "agent-a",
            "agent-b",
            "sess-1",
            "task-1",
            "fs.write",
            vec!["docs:read".into()],
            vec!["docs:read".into()],
            vec!["agent-a".into()],
            None,
            4,
            1,
            "n-scope-mismatch",
            1_000,
            61_000,
            r#"{"item":"a"}"#,
        )
        .unwrap();
        let err = v.verify_and_consume(&mismatch, 5_000).unwrap_err();
        assert!(err.to_string().contains("scope does not authorize"));

        // Resource mismatch is also rejected (docs:read must not authorize fs.read).
        let resource_mismatch = sign_a2a_envelope(
            &k,
            "agent-a",
            "agent-b",
            "sess-1",
            "task-1",
            "fs.read",
            vec!["docs:read".into()],
            vec!["docs:read".into()],
            vec!["agent-a".into()],
            None,
            4,
            1,
            "n-resource-mismatch",
            1_000,
            61_000,
            r#"{"item":"a"}"#,
        )
        .unwrap();
        assert!(v.verify_and_consume(&resource_mismatch, 5_000).is_err());

        // The mismatch checks above did not consume capacity; matching scope forms work.
        for (idx, scope) in ["fs:read", "fs.read", "tool:fs.read"]
            .into_iter()
            .enumerate()
        {
            let ok = sign_a2a_envelope(
                &k,
                "agent-a",
                "agent-b",
                "sess-1",
                "task-1",
                "fs.read",
                vec![scope.into()],
                vec![scope.into()],
                vec!["agent-a".into()],
                None,
                4,
                1,
                &format!("n-scope-ok-{idx}"),
                1_000,
                61_000,
                r#"{"item":"a"}"#,
            )
            .unwrap();
            v.verify_and_consume(&ok, 5_000)
                .unwrap_or_else(|e| panic!("scope {scope} should authorize fs.read: {e}"));
        }
    }

    #[test]
    fn replay_cache_prunes_expired_nonces() {
        let (k, mut v) = setup();
        let first = valid_env(&k, "n-reuse-after-expiry");
        v.verify_and_consume(&first, 5_000).unwrap();
        // Replay is rejected while the first envelope is still valid.
        assert!(v.verify_and_consume(&first, 6_000).is_err());

        // After the recorded nonce expiry, the expired entry is pruned and a new
        // envelope with a fresh validity window may use the nonce again.
        let second = sign_a2a_envelope(
            &k,
            "agent-a",
            "agent-b",
            "sess-1",
            "task-1",
            "fs.read",
            vec!["fs:read".into()],
            vec!["fs:read".into()],
            vec!["agent-a".into()],
            None,
            4,
            1,
            "n-reuse-after-expiry",
            62_000,
            122_000,
            r#"{"query":"status"}"#,
        )
        .unwrap();
        v.verify_and_consume(&second, 70_000).unwrap();
        assert!(v.verify_and_consume(&second, 70_001).is_err());
    }

    #[test]
    fn register_agent_rejects_invalid_and_weak_keys() {
        let mut v = A2aDelegationVerifier::new();
        assert!(v.register_agent("agent-a", "not-hex").is_err());
        assert!(v.register_agent("agent-a", &"AA".repeat(32)).is_err());
        assert!(v.register_agent("agent-a", &"00".repeat(31)).is_err());
        // All-zero compressed point is a small-order/weak point and must be rejected.
        assert!(v.register_agent("agent-a", &"00".repeat(32)).is_err());
        assert!(v.trusted_agents.is_empty());
    }

    #[test]
    fn multi_hop_rejects_child_with_wider_validity_window() {
        let ka = Keypair::generate();
        let kb = Keypair::generate();
        let mut v = A2aDelegationVerifier::new();
        v.register_agent("agent-a", &ka.verifying_key_hex())
            .unwrap();
        v.register_agent("agent-b", &kb.verifying_key_hex())
            .unwrap();

        let root = sign_a2a_envelope(
            &ka,
            "agent-a",
            "agent-b",
            "sess-win",
            "task-win",
            "fs.read",
            vec!["fs:read".into()],
            vec!["fs:read".into()],
            vec!["agent-a".into()],
            None,
            4,
            1,
            "n-root-win",
            1_000,
            61_000,
            r#"{"q":"root"}"#,
        )
        .unwrap();
        v.verify_and_consume(&root, 5_000).unwrap();
        let parent_hash = a2a_envelope_sig_hash(&root);

        // Child extends expiry beyond the parent's authority window -> rejected.
        let wider = sign_a2a_envelope(
            &kb,
            "agent-b",
            "agent-c",
            "sess-win",
            "task-win",
            "fs.read",
            vec!["fs:read".into()],
            vec!["fs:read".into()],
            vec!["agent-a".into(), "agent-b".into()],
            Some(&parent_hash),
            4,
            2,
            "n-child-wide",
            1_000,
            91_000,
            r#"{"q":"child"}"#,
        )
        .unwrap();
        assert!(v.verify_and_consume(&wider, 5_000).is_err());

        // Child issued before the parent -> rejected.
        let backdated = sign_a2a_envelope(
            &kb,
            "agent-b",
            "agent-c",
            "sess-win",
            "task-win",
            "fs.read",
            vec!["fs:read".into()],
            vec!["fs:read".into()],
            vec!["agent-a".into(), "agent-b".into()],
            Some(&parent_hash),
            4,
            2,
            "n-child-backdated",
            900,
            60_000,
            r#"{"q":"child"}"#,
        )
        .unwrap();
        assert!(v.verify_and_consume(&backdated, 5_000).is_err());
    }
}
