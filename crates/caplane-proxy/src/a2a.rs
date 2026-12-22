//! Hardened Agent-to-Agent (A2A) delegation verifier (Phase 6 / QYM-053).
//!
//! Enforces fail-closed invariants across multi-agent delegation hops:
//! 1. Ed25519 signature over domain-separated canonical preimage (`CAPLANE-A2A-V1\0`)
//! 2. Trusted caller public-key registry (`agent_id -> lowercase 64-hex Ed25519 pubkey`)
//! 3. Bounded validity window (`issued_at <= now < expires_at`, TTL <= 1 hour)
//! 4. Strict hop limit (`current_hop < max_hops`, `max_hops <= 8`)
//! 5. Cycle prevention via `lineage`
//! 6. Strict scope attenuation (`scope` non-empty subset of `parent_scope`)
//! 7. Single-use `(session_id, caller_agent, nonce)` replay cache (bounded, fail-closed)
//! 8. Hidden/bidi Unicode and control-character rejection on all identity/scope fields

use crate::adapters::{ProxyError, Result};
use caplane_core::{canonicalize_json_str, scan_hidden_unicode};
use caplane_receipts::Keypair;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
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
const MAX_PAYLOAD_LEN: usize = 64 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedA2aEnvelope {
    pub caller_agent: String,
    pub target_agent: String,
    pub session_id: String,
    pub task_id: String,
    pub parent_scope: Vec<String>,
    pub scope: Vec<String>,
    pub lineage: Vec<String>,
    pub max_hops: u8,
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
    let mut out = Vec::with_capacity(512);
    out.extend_from_slice(A2A_DOMAIN);
    push_field(&mut out, "caller", env.caller_agent.as_bytes());
    push_field(&mut out, "target", env.target_agent.as_bytes());
    push_field(&mut out, "session", env.session_id.as_bytes());
    push_field(&mut out, "task", env.task_id.as_bytes());
    push_list(&mut out, "parent_scope", &env.parent_scope, true);
    push_list(&mut out, "scope", &env.scope, true);
    push_list(&mut out, "lineage", &env.lineage, false);
    push_field(&mut out, "max_hops", &[env.max_hops]);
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

/// Sign an A2A delegation envelope with the caller's Ed25519 keypair.
#[allow(clippy::too_many_arguments)]
pub fn sign_a2a_envelope(
    caller_key: &Keypair,
    caller_agent: &str,
    target_agent: &str,
    session_id: &str,
    task_id: &str,
    parent_scope: Vec<String>,
    scope: Vec<String>,
    lineage: Vec<String>,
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
        parent_scope,
        scope,
        lineage,
        max_hops,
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

/// Stateful fail-closed A2A delegation verifier with trusted caller registry and replay cache.
#[derive(Debug, Default)]
pub struct A2aDelegationVerifier {
    trusted_agents: BTreeMap<String, String>,
    seen_nonces: BTreeSet<(String, String, String)>,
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
        self.trusted_agents
            .insert(agent_id.to_string(), pubkey_hex.to_string());
        Ok(())
    }

    pub fn verify_and_consume(&mut self, env: &SignedA2aEnvelope, now_unix_ms: u64) -> Result<()> {
        check_clean_field("caller_agent", &env.caller_agent)?;
        check_clean_field("target_agent", &env.target_agent)?;
        check_clean_field("session_id", &env.session_id)?;
        check_clean_field("task_id", &env.task_id)?;
        check_clean_field("nonce", &env.nonce)?;

        if env.caller_agent == env.target_agent {
            return Err(ProxyError::Forbidden(
                "A2A self-delegation cycle rejected".into(),
            ));
        }
        if env.max_hops == 0 || env.max_hops > MAX_A2A_HOPS || env.current_hop >= env.max_hops {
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
        if !env.lineage.is_empty()
            && env.lineage.last().map(String::as_str) != Some(&env.caller_agent)
        {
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
        vk.verify(&preimage(env), &Signature::from_bytes(&sig_arr))
            .map_err(|_| ProxyError::Unauthorized("A2A signature invalid".into()))?;

        // Single-use nonce replay check (bounded, fail-closed)
        let nk = (
            env.session_id.clone(),
            env.caller_agent.clone(),
            env.nonce.clone(),
        );
        if self.seen_nonces.contains(&nk) {
            return Err(ProxyError::Unauthorized(
                "A2A delegation nonce replayed".into(),
            ));
        }
        if self.seen_nonces.len() >= MAX_SEEN_NONCES {
            return Err(ProxyError::LimitExceeded(
                "A2A nonce cache full (fail closed)".into(),
            ));
        }
        self.seen_nonces.insert(nk);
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
            vec!["docs:read".into(), "db:read".into()],
            vec!["docs:read".into()],
            vec!["agent-a".into()],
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
    fn rejects_scope_escalation_wildcard_and_cycle() {
        let (k, mut v) = setup();
        let esc = sign_a2a_envelope(
            &k,
            "agent-a",
            "agent-b",
            "sess-1",
            "task-1",
            vec!["docs:read".into()],
            vec!["docs:read".into(), "db:write".into()],
            vec!["agent-a".into()],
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
            vec!["docs:*".into()],
            vec!["docs:*".into()],
            vec!["agent-a".into()],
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
            vec!["docs:read".into()],
            vec!["docs:read".into()],
            vec!["agent-root".into(), "agent-a".into()],
            4,
            1,
            "n-cyc",
            1_000,
            61_000,
            r#"{"q":1}"#,
        )
        .unwrap();
        assert!(v.verify_and_consume(&cyc, 5_000).is_err());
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
            vec!["docs:read".into()],
            vec!["docs:read".into()],
            vec!["agent-a".into()],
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
            vec!["docs:read".into()],
            vec!["docs:read".into()],
            vec!["agent-a".into()],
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
    fn rejects_duplicate_parent_scope_and_lineage_hop_mismatch() {
        let (k, mut v) = setup();
        let dup_parent = sign_a2a_envelope(
            &k,
            "agent-a",
            "agent-b",
            "sess-1",
            "task-1",
            vec!["docs:read".into(), "docs:read".into()],
            vec!["docs:read".into()],
            vec!["agent-a".into()],
            4,
            1,
            "n-dup-parent",
            1_000,
            61_000,
            r#"{"q":1}"#,
        )
        .unwrap();
        assert!(v.verify_and_consume(&dup_parent, 5_000).is_err());

        // current_hop=2 but only one lineage entry: depth was not actually traversed.
        let shallow_lineage = sign_a2a_envelope(
            &k,
            "agent-a",
            "agent-b",
            "sess-1",
            "task-1",
            vec!["docs:read".into()],
            vec!["docs:read".into()],
            vec!["agent-a".into()],
            4,
            2,
            "n-shallow",
            1_000,
            61_000,
            r#"{"q":1}"#,
        )
        .unwrap();
        assert!(v.verify_and_consume(&shallow_lineage, 5_000).is_err());

        // Hop bound is 8, never 16.
        let too_many_hops = sign_a2a_envelope(
            &k,
            "agent-a",
            "agent-b",
            "sess-1",
            "task-1",
            vec!["docs:read".into()],
            vec!["docs:read".into()],
            vec!["agent-a".into()],
            9,
            1,
            "n-hops",
            1_000,
            61_000,
            r#"{"q":1}"#,
        )
        .unwrap();
        assert!(v.verify_and_consume(&too_many_hops, 5_000).is_err());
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
            vec!["docs:read".into()],
            vec!["docs:read".into()],
            vec!["agent-a".into()],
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
            vec!["docs:read".into()],
            vec!["docs:read".into()],
            vec!["agent-unknown".into()],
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
            vec!["docs:read".into()],
            vec!["docs:read".into()],
            vec!["agent-a".into()],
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
            vec!["docs:read,extra".into()],
            vec!["docs:read,extra".into()],
            vec!["agent-a".into()],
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
        ambiguous.parent_scope = vec!["docs:read".into(), "extra".into()];
        ambiguous.scope = vec!["docs:read".into(), "extra".into()];
        assert!(v.verify_and_consume(&ambiguous, 5_000).is_err());

        // Original envelope still verifies (length-prefixed preimage, single-use nonce).
        v.verify_and_consume(&signed, 5_000).unwrap();
    }
}
