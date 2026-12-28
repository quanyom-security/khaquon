//! Crypto-agile receipt V2: domain separation, trust bundles, replay context,
//! checkpoints and strict bounded parsing. Additive to the audited V1 envelope.

use crate::preparse::precheck_json_bounded;
use crate::{
    canonical_json, sha256_hex, validate_hex_lower, validate_prev_hash, Keypair, ReceiptEnvelope,
    ReceiptError, Result, MAX_PAYLOAD_LEN,
};
use caplane_core::scan_hidden_unicode;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::Digest;
use std::collections::HashSet;

pub const RECEIPT_V2_DOMAIN: &[u8] = b"CAPLANE-RECEIPT-V2\0";
pub const CHAIN_V1_DOMAIN: &[u8] = b"CAPLANE-CHAIN-V1\0";
pub const APPROVAL_V1_DOMAIN: &[u8] = b"CAPLANE-APPROVAL-V1\0";
pub const CHECKPOINT_V1_DOMAIN: &[u8] = b"CAPLANE-CHECKPOINT-V1\0";

const MAX_ID_LEN: usize = 128;
const MAX_V2_JSON_LEN: usize = 192 * 1024;
const V2_DEPTH: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignatureAlg {
    Ed25519,
    /// FIPS 204. Intentionally unimplemented: fails closed until a vetted crate
    /// and pinned NIST KAT vectors are available.
    MlDsa65,
}

impl SignatureAlg {
    pub fn as_str(self) -> &'static str {
        match self {
            SignatureAlg::Ed25519 => "ed25519",
            SignatureAlg::MlDsa65 => "mldsa65",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActorKind {
    Agent,
    HumanApproval,
}

impl ActorKind {
    pub fn as_str(self) -> &'static str {
        match self {
            ActorKind::Agent => "agent",
            ActorKind::HumanApproval => "human_approval",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReceiptV2 {
    pub version: u32,
    pub alg: SignatureAlg,
    pub key_id: String,
    pub prev_hash: String,
    pub event_hash: String,
    pub payload_canonical_json: String,
    pub sequence: u64,
    pub session_id: String,
    pub nonce: String,
    pub issued_at_unix_ms: u64,
    pub actor_kind: ActorKind,
    pub sig: String,
    pub pubkey: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustKey {
    pub key_id: String,
    pub pubkey_hex: String,
    pub not_before: u64,
    pub not_after: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustBundle {
    pub keys: Vec<TrustKey>,
    pub revoked_key_ids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChainCheckpoint {
    pub expected_len: usize,
    pub expected_terminal_event_hash: String,
}

/// True only for a lowercase 32-byte SHA-256 hex digest.
pub fn is_canonical_sha256_hex(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

fn validate_identifier(name: &str, value: &str) -> Result<()> {
    if value.is_empty() || value.len() > MAX_ID_LEN {
        return Err(ReceiptError::Verify(format!("invalid {name} length")));
    }
    if value
        .chars()
        .any(|c| c.is_control() || scan_hidden_unicode(&c.to_string()).is_some())
    {
        return Err(ReceiptError::Verify(format!("invalid {name} characters")));
    }
    Ok(())
}

fn validate_key_id(value: &str) -> Result<()> {
    validate_identifier("key_id", value)?;
    if !value
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':' | b'/'))
    {
        return Err(ReceiptError::Verify("invalid key_id characters".into()));
    }
    Ok(())
}

fn validate_v2_shape(r: &ReceiptV2) -> Result<()> {
    if r.version != 2 {
        return Err(ReceiptError::Verify("unsupported v2 version".into()));
    }
    validate_key_id(&r.key_id)?;
    validate_prev_hash(&r.prev_hash)?;
    validate_hex_lower("event_hash", &r.event_hash, 64)?;
    validate_hex_lower("sig", &r.sig, 128)?;
    validate_hex_lower("pubkey", &r.pubkey, 64)?;
    validate_identifier("session_id", &r.session_id)?;
    validate_identifier("nonce", &r.nonce)?;
    if r.payload_canonical_json.len() > MAX_PAYLOAD_LEN {
        return Err(ReceiptError::Verify("v2 payload too large".into()));
    }
    if r.sequence == 0 {
        return Err(ReceiptError::Verify("sequence must be positive".into()));
    }
    if r.issued_at_unix_ms == 0 {
        return Err(ReceiptError::Verify("invalid issued_at".into()));
    }
    Ok(())
}

fn v2_preimage(r: &ReceiptV2) -> Vec<u8> {
    let body = format!(
        "version={}\nalg={}\nkey_id={}\nprev={}\nevent={}\npayload={}\nsequence={}\nsession={}\nnonce={}\nissued_at={}\nactor={}\n",
        r.version,
        r.alg.as_str(),
        r.key_id,
        r.prev_hash,
        r.event_hash,
        r.payload_canonical_json,
        r.sequence,
        r.session_id,
        r.nonce,
        r.issued_at_unix_ms,
        r.actor_kind.as_str()
    );
    let mut out = Vec::with_capacity(RECEIPT_V2_DOMAIN.len() + body.len());
    out.extend_from_slice(RECEIPT_V2_DOMAIN);
    out.extend_from_slice(body.as_bytes());
    out
}

/// Issue a V2 receipt. All replay/ordering context is inside the signed preimage.
#[allow(clippy::too_many_arguments)]
pub fn issue_receipt_v2(
    key: &Keypair,
    key_id: &str,
    prev_hash: &str,
    sequence: u64,
    session_id: &str,
    nonce: &str,
    issued_at_unix_ms: u64,
    actor_kind: ActorKind,
    payload_json: &str,
) -> Result<ReceiptV2> {
    validate_key_id(key_id)?;
    validate_prev_hash(prev_hash)?;
    let payload_canonical_json = canonical_json(payload_json)?;
    let event_hash = sha256_hex(payload_canonical_json.as_bytes());
    let mut r = ReceiptV2 {
        version: 2,
        alg: SignatureAlg::Ed25519,
        key_id: key_id.to_string(),
        prev_hash: prev_hash.to_string(),
        event_hash,
        payload_canonical_json,
        sequence,
        session_id: session_id.to_string(),
        nonce: nonce.to_string(),
        issued_at_unix_ms,
        actor_kind,
        sig: String::new(),
        pubkey: key.verifying_key_hex(),
    };
    r.sig = key.sign(&v2_preimage(&r));
    validate_v2_shape(&r)?;
    Ok(r)
}

pub fn parse_receipt_v2_json(input: &str) -> Result<ReceiptV2> {
    precheck_json_bounded(input, MAX_V2_JSON_LEN, V2_DEPTH)?;
    let r: ReceiptV2 =
        serde_json::from_str(input).map_err(|e| ReceiptError::Json(e.to_string()))?;
    validate_v2_shape(&r)?;
    Ok(r)
}

/// Verify a V2 receipt against a trusted key pin. Fails closed for ML-DSA-65.
pub fn verify_receipt_v2(r: &ReceiptV2, expected_pubkey_hex: &str) -> Result<()> {
    validate_hex_lower("expected_pubkey", expected_pubkey_hex, 64)?;
    validate_v2_shape(r)?;
    if r.alg != SignatureAlg::Ed25519 {
        return Err(ReceiptError::Verify(
            "mldsa65 unavailable: fail closed until vetted".into(),
        ));
    }
    if r.pubkey != expected_pubkey_hex {
        return Err(ReceiptError::Verify("untrusted pubkey".into()));
    }
    let canonical = canonical_json(&r.payload_canonical_json)?;
    if canonical != r.payload_canonical_json {
        return Err(ReceiptError::Verify("payload not canonical".into()));
    }
    if sha256_hex(canonical.as_bytes()) != r.event_hash {
        return Err(ReceiptError::Verify("event hash mismatch".into()));
    }
    let pk = hex::decode(&r.pubkey).map_err(|e| ReceiptError::Crypto(e.to_string()))?;
    let pk_arr: [u8; 32] = pk
        .as_slice()
        .try_into()
        .map_err(|_| ReceiptError::Crypto("bad pubkey len".into()))?;
    let vk = VerifyingKey::from_bytes(&pk_arr).map_err(|e| ReceiptError::Crypto(e.to_string()))?;
    let sig = hex::decode(&r.sig).map_err(|e| ReceiptError::Crypto(e.to_string()))?;
    let sig_arr: [u8; 64] = sig
        .as_slice()
        .try_into()
        .map_err(|_| ReceiptError::Crypto("bad sig len".into()))?;
    vk.verify(&v2_preimage(r), &Signature::from_bytes(&sig_arr))
        .map_err(|e| ReceiptError::Verify(format!("signature invalid: {e}")))
}

/// Validate the entire trust bundle upfront: non-empty, canonical key ids and
/// pubkeys, sane validity windows, unique key ids across all (even unused)
/// keys, and canonical revocation entries.
pub fn validate_trust_bundle(bundle: &TrustBundle) -> Result<()> {
    if bundle.keys.is_empty() {
        return Err(ReceiptError::Verify("empty trust bundle".into()));
    }
    let mut seen_key_ids = HashSet::new();
    for key in &bundle.keys {
        validate_key_id(&key.key_id)?;
        validate_hex_lower("bundle pubkey", &key.pubkey_hex, 64)?;
        if key.not_before > key.not_after {
            return Err(ReceiptError::Verify("invalid key validity window".into()));
        }
        if !seen_key_ids.insert(&key.key_id) {
            return Err(ReceiptError::Verify("ambiguous key_id in bundle".into()));
        }
    }
    let mut seen_revoked = HashSet::new();
    for revoked in &bundle.revoked_key_ids {
        validate_key_id(revoked)?;
        if !seen_revoked.insert(revoked) {
            return Err(ReceiptError::Verify(
                "duplicate revoked_key_id in bundle".into(),
            ));
        }
    }
    Ok(())
}

/// Verify with a trust bundle: known, non-revoked, time-valid key id only.
pub fn verify_with_trust_bundle(
    r: &ReceiptV2,
    bundle: &TrustBundle,
    now_unix_ms: u64,
) -> Result<()> {
    validate_trust_bundle(bundle)?;
    if bundle.revoked_key_ids.contains(&r.key_id) {
        return Err(ReceiptError::Verify("key_id revoked".into()));
    }
    let mut trusted = bundle.keys.iter().filter(|k| k.key_id == r.key_id);
    let Some(key) = trusted.next() else {
        return Err(ReceiptError::Verify("unknown key_id".into()));
    };
    if trusted.next().is_some() {
        return Err(ReceiptError::Verify("ambiguous key_id in bundle".into()));
    }
    if now_unix_ms < key.not_before || now_unix_ms > key.not_after {
        return Err(ReceiptError::Verify("key outside validity window".into()));
    }
    if key.pubkey_hex != r.pubkey {
        return Err(ReceiptError::Verify("pubkey not bound to key_id".into()));
    }
    verify_receipt_v2(r, &key.pubkey_hex)
}

/// Chain link hash for V2, binding the full replay/ordering context.
pub fn chain_prev_hash_v2(prev: &ReceiptV2) -> String {
    let body = format!(
        "prev={}\nv={}\nalg={}\nkey_id={}\nevent={}\nsig={}\npubkey={}\nseq={}\nsession={}\nnonce={}\nissued_at={}\nactor={}",
        prev.prev_hash,
        prev.version,
        prev.alg.as_str(),
        prev.key_id,
        prev.event_hash,
        prev.sig,
        prev.pubkey,
        prev.sequence,
        prev.session_id,
        prev.nonce,
        prev.issued_at_unix_ms,
        prev.actor_kind.as_str()
    );
    let mut h = sha2::Sha256::new();
    h.update(CHAIN_V1_DOMAIN);
    h.update(body.as_bytes());
    hex::encode(h.finalize())
}

/// Verify a V2 chain with monotonic sequence, session continuity and unique nonces.
pub fn verify_chain_v2(
    receipts: &[ReceiptV2],
    expected_pubkey_hex: &str,
    expected_genesis_prev_hash: &str,
    expected_session_id: &str,
) -> Result<()> {
    if receipts.is_empty() {
        return Err(ReceiptError::Verify("empty v2 receipt chain".into()));
    }
    validate_hex_lower("expected_pubkey", expected_pubkey_hex, 64)?;
    validate_prev_hash(expected_genesis_prev_hash)?;
    validate_identifier("session_id", expected_session_id)?;
    let mut nonces = HashSet::new();
    let mut prev: Option<&ReceiptV2> = None;
    for (i, r) in receipts.iter().enumerate() {
        verify_receipt_v2(r, expected_pubkey_hex)?;
        if r.session_id != expected_session_id {
            return Err(ReceiptError::Verify("session continuity violation".into()));
        }
        if !nonces.insert(&r.nonce) {
            return Err(ReceiptError::Verify("nonce replay in chain".into()));
        }
        if r.sequence != (i as u64) + 1 {
            return Err(ReceiptError::Verify("sequence discontinuity".into()));
        }
        if i == 0 && r.prev_hash != expected_genesis_prev_hash {
            return Err(ReceiptError::Verify("genesis prev_hash mismatch".into()));
        }
        if let Some(p) = prev {
            if r.prev_hash != chain_prev_hash_v2(p) {
                return Err(ReceiptError::Verify("prev_hash chain mismatch".into()));
            }
            if r.pubkey != p.pubkey || r.key_id != p.key_id {
                return Err(ReceiptError::Verify("signer continuity violation".into()));
            }
            if r.issued_at_unix_ms < p.issued_at_unix_ms {
                return Err(ReceiptError::Verify("issued_at went backwards".into()));
            }
        }
        prev = Some(r);
    }
    Ok(())
}

fn validate_checkpoint(cp: &ChainCheckpoint) -> Result<()> {
    if cp.expected_len == 0 {
        return Err(ReceiptError::Verify(
            "checkpoint len must be positive".into(),
        ));
    }
    if !is_canonical_sha256_hex(&cp.expected_terminal_event_hash) {
        return Err(ReceiptError::Verify("non-canonical checkpoint hash".into()));
    }
    Ok(())
}

/// V1 chain + exact length + terminal hash. Closes valid-prefix truncation.
pub fn verify_chain_with_checkpoint(
    receipts: &[ReceiptEnvelope],
    expected_pubkey_hex: &str,
    expected_genesis_prev_hash: &str,
    cp: &ChainCheckpoint,
) -> Result<()> {
    validate_checkpoint(cp)?;
    if receipts.len() != cp.expected_len {
        return Err(ReceiptError::Verify("chain length mismatch".into()));
    }
    crate::verify_chain(receipts, expected_pubkey_hex, expected_genesis_prev_hash)?;
    let terminal = receipts
        .last()
        .ok_or_else(|| ReceiptError::Verify("empty receipt chain".into()))?;
    if terminal.event_hash != cp.expected_terminal_event_hash {
        return Err(ReceiptError::Verify("terminal event hash mismatch".into()));
    }
    Ok(())
}

/// V2 chain + exact length + terminal hash checkpoint.
pub fn verify_chain_with_checkpoint_v2(
    receipts: &[ReceiptV2],
    expected_pubkey_hex: &str,
    expected_genesis_prev_hash: &str,
    expected_session_id: &str,
    cp: &ChainCheckpoint,
) -> Result<()> {
    validate_checkpoint(cp)?;
    if receipts.len() != cp.expected_len {
        return Err(ReceiptError::Verify("chain length mismatch".into()));
    }
    verify_chain_v2(
        receipts,
        expected_pubkey_hex,
        expected_genesis_prev_hash,
        expected_session_id,
    )?;
    let terminal = receipts
        .last()
        .ok_or_else(|| ReceiptError::Verify("empty v2 receipt chain".into()))?;
    if terminal.event_hash != cp.expected_terminal_event_hash {
        return Err(ReceiptError::Verify("terminal event hash mismatch".into()));
    }
    Ok(())
}

/// Result for one session of a receipt log.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct SessionVerdict {
    pub session_id: String,
    pub receipts: usize,
    /// False when no checkpoint was supplied: a truncated tail is undetectable.
    pub tail_checked: bool,
}

/// Verify a JSONL receipt log. Receipts are grouped by `session_id` preserving
/// file order and each chain is verified from `GENESIS`. Any failure is `Err`,
/// including a checkpoint whose session is missing from the log.
pub fn verify_log_v2(
    raw: &str,
    pubkey_hex: &str,
    checkpoints: &std::collections::BTreeMap<String, ChainCheckpoint>,
) -> Result<Vec<SessionVerdict>> {
    let mut order: Vec<String> = Vec::new();
    let mut sessions: std::collections::BTreeMap<String, Vec<ReceiptV2>> = Default::default();
    for line in raw.lines().filter(|l| !l.trim().is_empty()) {
        let r = parse_receipt_v2_json(line)?;
        let chain = sessions.entry(r.session_id.clone()).or_default();
        if chain.is_empty() {
            order.push(r.session_id.clone());
        }
        chain.push(r);
    }
    if order.is_empty() {
        return Err(ReceiptError::Verify("empty v2 receipt log".into()));
    }
    if checkpoints.keys().any(|k| !sessions.contains_key(k)) {
        return Err(ReceiptError::Verify(
            "checkpointed session missing from log".into(),
        ));
    }
    let mut out = Vec::with_capacity(order.len());
    for session_id in order {
        let chain = sessions.remove(&session_id).unwrap_or_default();
        let checkpoint = checkpoints.get(&session_id);
        match checkpoint {
            Some(cp) => {
                verify_chain_with_checkpoint_v2(&chain, pubkey_hex, "GENESIS", &session_id, cp)?
            }
            None => verify_chain_v2(&chain, pubkey_hex, "GENESIS", &session_id)?,
        }
        out.push(SessionVerdict {
            receipts: chain.len(),
            tail_checked: checkpoint.is_some(),
            session_id,
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const PK: &str = "pk-1";
    const SESSION: &str = "session-1";
    const GENESIS: &str = "GENESIS";

    fn key() -> Keypair {
        Keypair::generate()
    }

    fn v2(k: &Keypair, seq: u64, nonce: &str) -> ReceiptV2 {
        issue_receipt_v2(
            k,
            PK,
            GENESIS,
            seq,
            SESSION,
            nonce,
            1_700_000_000_000,
            ActorKind::Agent,
            r#"{"tool":"fs.read","decision":"allow"}"#,
        )
        .unwrap()
    }

    fn bundle(k: &Keypair) -> TrustBundle {
        TrustBundle {
            keys: vec![TrustKey {
                key_id: PK.into(),
                pubkey_hex: k.verifying_key_hex(),
                not_before: 1_600_000_000_000,
                not_after: 1_800_000_000_000,
            }],
            revoked_key_ids: Vec::new(),
        }
    }

    #[test]
    fn v2_roundtrip() {
        let k = key();
        let r = v2(&k, 1, "n1");
        verify_receipt_v2(&r, &k.verifying_key_hex()).unwrap();
        let txt = serde_json::to_string(&r).unwrap();
        let parsed = parse_receipt_v2_json(&txt).unwrap();
        verify_receipt_v2(&parsed, &k.verifying_key_hex()).unwrap();
    }

    #[test]
    fn v2_tamper_context_rejected() {
        let k = key();
        let mut r = v2(&k, 1, "n1");
        r.nonce = "other".into();
        assert!(verify_receipt_v2(&r, &k.verifying_key_hex()).is_err());
        let mut r2 = v2(&k, 1, "n1");
        r2.sequence = 2;
        assert!(verify_receipt_v2(&r2, &k.verifying_key_hex()).is_err());
    }

    #[test]
    fn domain_separation_rejects_v1_signature() {
        let k = key();
        let r1 = crate::issue_receipt(&k, GENESIS, r#"{"a":1}"#).unwrap();
        let mut r2 = v2(&k, 1, "n1");
        r2.event_hash = r1.event_hash.clone();
        r2.payload_canonical_json = r1.payload_canonical_json.clone();
        r2.prev_hash = r1.prev_hash.clone();
        r2.sig = r1.sig.clone();
        assert!(verify_receipt_v2(&r2, &k.verifying_key_hex()).is_err());
    }

    #[test]
    fn mldsa65_fails_closed() {
        let k = key();
        let mut r = v2(&k, 1, "n1");
        r.alg = SignatureAlg::MlDsa65;
        let err = verify_receipt_v2(&r, &k.verifying_key_hex()).unwrap_err();
        assert!(err.to_string().contains("fail closed"));
    }

    #[test]
    fn trust_bundle_checks_revocation_window_and_binding() {
        let k = key();
        let r = v2(&k, 1, "n1");
        let b = bundle(&k);
        verify_with_trust_bundle(&r, &b, 1_700_000_000_000).unwrap();
        assert!(verify_with_trust_bundle(&r, &b, 1_500_000_000_000).is_err());
        assert!(verify_with_trust_bundle(&r, &b, 1_900_000_000_000).is_err());
        let mut revoked = b.clone();
        revoked.revoked_key_ids.push(PK.into());
        assert!(verify_with_trust_bundle(&r, &revoked, 1_700_000_000_000).is_err());
        let mut other = bundle(&key());
        other.keys[0].key_id = PK.into();
        assert!(verify_with_trust_bundle(&r, &other, 1_700_000_000_000).is_err());
        assert!(verify_with_trust_bundle(&r, &TrustBundle::default(), 1_700_000_000_000).is_err());
    }

    #[test]
    fn v2_chain_checks_sequence_session_nonce() {
        let k = key();
        let r1 = v2(&k, 1, "n1");
        let p = chain_prev_hash_v2(&r1);
        let r2 = issue_receipt_v2(
            &k,
            PK,
            &p,
            2,
            SESSION,
            "n2",
            1_700_000_000_001,
            ActorKind::HumanApproval,
            r#"{"tool":"email.send"}"#,
        )
        .unwrap();
        verify_chain_v2(
            &[r1.clone(), r2.clone()],
            &k.verifying_key_hex(),
            GENESIS,
            SESSION,
        )
        .unwrap();
        let mut bad = r2.clone();
        bad.sequence = 7;
        assert!(
            verify_chain_v2(&[r1.clone(), bad], &k.verifying_key_hex(), GENESIS, SESSION).is_err()
        );
        let replay = r2.clone();
        assert!(
            verify_chain_v2(&[r1, r2, replay], &k.verifying_key_hex(), GENESIS, SESSION).is_err()
        );
    }

    #[test]
    fn checkpoint_closes_tail_truncation() {
        let k = key();
        let r1 = v2(&k, 1, "n1");
        let p = chain_prev_hash_v2(&r1);
        let r2 = issue_receipt_v2(
            &k,
            PK,
            &p,
            2,
            SESSION,
            "n2",
            1_700_000_000_001,
            ActorKind::Agent,
            r#"{"n":2}"#,
        )
        .unwrap();
        let cp = ChainCheckpoint {
            expected_len: 2,
            expected_terminal_event_hash: r2.event_hash.clone(),
        };
        verify_chain_with_checkpoint_v2(
            &[r1.clone(), r2.clone()],
            &k.verifying_key_hex(),
            GENESIS,
            SESSION,
            &cp,
        )
        .unwrap();
        assert!(verify_chain_with_checkpoint_v2(
            std::slice::from_ref(&r1),
            &k.verifying_key_hex(),
            GENESIS,
            SESSION,
            &cp,
        )
        .is_err());
        let bad_cp = ChainCheckpoint {
            expected_len: 2,
            expected_terminal_event_hash: r2.event_hash.to_uppercase(),
        };
        assert!(verify_chain_with_checkpoint_v2(
            &[r1, r2],
            &k.verifying_key_hex(),
            GENESIS,
            SESSION,
            &bad_cp,
        )
        .is_err());
    }

    #[test]
    fn v1_checkpoint_closes_prefix_truncation() {
        let k = key();
        let r1 = crate::issue_receipt(&k, GENESIS, r#"{"n":1}"#).unwrap();
        let p = crate::chain_prev_hash(&r1);
        let r2 = crate::issue_receipt(&k, &p, r#"{"n":2}"#).unwrap();
        let cp = ChainCheckpoint {
            expected_len: 2,
            expected_terminal_event_hash: r2.event_hash.clone(),
        };
        crate::verify_chain(&[r1.clone(), r2.clone()], &k.verifying_key_hex(), GENESIS).unwrap();
        verify_chain_with_checkpoint(
            &[r1.clone(), r2.clone()],
            &k.verifying_key_hex(),
            GENESIS,
            &cp,
        )
        .unwrap();
        assert!(
            verify_chain_with_checkpoint(&[r1], &k.verifying_key_hex(), GENESIS, &cp,).is_err()
        );
    }

    #[test]
    fn canonical_sha256_hex_is_strict() {
        assert!(is_canonical_sha256_hex(&"a".repeat(64)));
        assert!(!is_canonical_sha256_hex(&"A".repeat(64)));
        assert!(!is_canonical_sha256_hex(&"a".repeat(63)));
    }

    #[test]
    fn v2_identifiers_reject_hidden_unicode_and_controls() {
        let k = key();
        for ch in [
            '\u{00AD}',
            '\u{061C}',
            '\u{180E}',
            '\u{2028}',
            '\u{2029}',
            '\u{FFF9}',
            '\u{1BCA0}',
            '\u{200B}',
            '\u{202E}',
        ] {
            let sid = format!("s{ch}1");
            assert!(
                issue_receipt_v2(
                    &k,
                    PK,
                    GENESIS,
                    1,
                    &sid,
                    "n1",
                    1_700_000_000_000,
                    ActorKind::Agent,
                    r#"{"n":1}"#,
                )
                .is_err(),
                "session_id with U+{:04X} must be rejected",
                ch as u32
            );
            let nonce = format!("n{ch}1");
            assert!(
                issue_receipt_v2(
                    &k,
                    PK,
                    GENESIS,
                    1,
                    SESSION,
                    &nonce,
                    1_700_000_000_000,
                    ActorKind::Agent,
                    r#"{"n":1}"#,
                )
                .is_err(),
                "nonce with U+{:04X} must be rejected",
                ch as u32
            );
        }
    }

    #[test]
    fn trust_bundle_rejects_duplicate_unrelated_key_id() {
        let k = key();
        let r = v2(&k, 1, "n1");
        let mut b = bundle(&k);
        let dup = TrustKey {
            key_id: "key-unused".into(),
            pubkey_hex: key().verifying_key_hex(),
            not_before: 1_600_000_000_000,
            not_after: 1_800_000_000_000,
        };
        b.keys.push(dup.clone());
        assert!(verify_with_trust_bundle(&r, &b, 1_700_000_000_000).is_ok());
        b.keys.push(dup);
        let err = verify_with_trust_bundle(&r, &b, 1_700_000_000_000).unwrap_err();
        assert!(err.to_string().contains("ambiguous key_id"));
        assert!(validate_trust_bundle(&b).is_err());
    }

    #[test]
    fn trust_bundle_validates_all_entries_upfront() {
        let k = key();
        let mut b = bundle(&k);
        b.revoked_key_ids = vec!["rev-1".into(), "rev-1".into()];
        assert!(validate_trust_bundle(&b).is_err());

        let mut b = bundle(&k);
        b.keys[0].not_before = 2;
        b.keys[0].not_after = 1;
        assert!(validate_trust_bundle(&b).is_err());

        let mut b = bundle(&k);
        b.keys[0].pubkey_hex = "A".repeat(64);
        assert!(validate_trust_bundle(&b).is_err());

        let mut b = bundle(&k);
        b.keys[0].key_id = String::new();
        assert!(validate_trust_bundle(&b).is_err());

        assert!(validate_trust_bundle(&TrustBundle::default()).is_err());
    }
}
