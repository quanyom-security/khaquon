#![forbid(unsafe_code)]

pub mod merkle;
pub mod pqc;
pub mod preparse;
pub mod v2;

pub use merkle::{merkle_proof, merkle_root, verify_inclusion};
pub use v2::{
    is_canonical_sha256_hex, parse_receipt_v2_json, validate_trust_bundle, verify_chain_v2,
    verify_chain_with_checkpoint, verify_chain_with_checkpoint_v2, verify_receipt_v2,
    verify_with_trust_bundle, ActorKind, ChainCheckpoint, ReceiptV2, SignatureAlg, TrustBundle,
    TrustKey,
};

use caplane_core::{canonicalize_json_str, CaplaneError};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

const MAX_PREV_HASH_LEN: usize = 128;
const MAX_PAYLOAD_LEN: usize = 64 * 1024;
const MAX_RECEIPT_JSON_LEN: usize = 128 * 1024;

#[derive(Debug, Error)]
pub enum ReceiptError {
    #[error("canonicalization failed: {0}")]
    Canonical(String),
    #[error("json error: {0}")]
    Json(String),
    #[error("crypto error: {0}")]
    Crypto(String),
    #[error("verification failed: {0}")]
    Verify(String),
}

pub type Result<T> = std::result::Result<T, ReceiptError>;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ReceiptEnvelope {
    pub version: u32,
    pub alg: String,
    pub prev_hash: String,
    pub event_hash: String,
    pub payload_canonical_json: String,
    pub sig: String,    // hex lowercase
    pub pubkey: String, // hex lowercase
}

pub struct Keypair {
    signing: SigningKey,
}

impl Keypair {
    pub fn generate() -> Self {
        let mut rng = OsRng;
        Self {
            signing: SigningKey::generate(&mut rng),
        }
    }
    pub fn from_seed_32(seed: [u8; 32]) -> Self {
        Self {
            signing: SigningKey::from_bytes(&seed),
        }
    }
    pub fn verifying_key_hex(&self) -> String {
        hex::encode(self.signing.verifying_key().to_bytes())
    }
    pub fn sign(&self, msg: &[u8]) -> String {
        hex::encode(self.signing.sign(msg).to_bytes())
    }
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    hex::encode(h.finalize())
}

pub fn canonical_json(input: &str) -> Result<String> {
    if input.len() > MAX_PAYLOAD_LEN {
        return Err(ReceiptError::Verify("payload too large".into()));
    }
    let v = canonicalize_json_str(input)
        .map_err(|e: CaplaneError| ReceiptError::Canonical(e.to_string()))?;
    Ok(v.to_canonical_json())
}

fn validate_prev_hash(prev_hash: &str) -> Result<()> {
    if prev_hash.is_empty() || prev_hash.len() > MAX_PREV_HASH_LEN {
        return Err(ReceiptError::Verify("invalid prev_hash length".into()));
    }
    if !prev_hash
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':' | '='))
    {
        return Err(ReceiptError::Verify("invalid prev_hash chars".into()));
    }
    Ok(())
}

fn validate_hex_lower(name: &str, s: &str, expected_len: usize) -> Result<()> {
    if s.len() != expected_len || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(ReceiptError::Verify(format!("invalid {name} hex")));
    }
    if s.bytes().any(|b| b.is_ascii_uppercase()) {
        return Err(ReceiptError::Verify(format!("non-canonical {name} hex")));
    }
    Ok(())
}

fn validate_receipt_shape(receipt: &ReceiptEnvelope) -> Result<()> {
    if receipt.version != 1 {
        return Err(ReceiptError::Verify("unsupported version".into()));
    }
    if receipt.alg != "ed25519-sha256" {
        return Err(ReceiptError::Verify("unsupported alg".into()));
    }
    validate_prev_hash(&receipt.prev_hash)?;
    validate_hex_lower("event_hash", &receipt.event_hash, 64)?;
    validate_hex_lower("sig", &receipt.sig, 128)?;
    validate_hex_lower("pubkey", &receipt.pubkey, 64)?;
    if receipt.payload_canonical_json.len() > MAX_PAYLOAD_LEN {
        return Err(ReceiptError::Verify("payload too large".into()));
    }
    Ok(())
}

pub fn parse_receipt_json(input: &str) -> Result<ReceiptEnvelope> {
    preparse::precheck_json_bounded(input, MAX_RECEIPT_JSON_LEN, 8)?;
    let receipt: ReceiptEnvelope =
        serde_json::from_str(input).map_err(|e| ReceiptError::Json(e.to_string()))?;
    validate_receipt_shape(&receipt)?;
    Ok(receipt)
}

fn signing_preimage(
    prev_hash: &str,
    event_hash: &str,
    payload_canonical_json: &str,
    alg: &str,
    version: u32,
) -> Vec<u8> {
    format!(
        "caplane-receipt-v{version}\nalg={alg}\nprev={prev_hash}\nevent={event_hash}\npayload={payload_canonical_json}"
    )
    .into_bytes()
}

pub fn issue_receipt(
    key: &Keypair,
    prev_hash: &str,
    payload_json: &str,
) -> Result<ReceiptEnvelope> {
    validate_prev_hash(prev_hash)?;
    let payload_canonical_json = canonical_json(payload_json)?;
    let event_hash = sha256_hex(payload_canonical_json.as_bytes());
    let version = 1u32;
    let alg = "ed25519-sha256".to_string();
    let preimage = signing_preimage(
        prev_hash,
        &event_hash,
        &payload_canonical_json,
        &alg,
        version,
    );
    let sig = key.sign(&preimage);
    let receipt = ReceiptEnvelope {
        version,
        alg,
        prev_hash: prev_hash.to_string(),
        event_hash,
        payload_canonical_json,
        sig,
        pubkey: key.verifying_key_hex(),
    };
    validate_receipt_shape(&receipt)?;
    Ok(receipt)
}

/// Verify receipt signature and payload binding. `expected_pubkey_hex` MUST be a trusted key.
pub fn verify_receipt(receipt: &ReceiptEnvelope, expected_pubkey_hex: &str) -> Result<()> {
    validate_hex_lower("expected_pubkey", expected_pubkey_hex, 64)?;
    validate_receipt_shape(receipt)?;
    if receipt.pubkey != expected_pubkey_hex {
        return Err(ReceiptError::Verify("untrusted pubkey".into()));
    }
    let canonical = canonical_json(&receipt.payload_canonical_json)?;
    if canonical != receipt.payload_canonical_json {
        return Err(ReceiptError::Verify("payload not canonical".into()));
    }
    let expected_hash = sha256_hex(canonical.as_bytes());
    if expected_hash != receipt.event_hash {
        return Err(ReceiptError::Verify("event hash mismatch".into()));
    }
    let preimage = signing_preimage(
        &receipt.prev_hash,
        &receipt.event_hash,
        &receipt.payload_canonical_json,
        &receipt.alg,
        receipt.version,
    );
    let pk_bytes = hex::decode(&receipt.pubkey).map_err(|e| ReceiptError::Crypto(e.to_string()))?;
    let pk_arr: [u8; 32] = pk_bytes
        .as_slice()
        .try_into()
        .map_err(|_| ReceiptError::Crypto("bad pubkey len".into()))?;
    let vk = VerifyingKey::from_bytes(&pk_arr).map_err(|e| ReceiptError::Crypto(e.to_string()))?;
    let sig_bytes = hex::decode(&receipt.sig).map_err(|e| ReceiptError::Crypto(e.to_string()))?;
    let sig_arr: [u8; 64] = sig_bytes
        .as_slice()
        .try_into()
        .map_err(|_| ReceiptError::Crypto("bad sig len".into()))?;
    let sig = Signature::from_bytes(&sig_arr);
    vk.verify(&preimage, &sig)
        .map_err(|e| ReceiptError::Verify(format!("signature invalid: {e}")))
}

pub fn chain_prev_hash(prev: &ReceiptEnvelope) -> String {
    // Bind chain to prev_hash + version/alg + event/sig/pubkey to reduce ambiguity.
    sha256_hex(
        format!(
            "prev={}\nv={}\nalg={}\nevent={}\nsig={}\npubkey={}",
            prev.prev_hash, prev.version, prev.alg, prev.event_hash, prev.sig, prev.pubkey
        )
        .as_bytes(),
    )
}

/// Verify a non-empty chain anchored at `expected_genesis_prev_hash` and signed by `expected_pubkey_hex`.
/// NOTE: this verifies the presented chain segment is internally valid and anchored; it does NOT prove
/// absence of omission/truncation beyond the provided receipts. Callers must enforce expected length/checkpoint.
pub fn verify_chain(
    receipts: &[ReceiptEnvelope],
    expected_pubkey_hex: &str,
    expected_genesis_prev_hash: &str,
) -> Result<()> {
    if receipts.is_empty() {
        return Err(ReceiptError::Verify("empty receipt chain".into()));
    }
    validate_hex_lower("expected_pubkey", expected_pubkey_hex, 64)?;
    validate_prev_hash(expected_genesis_prev_hash)?;
    let mut prev: Option<&ReceiptEnvelope> = None;
    for (i, r) in receipts.iter().enumerate() {
        verify_receipt(r, expected_pubkey_hex)?;
        if i == 0 && r.prev_hash != expected_genesis_prev_hash {
            return Err(ReceiptError::Verify("genesis prev_hash mismatch".into()));
        }
        if let Some(p) = prev {
            let expected_prev = chain_prev_hash(p);
            if r.prev_hash != expected_prev {
                return Err(ReceiptError::Verify("prev_hash chain mismatch".into()));
            }
            if r.pubkey != p.pubkey {
                return Err(ReceiptError::Verify("signer continuity violation".into()));
            }
        }
        prev = Some(r);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_and_verify_roundtrip() {
        let key = Keypair::generate();
        let r = issue_receipt(&key, "GENESIS", r#"{"tool":"fs.read","decision":"allow"}"#).unwrap();
        verify_receipt(&r, &key.verifying_key_hex()).unwrap();
    }

    #[test]
    fn tamper_detected() {
        let key = Keypair::generate();
        let mut r =
            issue_receipt(&key, "GENESIS", r#"{"tool":"fs.read","decision":"allow"}"#).unwrap();
        r.payload_canonical_json = r#"{"decision":"allow","tool":"fs.write"}"#.to_string();
        let err = verify_receipt(&r, &key.verifying_key_hex()).unwrap_err();
        assert!(
            err.to_string().contains("hash mismatch")
                || err.to_string().contains("canonical")
                || err.to_string().contains("signature")
        );
    }

    #[test]
    fn wrong_key_fails() {
        let key = Keypair::generate();
        let other = Keypair::generate();
        let mut r = issue_receipt(&key, "GENESIS", r#"{"a":1}"#).unwrap();
        r.pubkey = other.verifying_key_hex();
        let err = verify_receipt(&r, &key.verifying_key_hex()).unwrap_err();
        assert!(err.to_string().contains("untrusted pubkey"));
    }

    #[test]
    fn forged_self_signed_rejected_without_trust() {
        let legit = Keypair::generate();
        let attacker = Keypair::generate();
        let forged = issue_receipt(&attacker, "GENESIS", r#"{"n":"evil"}"#).unwrap();
        assert!(verify_receipt(&forged, &legit.verifying_key_hex()).is_err());
    }

    #[test]
    fn chain_verifies() {
        let key = Keypair::generate();
        let r1 = issue_receipt(&key, "GENESIS", r#"{"n":1}"#).unwrap();
        let prev = chain_prev_hash(&r1);
        let r2 = issue_receipt(&key, &prev, r#"{"n":2}"#).unwrap();
        verify_chain(&[r1, r2], &key.verifying_key_hex(), "GENESIS").unwrap();
    }

    #[test]
    fn broken_chain_fails() {
        let key = Keypair::generate();
        let r1 = issue_receipt(&key, "GENESIS", r#"{"n":1}"#).unwrap();
        let r2 = issue_receipt(&key, "wrong", r#"{"n":2}"#).unwrap();
        assert!(verify_chain(&[r1, r2], &key.verifying_key_hex(), "GENESIS").is_err());
    }

    #[test]
    fn mixed_key_chain_rejected() {
        let key1 = Keypair::generate();
        let key2 = Keypair::generate();
        let r1 = issue_receipt(&key1, "GENESIS", r#"{"n":1}"#).unwrap();
        let prev = chain_prev_hash(&r1);
        let r2 = issue_receipt(&key2, &prev, r#"{"n":2}"#).unwrap();
        assert!(verify_chain(&[r1, r2], &key1.verifying_key_hex(), "GENESIS").is_err());
    }

    #[test]
    fn arbitrary_first_prev_hash_rejected() {
        let key = Keypair::generate();
        let r = issue_receipt(&key, "NOT_GENESIS", r#"{"n":1}"#).unwrap();
        assert!(verify_chain(&[r], &key.verifying_key_hex(), "GENESIS").is_err());
    }

    #[test]
    fn alg_downgrade_rejected() {
        let key = Keypair::generate();
        let mut r = issue_receipt(&key, "GENESIS", r#"{"a":1}"#).unwrap();
        r.alg = "none".into();
        assert!(verify_receipt(&r, &key.verifying_key_hex()).is_err());
    }

    #[test]
    fn oversized_prev_hash_rejected() {
        let key = Keypair::generate();
        let big = "a".repeat(MAX_PREV_HASH_LEN + 1);
        assert!(issue_receipt(&key, &big, r#"{"a":1}"#).is_err());
    }

    #[test]
    fn uppercase_sig_rejected_as_non_canonical() {
        let key = Keypair::generate();
        let mut r = issue_receipt(&key, "GENESIS", r#"{"a":1}"#).unwrap();
        r.sig = r.sig.to_uppercase();
        let err = verify_receipt(&r, &key.verifying_key_hex()).unwrap_err();
        assert!(err.to_string().contains("non-canonical"));
    }

    #[test]
    fn empty_chain_rejected() {
        let key = Keypair::generate();
        let err = verify_chain(&[], &key.verifying_key_hex(), "GENESIS").unwrap_err();
        assert!(err.to_string().contains("empty receipt chain"));
    }

    #[test]
    fn parse_receipt_json_rejects_unknown_fields() {
        let key = Keypair::generate();
        let r = issue_receipt(&key, "GENESIS", r#"{"a":1}"#).unwrap();
        let mut v = serde_json::to_value(&r).unwrap();
        v.as_object_mut()
            .unwrap()
            .insert("extra".into(), serde_json::json!(true));
        let s = serde_json::to_string(&v).unwrap();
        assert!(parse_receipt_json(&s).is_err());
    }
}
