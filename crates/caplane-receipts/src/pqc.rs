//! Post-quantum cryptographic (PQC) agility upgrade contract (Phase 6 / QYM-053).
//!
//! Honesty notice: This module does NOT claim FIPS 140-3 validation or ship a custom
//! ML-DSA-65 implementation. Classical `Ed25519` is active today; `MlDsa65` and
//! `HybridEd25519MlDsa65` **fail closed** (zero silent downgrade to classical-only)
//! until a vetted FIPS-validated module and pinned NIST KAT vectors are integrated.

use crate::v2::SignatureAlg;
use crate::{validate_hex_lower, Keypair, ReceiptError, Result};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const PQC_HYBRID_DOMAIN: &[u8] = b"CAPLANE-PQC-HYBRID-V1\0";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HybridPolicy {
    /// Current verified baseline (Ed25519).
    ClassicalEd25519,
    /// Requires BOTH valid Ed25519 AND valid FIPS 204 ML-DSA-65 signatures (never downgrades).
    HybridEd25519MlDsa65,
    /// Requires FIPS 204 ML-DSA-65 signature (fail-closed until vetted backend + KATs).
    MlDsa65Only,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PqcReadinessStatus {
    pub active_alg: String,
    pub upgrade_target: String,
    pub fips_validated: bool,
    pub nist_kats_pinned: bool,
    pub mldsa65_backend_available: bool,
    pub downgrade_permitted: bool,
    pub notes: String,
}

pub fn describe_pqc_status() -> PqcReadinessStatus {
    PqcReadinessStatus {
        active_alg: SignatureAlg::Ed25519.as_str().to_string(),
        upgrade_target: "hybrid_ed25519_mldsa65".to_string(),
        fips_validated: false,
        nist_kats_pinned: false,
        mldsa65_backend_available: false,
        downgrade_permitted: false,
        notes: "Ed25519 is active. ML-DSA-65 and hybrid verification fail closed until a FIPS-validated module and pinned NIST ACVP/KAT vectors are integrated.".to_string(),
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HybridSignatureEnvelope {
    pub payload_sha256: String,
    pub ed25519_pubkey_hex: String,
    pub ed25519_sig_hex: String,
    pub mldsa65_pubkey_hex: Option<String>,
    pub mldsa65_sig_hex: Option<String>,
}

fn hybrid_preimage(payload_sha256: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(PQC_HYBRID_DOMAIN.len() + payload_sha256.len());
    out.extend_from_slice(PQC_HYBRID_DOMAIN);
    out.extend_from_slice(payload_sha256.as_bytes());
    out
}

pub fn issue_classical_hybrid_envelope(
    key: &Keypair,
    payload: &[u8],
) -> Result<HybridSignatureEnvelope> {
    let payload_sha256 = hex::encode(Sha256::digest(payload));
    let ed25519_sig_hex = key.sign(&hybrid_preimage(&payload_sha256));
    Ok(HybridSignatureEnvelope {
        payload_sha256,
        ed25519_pubkey_hex: key.verifying_key_hex(),
        ed25519_sig_hex,
        mldsa65_pubkey_hex: None,
        mldsa65_sig_hex: None,
    })
}

/// Verify an envelope under the requested `HybridPolicy`. Never downgrades silently.
pub fn verify_hybrid_envelope(
    env: &HybridSignatureEnvelope,
    payload: &[u8],
    expected_ed25519_pubkey_hex: &str,
    policy: HybridPolicy,
) -> Result<()> {
    validate_hex_lower("payload_sha256", &env.payload_sha256, 64)?;
    let actual_hash = hex::encode(Sha256::digest(payload));
    if actual_hash != env.payload_sha256 {
        return Err(ReceiptError::Verify("hybrid payload hash mismatch".into()));
    }

    match policy {
        HybridPolicy::ClassicalEd25519 => verify_ed25519_part(env, expected_ed25519_pubkey_hex),
        HybridPolicy::HybridEd25519MlDsa65 => {
            // Check classical signature first, then ALWAYS fail closed on missing/unvalidated ML-DSA-65.
            verify_ed25519_part(env, expected_ed25519_pubkey_hex)?;
            if env.mldsa65_pubkey_hex.is_none() || env.mldsa65_sig_hex.is_none() {
                return Err(ReceiptError::Verify(
                    "hybrid policy requires ML-DSA-65 signature (no classical downgrade)".into(),
                ));
            }
            Err(ReceiptError::Verify(
                "ML-DSA-65 verifier unavailable: fail closed pending FIPS module + NIST KATs"
                    .into(),
            ))
        }
        HybridPolicy::MlDsa65Only => Err(ReceiptError::Verify(
            "ML-DSA-65 verifier unavailable: fail closed pending FIPS module + NIST KATs".into(),
        )),
    }
}

fn verify_ed25519_part(
    env: &HybridSignatureEnvelope,
    expected_ed25519_pubkey_hex: &str,
) -> Result<()> {
    validate_hex_lower("expected_ed25519_pubkey", expected_ed25519_pubkey_hex, 64)?;
    validate_hex_lower("ed25519_pubkey", &env.ed25519_pubkey_hex, 64)?;
    validate_hex_lower("ed25519_sig", &env.ed25519_sig_hex, 128)?;
    if env.ed25519_pubkey_hex != expected_ed25519_pubkey_hex {
        return Err(ReceiptError::Verify("untrusted ed25519 pubkey".into()));
    }
    let pk_bytes =
        hex::decode(&env.ed25519_pubkey_hex).map_err(|e| ReceiptError::Crypto(e.to_string()))?;
    let pk_arr: [u8; 32] = pk_bytes
        .as_slice()
        .try_into()
        .map_err(|_| ReceiptError::Crypto("bad pubkey len".into()))?;
    let vk = VerifyingKey::from_bytes(&pk_arr).map_err(|e| ReceiptError::Crypto(e.to_string()))?;
    let sig_bytes =
        hex::decode(&env.ed25519_sig_hex).map_err(|e| ReceiptError::Crypto(e.to_string()))?;
    let sig_arr: [u8; 64] = sig_bytes
        .as_slice()
        .try_into()
        .map_err(|_| ReceiptError::Crypto("bad sig len".into()))?;
    vk.verify(
        &hybrid_preimage(&env.payload_sha256),
        &Signature::from_bytes(&sig_arr),
    )
    .map_err(|e| ReceiptError::Verify(format!("ed25519 signature invalid: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pqc_status_is_honest_about_fips_and_kats() {
        let st = describe_pqc_status();
        assert_eq!(st.active_alg, "ed25519");
        assert!(!st.fips_validated);
        assert!(!st.nist_kats_pinned);
        assert!(!st.downgrade_permitted);
    }

    #[test]
    fn classical_verifies_and_hybrid_never_downgrades() {
        let k = Keypair::generate();
        let payload = br#"{"event":"delegation","ok":true}"#;
        let env = issue_classical_hybrid_envelope(&k, payload).unwrap();

        verify_hybrid_envelope(
            &env,
            payload,
            &k.verifying_key_hex(),
            HybridPolicy::ClassicalEd25519,
        )
        .unwrap();

        // Tampered payload fails
        assert!(verify_hybrid_envelope(
            &env,
            br#"{"event":"tampered"}"#,
            &k.verifying_key_hex(),
            HybridPolicy::ClassicalEd25519,
        )
        .is_err());

        // Hybrid & ML-DSA-65-only MUST fail closed (no silent classical downgrade!)
        let err_hyb = verify_hybrid_envelope(
            &env,
            payload,
            &k.verifying_key_hex(),
            HybridPolicy::HybridEd25519MlDsa65,
        )
        .unwrap_err();
        assert!(err_hyb.to_string().contains("no classical downgrade"));

        assert!(verify_hybrid_envelope(
            &env,
            payload,
            &k.verifying_key_hex(),
            HybridPolicy::MlDsa65Only,
        )
        .is_err());
    }
}
