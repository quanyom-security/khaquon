//! Offline verification of signed entitlements issued by the control plane
//! (`api/lib/entitlement.ts` in quanyom-ui). An entitlement can only add paid
//! features. Nothing in the free tier ever depends on one.

use crate::error::{invalid, DesktopError, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};

const DOMAIN: &[u8] = b"KHAQUON-ENTITLEMENT-V1\0";
const MAX_ENVELOPE_BYTES: usize = 2048;
const MAX_VALIDITY_MS: u64 = 24 * 60 * 60 * 1000;
const MAX_GRACE_MS: u64 = 7 * 24 * 60 * 60 * 1000;
const MAX_CLOCK_SKEW_MS: u64 = 5 * 60 * 1000;

pub const FEATURE_UNLIMITED_PACKS: &str = "policy_packs_unlimited";
pub const FEATURE_STRIKE_CI: &str = "strike_ci";

/// A trusted issuer key.
#[derive(Debug, Clone)]
pub struct Issuer {
    pub key_id: String,
    pub pubkey_hex: String,
}

/// Issuer compiled into this build as `KHAQUON_ENTITLEMENT_ISSUER=<keyId>:<hex>`.
/// Without it every entitlement is refused and only the free tier is available.
pub fn built_in_issuers() -> Vec<Issuer> {
    option_env!("KHAQUON_ENTITLEMENT_ISSUER")
        .and_then(|v| v.split_once(':'))
        .map(|(id, key)| Issuer {
            key_id: id.into(),
            pubkey_hex: key.into(),
        })
        .into_iter()
        .collect()
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Envelope {
    v: u32,
    key_id: String,
    payload_b64: String,
    sig_b64: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Payload {
    v: u32,
    aud: String,
    entitlement_id: String,
    org_id: String,
    plan_tier: String,
    features: Vec<String>,
    device_id: Option<String>,
    issued_at_unix_ms: u64,
    expires_at_unix_ms: u64,
    offline_grace_until_unix_ms: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Phase {
    /// No usable entitlement: the full free tier.
    Community,
    Active,
    /// Past expiry but inside the offline grace period; paid features still work.
    Grace,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Entitlement {
    pub phase: Phase,
    pub plan_tier: String,
    pub features: Vec<String>,
    pub entitlement_id: Option<String>,
    pub org_id: Option<String>,
    pub expires_at_unix_ms: Option<u64>,
    pub grace_until_unix_ms: Option<u64>,
}

impl Entitlement {
    pub fn community() -> Self {
        Self {
            phase: Phase::Community,
            plan_tier: "community".into(),
            features: Vec::new(),
            entitlement_id: None,
            org_id: None,
            expires_at_unix_ms: None,
            grace_until_unix_ms: None,
        }
    }

    pub fn has(&self, feature: &str) -> bool {
        self.phase != Phase::Community && self.features.iter().any(|f| f == feature)
    }
}

fn signing_bytes(key_id: &str, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(DOMAIN.len() + 6 + key_id.len() + payload.len());
    out.extend_from_slice(DOMAIN);
    out.extend_from_slice(&(key_id.len() as u16).to_be_bytes());
    out.extend_from_slice(key_id.as_bytes());
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

/// Verify an envelope. The signature is checked before the payload is parsed.
/// A genuine but fully expired entitlement returns `community`, not an error.
pub fn verify(raw: &str, issuers: &[Issuer], device_id: &str, now: u64) -> Result<Entitlement> {
    let refuse = |why: &str| DesktopError::Denied(format!("Entitlement refused: {why}."));
    if raw.len() > MAX_ENVELOPE_BYTES {
        return Err(refuse("it is too large"));
    }
    let env: Envelope = serde_json::from_str(raw.trim()).map_err(|_| refuse("not an envelope"))?;
    if env.v != 1 {
        return Err(refuse("unsupported version"));
    }
    let issuer = issuers
        .iter()
        .find(|i| i.key_id == env.key_id)
        .ok_or_else(|| refuse("this build does not trust its issuer"))?;
    let key: [u8; 32] = hex::decode(&issuer.pubkey_hex)
        .ok()
        .and_then(|k| k.try_into().ok())
        .ok_or_else(|| refuse("the issuer key is malformed"))?;
    let key = VerifyingKey::from_bytes(&key).map_err(|_| refuse("the issuer key is malformed"))?;
    if key.is_weak() {
        return Err(refuse("the issuer key is weak"));
    }
    let payload = URL_SAFE_NO_PAD
        .decode(&env.payload_b64)
        .map_err(|_| refuse("bad encoding"))?;
    let sig = URL_SAFE_NO_PAD
        .decode(&env.sig_b64)
        .ok()
        .and_then(|s| Signature::from_slice(&s).ok())
        .ok_or_else(|| refuse("bad encoding"))?;
    key.verify_strict(&signing_bytes(&env.key_id, &payload), &sig)
        .map_err(|_| refuse("the signature does not match"))?;

    let p: Payload = serde_json::from_slice(&payload).map_err(|_| refuse("unexpected contents"))?;
    if p.v != 1 || p.aud != "khaquon-desktop" {
        return Err(refuse("it is for another product"));
    }
    if p.device_id.as_deref().is_some_and(|d| d != device_id) {
        return Err(refuse("it belongs to another device"));
    }
    let validity = p.expires_at_unix_ms.checked_sub(p.issued_at_unix_ms);
    let grace = p
        .offline_grace_until_unix_ms
        .checked_sub(p.expires_at_unix_ms);
    if !validity.is_some_and(|v| v <= MAX_VALIDITY_MS) || !grace.is_some_and(|g| g <= MAX_GRACE_MS)
    {
        return Err(refuse("its validity period is out of range"));
    }
    if p.issued_at_unix_ms > now.saturating_add(MAX_CLOCK_SKEW_MS) {
        return Err(refuse("it was issued in the future; check the PC clock"));
    }
    let phase = if now < p.expires_at_unix_ms {
        Phase::Active
    } else if now < p.offline_grace_until_unix_ms {
        Phase::Grace
    } else {
        return Ok(Entitlement::community());
    };
    Ok(Entitlement {
        phase,
        plan_tier: p.plan_tier,
        features: p.features,
        entitlement_id: Some(p.entitlement_id),
        org_id: Some(p.org_id),
        expires_at_unix_ms: Some(p.expires_at_unix_ms),
        grace_until_unix_ms: Some(p.offline_grace_until_unix_ms),
    })
}

/// Bounded read of an entitlement file.
pub fn read_file(path: &std::path::Path) -> Result<String> {
    let path = crate::paths::check_local_path(path)?;
    caplane_scan::fs_guard::read_file_bounded(&path, MAX_ENVELOPE_BYTES as u64).map_err(invalid)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use serde_json::{json, Value};

    const T0: u64 = 1_800_000_000_000;
    const DEVICE: &str = "00112233445566778899aabbccddeeff";

    fn issuers() -> Vec<Issuer> {
        let key = SigningKey::from_bytes(&[9u8; 32]);
        vec![Issuer {
            key_id: "ent-test-1".into(),
            pubkey_hex: hex::encode(key.verifying_key().to_bytes()),
        }]
    }

    fn payload() -> Value {
        json!({
            "v": 1, "aud": "khaquon-desktop", "entitlementId": "e1", "orgId": "o1",
            "planTier": "team", "features": [FEATURE_UNLIMITED_PACKS], "deviceId": null,
            "issuedAtUnixMs": T0, "expiresAtUnixMs": T0 + MAX_VALIDITY_MS,
            "offlineGraceUntilUnixMs": T0 + MAX_VALIDITY_MS + MAX_GRACE_MS,
        })
    }

    fn seal(p: &Value) -> String {
        let body = p.to_string().into_bytes();
        let sig = SigningKey::from_bytes(&[9u8; 32]).sign(&signing_bytes("ent-test-1", &body));
        json!({ "v": 1, "keyId": "ent-test-1", "payloadB64": URL_SAFE_NO_PAD.encode(&body),
                "sigB64": URL_SAFE_NO_PAD.encode(sig.to_bytes()) })
        .to_string()
    }

    fn check(p: &Value, now: u64) -> Result<Entitlement> {
        verify(&seal(p), &issuers(), DEVICE, now)
    }

    #[test]
    fn active_then_grace_then_community() {
        let p = payload();
        let active = check(&p, T0 + 1).unwrap();
        assert_eq!(active.phase, Phase::Active);
        assert!(active.has(FEATURE_UNLIMITED_PACKS));
        assert!(!active.has(FEATURE_STRIKE_CI));
        let grace = check(&p, T0 + MAX_VALIDITY_MS).unwrap();
        assert_eq!(grace.phase, Phase::Grace);
        assert!(grace.has(FEATURE_UNLIMITED_PACKS));
        let ended = check(&p, T0 + MAX_VALIDITY_MS + MAX_GRACE_MS).unwrap();
        assert_eq!(ended.phase, Phase::Community);
        assert!(!ended.has(FEATURE_UNLIMITED_PACKS));
    }

    #[test]
    fn refuses_forged_or_out_of_range_entitlements() {
        for (field, value) in [
            ("aud", json!("other")),
            ("deviceId", json!("ff112233445566778899aabbccddeeff")),
            ("expiresAtUnixMs", json!(T0 + MAX_VALIDITY_MS + 1)),
            ("offlineGraceUntilUnixMs", json!(u64::MAX)),
            ("issuedAtUnixMs", json!(T0 + MAX_VALIDITY_MS + 1)),
            ("extra", json!(1)),
        ] {
            let mut p = payload();
            p[field] = value;
            assert!(check(&p, T0 + 1).is_err(), "{field}");
        }
        assert!(check(&payload(), T0 - MAX_CLOCK_SKEW_MS - 1).is_err());

        let good = seal(&payload());
        assert!(verify(&good, &[], DEVICE, T0).is_err());
        let mut env: Value = serde_json::from_str(&good).unwrap();
        let mut forged = payload();
        forged["planTier"] = json!("enterprise_vpc");
        env["payloadB64"] = json!(URL_SAFE_NO_PAD.encode(forged.to_string()));
        assert!(verify(&env.to_string(), &issuers(), DEVICE, T0).is_err());
    }

    /// The fixture is produced by quanyom-ui's own signing code.
    #[test]
    fn accepts_an_envelope_signed_by_the_control_plane_code() {
        let fixture: Value =
            serde_json::from_str(include_str!("../tests/fixtures/entitlement-ts.json")).unwrap();
        let issuers = [Issuer {
            key_id: "ent-test-1".into(),
            pubkey_hex: fixture["pubkeyHex"].as_str().unwrap().into(),
        }];
        let raw = fixture["envelope"].to_string();
        let ent = verify(&raw, &issuers, DEVICE, T0 + 1).unwrap();
        assert_eq!(ent.plan_tier, "team");
        assert!(ent.has(FEATURE_UNLIMITED_PACKS));
    }
}
