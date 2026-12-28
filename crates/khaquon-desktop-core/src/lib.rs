#![forbid(unsafe_code)]
//! GUI-independent logic of Khaquon Desktop. The Tauri shell only maps IPC
//! commands onto this crate, so everything here is testable without a window.

pub mod audit;
pub mod entitlement;
pub mod error;
pub mod evidence;
pub mod paths;
pub mod policy;
pub mod proxy;
pub mod receipts;
pub mod redteam;
pub mod secrets;
pub mod settings;

pub use error::{DesktopError, Result};

/// Pricing contract shared byte-for-byte with the website and API.
pub const PRICING_CONTRACT_JSON: &str = include_str!("../pricing-contract.json");

/// Packs the free tier may hold; must equal `limits.communitySharedPolicyPacks`.
pub const COMMUNITY_POLICY_PACKS: usize = 3;

pub fn now_unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    #[test]
    fn pricing_contract_matches_the_enforced_limit_and_pinned_digest() {
        let v: serde_json::Value = serde_json::from_str(super::PRICING_CONTRACT_JSON).unwrap();
        assert_eq!(
            v["limits"]["communitySharedPolicyPacks"],
            super::COMMUNITY_POLICY_PACKS
        );
        assert_eq!(v["limits"]["communityAuditedCallsPerMonth"], 100_000);
        // quanyom-ui pins the same digest in api/pricing-parity.test.ts. Change both.
        let lf = super::PRICING_CONTRACT_JSON.replace("\r\n", "\n");
        assert_eq!(
            caplane_receipts::sha256_hex(lf.as_bytes()),
            "0e4e94bd73db280b43b6efdb3bfc4adbb69934d2cea96edf9e00a3b9ec95fcce"
        );
    }
}
