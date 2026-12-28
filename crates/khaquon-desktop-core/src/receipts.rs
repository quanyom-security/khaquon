//! Offline ReceiptV2 verification with the CLI's exit-code meaning.

use crate::error::{invalid, Result};
use crate::paths::check_local_path;
use caplane_receipts::v2::{
    is_canonical_sha256_hex, verify_log_v2, ChainCheckpoint, SessionVerdict,
};
use caplane_scan::fs_guard::read_file_bounded;
use serde::Serialize;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

const MAX_LOG_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReceiptVerdict {
    /// 0 = verified, 2 = tampered, malformed or signed by another key.
    pub rc: i32,
    pub message: String,
    pub pubkey_hex: String,
    pub log_sha256: String,
    pub sessions: Vec<SessionVerdict>,
}

/// `<log>.checkpoint.json`, written when the desktop proxy stops.
pub fn checkpoint_path(log: &Path) -> PathBuf {
    let mut name = log.as_os_str().to_owned();
    name.push(".checkpoint.json");
    PathBuf::from(name)
}

fn load_checkpoints(log: &Path) -> std::result::Result<BTreeMap<String, ChainCheckpoint>, String> {
    let path = checkpoint_path(log);
    if !path.exists() {
        return Ok(BTreeMap::new());
    }
    let raw = read_file_bounded(&path, MAX_LOG_BYTES).map_err(|e| e.to_string())?;
    serde_json::from_str(&raw).map_err(|e| format!("checkpoint file: {e}"))
}

pub fn verify_file(log: &Path, pubkey_hex: &str) -> Result<ReceiptVerdict> {
    let pubkey_hex = pubkey_hex.trim().to_ascii_lowercase();
    // A 32-byte key has the same shape as a SHA-256 digest.
    if !is_canonical_sha256_hex(&pubkey_hex) {
        return Err(invalid("The public key must be 64 hex characters."));
    }
    let raw = read_file_bounded(&check_local_path(log)?, MAX_LOG_BYTES).map_err(invalid)?;
    let result = load_checkpoints(log)
        .and_then(|cp| verify_log_v2(&raw, &pubkey_hex, &cp).map_err(|e| e.to_string()));
    let (rc, message, sessions) = match result {
        Ok(sessions) => {
            let message = if sessions.iter().all(|s| s.tail_checked) {
                "Signatures, hash chain and length match."
            } else {
                "Signatures and hash chain match. Without a checkpoint, receipts removed from the end cannot be detected."
            };
            (0, message.to_string(), sessions)
        }
        Err(e) => (2, format!("Verification failed: {e}"), Vec::new()),
    };
    Ok(ReceiptVerdict {
        rc,
        message,
        pubkey_hex,
        log_sha256: caplane_receipts::sha256_hex(raw.as_bytes()),
        sessions,
    })
}
