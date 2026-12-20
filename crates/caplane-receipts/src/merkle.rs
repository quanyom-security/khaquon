//! Merkle root export and inclusion proofs over receipt event hashes.

use crate::v2::is_canonical_sha256_hex;
use crate::{ReceiptError, Result};
use sha2::{Digest, Sha256};

const LEAF_DOMAIN: &[u8] = b"CAPLANE-MERKLE-LEAF\0";
const NODE_DOMAIN: &[u8] = b"CAPLANE-MERKLE-NODE\0";
const ROOT_DOMAIN: &[u8] = b"CAPLANE-MERKLE-ROOT\0";
const MAX_LEAVES: usize = 1_000_000;

fn leaf(event_hash: &str) -> Result<[u8; 32]> {
    if !is_canonical_sha256_hex(event_hash) {
        return Err(ReceiptError::Verify("non-canonical leaf hash".into()));
    }
    let mut h = Sha256::new();
    h.update(LEAF_DOMAIN);
    h.update(event_hash.as_bytes());
    Ok(h.finalize().into())
}

fn node(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(NODE_DOMAIN);
    h.update(left);
    h.update(right);
    h.finalize().into()
}

/// Bind the committed tree size into the root so the same proof/tree shape
/// cannot verify under a different claimed `total_leaves`.
fn finalize_root(top: &[u8; 32], total_leaves: usize) -> [u8; 32] {
    let count = u64::try_from(total_leaves).unwrap_or(u64::MAX);
    let mut h = Sha256::new();
    h.update(ROOT_DOMAIN);
    h.update(count.to_be_bytes());
    h.update(top);
    h.finalize().into()
}

fn levels(event_hashes: &[String]) -> Result<Vec<Vec<[u8; 32]>>> {
    if event_hashes.is_empty() || event_hashes.len() > MAX_LEAVES {
        return Err(ReceiptError::Verify("invalid leaf count".into()));
    }
    let mut level: Vec<[u8; 32]> = event_hashes
        .iter()
        .map(|s| leaf(s))
        .collect::<Result<Vec<_>>>()?;
    let mut all = vec![level.clone()];
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        let mut i = 0;
        while i < level.len() {
            if i + 1 < level.len() {
                next.push(node(&level[i], &level[i + 1]));
            } else {
                next.push(level[i]); // promote odd last leaf
            }
            i += 2;
        }
        level = next;
        all.push(level.clone());
    }
    Ok(all)
}

pub fn merkle_root(event_hashes: &[String]) -> Result<String> {
    let all = levels(event_hashes)?;
    let top = &all
        .last()
        .ok_or_else(|| ReceiptError::Verify("empty merkle tree".into()))?[0];
    Ok(hex::encode(finalize_root(top, event_hashes.len())))
}

/// Inclusion proof: sibling hashes from leaf level up to (but excluding) root.
pub fn merkle_proof(event_hashes: &[String], index: usize) -> Result<Vec<String>> {
    let all = levels(event_hashes)?;
    if index >= event_hashes.len() {
        return Err(ReceiptError::Verify("proof index out of range".into()));
    }
    let mut idx = index;
    let mut proof = Vec::with_capacity(all.len().saturating_sub(1));
    for level in all.iter().take(all.len().saturating_sub(1)) {
        let sibling = idx ^ 1;
        // An odd last node is promoted unchanged: it has no sibling at this level.
        if let Some(hash) = level.get(sibling) {
            proof.push(hex::encode(hash));
        }
        idx /= 2;
    }
    Ok(proof)
}

/// Number of sibling hashes expected for this index; promoted nodes add none.
fn expected_proof_len(total_leaves: usize, index: usize) -> usize {
    let mut count = total_leaves;
    let mut idx = index;
    let mut len = 0usize;
    while count > 1 {
        if (idx ^ 1) < count {
            len += 1;
        }
        idx /= 2;
        count = count.div_ceil(2);
    }
    len
}

pub fn verify_inclusion(
    root: &str,
    event_hash: &str,
    index: usize,
    total_leaves: usize,
    proof: &[String],
) -> Result<()> {
    if !is_canonical_sha256_hex(root) {
        return Err(ReceiptError::Verify("non-canonical merkle root".into()));
    }
    if total_leaves == 0 || total_leaves > MAX_LEAVES || index >= total_leaves {
        return Err(ReceiptError::Verify("invalid inclusion position".into()));
    }
    if proof.len() != expected_proof_len(total_leaves, index) {
        return Err(ReceiptError::Verify("wrong proof length".into()));
    }
    let mut current = leaf(event_hash)?;
    let mut idx = index;
    let mut count = total_leaves;
    let mut proof_iter = proof.iter();
    while count > 1 {
        // Mirrors generation: a promoted (odd last) node has no sibling at this level.
        if (idx ^ 1) < count {
            let sibling_hex = proof_iter
                .next()
                .ok_or_else(|| ReceiptError::Verify("short merkle proof".into()))?;
            let s = crate::v2::is_canonical_sha256_hex(sibling_hex)
                .then(|| hex::decode(sibling_hex))
                .ok_or_else(|| ReceiptError::Verify("non-canonical proof hash".into()))?
                .map_err(|e| ReceiptError::Crypto(e.to_string()))?;
            let sib: [u8; 32] = s
                .as_slice()
                .try_into()
                .map_err(|_| ReceiptError::Crypto("bad proof hash len".into()))?;
            current = if idx.is_multiple_of(2) {
                node(&current, &sib)
            } else {
                node(&sib, &current)
            };
        }
        idx /= 2;
        count = count.div_ceil(2);
    }
    if proof_iter.next().is_some() {
        return Err(ReceiptError::Verify("extra merkle proof entries".into()));
    }
    if hex::encode(finalize_root(&current, total_leaves)) != root {
        return Err(ReceiptError::Verify("merkle inclusion mismatch".into()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hashes() -> Vec<String> {
        vec![
            "a".repeat(64),
            "b".repeat(64),
            "c".repeat(64),
            "d".repeat(64),
            "e".repeat(64),
        ]
    }

    #[test]
    fn inclusion_verifies_for_all_leaves() {
        let hs = hashes();
        let root = merkle_root(&hs).unwrap();
        for i in 0..hs.len() {
            let proof = merkle_proof(&hs, i).unwrap();
            verify_inclusion(&root, &hs[i], i, hs.len(), &proof).unwrap();
        }
    }

    #[test]
    fn tampered_leaf_and_proof_rejected() {
        let hs = hashes();
        let root = merkle_root(&hs).unwrap();
        let proof = merkle_proof(&hs, 0).unwrap();
        assert!(verify_inclusion(&root, &"f".repeat(64), 0, hs.len(), &proof).is_err());
        let mut bad = proof.clone();
        bad[0] = "0".repeat(64);
        assert!(verify_inclusion(&root, &hs[0], 0, hs.len(), &bad).is_err());
        let wrong_root = "0".repeat(64);
        assert!(verify_inclusion(&wrong_root, &hs[0], 0, hs.len(), &proof).is_err());
    }

    #[test]
    fn invalid_inputs_rejected() {
        assert!(merkle_root(&[]).is_err());
        assert!(merkle_root(&["AA".to_string()]).is_err());
        let hs = hashes();
        assert!(merkle_proof(&hs, 99).is_err());
        let root = merkle_root(&hs).unwrap();
        let proof = merkle_proof(&hs, 0).unwrap();
        assert!(verify_inclusion(&root, &hs[0], 0, 0, &proof).is_err());
        assert!(verify_inclusion(&root, &hs[0], 99, hs.len(), &proof).is_err());
    }

    #[test]
    fn wrong_total_leaves_is_rejected() {
        for n in [1usize, 2, 3, 4, 5, 7, 8, 9] {
            let hs: Vec<String> = (0..n).map(|i| format!("{:064x}", i + 1)).collect();
            let root = merkle_root(&hs).unwrap();
            for i in 0..n {
                let proof = merkle_proof(&hs, i).unwrap();
                verify_inclusion(&root, &hs[i], i, n, &proof).unwrap();
                for claimed in 1..=(n + 2) {
                    if claimed == n {
                        continue;
                    }
                    assert!(
                        verify_inclusion(&root, &hs[i], i, claimed, &proof).is_err(),
                        "n={n} leaf={i} must not verify under claimed total={claimed}"
                    );
                }
            }
        }
    }
}
