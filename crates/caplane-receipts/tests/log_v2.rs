#![forbid(unsafe_code)]

use caplane_receipts::v2::{
    chain_prev_hash_v2, issue_receipt_v2, verify_log_v2, ActorKind, ChainCheckpoint, ReceiptV2,
};
use caplane_receipts::Keypair;
use std::collections::BTreeMap;

fn chain(key: &Keypair, session: &str, len: u64) -> Vec<ReceiptV2> {
    let mut out: Vec<ReceiptV2> = Vec::new();
    for seq in 1..=len {
        let prev = out
            .last()
            .map(chain_prev_hash_v2)
            .unwrap_or_else(|| "GENESIS".into());
        out.push(
            issue_receipt_v2(
                key,
                "k1",
                &prev,
                seq,
                session,
                &format!("{session}-{seq}"),
                1_700_000_000_000 + seq,
                ActorKind::Agent,
                r#"{"decision":"allow","tool":"fs.read"}"#,
            )
            .unwrap(),
        );
    }
    out
}

fn jsonl(receipts: &[&ReceiptV2]) -> String {
    receipts
        .iter()
        .map(|r| serde_json::to_string(r).unwrap() + "\n")
        .collect()
}

#[test]
fn interleaved_sessions_and_tampering() {
    let key = Keypair::generate();
    let pk = key.verifying_key_hex();
    let a = chain(&key, "a", 3);
    let b = chain(&key, "b", 2);
    let none = BTreeMap::new();
    let log = jsonl(&[&a[0], &b[0], &a[1], &b[1], &a[2]]);
    let verdicts = verify_log_v2(&log, &pk, &none).unwrap();
    assert_eq!(verdicts.len(), 2);
    assert_eq!(
        (verdicts[0].session_id.as_str(), verdicts[0].receipts),
        ("a", 3)
    );
    assert!(verdicts.iter().all(|v| !v.tail_checked));

    // Removed middle, reordered and altered lines all fail.
    assert!(verify_log_v2(&jsonl(&[&a[0], &a[2]]), &pk, &none).is_err());
    assert!(verify_log_v2(&jsonl(&[&a[1], &a[0]]), &pk, &none).is_err());
    assert!(verify_log_v2(&log.replace("fs.read", "fs.rm"), &pk, &none).is_err());
    let other = Keypair::generate().verifying_key_hex();
    assert!(verify_log_v2(&log, &other, &none).is_err());
    assert!(verify_log_v2("", &pk, &none).is_err());

    // A removed tail is caught only with a checkpoint.
    let cps = BTreeMap::from([(
        "a".to_string(),
        ChainCheckpoint {
            expected_len: 3,
            expected_terminal_event_hash: a[2].event_hash.clone(),
        },
    )]);
    assert!(verify_log_v2(&log, &pk, &cps).unwrap()[0].tail_checked);
    let truncated = jsonl(&[&a[0], &a[1]]);
    assert!(!verify_log_v2(&truncated, &pk, &none).unwrap()[0].tail_checked);
    assert!(verify_log_v2(&truncated, &pk, &cps).is_err());
    assert!(verify_log_v2(&jsonl(&[&b[0]]), &pk, &cps).is_err());
}
