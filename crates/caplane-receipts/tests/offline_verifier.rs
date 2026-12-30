//! End-to-end checks for the offline verifier binary (no network, temp files only).

use caplane_receipts::v2::{
    chain_prev_hash_v2, issue_receipt_v2, ActorKind, ChainCheckpoint, TrustBundle, TrustKey,
};
use caplane_receipts::Keypair;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

struct Fixture {
    dir: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir =
            std::env::temp_dir().join(format!("caplane-verify-{}-{nonce}", std::process::id()));
        fs::create_dir_all(&dir).expect("temp dir");
        Self { dir }
    }

    fn write(&self, name: &str, content: &str) -> PathBuf {
        let path = self.dir.join(name);
        fs::write(&path, content).expect("write fixture");
        path
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn verify(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_caplane-verify"))
        .args(args)
        .output()
        .expect("run verifier")
}

fn v2_chain(key: &Keypair) -> (String, String, String) {
    let r1 = issue_receipt_v2(
        key,
        "key-1",
        "GENESIS",
        1,
        "session-1",
        "n1",
        1_700_000_000_000,
        ActorKind::Agent,
        r#"{"n":1}"#,
    )
    .expect("issue r1");
    let prev = chain_prev_hash_v2(&r1);
    let r2 = issue_receipt_v2(
        key,
        "key-1",
        &prev,
        2,
        "session-1",
        "n2",
        1_700_000_000_001,
        ActorKind::HumanApproval,
        r#"{"n":2}"#,
    )
    .expect("issue r2");
    let jsonl = format!(
        "{}\n{}\n",
        serde_json::to_string(&r1).unwrap(),
        serde_json::to_string(&r2).unwrap()
    );
    (jsonl, r2.event_hash.clone(), key.verifying_key_hex())
}

#[test]
fn v2_trust_bundle_only_with_checkpoint_passes_and_truncation_fails() {
    let fx = Fixture::new();
    let key = Keypair::generate();
    let (jsonl, terminal, pubkey) = v2_chain(&key);
    let receipts = fx.write("receipts.jsonl", &jsonl);
    let cp_path = fx.write(
        "checkpoint.json",
        &serde_json::to_string(&ChainCheckpoint {
            expected_len: 2,
            expected_terminal_event_hash: terminal,
        })
        .unwrap(),
    );
    let bundle_path = fx.write(
        "bundle.json",
        &serde_json::to_string(&TrustBundle {
            keys: vec![TrustKey {
                key_id: "key-1".into(),
                pubkey_hex: pubkey,
                not_before: 1_600_000_000_000,
                not_after: 2_000_000_000_000,
            }],
            revoked_key_ids: Vec::new(),
        })
        .unwrap(),
    );

    let p = receipts.to_string_lossy();
    let c = cp_path.to_string_lossy();
    let b = bundle_path.to_string_lossy();
    let ok = verify(&[
        p.as_ref(),
        "--v2",
        "--session",
        "session-1",
        "--checkpoint",
        c.as_ref(),
        "--trust-bundle",
        b.as_ref(),
    ]);
    assert!(
        ok.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&ok.stderr)
    );
    assert!(String::from_utf8_lossy(&ok.stdout).contains("v2 OK: 2 receipts (trust bundle)"));

    let first_line = jsonl.lines().next().unwrap_or_default();
    let truncated = fx.write("truncated.jsonl", first_line);
    let t = truncated.to_string_lossy();
    let bad = verify(&[
        t.as_ref(),
        "--v2",
        "--session",
        "session-1",
        "--checkpoint",
        c.as_ref(),
        "--trust-bundle",
        b.as_ref(),
    ]);
    assert!(!bad.status.success());
    assert!(String::from_utf8_lossy(&bad.stderr).contains("chain length mismatch"));
    assert!(Path::new(t.as_ref()).is_file());
}

fn v1_chain(key: &Keypair) -> (String, String) {
    let r1 = caplane_receipts::issue_receipt(key, "GENESIS", r#"{"n":1}"#).expect("issue v1");
    (
        format!("{}\n", serde_json::to_string(&r1).unwrap()),
        key.verifying_key_hex(),
    )
}

fn v2_bundle(key: &Keypair) -> TrustBundle {
    TrustBundle {
        keys: vec![TrustKey {
            key_id: "key-1".into(),
            pubkey_hex: key.verifying_key_hex(),
            not_before: 1_600_000_000_000,
            not_after: 2_000_000_000_000,
        }],
        revoked_key_ids: Vec::new(),
    }
}

#[test]
fn v1_rejects_v2_only_flags_even_when_referenced_files_are_missing() {
    let fx = Fixture::new();
    let key = Keypair::generate();
    let (jsonl, pubkey) = v1_chain(&key);
    let receipts = fx.write("v1.jsonl", &jsonl);
    let p = receipts.to_string_lossy();
    let ok = verify(&[p.as_ref(), "--pubkey", pubkey.as_str()]);
    assert!(
        ok.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&ok.stderr)
    );
    assert!(String::from_utf8_lossy(&ok.stdout).contains("v1 OK: 1 receipts"));

    let missing = fx
        .dir
        .join("does-not-exist.json")
        .to_string_lossy()
        .into_owned();
    for extra in [
        vec!["--trust-bundle", missing.as_str()],
        vec!["--session", "ignored"],
        vec!["--at-unix-ms", "1700000000000"],
    ] {
        let mut args: Vec<&str> = vec![p.as_ref(), "--pubkey", pubkey.as_str()];
        args.extend(extra);
        let bad = verify(&args);
        assert!(
            !bad.status.success(),
            "V1 must reject V2-only flags: {args:?}"
        );
        let stderr = String::from_utf8_lossy(&bad.stderr);
        assert!(stderr.contains("require --v2"), "stderr: {stderr}");
    }
    let bad = verify(&[p.as_ref(), "--trust-bundle", missing.as_str()]);
    assert!(!bad.status.success());
    assert!(String::from_utf8_lossy(&bad.stderr).contains("require --v2"));
}

#[test]
fn v2_at_unix_ms_override_is_checked_against_trust_window() {
    let fx = Fixture::new();
    let key = Keypair::generate();
    let (jsonl, _, _) = v2_chain(&key);
    let receipts = fx.write("receipts.jsonl", &jsonl);
    let bundle_path = fx.write(
        "bundle.json",
        &serde_json::to_string(&v2_bundle(&key)).unwrap(),
    );
    let p = receipts.to_string_lossy();
    let b = bundle_path.to_string_lossy();

    let ok = verify(&[
        p.as_ref(),
        "--v2",
        "--session",
        "session-1",
        "--trust-bundle",
        b.as_ref(),
        "--at-unix-ms",
        "1700000000000",
    ]);
    assert!(
        ok.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&ok.stderr)
    );
    assert!(String::from_utf8_lossy(&ok.stdout).contains("v2 OK: 2 receipts"));

    let expired = verify(&[
        p.as_ref(),
        "--v2",
        "--session",
        "session-1",
        "--trust-bundle",
        b.as_ref(),
        "--at-unix-ms",
        "2000000000001",
    ]);
    assert!(!expired.status.success());
    assert!(String::from_utf8_lossy(&expired.stderr).contains("outside validity window"));

    let zero = verify(&[
        p.as_ref(),
        "--v2",
        "--session",
        "session-1",
        "--trust-bundle",
        b.as_ref(),
        "--at-unix-ms",
        "0",
    ]);
    assert!(!zero.status.success());
    assert!(String::from_utf8_lossy(&zero.stderr).contains("must be positive"));

    for malformed in ["+1700000000000", "01700000000000", "-1", "abc"] {
        let bad = verify(&[
            p.as_ref(),
            "--v2",
            "--session",
            "session-1",
            "--trust-bundle",
            b.as_ref(),
            "--at-unix-ms",
            malformed,
        ]);
        assert!(!bad.status.success(), "malformed --at-unix-ms: {malformed}");
        assert!(
            String::from_utf8_lossy(&bad.stderr).contains("invalid --at-unix-ms"),
            "stderr: {}",
            String::from_utf8_lossy(&bad.stderr)
        );
    }
}

#[test]
fn v2_duplicate_bundle_key_fails_validation() {
    let fx = Fixture::new();
    let key = Keypair::generate();
    let (jsonl, _, _) = v2_chain(&key);
    let receipts = fx.write("receipts.jsonl", &jsonl);
    let mut bundle = v2_bundle(&key);
    let dup = TrustKey {
        key_id: "key-unused".into(),
        pubkey_hex: Keypair::generate().verifying_key_hex(),
        not_before: 1_600_000_000_000,
        not_after: 2_000_000_000_000,
    };
    bundle.keys.push(dup.clone());
    bundle.keys.push(dup);
    let bundle_path = fx.write("bundle.json", &serde_json::to_string(&bundle).unwrap());
    let p = receipts.to_string_lossy();
    let b = bundle_path.to_string_lossy();
    let bad = verify(&[
        p.as_ref(),
        "--v2",
        "--session",
        "session-1",
        "--trust-bundle",
        b.as_ref(),
    ]);
    assert!(!bad.status.success());
    assert!(String::from_utf8_lossy(&bad.stderr).contains("ambiguous key_id"));
}

#[test]
fn help_lists_verifier_flags() {
    for help in ["--help", "-h"] {
        let out = verify(&[help]);
        assert!(out.status.success(), "{help} must exit 0");
        let stdout = String::from_utf8_lossy(&out.stdout);
        for flag in ["--v2", "--session", "--trust-bundle", "--at-unix-ms"] {
            assert!(stdout.contains(flag), "help missing {flag}");
        }
    }
}

#[test]
fn help_as_option_value_is_not_treated_as_help() {
    let fx = Fixture::new();
    let garbage = fx.write("garbage.jsonl", "not-a-receipt\n");
    let g = garbage.to_string_lossy();
    let zero_pubkey = "0".repeat(64);
    let cases: Vec<Vec<&str>> = vec![
        vec![g.as_ref(), "--pubkey", "-h"],
        vec![g.as_ref(), "--pubkey", "--help"],
        vec![g.as_ref(), "--pubkey", &zero_pubkey, "--genesis", "--help"],
        vec![g.as_ref(), "--pubkey", &zero_pubkey, "--genesis", "-h"],
        vec![
            g.as_ref(),
            "--v2",
            "--session",
            "-h",
            "--trust-bundle",
            "missing-bundle.json",
        ],
        vec![
            g.as_ref(),
            "--v2",
            "--session",
            "--help",
            "--pubkey",
            &zero_pubkey,
        ],
        vec![
            g.as_ref(),
            "--v2",
            "--session",
            "session-1",
            "--pubkey",
            "-h",
        ],
        vec![
            g.as_ref(),
            "--v2",
            "--session",
            "session-1",
            "--pubkey",
            &zero_pubkey,
            "--trust-bundle",
            "-h",
        ],
        vec![
            g.as_ref(),
            "--v2",
            "--session",
            "session-1",
            "--pubkey",
            &zero_pubkey,
            "--at-unix-ms",
            "-h",
        ],
    ];
    for args in cases {
        let out = verify(&args);
        assert!(
            !out.status.success(),
            "help-as-value must not exit 0: {args:?}"
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            !stdout.contains("Usage: caplane-verify"),
            "help-as-value must not print usage as success: {args:?}"
        );
    }
}

#[test]
fn v2_session_id_dash_h_is_verified_not_help() {
    let fx = Fixture::new();
    let key = Keypair::generate();
    let pubkey = key.verifying_key_hex();
    let r1 = issue_receipt_v2(
        &key,
        "key-1",
        "GENESIS",
        1,
        "-h",
        "n1",
        1_700_000_000_000,
        ActorKind::Agent,
        r#"{"n":1}"#,
    )
    .expect("issue receipt with -h session");
    let jsonl = format!("{}\n", serde_json::to_string(&r1).unwrap());
    let receipts = fx.write("receipts.jsonl", &jsonl);
    let p = receipts.to_string_lossy();
    let ok = verify(&[
        p.as_ref(),
        "--v2",
        "--session",
        "-h",
        "--pubkey",
        pubkey.as_str(),
    ]);
    assert!(
        ok.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&ok.stderr)
    );
    assert!(String::from_utf8_lossy(&ok.stdout).contains("v2 OK: 1 receipts"));
}

#[test]
fn duplicate_flags_and_empty_pubkey_fail_closed() {
    let fx = Fixture::new();
    let receipts = fx.write("receipts.jsonl", "{}\n");
    let p = receipts.to_string_lossy();
    let pk = "00".repeat(32);

    let dup = verify(&[p.as_ref(), "--pubkey", &pk, "--pubkey", &pk]);
    assert!(!dup.status.success());
    assert!(String::from_utf8_lossy(&dup.stderr).contains("duplicate option"));

    let dup_v2 = verify(&[
        p.as_ref(),
        "--v2",
        "--v2",
        "--pubkey",
        &pk,
        "--session",
        "s1",
    ]);
    assert!(!dup_v2.status.success());
    assert!(String::from_utf8_lossy(&dup_v2.stderr).contains("duplicate option"));

    let empty_pk = verify(&[
        p.as_ref(),
        "--v2",
        "--pubkey",
        "",
        "--trust-bundle",
        "missing.json",
        "--session",
        "s1",
    ]);
    assert!(!empty_pk.status.success());
    assert!(String::from_utf8_lossy(&empty_pk.stderr).contains("--pubkey cannot be empty"));
}

#[test]
fn one_byte_payload_sig_flip_reorder_and_wrong_key_all_fail() {
    let fx = Fixture::new();
    let key = Keypair::generate();
    let wrong_key = Keypair::generate();
    let (jsonl, _terminal, pubkey) = v2_chain(&key);
    let orig_path = fx.write("valid.jsonl", &jsonl);
    let p_orig = orig_path.to_string_lossy();

    // (a) Valid chain -> exit 0
    let ok = verify(&[
        p_orig.as_ref(),
        "--v2",
        "--session",
        "session-1",
        "--pubkey",
        &pubkey,
    ]);
    assert!(
        ok.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&ok.stderr)
    );

    // (b) 1-byte flip in receipt payload -> exit != 0
    let mut lines: Vec<serde_json::Value> = jsonl
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let mut payload_tampered = lines.clone();
    let pstr = payload_tampered[0]["payload_canonical_json"]
        .as_str()
        .unwrap()
        .to_string();
    let mut pbytes = pstr.into_bytes();
    let pos = pbytes.len() - 2;
    pbytes[pos] = if pbytes[pos] == b'1' { b'2' } else { b'1' };
    payload_tampered[0]["payload_canonical_json"] =
        serde_json::Value::String(String::from_utf8(pbytes).unwrap());
    let pay_jsonl = payload_tampered
        .iter()
        .map(|v| serde_json::to_string(v).unwrap())
        .collect::<Vec<_>>()
        .join("\n")
        + "\n";
    let pay_path = fx.write("tamper_payload.jsonl", &pay_jsonl);
    let bad_pay = verify(&[
        pay_path.to_string_lossy().as_ref(),
        "--v2",
        "--session",
        "session-1",
        "--pubkey",
        &pubkey,
    ]);
    assert!(!bad_pay.status.success(), "1-byte payload flip must fail");

    // (c) 1-byte flip in receipt signature -> exit != 0
    let mut sig_tampered = lines.clone();
    let sstr = sig_tampered[0]["sig"].as_str().unwrap().to_string();
    let mut sbytes = sstr.into_bytes();
    sbytes[0] = if sbytes[0] == b'a' { b'b' } else { b'a' };
    sig_tampered[0]["sig"] = serde_json::Value::String(String::from_utf8(sbytes).unwrap());
    let sig_jsonl = sig_tampered
        .iter()
        .map(|v| serde_json::to_string(v).unwrap())
        .collect::<Vec<_>>()
        .join("\n")
        + "\n";
    let sig_path = fx.write("tamper_sig.jsonl", &sig_jsonl);
    let bad_sig = verify(&[
        sig_path.to_string_lossy().as_ref(),
        "--v2",
        "--session",
        "session-1",
        "--pubkey",
        &pubkey,
    ]);
    assert!(!bad_sig.status.success(), "1-byte sig flip must fail");

    // (d) Reordered chain -> exit != 0
    lines.reverse();
    let reord_jsonl = lines
        .iter()
        .map(|v| serde_json::to_string(v).unwrap())
        .collect::<Vec<_>>()
        .join("\n")
        + "\n";
    let reord_path = fx.write("reordered.jsonl", &reord_jsonl);
    let bad_reord = verify(&[
        reord_path.to_string_lossy().as_ref(),
        "--v2",
        "--session",
        "session-1",
        "--pubkey",
        &pubkey,
    ]);
    assert!(!bad_reord.status.success(), "reordered chain must fail");

    // (e) Wrong public key -> exit != 0
    let wrong_pk = wrong_key.verifying_key_hex();
    let bad_key = verify(&[
        p_orig.as_ref(),
        "--v2",
        "--session",
        "session-1",
        "--pubkey",
        &wrong_pk,
    ]);
    assert!(!bad_key.status.success(), "wrong pubkey must fail");
}

/// The proxy's two payload forms: inline arguments, and digest only.
#[test]
fn v2_inline_and_digest_payloads_both_verify() {
    let fx = Fixture::new();
    let key = Keypair::generate();
    let inline =
        r#"{"agent":"a","args":"{}","decision":"allow","mode":"enforce","reason":"ok","tool":"t"}"#;
    let digest = r#"{"agent":"a","args":null,"args_bytes":2,"args_sha256":"44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a","decision":"allow","mode":"enforce","reason":"ok","tool":"t"}"#;
    for (name, payload) in [("inline.jsonl", inline), ("digest.jsonl", digest)] {
        let receipt = issue_receipt_v2(
            &key,
            "key-1",
            "GENESIS",
            1,
            "session-1",
            "n1",
            1_700_000_000_000,
            ActorKind::Agent,
            payload,
        )
        .expect("issue");
        let path = fx.write(name, &serde_json::to_string(&receipt).unwrap());
        let out = verify(&[
            path.to_str().unwrap(),
            "--v2",
            "--session",
            "session-1",
            "--pubkey",
            &key.verifying_key_hex(),
        ]);
        assert!(out.status.success(), "{name}: {out:?}");
    }
}
