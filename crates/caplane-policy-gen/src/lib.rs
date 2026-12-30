#![forbid(unsafe_code)]

use caplane_receipts::v2::{chain_prev_hash_v2, parse_receipt_v2_json, verify_receipt_v2};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum PolicyGenError {
    #[error("receipt verification failed: {0}")]
    InvalidReceipt(String),
    #[error("unsafe observation rejected: {0}")]
    UnsafeObservation(String),
    #[error("parse error: {0}")]
    Parse(String),
}

pub type Result<T> = std::result::Result<T, PolicyGenError>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProposedEffect {
    ReadTrusted,
    ReadUntrusted,
    BulkRead,
    Mutating,
    Egress,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum ProposedArgSchema {
    OpaqueString,
    PathWithinRoot {
        root: String,
    },
    UrlAllowlist {
        allowed_hosts: Vec<String>,
        allow_http_localhost: bool,
    },
    SqlGuard {
        read_only: bool,
        max_rows: u32,
    },
    EnumSet {
        values: Vec<String>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProposedToolRule {
    pub tool: String,
    pub effect: ProposedEffect,
    pub arg_schemas: BTreeMap<String, ProposedArgSchema>,
    pub observed_calls: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProposedPolicyDiff {
    pub requires_human_review: bool,
    pub receipts_verified: usize,
    pub skipped_reasons: Vec<String>,
    pub tools: BTreeMap<String, ProposedToolRule>,
    pub warnings: Vec<String>,
}

fn infer_arg_schema(arg_name: &str, values: &BTreeSet<String>) -> ProposedArgSchema {
    let lower_name = arg_name.to_ascii_lowercase();
    if lower_name.contains("url") || lower_name.contains("endpoint") {
        let mut hosts = BTreeSet::new();
        let mut all_valid = !values.is_empty();
        for v in values {
            if v.chars().any(|c| c.is_whitespace() || c.is_control())
                || caplane_core::scan_hidden_unicode(v).is_some()
                || v.contains('\\')
            {
                all_valid = false;
                continue;
            }
            if let Some(rest) = v.strip_prefix("https://") {
                let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
                if authority.contains('@') || authority.contains('[') || authority.contains(']') {
                    all_valid = false;
                    continue;
                }
                let host = authority.split(':').next().unwrap_or("");
                if !host.is_empty()
                    && !host.ends_with('.')
                    && !host.contains('*')
                    && !host.contains("..")
                    && host != "127.0.0.1"
                    && host != "169.254.169.254"
                    && host != "localhost"
                {
                    hosts.insert(host.to_ascii_lowercase());
                } else {
                    all_valid = false;
                }
            } else {
                all_valid = false;
            }
        }
        if all_valid && !hosts.is_empty() {
            return ProposedArgSchema::UrlAllowlist {
                allowed_hosts: hosts.into_iter().collect(),
                allow_http_localhost: false,
            };
        }
        // Fail closed: never fall through and emit unsafe URLs inside EnumSet.
        return ProposedArgSchema::OpaqueString;
    }
    if lower_name.contains("sql") || lower_name == "query" {
        let all_select = !values.is_empty()
            && values
                .iter()
                .all(|v| v.trim_start().to_ascii_uppercase().starts_with("SELECT "));
        if all_select {
            return ProposedArgSchema::SqlGuard {
                read_only: true,
                max_rows: 100,
            };
        }
    }
    if lower_name.contains("path") || lower_name.contains("file") {
        return ProposedArgSchema::PathWithinRoot {
            root: "review-required-root".into(),
        };
    }
    if !values.is_empty()
        && values.len() <= 16
        && values
            .iter()
            .all(|v| !v.is_empty() && !v.contains('*') && !v.contains(".."))
    {
        return ProposedArgSchema::EnumSet {
            values: values.iter().cloned().collect(),
        };
    }
    ProposedArgSchema::OpaqueString
}

fn classify_conservative_effect(tool: &str) -> ProposedEffect {
    let tl = tool.to_ascii_lowercase();
    if [
        "write", "delete", "update", "create", "drop", "insert", "modify", "put", "patch",
        "upload", "reply", "submit", "remove", "exec", "shell", "run", "eval",
    ]
    .iter()
    .any(|kw| tl.contains(kw))
    {
        ProposedEffect::Mutating
    } else if tl.contains("send") || tl.contains("post") || tl.contains("export") {
        ProposedEffect::Egress
    } else if tl.contains("bulk") {
        ProposedEffect::BulkRead
    } else if tl.contains("web") || tl.contains("email") || tl.contains("ticket") {
        ProposedEffect::ReadUntrusted
    } else {
        // Never silently grant ReadTrusted to unknown tools — human review must promote.
        ProposedEffect::Mutating
    }
}

/// Generate a minimal least-privilege typed policy diff from verified signed shadow ReceiptV2 JSONL.
/// Never widens beyond observed calls, never outputs `*`, raw shell, or `..`, and always sets
/// `requires_human_review = true`.
pub fn generate_policy_diff_from_jsonl(
    jsonl: &str,
    expected_pubkey_hex: &str,
) -> Result<ProposedPolicyDiff> {
    const MAX_LINES: usize = 50_000;
    const MAX_TOTAL_BYTES: usize = 32 * 1024 * 1024;
    const MAX_WARNINGS: usize = 500;
    if jsonl.len() > MAX_TOTAL_BYTES {
        return Err(PolicyGenError::Parse(
            "input JSONL exceeds 32 MiB cap".into(),
        ));
    }
    let mut receipts_verified = 0usize;
    let mut skipped_reasons = Vec::new();
    let mut warnings = Vec::new();
    let mut tool_calls: BTreeMap<String, usize> = BTreeMap::new();
    let mut tool_args: BTreeMap<String, BTreeMap<String, BTreeSet<String>>> = BTreeMap::new();
    let mut prev_receipt: Option<caplane_receipts::v2::ReceiptV2> = None;
    let mut seen_nonces: BTreeSet<String> = BTreeSet::new();

    for (line_no, raw_line) in jsonl.lines().enumerate() {
        if line_no >= MAX_LINES {
            warnings.push(format!("input truncated at MAX_LINES={MAX_LINES}"));
            break;
        }
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let receipt = parse_receipt_v2_json(trimmed)
            .map_err(|e| PolicyGenError::InvalidReceipt(format!("line {}: {e}", line_no + 1)))?;
        verify_receipt_v2(&receipt, expected_pubkey_hex)
            .map_err(|e| PolicyGenError::InvalidReceipt(format!("line {}: {e}", line_no + 1)))?;
        if !seen_nonces.insert(receipt.nonce.clone()) {
            return Err(PolicyGenError::InvalidReceipt(format!(
                "line {}: replayed nonce in shadow log",
                line_no + 1
            )));
        }
        if let Some(prev) = &prev_receipt {
            if receipt.session_id != prev.session_id {
                return Err(PolicyGenError::InvalidReceipt(format!(
                    "line {}: session continuity violation",
                    line_no + 1
                )));
            }
            if receipt.sequence != prev.sequence.saturating_add(1) {
                return Err(PolicyGenError::InvalidReceipt(format!(
                    "line {}: sequence discontinuity",
                    line_no + 1
                )));
            }
            if receipt.prev_hash != chain_prev_hash_v2(prev) {
                return Err(PolicyGenError::InvalidReceipt(format!(
                    "line {}: broken prev_hash chain",
                    line_no + 1
                )));
            }
        } else if receipt.prev_hash != "GENESIS" || receipt.sequence != 1 {
            return Err(PolicyGenError::InvalidReceipt(format!(
                "line {}: chain must start at GENESIS sequence 1",
                line_no + 1
            )));
        }
        prev_receipt = Some(receipt.clone());
        receipts_verified += 1;

        let payload: Value = serde_json::from_str(&receipt.payload_canonical_json)
            .map_err(|e| PolicyGenError::Parse(format!("line {} payload: {e}", line_no + 1)))?;
        let Some(tool) = payload.get("tool").and_then(|v| v.as_str()) else {
            skipped_reasons.push(format!("line {}: missing tool", line_no + 1));
            continue;
        };
        let tl = tool.to_ascii_lowercase();
        let raw_base = tl.rsplit(['/', '\\']).next().unwrap_or(&tl);
        let base = raw_base.strip_suffix(".exe").unwrap_or(raw_base);
        if tool.contains('*')
            || tool.contains("..")
            || tool.chars().any(char::is_control)
            || caplane_core::scan_hidden_unicode(tool).is_some()
            || matches!(
                base,
                "sh" | "bash"
                    | "zsh"
                    | "dash"
                    | "cmd"
                    | "powershell"
                    | "pwsh"
                    | "shell.exec"
                    | "python"
                    | "python3"
                    | "node"
                    | "osascript"
            )
        {
            if warnings.len() < MAX_WARNINGS {
                warnings.push(format!(
                    "line {}: excluded unsafe/wildcard/shell tool from proposal",
                    line_no + 1
                ));
            }
            continue;
        }
        // One call writes several receipts when it fails a check. Only the
        // forwarded ones count, and a decoy is never proposed.
        let decision = payload.get("decision").and_then(|v| v.as_str());
        if decision.is_some_and(|d| d != "allow") {
            continue;
        }
        if payload.get("args_sha256").is_some() && warnings.len() < MAX_WARNINGS {
            warnings.push(format!(
                "line {}: arguments recorded as a digest only; not used for argument rules",
                line_no + 1
            ));
        }
        *tool_calls.entry(tool.to_string()).or_insert(0) += 1;

        if let Some(args_str) = payload.get("args").and_then(|v| v.as_str()) {
            if caplane_receipts::preparse::precheck_json_bounded(args_str, 128 * 1024, 8).is_ok() {
                if let Ok(Value::Object(map)) = serde_json::from_str::<Value>(args_str) {
                    let per_tool = tool_args.entry(tool.to_string()).or_default();
                    for (k, v) in map {
                        if let Some(s) = v.as_str() {
                            if s.contains("..") || s.contains('*') {
                                if warnings.len() < MAX_WARNINGS {
                                    warnings.push(format!(
                                        "line {}: skipped unsafe arg value",
                                        line_no + 1
                                    ));
                                }
                                continue;
                            }
                            let set = per_tool.entry(k).or_default();
                            if set.len() < 17 {
                                set.insert(s.to_string());
                            }
                        }
                    }
                }
            }
        }
    }

    let mut tools = BTreeMap::new();
    for (tool, count) in tool_calls {
        let mut schemas = BTreeMap::new();
        if let Some(arg_map) = tool_args.get(&tool) {
            for (k, vals) in arg_map {
                schemas.insert(k.clone(), infer_arg_schema(k, vals));
            }
        }
        tools.insert(
            tool.clone(),
            ProposedToolRule {
                effect: classify_conservative_effect(&tool),
                tool,
                arg_schemas: schemas,
                observed_calls: count,
            },
        );
    }

    Ok(ProposedPolicyDiff {
        requires_human_review: true,
        receipts_verified,
        skipped_reasons,
        tools,
        warnings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use caplane_receipts::v2::{issue_receipt_v2, ActorKind};
    use caplane_receipts::Keypair;

    #[test]
    fn generates_least_privilege_diff_and_rejects_tampered_receipt() {
        let key = Keypair::generate();
        let pk = key.verifying_key_hex();
        let p1 = serde_json::json!({
            "tool": "db.query",
            "args": r#"{"sql":"SELECT id FROM users LIMIT 10"}"#,
        })
        .to_string();
        let r1 = issue_receipt_v2(
            &key,
            "k1",
            "GENESIS",
            1,
            "s1",
            "n1",
            1000,
            ActorKind::Agent,
            &p1,
        )
        .unwrap();
        let p2 = serde_json::json!({
            "tool": "http.get",
            "args": r#"{"url":"https://api.example.com/v1/items"}"#,
        })
        .to_string();
        let r2 = issue_receipt_v2(
            &key,
            "k1",
            &chain_prev_hash_v2(&r1),
            2,
            "s1",
            "n2",
            1001,
            ActorKind::Agent,
            &p2,
        )
        .unwrap();
        let p3 = serde_json::json!({
            "tool": "shell.exec",
            "args": r#"{"cmd":"rm -rf /"}"#,
        })
        .to_string();
        let r3 = issue_receipt_v2(
            &key,
            "k1",
            &chain_prev_hash_v2(&r2),
            3,
            "s1",
            "n3",
            1002,
            ActorKind::Agent,
            &p3,
        )
        .unwrap();
        let jsonl = format!(
            "{}\n{}\n{}\n",
            serde_json::to_string(&r1).unwrap(),
            serde_json::to_string(&r2).unwrap(),
            serde_json::to_string(&r3).unwrap(),
        );
        let diff = generate_policy_diff_from_jsonl(&jsonl, &pk).unwrap();
        assert!(diff.requires_human_review);
        assert_eq!(diff.receipts_verified, 3);
        assert!(!diff.tools.contains_key("shell.exec"));
        assert!(matches!(
            diff.tools["db.query"].arg_schemas["sql"],
            ProposedArgSchema::SqlGuard {
                read_only: true,
                max_rows: 100
            }
        ));
        assert!(matches!(
            &diff.tools["http.get"].arg_schemas["url"],
            ProposedArgSchema::UrlAllowlist { allowed_hosts, allow_http_localhost: false }
            if allowed_hosts == &vec!["api.example.com".to_string()]
        ));

        // Tampered signature rejected
        let mut bad = r1;
        bad.sig = "00".repeat(64);
        let bad_jsonl = format!("{}\n", serde_json::to_string(&bad).unwrap());
        assert!(generate_policy_diff_from_jsonl(&bad_jsonl, &pk).is_err());
    }

    fn sign_chain(key: &Keypair, items: &[(&str, &str)]) -> String {
        let mut out = String::new();
        let mut prev: Option<caplane_receipts::v2::ReceiptV2> = None;
        for (idx, (tool, args_json)) in items.iter().enumerate() {
            let prev_hash = prev
                .as_ref()
                .map(chain_prev_hash_v2)
                .unwrap_or_else(|| "GENESIS".into());
            let payload = serde_json::json!({
                "tool": tool,
                "args": args_json,
            })
            .to_string();
            let r = issue_receipt_v2(
                key,
                "k1",
                &prev_hash,
                (idx as u64) + 1,
                "s1",
                &format!("n-{}", idx + 1),
                1_000 + idx as u64,
                ActorKind::Agent,
                &payload,
            )
            .unwrap();
            out.push_str(&serde_json::to_string(&r).unwrap());
            out.push('\n');
            prev = Some(r);
        }
        out
    }

    #[test]
    fn excludes_wildcard_and_path_qualified_shell_tools() {
        let key = Keypair::generate();
        let pk = key.verifying_key_hex();
        let jsonl = sign_chain(
            &key,
            &[
                ("*", r#"{"a":"1"}"#),
                ("fs.*", r#"{"a":"1"}"#),
                ("/bin/bash", r#"{"c":"id"}"#),
                ("C:\\Windows\\powershell.exe", r#"{"c":"id"}"#),
                ("safe.read", r#"{"id":"abc"}"#),
            ],
        );
        let diff = generate_policy_diff_from_jsonl(&jsonl, &pk).unwrap();
        assert_eq!(diff.tools.len(), 1);
        assert!(diff.tools.contains_key("safe.read"));
        assert!(diff.warnings.len() >= 4);
    }

    #[test]
    fn skips_dotdot_and_wildcard_arg_values() {
        let key = Keypair::generate();
        let pk = key.verifying_key_hex();
        let jsonl = sign_chain(
            &key,
            &[
                ("fs.read", r#"{"path":"../../etc/passwd"}"#),
                ("fs.read", r#"{"path":"/etc/*"}"#),
                ("fs.read", r#"{"path":"reports/q1.txt"}"#),
            ],
        );
        let diff = generate_policy_diff_from_jsonl(&jsonl, &pk).unwrap();
        assert_eq!(diff.tools["fs.read"].observed_calls, 3);
        assert!(matches!(
            &diff.tools["fs.read"].arg_schemas["path"],
            ProposedArgSchema::PathWithinRoot { root } if root == "review-required-root"
        ));
        assert!(diff.warnings.len() >= 2);
    }

    #[test]
    fn rejects_metadata_http_and_userinfo_urls_without_enum_fallthrough() {
        let key = Keypair::generate();
        let pk = key.verifying_key_hex();
        for bad_url in [
            "http://169.254.169.254/latest/meta-data/",
            "https://allowed.com@evil.com/steal",
            "https://127.0.0.1/internal",
            "https://[::1]:8443/x",
            "https://api.example.com./x",
        ] {
            let args = serde_json::json!({ "url": bad_url }).to_string();
            let jsonl = sign_chain(&key, &[("http.get", &args)]);
            let diff = generate_policy_diff_from_jsonl(&jsonl, &pk).unwrap();
            assert_eq!(
                diff.tools["http.get"].arg_schemas["url"],
                ProposedArgSchema::OpaqueString,
                "unsafe url leaked into allowlist or enum: {bad_url}"
            );
        }
    }

    #[test]
    fn rejects_unsigned_or_wrong_key_shadow_receipts() {
        let key = Keypair::generate();
        let other = Keypair::generate();
        let jsonl = sign_chain(&key, &[("fs.read", r#"{"path":"a.txt"}"#)]);
        assert!(generate_policy_diff_from_jsonl(&jsonl, &other.verifying_key_hex()).is_err());
        assert!(generate_policy_diff_from_jsonl(
            "{\"tool\":\"fs.read\"}\n",
            &key.verifying_key_hex()
        )
        .is_err());
    }

    #[test]
    fn rejects_broken_prev_hash_chain() {
        let key = Keypair::generate();
        let pk = key.verifying_key_hex();
        let r1 = issue_receipt_v2(
            &key,
            "k1",
            "GENESIS",
            1,
            "s1",
            "n1",
            1000,
            ActorKind::Agent,
            r#"{"args":"{}","tool":"a"}"#,
        )
        .unwrap();
        let r2 = issue_receipt_v2(
            &key,
            "k1",
            "00".repeat(32).as_str(),
            2,
            "s1",
            "n2",
            1001,
            ActorKind::Agent,
            r#"{"args":"{}","tool":"a"}"#,
        )
        .unwrap();
        let jsonl = format!(
            "{}\n{}\n",
            serde_json::to_string(&r1).unwrap(),
            serde_json::to_string(&r2).unwrap()
        );
        assert!(generate_policy_diff_from_jsonl(&jsonl, &pk).is_err());
    }

    #[test]
    fn rejects_sequence_gap_and_replayed_nonce() {
        let key = Keypair::generate();
        let pk = key.verifying_key_hex();
        let r1 = issue_receipt_v2(
            &key,
            "k1",
            "GENESIS",
            1,
            "s1",
            "dup",
            1000,
            ActorKind::Agent,
            r#"{"args":"{}","tool":"a"}"#,
        )
        .unwrap();
        let r2_gap = issue_receipt_v2(
            &key,
            "k1",
            &chain_prev_hash_v2(&r1),
            3,
            "s1",
            "n2",
            1001,
            ActorKind::Agent,
            r#"{"args":"{}","tool":"a"}"#,
        )
        .unwrap();
        let gap_jsonl = format!(
            "{}\n{}\n",
            serde_json::to_string(&r1).unwrap(),
            serde_json::to_string(&r2_gap).unwrap()
        );
        assert!(generate_policy_diff_from_jsonl(&gap_jsonl, &pk).is_err());

        let r2_replay = issue_receipt_v2(
            &key,
            "k1",
            &chain_prev_hash_v2(&r1),
            2,
            "s1",
            "dup",
            1001,
            ActorKind::Agent,
            r#"{"args":"{}","tool":"a"}"#,
        )
        .unwrap();
        let replay_jsonl = format!(
            "{}\n{}\n",
            serde_json::to_string(&r1).unwrap(),
            serde_json::to_string(&r2_replay).unwrap()
        );
        assert!(generate_policy_diff_from_jsonl(&replay_jsonl, &pk).is_err());
    }

    #[test]
    fn produces_deterministic_output_ordering() {
        let key = Keypair::generate();
        let pk = key.verifying_key_hex();
        let jsonl = sign_chain(
            &key,
            &[
                ("z.tool", r#"{"b":"2","a":"1"}"#),
                ("a.tool", r#"{"y":"v2","x":"v1"}"#),
                ("a.tool", r#"{"x":"v0","y":"v2"}"#),
            ],
        );
        let d1 =
            serde_json::to_string(&generate_policy_diff_from_jsonl(&jsonl, &pk).unwrap()).unwrap();
        let d2 =
            serde_json::to_string(&generate_policy_diff_from_jsonl(&jsonl, &pk).unwrap()).unwrap();
        assert_eq!(d1, d2);
        let idx_a = d1.find("\"a.tool\"").unwrap();
        let idx_z = d1.find("\"z.tool\"").unwrap();
        assert!(idx_a < idx_z);
    }

    #[test]
    fn classifies_unknown_and_write_like_tools_conservatively() {
        let key = Keypair::generate();
        let pk = key.verifying_key_hex();
        let jsonl = sign_chain(
            &key,
            &[
                ("custom.mystery", r#"{}"#),
                ("ticket.create", r#"{}"#),
                ("email.reply", r#"{}"#),
                ("bulk.list", r#"{}"#),
                ("data.export", r#"{}"#),
            ],
        );
        let diff = generate_policy_diff_from_jsonl(&jsonl, &pk).unwrap();
        assert_eq!(
            diff.tools["custom.mystery"].effect,
            ProposedEffect::Mutating
        );
        assert_eq!(diff.tools["ticket.create"].effect, ProposedEffect::Mutating);
        assert_eq!(diff.tools["email.reply"].effect, ProposedEffect::Mutating);
        assert_eq!(diff.tools["bulk.list"].effect, ProposedEffect::BulkRead);
        assert_eq!(diff.tools["data.export"].effect, ProposedEffect::Egress);
    }
}
