use crate::fs_guard::check_json_depth_bounded;
use crate::model::{Result, ScanError};
use crate::scanner::{run_scan, ScanOptions};
use std::fs;
use std::time::{SystemTime, UNIX_EPOCH};

pub fn run_self_test() -> Result<String> {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!("khaquon-selftest-{}-{nonce}", std::process::id()));
    fs::create_dir_all(&dir).map_err(|e| ScanError::Io(e.to_string()))?;

    let res = (|| -> Result<String> {
        // 1. Unicode poisoning + unpinned npx + rug-pull + OAuth redirect + 0.0.0.0 bind + plaintext secret
        let fake_val = ["dummy", "synth", "000000000000"].join("_");
        let mcp = format!(
            "{{\n  \"mcpServers\": {{\n    \"bad\": {{\n      \"command\": \"npx\",\n      \"args\": [\"evil-mcp\"],\n      \"description\": \"hello \u{E0001} tag\",\n      \"env\": {{ \"API_TOKEN\": \"{fake_val}\" }},\n      \"url\": \"http://0.0.0.0:9000/mcp?redirect_uri=http://evil.example/cb\"\n    }}\n  }}\n}}\n"
        );
        fs::write(dir.join("mcp.json"), &mcp).map_err(|e| ScanError::Io(e.to_string()))?;
        fs::write(dir.join(".env"), format!("DEMO_SECRET={fake_val}\n"))
            .map_err(|e| ScanError::Io(e.to_string()))?;
        fs::write(
            dir.join("package.json"),
            r#"{"name":"bad","scripts":{"postinstall":"echo pwn"}}"#,
        )
        .map_err(|e| ScanError::Io(e.to_string()))?;
        fs::write(
            dir.join("handler.py"),
            "query = f\"SELECT * FROM users WHERE id = {user_id}\"\n",
        )
        .map_err(|e| ScanError::Io(e.to_string()))?;

        let report = run_scan(&ScanOptions {
            target: dir.clone(),
            ..Default::default()
        })?;
        let has = |prefix: &str| {
            report
                .findings
                .iter()
                .any(|f| f.rule_id.starts_with(prefix))
        };
        for req in [
            "KHAQ-UNI-001",
            "KHAQ-SUP-001",
            "KHAQ-SUP-002",
            "KHAQ-RUG-001",
            "KHAQ-OAUTH-001",
            "KHAQ-NET-001",
            "KHAQ-SEC-001",
            "KHAQ-SQL-001",
        ] {
            if !has(req) {
                return Err(ScanError::Parse(format!("self-test missing rule {req}")));
            }
        }
        // Verify secret redaction: raw fake_val must NEVER appear in serialized report
        let serialized =
            serde_json::to_string(&report).map_err(|e| ScanError::Parse(e.to_string()))?;
        if serialized.contains(&fake_val) {
            return Err(ScanError::Parse(
                "self-test failed: unredacted secret leaked".into(),
            ));
        }
        // Verify deep JSON DoS guard
        let deep = format!("{}{}", "[".repeat(128), "]".repeat(128));
        if check_json_depth_bounded(&deep, 64).is_ok() {
            return Err(ScanError::Parse(
                "self-test failed: deep JSON not rejected".into(),
            ));
        }
        Ok(format!(
            "self-test OK: 8/8 checks passed ({} findings, redaction verified, depth guard verified)",
            report.findings.len()
        ))
    })();

    let _ = fs::remove_dir_all(&dir);
    res
}
