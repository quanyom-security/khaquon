//! Audit Bridge evidence pack: a folder of reports with checksums.

use crate::audit::{summarize, write_cbom, write_sarif, write_text};
use crate::error::{invalid, io, Result};
use crate::paths::{check_local_path, create_new_dir};
use crate::receipts::ReceiptVerdict;
use crate::redteam::Scenario;
use caplane_receipts::pqc::describe_pqc_status;
use caplane_scan::model::ScanReport;
use std::path::{Path, PathBuf};

fn to_json(v: &impl serde::Serialize) -> Result<String> {
    serde_json::to_string_pretty(v).map_err(invalid)
}

/// Write a new evidence folder inside `parent` and return its path.
pub fn export(
    parent: &Path,
    target: &Path,
    report: &ScanReport,
    redteam: &[Scenario],
    receipts: Option<&ReceiptVerdict>,
    now: u64,
) -> Result<PathBuf> {
    let dir = create_new_dir(
        &check_local_path(parent)?,
        &format!("khaquon-evidence-{now}"),
    )?;
    write_sarif(report, &dir.join("scan.sarif"))?;
    write_cbom(target, &dir.join("agent-cbom.cdx.json"))?;
    let scorecard = serde_json::json!({ "scenarios": redteam.iter().map(|s| serde_json::json!({
        "name": s.name, "mcp": s.mcp, "asi": s.asi,
        "result": if s.passed { "PASS" } else { "FAIL" } })).collect::<Vec<_>>() });
    let scorecard_path = dir.join("redteam.json");
    write_text(&scorecard_path, &to_json(&scorecard)?)?;
    let mut dossier = caplane_scan::report::build_from_scan(
        report,
        target,
        &caplane_scan::report::ReportInput {
            receipts: None,
            redteam: Some(scorecard_path),
            generated_unix_ms: now,
        },
    )
    .map_err(invalid)?;
    if let Some(r) = receipts {
        // The log was verified on the Receipts screen.
        dossier["receiptVerification"] = serde_json::json!({
            "verified": r.rc == 0,
            "error": r.message,
            "receipts": r.sessions.iter().map(|s| s.receipts as u64).sum::<u64>(),
            "session": r.sessions.iter().map(|s| s.session_id.clone()).collect::<Vec<_>>().join(", "),
            "terminalEventHash": format!("not recorded; log SHA-256 {}", r.log_sha256),
            "publicKey": "checked earlier in the app, not while writing this file",
        });
    }
    caplane_scan::report::write(&dossier, &dir).map_err(invalid)?;
    write_text(
        &dir.join("pqc-status.json"),
        &to_json(&describe_pqc_status())?,
    )?;
    if let Some(r) = receipts {
        write_text(&dir.join("receipt-verification.json"), &to_json(r)?)?;
    }

    let s = summarize(report);
    let passed = redteam.iter().filter(|r| r.passed).count();
    let receipt_line = receipts.map_or("not included".into(), |r| {
        format!("rc={} ({})", r.rc, r.message)
    });
    write_text(
        &dir.join("SUMMARY.md"),
        &format!(
            "# Khaquon evidence pack\n\n\
             - Generated (Unix ms): {now}\n\
             - Khaquon version: {}\n\
             - Triage score: {}/100\n\
             - Findings: {} critical, {} high, {} medium, {} low\n\
             - Files scanned: {} ({} skipped)\n\
             - Local red-team scenarios caught: {passed}/{}\n\
             - Receipt log: {receipt_line}\n\
             - Post-quantum status: Ed25519 active; ML-DSA-65 is stubbed\n\n\
             ## Limits\n\n\
             These are static heuristics and synthetic local tests. They are not a\n\
             penetration test, a certification or proof that the target is secure.\n\
             Review the files before sharing: findings contain file paths.\n",
            report.version,
            s.score,
            s.critical,
            s.high,
            s.medium,
            s.low,
            s.files_scanned,
            s.files_skipped,
            redteam.len(),
        ),
    )?;

    let mut names: Vec<_> = std::fs::read_dir(&dir)
        .map_err(io)?
        .filter_map(|e| e.ok()?.file_name().into_string().ok())
        .collect();
    names.sort();
    let mut sums = String::new();
    for name in names {
        let bytes = std::fs::read(dir.join(&name)).map_err(io)?;
        sums.push_str(&format!(
            "{}  {name}\n",
            caplane_receipts::sha256_hex(&bytes)
        ));
    }
    write_text(&dir.join("SHA256SUMS"), &sums)?;
    Ok(dir)
}
