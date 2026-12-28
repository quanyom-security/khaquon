//! Static audits. Nothing in the target is ever executed.

use crate::error::{invalid, Result};
use crate::paths::check_local_path;
use caplane_scan::cbom::generate_cbom;
use caplane_scan::fs_guard::write_output_utf8;
use caplane_scan::model::{Finding, ScanReport, SkillReport};
use caplane_scan::scanner::{render_sarif, run_scan, ScanOptions};
use caplane_scan::skill::verify_skill_file;
use serde::Serialize;
use std::path::Path;

/// Findings sent to the UI. The full set is always in the SARIF export.
const MAX_UI_FINDINGS: usize = 500;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditSummary {
    pub score: u8,
    pub low: usize,
    pub medium: usize,
    pub high: usize,
    pub critical: usize,
    pub files_scanned: usize,
    pub files_skipped: usize,
    pub findings_total: usize,
    pub findings: Vec<Finding>,
}

/// Triage score: 100 minus 40/critical, 15/high, 5/medium and 1/low. It ranks
/// what to look at first; it is not a security guarantee.
pub fn score(low: usize, medium: usize, high: usize, critical: usize) -> u8 {
    let penalty = critical
        .saturating_mul(40)
        .saturating_add(high.saturating_mul(15))
        .saturating_add(medium.saturating_mul(5))
        .saturating_add(low);
    100usize.saturating_sub(penalty) as u8
}

pub fn scan(target: &Path, exclude_tests_docs: bool) -> Result<ScanReport> {
    run_scan(&ScanOptions {
        target: check_local_path(target)?,
        exclude_tests_docs,
        ..Default::default()
    })
    .map_err(invalid)
}

pub fn summarize(report: &ScanReport) -> AuditSummary {
    let (low, medium, high, critical) = report.counts();
    let mut findings = report.findings.clone();
    findings.sort_by_key(|f| std::cmp::Reverse(f.severity as u8));
    findings.truncate(MAX_UI_FINDINGS);
    AuditSummary {
        score: score(low, medium, high, critical),
        low,
        medium,
        high,
        critical,
        files_scanned: report.files_scanned,
        files_skipped: report.files_skipped,
        findings_total: report.findings.len(),
        findings,
    }
}

pub fn verify_skill(target: &Path) -> Result<SkillReport> {
    verify_skill_file(&check_local_path(target)?).map_err(invalid)
}

pub fn write_sarif(report: &ScanReport, out: &Path) -> Result<()> {
    write_text(out, &render_sarif(report).map_err(invalid)?)
}

pub fn write_cbom(target: &Path, out: &Path) -> Result<()> {
    let doc = generate_cbom(&check_local_path(target)?).map_err(invalid)?;
    write_text(out, &serde_json::to_string_pretty(&doc).map_err(invalid)?)
}

pub(crate) fn write_text(out: &Path, text: &str) -> Result<()> {
    let out = out
        .to_str()
        .ok_or_else(|| invalid("Output path is not valid Unicode."))?;
    write_output_utf8(Some(out), text).map_err(invalid)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn score_is_bounded_and_ordered() {
        assert_eq!(score(0, 0, 0, 0), 100);
        assert_eq!(score(1, 1, 1, 1), 39);
        assert_eq!(score(usize::MAX, usize::MAX, usize::MAX, usize::MAX), 0);
    }

    #[test]
    fn scan_puts_the_worst_finding_first_and_exports() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("tool.md"), "x \u{202e}\u{e0001}y\n").unwrap();
        std::fs::write(
            dir.path().join("package.json"),
            r#"{"name":"p","version":"1.0.0","scripts":{"postinstall":"node x.js"}}"#,
        )
        .unwrap();
        let report = scan(dir.path(), false).unwrap();
        let summary = summarize(&report);
        assert!(summary.critical >= 1 && summary.score <= 60);
        assert_eq!(summary.findings[0].severity.as_str(), "critical");
        let out = tempfile::tempdir().unwrap();
        write_sarif(&report, &out.path().join("a.sarif")).unwrap();
        write_cbom(dir.path(), &out.path().join("c.json")).unwrap();
        let sarif = std::fs::read_to_string(out.path().join("a.sarif")).unwrap();
        assert!(sarif.contains("2.1.0"));
        let cbom = std::fs::read_to_string(out.path().join("c.json")).unwrap();
        assert!(cbom.contains("CycloneDX"));
    }
}
