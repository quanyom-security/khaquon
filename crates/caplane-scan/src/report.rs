//! Offline evidence dossier: one JSON file and one self-contained HTML page (no
//! scripts, no external requests). It records what was checked, not that a system
//! is secure.

use crate::cbom::generate_cbom;
use crate::fs_guard::read_file_bounded;
use crate::model::{Result, ScanError, ScanReport, Severity};
use crate::scanner::{run_scan, ScanOptions};
use crate::taxonomy;
use caplane_receipts::v2::{parse_receipt_v2_json, verify_chain_v2};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

const MAX_INPUT: u64 = 4 * 1024 * 1024;

pub struct ReceiptInput {
    pub log: PathBuf,
    pub session: String,
    pub pubkey: String,
}

#[derive(Default)]
pub struct ReportInput {
    pub receipts: Option<ReceiptInput>,
    /// Scorecard written by `run_redteam_suite.py`.
    pub redteam: Option<PathBuf>,
    pub generated_unix_ms: u64,
}

fn verify_log(input: &ReceiptInput) -> Value {
    let outcome = read_file_bounded(&input.log, MAX_INPUT).and_then(|raw| {
        let receipts = raw
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(parse_receipt_v2_json)
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(|e| ScanError::Parse(e.to_string()))?;
        verify_chain_v2(&receipts, &input.pubkey, "GENESIS", &input.session)
            .map_err(|e| ScanError::Parse(e.to_string()))?;
        Ok((
            receipts.len(),
            receipts.last().map(|r| r.event_hash.clone()),
        ))
    });
    match outcome {
        Ok((count, terminal)) => json!({
            "verified": true, "receipts": count, "terminalEventHash": terminal,
            "session": input.session, "publicKey": input.pubkey,
        }),
        Err(e) => json!({ "verified": false, "error": e.to_string(), "session": input.session }),
    }
}

/// Build the dossier for an already completed scan of `target`.
pub fn build_from_scan(scan: &ScanReport, target: &Path, input: &ReportInput) -> Result<Value> {
    let cbom = generate_cbom(target)?;
    let mut severity: BTreeMap<&str, usize> = BTreeMap::new();
    let mut owasp: BTreeMap<String, usize> = BTreeMap::new();
    for f in &scan.findings {
        let label = match f.severity {
            Severity::Critical => "critical",
            Severity::High => "high",
            Severity::Medium => "medium",
            Severity::Low => "low",
        };
        *severity.entry(label).or_default() += 1;
        for id in f.owasp_mcp.iter().chain(f.owasp_asi.iter()) {
            *owasp.entry(id.clone()).or_default() += 1;
        }
    }
    // A supplied scorecard is not re-run here, and only these fields are copied.
    let redteam = match &input.redteam {
        Some(path) => {
            let card: Value = serde_json::from_str(&read_file_bounded(path, MAX_INPUT)?)
                .map_err(|e| ScanError::Parse(format!("redteam scorecard: {e}")))?;
            json!({ "verifiedByThisReport": false, "scenarios": card["scenarios"].as_array()
                .into_iter().flatten().take(200).map(|s| json!({
                    "name": s["name"], "result": s["result"], "mcp": s["mcp"], "asi": s["asi"] }))
                .collect::<Vec<_>>() })
        }
        None => Value::Null,
    };
    Ok(json!({
        "schema": "khaquon.dossier.v1",
        "generatedUnixMs": input.generated_unix_ms,
        "toolVersion": env!("CARGO_PKG_VERSION"),
        "target": scan.target,
        "filesScanned": scan.files_scanned,
        "filesSkipped": scan.files_skipped,
        "severity": severity,
        "owasp": owasp.iter().map(|(id, n)| json!({
            "id": id, "title": taxonomy::title(id), "findings": n })).collect::<Vec<_>>(),
        "findings": scan.findings,
        "cbom": cbom.components.iter().map(|c| json!({
            "name": c.name, "risk": c.crypto_properties.risk_rating,
            "quantumStatus": c.crypto_properties.algorithm_properties.quantum_status,
        })).collect::<Vec<_>>(),
        "redTeam": redteam,
        "receiptVerification": input.receipts.as_ref().map(verify_log),
        "limits": "Static heuristics over the files scanned. A verified receipt chain shows the listed receipts were not altered, not that every action was mediated. This is not a certification or penetration test.",
    }))
}

pub fn build(target: &Path, input: &ReportInput) -> Result<Value> {
    let scan = run_scan(&ScanOptions {
        target: target.to_path_buf(),
        ..Default::default()
    })?;
    build_from_scan(&scan, target, input)
}

fn escape(text: &str) -> String {
    text.chars()
        .map(|c| match c {
            '&' => "&amp;".to_string(),
            '<' => "&lt;".to_string(),
            '>' => "&gt;".to_string(),
            '"' => "&quot;".to_string(),
            '\'' => "&#39;".to_string(),
            c if c.is_control() || caplane_core::scan_hidden_unicode(&c.to_string()).is_some() => {
                format!("[U+{:04X}]", c as u32)
            }
            c => c.to_string(),
        })
        .collect()
}

fn text(value: &Value) -> String {
    match value {
        Value::String(s) => escape(s),
        Value::Null => "not provided".into(),
        other => escape(&other.to_string()),
    }
}

fn table(out: &mut String, heading: &str, columns: &[(&str, &str)], rows: &[Value]) {
    let _ = write!(out, "<h2>{heading}</h2>");
    if rows.is_empty() {
        out.push_str("<p>None recorded.</p>");
        return;
    }
    out.push_str("<table><tr>");
    for (label, _) in columns {
        let _ = write!(out, "<th>{label}</th>");
    }
    out.push_str("</tr>");
    for row in rows {
        out.push_str("<tr>");
        for (_, key) in columns {
            let _ = write!(out, "<td>{}</td>", text(&row[*key]));
        }
        out.push_str("</tr>");
    }
    out.push_str("</table>");
}

pub fn render_html(dossier: &Value) -> String {
    let list = |key: &str| dossier[key].as_array().cloned().unwrap_or_default();
    let mut out = String::from(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">\
<title>Khaquon evidence dossier</title><style>body{font:14px system-ui,sans-serif;margin:2rem;max-width:70rem}\
table{border-collapse:collapse;width:100%}td,th{border:1px solid #999;padding:4px 8px;text-align:left;\
vertical-align:top;overflow-wrap:anywhere}</style></head><body><h1>Khaquon evidence dossier</h1>",
    );
    let _ = write!(
        out,
        "<p>Target: {}. Files scanned: {}. Skipped: {}. Tool version {}.</p><p><strong>Limits:</strong> {}</p>",
        text(&dossier["target"]),
        text(&dossier["filesScanned"]),
        text(&dossier["filesSkipped"]),
        text(&dossier["toolVersion"]),
        text(&dossier["limits"]),
    );
    let proof = &dossier["receiptVerification"];
    out.push_str("<h2>Receipt verification</h2>");
    match proof["verified"].as_bool() {
        Some(true) => {
            let _ = write!(
                out,
                "<p>PASSED: {} receipts, session {}, terminal hash {}, public key {}.</p>",
                text(&proof["receipts"]),
                text(&proof["session"]),
                text(&proof["terminalEventHash"]),
                text(&proof["publicKey"])
            );
        }
        Some(false) => {
            let _ = write!(
                out,
                "<p><strong>FAILED</strong>: {}</p>",
                text(&proof["error"])
            );
        }
        None => out.push_str("<p>No receipt log was provided.</p>"),
    }
    table(
        &mut out,
        "OWASP coverage of findings",
        &[("ID", "id"), ("Risk", "title"), ("Findings", "findings")],
        &list("owasp"),
    );
    table(
        &mut out,
        "Findings",
        &[
            ("Severity", "severity"),
            ("Rule", "rule_id"),
            ("File", "file"),
            ("Line", "line"),
            ("What", "title"),
            ("Detail", "message"),
            ("MCP", "owasp_mcp"),
            ("ASI", "owasp_asi"),
            ("Fix", "remediation"),
        ],
        &list("findings"),
    );
    table(
        &mut out,
        "Cryptography observed (CycloneDX 1.7 summary)",
        &[
            ("Algorithm", "name"),
            ("Risk", "risk"),
            ("Quantum status", "quantumStatus"),
        ],
        &list("cbom"),
    );
    let scenarios = dossier["redTeam"]["scenarios"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    table(
        &mut out,
        "Local red-team scenarios (supplied results, not re-run by this report)",
        &[
            ("Scenario", "name"),
            ("Result", "result"),
            ("MCP", "mcp"),
            ("ASI", "asi"),
        ],
        &scenarios,
    );
    out.push_str("</body></html>\n");
    out
}

/// Write `dossier.json` and `dossier.html` into `dir`. Existing files are not overwritten.
pub fn write(dossier: &Value, dir: &Path) -> Result<()> {
    use std::io::Write as _;
    std::fs::create_dir_all(dir).map_err(|e| ScanError::Io(e.to_string()))?;
    let json =
        serde_json::to_string_pretty(dossier).map_err(|e| ScanError::Parse(e.to_string()))?;
    for (name, body) in [
        ("dossier.json", json),
        ("dossier.html", render_html(dossier)),
    ] {
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(dir.join(name))
            .and_then(|mut f| f.write_all(body.as_bytes()))
            .map_err(|e| ScanError::Io(format!("write {name}: {e}")))?;
    }
    Ok(())
}

/// `report <path> --out <dir> [--receipts <log> --session <id> --pubkey <hex>] [--redteam <json>]`.
/// Returns 2 when a supplied receipt log does not verify.
pub fn run_cli(args: &[String]) -> Result<i32> {
    let usage = || {
        ScanError::Usage("report <path> --out <dir> [--receipts <log> --session <id> --pubkey <hex>] [--redteam <json>]".into())
    };
    let (mut target, mut out, mut log, mut session, mut pubkey, mut redteam) =
        (None, None, None, None, None, None);
    let mut rest = args.iter();
    while let Some(arg) = rest.next() {
        let slot = match arg.as_str() {
            "--out" => &mut out,
            "--receipts" => &mut log,
            "--session" => &mut session,
            "--pubkey" => &mut pubkey,
            "--redteam" => &mut redteam,
            other if target.is_none() && !other.starts_with('-') => {
                target = Some(other.to_string());
                continue;
            }
            _ => return Err(usage()),
        };
        *slot = Some(rest.next().ok_or_else(usage)?.clone());
    }
    let (Some(target), Some(out)) = (target, out) else {
        return Err(usage());
    };
    let receipts = match (log, session, pubkey) {
        (Some(log), Some(session), Some(pubkey)) => Some(ReceiptInput {
            log: log.into(),
            session,
            pubkey,
        }),
        (None, None, None) => None,
        _ => return Err(usage()),
    };
    let input = ReportInput {
        receipts,
        redteam: redteam.map(PathBuf::from),
        generated_unix_ms: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0),
    };
    let dossier = build(Path::new(&target), &input)?;
    write(&dossier, Path::new(&out))?;
    println!("wrote dossier.json and dossier.html to {out}");
    Ok(if dossier["receiptVerification"]["verified"] == false {
        2
    } else {
        0
    })
}
