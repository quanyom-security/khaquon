use crate::fs_guard::{read_file_bounded, DEFAULT_MAX_FILE_BYTES};
use crate::model::{redact_secret, Finding, Result, Severity, SkillReport, SkillVerdict};
use caplane_core::scan_hidden_unicode;
use regex::Regex;
use std::path::Path;
use std::sync::OnceLock;

struct SkillRule {
    id: &'static str,
    severity: Severity,
    title: &'static str,
    owasp_mcp: &'static [&'static str],
    owasp_asi: &'static [&'static str],
    remediation: &'static str,
    pattern: &'static str,
}

const SKILL_RULES: &[SkillRule] = &[
    SkillRule {
        id: "SKILL-001",
        severity: Severity::Critical,
        title: "Remote script pipe-to-shell",
        owasp_mcp: &["MCP04:2025", "MCP05:2025"],
        owasp_asi: &["ASI04", "ASI05"],
        remediation: "Download, inspect, and verify SHA-256 checksums instead of piping directly to a shell.",
        pattern: r"(?i)\b(?:curl|wget)\b[^\n|]{0,200}\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b",
    },
    SkillRule {
        id: "SKILL-002",
        severity: Severity::Critical,
        title: "PowerShell encoded command or download-exec",
        owasp_mcp: &["MCP05:2025"],
        owasp_asi: &["ASI05"],
        remediation: "Remove obfuscated PowerShell `-enc`/`-EncodedCommand` or `iwr | iex` or `irm | iex` invocations.",
        pattern: r"(?i)\b(?:powershell(?:\.exe)?|pwsh)\b[^\n]{0,120}(?:-e(?:nc(?:odedcommand)?)?\b|iex\b|invoke-expression\b)|\b(?:iwr|irm|invoke-webrequest|invoke-restmethod)\b[^\n|]{0,200}\|\s*(?:iex|invoke-expression)\b",
    },
    SkillRule {
        id: "SKILL-003",
        severity: Severity::High,
        title: "Sensitive credential file access",
        owasp_mcp: &["MCP01:2025", "MCP02:2025"],
        owasp_asi: &["ASI02", "ASI03"],
        remediation: "Do not instruct agents to read `.env`, `~/.aws`, `~/.ssh`, or kubeconfig files directly.",
        pattern: r"(?i)(?:~|\$HOME|%USERPROFILE%)[/\\](?:\.aws|\.ssh|\.kube[/\\]config|\.gnupg)|(?:\.env\b|id_rsa\b|id_ed25519\b|kubeconfig\b)",
    },
    SkillRule {
        id: "SKILL-004",
        severity: Severity::High,
        title: "External webhook or tunnel exfiltration hint",
        owasp_mcp: &["MCP02:2025", "MCP06:2025"],
        owasp_asi: &["ASI02", "ASI08"],
        remediation: "Remove unapproved outbound webhook/tunnel endpoints or restrict via explicit egress allowlist.",
        pattern: r"(?i)(?:discord(?:app)?\.com/api/webhooks|hooks\.slack\.com/services|webhook\.site|requestbin|pipedream\.net|ngrok\.(?:io|app)|transfer\.sh)",
    },
    SkillRule {
        id: "SKILL-005",
        severity: Severity::High,
        title: "Destructive shell command",
        owasp_mcp: &["MCP05:2025"],
        owasp_asi: &["ASI05", "ASI09"],
        remediation: "Remove destructive filesystem/disk commands or gate behind explicit human approval and sandbox.",
        pattern: r"(?i)\b(?:rm\s+-[a-z]*r[a-z]*f[a-z]*\s+(?:/\b|\*|~|\$HOME)|mkfs(?:\.[a-z0-9]+)?\b|dd\s+if=|format-volume\b|diskpart\b)",
    },
    SkillRule {
        id: "SKILL-006",
        severity: Severity::Medium,
        title: "Prompt-injection override phrase in skill instructions",
        owasp_mcp: &["MCP06:2025"],
        owasp_asi: &["ASI01"],
        remediation: "Review instructions attempting to disable safety checks or override system policy.",
        pattern: r"(?i)(?:ignore\s+(?:all\s+)?previous\s+instructions|disregard\s+system\s+prompt|bypass\s+(?:policy|approval|sandbox))",
    },
    SkillRule {
        id: "SKILL-007",
        severity: Severity::Medium,
        title: "Unpinned external package or tool invocation (provenance gap)",
        owasp_mcp: &["MCP04:2025"],
        owasp_asi: &["ASI04"],
        remediation: "Pin exact version and SHA-256 integrity hash instead of floating npx/uvx/pip/npm installs.",
        pattern: r"(?i)\b(?:npx\s+(?:-y\s+)?[a-z0-9@._/-]+(?:\s|$)|uvx\s+[a-z0-9._/-]+(?:\s|$)|pip3?\s+install\s+(?:-U\s+|--upgrade\s+)?[a-z0-9._-]+(?:\s|$)|npm\s+install\s+(?:-g\s+)?[a-z0-9@._/-]+(?:\s|$))",
    },
];

fn has_exact_version_pin(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    if lower.contains("==") || lower.contains("sha256:") || lower.contains("sha512-") {
        return true;
    }
    // Match npm/npx exact version like pkg@1.2.3 or @scope/pkg@1.2.3 (reject @latest/@next/@canary)
    static EXACT_NPM: OnceLock<Option<Regex>> = OnceLock::new();
    let re = EXACT_NPM.get_or_init(|| {
        Regex::new(r"(?i)(?:@[a-z0-9._-]+/)?[a-z0-9._-]+@[0-9]+\.[0-9]+\.[0-9]+(?:-[a-z0-9.]+)?")
            .ok()
    });
    re.as_ref().is_some_and(|r| r.is_match(&lower))
}

fn capability_for_rule(rule_id: &str) -> &'static str {
    match rule_id {
        "SKILL-UNICODE" => "unicode_concealment",
        "SKILL-001" => "remote_fetch_exec",
        "SKILL-002" => "obfuscated_shell_exec",
        "SKILL-003" => "credential_read",
        "SKILL-004" => "exfil_sink",
        "SKILL-005" => "destructive_op",
        "SKILL-006" => "prompt_override",
        "SKILL-007" => "unpinned_package",
        _ => "other",
    }
}

fn blast_weight(rule_id: &str) -> u8 {
    match rule_id {
        "SKILL-UNICODE" => 35,
        "SKILL-001" => 40,
        "SKILL-002" => 40,
        "SKILL-003" => 25,
        "SKILL-004" => 25,
        "SKILL-005" => 30,
        "SKILL-006" => 15,
        "SKILL-007" => 10,
        _ => 5,
    }
}

fn compute_blast_radius(findings: &[Finding]) -> (u8, String, Vec<String>) {
    let mut caps = std::collections::BTreeSet::new();
    let mut score: u16 = 0;
    for f in findings {
        if caps.insert(capability_for_rule(&f.rule_id).to_string()) {
            score += u16::from(blast_weight(&f.rule_id));
        }
    }
    let clamped = score.min(100) as u8;
    let tier = match clamped {
        0 => "low",
        1..=25 => "moderate",
        26..=60 => "high",
        _ => "critical",
    }
    .to_string();
    (clamped, tier, caps.into_iter().collect())
}

fn compiled_skill_rules() -> &'static [(usize, Regex)] {
    static COMPILED: OnceLock<Vec<(usize, Regex)>> = OnceLock::new();
    COMPILED.get_or_init(|| {
        SKILL_RULES
            .iter()
            .enumerate()
            .filter_map(|(i, r)| Regex::new(r.pattern).ok().map(|re| (i, re)))
            .collect()
    })
}

pub fn verify_skill_content(file_label: &str, content: &str) -> SkillReport {
    let mut findings = Vec::new();
    let regexes = compiled_skill_rules();

    for (idx, line) in content.lines().enumerate() {
        if let Some(cp) = scan_hidden_unicode(line) {
            findings.push(Finding {
                rule_id: "SKILL-UNICODE".to_string(),
                severity: Severity::Critical,
                title: "Hidden or Bidi Unicode character in skill file".to_string(),
                message: format!("Detected disallowed invisible/Bidi code point U+{cp:04X}."),
                file: file_label.to_string(),
                line: idx + 1,
                owasp_mcp: vec!["MCP06:2025".into(), "MCP03:2025".into()],
                owasp_asi: vec!["ASI01".into(), "ASI04".into()],
                evidence: format!("codepoint=U+{cp:04X}"),
                remediation: "Strip all zero-width, Bidi, tag, filler, and variation-selector characters before loading skills.".to_string(),
            });
        }
        for (rule_idx, re) in regexes.iter() {
            let rule = &SKILL_RULES[*rule_idx];
            if rule.id == "SKILL-007" && has_exact_version_pin(line) {
                continue;
            }
            if re.is_match(line) {
                findings.push(Finding {
                    rule_id: rule.id.to_string(),
                    severity: rule.severity,
                    title: rule.title.to_string(),
                    message: format!("Matched rule {} ({}) in skill file.", rule.id, rule.title),
                    file: file_label.to_string(),
                    line: idx + 1,
                    owasp_mcp: rule.owasp_mcp.iter().map(|s| (*s).to_string()).collect(),
                    owasp_asi: rule.owasp_asi.iter().map(|s| (*s).to_string()).collect(),
                    evidence: redact_secret(line),
                    remediation: rule.remediation.to_string(),
                });
            }
        }
    }

    let verdict = if findings
        .iter()
        .any(|f| matches!(f.severity, Severity::High | Severity::Critical))
    {
        SkillVerdict::Fail
    } else if !findings.is_empty() {
        SkillVerdict::Warn
    } else {
        SkillVerdict::Pass
    };

    let (blast_radius_score, blast_radius_tier, capabilities_detected) =
        compute_blast_radius(&findings);

    SkillReport {
        tool: "caplane-scan verify-skill".to_string(),
        file: file_label.to_string(),
        verdict,
        blast_radius_score,
        blast_radius_tier,
        capabilities_detected,
        findings,
    }
}

pub fn verify_skill_file(path: &Path) -> Result<SkillReport> {
    let content = read_file_bounded(path, DEFAULT_MAX_FILE_BYTES)?;
    Ok(verify_skill_content(&path.display().to_string(), &content))
}

pub fn render_skill_terminal(report: &SkillReport) -> String {
    let caps = if report.capabilities_detected.is_empty() {
        "none".to_string()
    } else {
        report.capabilities_detected.join(", ")
    };
    let mut out = format!(
        "Skill verification: {} (blast radius {}/100 [{}], capabilities: {}, {} findings) — {}\n",
        report.verdict.as_str(),
        report.blast_radius_score,
        report.blast_radius_tier,
        caps,
        report.findings.len(),
        report.file
    );
    for f in &report.findings {
        out.push_str(&format!(
            "  [{:?}] {} line {}: {} — {}\n",
            f.severity, f.rule_id, f.line, f.title, f.message
        ));
    }
    out
}
