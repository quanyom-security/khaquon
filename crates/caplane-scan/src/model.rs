use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ScanError {
    #[error("io error: {0}")]
    Io(String),
    #[error("invalid argument: {0}")]
    Usage(String),
    #[error("path rejected: {0}")]
    PathRejected(String),
    #[error("parse error: {0}")]
    Parse(String),
    #[error("limit exceeded: {0}")]
    Limit(String),
    #[error("offline mode: {0}")]
    Offline(String),
}

pub type Result<T> = std::result::Result<T, ScanError>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        }
    }

    pub fn sarif_level(self) -> &'static str {
        match self {
            Severity::Low => "note",
            Severity::Medium => "warning",
            Severity::High | Severity::Critical => "error",
        }
    }

    pub fn parse_strict(s: &str) -> Result<Self> {
        match s {
            "low" => Ok(Severity::Low),
            "medium" => Ok(Severity::Medium),
            "high" => Ok(Severity::High),
            "critical" => Ok(Severity::Critical),
            _ => Err(ScanError::Usage(format!(
                "invalid severity threshold: {s} (expected low|medium|high|critical)"
            ))),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub rule_id: String,
    pub severity: Severity,
    pub title: String,
    pub message: String,
    pub file: String,
    pub line: usize,
    pub owasp_mcp: Vec<String>,
    pub owasp_asi: Vec<String>,
    pub evidence: String,
    pub remediation: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanReport {
    pub tool: String,
    pub version: String,
    pub target: String,
    pub files_scanned: usize,
    pub files_skipped: usize,
    pub skipped_reasons: Vec<String>,
    pub findings: Vec<Finding>,
    pub advisory_matches: usize,
    pub offline: bool,
}

impl ScanReport {
    pub fn has_at_or_above(&self, min: Severity) -> bool {
        self.findings.iter().any(|f| f.severity >= min)
    }

    pub fn counts(&self) -> (usize, usize, usize, usize) {
        let mut low = 0;
        let mut med = 0;
        let mut high = 0;
        let mut crit = 0;
        for f in &self.findings {
            match f.severity {
                Severity::Low => low += 1,
                Severity::Medium => med += 1,
                Severity::High => high += 1,
                Severity::Critical => crit += 1,
            }
        }
        (low, med, high, crit)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SkillVerdict {
    Pass,
    Warn,
    Fail,
}

impl SkillVerdict {
    pub fn as_str(self) -> &'static str {
        match self {
            SkillVerdict::Pass => "PASS",
            SkillVerdict::Warn => "WARN",
            SkillVerdict::Fail => "FAIL",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SkillReport {
    pub tool: String,
    pub file: String,
    pub verdict: SkillVerdict,
    #[serde(default)]
    pub blast_radius_score: u8,
    #[serde(default)]
    pub blast_radius_tier: String,
    #[serde(default)]
    pub capabilities_detected: Vec<String>,
    pub findings: Vec<Finding>,
}

/// Produce a non-reversible redacted marker for a detected secret value.
/// Never returns any substring of the raw secret.
pub fn redact_secret(raw: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"KHAQUON-REDACT-V1\0");
    hasher.update(raw.as_bytes());
    let digest = hasher.finalize();
    let fp = hex::encode(&digest[..4]);
    format!("<redacted:sha256:{fp}>")
}

/// Redact any secret-like assignment value in a snippet while preserving only
/// a simple identifier key before the earliest `=` or `:`. Falls back to
/// `redact_secret` for any unstructured line so secrets between `:` and `=` can
/// never leak.
pub fn redact_line_for_evidence(line: &str) -> String {
    let clipped: String = line.chars().take(160).collect();
    let eq_pos = clipped.find('=');
    let col_pos = clipped.find(':');
    let sep_pos = match (eq_pos, col_pos) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    };
    if let Some(pos) = sep_pos {
        let key = clipped[..pos].trim();
        let valid_key = !key.is_empty()
            && key.len() <= 64
            && key.bytes().enumerate().all(|(i, b)| {
                if i == 0 {
                    b.is_ascii_alphabetic() || b == b'_'
                } else {
                    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-')
                }
            });
        if valid_key {
            let sep = clipped.as_bytes().get(pos).copied().unwrap_or(b'=');
            return format!("{key}{} <redacted>", sep as char);
        }
    }
    redact_secret(&clipped)
}
