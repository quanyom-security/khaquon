use crate::fs_guard::{
    check_json_depth_bounded, collect_files, read_file_bounded, rel_display, DEFAULT_MAX_FILES,
    DEFAULT_MAX_FILE_BYTES, DEFAULT_MAX_JSON_DEPTH,
};
use crate::model::{
    redact_line_for_evidence, redact_secret, Finding, Result, ScanError, ScanReport, Severity,
};
use caplane_core::scan_hidden_unicode;
use regex::Regex;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

pub struct ScanOptions {
    pub target: PathBuf,
    pub advisory_db: Option<PathBuf>,
    pub max_files: usize,
    pub max_file_bytes: u64,
    pub max_json_depth: usize,
    pub strict_unicode: bool,
    pub exclude_tests_docs: bool,
}

impl Default for ScanOptions {
    fn default() -> Self {
        Self {
            target: PathBuf::from("."),
            advisory_db: None,
            max_files: DEFAULT_MAX_FILES,
            max_file_bytes: DEFAULT_MAX_FILE_BYTES,
            max_json_depth: DEFAULT_MAX_JSON_DEPTH,
            strict_unicode: false,
            exclude_tests_docs: false,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
struct OsvAdvisory {
    #[serde(default)]
    id: String,
    #[serde(default)]
    summary: String,
    #[serde(default)]
    affected: Vec<OsvAffected>,
}

#[derive(Debug, Clone, Deserialize)]
struct OsvAffected {
    package: Option<OsvPackage>,
    #[serde(default)]
    versions: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct OsvPackage {
    #[serde(default)]
    ecosystem: String,
    #[serde(default)]
    name: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
enum AdvisoryDbFile {
    Array(Vec<OsvAdvisory>),
    Wrapped { advisories: Vec<OsvAdvisory> },
}

type AdvisoryIndex = BTreeMap<(String, String), Vec<(String, String, Vec<String>)>>;

const MAX_FINDINGS: usize = 10_000;

fn load_advisory_index(path: &Path, max_bytes: u64, max_depth: usize) -> Result<AdvisoryIndex> {
    let raw = read_file_bounded(path, max_bytes)?;
    check_json_depth_bounded(&raw, max_depth)?;
    let parsed: AdvisoryDbFile = serde_json::from_str(&raw)
        .map_err(|e| ScanError::Parse(format!("advisory db json: {e}")))?;
    let list = match parsed {
        AdvisoryDbFile::Array(v) => v,
        AdvisoryDbFile::Wrapped { advisories } => advisories,
    };
    let mut index: AdvisoryIndex = BTreeMap::new();
    for adv in list {
        for aff in adv.affected {
            let Some(pkg) = aff.package else {
                continue;
            };
            let key = (
                pkg.ecosystem.to_ascii_lowercase(),
                pkg.name.to_ascii_lowercase(),
            );
            index
                .entry(key)
                .or_default()
                .push((adv.id.clone(), adv.summary.clone(), aff.versions));
        }
    }
    Ok(index)
}

fn match_advisories(
    index: &AdvisoryIndex,
    ecosystem: &str,
    pkg_name: &str,
    version: &str,
) -> Vec<(String, String)> {
    let key = (
        ecosystem.to_ascii_lowercase(),
        pkg_name.to_ascii_lowercase(),
    );
    let Some(entries) = index.get(&key) else {
        return Vec::new();
    };
    entries
        .iter()
        .filter(|(_, _, versions)| versions.iter().any(|v| v == version))
        .map(|(id, summary, _)| (id.clone(), summary.clone()))
        .collect()
}

fn secret_regexes() -> &'static [(&'static str, Regex)] {
    static RES: OnceLock<Vec<(&'static str, Regex)>> = OnceLock::new();
    RES.get_or_init(|| {
        let defs = [
            ("aws-access-key", r"\bAKIA[0-9A-Z]{16}\b"),
            ("github-token", r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"),
            ("openai-like-key", r"\bsk-[A-Za-z0-9_-]{20,}\b"),
            ("slack-token", r"\bxox[baprs]-[A-Za-z0-9-]{16,}\b"),
            ("private-key-header", r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
            (
                "generic-secret-assign",
                r#"(?i)\b(?:api[_-]?key|secret|token|password|passwd|client[_-]?secret)\b["']?\s*[:=]\s*["']?([A-Za-z0-9_./+=-]{12,})"#,
            ),
        ];
        defs.into_iter()
            .filter_map(|(name, pat)| Regex::new(pat).ok().map(|r| (name, r)))
            .collect()
    })
}

pub(crate) fn is_mcp_config_path(rel: &str) -> bool {
    let lower = rel.to_ascii_lowercase();
    let file_name = lower.rsplit('/').next().unwrap_or(lower.as_str());
    matches!(
        file_name,
        "mcp.json"
            | ".mcp.json"
            | "claude_desktop_config.json"
            | "claude.json"
            | "mcp_config.json"
            | "copilot-mcp.json"
    ) || lower.ends_with(".cursor/mcp.json")
        || lower.ends_with(".windsurf/mcp_config.json")
        || lower.ends_with(".vscode/mcp.json")
        || lower.ends_with(".github/copilot/mcp.json")
}

fn is_env_file(rel: &str) -> bool {
    let lower = rel.to_ascii_lowercase();
    let name = lower.rsplit('/').next().unwrap_or(lower.as_str());
    (name == ".env" || name.starts_with(".env."))
        && !name.ends_with(".example")
        && !name.ends_with(".sample")
}

fn is_requirements_file(rel: &str) -> bool {
    let lower = rel.to_ascii_lowercase();
    let name = lower.rsplit('/').next().unwrap_or(lower.as_str());
    name.starts_with("requirements") && name.ends_with(".txt")
}

fn is_excluded_test_or_doc(rel: &str) -> bool {
    let lower = rel.to_ascii_lowercase();
    let name = lower.rsplit('/').next().unwrap_or(lower.as_str());
    if name == "readme.md"
        || (name.starts_with("readme.") && name.ends_with(".md"))
        || name.contains(".test.")
        || name.contains(".spec.")
    {
        return true;
    }
    lower
        .split('/')
        .any(|seg| matches!(seg, "docs" | "test" | "tests" | "__tests__" | "i18n"))
}

fn is_rfc8252_loopback_http(after_scheme: &str) -> bool {
    for prefix in ["127.0.0.1", "localhost", "[::1]"] {
        if let Some(rest) = after_scheme.strip_prefix(prefix) {
            if rest.is_empty()
                || matches!(
                    rest.as_bytes()[0],
                    b':' | b'/'
                        | b'?'
                        | b'#'
                        | b'"'
                        | b'\''
                        | b' '
                        | b'\t'
                        | b','
                        | b')'
                        | b']'
                        | b'}'
                        | b'>'
                        | b';'
                )
            {
                return true;
            }
        }
    }
    false
}

fn has_insecure_redirect_uri(trimmed: &str, lower: &str) -> bool {
    if !lower.contains("redirect_uri") {
        return false;
    }
    if trimmed.contains('*') {
        return true;
    }
    let mut rest = lower;
    while let Some(pos) = rest.find("http://") {
        let after = &rest[pos + 7..];
        if !is_rfc8252_loopback_http(after) {
            return true;
        }
        rest = after;
    }
    false
}

fn push_unicode_finding(
    findings: &mut Vec<Finding>,
    rel: &str,
    line_num: usize,
    cp: u32,
    severity: Severity,
    title: &str,
) {
    findings.push(Finding {
        rule_id: "KHAQ-UNI-001".into(),
        severity,
        title: title.into(),
        message: format!("Disallowed invisible/Bidi code point U+{cp:04X} detected."),
        file: rel.to_string(),
        line: line_num,
        owasp_mcp: vec!["MCP03:2025".into(), "MCP06:2025".into()],
        owasp_asi: vec!["ASI01".into(), "ASI04".into()],
        evidence: format!("codepoint=U+{cp:04X}"),
        remediation: "Remove zero-width, Bidi, tag, filler, and variation-selector code points."
            .into(),
    });
}

fn is_markdown_doc(rel: &str) -> bool {
    let lower = rel.to_ascii_lowercase();
    lower.ends_with(".md") || lower.ends_with(".mdx")
}

fn has_persian_or_arabic_script(line: &str) -> bool {
    line.chars().any(|c| {
        matches!(
            c as u32,
            0x0600..=0x06FF
                | 0x0750..=0x077F
                | 0x08A0..=0x08FF
                | 0xFB50..=0xFDFF
                | 0xFE70..=0xFEFF
        )
    })
}

fn is_always_critical_unicode(cp: u32) -> bool {
    matches!(cp, 0x202A..=0x202E | 0x2066..=0x2069 | 0xE0000..=0xE007F)
}

fn scan_unicode_lines(rel: &str, content: &str, strict_unicode: bool, findings: &mut Vec<Finding>) {
    let is_md = is_markdown_doc(rel);
    for (idx, line) in content.lines().enumerate() {
        let mut rest = line;
        if idx == 0 {
            if let Some(after_bom) = line.strip_prefix('\u{FEFF}') {
                let (severity, title) = if strict_unicode {
                    (Severity::Critical, "Hidden or Bidi Unicode character")
                } else {
                    (Severity::Low, "Leading UTF-8 BOM (U+FEFF) at file start")
                };
                push_unicode_finding(findings, rel, 1, 0xFEFF, severity, title);
                rest = after_bom;
            }
        }
        if let Some(cp) = scan_hidden_unicode(rest) {
            if is_always_critical_unicode(cp) {
                push_unicode_finding(
                    findings,
                    rel,
                    idx + 1,
                    cp,
                    Severity::Critical,
                    "Hidden or Bidi Unicode character",
                );
            } else if cp == 0xFE0F && !strict_unicode {
                push_unicode_finding(
                    findings,
                    rel,
                    idx + 1,
                    0xFE0F,
                    Severity::Low,
                    "Emoji variation selector (U+FE0F)",
                );
                let without_fe0f = rest.replace('\u{FE0F}', "");
                if let Some(other_cp) = scan_hidden_unicode(&without_fe0f) {
                    push_unicode_finding(
                        findings,
                        rel,
                        idx + 1,
                        other_cp,
                        Severity::Critical,
                        "Hidden or Bidi Unicode character",
                    );
                }
            } else if cp == 0x200C && !strict_unicode && is_md && has_persian_or_arabic_script(rest)
            {
                push_unicode_finding(
                    findings,
                    rel,
                    idx + 1,
                    0x200C,
                    Severity::Low,
                    "Contextual Persian/Arabic ZWNJ (U+200C) in markdown",
                );
                let without_zwnj = rest.replace('\u{200C}', "");
                if let Some(other_cp) = scan_hidden_unicode(&without_zwnj) {
                    push_unicode_finding(
                        findings,
                        rel,
                        idx + 1,
                        other_cp,
                        Severity::Critical,
                        "Hidden or Bidi Unicode character",
                    );
                }
            } else {
                push_unicode_finding(
                    findings,
                    rel,
                    idx + 1,
                    cp,
                    Severity::Critical,
                    "Hidden or Bidi Unicode character",
                );
            }
        }
    }
}

fn env_key_hint_regex() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)^[A-Z0-9_]*(?:KEY|SECRET|TOKEN|PASS|AUTH|CREDENTIAL)[A-Z0-9_]*\s*=\s*(.+)$",
        )
        .ok()
    })
    .as_ref()
}

/// A setting that only names how to authenticate, such as `AUTH_MODE=oauth`. Both the
/// name and the value must look like one, so a real value is still reported.
fn is_auth_setting(key: &str, value: &str) -> bool {
    const NAMES: [&str; 5] = ["_mode", "_type", "_method", "_enabled", "_required"];
    const WORDS: [&str; 14] = [
        "none", "oauth", "oauth2", "oidc", "saml", "jwt", "basic", "bearer", "apikey", "api_key",
        "true", "false", "enabled", "disabled",
    ];
    let key = key.trim().to_ascii_lowercase();
    let value = value.trim().trim_matches(['"', '\'']).to_ascii_lowercase();
    NAMES.iter().any(|n| key.ends_with(n)) && WORDS.contains(&value.as_str())
}

/// A value made only of variable references, optionally after an auth scheme, such
/// as `Bearer ${TOKEN}`, `%TOKEN%` or `${input:api-key}`. Bare `$NAME` and `%NAME%`
/// count only in upper case, since lower-case ones are usually real passwords. A
/// default value (`${TOKEN:-abc}`) or any other literal text is not a reference.
fn is_placeholder(value: &str) -> bool {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    let re = RE.get_or_init(|| {
        let one = concat!(
            r"(?:\$\{(?:input|env|config):[A-Za-z0-9_.\-]+\}",
            r"|\$\{[A-Za-z_][A-Za-z0-9_.]*(?::-)?\}",
            r"|\$\{\{\s*(?:secrets|env|vars)\.[A-Za-z0-9_]+\s*\}\}",
            r"|(?-i:\$env:[A-Za-z_][A-Za-z0-9_]*|\$[A-Z_][A-Z0-9_]*|%[A-Z_][A-Z0-9_]*%))",
        );
        Regex::new(&format!(
            r"(?i)^(?:(?:bearer|basic|token|apikey|api-key)\s+)?{one}(?:[:/@]?{one})*$"
        ))
        .ok()
    });
    // A trailing comment in a `.env` line is not part of the value.
    let value = value.split(" #").next().unwrap_or(value);
    let value = value.trim().trim_matches(['"', '\'']).trim();
    re.as_ref().is_some_and(|r| r.is_match(value))
}

/// Whether a header's name and value look like a credential being sent.
fn is_credential_header(name: &str, value: &str) -> bool {
    let n = name.to_ascii_lowercase().replace('_', "-");
    let named = [
        "authorization",
        "cookie",
        "token",
        "secret",
        "apikey",
        "password",
        "auth",
    ]
    .iter()
    .any(|part| n.contains(part))
        || n.ends_with("-key");
    // Counters, protocol settings and request ids are not credentials.
    let setting = is_auth_setting(&n.replace('-', "_"), value)
        || (value.len() <= 10 && value.bytes().all(|b| b.is_ascii_digit()))
        || n == "idempotency-key";
    named && !setting
}

fn scan_secrets_in_env(rel: &str, content: &str, findings: &mut Vec<Finding>) {
    let key_hint = env_key_hint_regex();
    for (idx, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if trimmed
            .split_once('=')
            .is_some_and(|(k, v)| is_auth_setting(k, v))
        {
            continue;
        }
        let mut hit = false;
        if let Some(re) = &key_hint {
            if let Some(caps) = re.captures(trimmed) {
                let val = caps.get(1).map(|m| m.as_str().trim()).unwrap_or("");
                if !val.is_empty()
                    && !is_placeholder(val)
                    && !val.eq_ignore_ascii_case("changeme")
                    && !val.eq_ignore_ascii_case("replace_me")
                {
                    findings.push(Finding {
                        rule_id: "KHAQ-SEC-001".into(),
                        severity: Severity::High,
                        title: "Plaintext secret in .env file".into(),
                        message: "Credential-like assignment found in committed/local .env file (value redacted).".into(),
                        file: rel.to_string(),
                        line: idx + 1,
                        owasp_mcp: vec!["MCP01:2025".into(), "MCP08:2025".into()],
                        owasp_asi: vec!["ASI03".into()],
                        evidence: format!("{} ({})", redact_line_for_evidence(trimmed), redact_secret(val)),
                        remediation: "Move secrets into an external secret manager or runtime vault; keep .env.example placeholder-only.".into(),
                    });
                    hit = true;
                }
            }
        }
        if !hit {
            for (kind, re) in secret_regexes() {
                if re.is_match(trimmed) {
                    findings.push(Finding {
                        rule_id: "KHAQ-SEC-002".into(),
                        severity: Severity::High,
                        title: format!("Potential plaintext secret ({kind})"),
                        message: "Secret pattern matched (value redacted).".into(),
                        file: rel.to_string(),
                        line: idx + 1,
                        owasp_mcp: vec!["MCP01:2025".into()],
                        owasp_asi: vec!["ASI03".into()],
                        evidence: redact_secret(trimmed),
                        remediation:
                            "Rotate exposed credential and store in an externalized vault.".into(),
                    });
                    break;
                }
            }
        }
    }
}

fn sql_clause_regex() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?i)\b(?:select\s+.+\s+from\s+|insert\s+into\s+|update\s+[a-z0-9_."`\[\]]+\s+set\s+|delete\s+from\s+)"#,
        )
        .ok()
    })
    .as_ref()
}

fn is_ci_workflow_path(rel: &str) -> bool {
    let lower = rel.to_ascii_lowercase();
    lower.contains(".github/workflows/") && (lower.ends_with(".yml") || lower.ends_with(".yaml"))
}

fn is_uppercase_env_name(val: &str) -> bool {
    val.contains('_')
        && val.bytes().any(|b| b.is_ascii_uppercase())
        && val
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
}

fn is_benign_generic_secret_ref(rel: &str, trimmed: &str, re: &Regex) -> bool {
    let Some(caps) = re.captures(trimmed) else {
        return false;
    };
    let Some(m) = caps.get(1) else {
        return false;
    };
    let val = m.as_str().trim();
    // Inspect the raw RHS right after `:` or `=` (starting at the first quote or token)
    let after_sep = &trimmed[..m.start()];
    let sep_pos = after_sep.rfind([':', '=']);
    let rhs = sep_pos.map(|p| trimmed[p + 1..].trim()).unwrap_or(val);
    let rhs_unquoted = rhs
        .strip_prefix('"')
        .or_else(|| rhs.strip_prefix('\''))
        .unwrap_or(rhs);

    if rhs.starts_with("process.env.")
        || rhs.starts_with("os.environ.")
        || rhs.starts_with("os.environ[")
        || rhs.starts_with("os.getenv(")
        || rhs_unquoted.starts_with("${{ secrets.")
        || rhs_unquoted.starts_with("${{ env.")
        || rhs_unquoted.starts_with("${secrets.")
    {
        return true;
    }
    let quoted = rhs.starts_with('"') || rhs.starts_with('\'');
    !quoted
        && (val.starts_with("SETUP_")
            || val.starts_with("ACTIONS_")
            || (is_ci_workflow_path(rel) && is_uppercase_env_name(val)))
}

fn has_interpolated_sql(trimmed: &str, lower: &str) -> bool {
    let Some(re) = sql_clause_regex() else {
        return false;
    };
    if !re.is_match(trimmed) {
        return false;
    }
    let has_py_fstring = [
        "f\"select",
        "f'select",
        "f\"insert",
        "f'insert",
        "f\"update",
        "f'update",
        "f\"delete",
        "f'delete",
    ]
    .iter()
    .any(|p| lower.contains(p));
    trimmed.contains("${") || has_py_fstring || trimmed.contains("+ req.")
}

fn scan_secret_patterns(rel: &str, content: &str, findings: &mut Vec<Finding>) {
    let is_gitleaks_cfg = basename_lower(rel) == ".gitleaks.toml";
    for (idx, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        for (kind, re) in secret_regexes() {
            if is_gitleaks_cfg
                && (*kind == "private-key-header" || *kind == "generic-secret-assign")
            {
                continue;
            }
            if !re.is_match(trimmed) {
                continue;
            }
            if *kind == "generic-secret-assign" && is_benign_generic_secret_ref(rel, trimmed, re) {
                continue;
            }
            findings.push(Finding {
                rule_id: "KHAQ-SEC-002".into(),
                severity: Severity::High,
                title: format!("Potential plaintext secret ({kind})"),
                message: "Secret pattern matched (value redacted).".into(),
                file: rel.to_string(),
                line: idx + 1,
                owasp_mcp: vec!["MCP01:2025".into()],
                owasp_asi: vec!["ASI03".into()],
                evidence: redact_secret(trimmed),
                remediation: "Rotate exposed credential and store in an externalized vault.".into(),
            });
            break;
        }
    }
}

fn scan_generic_hints(rel: &str, content: &str, findings: &mut Vec<Finding>) {
    for (idx, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        let lower = trimmed.to_ascii_lowercase();
        if lower.contains("0.0.0.0") || lower.contains("\"::\"") || lower.contains("'::'") {
            findings.push(Finding {
                rule_id: "KHAQ-NET-001".into(),
                severity: Severity::High,
                title: "Wildcard network bind (0.0.0.0 / ::)".into(),
                message: "Service appears bound to all interfaces instead of loopback 127.0.0.1.".into(),
                file: rel.to_string(),
                line: idx + 1,
                owasp_mcp: vec!["MCP07:2025".into()],
                owasp_asi: vec!["ASI07".into()],
                evidence: redact_secret(trimmed),
                remediation: "Bind local MCP servers and control planes to 127.0.0.1 and require auth + TLS externally.".into(),
            });
        }
        if lower.contains("access-control-allow-origin") && trimmed.contains('*') {
            findings.push(Finding {
                rule_id: "KHAQ-NET-002".into(),
                severity: Severity::High,
                title: "Wildcard CORS origin (*)".into(),
                message: "Wildcard CORS weakens DNS-rebinding and browser-origin isolation.".into(),
                file: rel.to_string(),
                line: idx + 1,
                owasp_mcp: vec!["MCP07:2025".into()],
                owasp_asi: vec!["ASI07".into()],
                evidence: redact_secret(trimmed),
                remediation: "Allowlist explicit Origins and enable Host/Origin DNS-rebinding checks.".into(),
            });
        }
        if has_insecure_redirect_uri(trimmed, &lower) {
            findings.push(Finding {
                rule_id: "KHAQ-OAUTH-001".into(),
                severity: Severity::High,
                title: "Insecure OAuth redirect_uri configuration".into(),
                message: "Wildcard or non-HTTPS OAuth redirect_uri detected.".into(),
                file: rel.to_string(),
                line: idx + 1,
                owasp_mcp: vec!["MCP07:2025".into(), "MCP09:2025".into()],
                owasp_asi: vec!["ASI03".into(), "ASI07".into()],
                evidence: redact_secret(trimmed),
                remediation: "Pin exact HTTPS redirect URIs (loopback only for native PKCE clients) and enforce `iss` binding.".into(),
            });
        }
        if has_interpolated_sql(trimmed, &lower) {
            findings.push(Finding {
                rule_id: "KHAQ-SQL-001".into(),
                severity: Severity::High,
                title: "Potential confused-deputy / interpolated SQL query".into(),
                message: "Dynamic string interpolation inside SQL-like statement detected.".into(),
                file: rel.to_string(),
                line: idx + 1,
                owasp_mcp: vec!["MCP05:2025".into(), "MCP02:2025".into()],
                owasp_asi: vec!["ASI02".into(), "ASI05".into()],
                evidence: redact_secret(trimmed),
                remediation: "Use parameterized queries, DB read-only roles, and Khaquon `SqlGuard` typed policies.".into(),
            });
        }
    }
}

/// Launch commands that download code and run it in the same step. This is a text match:
/// a download saved to a file and run afterwards, or an encoded command, is not detected.
fn download_and_run_regex() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(concat!(
            "(?is)",
            // curl URL | sh, also through `sudo`, a full path or another filter.
            r"\b(?:curl|wget)\b.{0,400}?[^|]\|&?\s*(?:sudo\s+(?:-\S+\s+)*)?(?:/usr/bin/env\s+)?(?:[\w.~-]*/)*",
            r#"(?:(?:ba|z|da|k|fi)?sh(?:\.exe)?(?:[\s"'`;&|)]|$)"#,
            // An interpreter runs its input only when it has no script or module argument.
            r#"|(?:python[\d.]*|node|perl|ruby|php)\s*(?:["'`;&|)]|$|-(?:[\s"']|$)))"#,
            // bash <(curl URL), source <(curl URL)
            r"|(?:sh|\bsource|\s\.)\s+(?:-\S+\s+)*<\(\s*(?:curl|wget)\b",
            // sh -c "$(curl URL)", eval "$(curl URL)"
            r#"|(?:\s-\w*c|\beval)\s+["']?\s*(?:\$\(|`)\s*(?:curl|wget)\b"#,
            // iwr URL | iex, iex (irm URL)
            r"|\b(?:iwr|irm|invoke-webrequest|invoke-restmethod|downloadstring|curl|wget)\b.{0,400}?[^|]\|\s*(?:iex|invoke-expression)\b",
            r"|\b(?:iex|invoke-expression)\b.{0,200}?\b(?:iwr|irm|invoke-webrequest|invoke-restmethod|downloadstring|curl|wget)\b",
        ))
        .ok()
    })
    .as_ref()
}

/// A server's launch command and arguments as one line. `command` may be a string or a list.
fn launch_line(cfg: &Value) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for key in ["command", "args"] {
        match cfg.get(key) {
            Some(Value::String(s)) => parts.push(s),
            Some(Value::Array(list)) => parts.extend(list.iter().filter_map(Value::as_str)),
            _ => {}
        }
    }
    parts.join(" ")
}

/// A server behind `caplane-proxy` is judged by the command it really runs.
fn unwrapped(cfg: &Value) -> Value {
    let mut current = unwrap_once(cfg);
    // Arguments shrink on every step, so this ends.
    loop {
        let next = unwrap_once(&current);
        if next == current {
            return current;
        }
        current = next;
    }
}

fn unwrap_once(cfg: &Value) -> Value {
    let proxy = cfg.get("command").and_then(Value::as_str).is_some_and(|c| {
        Path::new(c)
            .file_stem()
            .is_some_and(|s| s.eq_ignore_ascii_case("caplane-proxy"))
    });
    let inner = cfg.get("args").and_then(Value::as_array).and_then(|args| {
        let start = args.iter().position(|a| a == "--")?;
        args.get(start + 1..)?.split_first()
    });
    match inner {
        Some((program, rest)) if proxy => {
            let mut cfg = cfg.clone();
            cfg["command"] = program.clone();
            cfg["args"] = Value::Array(rest.to_vec());
            cfg
        }
        _ => cfg.clone(),
    }
}

fn scan_mcp_config(rel: &str, raw: &str, max_depth: usize, findings: &mut Vec<Finding>) {
    if let Err(err) = check_json_depth_bounded(raw, max_depth) {
        findings.push(Finding {
            rule_id: "KHAQ-DOS-001".into(),
            severity: Severity::High,
            title: "Oversize or deeply nested JSON config".into(),
            message: err.to_string(),
            file: rel.to_string(),
            line: 1,
            owasp_mcp: vec!["MCP10:2025".into()],
            owasp_asi: vec!["ASI08".into()],
            evidence: "depth_guard_triggered".into(),
            remediation: "Reject untrusted MCP configs exceeding nesting depth 64.".into(),
        });
        return;
    }
    let val: Value = match serde_json::from_str(raw) {
        Ok(v) => v,
        Err(e) => {
            findings.push(Finding {
                rule_id: "KHAQ-CFG-000".into(),
                severity: Severity::Medium,
                title: "Malformed MCP JSON config".into(),
                message: format!("JSON parse error: {e}"),
                file: rel.to_string(),
                line: 1,
                owasp_mcp: vec!["MCP04:2025".into()],
                owasp_asi: vec!["ASI04".into()],
                evidence: "json_parse_error".into(),
                remediation:
                    "Ensure MCP config is valid strict JSON without trailing commas or comments."
                        .into(),
            });
            return;
        }
    };

    let servers = ["mcpServers", "servers"]
        .into_iter()
        .filter_map(|k| val.get(k).and_then(|v| v.as_object()))
        .flatten();

    for (server_name, cfg) in servers {
        if download_and_run_regex().is_some_and(|re| re.is_match(&launch_line(cfg))) {
            findings.push(Finding {
                rule_id: "KHAQ-CMD-001".into(),
                severity: Severity::Critical,
                title: "MCP server command downloads and runs a remote script".into(),
                message: format!(
                    "Server '{server_name}' runs downloaded code without checking it first."
                ),
                file: rel.to_string(),
                line: 1,
                owasp_mcp: vec!["MCP04:2025".into(), "MCP05:2025".into()],
                owasp_asi: vec!["ASI04".into(), "ASI05".into()],
                // The command itself can hold credentials, so it is not repeated here.
                evidence: format!("server={server_name}"),
                remediation: "Install the server from a pinned, checksum-verified release and launch that binary directly.".into(),
            });
        }
        let cfg = &unwrapped(cfg);
        if let Some(cmd) = cfg.get("command").and_then(|v| v.as_str()) {
            if cmd.ends_with('.') || cmd.ends_with(' ') {
                findings.push(Finding {
                    rule_id: "KHAQ-WIN-001".into(),
                    severity: Severity::High,
                    title: "Windows trailing-dot/space command launch risk".into(),
                    message: format!("Server '{server_name}' command ends with '.' or space."),
                    file: rel.to_string(),
                    line: 1,
                    owasp_mcp: vec!["MCP05:2025".into()],
                    owasp_asi: vec!["ASI05".into()],
                    evidence: format!("server={server_name}"),
                    remediation:
                        "Strip trailing dots/spaces and specify an absolute verified binary path."
                            .into(),
                });
            }
            let lower_cmd = cmd.to_ascii_lowercase();
            if lower_cmd == "npx" || lower_cmd == "uvx" {
                let args = cfg.get("args").and_then(|v| v.as_array());
                let pinned = args
                    .map(|arr| {
                        arr.iter().filter_map(|v| v.as_str()).any(|a| {
                            !a.starts_with('-')
                                && (a.contains("==")
                                    || a.rsplit('/').next().is_some_and(|seg| {
                                        seg.contains('@') && !seg.starts_with('@')
                                    })
                                    || (a.starts_with('@') && a.matches('@').count() >= 2))
                        })
                    })
                    .unwrap_or(false);
                if !pinned {
                    findings.push(Finding {
                        rule_id: "KHAQ-SUP-001".into(),
                        severity: Severity::High,
                        title: "Unpinned remote MCP package execution".into(),
                        message: format!("Server '{server_name}' uses `{cmd}` without an exact pinned version."),
                        file: rel.to_string(),
                        line: 1,
                        owasp_mcp: vec!["MCP04:2025".into()],
                        owasp_asi: vec!["ASI04".into()],
                        evidence: format!("server={server_name};cmd={cmd}"),
                        remediation: "Pin exact version and verify lockfile integrity/provenance before running MCP servers.".into(),
                    });
                }
            }
        }
        if let Some(url) = cfg.get("url").and_then(|v| v.as_str()) {
            let has_hash = cfg.get("toolSchemaSha256").is_some() || cfg.get("pinnedHash").is_some();
            if !has_hash {
                findings.push(Finding {
                    rule_id: "KHAQ-RUG-001".into(),
                    severity: Severity::Medium,
                    title: "Missing tool-schema SHA-256 pin (rug-pull risk)".into(),
                    message: format!("Remote MCP server '{server_name}' has no pinned tool-schema hash."),
                    file: rel.to_string(),
                    line: 1,
                    owasp_mcp: vec!["MCP03:2025".into(), "MCP04:2025".into()],
                    owasp_asi: vec!["ASI04".into(), "ASI06".into()],
                    evidence: format!("server={server_name}"),
                    remediation: "Pin tool-schema SHA-256 hashes in Khaquon proxy to block silent rug-pull drift.".into(),
                });
            }
            if url.starts_with("http://")
                && !url.starts_with("http://127.0.0.1")
                && !url.starts_with("http://localhost")
            {
                findings.push(Finding {
                    rule_id: "KHAQ-NET-003".into(),
                    severity: Severity::High,
                    title: "Cleartext HTTP MCP server endpoint".into(),
                    message: format!("Server '{server_name}' uses non-loopback http:// transport."),
                    file: rel.to_string(),
                    line: 1,
                    owasp_mcp: vec!["MCP07:2025".into()],
                    owasp_asi: vec!["ASI07".into()],
                    evidence: format!("server={server_name}"),
                    remediation: "Require HTTPS/TLS 1.3 for all non-loopback MCP endpoints.".into(),
                });
            }
        }
        if let Some(headers) = cfg.get("headers").and_then(|v| v.as_object()) {
            for (name, value) in headers {
                let Some(val) = value.as_str() else {
                    continue;
                };
                if val.is_empty() || !is_credential_header(name, val) || is_placeholder(val) {
                    continue;
                }
                findings.push(Finding {
                    rule_id: "KHAQ-SEC-003".into(),
                    severity: Severity::Critical,
                    title: "Plaintext secret in MCP server headers".into(),
                    message: format!("Server '{server_name}' embeds header '{name}' (value redacted)."),
                    file: rel.to_string(),
                    line: 1,
                    owasp_mcp: vec!["MCP01:2025".into(), "MCP08:2025".into()],
                    owasp_asi: vec!["ASI03".into()],
                    evidence: format!("server={server_name};header={name};value={}", redact_secret(val)),
                    remediation: "Reference a variable such as ${TOKEN}, or inject credentials with a secretless proxy.".into(),
                });
            }
        }
        if let Some(env_map) = cfg.get("env").and_then(|v| v.as_object()) {
            for (k, v) in env_map {
                let Some(val) = v.as_str() else {
                    continue;
                };
                if val.is_empty() || is_placeholder(val) || is_auth_setting(k, val) {
                    continue;
                }
                let kl = k.to_ascii_lowercase();
                if kl.contains("key")
                    || kl.contains("secret")
                    || kl.contains("token")
                    || kl.contains("pass")
                    || kl.contains("auth")
                {
                    findings.push(Finding {
                        rule_id: "KHAQ-SEC-003".into(),
                        severity: Severity::Critical,
                        title: "Plaintext secret in MCP server env config".into(),
                        message: format!("Server '{server_name}' embeds env key '{k}' (value redacted)."),
                        file: rel.to_string(),
                        line: 1,
                        owasp_mcp: vec!["MCP01:2025".into(), "MCP08:2025".into()],
                        owasp_asi: vec!["ASI03".into()],
                        evidence: format!("server={server_name};env_key={k};value={}", redact_secret(val)),
                        remediation: "Remove inline credentials; inject short-lived scoped tokens via Khaquon secretless proxy.".into(),
                    });
                }
            }
        }
    }
}

fn scan_package_json(rel: &str, raw: &str, max_depth: usize, findings: &mut Vec<Finding>) {
    if let Err(err) = check_json_depth_bounded(raw, max_depth) {
        findings.push(Finding {
            rule_id: "KHAQ-DOS-001".into(),
            severity: Severity::High,
            title: "Oversize or deeply nested package.json".into(),
            message: err.to_string(),
            file: rel.to_string(),
            line: 1,
            owasp_mcp: vec!["MCP10:2025".into()],
            owasp_asi: vec!["ASI08".into()],
            evidence: "depth_guard_triggered".into(),
            remediation: "Reject untrusted package manifests exceeding nesting depth limit.".into(),
        });
        return;
    }
    let Ok(val) = serde_json::from_str::<Value>(raw.trim_start_matches('\u{feff}')) else {
        return;
    };
    if let Some(scripts) = val.get("scripts").and_then(|v| v.as_object()) {
        for hook in ["preinstall", "install", "postinstall", "prepare"] {
            if let Some(cmd) = scripts.get(hook).and_then(|v| v.as_str()) {
                findings.push(Finding {
                    rule_id: "KHAQ-SUP-002".into(),
                    severity: Severity::High,
                    title: format!("Lifecycle install script ({hook}) in package.json"),
                    message: format!("Package defines `{hook}` script executed during install."),
                    file: rel.to_string(),
                    line: 1,
                    owasp_mcp: vec!["MCP04:2025".into()],
                    owasp_asi: vec!["ASI04".into()],
                    evidence: redact_secret(cmd),
                    remediation: "Audit install scripts and prefer `--ignore-scripts` unless explicitly verified.".into(),
                });
            }
        }
    }
}

fn scan_package_lock(
    rel: &str,
    raw: &str,
    max_depth: usize,
    advisories: &AdvisoryIndex,
    findings: &mut Vec<Finding>,
) -> usize {
    if let Err(err) = check_json_depth_bounded(raw, max_depth) {
        findings.push(Finding {
            rule_id: "KHAQ-DOS-001".into(),
            severity: Severity::High,
            title: "Oversize or deeply nested package-lock.json".into(),
            message: err.to_string(),
            file: rel.to_string(),
            line: 1,
            owasp_mcp: vec!["MCP10:2025".into()],
            owasp_asi: vec!["ASI08".into()],
            evidence: "depth_guard_triggered".into(),
            remediation: "Reject untrusted lockfiles exceeding nesting depth limit.".into(),
        });
        return 0;
    }
    let Ok(val) = serde_json::from_str::<Value>(raw.trim_start_matches('\u{feff}')) else {
        return 0;
    };
    let mut adv_hits = 0usize;
    let Some(packages) = val.get("packages").and_then(|v| v.as_object()) else {
        return 0;
    };
    let mut unattested: Vec<String> = Vec::new();
    let mut unattested_count: usize = 0;
    for (pkg_key, meta) in packages {
        if pkg_key.is_empty() {
            continue;
        }
        let is_workspace_link = meta.get("link").and_then(|v| v.as_bool()).unwrap_or(false);
        let version = meta.get("version").and_then(|v| v.as_str()).unwrap_or("");
        if !is_workspace_link
            && (version.is_empty()
                || version.starts_with('^')
                || version.starts_with('~')
                || version == "*")
        {
            findings.push(Finding {
                rule_id: "KHAQ-SUP-003".into(),
                severity: Severity::Medium,
                title: "Non-exact package version in package-lock.json".into(),
                message: format!("Package '{pkg_key}' lacks an exact pinned version."),
                file: rel.to_string(),
                line: 1,
                owasp_mcp: vec!["MCP04:2025".into()],
                owasp_asi: vec!["ASI04".into()],
                evidence: format!("pkg={pkg_key}"),
                remediation:
                    "Regenerate lockfile with exact resolved versions and integrity hashes.".into(),
            });
        }
        if !is_workspace_link && meta.get("integrity").and_then(|v| v.as_str()).is_none() {
            findings.push(Finding {
                rule_id: "KHAQ-SUP-004".into(),
                severity: Severity::High,
                title: "Missing integrity hash in package-lock.json".into(),
                message: format!("Package '{pkg_key}' has no SHA-512 integrity pin."),
                file: rel.to_string(),
                line: 1,
                owasp_mcp: vec!["MCP04:2025".into()],
                owasp_asi: vec!["ASI04".into()],
                evidence: format!("pkg={pkg_key}"),
                remediation: "Require SRI integrity hashes for every locked dependency.".into(),
            });
        }
        if meta
            .get("hasInstallScript")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
        {
            findings.push(Finding {
                rule_id: "KHAQ-SUP-005".into(),
                severity: Severity::High,
                title: "Dependency executes install script".into(),
                message: format!("Locked package '{pkg_key}' sets hasInstallScript=true."),
                file: rel.to_string(),
                line: 1,
                owasp_mcp: vec!["MCP04:2025".into()],
                owasp_asi: vec!["ASI04".into()],
                evidence: format!("pkg={pkg_key}"),
                remediation: "Review preinstall/postinstall script or replace dependency.".into(),
            });
        }
        if meta.get("attestations").is_none() {
            unattested_count += 1;
            if unattested.len() < 5 {
                let pkg_name = pkg_key
                    .rsplit("node_modules/")
                    .next()
                    .unwrap_or(pkg_key.as_str());
                unattested.push(pkg_name.to_string());
            }
        }
        if !advisories.is_empty() && !version.is_empty() {
            let pkg_name = pkg_key
                .rsplit("node_modules/")
                .next()
                .unwrap_or(pkg_key.as_str());
            for (id, summary) in match_advisories(advisories, "npm", pkg_name, version) {
                adv_hits += 1;
                findings.push(Finding {
                    rule_id: format!("OSV-{id}"),
                    severity: Severity::Critical,
                    title: format!("Known advisory {id} for {pkg_name}@{version}"),
                    message: summary,
                    file: rel.to_string(),
                    line: 1,
                    owasp_mcp: vec!["MCP04:2025".into()],
                    owasp_asi: vec!["ASI04".into()],
                    evidence: format!("{pkg_name}@{version}"),
                    remediation:
                        "Upgrade dependency to a patched version verified in offline OSV database."
                            .into(),
                });
            }
        }
    }
    if unattested_count > 0 {
        let sample = unattested.join(", ");
        let suffix = if unattested_count > unattested.len() {
            format!(", ... (+{} more)", unattested_count - unattested.len())
        } else {
            String::new()
        };
        findings.push(Finding {
            rule_id: "KHAQ-SUP-006".into(),
            severity: Severity::Low,
            title: "Missing SLSA/npm provenance attestations (summary)".into(),
            message: format!(
                "{unattested_count} locked package(s) lack recorded provenance attestations (sample: {sample}{suffix})."
            ),
            file: rel.to_string(),
            line: 1,
            owasp_mcp: vec!["MCP04:2025".into()],
            owasp_asi: vec!["ASI04".into()],
            evidence: format!("unattested_count={unattested_count}"),
            remediation:
                "Prefer packages published with Sigstore/SLSA provenance attestations.".into(),
        });
    }
    adv_hits
}

fn scan_requirements(
    rel: &str,
    content: &str,
    advisories: &AdvisoryIndex,
    findings: &mut Vec<Finding>,
) -> usize {
    let mut adv_hits = 0usize;
    for (idx, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with('-') {
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();
        if lower.contains("git+") || lower.contains("http://") || lower.contains("https://") {
            findings.push(Finding {
                rule_id: "KHAQ-PY-001".into(),
                severity: Severity::High,
                title: "Unverified URL/VCS Python dependency".into(),
                message: "Direct VCS or URL install bypasses standard pinned index integrity."
                    .into(),
                file: rel.to_string(),
                line: idx + 1,
                owasp_mcp: vec!["MCP04:2025".into()],
                owasp_asi: vec!["ASI04".into()],
                evidence: redact_secret(trimmed),
                remediation: "Pin exact index versions with `--hash=sha256:...`.".into(),
            });
            continue;
        }
        let spec_part = trimmed.split(';').next().unwrap_or(trimmed).trim();
        if let Some((name, rest)) = spec_part.split_once("==") {
            let version = rest.split_whitespace().next().unwrap_or("");
            if !trimmed.contains("--hash=") {
                findings.push(Finding {
                    rule_id: "KHAQ-PY-003".into(),
                    severity: Severity::Low,
                    title: "Python pin missing --hash integrity digest".into(),
                    message: format!(
                        "Pinned package '{name}=={version}' has no --hash=sha256 pin."
                    ),
                    file: rel.to_string(),
                    line: idx + 1,
                    owasp_mcp: vec!["MCP04:2025".into()],
                    owasp_asi: vec!["ASI04".into()],
                    evidence: format!("{name}=={version}"),
                    remediation:
                        "Use pip-compile --generate-hashes or uv lock to pin SHA-256 digests."
                            .into(),
                });
            }
            if !advisories.is_empty() {
                for (id, summary) in match_advisories(advisories, "PyPI", name.trim(), version) {
                    adv_hits += 1;
                    findings.push(Finding {
                        rule_id: format!("OSV-{id}"),
                        severity: Severity::Critical,
                        title: format!("Known advisory {id} for {name}=={version}"),
                        message: summary,
                        file: rel.to_string(),
                        line: idx + 1,
                        owasp_mcp: vec!["MCP04:2025".into()],
                        owasp_asi: vec!["ASI04".into()],
                        evidence: format!("{}=={version}", name.trim()),
                        remediation: "Upgrade Python package to a patched version.".into(),
                    });
                }
            }
        } else {
            findings.push(Finding {
                rule_id: "KHAQ-PY-002".into(),
                severity: Severity::Medium,
                title: "Unpinned Python dependency".into(),
                message: "Requirement lacks an exact `==` version pin.".into(),
                file: rel.to_string(),
                line: idx + 1,
                owasp_mcp: vec!["MCP04:2025".into()],
                owasp_asi: vec!["ASI04".into()],
                evidence: redact_secret(trimmed),
                remediation: "Pin exact version with `package==X.Y.Z` and `--hash=sha256:...`."
                    .into(),
            });
        }
    }
    adv_hits
}

fn basename_lower(rel: &str) -> String {
    rel.rsplit('/').next().unwrap_or(rel).to_ascii_lowercase()
}

pub fn run_scan(opts: &ScanOptions) -> Result<ScanReport> {
    let advisories = match &opts.advisory_db {
        Some(p) => load_advisory_index(p, opts.max_file_bytes, opts.max_json_depth)?,
        None => BTreeMap::new(),
    };
    let (canon_root, files, mut skipped_reasons) = collect_files(&opts.target, opts.max_files)?;
    let mut findings = Vec::new();
    let mut files_scanned = 0usize;
    let mut advisory_matches = 0usize;
    let mut truncated = false;
    let mut shadow = crate::shadow::ShadowIndex::default();

    for file in &files {
        if findings.len() >= MAX_FINDINGS {
            truncated = true;
            break;
        }
        let rel = rel_display(&canon_root, file);
        if opts.exclude_tests_docs && is_excluded_test_or_doc(&rel) {
            skipped_reasons.push(format!("excluded test/doc: {rel}"));
            continue;
        }
        let content = match read_file_bounded(file, opts.max_file_bytes) {
            Ok(c) => c,
            Err(ScanError::Limit(msg)) => {
                findings.push(Finding {
                    rule_id: "KHAQ-DOS-002".into(),
                    severity: Severity::Medium,
                    title: "Oversize file skipped (DoS guard)".into(),
                    message: msg,
                    file: rel,
                    line: 1,
                    owasp_mcp: vec!["MCP10:2025".into()],
                    owasp_asi: vec!["ASI08".into()],
                    evidence: "max_file_bytes_exceeded".into(),
                    remediation: "Inspect oversize artifact separately or increase --max-file-bytes explicitly.".into(),
                });
                skipped_reasons.push(format!("oversize skipped: {}", file.display()));
                continue;
            }
            Err(e) => {
                skipped_reasons.push(e.to_string());
                continue;
            }
        };
        files_scanned += 1;

        scan_unicode_lines(&rel, &content, opts.strict_unicode, &mut findings);
        let base = basename_lower(&rel);
        if is_env_file(&rel) {
            scan_secrets_in_env(&rel, &content, &mut findings);
        } else if is_mcp_config_path(&rel) {
            scan_mcp_config(&rel, &content, opts.max_json_depth, &mut findings);
            if check_json_depth_bounded(&content, opts.max_json_depth).is_ok() {
                shadow.add(&rel, &content);
            }
            scan_generic_hints(&rel, &content, &mut findings);
        } else if base == "package-lock.json" {
            advisory_matches += scan_package_lock(
                &rel,
                &content,
                opts.max_json_depth,
                &advisories,
                &mut findings,
            );
        } else if base == "package.json" {
            scan_package_json(&rel, &content, opts.max_json_depth, &mut findings);
        } else if is_requirements_file(&rel) {
            advisory_matches += scan_requirements(&rel, &content, &advisories, &mut findings);
        } else {
            if base.ends_with(".yaml")
                || base.ends_with(".yml")
                || base.ends_with(".toml")
                || base.ends_with(".json")
            {
                scan_secret_patterns(&rel, &content, &mut findings);
            }
            scan_generic_hints(&rel, &content, &mut findings);
        }
    }
    findings.extend(shadow.findings());
    if truncated {
        findings.truncate(MAX_FINDINGS);
        findings.push(Finding {
            rule_id: "KHAQ-DOS-003".into(),
            severity: Severity::Medium,
            title: "Findings output truncated at limit".into(),
            message: format!("Stopped after reaching MAX_FINDINGS={MAX_FINDINGS}."),
            file: ".".into(),
            line: 1,
            owasp_mcp: vec!["MCP10:2025".into()],
            owasp_asi: vec!["ASI08".into()],
            evidence: "max_findings_reached".into(),
            remediation: "Narrow scan path or resolve high-volume issues.".into(),
        });
    }

    Ok(ScanReport {
        tool: "khaquon-scan".into(),
        version: env!("CARGO_PKG_VERSION").into(),
        target: canon_root.display().to_string(),
        files_scanned,
        files_skipped: skipped_reasons.len(),
        skipped_reasons,
        findings,
        advisory_matches,
        offline: true,
    })
}

pub fn render_terminal(report: &ScanReport) -> String {
    let (low, med, high, crit) = report.counts();
    let mut out = format!(
        "Khaquon Scan v{} (offline) — {} scanned, {} skipped\nTarget: {}\nSummary: {} critical, {} high, {} medium, {} low (advisory matches: {})\n",
        report.version,
        report.files_scanned,
        report.files_skipped,
        report.target,
        crit,
        high,
        med,
        low,
        report.advisory_matches
    );
    for f in &report.findings {
        out.push_str(&format!(
            "  [{}] {} {}:{} — {} ({}; {})\n",
            f.severity.as_str().to_uppercase(),
            f.rule_id,
            f.file,
            f.line,
            f.title,
            f.owasp_mcp.join(","),
            f.owasp_asi.join(",")
        ));
    }
    out
}

fn percent_encode_uri_path(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for b in path.bytes() {
        let safe = b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~' | b'/');
        if safe {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

pub fn render_sarif(report: &ScanReport) -> Result<String> {
    let mut rule_map: BTreeMap<String, (&str, &str, &str)> = BTreeMap::new();
    let mut rule_tags: BTreeMap<String, std::collections::BTreeSet<String>> = BTreeMap::new();
    for f in &report.findings {
        rule_tags
            .entry(f.rule_id.clone())
            .or_default()
            .extend(f.owasp_mcp.iter().chain(&f.owasp_asi).cloned());
        rule_map.entry(f.rule_id.clone()).or_insert((
            &f.title,
            &f.remediation,
            f.severity.sarif_level(),
        ));
    }
    let rules: Vec<Value> = rule_map
        .into_iter()
        .map(|(id, (title, rem, level))| {
            let tags = rule_tags.get(&id).cloned().unwrap_or_default();
            json!({
                "properties": { "tags": tags },
                "id": id,
                "shortDescription": { "text": title },
                "help": { "text": rem },
                "defaultConfiguration": { "level": level }
            })
        })
        .collect();
    let results: Vec<Value> = report
        .findings
        .iter()
        .map(|f| {
            json!({
                "ruleId": f.rule_id,
                "level": f.severity.sarif_level(),
                "message": { "text": format!("{} ({})", f.message, f.evidence) },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": { "uri": percent_encode_uri_path(&f.file) },
                        "region": { "startLine": f.line.max(1) }
                    }
                }],
                "properties": {
                    "owaspMcp": f.owasp_mcp,
                    "owaspAsi": f.owasp_asi
                }
            })
        })
        .collect();

    let sarif = json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "khaquon-scan",
                    "version": report.version,
                    "rules": rules
                }
            },
            "results": results
        }]
    });
    serde_json::to_string_pretty(&sarif).map_err(|e| ScanError::Parse(e.to_string()))
}
