use crate::canonical::{is_hidden_unicode, CanonicalValue};
use crate::error::Result;
use crate::taint::{default_tool_effects, ToolEffect};
use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};
use unicode_normalization::UnicodeNormalization;

const MAX_VALUE_WALK_DEPTH: usize = 64;
const MAX_VALUE_WALK_NODES: usize = 100_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecisionKind {
    Allow,
    Deny,
    RequireApproval,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decision {
    pub kind: DecisionKind,
    pub reason: String,
}

impl Decision {
    pub fn deny(reason: impl Into<String>) -> Self {
        Self {
            kind: DecisionKind::Deny,
            reason: reason.into(),
        }
    }
    pub fn allow(reason: impl Into<String>) -> Self {
        Self {
            kind: DecisionKind::Allow,
            reason: reason.into(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct RequestContext {
    pub tool: String,
    pub args: CanonicalValue,
}

/// Typed argument schema for a single tool argument.
///
/// Every variant is still subject to global string hygiene (NUL, control chars,
/// invisible/tag/bidi Unicode and literal deny patterns). Path-shape heuristics
/// are applied only to untyped tools and `ArgSchema::Any`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArgSchema {
    /// Any canonical value; receives the conservative path-shape heuristic.
    Any,
    /// Free-form string (search terms, `%20`, paths embedded in prose). No path heuristic.
    OpaqueString,
    /// Relative path string resolved lexically inside a named trusted root.
    PathWithinRoot { root: String },
    /// HTTPS URL whose host must be in `allowed_hosts` (case-insensitive).
    UrlAllowlist {
        allowed_hosts: Vec<String>,
        allow_http_localhost: bool,
    },
    /// SQL statement guard: single statement, no comments, optional read-only and row cap.
    SqlGuard { read_only: bool, max_rows: u32 },
    /// Integer argument constrained to an inclusive range.
    BoundedInt { min: i64, max: i64 },
    /// String argument that must equal one of the listed values.
    EnumSet { values: Vec<String> },
}

#[derive(Debug, Clone)]
pub struct Policy {
    pub version: u32,
    pub allowed_tools: Vec<String>,
    /// Additional literal deny patterns (case-insensitive) applied to each string value/key.
    pub denied_arg_strings: Vec<String>,
    /// When true (default), reject absolute/UNC/drive paths and any ".." path segment.
    pub deny_path_traversal_and_absolute: bool,
    /// Typed per-tool argument schemas. A tool present here is validated strictly.
    pub tool_arg_schemas: BTreeMap<String, BTreeMap<String, ArgSchema>>,
    /// Explicit per-tool effect classification used by the taint gate.
    /// Unclassified tools are denied while a session is tainted (fail closed).
    pub tool_effects: BTreeMap<String, ToolEffect>,
    /// When true (default), unknown/unclassified read sources conservatively taint
    /// the session instead of being silently ignored.
    pub taint_unknown_sources: bool,
    /// Named trusted roots referenced by `PathWithinRoot`. Values are trusted config.
    pub roots: BTreeMap<String, String>,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            version: 1,
            allowed_tools: Vec::new(),
            denied_arg_strings: vec!["\u{0000}".into()],
            deny_path_traversal_and_absolute: true,
            tool_arg_schemas: BTreeMap::new(),
            tool_effects: default_tool_effects(),
            taint_unknown_sources: true,
            roots: BTreeMap::new(),
        }
    }
}

pub struct PolicyEngine;

impl PolicyEngine {
    pub fn evaluate(policy: &Policy, req: &RequestContext) -> Result<Decision> {
        if policy.version != 1 {
            return Ok(Decision::deny("unsupported policy version"));
        }
        if !is_safe_identifier(&req.tool) {
            return Ok(Decision::deny("invalid tool name"));
        }
        if !policy.allowed_tools.iter().any(|t| t == &req.tool) {
            return Ok(Decision::deny("tool not allowlisted"));
        }

        // Global string hygiene applies to ALL object keys and string values,
        // regardless of whether the tool is typed.
        let mut strings = Vec::new();
        if collect_strings(&req.args, &mut strings).is_none() {
            return Ok(Decision::deny("arg nesting/value limit exceeded"));
        }
        for s in &strings {
            if let Some(reason) = check_string_hygiene(policy, s) {
                return Ok(Decision::deny(reason));
            }
        }

        match policy.tool_arg_schemas.get(&req.tool) {
            Some(schema_map) => {
                // Typed tool: strict shape, required args, no unknown extras.
                let CanonicalValue::Object(obj) = &req.args else {
                    return Ok(Decision::deny("typed tool args must be object"));
                };
                for (name, schema) in schema_map {
                    let Some(val) = obj.get(name) else {
                        return Ok(Decision::deny(format!("missing required arg: {name}")));
                    };
                    if let Some(reason) = check_typed_arg(policy, name, schema, val) {
                        return Ok(Decision::deny(reason));
                    }
                }
                for key in obj.keys() {
                    if !schema_map.contains_key(key) {
                        return Ok(Decision::deny(format!("unknown arg for typed tool: {key}")));
                    }
                }
                // Heuristic path checks only for `Any` args of typed tools.
                // Recurse into arrays/objects: a nested string inside `Any`
                // must not evade the path heuristic that a top-level string gets.
                if policy.deny_path_traversal_and_absolute {
                    for (name, schema) in schema_map {
                        if matches!(schema, ArgSchema::Any) {
                            if let Some(val) = obj.get(name) {
                                let mut any_strings = Vec::new();
                                if collect_strings(val, &mut any_strings).is_none() {
                                    return Ok(Decision::deny(format!(
                                        "arg {name}: nesting/value limit exceeded"
                                    )));
                                }
                                for s in &any_strings {
                                    if let Some(reason) = check_path_heuristic(s) {
                                        return Ok(Decision::deny(format!("arg {name}: {reason}")));
                                    }
                                }
                            }
                        }
                    }
                }
            }
            None => {
                // Untyped tool: retain the conservative legacy heuristic (test-count ratchet).
                if policy.deny_path_traversal_and_absolute {
                    for s in &strings {
                        if let Some(reason) = check_path_heuristic(s) {
                            return Ok(Decision::deny(reason));
                        }
                    }
                }
            }
        }
        Ok(Decision::allow("allowed by policy"))
    }
}

fn is_safe_identifier(s: &str) -> bool {
    if s.is_empty() || s.len() > 128 {
        return false;
    }
    s.chars().all(|c| {
        !c.is_control() && !is_hidden_unicode(c) && c.is_ascii() // conservative: MCP tool names should be ASCII
    }) && s
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | ':' | '/'))
}

/// Returns the first invisible/smuggling Unicode codepoint in `s`, if any.
///
/// Covers Unicode `Cf` format controls (including bidi controls, ALM, soft
/// hyphen, zero-width joiners, tag characters, and fillers), `Zl`/`Zp` line
/// and paragraph separators, and BOM. Suitable for tool descriptions,
/// `SKILL.md`, paths, URLs, SQL strings, and untrusted input.
pub fn scan_hidden_unicode(s: &str) -> Option<u32> {
    s.chars()
        .find(|ch| is_hidden_unicode(*ch))
        .map(|ch| ch as u32)
}

/// Global hygiene only: never performs path-shape interpretation.
fn check_string_hygiene(policy: &Policy, s: &str) -> Option<String> {
    if s.chars().any(|c| c == '\u{0000}' || c.is_control()) {
        return Some("denied control char in arg".into());
    }
    if let Some(cp) = scan_hidden_unicode(s) {
        return Some(format!("denied hidden unicode: U+{cp:04X}"));
    }
    let lower = s.to_lowercase();
    for bad in &policy.denied_arg_strings {
        if !bad.is_empty() && lower.contains(&bad.to_lowercase()) {
            return Some(format!("denied arg pattern: {bad}"));
        }
    }
    None
}

fn check_path_heuristic(s: &str) -> Option<String> {
    // Reject obvious absolute/UNC/device/drive paths.
    if s.starts_with('/') || s.starts_with('\\') {
        return Some("denied absolute/UNC path".into());
    }
    let bytes = s.as_bytes();
    if bytes.len() >= 2 && bytes[1] == b':' && bytes[0].is_ascii_alphabetic() {
        return Some("denied drive-prefixed path".into());
    }
    if s.contains("://") {
        return Some("denied URI-like value".into());
    }
    // Fail closed on percent-encoded bytes/separators (common traversal evasion).
    if has_percent_encoding(s) {
        return Some("denied percent-encoded path/value".into());
    }
    // Reject dot-dot segments (raw ASCII) in any position.
    if has_dotdot_segment(s) {
        return Some("denied path traversal segment".into());
    }
    // Reject Unicode confusables commonly used for dot/slash/colon bypass.
    for ch in s.chars() {
        if is_path_confusable(ch) {
            return Some(format!(
                "denied unicode path confusable: U+{:04X}",
                ch as u32
            ));
        }
    }
    // Reject raw backslash (Windows path separator) in args by default.
    if s.contains('\\') {
        return Some("denied backslash path separator".into());
    }
    None
}

fn has_percent_encoding(s: &str) -> bool {
    let b = s.as_bytes();
    let mut i = 0usize;
    while i < b.len() {
        if b[i] == b'%' {
            // %HH or bare % - both suspicious for path/policy args in MVP
            if i + 2 < b.len() && b[i + 1].is_ascii_hexdigit() && b[i + 2].is_ascii_hexdigit() {
                return true;
            }
            return true;
        }
        i += 1;
    }
    false
}

fn has_dotdot_segment(s: &str) -> bool {
    // Treat / and \ as separators for detection; trim spaces/tabs around segment for fail-closed check.
    let is_dotdot = |t: &str| {
        let t = t.trim_matches(|c: char| c == ' ' || c == '\t');
        t == ".."
    };
    if is_dotdot(s) {
        return true;
    }
    let mut token = String::new();
    for ch in s.chars() {
        if ch == '/' || ch == '\\' {
            if is_dotdot(&token) {
                return true;
            }
            token.clear();
        } else {
            token.push(ch);
        }
    }
    is_dotdot(&token)
}

/// True for Unicode characters that visually imitate `.`, `/`, `\` or `:` and
/// could be used to smuggle a path/traversal or URL authority past a naive check.
pub fn is_path_confusable(ch: char) -> bool {
    matches!(
        ch,
        '\u{FF0E}' | // fullwidth full stop
        '\u{FF0F}' | // fullwidth solidus
        '\u{FF3C}' | // fullwidth reverse solidus
        '\u{FF1A}' | // fullwidth colon
        '\u{FE55}' | // small colon
        '\u{FE52}' | // small full stop
        '\u{FE68}' | // small reverse solidus
        '\u{3002}' | // ideographic full stop
        '\u{FF61}' | // halfwidth ideographic full stop
        '\u{2022}' | // bullet
        '\u{2024}' | // one dot leader
        '\u{2025}' | // two dot leader
        '\u{2026}' | // ellipsis
        '\u{00B7}' | // middle dot
        '\u{FF65}' | // halfwidth katakana middle dot
        '\u{2215}' | // division slash
        '\u{2216}' | // set minus
        '\u{29F5}' | // reverse solidus operator
        '\u{29F8}' | // big solidus
        '\u{29F9}' | // big reverse solidus
        '\u{2044}' | // fraction slash
        '\u{00A0}' | // no-break space
        '\u{3000}' // ideographic space
    )
}

fn check_typed_arg(
    policy: &Policy,
    name: &str,
    schema: &ArgSchema,
    val: &CanonicalValue,
) -> Option<String> {
    match schema {
        ArgSchema::Any => None,
        ArgSchema::OpaqueString => {
            if !matches!(val, CanonicalValue::String(_)) {
                return Some(format!("arg {name} must be string"));
            }
            None
        }
        ArgSchema::PathWithinRoot { root } => {
            let CanonicalValue::String(s) = val else {
                return Some(format!("arg {name} must be string path"));
            };
            check_path_within_root(policy, name, root, s)
        }
        ArgSchema::UrlAllowlist {
            allowed_hosts,
            allow_http_localhost,
        } => {
            let CanonicalValue::String(s) = val else {
                return Some(format!("arg {name} must be string url"));
            };
            check_url_allowlist(name, s, allowed_hosts, *allow_http_localhost)
        }
        ArgSchema::SqlGuard {
            read_only,
            max_rows,
        } => {
            let CanonicalValue::String(s) = val else {
                return Some(format!("arg {name} must be string sql"));
            };
            check_sql_guard(name, s, *read_only, *max_rows)
        }
        ArgSchema::BoundedInt { min, max } => check_bounded_int(name, val, *min, *max),
        ArgSchema::EnumSet { values } => check_enum_set(name, val, values),
    }
}

/// Portable validation of a trusted root string (POSIX or Windows drive form).
/// Does not touch the filesystem.
///
/// Roots are trusted configuration, but are still validated fail-closed:
/// NFC-normalized, no control/hidden/confusable characters, no `.`/`..`
/// segments, no empty segments, and no segment with a trailing dot/space,
/// colon (ADS) or Windows reserved device name. Bare `/`, `C:\` and `C:/`
/// are accepted.
pub fn is_valid_trusted_root(root: &str) -> bool {
    if root.is_empty() || root.len() > 4096 {
        return false;
    }
    if root
        .chars()
        .any(|c| c == '\0' || c.is_control() || is_hidden_unicode(c) || is_path_confusable(c))
    {
        return false;
    }
    let nfc: String = root.nfc().collect();
    if nfc != root {
        return false;
    }
    let b = root.as_bytes();
    let posix = b[0] == b'/' && b.get(1) != Some(&b'/');
    let windows =
        b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && matches!(b[2], b'\\' | b'/');
    if !posix && !windows {
        return false;
    }
    if posix && root.contains('\\') {
        return false;
    }

    if posix {
        if root == "/" {
            return true;
        }
        if root.ends_with('/') {
            return false;
        }
        // First split element is the empty string before the leading '/'.
        for seg in root.split('/').skip(1) {
            if !is_safe_root_segment(seg) {
                return false;
            }
        }
        return true;
    }

    // Windows drive form. Bare drive roots are allowed; every other segment
    // after the drive prefix must be safe.
    let rest = &root[2..];
    if rest == "\\" || rest == "/" {
        return true;
    }
    if rest.ends_with('\\') || rest.ends_with('/') {
        return false;
    }
    let rest = rest.trim_start_matches(['\\', '/']);
    if rest.is_empty() {
        return false;
    }
    for seg in rest.split(['\\', '/']) {
        if !is_safe_root_segment(seg) {
            return false;
        }
    }
    true
}

fn is_safe_root_segment(seg: &str) -> bool {
    if seg.is_empty() || seg == "." || seg == ".." {
        return false;
    }
    if seg.ends_with('.') || seg.ends_with(' ') {
        return false;
    }
    if seg.contains(':') || is_windows_reserved_name(seg) {
        return false;
    }
    true
}

fn check_path_within_root(policy: &Policy, name: &str, root_id: &str, raw: &str) -> Option<String> {
    let Some(root) = policy.roots.get(root_id) else {
        return Some(format!("unknown path root: {root_id}"));
    };
    if !is_valid_trusted_root(root) {
        return Some(format!("invalid trusted root: {root_id}"));
    }
    if raw.is_empty() || raw.len() > 4096 {
        return Some(format!("arg {name}: invalid path length"));
    }
    if raw.chars().any(|c| c == '\0' || c.is_control()) {
        return Some(format!("arg {name}: control char in path"));
    }
    if let Some(cp) = scan_hidden_unicode(raw) {
        return Some(format!("arg {name}: hidden unicode U+{cp:04X} in path"));
    }
    if has_percent_encoding(raw) {
        return Some(format!("arg {name}: percent-encoded path"));
    }
    if raw.contains('\\') || raw.contains("://") || raw.starts_with("//") {
        return Some(format!("arg {name}: separator/URI in path"));
    }
    let b = raw.as_bytes();
    if raw.starts_with('/') || (b.len() >= 2 && b[1] == b':' && b[0].is_ascii_alphabetic()) {
        return Some(format!("arg {name}: absolute/drive path"));
    }
    if raw.ends_with(' ') || raw.ends_with('.') {
        return Some(format!("arg {name}: trailing dot/space"));
    }
    let nfc: String = raw.nfc().collect();
    if nfc != raw {
        return Some(format!("arg {name}: path not NFC-normalized"));
    }
    for ch in nfc.chars() {
        if is_path_confusable(ch) {
            return Some(format!("arg {name}: path confusable U+{:04X}", ch as u32));
        }
    }

    let root_path = PathBuf::from(root);
    let root_norm = normalize_lexical(&root_path);
    let mut norm = root_norm.clone();
    for comp in Path::new(&nfc).components() {
        match comp {
            Component::Normal(seg) => {
                let seg_s = seg.to_string_lossy();
                if seg_s.is_empty() || is_windows_reserved_name(&seg_s) {
                    return Some(format!("arg {name}: invalid/reserved path segment"));
                }
                if seg_s.ends_with(' ') || seg_s.ends_with('.') || seg_s.contains(':') {
                    return Some(format!("arg {name}: trailing dot/space or ADS in segment"));
                }
                norm.push(seg);
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Some(format!("arg {name}: traversal/absolute path"));
            }
        }
    }
    if !norm.starts_with(&root_norm) {
        return Some(format!("arg {name}: path escapes root"));
    }
    None
}

/// Lexically normalize a path without touching the filesystem. No panics.
pub fn normalize_lexical(p: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for c in p.components() {
        match c {
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    out.push("..");
                }
            }
            _ => out.push(c.as_os_str()),
        }
    }
    out
}

/// Windows reserved device basenames. Trailing spaces/tabs are trimmed before
/// matching (Windows does the same), extensions and `:stream` suffixes are
/// stripped, and superscript digits are treated as their ASCII equivalents.
pub fn is_windows_reserved_name(seg: &str) -> bool {
    let seg = seg.trim_end_matches([' ', '\t']);
    let no_stream = seg.split(':').next().unwrap_or("");
    let base = no_stream
        .split('.')
        .next()
        .unwrap_or("")
        .trim_end_matches([' ', '\t']);
    let normalized: String = base
        .chars()
        .map(|c| match c {
            '\u{00B9}' => '1',
            '\u{00B2}' => '2',
            '\u{00B3}' => '3',
            c => c.to_ascii_uppercase(),
        })
        .collect();
    if matches!(
        normalized.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$" | "CLOCK$"
    ) {
        return true;
    }
    let b = normalized.as_bytes();
    (normalized.starts_with("COM") || normalized.starts_with("LPT"))
        && b.len() == 4
        && matches!(b[3], b'1'..=b'9')
}

fn check_url_allowlist(
    name: &str,
    raw: &str,
    allowed_hosts: &[String],
    allow_http_localhost: bool,
) -> Option<String> {
    if raw.is_empty() || raw.len() > 4096 {
        return Some(format!("arg {name}: invalid url length"));
    }
    if raw.chars().any(|c| {
        c.is_control()
            || c.is_whitespace()
            || c == '\\'
            || is_hidden_unicode(c)
            || is_path_confusable(c)
    }) {
        return Some(format!("arg {name}: unsafe url characters"));
    }
    let Some(idx) = raw.find("://") else {
        return Some(format!("arg {name}: url missing scheme"));
    };
    let (scheme, rest) = raw.split_at(idx);
    let rest = &rest[3..];
    let scheme = scheme.to_ascii_lowercase();
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if authority.is_empty() || authority.contains('@') || authority.contains('\\') {
        return Some(format!("arg {name}: bad url authority/userinfo"));
    }
    if authority.starts_with('[') {
        return Some(format!("arg {name}: ipv6 literal host not allowed"));
    }
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) => {
            if h.contains(':') {
                return Some(format!("arg {name}: bad url authority"));
            }
            (h, Some(p))
        }
        None => (authority, None),
    };
    if let Some(port) = port {
        // Strict canonical port: non-empty ASCII digits, no leading zero,
        // value 1..=65535. Reject ambiguous/out-of-range ports fail-closed.
        if port.is_empty()
            || !port.bytes().all(|b| b.is_ascii_digit())
            || (port.len() > 1 && port.starts_with('0'))
        {
            return Some(format!("arg {name}: invalid url port"));
        }
        let Ok(parsed) = port.parse::<u16>() else {
            return Some(format!("arg {name}: invalid url port"));
        };
        if parsed == 0 {
            return Some(format!("arg {name}: invalid url port"));
        }
    }
    if host.is_empty() || host.ends_with('.') || host.contains('%') {
        return Some(format!("arg {name}: bad url host"));
    }
    if !host.is_ascii() {
        return Some(format!("arg {name}: non-ascii url host"));
    }
    let host_lc = host.to_ascii_lowercase();
    let is_loopback = matches!(host_lc.as_str(), "localhost" | "127.0.0.1" | "::1");
    if host_lc.chars().all(|c| c.is_ascii_digit() || c == '.')
        && !(allow_http_localhost && is_loopback && scheme == "http")
    {
        return Some(format!("arg {name}: ip-literal host not allowed"));
    }
    if !allowed_hosts
        .iter()
        .any(|h| h.eq_ignore_ascii_case(&host_lc))
    {
        return Some(format!("arg {name}: host not allowlisted"));
    }
    match scheme.as_str() {
        "https" => {}
        "http" if allow_http_localhost && is_loopback => {}
        "http" => return Some(format!("arg {name}: http scheme not allowed")),
        _ => return Some(format!("arg {name}: unsupported url scheme")),
    }
    let path_only = rest[authority_end..].split(['?', '#']).next().unwrap_or("");
    if has_dotdot_segment(path_only) {
        return Some(format!("arg {name}: url path traversal"));
    }
    None
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SqlTokenKind {
    Word,
    Number,
    String,
    QuotedIdent,
    Punct,
}

#[derive(Debug, Clone)]
struct SqlToken {
    kind: SqlTokenKind,
    /// Uppercase ASCII form for keyword/function checks.
    upper: String,
    /// Raw text for numbers/words; empty for string literals/other tokens.
    text: String,
    depth: usize,
}

fn is_forbidden_sql_keyword(upper: &str) -> bool {
    matches!(
        upper,
        "OUTFILE"
            | "DUMPFILE"
            | "FOR"
            | "LOCK"
            | "SHARE"
            | "NOWAIT"
            | "SKIP"
            | "LOCKED"
            | "UNION"
            | "INTERSECT"
            | "EXCEPT"
            | "MINUS"
            | "PRAGMA"
            | "ATTACH"
            | "DETACH"
            | "COPY"
            | "LOAD"
            | "CALL"
            | "EXEC"
            | "EXECUTE"
            | "CREATE"
            | "ALTER"
            | "DROP"
            | "TRUNCATE"
            | "GRANT"
            | "REVOKE"
            | "VACUUM"
            | "REINDEX"
            | "WITH"
            | "HANDLER"
            | "SHUTDOWN"
            | "KILL"
            | "DO"
            | "MERGE"
            | "RETURNING"
            | "UESCAPE"
    )
}

fn is_forbidden_sql_function(upper: &str) -> bool {
    matches!(
        upper,
        "PG_READ_FILE"
            | "PG_READ_BINARY_FILE"
            | "PG_WRITE_FILE"
            | "PG_LS_DIR"
            | "PG_STAT_FILE"
            | "PG_EXECUTE_SERVER_PROGRAM"
            | "PG_SLEEP"
            | "PG_SLEEP_FOR"
            | "PG_SLEEP_UNTIL"
            | "PG_TERMINATE_BACKEND"
            | "PG_CANCEL_BACKEND"
            | "PG_RELOAD_CONF"
            | "PG_ROTATE_LOGFILE"
            | "PG_ADVISORY_LOCK"
            | "PG_ADVISORY_XACT_LOCK"
            | "PG_TRY_ADVISORY_LOCK"
            | "PG_TRY_ADVISORY_XACT_LOCK"
            | "PG_ADVISORY_UNLOCK"
            | "PG_ADVISORY_UNLOCK_ALL"
            | "PG_ADVISORY_UNLOCK_SHARED"
            | "PG_FILE_READ"
            | "PG_FILE_WRITE"
            | "PG_FILE_UNLINK"
            | "PG_FILE_RENAME"
            | "PG_LOGDIR_LS"
            | "PG_NOTIFY"
            | "PG_SWITCH_WAL"
            | "PG_CREATE_RESTORE_POINT"
            | "PG_START_BACKUP"
            | "PG_STOP_BACKUP"
            | "PG_PROMOTE"
            | "PG_WAL_REPLAY_PAUSE"
            | "PG_WAL_REPLAY_RESUME"
            | "PG_EXPORT_SNAPSHOT"
            | "PG_LOGICAL_EMIT_MESSAGE"
            | "PG_IMPORT_SYSTEM_COLLATIONS"
            | "PG_STAT_RESET"
            | "PG_REPLICATION_ORIGIN_CREATE"
            | "PG_REPLICATION_ORIGIN_DROP"
            | "PG_LOG_BACKEND_MEMORY_CONTEXTS"
            | "PG_CREATE_REPLICATION_SLOT"
            | "PG_DROP_REPLICATION_SLOT"
            | "PG_COPY_REPLICATION_SLOT"
            | "PG_LOGICAL_SLOT_ADVANCE"
            | "PG_LOGICAL_SLOT_GET_CHANGES"
            | "PG_REPLICATION_SLOT_ADVANCE"
            | "SET_CONFIG"
            | "CURRENT_SETTING"
            | "SETSEED"
            | "NEXTVAL"
            | "SETVAL"
            | "CURRVAL"
            | "LO_IMPORT"
            | "LO_EXPORT"
            | "LO_GET"
            | "LO_PUT"
            | "LO_CREATE"
            | "LO_UNLINK"
            | "LO_OPEN"
            | "LO_CLOSE"
            | "LO_FROM_BYTEA"
            | "DBLINK"
            | "DBLINK_CONNECT"
            | "DBLINK_CONNECT_EXEC"
            | "DBLINK_EXEC"
            | "DBLINK_SEND_QUERY"
            | "DBLINK_OPEN"
            | "DBLINK_FETCH"
            | "LOAD_EXTENSION"
            | "LOAD_FILE"
            | "SLEEP"
            | "BENCHMARK"
            | "XP_CMDSHELL"
            | "OPENROWSET"
            | "OPENDATASOURCE"
            | "OPENQUERY"
            | "WRITEFILE"
            | "READFILE"
            | "SYS_EXEC"
            | "SYS_EVAL"
            | "SP_OACREATE"
            | "SP_OAMETHOD"
            | "SP_OAGETPROPERTY"
            | "SP_OASETPROPERTY"
            | "GET_LOCK"
            | "RELEASE_LOCK"
            | "RELEASE_ALL_LOCKS"
            | "MASTER_POS_WAIT"
            | "WAIT_FOR_DELAY"
            | "WAIT_UNTIL_SQL_THREAD_AFTER_GTIDS"
            | "UTL_FILE"
            | "UTL_HTTP"
            | "UTL_TCP"
            | "UTL_SMTP"
            | "DBMS_LOCK"
            | "DBMS_PIPE"
            | "DBMS_SCHEDULER"
            | "DBMS_LOB"
            | "RANDOMBLOB"
            | "ZEROBLOB"
            | "READ_TEXT"
            | "READ_CSV"
            | "READ_CSV_AUTO"
            | "READ_BLOB"
            | "READ_JSON"
            | "READ_JSON_AUTO"
            | "READ_NDJSON"
            | "READ_PARQUET"
            | "PARQUET_SCAN"
            | "CSV_SCAN"
            | "SQLITE_SCAN"
            | "POSTGRES_SCAN"
            | "MYSQL_SCAN"
            | "ICEBERG_SCAN"
            | "DELTA_SCAN"
            | "SNIFF_CSV"
            | "FN_XE_FILE_TARGET_READ_FILE"
    ) || upper.starts_with("DBLINK_")
        || upper.starts_with("PG_READ_")
        || upper.starts_with("PG_WRITE_")
        || upper.starts_with("PG_LS_")
        || upper.starts_with("PG_FILE_")
        || upper.starts_with("PG_ADVISORY_")
        || upper.starts_with("PG_TERMINATE_")
        || upper.starts_with("PG_CANCEL_")
        || upper.starts_with("PG_RELOAD_")
        || upper.starts_with("PG_ROTATE_")
        || upper.starts_with("PG_SWITCH_")
        || upper.starts_with("PG_CREATE_")
        || upper.starts_with("PG_START_")
        || upper.starts_with("PG_STOP_")
        || upper.starts_with("PG_WAL_")
        || upper.starts_with("PG_EXPORT_")
        || upper.starts_with("PG_LOGICAL_")
        || upper.starts_with("PG_REPLICATION_")
        || upper.starts_with("PG_IMPORT_")
        || upper.starts_with("LO_")
        || upper.starts_with("READ_")
        || upper.starts_with("WRITE_")
        || upper.starts_with("XP_")
        || upper.starts_with("SP_")
        || upper.starts_with("FN_XE_")
}

/// SQL clause/operator keywords that may legitimately be followed by `(` but
/// are not function calls. Unknown identifiers before `(` are treated as
/// function calls and must pass the pure-function allowlist.
fn is_sql_syntax_keyword_before_paren(upper: &str) -> bool {
    matches!(
        upper,
        "IN" | "EXISTS"
            | "VALUES"
            | "SELECT"
            | "WHERE"
            | "AND"
            | "OR"
            | "NOT"
            | "ON"
            | "USING"
            | "WHEN"
            | "THEN"
            | "ELSE"
            | "AS"
            | "FROM"
            | "JOIN"
            | "OVER"
            | "PARTITION"
            | "BY"
            | "CASE"
            | "ANY"
            | "ALL"
            | "SOME"
            | "DISTINCT"
            | "HAVING"
            | "GROUP"
            | "ORDER"
            | "BETWEEN"
            | "FILTER"
            | "IS"
    )
}

/// Pure/read-only SQL functions permitted as function calls in the SQL guard.
/// Calls to anything not listed are denied fail-closed, regardless of backend.
fn is_allowed_sql_pure_function(upper: &str) -> bool {
    matches!(
        upper,
        "COUNT"
            | "SUM"
            | "AVG"
            | "MIN"
            | "MAX"
            | "STDDEV"
            | "STDDEV_POP"
            | "STDDEV_SAMP"
            | "VARIANCE"
            | "VAR_POP"
            | "VAR_SAMP"
            | "BOOL_AND"
            | "BOOL_OR"
            | "EVERY"
            | "ARRAY_AGG"
            | "STRING_AGG"
            | "JSON_AGG"
            | "JSONB_AGG"
            | "JSON_OBJECT_AGG"
            | "JSONB_OBJECT_AGG"
            | "BIT_AND"
            | "BIT_OR"
            | "BIT_XOR"
            | "GROUPING"
            | "RANK"
            | "DENSE_RANK"
            | "ROW_NUMBER"
            | "NTILE"
            | "LAG"
            | "LEAD"
            | "FIRST_VALUE"
            | "LAST_VALUE"
            | "NTH_VALUE"
            | "CUME_DIST"
            | "PERCENT_RANK"
            | "PERCENTILE_CONT"
            | "PERCENTILE_DISC"
            | "MODE"
            | "CORR"
            | "COVAR_POP"
            | "COVAR_SAMP"
            | "ANY_VALUE"
            | "MEDIAN"
            | "COALESCE"
            | "NULLIF"
            | "GREATEST"
            | "LEAST"
            | "CAST"
            | "CONVERT"
            | "TYPEOF"
            | "PG_TYPEOF"
            | "ROW"
            | "ARRAY"
            | "CARDINALITY"
            | "LOWER"
            | "UPPER"
            | "INITCAP"
            | "LENGTH"
            | "CHAR_LENGTH"
            | "CHARACTER_LENGTH"
            | "OCTET_LENGTH"
            | "BIT_LENGTH"
            | "TRIM"
            | "BTRIM"
            | "LTRIM"
            | "RTRIM"
            | "SUBSTRING"
            | "SUBSTR"
            | "LEFT"
            | "RIGHT"
            | "CONCAT"
            | "CONCAT_WS"
            | "REPLACE"
            | "TRANSLATE"
            | "POSITION"
            | "STRPOS"
            | "SPLIT_PART"
            | "REVERSE"
            | "REPEAT"
            | "LPAD"
            | "RPAD"
            | "OVERLAY"
            | "ASCII"
            | "CHR"
            | "MD5"
            | "SHA224"
            | "SHA256"
            | "SHA384"
            | "SHA512"
            | "SHA2"
            | "ENCODE"
            | "DECODE"
            | "TO_HEX"
            | "QUOTE_IDENT"
            | "QUOTE_LITERAL"
            | "QUOTE_NULLABLE"
            | "FORMAT"
            | "TO_CHAR"
            | "REGEXP_REPLACE"
            | "REGEXP_MATCHES"
            | "REGEXP_MATCH"
            | "REGEXP_SPLIT_TO_TABLE"
            | "REGEXP_SPLIT_TO_ARRAY"
            | "REGEXP_COUNT"
            | "REGEXP_SUBSTR"
            | "REGEXP_LIKE"
            | "STARTS_WITH"
            | "SPLIT"
            | "UNICODE"
            | "CHARINDEX"
            | "PATINDEX"
            | "STUFF"
            | "LEN"
            | "ABS"
            | "CEIL"
            | "CEILING"
            | "FLOOR"
            | "ROUND"
            | "TRUNC"
            | "MOD"
            | "POWER"
            | "POW"
            | "SQRT"
            | "CBRT"
            | "EXP"
            | "LN"
            | "LOG"
            | "LOG10"
            | "SIGN"
            | "RANDOM"
            | "PI"
            | "SIN"
            | "COS"
            | "TAN"
            | "ASIN"
            | "ACOS"
            | "ATAN"
            | "ATAN2"
            | "DEGREES"
            | "RADIANS"
            | "DIV"
            | "NOW"
            | "CURRENT_DATE"
            | "CURRENT_TIME"
            | "CURRENT_TIMESTAMP"
            | "LOCALTIME"
            | "LOCALTIMESTAMP"
            | "DATE_TRUNC"
            | "DATE_PART"
            | "EXTRACT"
            | "AGE"
            | "MAKE_DATE"
            | "MAKE_TIME"
            | "MAKE_TIMESTAMP"
            | "MAKE_TIMESTAMPTZ"
            | "TO_DATE"
            | "TO_TIMESTAMP"
            | "TO_NUMBER"
            | "CLOCK_TIMESTAMP"
            | "STATEMENT_TIMESTAMP"
            | "TRANSACTION_TIMESTAMP"
            | "TIMEOFDAY"
            | "GEN_RANDOM_UUID"
            | "UUID_GENERATE_V4"
            | "YEAR"
            | "MONTH"
            | "DAY"
            | "HOUR"
            | "MINUTE"
            | "SECOND"
            | "DATEADD"
            | "DATEDIFF"
            | "DATEPART"
            | "DATENAME"
            | "JSON_BUILD_OBJECT"
            | "JSONB_BUILD_OBJECT"
            | "JSON_BUILD_ARRAY"
            | "JSONB_BUILD_ARRAY"
            | "TO_JSON"
            | "TO_JSONB"
            | "JSON_TYPEOF"
            | "JSONB_TYPEOF"
            | "JSON_EXTRACT_PATH"
            | "JSONB_EXTRACT_PATH"
            | "JSON_EXTRACT_PATH_TEXT"
            | "JSONB_EXTRACT_PATH_TEXT"
            | "JSON_ARRAY_LENGTH"
            | "JSONB_ARRAY_LENGTH"
            | "JSON_OBJECT_KEYS"
            | "JSONB_OBJECT_KEYS"
            | "JSON_EACH"
            | "JSONB_EACH"
            | "JSON_EACH_TEXT"
            | "JSONB_EACH_TEXT"
            | "JSON_ARRAY_ELEMENTS"
            | "JSONB_ARRAY_ELEMENTS"
            | "JSON_ARRAY_ELEMENTS_TEXT"
            | "JSONB_ARRAY_ELEMENTS_TEXT"
            | "JSONB_SET"
            | "JSONB_STRIP_NULLS"
            | "JSONB_PRETTY"
            | "JSON_QUERY"
            | "JSON_VALUE"
            | "JSON_EXTRACT"
            | "JSON_CONTAINS"
            | "JSON_CONTAINS_PATH"
            | "JSON_SEARCH"
            | "JSON_LENGTH"
            | "JSON_KEYS"
            | "JSON_DEPTH"
            | "JSON_VALID"
            | "JSON_TYPE"
            | "JSON_UNQUOTE"
            | "JSON_OBJECT"
            | "JSON_ARRAY"
            | "JSON_MERGE_PATCH"
            | "JSON_MERGE_PRESERVE"
            | "JSON_TABLE"
            | "ARRAY_LENGTH"
            | "ARRAY_LOWER"
            | "ARRAY_UPPER"
            | "ARRAY_NDIMS"
            | "ARRAY_DIMS"
            | "ARRAY_TO_STRING"
            | "STRING_TO_ARRAY"
            | "ARRAY_APPEND"
            | "ARRAY_PREPEND"
            | "ARRAY_CAT"
            | "ARRAY_REMOVE"
            | "ARRAY_REPLACE"
            | "ARRAY_POSITION"
            | "ARRAY_POSITIONS"
            | "ARRAY_TO_JSON"
            | "UNNEST"
            | "GENERATE_SERIES"
            | "GENERATE_SUBSCRIPTS"
    )
}

fn is_insert_target_token(tokens: &[SqlToken], idx: usize) -> bool {
    if idx >= 1 && tokens[idx - 1].kind == SqlTokenKind::Word && tokens[idx - 1].upper == "INTO" {
        return true;
    }
    idx >= 3
        && tokens[idx - 1].kind == SqlTokenKind::Punct
        && tokens[idx - 1].text == "."
        && matches!(
            tokens[idx - 2].kind,
            SqlTokenKind::Word | SqlTokenKind::QuotedIdent
        )
        && tokens[idx - 3].kind == SqlTokenKind::Word
        && tokens[idx - 3].upper == "INTO"
}

/// Strict fail-closed SQL lexer. Tokenizes string literals, quoted identifiers
/// and Postgres dollar-quoted strings so keywords inside them never affect
/// keyword checks. Comments and backslash escapes are rejected.
fn lex_sql(input: &str) -> std::result::Result<Vec<SqlToken>, String> {
    let b = input.as_bytes();
    let mut i = 0usize;
    let mut depth = 0usize;
    let mut tokens: Vec<SqlToken> = Vec::new();
    while let Some(&c) = b.get(i) {
        if c.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if c >= 0x80 {
            return Err("unsupported non-ascii sql token".into());
        }
        match c {
            b'\'' => {
                i += 1;
                let mut closed = false;
                while let Some(&sc) = b.get(i) {
                    if sc == b'\\' {
                        return Err("ambiguous backslash escape in sql string".into());
                    }
                    if sc == b'\'' {
                        if b.get(i + 1) == Some(&b'\'') {
                            i += 2;
                            continue;
                        }
                        i += 1;
                        closed = true;
                        break;
                    }
                    if sc == 0 {
                        return Err("nul in sql string".into());
                    }
                    i += 1;
                }
                if !closed {
                    return Err("unterminated sql string".into());
                }
                tokens.push(SqlToken {
                    kind: SqlTokenKind::String,
                    upper: String::new(),
                    text: String::new(),
                    depth,
                });
            }
            b'[' | b']' => {
                return Err("bracket expressions or identifiers are not permitted in sql".into());
            }
            b'"' | b'`' => {
                let close = c;
                let doubled_ok = true;
                i += 1;
                let mut content = String::new();
                let mut closed = false;
                while let Some(&qc) = b.get(i) {
                    if qc == b'\\' {
                        return Err("backslash escape in quoted identifier not allowed".into());
                    }
                    if qc == close {
                        if doubled_ok && b.get(i + 1) == Some(&close) {
                            content.push(close as char);
                            i += 2;
                            continue;
                        }
                        i += 1;
                        closed = true;
                        break;
                    }
                    if qc < 0x80 {
                        content.push(qc as char);
                        i += 1;
                    } else {
                        let width = match qc {
                            0xC2..=0xDF => 2,
                            0xE0..=0xEF => 3,
                            0xF0..=0xF4 => 4,
                            _ => return Err("invalid utf-8 in identifier".into()),
                        };
                        let end = i
                            .checked_add(width)
                            .ok_or_else(|| "invalid utf-8 in identifier".to_string())?;
                        let slice = b
                            .get(i..end)
                            .ok_or_else(|| "invalid utf-8 in identifier".to_string())?;
                        let s = std::str::from_utf8(slice)
                            .map_err(|_| "invalid utf-8 in identifier".to_string())?;
                        content.push_str(s);
                        i = end;
                    }
                }
                if !closed {
                    return Err("unterminated quoted identifier".into());
                }
                let upper = content.to_ascii_uppercase();
                tokens.push(SqlToken {
                    kind: SqlTokenKind::QuotedIdent,
                    upper,
                    text: content,
                    depth,
                });
            }
            b'$' => {
                let Some(&next) = b.get(i + 1) else {
                    return Err("unsupported dollar token".into());
                };
                if next.is_ascii_digit() {
                    i += 2;
                    while matches!(b.get(i), Some(d) if d.is_ascii_digit()) {
                        i += 1;
                    }
                    tokens.push(SqlToken {
                        kind: SqlTokenKind::Punct,
                        upper: String::new(),
                        text: "$".into(),
                        depth,
                    });
                    continue;
                }
                let mut j = i + 1;
                if b.get(j) != Some(&b'$') {
                    if !matches!(b.get(j), Some(ch) if ch.is_ascii_alphabetic() || *ch == b'_') {
                        return Err("unsupported dollar token".into());
                    }
                    j += 1;
                    while matches!(b.get(j), Some(ch) if ch.is_ascii_alphanumeric() || *ch == b'_')
                    {
                        j += 1;
                    }
                    if b.get(j) != Some(&b'$') {
                        return Err("unsupported dollar token".into());
                    }
                }
                let delim = b
                    .get(i..=j)
                    .ok_or_else(|| "invalid dollar quote".to_string())?;
                let body_start = j + 1;
                let mut found: Option<usize> = None;
                let mut k = body_start;
                while k.checked_add(delim.len()).is_some_and(|end| end <= b.len()) {
                    if b.get(k..k + delim.len()) == Some(delim) {
                        found = Some(k);
                        break;
                    }
                    k += 1;
                }
                let Some(end_pos) = found else {
                    return Err("unterminated dollar quote".into());
                };
                i = end_pos + delim.len();
                tokens.push(SqlToken {
                    kind: SqlTokenKind::String,
                    upper: String::new(),
                    text: String::new(),
                    depth,
                });
            }
            b'(' => {
                tokens.push(SqlToken {
                    kind: SqlTokenKind::Punct,
                    upper: String::new(),
                    text: "(".into(),
                    depth,
                });
                depth = depth
                    .checked_add(1)
                    .ok_or_else(|| "sql nesting too deep".to_string())?;
                if depth > 64 {
                    return Err("sql nesting too deep".into());
                }
                i += 1;
            }
            b')' => {
                if depth == 0 {
                    return Err("unbalanced sql parentheses".into());
                }
                depth -= 1;
                tokens.push(SqlToken {
                    kind: SqlTokenKind::Punct,
                    upper: String::new(),
                    text: ")".into(),
                    depth,
                });
                i += 1;
            }
            b';' => return Err("sql semicolon must be trailing".into()),
            b'-' => {
                if b.get(i + 1) == Some(&b'-') {
                    return Err("sql comments not allowed".into());
                }
                tokens.push(SqlToken {
                    kind: SqlTokenKind::Punct,
                    upper: String::new(),
                    text: "-".into(),
                    depth,
                });
                i += 1;
            }
            b'/' => {
                if b.get(i + 1) == Some(&b'*') {
                    return Err("sql comments not allowed".into());
                }
                tokens.push(SqlToken {
                    kind: SqlTokenKind::Punct,
                    upper: String::new(),
                    text: "/".into(),
                    depth,
                });
                i += 1;
            }
            b'#' => return Err("sql comments not allowed".into()),
            b'\\' => return Err("backslash not allowed in sql".into()),
            c if c.is_ascii_alphabetic() || c == b'_' => {
                let start = i;
                i += 1;
                while matches!(b.get(i), Some(ch) if ch.is_ascii_alphanumeric() || *ch == b'_') {
                    i += 1;
                }
                let word = std::str::from_utf8(&b[start..i])
                    .map_err(|_| "invalid sql word".to_string())?;
                tokens.push(SqlToken {
                    kind: SqlTokenKind::Word,
                    upper: word.to_ascii_uppercase(),
                    text: word.to_string(),
                    depth,
                });
            }
            c if c.is_ascii_digit() => {
                let start = i;
                i += 1;
                while matches!(b.get(i), Some(ch) if ch.is_ascii_digit()) {
                    i += 1;
                }
                let num = std::str::from_utf8(&b[start..i])
                    .map_err(|_| "invalid sql number".to_string())?;
                tokens.push(SqlToken {
                    kind: SqlTokenKind::Number,
                    upper: String::new(),
                    text: num.to_string(),
                    depth,
                });
            }
            c if b"(),.*+-/%=<>!|&^~:?@".contains(&c) => {
                tokens.push(SqlToken {
                    kind: SqlTokenKind::Punct,
                    upper: String::new(),
                    text: (c as char).to_string(),
                    depth,
                });
                i += 1;
            }
            _ => return Err("unsupported sql character".into()),
        }
    }
    if depth != 0 {
        return Err("unbalanced sql parentheses".into());
    }
    Ok(tokens)
}

fn check_sql_guard(name: &str, raw: &str, read_only: bool, max_rows: u32) -> Option<String> {
    if raw.is_empty() || raw.len() > 8192 {
        return Some(format!("arg {name}: invalid sql length"));
    }
    if raw.chars().any(|c| {
        c == '\0' || c.is_control() || is_hidden_unicode(c) || (c.is_whitespace() && !c.is_ascii())
    }) {
        return Some(format!("arg {name}: unsafe sql characters"));
    }
    if raw.contains("--") || raw.contains("/*") || raw.contains("*/") || raw.contains('#') {
        return Some(format!("arg {name}: sql comments not allowed"));
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Some(format!("arg {name}: invalid sql length"));
    }
    let core = match trimmed.strip_suffix(';') {
        Some(rest) => rest.trim_end(),
        None => trimmed,
    };
    if core.contains(';') {
        return Some(format!("arg {name}: multiple sql statements not allowed"));
    }
    let tokens = match lex_sql(core) {
        Ok(t) => t,
        Err(reason) => return Some(format!("arg {name}: {reason}")),
    };
    let Some(first) = tokens.first() else {
        return Some(format!("arg {name}: empty sql"));
    };
    if first.kind != SqlTokenKind::Word {
        return Some(format!("arg {name}: sql verb not permitted"));
    }
    let verb = first.upper.as_str();
    let allowed = if read_only {
        matches!(verb, "SELECT")
    } else {
        matches!(verb, "SELECT" | "INSERT" | "UPDATE" | "DELETE")
    };
    if !allowed {
        return Some(format!("arg {name}: sql verb not permitted"));
    }
    if verb == "INSERT"
        && tokens
            .iter()
            .any(|t| t.kind == SqlTokenKind::Word && t.upper == "SELECT")
    {
        return Some(format!("arg {name}: INSERT ... SELECT not permitted"));
    }
    if max_rows > 0 && !read_only && verb != "SELECT" {
        return Some(format!(
            "arg {name}: row cap cannot be enforced for DML; use SELECT with LIMIT or disable max_rows"
        ));
    }
    let is_select = verb == "SELECT";
    let mut into_count = 0usize;
    for (idx, tok) in tokens.iter().enumerate() {
        if tok.kind == SqlTokenKind::Word {
            if tok.upper == "INTO" {
                into_count += 1;
                if !(verb == "INSERT" && idx == 1) {
                    return Some(format!("arg {name}: INTO not permitted"));
                }
                continue;
            }
            if tok.upper == "U"
                && tokens
                    .get(idx + 1)
                    .is_some_and(|n| n.kind == SqlTokenKind::Punct && n.text == "&")
            {
                return Some(format!(
                    "arg {name}: unicode-escape sql identifiers not permitted"
                ));
            }
            if is_forbidden_sql_keyword(&tok.upper) {
                return Some(format!("arg {name}: forbidden sql keyword {}", tok.upper));
            }
        }
        if matches!(tok.kind, SqlTokenKind::Word | SqlTokenKind::QuotedIdent)
            && is_forbidden_sql_function(&tok.upper)
        {
            return Some(format!(
                "arg {name}: side-effecting sql function not permitted"
            ));
        }
        if matches!(tok.kind, SqlTokenKind::Word | SqlTokenKind::QuotedIdent)
            && tokens
                .get(idx + 1)
                .is_some_and(|n| n.kind == SqlTokenKind::Punct && n.text == "(")
        {
            let is_insert_target = verb == "INSERT" && is_insert_target_token(&tokens, idx);
            if !is_insert_target {
                let qualified = idx >= 1
                    && tokens[idx - 1].kind == SqlTokenKind::Punct
                    && tokens[idx - 1].text == ".";
                if qualified {
                    let three_part = idx >= 3
                        && tokens[idx - 3].kind == SqlTokenKind::Punct
                        && tokens[idx - 3].text == ".";
                    let schema_ok = !three_part
                        && idx >= 2
                        && tokens[idx - 2].kind == SqlTokenKind::Word
                        && tokens[idx - 2].upper == "PG_CATALOG";
                    if !schema_ok
                        || tok.kind != SqlTokenKind::Word
                        || !is_allowed_sql_pure_function(&tok.upper)
                    {
                        return Some(format!(
                            "arg {name}: side-effecting or unlisted sql function not permitted"
                        ));
                    }
                } else if tok.kind == SqlTokenKind::Word
                    && is_sql_syntax_keyword_before_paren(&tok.upper)
                {
                    // Clause/operator keyword, not a function call.
                } else if tok.kind != SqlTokenKind::Word
                    || !is_allowed_sql_pure_function(&tok.upper)
                {
                    return Some(format!(
                        "arg {name}: side-effecting or unlisted sql function not permitted"
                    ));
                }
            }
        }
    }
    if verb == "INSERT" && into_count > 1 {
        return Some(format!("arg {name}: multiple INTO clauses not permitted"));
    }
    if is_select && into_count > 0 {
        return Some(format!("arg {name}: INTO not permitted"));
    }

    // Every SELECT scope, at any parenthesis depth, must have a valid final
    // LIMIT clause (and optional trailing OFFSET). Nested SELECTs are not
    // allowed to hide unbounded scans behind an outer LIMIT.
    let select_starts: Vec<(usize, usize)> = tokens
        .iter()
        .enumerate()
        .filter(|(_, t)| t.kind == SqlTokenKind::Word && t.upper == "SELECT")
        .map(|(idx, t)| (idx, t.depth))
        .collect();
    let mut marked_clause_keywords = vec![false; tokens.len()];
    for (select_idx, depth) in select_starts {
        let scope_end = tokens
            .iter()
            .enumerate()
            .skip(select_idx + 1)
            .find(|(_, t)| t.depth < depth)
            .map(|(i, _)| i)
            .unwrap_or(tokens.len());
        let limits: Vec<usize> = (select_idx..scope_end)
            .filter(|&i| {
                tokens[i].kind == SqlTokenKind::Word
                    && tokens[i].upper == "LIMIT"
                    && tokens[i].depth == depth
            })
            .collect();
        let offsets: Vec<usize> = (select_idx..scope_end)
            .filter(|&i| {
                tokens[i].kind == SqlTokenKind::Word
                    && tokens[i].upper == "OFFSET"
                    && tokens[i].depth == depth
            })
            .collect();
        if limits.len() > 1 {
            return Some(format!("arg {name}: multiple LIMIT clauses"));
        }
        match limits.first().copied() {
            None => {
                if max_rows > 0 {
                    return Some(format!("arg {name}: LIMIT required when max_rows set"));
                }
                if !offsets.is_empty() {
                    return Some(format!("arg {name}: OFFSET requires LIMIT"));
                }
            }
            Some(pos) => {
                let rows_idx = pos + 1;
                if rows_idx >= scope_end {
                    return Some(format!("arg {name}: malformed LIMIT"));
                }
                let rows_tok = &tokens[rows_idx];
                if rows_tok.kind != SqlTokenKind::Number
                    || rows_tok.text.is_empty()
                    || !rows_tok.text.bytes().all(|b| b.is_ascii_digit())
                {
                    return Some(format!("arg {name}: malformed LIMIT value"));
                }
                if rows_tok.text.len() > 1 && rows_tok.text.starts_with('0') {
                    return Some(format!("arg {name}: non-canonical LIMIT value"));
                }
                let Ok(rows) = rows_tok.text.parse::<u32>() else {
                    return Some(format!("arg {name}: malformed LIMIT value"));
                };
                if rows == 0 {
                    return Some(format!("arg {name}: LIMIT must be positive"));
                }
                if max_rows > 0 && rows > max_rows {
                    return Some(format!("arg {name}: LIMIT exceeds max_rows"));
                }
                let mut next = pos + 2;
                let mut consumed_offset: Option<usize> = None;
                if next < scope_end
                    && tokens[next].kind == SqlTokenKind::Word
                    && tokens[next].upper == "OFFSET"
                    && tokens[next].depth == depth
                {
                    let off_idx = next + 1;
                    if off_idx >= scope_end {
                        return Some(format!("arg {name}: malformed LIMIT OFFSET"));
                    }
                    let off_tok = &tokens[off_idx];
                    if off_tok.kind != SqlTokenKind::Number
                        || off_tok.text.is_empty()
                        || !off_tok.text.bytes().all(|b| b.is_ascii_digit())
                    {
                        return Some(format!("arg {name}: malformed LIMIT OFFSET"));
                    }
                    if off_tok.text.len() > 1 && off_tok.text.starts_with('0') {
                        return Some(format!("arg {name}: non-canonical OFFSET value"));
                    }
                    let Ok(offset) = off_tok.text.parse::<u32>() else {
                        return Some(format!("arg {name}: malformed LIMIT OFFSET"));
                    };
                    if max_rows > 0 && offset > max_rows {
                        return Some(format!("arg {name}: OFFSET exceeds max_rows"));
                    }
                    consumed_offset = Some(next);
                    next = off_idx + 1;
                }
                if next != scope_end {
                    return Some(format!("arg {name}: LIMIT must be final clause"));
                }
                if offsets.iter().any(|&o| Some(o) != consumed_offset) {
                    return Some(format!("arg {name}: OFFSET must immediately follow LIMIT"));
                }
                marked_clause_keywords[pos] = true;
                if let Some(o) = consumed_offset {
                    marked_clause_keywords[o] = true;
                }
            }
        }
    }
    for (idx, tok) in tokens.iter().enumerate() {
        if tok.kind == SqlTokenKind::Word
            && (tok.upper == "LIMIT" || tok.upper == "OFFSET")
            && !marked_clause_keywords[idx]
        {
            return Some(format!(
                "arg {name}: LIMIT/OFFSET must be the final clause of a SELECT scope"
            ));
        }
    }
    None
}

fn check_bounded_int(name: &str, val: &CanonicalValue, min: i64, max: i64) -> Option<String> {
    if min > max {
        return Some(format!("arg {name}: invalid integer bounds"));
    }
    let CanonicalValue::Number(n) = val else {
        return Some(format!("arg {name}: must be integer"));
    };
    let s = n.as_str();
    if s.contains('.') || s.contains('e') || s.contains('E') {
        return Some(format!("arg {name}: must be integer"));
    }
    match s.parse::<i64>() {
        Ok(v) if (min..=max).contains(&v) => None,
        Ok(_) => Some(format!("arg {name}: integer out of range")),
        Err(_) => Some(format!("arg {name}: malformed integer")),
    }
}

fn check_enum_set(name: &str, val: &CanonicalValue, values: &[String]) -> Option<String> {
    let CanonicalValue::String(s) = val else {
        return Some(format!("arg {name}: must be enum string"));
    };
    if values.iter().any(|v| v == s) {
        None
    } else {
        Some(format!("arg {name}: value not in enum set"))
    }
}

/// Iterative bounded string/key collector. Returns `None` when the value
/// exceeds the walker depth or node-count limits so direct library callers
/// bypassing the canonicalizer cannot cause unbounded recursion.
fn collect_strings(v: &CanonicalValue, out: &mut Vec<String>) -> Option<()> {
    let mut stack: Vec<(&CanonicalValue, usize)> = vec![(v, 0)];
    let mut visited = 0usize;
    while let Some((cur, depth)) = stack.pop() {
        if depth > MAX_VALUE_WALK_DEPTH {
            return None;
        }
        visited = visited.checked_add(1)?;
        if visited > MAX_VALUE_WALK_NODES {
            return None;
        }
        match cur {
            CanonicalValue::String(s) => out.push(s.clone()),
            CanonicalValue::Array(a) if !a.is_empty() => {
                let next_depth = depth.checked_add(1)?;
                if next_depth > MAX_VALUE_WALK_DEPTH {
                    return None;
                }
                for x in a.iter().rev() {
                    if visited + stack.len() >= MAX_VALUE_WALK_NODES {
                        return None;
                    }
                    stack.push((x, next_depth));
                }
            }
            CanonicalValue::Object(m) if !m.is_empty() => {
                let next_depth = depth.checked_add(1)?;
                if next_depth > MAX_VALUE_WALK_DEPTH {
                    return None;
                }
                for (k, x) in m.iter().rev() {
                    out.push(k.clone());
                    if visited + stack.len() >= MAX_VALUE_WALK_NODES {
                        return None;
                    }
                    stack.push((x, next_depth));
                }
            }
            _ => {}
        }
    }
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::canonical::canonicalize_json_str;

    fn pol() -> Policy {
        Policy {
            allowed_tools: vec!["fs.read".into()],
            ..Default::default()
        }
    }

    #[test]
    fn denies_unknown_tool() {
        let p = Policy {
            allowed_tools: vec!["safe.read".into()],
            ..Default::default()
        };
        let req = RequestContext {
            tool: "evil.exec".into(),
            args: canonicalize_json_str("{}").unwrap(),
        };
        let d = PolicyEngine::evaluate(&p, &req).unwrap();
        assert_eq!(d.kind, DecisionKind::Deny);
    }

    #[test]
    fn denies_path_traversal() {
        let req = RequestContext {
            tool: "fs.read".into(),
            args: canonicalize_json_str(r#"{"path":"../etc/passwd"}"#).unwrap(),
        };
        let d = PolicyEngine::evaluate(&pol(), &req).unwrap();
        assert_eq!(d.kind, DecisionKind::Deny);
    }

    #[test]
    fn allows_safe_request() {
        let req = RequestContext {
            tool: "fs.read".into(),
            args: canonicalize_json_str(r#"{"path":"notes.txt"}"#).unwrap(),
        };
        let d = PolicyEngine::evaluate(&pol(), &req).unwrap();
        assert_eq!(d.kind, DecisionKind::Allow);
    }

    #[test]
    fn denies_bidi_tool_name() {
        let p = Policy {
            allowed_tools: vec!["safe\u{202E}tool".into()],
            ..Default::default()
        };
        let req = RequestContext {
            tool: "safe\u{202E}tool".into(),
            args: canonicalize_json_str("{}").unwrap(),
        };
        let d = PolicyEngine::evaluate(&p, &req).unwrap();
        assert_eq!(d.kind, DecisionKind::Deny);
    }

    #[test]
    fn denies_windows_traversal() {
        let req = RequestContext {
            tool: "fs.read".into(),
            args: canonicalize_json_str(r#"{"path":"..\\secret.txt"}"#).unwrap(),
        };
        let d = PolicyEngine::evaluate(&pol(), &req).unwrap();
        assert_eq!(d.kind, DecisionKind::Deny);
    }

    #[test]
    fn denies_absolute_unix_path() {
        let req = RequestContext {
            tool: "fs.read".into(),
            args: canonicalize_json_str(r#"{"path":"/etc/passwd"}"#).unwrap(),
        };
        let d = PolicyEngine::evaluate(&pol(), &req).unwrap();
        assert_eq!(d.kind, DecisionKind::Deny);
    }

    #[test]
    fn denies_absolute_windows_path() {
        let req = RequestContext {
            tool: "fs.read".into(),
            args: canonicalize_json_str(r#"{"path":"C:/Windows/system.ini"}"#).unwrap(),
        };
        let d = PolicyEngine::evaluate(&pol(), &req).unwrap();
        assert_eq!(d.kind, DecisionKind::Deny);
    }

    #[test]
    fn denies_unc_path() {
        let req = RequestContext {
            tool: "fs.read".into(),
            args: canonicalize_json_str(r#"{"path":"\\\\server\\share\\file"}"#).unwrap(),
        };
        let d = PolicyEngine::evaluate(&pol(), &req).unwrap();
        assert_eq!(d.kind, DecisionKind::Deny);
    }

    #[test]
    fn denies_bare_dotdot() {
        let req = RequestContext {
            tool: "fs.read".into(),
            args: canonicalize_json_str(r#"{"path":".."}"#).unwrap(),
        };
        let d = PolicyEngine::evaluate(&pol(), &req).unwrap();
        assert_eq!(d.kind, DecisionKind::Deny);
    }

    #[test]
    fn denies_split_traversal_segments() {
        let req = RequestContext {
            tool: "fs.read".into(),
            args: canonicalize_json_str(r#"{"a":"..","b":"/etc/passwd"}"#).unwrap(),
        };
        let d = PolicyEngine::evaluate(&pol(), &req).unwrap();
        assert_eq!(d.kind, DecisionKind::Deny);
    }

    #[test]
    fn denies_fullwidth_dot_confusable() {
        let req = RequestContext {
            tool: "fs.read".into(),
            args: canonicalize_json_str("{\"path\":\"\u{FF0E}\u{FF0E}/etc/passwd\"}").unwrap(),
        };
        let d = PolicyEngine::evaluate(&pol(), &req).unwrap();
        assert_eq!(d.kind, DecisionKind::Deny);
    }

    #[test]
    fn denies_fullwidth_slash_confusable() {
        let req = RequestContext {
            tool: "fs.read".into(),
            args: canonicalize_json_str("{\"path\":\"..\u{FF0F}secret\"}").unwrap(),
        };
        let d = PolicyEngine::evaluate(&pol(), &req).unwrap();
        assert_eq!(d.kind, DecisionKind::Deny);
    }

    #[test]
    fn denies_percent_encoded_traversal() {
        let req = RequestContext {
            tool: "fs.read".into(),
            args: canonicalize_json_str(r#"{"path":"%2e%2e%2fetc/passwd"}"#).unwrap(),
        };
        let d = PolicyEngine::evaluate(&pol(), &req).unwrap();
        assert_eq!(d.kind, DecisionKind::Deny);
    }

    #[test]
    fn denies_percent_encoded_dotdot() {
        let req = RequestContext {
            tool: "fs.read".into(),
            args: canonicalize_json_str(r#"{"path":"..%2fsecret"}"#).unwrap(),
        };
        let d = PolicyEngine::evaluate(&pol(), &req).unwrap();
        assert_eq!(d.kind, DecisionKind::Deny);
    }

    // ---- M1a-F004 typed-schema regression tests (AUDIT-018 scope) ----

    fn typed_path_policy() -> Policy {
        let mut schemas = BTreeMap::new();
        let mut args = BTreeMap::new();
        args.insert(
            "path".into(),
            ArgSchema::PathWithinRoot {
                root: "workspace".into(),
            },
        );
        schemas.insert("fs.read".into(), args);
        let mut roots = BTreeMap::new();
        roots.insert("workspace".into(), "/srv/workspace".into());
        Policy {
            allowed_tools: vec!["fs.read".into()],
            tool_arg_schemas: schemas,
            roots,
            ..Default::default()
        }
    }

    fn decision_for(policy: &Policy, tool: &str, json: &str) -> DecisionKind {
        let req = RequestContext {
            tool: tool.into(),
            args: canonicalize_json_str(json).unwrap_or(CanonicalValue::Null),
        };
        PolicyEngine::evaluate(policy, &req).unwrap().kind
    }

    fn typed_string_decision(policy: &Policy, tool: &str, arg: &str, value: &str) -> DecisionKind {
        let req = RequestContext {
            tool: tool.into(),
            args: CanonicalValue::Object(BTreeMap::from([(
                arg.into(),
                CanonicalValue::String(value.into()),
            )])),
        };
        PolicyEngine::evaluate(policy, &req).unwrap().kind
    }

    #[test]
    fn typed_path_allows_normalized_child() {
        assert_eq!(
            decision_for(
                &typed_path_policy(),
                "fs.read",
                r#"{"path":"notes/todo.txt"}"#
            ),
            DecisionKind::Allow
        );
    }

    #[test]
    fn typed_path_denies_escape_and_reserved_and_ads() {
        let p = typed_path_policy();
        for path in [
            "../secrets.txt",
            "CON.txt",
            "CON .txt",
            "LPT\u{00B9}.txt",
            "notes.txt:stream",
            "notes.txt ",
            "C:/Windows/system.ini",
            "%2e%2e/secret",
            "\u{FF0E}\u{FF0E}/secret",
            "\u{3002}\u{3002}/secret",
        ] {
            let json = format!("{{\"path\":\"{path}\"}}");
            assert_eq!(
                decision_for(&p, "fs.read", &json),
                DecisionKind::Deny,
                "path must be denied: {path:?}"
            );
        }
    }

    #[test]
    fn typed_path_denies_unknown_arg_and_missing_arg() {
        let p = typed_path_policy();
        assert_eq!(
            decision_for(&p, "fs.read", r#"{"path":"ok.txt","mode":"rw"}"#),
            DecisionKind::Deny
        );
        assert_eq!(decision_for(&p, "fs.read", "{}"), DecisionKind::Deny);
    }

    #[test]
    fn trusted_root_validation_is_portable() {
        assert!(is_valid_trusted_root("/srv/workspace"));
        assert!(is_valid_trusted_root("C:\\data\\workspace"));
        assert!(is_valid_trusted_root("C:/data/workspace"));
        for bad in [
            "",
            "//srv/workspace",
            "relative/path",
            "/srv/../workspace",
            "/srv/workspace\u{0000}",
            "/srv/workspace\u{202E}",
            "\\\\server\\share",
        ] {
            assert!(!is_valid_trusted_root(bad), "root must be invalid: {bad:?}");
        }
    }

    #[test]
    fn normalize_lexical_handles_dotdot_without_panicking() {
        let out = normalize_lexical(Path::new("/srv/workspace/notes/../todo.txt"));
        assert_eq!(out, PathBuf::from("/srv/workspace/todo.txt"));
    }

    #[test]
    fn opaque_string_allows_percent_and_backslash_but_rejects_hidden_unicode() {
        let mut schemas = BTreeMap::new();
        let mut args = BTreeMap::new();
        args.insert("q".into(), ArgSchema::OpaqueString);
        schemas.insert("search".into(), args);
        let p = Policy {
            allowed_tools: vec!["search".into()],
            tool_arg_schemas: schemas,
            ..Default::default()
        };
        assert_eq!(
            decision_for(&p, "search", r#"{"q":"100%20and\\path"}"#),
            DecisionKind::Allow
        );
        let req = RequestContext {
            tool: "search".into(),
            args: CanonicalValue::Object(BTreeMap::from([(
                "q".into(),
                CanonicalValue::String("a\u{E0001}b".into()),
            )])),
        };
        assert_eq!(
            PolicyEngine::evaluate(&p, &req).unwrap().kind,
            DecisionKind::Deny
        );
        assert!(scan_hidden_unicode("a\u{E0001}\u{202E}b").is_some());
    }

    #[test]
    fn url_allowlist_blocks_ssrf_variants() {
        let mut schemas = BTreeMap::new();
        let mut args = BTreeMap::new();
        args.insert(
            "url".into(),
            ArgSchema::UrlAllowlist {
                allowed_hosts: vec!["api.example.com".into()],
                allow_http_localhost: false,
            },
        );
        schemas.insert("http.get".into(), args);
        let p = Policy {
            allowed_tools: vec!["http.get".into()],
            tool_arg_schemas: schemas,
            ..Default::default()
        };
        assert_eq!(
            decision_for(
                &p,
                "http.get",
                r#"{"url":"https://api.example.com/v1/items"}"#
            ),
            DecisionKind::Allow
        );
        for url in [
            "https://evil.example/v1",
            "https://user@api.example.com/v1",
            "https://127.0.0.1/v1",
            "https://[::1]/v1",
            "http://api.example.com/v1",
            "https://api.example.com/../secret",
            "https://api\u{FF0E}example.com/v1",
        ] {
            let json = format!("{{\"url\":\"{url}\"}}");
            assert_eq!(
                decision_for(&p, "http.get", &json),
                DecisionKind::Deny,
                "url must be denied: {url:?}"
            );
        }
    }

    #[test]
    fn sql_guard_blocks_multi_statement_and_writes() {
        let mut schemas = BTreeMap::new();
        let mut args = BTreeMap::new();
        args.insert(
            "sql".into(),
            ArgSchema::SqlGuard {
                read_only: true,
                max_rows: 100,
            },
        );
        schemas.insert("db.query".into(), args);
        let p = Policy {
            allowed_tools: vec!["db.query".into()],
            tool_arg_schemas: schemas,
            ..Default::default()
        };
        assert_eq!(
            decision_for(&p, "db.query", r#"{"sql":"SELECT id FROM t LIMIT 10"}"#),
            DecisionKind::Allow
        );
        for sql in [
            "SELECT id FROM t; DROP TABLE t",
            "INSERT INTO t VALUES (1) LIMIT 1",
            "SELECT id FROM t -- comment\nLIMIT 10",
            "SELECT id FROM t LIMIT 101",
            "SELECT id FROM t",
        ] {
            let json = format!("{{\"sql\":\"{sql}\"}}");
            assert_eq!(
                decision_for(&p, "db.query", &json),
                DecisionKind::Deny,
                "sql must be denied: {sql:?}"
            );
        }
    }

    #[test]
    fn bounded_int_and_enum_set_are_checked() {
        let mut schemas = BTreeMap::new();
        let mut args = BTreeMap::new();
        args.insert("n".into(), ArgSchema::BoundedInt { min: 0, max: 10 });
        args.insert(
            "mode".into(),
            ArgSchema::EnumSet {
                values: vec!["read".into(), "write".into()],
            },
        );
        schemas.insert("bounded".into(), args);
        let p = Policy {
            allowed_tools: vec!["bounded".into()],
            tool_arg_schemas: schemas,
            ..Default::default()
        };
        assert_eq!(
            decision_for(&p, "bounded", r#"{"n":5,"mode":"read"}"#),
            DecisionKind::Allow
        );
        assert_eq!(
            decision_for(&p, "bounded", r#"{"n":11,"mode":"read"}"#),
            DecisionKind::Deny
        );
        assert_eq!(
            decision_for(&p, "bounded", r#"{"n":5,"mode":"admin"}"#),
            DecisionKind::Deny
        );
        assert_eq!(
            decision_for(&p, "bounded", r#"{"n":"5","mode":"read"}"#),
            DecisionKind::Deny
        );
    }

    #[test]
    fn any_schema_applies_path_heuristic_to_nested_strings() {
        let mut schemas = BTreeMap::new();
        let mut args = BTreeMap::new();
        args.insert("payload".into(), ArgSchema::Any);
        schemas.insert("sink".into(), args);
        let p = Policy {
            allowed_tools: vec!["sink".into()],
            tool_arg_schemas: schemas,
            ..Default::default()
        };
        assert_eq!(
            decision_for(&p, "sink", r#"{"payload":{"meta":"ok"}}"#),
            DecisionKind::Allow
        );
        for json in [
            r#"{"payload":{"nested":"../secret"}}"#,
            r#"{"payload":["safe","a/../../secret"]}"#,
            r#"{"payload":{"../../key":"value"}}"#,
        ] {
            assert_eq!(
                decision_for(&p, "sink", json),
                DecisionKind::Deny,
                "nested traversal must be denied: {json}"
            );
        }
    }

    // ---- AUDIT-020 regression tests (F-020-01..03, F-020-06, F-020-09, F-020-10) ----

    fn sql_policy(read_only: bool, max_rows: u32) -> Policy {
        let mut schemas = BTreeMap::new();
        let mut args = BTreeMap::new();
        args.insert(
            "sql".into(),
            ArgSchema::SqlGuard {
                read_only,
                max_rows,
            },
        );
        schemas.insert("db.query".into(), args);
        Policy {
            allowed_tools: vec!["db.query".into()],
            tool_arg_schemas: schemas,
            ..Default::default()
        }
    }

    #[test]
    fn sql_guard_blocks_select_into_locking_and_side_effect_functions() {
        let p = sql_policy(true, 100);
        for sql in [
            "SELECT * INTO new_table FROM t LIMIT 10",
            "SELECT 'x' INTO OUTFILE '/tmp/p' LIMIT 1",
            "SELECT * FROM t INTO DUMPFILE '/tmp/p' LIMIT 1",
            "SELECT pg_read_file('/etc/passwd') LIMIT 1",
            "SELECT pg_catalog.pg_read_file('/etc/passwd') LIMIT 1",
            "SELECT \"pg_read_file\"('/etc/passwd') LIMIT 1",
            "SELECT pg_write_file('/tmp/x', 'a') LIMIT 1",
            "SELECT pg_execute_server_program('id') LIMIT 1",
            "SELECT lo_import('/etc/passwd') LIMIT 1",
            "SELECT lo_export(1, '/tmp/x') LIMIT 1",
            "SELECT dblink('x', 'y') LIMIT 1",
            "SELECT set_config('a', 'b', true) LIMIT 1",
            "SELECT load_extension('evil') LIMIT 1",
            "SELECT load_file('/etc/passwd') LIMIT 1",
            "SELECT nextval('seq') LIMIT 1",
            "SELECT setval('seq', 1) LIMIT 1",
            "SELECT sleep(1) LIMIT 1",
            "SELECT benchmark(1, 1) LIMIT 1",
            "SELECT xp_cmdshell('id') LIMIT 1",
            "SELECT * FROM t FOR UPDATE LIMIT 1",
            "SELECT * FROM t FOR SHARE LIMIT 1",
            "SELECT * FROM t LOCK IN SHARE MODE LIMIT 1",
            "SELECT * FROM t; SELECT 1 LIMIT 1",
            "SELECT 1 LIMIT 1; SELECT 2 LIMIT 1",
            "WITH x AS (DELETE FROM t RETURNING *) SELECT * FROM x LIMIT 1",
            "PRAGMA table_info(t) LIMIT 1",
            "ATTACH DATABASE 'x' AS y LIMIT 1",
            "DETACH DATABASE y LIMIT 1",
            "COPY t TO PROGRAM 'id'",
            "SELECT 1 LIMIT 1 -- trailing comment",
            "SELECT 1 LIMIT 1 /* trailing comment */",
        ] {
            assert_eq!(
                typed_string_decision(&p, "db.query", "sql", sql),
                DecisionKind::Deny,
                "sql must be denied in read-only mode: {sql:?}"
            );
        }
        for sql in [
            "SELECT id FROM t LIMIT 10",
            "SELECT id FROM t LIMIT 100;",
            "SELECT id FROM t LIMIT 10 OFFSET 5",
            "SELECT 'ok' FROM t LIMIT 1",
            "SELECT $$LIMIT 1$$ FROM t LIMIT 1",
            "SELECT \"LIMIT\" FROM t LIMIT 1",
            "SELECT id FROM t WHERE EXISTS (SELECT 1 LIMIT 1) LIMIT 10",
        ] {
            assert_eq!(
                typed_string_decision(&p, "db.query", "sql", sql),
                DecisionKind::Allow,
                "legitimate read sql must be allowed: {sql:?}"
            );
        }
    }

    #[test]
    fn sql_guard_limit_ignores_string_literals_and_rejects_compound_or_malformed_limits() {
        let p = sql_policy(true, 100);
        for sql in [
            "SELECT ' LIMIT 1 ' FROM big",
            "SELECT * FROM big WHERE note = ' LIMIT 1 '",
            "SELECT $$ LIMIT 1 $$ FROM big",
            "SELECT * FROM big LIMIT 100 UNION SELECT * FROM big2 LIMIT 5",
            "SELECT * FROM big LIMIT 101",
            "SELECT * FROM big LIMIT 0",
            "SELECT * FROM big LIMIT 01",
            "SELECT * FROM big LIMIT 0x10",
            "SELECT * FROM big LIMIT 1 + 1",
            "SELECT * FROM big LIMIT 1, 5",
            "SELECT * FROM big LIMIT 1 OFFSET -1",
            "SELECT * FROM big LIMIT 1 OFFSET 1x",
            "SELECT * FROM big LIMIT 100 WHERE id = 1",
            "SELECT * FROM big LIMIT 100 LIMIT 1",
            "SELECT * FROM big",
            "SELECT * FROM big; ;",
            "SELECT * FROM big LIMIT 100; DROP TABLE big",
            "SELECT * FROM big WHERE EXISTS (SELECT 1 LIMIT 1)",
        ] {
            assert_eq!(
                typed_string_decision(&p, "db.query", "sql", sql),
                DecisionKind::Deny,
                "sql must be denied: {sql:?}"
            );
        }
        for sql in [
            "SELECT id FROM t LIMIT 10",
            "SELECT id FROM t LIMIT 100",
            "SELECT id FROM t ORDER BY id DESC LIMIT 50 OFFSET 0",
            "SELECT id FROM t WHERE EXISTS (SELECT 1 LIMIT 1) LIMIT 10",
            "SELECT ' LIMIT 1 ' FROM big LIMIT 10",
            "SELECT * FROM big WHERE note = ' LIMIT 999 ' LIMIT 5",
        ] {
            assert_eq!(
                typed_string_decision(&p, "db.query", "sql", sql),
                DecisionKind::Allow,
                "bounded read sql must be allowed: {sql:?}"
            );
        }
    }

    #[test]
    fn sql_guard_enforces_max_rows_on_select_when_not_read_only() {
        let p = sql_policy(false, 100);
        for sql in [
            "SELECT * FROM big",
            "SELECT * FROM big LIMIT 101",
            "SELECT ' LIMIT 1 ' FROM big",
            "SELECT id FROM big LIMIT 100 WHERE id = 1",
            "UPDATE t SET x = 1 WHERE id = 1",
            "DELETE FROM t WHERE id = 1",
            "INSERT INTO t VALUES (1)",
            "INSERT INTO t SELECT * FROM big",
            "UPDATE t SET x = (SELECT count(*) FROM big)",
            "UPDATE t SET x = 1 RETURNING *",
            "DELETE FROM t RETURNING *",
            "INSERT INTO t VALUES (1) RETURNING *",
        ] {
            assert_eq!(
                typed_string_decision(&p, "db.query", "sql", sql),
                DecisionKind::Deny,
                "statement must honor max_rows or reject unbounded DML/RETURNING: {sql:?}"
            );
        }
        for sql in [
            "SELECT * FROM big LIMIT 100",
            "SELECT * FROM big LIMIT 100;",
            "SELECT id FROM t ORDER BY id DESC LIMIT 50 OFFSET 5",
        ] {
            assert_eq!(
                typed_string_decision(&p, "db.query", "sql", sql),
                DecisionKind::Allow,
                "bounded SELECT must be allowed: {sql:?}"
            );
        }
    }

    #[test]
    fn sql_guard_without_row_cap_allows_dml_but_rejects_returning_and_insert_select() {
        let p = sql_policy(false, 0);
        for sql in [
            "UPDATE t SET x = 1 WHERE id = 1",
            "DELETE FROM t WHERE id = 1",
            "INSERT INTO t VALUES (1)",
            "INSERT INTO t (a, b) VALUES (1, 2)",
            "INSERT INTO public.t (a) VALUES (1)",
            "SELECT * FROM big",
            "SELECT LOWER(name) FROM t",
        ] {
            assert_eq!(
                typed_string_decision(&p, "db.query", "sql", sql),
                DecisionKind::Allow,
                "statement must be allowed when row cap is disabled: {sql:?}"
            );
        }
        for sql in [
            "UPDATE t SET x = 1 RETURNING *",
            "DELETE FROM t RETURNING *",
            "INSERT INTO t VALUES (1) RETURNING *",
            "INSERT INTO t SELECT * FROM big",
            "SELECT pg_read_file('/etc/passwd')",
            r#"SELECT U&"pg_read\005ffile"('/etc/passwd')"#,
        ] {
            assert_eq!(
                typed_string_decision(&p, "db.query", "sql", sql),
                DecisionKind::Deny,
                "unsafe statement must be denied even without row cap: {sql:?}"
            );
        }
    }

    #[test]
    fn sql_guard_enforces_nested_scope_limits_and_offset_bounds() {
        let p = sql_policy(true, 100);
        for sql in [
            "SELECT * FROM (SELECT * FROM big LIMIT 101) s LIMIT 10",
            "SELECT * FROM big WHERE id IN (SELECT id FROM big LIMIT 1000000) LIMIT 10",
            "SELECT * FROM big WHERE EXISTS (SELECT 1 FROM big) LIMIT 10",
            "SELECT * FROM big WHERE id IN (SELECT id FROM big) LIMIT 10",
            "SELECT * FROM big OFFSET 4294967295 LIMIT 10",
            "SELECT * FROM big OFFSET 999999999999999999999999 LIMIT 10",
            "SELECT * FROM big LIMIT 10 OFFSET 4294967296",
            "SELECT * FROM big LIMIT 10 OFFSET 101",
            "SELECT * FROM big LIMIT 10 OFFSET 01",
            "SELECT * FROM big LIMIT 10 OFFSET 5 LIMIT 10",
            "SELECT * FROM big LIMIT 10 OFFSET",
            "SELECT * FROM big OFFSET 5",
            "SELECT * FROM big LIMIT 10 WHERE id = 1",
            "SELECT (SELECT 1 FROM big) AS x FROM t LIMIT 10",
        ] {
            assert_eq!(
                typed_string_decision(&p, "db.query", "sql", sql),
                DecisionKind::Deny,
                "nested/offset sql must be denied: {sql:?}"
            );
        }
        for sql in [
            "SELECT * FROM (SELECT * FROM big LIMIT 10) s LIMIT 10",
            "SELECT * FROM t WHERE id IN (SELECT id FROM u LIMIT 10) LIMIT 10",
            "SELECT * FROM t WHERE EXISTS (SELECT 1 LIMIT 1) LIMIT 10",
            "SELECT * FROM big LIMIT 10 OFFSET 100",
            "SELECT * FROM big LIMIT 10 OFFSET 0",
            "SELECT (SELECT MAX(id) FROM u LIMIT 1) AS m FROM t LIMIT 10",
        ] {
            assert_eq!(
                typed_string_decision(&p, "db.query", "sql", sql),
                DecisionKind::Allow,
                "bounded nested/offset sql must be allowed: {sql:?}"
            );
        }
    }

    #[test]
    fn sql_guard_rejects_unicode_escape_and_unlisted_functions_but_allows_pure_calls() {
        let p = sql_policy(true, 100);
        for sql in [
            "SELECT U&\"pg_read_file\"('/etc/passwd') LIMIT 1",
            "SELECT U&\"pg_read\\005ffile\"('/etc/passwd') LIMIT 1",
            "SELECT U&\"pg_read\\0072ead_file\"('/etc/passwd') LIMIT 1",
            "SELECT U&\"pg_re\\0061d_file\"('/etc/passwd') LIMIT 1",
            "SELECT U&\"pg_write\\005ffile\"('/tmp/x','a',false) LIMIT 1",
            "SELECT U&\"pg_\\0077rite_file\"('/tmp/x','a') LIMIT 1",
            "SELECT U&\"pg_execute_server_\\0070rogram\"('id') LIMIT 1",
            "SELECT U&\"lo_\\0069mport\"('/etc/passwd') LIMIT 1",
            "SELECT U&\"lo_\\0063reat\"(0) LIMIT 1",
            "SELECT U&\"set_c\\006fnfig\"('a','b',true) LIMIT 1",
            "SELECT U&\"dbl\\0069nk\"('x','y') LIMIT 1",
            "SELECT U&\"nextv\\0061l\"('seq') LIMIT 1",
            "SELECT U&\"slee\\0070\"(1) LIMIT 1",
            "SELECT U&\"pg_notif\\0079\"('c','x') LIMIT 1",
            "SELECT U&\"pg_!0072ead_file\" UESCAPE '!' ('/etc/passwd') LIMIT 1",
            "SELECT U&'pg_\\0072ead_file' LIMIT 1",
            "SELECT \"pg_read\\005ffile\"('/etc/passwd') LIMIT 1",
            "SELECT \"back\\slash\" FROM t LIMIT 1",
            "SELECT 1 AS U&\"x\" LIMIT 1",
            "SELECT pg_file_read('/etc/passwd',0,100) LIMIT 1",
            "SELECT pg_file_write('/tmp/x','a',false) LIMIT 1",
            "SELECT pg_file_unlink('/tmp/x') LIMIT 1",
            "SELECT pg_file_rename('/tmp/a','/tmp/b') LIMIT 1",
            "SELECT pg_logdir_ls() LIMIT 1",
            "SELECT pg_notify('chan','payload') LIMIT 1",
            "SELECT pg_switch_wal() LIMIT 1",
            "SELECT pg_create_restore_point('x') LIMIT 1",
            "SELECT pg_start_backup('x') LIMIT 1",
            "SELECT pg_stat_reset() LIMIT 1",
            "SELECT pg_advisory_unlock(1) LIMIT 1",
            "SELECT pg_export_snapshot() LIMIT 1",
            "SELECT lo_from_bytea(0, 'x') LIMIT 1",
            "SELECT setseed(0.5) LIMIT 1",
            "SELECT * FROM read_text('/etc/passwd') LIMIT 1",
            "SELECT * FROM read_csv_auto('/etc/passwd') LIMIT 1",
            "SELECT * FROM read_blob('/etc/passwd') LIMIT 1",
            "SELECT * FROM sys.fn_xe_file_target_read_file('x',NULL,NULL,NULL) LIMIT 1",
            "SELECT public.my_mutator() LIMIT 1",
            "SELECT \"public\".\"my_mutator\"() LIMIT 1",
            "SELECT my_mutator() LIMIT 1",
            "SELECT 1 + my_mutator() LIMIT 1",
            "SELECT ARRAY[pg_read_file('/etc/passwd')] LIMIT 1",
            "SELECT ARRAY[pg_execute_server_program('id')] LIMIT 1",
            "SELECT ARRAY[lo_import('/etc/passwd')] LIMIT 1",
            "SELECT ARRAY[my_mutator()] LIMIT 1",
            "SELECT ARRAY[U&\"pg_read_file\"('/etc/passwd')] LIMIT 1",
            "SELECT col[pg_read_file('/etc/passwd')] FROM t LIMIT 1",
            "SELECT ARRAY[(SELECT id FROM big)] LIMIT 1",
            "SELECT \"LOWER\"(x) FROM t LIMIT 1",
            "SELECT \"PG_CATALOG\".abs(1) LIMIT 1",
            "SELECT \"PG_CATALOG\".\"ABS\"(1) LIMIT 1",
            "SELECT evil.pg_catalog.abs(1) LIMIT 1",
        ] {
            assert_eq!(
                typed_string_decision(&p, "db.query", "sql", sql),
                DecisionKind::Deny,
                "unicode-escape/unlisted function sql must be denied: {sql:?}"
            );
        }
        for sql in [
            "SELECT COUNT(*) FROM t LIMIT 1",
            "SELECT LOWER(name), UPPER(name), COALESCE(note, '') FROM t LIMIT 10",
            "SELECT CAST(x AS INTEGER), ABS(y), ROUND(z, 2) FROM t LIMIT 10",
            "SELECT DATE_TRUNC('day', created_at) FROM t LIMIT 10",
            "SELECT * FROM t WHERE id IN (SELECT id FROM u LIMIT 5) LIMIT 10",
            "SELECT * FROM t WHERE EXISTS (SELECT 1 FROM u LIMIT 1) LIMIT 10",
            "SELECT pg_catalog.lower(name) FROM t LIMIT 5",
            "SELECT COUNT(*) FILTER (WHERE x > 0) OVER (PARTITION BY y) FROM t LIMIT 5",
            "SELECT STRING_AGG(LOWER(name), ',') FROM t LIMIT 5",
            "SELECT * FROM GENERATE_SERIES(1, 5) LIMIT 5",
            "SELECT JSON_BUILD_OBJECT('a', 1) FROM t LIMIT 5",
        ] {
            assert_eq!(
                typed_string_decision(&p, "db.query", "sql", sql),
                DecisionKind::Allow,
                "allowlisted pure function sql must be allowed: {sql:?}"
            );
        }
    }

    #[test]
    fn hidden_unicode_is_rejected_across_surfaces() {
        for ch in [
            '\u{00AD}',
            '\u{034F}',
            '\u{061C}',
            '\u{115F}',
            '\u{1160}',
            '\u{17B4}',
            '\u{180B}',
            '\u{180E}',
            '\u{180F}',
            '\u{2028}',
            '\u{2029}',
            '\u{202F}',
            '\u{205F}',
            '\u{3164}',
            '\u{FE00}',
            '\u{FE0F}',
            '\u{FFA0}',
            '\u{FFF9}',
            '\u{1BCA0}',
            '\u{E0100}',
        ] {
            let label = format!("a{ch}b");
            assert_eq!(
                scan_hidden_unicode(&label),
                Some(ch as u32),
                "scanner must catch U+{:04X}",
                ch as u32
            );
            let root = format!("/srv/workspace{ch}");
            assert!(
                !is_valid_trusted_root(&root),
                "root must reject U+{:04X}",
                ch as u32
            );
            let sql = format!("SELECT 'a{ch}b' FROM t LIMIT 1");
            assert!(
                check_sql_guard("sql", &sql, true, 100).is_some(),
                "sql must reject U+{:04X}",
                ch as u32
            );
            let url = format!("https://api.example.com/v1/{ch}x");
            assert!(
                check_url_allowlist("url", &url, &["api.example.com".into()], false).is_some(),
                "url must reject U+{:04X}",
                ch as u32
            );
            let path_policy = typed_path_policy();
            let path = format!("notes{ch}.txt");
            assert_eq!(
                typed_string_decision(&path_policy, "fs.read", "path", &path),
                DecisionKind::Deny,
                "path must reject U+{:04X}",
                ch as u32
            );
            let mut schemas = BTreeMap::new();
            let mut opaque_args = BTreeMap::new();
            opaque_args.insert("q".into(), ArgSchema::OpaqueString);
            schemas.insert("search".into(), opaque_args);
            let opaque = Policy {
                allowed_tools: vec!["search".into()],
                tool_arg_schemas: schemas,
                ..Default::default()
            };
            assert_eq!(
                typed_string_decision(&opaque, "search", "q", &label),
                DecisionKind::Deny,
                "opaque string must reject U+{:04X}",
                ch as u32
            );
        }
    }

    #[test]
    fn url_allowlist_rejects_malformed_ports_whitespace_and_non_ascii_host() {
        let mut schemas = BTreeMap::new();
        let mut args = BTreeMap::new();
        args.insert(
            "url".into(),
            ArgSchema::UrlAllowlist {
                allowed_hosts: vec!["api.example.com".into()],
                allow_http_localhost: false,
            },
        );
        schemas.insert("http.get".into(), args);
        let p = Policy {
            allowed_tools: vec!["http.get".into()],
            tool_arg_schemas: schemas,
            ..Default::default()
        };
        for url in [
            "https://api.example.com/v1",
            "https://api.example.com:443/v1",
            "https://api.example.com:65535/v1",
        ] {
            assert_eq!(
                typed_string_decision(&p, "http.get", "url", url),
                DecisionKind::Allow,
                "valid url must be allowed: {url:?}"
            );
        }
        for url in [
            "https://api.example.com:99999/v1",
            "https://api.example.com:0443/v1",
            "https://api.example.com:/v1",
            "https://api.example.com:0/v1",
            "https://api.example.com:65536/v1",
            "https://api.example.com/v1 ",
            "https://api.example.com/v1/..?x=1",
            "https://api.example.com/v1/..#frag",
            "https://api.example.com/..?x=1",
            "https://api.example.com/..#frag",
            " https://api.example.com/v1",
            "https://api.example.com/v1 /x",
            "https://api.ex\u{00e4}mple.com/v1",
        ] {
            assert_eq!(
                typed_string_decision(&p, "http.get", "url", url),
                DecisionKind::Deny,
                "malformed url must be denied: {url:?}"
            );
        }
    }

    #[test]
    fn trusted_roots_require_nfc_and_clean_segments() {
        for good in [
            "/",
            "/srv/workspace",
            "/srv/caf\u{00e9}",
            "C:\\",
            "C:/",
            "C:\\data\\workspace",
            "C:/data/workspace",
        ] {
            assert!(is_valid_trusted_root(good), "root must be valid: {good:?}");
        }
        for bad in [
            "",
            "//srv/workspace",
            "relative/path",
            "/srv/../workspace",
            "/srv/workspace ",
            "/srv/workspace.",
            "/srv/workspace/",
            "/srv/./workspace",
            "/srv//workspace",
            "/srv/cafe\u{0301}",
            "/srv/CON",
            "/srv/notes:stream",
            "C:relative",
            "C:\\data\\workspace\\",
            "C:\\data\\workspace.",
            "C:\\data\\CON.txt",
            "\\\\server\\share",
            "/srv/workspace\u{0000}",
            "/srv/workspace\u{202E}",
            "/srv/workspace\u{FF0E}",
        ] {
            assert!(!is_valid_trusted_root(bad), "root must be invalid: {bad:?}");
        }
        let mut schemas = BTreeMap::new();
        let mut args = BTreeMap::new();
        args.insert(
            "path".into(),
            ArgSchema::PathWithinRoot {
                root: "workspace".into(),
            },
        );
        schemas.insert("fs.read".into(), args);
        let mut roots = BTreeMap::new();
        roots.insert("workspace".into(), "/srv/caf\u{00e9}".into());
        let p = Policy {
            allowed_tools: vec!["fs.read".into()],
            tool_arg_schemas: schemas,
            roots,
            ..Default::default()
        };
        assert_eq!(
            typed_string_decision(&p, "fs.read", "path", "notes.txt"),
            DecisionKind::Allow
        );
        assert_eq!(
            typed_string_decision(&p, "fs.read", "path", "cafe\u{0301}/notes.txt"),
            DecisionKind::Deny
        );
    }

    #[test]
    fn deep_direct_canonical_value_is_rejected_without_stack_overflow() {
        let p = Policy {
            allowed_tools: vec!["sink".into()],
            ..Default::default()
        };
        let mut shallow = CanonicalValue::String("ok".into());
        for _ in 0..32 {
            shallow = CanonicalValue::Array(vec![shallow]);
        }
        let req = RequestContext {
            tool: "sink".into(),
            args: shallow,
        };
        assert_eq!(
            PolicyEngine::evaluate(&p, &req).unwrap().kind,
            DecisionKind::Allow
        );

        let mut deep = CanonicalValue::String("leaf".into());
        for _ in 0..4096 {
            deep = CanonicalValue::Array(vec![deep]);
        }
        let rendered = deep.to_canonical_json();
        assert!(rendered.starts_with("[[["));
        assert!(rendered.ends_with("]]]"));
        let req = RequestContext {
            tool: "sink".into(),
            args: deep,
        };
        let decision = PolicyEngine::evaluate(&p, &req).unwrap();
        assert_eq!(decision.kind, DecisionKind::Deny);
        assert!(decision.reason.contains("limit"));
    }
}
