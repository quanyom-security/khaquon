//! Taint-aware state gate (anti-confused-deputy).

use std::collections::BTreeMap;

/// Sources whose content is untrusted and may contain prompt injection.
pub const UNTRUSTED_SOURCES: &[&str] = &["email", "ticket", "web", "external_doc"];

/// Sources explicitly classified as trusted local configuration/content.
/// Matching is exact after normalization (trim + ASCII lowercase).
pub const TRUSTED_SOURCES: &[&str] = &["local_config", "trusted", "local", "config", "policy"];

/// Canonical mutating tool names (kept for API compatibility; the policy's
/// explicit `tool_effects` map is authoritative for gate decisions).
pub const MUTATING_TOOLS: &[&str] = &[
    "sql.write",
    "sql.export",
    "http.post",
    "email.send",
    "transfer",
    "exec_write",
];

/// Canonical bulk-read tool names (kept for API compatibility).
pub const BULK_READ_TOOLS: &[&str] = &["sql.export", "bulk.read", "memory.read_all"];

/// Explicit per-tool effect classification used by the taint gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToolEffect {
    /// Read-only from a trusted local source; allowed while tainted.
    ReadTrusted,
    /// Reads untrusted external content; requires step-up while tainted.
    ReadUntrusted,
    /// Mutates state; denied while tainted.
    Mutating,
    /// Bulk export/read; requires step-up while tainted.
    BulkRead,
    /// Sends data to an external destination; denied while tainted.
    Egress,
}

/// Default classification for the canonical built-in tool names. Unknown
/// tools are intentionally absent: the gate fails closed for them when tainted.
pub fn default_tool_effects() -> BTreeMap<String, ToolEffect> {
    let mut m = BTreeMap::new();
    m.insert("fs.read".into(), ToolEffect::ReadTrusted);
    m.insert("memory.read".into(), ToolEffect::ReadTrusted);
    for tool in ["web.fetch", "email.read", "ticket.read", "document.read"] {
        m.insert(tool.into(), ToolEffect::ReadUntrusted);
    }
    for tool in [
        "sql.write",
        "exec_write",
        "fs.write",
        "fs.write_all",
        "shell.exec",
    ] {
        m.insert(tool.into(), ToolEffect::Mutating);
    }
    for tool in ["sql.export", "http.post", "email.send", "transfer"] {
        m.insert(tool.into(), ToolEffect::Egress);
    }
    for tool in ["bulk.read", "memory.read_all"] {
        m.insert(tool.into(), ToolEffect::BulkRead);
    }
    m
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TaintAction {
    Allow,
    Deny,
    StepUpRequired,
}

#[derive(Debug, Clone, Default)]
pub struct TaintState {
    tainted: bool,
    last_source: Option<String>,
}

fn normalize_source_label(source: &str) -> String {
    source.trim_ascii().to_ascii_lowercase()
}

impl TaintState {
    pub fn new() -> Self {
        Self::default()
    }

    /// Mark the session tainted when an untrusted source is read.
    /// Unknown labels taint conservatively (default fail-closed behavior).
    pub fn mark_read(&mut self, source: &str) {
        self.mark_read_with_policy(source, true);
    }

    /// Mark the session tainted when an untrusted source is read.
    /// Source labels are normalized (trim + ASCII lowercase). When
    /// `taint_unknown_sources` is true (policy default), unknown labels taint
    /// conservatively instead of being silently ignored.
    pub fn mark_read_with_policy(&mut self, source: &str, taint_unknown_sources: bool) {
        let normalized = normalize_source_label(source);
        let known_untrusted = UNTRUSTED_SOURCES.contains(&normalized.as_str());
        let known_trusted = TRUSTED_SOURCES.contains(&normalized.as_str());
        let should_taint = known_untrusted || (!known_trusted && taint_unknown_sources);
        if should_taint {
            self.tainted = true;
            self.last_source = Some(normalized);
        }
    }

    pub fn is_tainted(&self) -> bool {
        self.tainted
    }

    pub fn last_source(&self) -> Option<&str> {
        self.last_source.as_deref()
    }

    /// Gate a tool call given the current taint, using the default canonical
    /// tool-effect classification. Fail closed on unclassified tools.
    pub fn gate(&self, tool: &str) -> TaintAction {
        self.gate_with_effects(tool, &default_tool_effects())
    }

    /// Gate a tool call using an explicit policy tool-effect map.
    /// While tainted, ONLY tools explicitly classified `ReadTrusted` are
    /// allowed; mutating/egress tools are denied, bulk/untrusted reads require
    /// step-up, and unclassified/unknown tools are denied (fail closed).
    pub fn gate_with_effects(
        &self,
        tool: &str,
        effects: &BTreeMap<String, ToolEffect>,
    ) -> TaintAction {
        if !self.tainted {
            return TaintAction::Allow;
        }
        match effects.get(tool) {
            Some(ToolEffect::ReadTrusted) => TaintAction::Allow,
            Some(ToolEffect::BulkRead) | Some(ToolEffect::ReadUntrusted) => {
                TaintAction::StepUpRequired
            }
            Some(ToolEffect::Mutating) | Some(ToolEffect::Egress) => TaintAction::Deny,
            None => TaintAction::Deny,
        }
    }

    /// Only an explicit human approval reset may clear taint.
    pub fn clear_after_approval(&mut self) {
        self.tainted = false;
        self.last_source = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_session_is_unaffected() {
        let t = TaintState::new();
        assert!(!t.is_tainted());
        assert_eq!(t.gate("email.send"), TaintAction::Allow);
    }

    #[test]
    fn untrusted_read_taints_and_denies_mutation() {
        let mut t = TaintState::new();
        t.mark_read("email");
        assert!(t.is_tainted());
        assert_eq!(t.last_source(), Some("email"));
        assert_eq!(t.gate("email.send"), TaintAction::Deny);
        assert_eq!(t.gate("sql.write"), TaintAction::Deny);
        assert_eq!(t.gate("http.post"), TaintAction::Deny);
        assert_eq!(t.gate("fs.read"), TaintAction::Allow);
    }

    #[test]
    fn bulk_read_requires_step_up() {
        let mut t = TaintState::new();
        t.mark_read("ticket");
        assert_eq!(t.gate("sql.export"), TaintAction::Deny);
        assert_eq!(t.gate("bulk.read"), TaintAction::StepUpRequired);
    }

    #[test]
    fn trusted_source_does_not_taint() {
        let mut t = TaintState::new();
        t.mark_read("local_config");
        assert!(!t.is_tainted());
    }

    #[test]
    fn approval_clears_taint() {
        let mut t = TaintState::new();
        t.mark_read("web");
        t.clear_after_approval();
        assert!(!t.is_tainted());
        assert_eq!(t.gate("email.send"), TaintAction::Allow);
    }

    #[test]
    fn source_labels_normalize_and_unknown_labels_taint_by_default() {
        for label in ["Email", "EMAIL", "  email ", " eMaIl\t"] {
            let mut t = TaintState::new();
            t.mark_read(label);
            assert!(t.is_tainted(), "label must taint: {label:?}");
            assert_eq!(t.last_source(), Some("email"));
            assert_eq!(t.gate("email.send"), TaintAction::Deny);
        }
        for label in ["", "e-mail", "webhook", "unknown_source"] {
            let mut t = TaintState::new();
            t.mark_read(label);
            assert!(t.is_tainted(), "unknown label must taint: {label:?}");
        }
        let mut trusted = TaintState::new();
        trusted.mark_read(" LOCAL_CONFIG ");
        assert!(!trusted.is_tainted());
        let mut opt_out = TaintState::new();
        opt_out.mark_read_with_policy("unknown_source", false);
        assert!(!opt_out.is_tainted());
        opt_out.mark_read_with_policy(" WEB ", false);
        assert!(opt_out.is_tainted());
    }

    #[test]
    fn tainted_gate_denies_unclassified_and_mutating_tools() {
        let mut t = TaintState::new();
        t.mark_read("email");
        for tool in [
            "fs.write",
            "fs.write_all",
            "shell.exec",
            "custom.mutator",
            "unknown.tool",
            "email.send",
            "sql.write",
            "http.post",
            "sql.export",
            "transfer",
        ] {
            assert_eq!(
                t.gate(tool),
                TaintAction::Deny,
                "tool must be denied while tainted: {tool}"
            );
        }
        for tool in [
            "web.fetch",
            "email.read",
            "ticket.read",
            "document.read",
            "bulk.read",
            "memory.read_all",
        ] {
            assert_eq!(
                t.gate(tool),
                TaintAction::StepUpRequired,
                "tool must require step-up while tainted: {tool}"
            );
        }
        assert_eq!(t.gate("fs.read"), TaintAction::Allow);
        assert_eq!(t.gate("memory.read"), TaintAction::Allow);

        let mut effects = BTreeMap::new();
        effects.insert("custom.read".to_string(), ToolEffect::ReadTrusted);
        effects.insert("custom.bulk".to_string(), ToolEffect::BulkRead);
        effects.insert("custom.untrusted".to_string(), ToolEffect::ReadUntrusted);
        effects.insert("custom.write".to_string(), ToolEffect::Mutating);
        effects.insert("custom.send".to_string(), ToolEffect::Egress);
        assert_eq!(
            t.gate_with_effects("custom.read", &effects),
            TaintAction::Allow
        );
        assert_eq!(
            t.gate_with_effects("custom.bulk", &effects),
            TaintAction::StepUpRequired
        );
        assert_eq!(
            t.gate_with_effects("custom.untrusted", &effects),
            TaintAction::StepUpRequired
        );
        assert_eq!(
            t.gate_with_effects("custom.write", &effects),
            TaintAction::Deny
        );
        assert_eq!(
            t.gate_with_effects("custom.send", &effects),
            TaintAction::Deny
        );
        assert_eq!(
            t.gate_with_effects("custom.mutator", &effects),
            TaintAction::Deny
        );
    }

    #[test]
    fn unicode_whitespace_in_source_label_is_not_trimmed_into_trusted() {
        let mut t = TaintState::new();
        t.mark_read("local_config\u{00a0}");
        assert!(t.is_tainted());
        let mut t2 = TaintState::new();
        t2.mark_read(" local_config ");
        assert!(!t2.is_tainted());
    }
}
