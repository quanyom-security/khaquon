//! Strict JSON policy file loading, shared by the CLI and the desktop app.

use crate::proxy::MAX_BODY_BYTES;
use caplane_core::{Policy, ToolEffect};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::path::Path;

/// A validated policy and the tool schema pins declared with it.
#[derive(Debug)]
pub struct LoadedPolicy {
    pub policy: Policy,
    pub tool_pins: BTreeMap<String, String>,
    pub decoy_tools: BTreeSet<String>,
    /// Tools whose forwarded calls read untrusted content, with a source label.
    pub untrusted_sources: BTreeMap<String, String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyFile {
    #[serde(default = "default_version")]
    version: u32,
    #[serde(default)]
    allowed_tools: Vec<String>,
    #[serde(default)]
    denied_arg_strings: Vec<String>,
    #[serde(default = "default_true")]
    deny_path_traversal_and_absolute: bool,
    #[serde(default)]
    tool_effects: BTreeMap<String, String>,
    #[serde(default = "default_true")]
    taint_unknown_sources: bool,
    #[serde(default)]
    roots: BTreeMap<String, String>,
    #[serde(default)]
    tool_pins: BTreeMap<String, String>,
    #[serde(default)]
    egress_allowlist: Vec<String>,
    #[serde(default)]
    decoy_tools: BTreeSet<String>,
    #[serde(default)]
    untrusted_sources: BTreeMap<String, String>,
}

fn default_version() -> u32 {
    1
}

fn default_true() -> bool {
    true
}

fn parse_tool_effect(s: &str) -> std::result::Result<ToolEffect, String> {
    match s.to_ascii_lowercase().as_str() {
        "readtrusted" | "read_trusted" => Ok(ToolEffect::ReadTrusted),
        "readuntrusted" | "read_untrusted" => Ok(ToolEffect::ReadUntrusted),
        "mutating" => Ok(ToolEffect::Mutating),
        "bulkread" | "bulk_read" => Ok(ToolEffect::BulkRead),
        "egress" => Ok(ToolEffect::Egress),
        other => Err(format!("unknown tool_effect: {other}")),
    }
}

/// Parse policy text: 1 MiB cap, unknown fields rejected, version 1 only, and a
/// non-empty `egress_allowlist` is refused because nothing enforces it.
pub fn parse_policy_str(raw: &str) -> Result<LoadedPolicy, String> {
    if raw.len() > MAX_BODY_BYTES {
        return Err("policy file exceeds 1 MiB".into());
    }
    let pf: PolicyFile = serde_json::from_str(raw).map_err(|e| format!("parse policy: {e}"))?;
    if pf.version != 1 {
        return Err(format!(
            "unsupported policy version {} (expected 1)",
            pf.version
        ));
    }
    let mut effects = BTreeMap::new();
    for (tool, eff) in pf.tool_effects {
        effects.insert(tool, parse_tool_effect(&eff)?);
    }
    let policy = Policy {
        version: pf.version,
        allowed_tools: pf.allowed_tools,
        denied_arg_strings: pf.denied_arg_strings,
        deny_path_traversal_and_absolute: pf.deny_path_traversal_and_absolute,
        tool_arg_schemas: BTreeMap::new(),
        tool_effects: effects,
        taint_unknown_sources: pf.taint_unknown_sources,
        roots: pf.roots,
    };
    if !pf.egress_allowlist.is_empty() {
        return Err(
            "policy field 'egress_allowlist' is not yet enforced by standalone caplane-proxy; refusing to start fail-closed (remove it or enforce egress in your network/proxy policy)"
                .into(),
        );
    }
    if pf.decoy_tools.iter().any(|d| {
        d.is_empty()
            || !d
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "._-:/".contains(c))
            || policy.allowed_tools.contains(d)
    }) {
        return Err("decoy_tools must be non-empty names that are not in allowed_tools".into());
    }
    // An entry that could never match a call is a mistake, not a setting.
    let usable =
        |s: &str| !s.trim().is_empty() && s.len() <= 128 && !s.chars().any(char::is_control);
    if pf
        .untrusted_sources
        .iter()
        .any(|(tool, source)| !usable(tool) || !usable(source))
    {
        return Err(
            "untrusted_sources needs a tool name and a source label (1 to 128 bytes, no control characters)"
                .into(),
        );
    }
    for tool in pf.untrusted_sources.keys() {
        if !policy.allowed_tools.contains(tool) {
            return Err(format!(
                "untrusted_sources names \"{tool}\", which is not in allowed_tools (names are case sensitive)"
            ));
        }
    }
    Ok(LoadedPolicy {
        policy,
        tool_pins: pf.tool_pins,
        decoy_tools: pf.decoy_tools,
        untrusted_sources: pf.untrusted_sources,
    })
}

/// Read at most 1 MiB from `path` and parse it.
pub fn load_policy(path: &Path) -> Result<LoadedPolicy, String> {
    let file = std::fs::File::open(path).map_err(|e| format!("read policy: {e}"))?;
    let mut buf = Vec::new();
    file.take(MAX_BODY_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("read policy: {e}"))?;
    if buf.len() > MAX_BODY_BYTES {
        return Err("policy file exceeds 1 MiB".into());
    }
    let raw = String::from_utf8(buf).map_err(|e| format!("read policy: {e}"))?;
    parse_policy_str(&raw)
}
