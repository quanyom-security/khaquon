//! Tool shadowing visible in static config: one server name with two different launch
//! commands, or one tool name declared under two servers. Tool names a server only
//! announces at run time are not visible here.

use crate::model::{Finding, Severity};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

const TOOL_KEYS: [&str; 3] = ["tools", "alwaysAllow", "autoApprove"];
const MAX_ENTRIES: usize = 5_000;

#[derive(Default)]
pub struct ShadowIndex {
    /// server name -> distinct launch definitions and the file each was first seen in
    servers: BTreeMap<String, BTreeMap<String, String>>,
    /// tool name -> server names that declare it
    tools: BTreeMap<String, BTreeMap<String, String>>,
}

impl ShadowIndex {
    pub fn add(&mut self, file: &str, raw: &str) {
        let Ok(value) = serde_json::from_str::<Value>(raw) else {
            return;
        };
        let Some(servers) = value
            .get("mcpServers")
            .or_else(|| value.get("servers"))
            .and_then(Value::as_object)
        else {
            return;
        };
        for (name, config) in servers {
            if self.servers.len() >= MAX_ENTRIES || self.tools.len() >= MAX_ENTRIES {
                return;
            }
            let launch =
                serde_json::json!([config.get("command"), config.get("args"), config.get("url")]);
            self.servers
                .entry(name.to_ascii_lowercase())
                .or_default()
                .entry(launch.to_string())
                .or_insert_with(|| file.to_string());
            let declared: BTreeSet<&str> = TOOL_KEYS
                .iter()
                .filter_map(|k| config.get(k).and_then(Value::as_array))
                .flatten()
                .filter_map(Value::as_str)
                .filter(|t| *t != "*")
                .collect();
            for tool in declared {
                self.tools
                    .entry(tool.to_ascii_lowercase())
                    .or_default()
                    .entry(name.to_ascii_lowercase())
                    .or_insert_with(|| file.to_string());
            }
        }
    }

    pub fn findings(self) -> Vec<Finding> {
        let finding = |file: String, message: String, evidence: String| Finding {
            rule_id: "KHAQ-SHD-001".into(),
            severity: Severity::High,
            title: "Possible MCP tool or server shadowing".into(),
            message,
            file,
            line: 1,
            owasp_mcp: vec!["MCP03:2025".into()],
            owasp_asi: vec!["ASI02".into()],
            evidence,
            remediation:
                "Keep one definition per server name and give colliding tools distinct names."
                    .into(),
        };
        let servers = self
            .servers
            .into_iter()
            .filter(|(_, v)| v.len() > 1)
            .map(|(name, v)| {
                let files: Vec<&str> = v.values().map(String::as_str).collect();
                finding(
                    files.first().copied().unwrap_or(".").to_string(),
                    format!(
                        "Server {name:?} is defined with different launch commands in: {}.",
                        files.join(", ")
                    ),
                    format!("server={name}"),
                )
            });
        let tools = self
            .tools
            .into_iter()
            .filter(|(_, v)| v.len() > 1)
            .map(|(tool, v)| {
                let names: Vec<&str> = v.keys().map(String::as_str).collect();
                finding(
                    v.values().next().cloned().unwrap_or_else(|| ".".into()),
                    format!(
                        "Tool {tool:?} is declared by more than one server: {}.",
                        names.join(", ")
                    ),
                    format!("tool={tool}"),
                )
            });
        servers.chain(tools).collect()
    }
}
