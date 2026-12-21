use crate::compliance::FleetEntry;
use crate::security::AuthStore;
use caplane_proxy::approvals::PendingApproval;
use caplane_proxy::auth::HostOriginGuard;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebhookRule {
    pub rule_id: String,
    pub target_url: String,
    pub events: Vec<String>,
    pub enabled: bool,
}

pub struct ControlPlaneState {
    pub auth: AuthStore,
    pub host_origin_guard: HostOriginGuard,
    pub fleet: Vec<FleetEntry>,
    pub pending_approvals: BTreeMap<String, PendingApproval>,
    pub approval_decisions: BTreeMap<String, String>,
    pub events: Vec<serde_json::Value>,
    pub receipts: Vec<serde_json::Value>,
    pub webhook_rules: Vec<WebhookRule>,
    pub global_mode: String,
    pub global_kill_switch: bool,
    pub cbom_root: Option<std::path::PathBuf>,
}

impl Default for ControlPlaneState {
    fn default() -> Self {
        Self {
            auth: AuthStore::default(),
            host_origin_guard: HostOriginGuard::default(),
            fleet: Vec::new(),
            pending_approvals: BTreeMap::new(),
            approval_decisions: BTreeMap::new(),
            events: Vec::new(),
            receipts: Vec::new(),
            webhook_rules: Vec::new(),
            global_mode: "enforce".into(),
            global_kill_switch: false,
            cbom_root: None,
        }
    }
}
