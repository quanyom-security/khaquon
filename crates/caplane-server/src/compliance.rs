use caplane_scan::cbom::CbomDocument;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FleetEntry {
    pub server_id: String,
    pub owner: String,
    pub pinned_schema_sha256: String,
    pub drift_alert: bool,
    pub mode: String,
    pub killed: bool,
    pub calls_total: u64,
    pub errors_total: u64,
    pub estimated_usd: f64,
}

pub fn export_soc2_cc6_cc7(fleet: &[FleetEntry], pending_approvals: usize) -> Value {
    json!({
        "framework": "SOC 2 (CC6 / CC7)",
        "product": "Khaquon",
        "readOnlyExport": true,
        "cc6_logicalAccess": {
            "rbacRoles": ["admin", "approver", "auditor", "readonly"],
            "apiKeyStorage": "sha256-hashed-at-rest",
            "dnsRebindingGuard": "enabled-by-default",
            "pendingStepUpApprovals": pending_approvals
        },
        "cc7_systemOperations": {
            "serversTracked": fleet.len(),
            "driftAlertsOpen": fleet.iter().filter(|f| f.drift_alert).count(),
            "killSwitchesActive": fleet.iter().filter(|f| f.killed).count()
        },
        "caveat": "Evidence export only; does not constitute SOC 2 Type II attestation."
    })
}

pub fn export_dpdp_72h_schema(incident_id: &str, summary: &str) -> Value {
    json!({
        "framework": "India DPDP Act 2023 — 72-Hour Breach Notification Schema",
        "product": "Khaquon",
        "incidentId": incident_id,
        "summary": summary,
        "fieldsRequired": [
            "date_time_of_discovery_utc",
            "nature_and_extent_of_breach",
            "personal_data_categories_affected",
            "estimated_affected_data_principals",
            "containment_and_remediation_actions",
            "dpo_contact_placeholder"
        ],
        "reportingDeadlineHours": 72,
        "status": "draft-schema-for-human-counsel-review"
    })
}

pub fn export_eu_ai_act_art15(fleet: &[FleetEntry]) -> Value {
    json!({
        "framework": "EU AI Act Article 15 (Accuracy, Robustness, Cybersecurity)",
        "product": "Khaquon",
        "readOnlyExport": true,
        "controls": [
            { "id": "ART15-1", "control": "Signed receipt chaining (ReceiptV2)", "status": "implemented-local" },
            { "id": "ART15-2", "control": "Tool-schema SHA-256 pinning (rug-pull resistance)", "status": "implemented-local" },
            { "id": "ART15-3", "control": "Fail-closed kill switch & isolation gates", "status": "implemented-local" },
            { "id": "ART15-4", "control": "External third-party adversarial pentest", "status": "pending-external-gate" }
        ],
        "serversCovered": fleet.len()
    })
}

pub fn export_omb_m2615_cbom(cbom: &CbomDocument) -> Value {
    json!({
        "framework": "OMB M-26-15 / CISA CycloneDX 1.7 CBOM Bundle",
        "product": "Khaquon",
        "readOnlyExport": true,
        "cbom": cbom,
        "pqcNote": "ML-DSA-65 receipt slot is fail-closed stub pending FIPS-validated module and NIST KATs."
    })
}
