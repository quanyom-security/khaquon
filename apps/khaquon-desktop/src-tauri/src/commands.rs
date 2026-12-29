//! IPC surface. Every request type rejects unknown fields, and every command
//! needs its own entry in `capabilities/main.json`.

use crate::state::AppState;
use crate::tray;
use caplane_proxy::proxy::ProxyMode;
use caplane_proxy::telemetry::SiemEvent;
use caplane_proxy::wrap::{wrap_config, WrapOptions};
use caplane_receipts::pqc::{describe_pqc_status, PqcReadinessStatus};
use caplane_scan::model::SkillReport;
use khaquon_desktop_core::entitlement::{built_in_issuers, Entitlement};
use khaquon_desktop_core::policy::PackInfo;
use khaquon_desktop_core::proxy::{ProxyStatus, StartConfig};
use khaquon_desktop_core::receipts::{verify_file, ReceiptVerdict};
use khaquon_desktop_core::redteam::{self, Scenario};
use khaquon_desktop_core::settings::{self, Settings};
use khaquon_desktop_core::{audit, evidence, now_unix_ms, PRICING_CONTRACT_JSON};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use tauri::{AppHandle, State};
use tauri_plugin_dialog::DialogExt;

type Reply<T> = Result<T, String>;

fn text(e: impl std::fmt::Display) -> String {
    e.to_string()
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "lowercase")]
enum PickKind {
    File,
    Folder,
}

/// Open a native picker. `None` means the user cancelled.
fn pick(app: &AppHandle, title: &str, kind: PickKind) -> Reply<Option<PathBuf>> {
    let dialog = app.dialog().file().set_title(title);
    let picked = match kind {
        PickKind::File => dialog.blocking_pick_file(),
        PickKind::Folder => dialog.blocking_pick_folder(),
    };
    picked.map(|p| p.into_path().map_err(text)).transpose()
}

fn save_as(app: &AppHandle, name: &str) -> Reply<Option<PathBuf>> {
    let picked = app.dialog().file().set_file_name(name).blocking_save_file();
    picked.map(|p| p.into_path().map_err(text)).transpose()
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Overview {
    version: &'static str,
    pricing: serde_json::Value,
    entitlement: Entitlement,
    issuer_configured: bool,
    settings: Settings,
    pqc: PqcReadinessStatus,
    receipt_pubkey_hex: String,
    target: Option<String>,
}

#[tauri::command(async)]
pub fn get_overview(state: State<'_, AppState>) -> Reply<Overview> {
    let target = state.session().target.clone();
    Ok(Overview {
        version: env!("CARGO_PKG_VERSION"),
        pricing: serde_json::from_str(PRICING_CONTRACT_JSON).map_err(text)?,
        entitlement: state.entitlement(),
        issuer_configured: !built_in_issuers().is_empty(),
        settings: settings::load(&state.settings_path()).map_err(text)?,
        pqc: describe_pqc_status(),
        receipt_pubkey_hex: state.signer().map_err(text)?.verifying_key_hex(),
        target: target.map(|t| t.display().to_string()),
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PickTarget {
    kind: PickKind,
}

#[tauri::command(async)]
pub fn pick_target(
    app: AppHandle,
    state: State<'_, AppState>,
    req: PickTarget,
) -> Reply<Option<String>> {
    pick(&app, "Choose what to audit", req.kind)?
        .map(|p| state.set_target(&p).map_err(text))
        .transpose()
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RunAudit {
    exclude_tests_docs: bool,
}

const NO_TARGET: &str = "Choose a folder or file first.";
const NO_SCAN: &str = "Run an audit first.";

#[tauri::command(async)]
pub fn run_audit(state: State<'_, AppState>, req: RunAudit) -> Reply<audit::AuditSummary> {
    let target = state.session().target.clone().ok_or(NO_TARGET)?;
    let report = audit::scan(&target, req.exclude_tests_docs).map_err(text)?;
    let summary = audit::summarize(&report);
    let mut session = state.session();
    if session.target.as_ref() != Some(&target) {
        return Err("The target changed during the audit. Run it again.".into());
    }
    session.scan = Some(report);
    Ok(summary)
}

#[tauri::command(async)]
pub fn check_skill(app: AppHandle) -> Reply<Option<SkillReport>> {
    pick(
        &app,
        "Choose a SKILL.md or instruction file",
        PickKind::File,
    )?
    .map(|p| audit::verify_skill(&p).map_err(text))
    .transpose()
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "lowercase")]
enum ReportFormat {
    Sarif,
    Cbom,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExportReport {
    format: ReportFormat,
}

#[tauri::command(async)]
pub fn export_report(
    app: AppHandle,
    state: State<'_, AppState>,
    req: ExportReport,
) -> Reply<Option<String>> {
    let (target, scan) = {
        let s = state.session();
        (s.target.clone(), s.scan.clone())
    };
    let (target, scan) = (target.ok_or(NO_TARGET)?, scan.ok_or(NO_SCAN)?);
    let name = match req.format {
        ReportFormat::Sarif => "khaquon-scan.sarif",
        ReportFormat::Cbom => "agent-cbom.cdx.json",
    };
    let Some(out) = save_as(&app, name)? else {
        return Ok(None);
    };
    match req.format {
        ReportFormat::Sarif => audit::write_sarif(&scan, &out),
        ReportFormat::Cbom => audit::write_cbom(&target, &out),
    }
    .map_err(text)?;
    Ok(Some(out.display().to_string()))
}

#[tauri::command(async)]
pub fn list_packs(state: State<'_, AppState>) -> Reply<Vec<PackInfo>> {
    state.policies.list().map_err(text)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackName {
    name: String,
}

#[tauri::command(async)]
pub fn import_pack(
    app: AppHandle,
    state: State<'_, AppState>,
    req: PackName,
) -> Reply<Option<PackInfo>> {
    let Some(source) = pick(&app, "Choose a policy JSON file", PickKind::File)? else {
        return Ok(None);
    };
    let info = state
        .policies
        .import(&req.name, &source, &state.entitlement())
        .map_err(text)?;
    tray::refresh(&app);
    Ok(Some(info))
}

#[tauri::command(async)]
pub fn remove_pack(app: AppHandle, state: State<'_, AppState>, req: PackName) -> Reply<()> {
    state.policies.remove(&req.name).map_err(text)?;
    tray::refresh(&app);
    Ok(())
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Mode {
    Shadow,
    Enforce,
    Lockdown,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StartProxy {
    port: u16,
    upstream_url: String,
    mode: Mode,
    pack: Option<String>,
}

#[tauri::command(async)]
pub fn start_proxy(
    app: AppHandle,
    state: State<'_, AppState>,
    req: StartProxy,
) -> Reply<ProxyStatus> {
    let policy = req
        .pack
        .map(|name| state.policies.load(&name).map_err(text))
        .transpose()?;
    let status = state
        .proxy
        .start(StartConfig {
            port: req.port,
            upstream_url: req.upstream_url,
            mode: match req.mode {
                Mode::Shadow => ProxyMode::Shadow,
                Mode::Enforce => ProxyMode::Enforce,
                Mode::Lockdown => ProxyMode::Lockdown,
            },
            policy,
            signer: state.signer().map_err(text)?,
            receipt_log: state.new_receipt_log(),
        })
        .map_err(text)?;
    tray::refresh(&app);
    Ok(status)
}

#[tauri::command(async)]
pub fn stop_proxy(app: AppHandle, state: State<'_, AppState>) -> Reply<ProxyStatus> {
    let result = state.proxy.stop().map_err(text);
    tray::refresh(&app);
    result
}

#[tauri::command(async)]
pub fn kill_proxy(app: AppHandle, state: State<'_, AppState>) -> ProxyStatus {
    let status = state.proxy.kill();
    tray::refresh(&app);
    status
}

#[tauri::command(async)]
pub fn reset_kill(app: AppHandle, state: State<'_, AppState>) -> ProxyStatus {
    let status = state.proxy.reset_kill();
    tray::refresh(&app);
    status
}

#[derive(Serialize)]
pub struct ProxySnapshot {
    status: ProxyStatus,
    events: Vec<SiemEvent>,
}

#[tauri::command(async)]
pub fn proxy_snapshot(state: State<'_, AppState>) -> ProxySnapshot {
    ProxySnapshot {
        status: state.proxy.status(),
        events: state.proxy.events(),
    }
}

#[tauri::command(async)]
pub fn run_redteam(state: State<'_, AppState>) -> Reply<Vec<Scenario>> {
    let results = redteam::run().map_err(text)?;
    state.session().redteam = Some(results.clone());
    Ok(results)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct VerifyReceipts {
    pubkey_hex: String,
}

#[tauri::command(async)]
pub fn verify_receipts(
    app: AppHandle,
    state: State<'_, AppState>,
    req: VerifyReceipts,
) -> Reply<Option<ReceiptVerdict>> {
    let Some(log) = pick(&app, "Choose a ReceiptV2 .jsonl file", PickKind::File)? else {
        return Ok(None);
    };
    let verdict = verify_file(&log, &req.pubkey_hex).map_err(text)?;
    state.session().receipts = Some(verdict.clone());
    Ok(Some(verdict))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SaveVpcUrl {
    url: Option<String>,
}

#[tauri::command(async)]
pub fn save_vpc_url(state: State<'_, AppState>, req: SaveVpcUrl) -> Reply<Settings> {
    let vpc_url = req
        .url
        .map(|u| settings::parse_vpc_url(&u).map_err(text))
        .transpose()?;
    let new = Settings { vpc_url };
    settings::save(&state.settings_path(), &new).map_err(text)?;
    Ok(new)
}

#[tauri::command(async)]
pub fn import_entitlement(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Reply<Option<Entitlement>> {
    pick(&app, "Choose an entitlement file", PickKind::File)?
        .map(|p| state.import_entitlement(&p).map_err(text))
        .transpose()
}

#[tauri::command(async)]
pub fn remove_entitlement(state: State<'_, AppState>) -> Reply<Entitlement> {
    state.remove_entitlement().map_err(text)?;
    Ok(state.entitlement())
}

/// Show what `caplane-proxy wrap-config` would change. Nothing is written.
#[tauri::command(async)]
pub fn preview_wrap(app: AppHandle) -> Reply<Option<Vec<String>>> {
    let Some(config) = pick(
        &app,
        "Choose an MCP config such as mcp.json",
        PickKind::File,
    )?
    else {
        return Ok(None);
    };
    let options = WrapOptions {
        proxy: PathBuf::from("caplane-proxy"),
        policy: PathBuf::from("policy.json"),
        mode: "enforce".into(),
        unwrap: false,
        apply: false,
        backup_dir: None,
    };
    wrap_config(&config, &options)
        .map(|report| Some(report.lines))
        .map_err(text)
}

#[tauri::command(async)]
pub fn export_evidence(app: AppHandle, state: State<'_, AppState>) -> Reply<Option<String>> {
    let (target, scan, saved_redteam, receipts) = {
        let s = state.session();
        (
            s.target.clone(),
            s.scan.clone(),
            s.redteam.clone(),
            s.receipts.clone(),
        )
    };
    let (target, scan) = (target.ok_or(NO_TARGET)?, scan.ok_or(NO_SCAN)?);
    let Some(parent) = pick(&app, "Choose where to save the pack", PickKind::Folder)? else {
        return Ok(None);
    };
    let suite = match saved_redteam {
        Some(r) => r,
        None => redteam::run().map_err(text)?,
    };
    let dir = evidence::export(
        &parent,
        &target,
        &scan,
        &suite,
        receipts.as_ref(),
        now_unix_ms(),
    )
    .map_err(text)?;
    Ok(Some(dir.display().to_string()))
}
