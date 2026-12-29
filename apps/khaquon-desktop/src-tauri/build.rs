fn main() {
    // Listing commands makes Tauri deny each one until a capability allows it.
    let manifest = tauri_build::AppManifest::new().commands(&[
        "get_overview",
        "pick_target",
        "run_audit",
        "check_skill",
        "export_report",
        "list_packs",
        "import_pack",
        "remove_pack",
        "start_proxy",
        "stop_proxy",
        "kill_proxy",
        "reset_kill",
        "proxy_snapshot",
        "run_redteam",
        "verify_receipts",
        "save_vpc_url",
        "import_entitlement",
        "remove_entitlement",
        "export_evidence",
        "preview_wrap",
    ]);
    let attributes = tauri_build::Attributes::new().app_manifest(manifest);
    if let Err(e) = tauri_build::try_build(attributes) {
        eprintln!("tauri build script failed: {e:#}");
        std::process::exit(1);
    }
}
