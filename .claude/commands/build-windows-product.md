Execute the full autonomous build pipeline for **Khaquon Desktop for Windows** aligned to all 4 Quanyom pricing tiers:

1. Invoke `@principal-architect` to inspect the current `crates/` workspace and `specs/WINDOWS_PRODUCT_AND_ENTITLEMENT_BLUEPRINT.md`, locking the exact Tauri v2 + Rust IPC contract and entitlement matrix.
2. Invoke `@windows-rust-builder` to scaffold/implement `apps/khaquon-desktop` (Tauri v2 + Rust backend + React/TS UI + System Tray + WinGet/MSI build config) reusing existing workspace crates in-process.
3. Invoke `@api-billing-integrator` to align the signed entitlement verification client, Team PLG sync endpoints, and Supabase RLS migrations.
4. Invoke `@devsecops-redteam-auditor` to run a full adversarial security review, all Cargo/Wasm/Red-Team/Audit/Gitleaks gates, and Windows installer validation.
5. Fix any Critical/High/Medium finding (max 2 attempts per failure), then output a concise Verification Report + exact Human Gate checklist before any push or release.
