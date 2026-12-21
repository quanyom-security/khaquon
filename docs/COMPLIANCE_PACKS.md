# Enterprise Readiness & Compliance Packs Status (`QYM-051`)

> **Honesty notice:** This file maps **implemented local controls** against enterprise requirements. It is **not** a SOC 2 Type II report, EU AI Act conformity assessment, or FIPS validation certificate.

| Control Area | Shipped in Local Workspace | Status / Gap |
| :--- | :--- | :--- |
| **OAuth 2.1 + PKCE (`S256`)** | `caplane-proxy`: PKCE verifier, mandatory `iss` binding, issuer-keyed token isolation, EdDSA JWT checks | **Local code tested**; no live Okta/Entra tenant integration test yet |
| **Okta / Entra SSO** | OIDC/JWT validation hook compatible with Okta/Entra claims | **External tenant verification pending** |
| **SIEM / OTel Telemetry** | `caplane-proxy`: `OtelSpan` + `SiemEvent` JSONL schema (`khaquon.siem.v1`) | **Local JSONL export**; live Splunk/Sentinel/QRadar ingestion not yet verified |
| **Tamper-Evident Audit Trail** | `caplane-receipts`: Ed25519 hash-chained `ReceiptV2`, checkpoints, trust bundles, `caplane-verify` offline CLI | **Verified locally** (1-byte tamper tests pass); `ML-DSA-65` is fail-closed stub |
| **RBAC & Control-Plane Auth** | `caplane-server`: `Admin`/`Approver`/`Auditor`/`ReadOnly`, hashed `khq_` keys, `HttpOnly; SameSite=Strict` cookies, CSRF, DNS-rebinding guard | **Local loopback tested**; multi-tenant RLS DB not yet shipped |
| **Cryptographic Inventory (CBOM)** | `caplane-scan cbom`: CycloneDX 1.7 JSON with file/line provenance & PQC notes | **Static heuristic** (observed, not runtime TLS probe) |
| **SOC 2 Type II / EU AI Act Art. 15** | Compliance evidence exporters in `caplane-server` & mapping in `docs/COMPLIANCE_MAPPING.md` | **No third-party attestation / external audit yet** |
| **Workload Identity (`SPIFFE`/mTLS)** | `WorkloadIdentity` trait in `caplane-proxy` | **`STUBBED`** (no external CA wiring) |
| **Hardware Sandbox (`Firecracker`/KVM)** | `caplane-sandbox` (`wasm` + `kvm` adapters, `enforce_min_isolation`); WSL2 `/dev/kvm` is rw | **`UNVERIFIED`** guest boot (no `firecracker`/`libkrun` binary or signed kernel/rootfs installed in this environment) |
