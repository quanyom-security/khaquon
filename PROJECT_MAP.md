# Quanyom / Khaquon Project Map

## 1. Rust Workspace (`C:\dev\khaquon-public`, `quanyom-security/khaquon`, Apache-2.0, `#![forbid(unsafe_code)]`)

| Crate / Binary | Role | Current Status |
| :--- | :--- | :--- |
| `caplane-scan` | Offline CLI: `scan` (JSON/SARIF 2.1.0), CycloneDX 1.7 `cbom` (+ 6 PQC mandate refs), `verify-skill` (`SKILL-007` + blast radius), `verify-receipts`, `pqc-status`, `self-test` | Ready for local use |
| `caplane-core` | Strict JSON canonicalizer, typed schemas (`PathWithinRoot`, `UrlAllowlist`, `SqlGuard`, `BoundedInt`, `EnumSet`), hidden-Unicode hygiene, per-session taint/temporal `Gate`, `KillSwitch` | Core library |
| `caplane-receipts` / `caplane-verify` | Ed25519 hash-chained V1/V2 receipts, checkpoints, trust bundles, Merkle `total_leaves` binding, `pqc` hybrid contract (`ML-DSA-65` fail-closed stub) | Core library |
| `caplane-proxy` | Stateless `2026-07-28` MCP proxy (`--stdio`, `--http-listen`), secretless vault, tool SHA-256 pinning, A2A signed delegation + scope/lineage chain, memory-write screen + quarantine ledger; PKCE, EdDSA JWT, SIEM export and webhooks are library code only | Alpha / local runtime |
| `khaquon-desktop-core` + `apps/khaquon-desktop` | Tauri 2 Windows desktop app (audit, live proxy, red-team lab, receipts and evidence), tray, DPAPI-backed secrets. The app has its own Cargo workspace | Alpha / unsigned installers, not released |
| `caplane-sandbox` | Fail-closed `SandboxBackend` (`enforce_min_isolation`), Wasmtime (`wasm`), Firecracker/KVM (`kvm` — live guest boot `UNVERIFIED`) | Alpha (`wasm` feature / `kvm` unverified guest) |
| `caplane-policy-gen` | Least-privilege typed policy diff generator from signed shadow `ReceiptV2` JSONL | Alpha |
| `caplane-server` (`khaquon serve`) | Loopback UI/API: strict CSP, RBAC, hashed `khq_` keys, `HttpOnly; SameSite=Strict` cookies, CSRF, Host/Origin guard | Alpha |
| `caplane-bench` | Reproducible local in-process & HTTP loopback benchmark | Measurement utility |

## 2. Web Surface (`C:\dev\quanyom-ui`, `https://quanyom.com`, Vercel `black-cats/quanyom`)

- `/` — Landing, 4-surface CSS switcher, verify-first installers (`/install.sh`, `/install.ps1`), PLG pricing/VPC summary, 6-gate roadmap
- `/dashboard` — Zero-network cosmic enforcement chamber (simulated preview + local `FileReader` `ReceiptV2`/`scan.json` viewer + 1-byte SHA-256 tamper lab; `script-src 'self'`)
- `/grade` — Zero-login browser `mcp.json` grader (`0–100`), PR Markdown summary card, CycloneDX 1.7 Agent-CBOM export (`script-src 'self'`)
- `/dataset` — `QYM-042` CC BY 4.0 benchmark (`500` attempted, `381` ok, `181,784` files, `29,700` findings, `1,211` CBOMs, `0` crashes)
- `/benchmarks` — Latency & cost math + local `n=5,000` measured numbers
- `/docs` — CLI, `caplane-proxy`, `khaquon serve`, `caplane-verify`, rule reference
- `/guides/*` — 5 zero-JS answer-first GEO diagnostic hubs (`mcp-rug-pull`, `mcp-unicode-injection`, `mcp-oauth-ssrf`, `cyclonedx-agent-cbom`, `confused-deputy-sql`)
- `/rules/*` & `/integrations/*` — Programmatic zero-JS rule & integration pages
- `/badge/scanned.svg`, `/robots.txt`, `/sitemap.xml`, `/llms.txt`, `/data/khaquon-benchmarks.csv`

## 3. Phase 1–6 Status (Honest Boundaries)

- **Phase 1–3 (Local / Site):** Code & web deliverables built; `QYM-040`/`QYM-044` human-gated while `quanyom-security/khaquon` is Private.
- **Phase 4:** Sub-2 ms local proxy benchmarked (`0.10–0.40 ms` p95); Team SaaS billing/Stripe is human-gated.
- **Phase 5:** Compliance matrix & arXiv draft exist; live Firecracker guest boot (`UNVERIFIED`), live Okta/Entra/SIEM, external pen-test, SOC 2 Type II remain external/human gates.
- **Phase 6:** Hardened A2A delegation, memory screening/quarantine, PQC agility contract, CBOM 6-mandate summary, Enterprise VPC manifests & packaging docs shipped; FIPS `ML-DSA-65` + KATs, `SPIFFE`/mTLS CA, SI/MSSP deals, grants & ARR remain human/external gates.
