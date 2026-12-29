# CLAUDE.md — Quanyom / Khaquon Autonomous Production Engineering Contract

## 1. Mission & Product Identity
- **Parent Company:** Quanyom (`https://quanyom.com`, Bengaluru-first deep-tech R&D, global B2B).
- **Flagship Engine:** Khaquon (`quanyom-security/khaquon`, Apache-2.0 Rust core, `#![forbid(unsafe_code)]`).
- **Flagship Windows Product:** **Khaquon Desktop for Windows** (`apps/khaquon-desktop`, Tauri v2 + Rust workspace crates + strict CSP React/TS UI + native Windows System Tray + WinGet/MSI per-user installer).
- **Primary Priority:** Zero-vulnerability secure coding, exact API & entitlement accuracy, clean UX worth enterprise pricing, and radical technical honesty.

## 2. Authoritative 4-Tier Pricing & Feature Alignment (Source of Truth)
Every feature, UI badge, API entitlement check, and Windows app screen MUST align 1-to-1 with this commercial model:

| Tier | Annual / Monthly Price | Status Badge | Exact Entitlements & Product Capabilities |
| :--- | :--- | :--- | :--- |
| **Community OSS** | `$0 forever` | `SHIPPED · APACHE-2.0` | Full local CLI & Windows Desktop/Tray app, Rust engine, up to `3` shared policy packs locally, `caplane-scan` + CycloneDX 1.7 CBOM export, offline Ed25519 `ReceiptV2` verification (`rc=2` on tamper), local `caplane-proxy` (`<2 ms p95`), zero-upload grader, QYM-042 benchmark dataset (`CC BY 4.0`), `20`-scenario local red-team suite. **NEVER degrades on SaaS cancel or offline mode.** |
| **Team PLG SaaS** | `$159–$319/mo` annual (`$199–$399/mo` monthly) | `BETA WAITLIST · PLANNED` | Triggered at **`>3` shared policy packs** OR **`>100,000` audited calls/mo**. Centralized policy distribution & drift alerts, CI SARIF dashboards & PR history, managed `SecretlessVault` connector templates, 90-day `ReceiptV2` vault, RBAC. Live MoR checkout enabled ONLY after entity/legal gates (`QYM-055`/`056`). |
| **Red-Team + RAG Pro Add-On** | `+$119–$239/mo` annual (`+$149–$299/mo` monthly) | `PLANNED ADD-ON` | Requires Team PLG workspace. Continuous `Khaquon Strike v1` CI regression runs (25+ deterministic scenarios), retrieval chunk taint-tagging & provenance policies (`Khaquon RAG Shield`), scheduled prompt-mutation & confused-deputy suites. |
| **Enterprise VPC** | `$18K–$54K ACV` | `CUSTOM · VPC ROADMAP` | Self-hosted Kubernetes/VPC deployment (`deploy/enterprise-vpc/`), founder-led architecture & deployment review, Audit Bridge (`$2.5K–$7.5K`) 100% creditable toward Year-1 VPC. Roadmap items (keep honestly labeled until verified): Okta/Entra SSO, Sentinel/QRadar/Splunk OTel, `SPIFFE`/mTLS CA, FIPS 204 `ML-DSA-65` + NIST KATs, SOC 2 Type II, bare-metal Firecracker KVM (`<50 ms p99`). |

## 3. Autonomous Decision-Making Protocol (How Claude Decides Without Waiting)
When building or fixing features, make engineering decisions automatically using this priority order:
1. **Security & Fail-Closed First:** Default deny on every policy, IPC command, CORS/Origin header, webhook signature, and DB RLS rule. Never bypass a security check to make a build green.
2. **Reuse Before Reinvent:** Call existing workspace crates (`caplane-scan`, `caplane-core`, `caplane-proxy`, `caplane-receipts`) directly from Tauri Rust commands—never shell out to untrusted strings or duplicate parsing logic in TypeScript.
3. **Zero-Leak Discipline:** Plaintext secrets never enter agent environments, browser `localStorage`, Tauri frontend state, logs, or Git. Use Windows DPAPI / OS Credential Manager or `SecretlessVault` egress-only injection.
4. **No-Loop Verification:** Cap automated fix attempts at **2 retries per failing check**. If still failing on attempt 2, STOP, preserve workspace state, and report exact root cause + minimal decision options.
5. **Human Gates (ALWAYS Pause Before Executing):**
   - Flipping `quanyom-security/khaquon` from Private -> Public
   - Live production deploys/DNS changes (never touch Zoho/Google Workspace `MX`, `SPF`, `DKIM`, `DMARC`)
   - Publishing external GitHub PRs (`winget-pkgs`, `awesome-*`), social posts, emails, grant portals, or enabling live payment collection.

## 4. Hard Protected Paths (NEVER Read, Edit, Stage, or Delete)
- `C:\dev\caplane` (`/mnt/c/dev/caplane`)
- `/engagements/`
- `sync_notion.py`
- `.env.local` (and any `.env` containing live keys)
- `.vercel/`
- `dataset-qym-042`
- **Git Rule:** NEVER run `git add -A`, `git add .`, or `git push --force`. Always stage explicit tracked file paths.

## 5. Secure Coding Standards (Mandatory Zero-Vulnerability Checklist)
- **Rust (`#![forbid(unsafe_code)]`):** Zero `unsafe` blocks; zero `.unwrap()`/`.expect()` on untrusted input; strict `serde(deny_unknown_fields)` on policies and IPC payloads; bounded payload sizes (`<= 1 MiB` proxy, `<= 16 KB` lead API, `<= 32 KB` webhook); constant-time signature comparisons (`subtle` / `crypto.timingSafeEqual`).
- **Windows Specifics:**
  - Never write UTF-8 BOM JSON from PowerShell 5.1 (always use UTF-8 without BOM).
  - Always normalize `SHA256SUMS` to LF (`tr -d '\r'`).
  - Handle Windows `.cmd` shims (`npx.cmd`) without `cmd /C` shell interpolation; preserve minimal OS env (`PATH`, `SystemRoot`, `ComSpec`) inside `SecretlessVault`.
  - Tauri v2 IPC: explicit per-command capability scopes (`src-tauri/capabilities/`), strict CSP (`default-src 'self'; script-src 'self'; connect-src 'self'`), zero `shell:allow-execute` wildcards, zero `dangerouslySetInnerHTML`/`innerHTML`/`eval`/`Math.random()` for IDs.
- **Cloud APIs & Postgres:** Strict Supabase RLS on every table (`USING (org_id IN (...))`), parameterized SQL only, idempotency unique key on `billing_events.provider_event_id`, HTTPS-only SSRF private-IP blocklist (`127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16`, `::1`), zero secrets prefixed with `VITE_` or `PUBLIC_`.

## 6. Mandatory Verification Gates (Run Before Claiming Done)
### Rust & Windows Desktop Repo (`khaquon-public`):
1. `cargo fmt --all -- --check`
2. `cargo clippy --workspace --all-targets -- -D warnings`
3. `cargo test --workspace` (baseline: `313/313`, including `khaquon-desktop-core`)
4. `cargo test -p caplane-sandbox --features wasm` (`4/4`)
5. `python scripts/run_redteam_suite.py` (`20/20`)
6. `cargo audit --no-yanked -D warnings`
7. `gitleaks detect --no-git -s .`
8. Windows installer check: `winget validate --manifest packaging/winget/DRAFT_ONLY_Quanyom.Khaquon.yaml` + LF `SHA256SUMS` check.

### Web & Control-Plane Repo (`quanyom-ui`):
1. `npm run lint && npm run build`
2. Static sink scan: zero `dangerouslySetInnerHTML`, `innerHTML`, `eval(`, `new Function`, `AIza`, `sk-`, `sb_secret_`.
3. Zero-telemetry check: `/grade` and `/dashboard` keep `excludeTelemetry={true}` (0 external requests); GEO hubs (`/rules/*`, `/integrations/*`, `/dataset`, `/benchmarks`, `/legal/*`) ship `0 KB` client JS.
4. `gitleaks detect --no-git -s .`

## 7. Honesty Invariant (Never Overclaim)
Never claim "100% secure." Keep these labeled `UNVERIFIED`, `STUBBED`, or `PLANNED` until verified artifacts exist:
- Firecracker/libkrun KVM guest boot (`<50 ms p99`)
- FIPS 204 `ML-DSA-65` + NIST KATs
- `SPIFFE`/mTLS CA wiring
- Live Okta/Entra SSO & Sentinel/QRadar/Splunk ingestion
- External third-party pentest & SOC 2 Type II
- Live MoR billing (until entity/GST/legal `QYM-055`/`056` are complete)
