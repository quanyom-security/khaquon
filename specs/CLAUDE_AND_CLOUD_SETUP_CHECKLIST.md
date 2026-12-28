# Claude Pro + Cloud Automation Setup Checklist (10/10 Turnkey)

## Step 1 — Claude Pro Settings (Do First)
1. **Settings -> Privacy:** Turn **OFF** "Help improve Claude" (Model training opt-out).
2. **Settings -> Capabilities:** Enable Artifacts, Code Execution & File Creation, Web Search, Research, Memory, Skills, Claude in Chrome, Claude for Google Workspace (beta).
3. **Settings -> Your Claude:** Paste the Global Instructions from `CLAUDE.md` Sections 1–4 & 7.
4. **Windows Cowork VM Fix (PowerShell Admin):**
   ```powershell
   sc config CoworkVMService start= auto
   sc start CoworkVMService
   ```
5. **Install Claude Code (Both Native Windows + WSL 2 Kali):**
   - PowerShell: `irm https://claude.ai/install.ps1 | iex`
   - WSL 2 Kali: `curl -fsSL https://claude.ai/install.sh | bash`

## Step 2 — Plugins & Connectors Permission Matrix
| Plugin / Connector | Purpose | Required Permission Mode |
| :--- | :--- | :--- |
| **SEO Skills** (`v0.3.0`) | Search Console, GEO, keywords, `/rules/*` | **`Always ask`** (restrict to Web/SEO Project) |
| **Firecrawl** | Competitor & SERP research | `Needs approval` |
| **Netlify** & **Vercel** | Build/log inspection & preview deploys | Read: `Needs approval` · **Deploy/Env/DNS: `Always ask`** |
| **Supabase** | Wave 3 Postgres RLS, schema & SQL checks | Read: `Needs approval` · **Migrations/Writes: `Always ask`** |
| **Playwright** + **Claude in Chrome** | E2E QA, zero-telemetry `/grade` check, CSP check | `Needs approval` |
| **Superpowers** | TDD & verification-first engineering | `Always allow` |
| **Windows-MCP** | Automated GUI testing of Khaquon Windows App | **`Always ask`** |
| **Google Workspace** (Drive/Docs/Sheets/Gmail/Cal) | Founder OS Sheet & `QYM-041` scheduling | Read: `Needs approval` · **Send/Edit: `Always ask`** |
| **Attio CRM** + **n8n** (Custom Connectors) | Lead -> CRM -> Sheet automation | Read: `Needs approval` · **Write/Delete: `Always ask`** |

## Step 3 — 3 Isolated Claude Projects (Zero Context Pollution)
1. **`Quanyom — Core Engine & Windows App`:** Upload `Quanyom_Khaquon_DevSecOps_Architecture_Blueprint.docx`, `specs/WINDOWS_PRODUCT_AND_ENTITLEMENT_BLUEPRINT.md`, `docs/ARCHITECTURE.md`, `docs/THREAT_MODEL.md`, `docs/ops/STATE.json`.
2. **`Quanyom — Web, SEO & Pricing OS`:** Upload `Quanyom_Khaquon_DevSecOps_Architecture_Blueprint.docx`, `Deep-Tech Pull Venture Strategy.pdf`, `src/data/verifiedData.ts`, pricing screenshot.
3. **`Quanyom — Founder Ops & Grants`:** Upload `Kedharnath All-in-One Execution Guide`, `Company Goals & Charter` CSV, `Subtasks & Step-by-Step` CSV.

## Step 4 — Cloud Infrastructure & Secrets Setup (Zero-Leak Order)
Never prefix secrets with `VITE_` or `PUBLIC_`. Put them ONLY in **GCP Secret Manager** (Cloud Run) or **Netlify/Vercel Secret Env Vars**:
1. **Google Cloud (`GOOGLE_CLOUD_PROJECT`):** Create project `quanyom-prod`, enable Cloud Run, Artifact Registry, Cloud Build, Cloud Trace, Secret Manager, Cloud CDN.
2. **Supabase (`SUPABASE_URL`, `SUPABASE_SERVICE_ROLE_KEY`):** Create project, run SQL migration from `specs/WINDOWS_PRODUCT_AND_ENTITLEMENT_BLUEPRINT.md`, verify RLS enabled on all 7 tables.
3. **CRM, Ops & Email (`ATTIO_API_KEY`, `N8N_WEBHOOK_URL`, `RESEND_API_KEY`):** Wire `/api/lead` -> Attio + n8n (Founder OS Sheet + alert) + Resend (`reviews@quanyom.com`).
4. **Billing (`BILLING_WEBHOOK_SECRET`):** Generate dummy 32-byte hex staging secret (`openssl rand -hex 32`) today so webhook fails closed; swap in live Paddle/Lemon Squeezy signing secret ONLY after Wave 3 entity/GST/legal (`QYM-055`/`056`) are signed off.
5. **Corporate Email Gate (URGENT — Due Dec 31, 2026):** Renew Zoho Mail or complete Google Workspace cutover cleanly; NEVER break MX/SPF/DKIM/DMARC.

## Step 5 — 3 Cloud Scheduled Tasks (`/schedule` in Claude Cowork)
- **Mon 9:00 AM IST:** Weekly SEO Skills + GEO + Pull Metrics Digest (`quanyom.com` + GSC + GitHub/GHCR pulls).
- **Wed 10:00 AM IST:** MCP / AI Security CVE Radar (new attacks -> `Khaquon Strike` & `/rules/*` drafts).
- **Fri 6:00 PM IST:** Founder OS Weekly Rollup (maps completed `ST-01`..`ST-34`, `QYM-041` count, blockers for Kedharnath & Harindhranath).
