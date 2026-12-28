# Khaquon Windows Desktop Product, Cloud API & Entitlement Blueprint

**Version:** 1.0 | **Date:** December 26, 2026 | **Baseline:** `e8c8aa1` (`v0.2.1`)
**Target:** Production-ready **Khaquon Desktop for Windows** + **Quanyom Control-Plane API** mapped 1-to-1 to the 4-tier pricing model.

---

## 1. Why Tauri v2 + Rust (Not Electron) for the Windows Product
- **In-Process Security:** Calls `caplane-scan`, `caplane-core`, `caplane-proxy`, and `caplane-receipts` directly inside `#![forbid(unsafe_code)]` Rust—zero subprocess string-injection surface.
- **Enterprise Footprint:** ~10–15 MB native `.msi` / NSIS installer using Windows built-in WebView2 (vs. 180+ MB Electron), instant startup, low RAM in Windows System Tray.
- **Zero-Telemetry Offline Core:** Community OSS works 100% offline with zero network calls and zero account required.

---

## 2. Exact Pricing-to-Feature Architecture Matrix

### Tier 1 — Community OSS (`$0 forever`, `SHIPPED · APACHE-2.0`)
| Windows App Module | Underlying Rust Crate / Logic | Security Guarantee |
| :--- | :--- | :--- |
| **Static Audit Studio** | `caplane-scan` + `verify-skill` | Drag-drop repo / `mcp.json` / `SKILL.md`; zero target execution; 0–100 score; export SARIF 2.1.0 & CycloneDX 1.7 CBOM. |
| **Local Policy Manager (`<=3` packs)** | `caplane-core` (`verify_strict`) + `caplane-policy-gen` | Edit, SHA-256 pin, and validate up to 3 local policy packs; rejects unknown fields & unimplemented `egress_allowlist`. |
| **Local Runtime Proxy & Windows Tray** | `caplane-proxy` (`127.0.0.1` loopback) + `SecretlessVault` | Start/stop local proxy from System Tray; live allow/deny event stream; ambient `.env` stripped from agent child processes. |
| **ReceiptV2 Offline Verifier** | `caplane-receipts` (`caplane-verify`) + `pqc-status` | Pick any `.jsonl` receipt chain -> verifies Ed25519 signatures + SHA-256 chain (`rc=0` pass / `rc=2` on 1-byte tamper). |
| **Local Red-Team Smoke Runner** | `scripts/run_redteam_suite.py` (Rust-wrapped runner) | Runs the verified 7-scenario local synthetic red-team suite against a local sandbox target. |

### Tier 2 — Team PLG SaaS (`$159–$319/mo` Annual | `$199–$399/mo` Monthly · `BETA WAITLIST · PLANNED`)
*Automatic Upgrade Trigger:* `shared_policy_packs > 3` OR `audited_tool_calls_30d > 100_000`.
| Capability | Desktop / CLI + Cloud API Integration | Security Guarantee |
| :--- | :--- | :--- |
| **Centralized Policy Distribution & Drift Alerts** | `POST /v1/policies/sync` -> pulls org-signed policy bundles; alerts in Windows Tray on local SHA-256 schema drift | Ed25519 bundle signature checked locally before applying; fail-closed on mismatch. |
| **CI SARIF Dashboards & PR History** | `action.yml` -> `POST /v1/sarif/ingest` -> viewable in Desktop Team tab & Web Dashboard | Strictly org-scoped via Supabase RLS; zero source-code upload (metadata + SARIF rule locations only). |
| **Managed `SecretlessVault` Connector Templates** | Signed JSON templates (GitHub, Postgres, Slack, Stripe, Linear) declaring minimal scopes & header injection rules | Templates contain **zero secret values**—secrets remain in user Windows Credential Manager / OS KMS. |
| **90-Day `ReceiptV2` Cloud Vault** | Opt-in batched upload (`POST /v1/receipts/batch`) with local copy retained | Hash-chain continuity verified server-side and client-side; cancel/downgrade NEVER locks local CLI/Desktop. |

### Tier 3 — Red-Team + RAG Pro Add-On (`+$119–$239/mo` Annual | `+$149–$299/mo` Monthly · `PLANNED ADD-ON`)
*Requires active Team PLG workspace.*
| Capability | Implementation Module | Security Guarantee |
| :--- | :--- | :--- |
| **Continuous `Khaquon Strike v1` CI Runs** | 25+ deterministic adversarial scenarios (MCP poisoning, Unicode `U+E0000`, prompt-mutation, confused-deputy SQL, A2A drift) | Mandatory `--scope` host allowlist (fails closed outside authorized targets); emits SARIF + OWASP/EU AI Act report. |
| **Retrieval Chunk Taint-Tagging & Provenance (`RAG Shield`)** | Pre-embed PII/secret redaction, vector DB tenant ACL gate, untrusted-chunk taint lock (read-only/step-up), SHA-256 chunk hash in `ReceiptV2` | Untrusted retrieved text can NEVER elevate downstream write/exec tools without explicit step-up approval. |
| **Scheduled Regression Suites** | Triggered via GitHub Actions / Team scheduler; results synced to Desktop Strike tab | Synthetic fixtures only; zero production PII stored in attack reports. |

### Tier 4 — Enterprise VPC (`$18K–$54K ACV` · `CUSTOM · VPC ROADMAP`)
| Capability | Implementation / Honest Status |
| :--- | :--- |
| **Self-Hosted K8s / VPC Endpoint Mode** | Windows Desktop switches control-plane URL to customer's private `https://khaquon.internal` (`deploy/enterprise-vpc/k8s-deployment.yaml` validated). |
| **Audit Bridge (`$2.5K–$7.5K`, 100% Creditable)** | One-click **Export Executive Audit Evidence Pack** (CBOM + SARIF + Red-Team + ReceiptV2 verification proofs) for design-partner assessments. |
| **Honest Roadmap Status View** | Displays verified live status for Okta/Entra SSO (`PLANNED`), Sentinel/QRadar/Splunk OTel (`PLANNED`), `SPIFFE`/mTLS CA (`STUBBED`), FIPS 204 `ML-DSA-65` + NIST KATs (`STUBBED`), Firecracker KVM `<50 ms p99` (`UNVERIFIED`), and SOC 2 Type II (`PLANNED`). |

---

## 3. Exact Supabase Postgres Schema (Strict RLS, Zero Cross-Tenant IDOR)

```sql
-- Enable extensions
create extension if not exists "pgcrypto";

-- 1. Organizations
create table if not exists public.organizations (
  id uuid primary key default gen_random_uuid(),
  slug text unique not null check (slug ~ '^[a-z0-9-]{3,64}$'),
  name text not null,
  plan_tier text not null default 'community' check (plan_tier in ('community','team','team_pro','enterprise_vpc')),
  billing_status text not null default 'free' check (billing_status in ('free','trialing','active','past_due','canceled')),
  grace_until timestamptz,
  created_at timestamptz not null default now()
);

-- 2. Memberships (RBAC)
create table if not exists public.memberships (
  id uuid primary key default gen_random_uuid(),
  org_id uuid not null references public.organizations(id) on delete cascade,
  user_id uuid not null,
  role text not null check (role in ('owner','admin','member','viewer')),
  created_at timestamptz not null default now(),
  unique (org_id, user_id)
);

-- 3. Scoped Hashed API Keys (SHA-256 only — NEVER store raw keys)
create table if not exists public.api_keys (
  id uuid primary key default gen_random_uuid(),
  org_id uuid not null references public.organizations(id) on delete cascade,
  name text not null,
  key_prefix text not null,
  key_sha256 text unique not null check (key_sha256 ~ '^[0-9a-f]{64}$'),
  scopes text[] not null default '{}',
  revoked_at timestamptz,
  created_at timestamptz not null default now()
);

-- 4. Policy Packs (Team PLG central distribution + SHA-256 drift tracking)
create table if not exists public.policy_packs (
  id uuid primary key default gen_random_uuid(),
  org_id uuid not null references public.organizations(id) on delete cascade,
  name text not null,
  version int not null default 1,
  policy_json jsonb not null,
  sha256 text not null check (sha256 ~ '^[0-9a-f]{64}$'),
  signature_ed25519 text,
  updated_at timestamptz not null default now(),
  unique (org_id, name)
);

-- 5. Usage Metering (PLG >3 policies / >100K calls/mo trigger)
create table if not exists public.usage_meters (
  org_id uuid not null references public.organizations(id) on delete cascade,
  period_ym text not null check (period_ym ~ '^[0-9]{4}-[0-9]{2}$'),
  policies_count int not null default 0,
  tool_calls_count bigint not null default 0,
  redteam_runs_count int not null default 0,
  updated_at timestamptz not null default now(),
  primary key (org_id, period_ym)
);

-- 6. CI SARIF Runs (Team PLG dashboard)
create table if not exists public.sarif_runs (
  id uuid primary key default gen_random_uuid(),
  org_id uuid not null references public.organizations(id) on delete cascade,
  repo_name text not null,
  commit_sha text not null,
  pr_number int,
  critical_count int not null default 0,
  high_count int not null default 0,
  findings_summary jsonb not null,
  created_at timestamptz not null default now()
);

-- 7. Billing Webhook Events (Idempotency + Audit Trail — server-side service key ONLY)
create table if not exists public.billing_events (
  id uuid primary key default gen_random_uuid(),
  provider text not null check (provider in ('paddle','lemon_squeezy','stripe','manual_vpc')),
  provider_event_id text unique not null,
  event_type text not null,
  org_id uuid references public.organizations(id),
  payload_sha256 text not null,
  processed_at timestamptz not null default now()
);

-- Enforce strict Row-Level Security on ALL tables
alter table public.organizations enable row level security;
alter table public.memberships enable row level security;
alter table public.api_keys enable row level security;
alter table public.policy_packs enable row level security;
alter table public.usage_meters enable row level security;
alter table public.sarif_runs enable row level security;
alter table public.billing_events enable row level security;

-- Helper RLS policy pattern: users only read/write rows for orgs where they hold membership
create policy "org_member_read" on public.organizations
  for select using (
    exists (select 1 from public.memberships m where m.org_id = organizations.id and m.user_id = auth.uid())
  );

create policy "policy_packs_member_read" on public.policy_packs
  for select using (
    exists (select 1 from public.memberships m where m.org_id = policy_packs.org_id and m.user_id = auth.uid())
  );

create policy "policy_packs_admin_write" on public.policy_packs
  for all using (
    exists (select 1 from public.memberships m where m.org_id = policy_packs.org_id and m.user_id = auth.uid() and m.role in ('owner','admin'))
  );

create policy "sarif_runs_member_read" on public.sarif_runs
  for select using (
    exists (select 1 from public.memberships m where m.org_id = sarif_runs.org_id and m.user_id = auth.uid())
  );

create policy "usage_meters_member_read" on public.usage_meters
  for select using (
    exists (select 1 from public.memberships m where m.org_id = usage_meters.org_id and m.user_id = auth.uid())
  );
-- NOTE: billing_events has NO user-facing RLS policy -> accessible ONLY via server-side secret key (fail-closed).
```

---

## 4. Exact API Contract & Entitlement Signing Specification

| Endpoint | Auth | Limit & Validation | Behavior & Fail-Closed Rule |
| :--- | :--- | :--- | :--- |
| `GET /api/health` | Public | None | Returns `{ ok: true, service, version, cloudTraceEnabled }`. |
| `POST /api/lead` | Public | `16 KB` cap, strict regex, SSRF blocklist | Forwards validated Audit Bridge / Beta Waitlist lead to Attio CRM + n8n + Resend; returns `{ ok: true, mode: "dry-run" }` if staging env unset. |
| `POST /api/billing-webhook` | HMAC-SHA256 (`timingSafeEqual`) | `32 KB` raw body, `provider_event_id` unique check | Fails closed (`503` if secret unset, `401` on bad sig). Updates `organizations.plan_tier` & `billing_status`. Sets 7-day `grace_until` on `payment_failed`. Never breaks local `$0` CLI on cancel. |
| `POST /v1/entitlements/verify` | Bearer hashed API key (`api_keys.key_sha256`) | `4 KB` cap | Returns Ed25519-signed short-lived entitlement envelope (`org_id`, `plan_tier`, `features[]`, `exp <= 24h`) verifiable offline by Windows Desktop & CLI. |
| `POST /v1/policies/sync` | Bearer API key (`team`+ required) | `256 KB` cap | Returns org policy packs + SHA-256 digests + drift flag; rejects >3 packs for `community` with clear HTTP `402` upgrade trigger payload. |
| `POST /v1/usage/batch` | Bearer API key | `32 KB` cap | Atomically increments `usage_meters` for current `YYYY-MM`; returns `{ threshold_exceeded: boolean, reason }` when `policies > 3` or `calls > 100_000`. |
| `POST /v1/sarif/ingest` | Bearer API key (`team`+ required) | `1 MiB` cap, SARIF 2.1.0 schema check | Extracts severity counts & rule IDs (never stores raw customer source files) into `sarif_runs`. |

---

## 5. Windows Build, Code Signing & WinGet Release Spec
1. **Installer:** Build `x86_64-pc-windows-msvc` per-user `.msi` & NSIS `.exe` via Tauri v2 (`tauri build`).
2. **Checksums:** Generate LF-normalized `SHA256SUMS` (`tr -d '\r'`).
3. **Code Signing:** Before public enterprise distribution, sign `.exe`/`.msi` via **Azure Trusted Signing** or EV/OV Authenticode certificate in GitHub Actions to eliminate Windows SmartScreen warnings.
4. **WinGet:** Update `packaging/winget/Quanyom.Khaquon.yaml`, run `winget validate --manifest ...`, and submit PR to `microsoft/winget-pkgs` **only after** `quanyom-security/khaquon` flips Public (`ST-03`).
