# Enterprise VPC, SI/MSSP & Non-Dilutive Funding Packaging (`Phase 6`)

> **Status: packaging and planning document — not evidence of sales, partnerships, certifications, or awards.** No enterprise customers, ARR, signed SI/MSSP partners, cloud credits, or patent rebates are claimed. All commercial, legal, and external-account actions remain human-gated.

## 1. Enterprise VPC tier (target band `$18K–$54K` ACV — planning only)

**What the local workspace actually ships today**

- Hardened Kubernetes reference blueprint in `deploy/enterprise-vpc/` (not deployed to a live cluster or customer VPC): non-root `uid=10001`, read-only root filesystem, dropped capabilities, `RuntimeDefault` seccomp, restricted Pod Security labels, explicit `--allow-non-loopback` + scoped `--allowed-host` Service-DNS allowlist (+ optional exact `--allowed-origin`), TCP probes, fail-closed empty policy ConfigMap (unknown fields/versions rejected, non-empty `egress_allowlist` refused), non-optional KMS/HSM secret reference, and default-deny NetworkPolicy (ingress only TCP `8585` from same-namespace pods; egress DNS + same-namespace upstream only; metadata `169.254.169.254/32` never allowed). Caller identity is client-asserted and A2A replay/parent state is per-process.
- `caplane-proxy`: stateless MCP proxy with tool-schema pinning, single-use approvals, taint/temporal gates, memory-write screening + bounded quarantine ledger (SHA-256 correlation fingerprint, not a confidentiality control) with redacted args in memory-rejection receipts, Ed25519 hash-chained `ReceiptV2` receipts, SIEM/OTel JSONL export, Host/Origin port guard and `application/json` enforcement on `POST /mcp`.
- `caplane-receipts` / `caplane-verify`: offline receipt-chain verification; `caplane-receipts::pqc` defines the non-downgradeable hybrid policy contract. **`ML-DSA-65` verification fails closed** until a FIPS-validated module and pinned NIST KATs exist.
- `caplane-scan`: offline static scan, CycloneDX 1.7 CBOM with additive `pqcComplianceSummary` (policy references only; `static-heuristic-not-certification`, `legal-applicability: not-assessed`; citations unverified and static matches may self-match scanner rules/comments/tests — triage required).

**External gates still required before an Enterprise VPC offer can be sold as compliant**

| Gate | Current status |
| :--- | :--- |
| FIPS 140-3 validated `ML-DSA-65` module + NIST ACVP/KAT vectors | `STUBBED` (fail-closed) — human/external |
| Live `SPIFFE`/mTLS CA wiring | `STUBBED` — external |
| Live Firecracker guest boot | `UNVERIFIED` — no binary/signed kernel/rootfs here |
| Independent third-party penetration test & cross-vendor audit | Not performed — human gate |
| SOC 2 Type II attestation | Not performed — human gate |
| Production KMS/HSM + signed image digest + customer cluster rollout | Not performed — human/account gate |
| Customer contracts, pricing commitments, ARR | None — human gate |

## 2. SI/MSSP channel partner kit (channel status: **NOT ACTIVE**)

**Enablement assets available in this repo**

- Architecture and threat model: `docs/ARCHITECTURE.md`, `docs/THREAT_MODEL.md`.
- Deployment blueprint + hardening checklist: `deploy/enterprise-vpc/README.md`.
- Control-vs-gap matrix for scoping: `docs/COMPLIANCE_PACKS.md`.
- Verification tooling: `caplane-verify`, `caplane-scan self-test`, `caplane-scan verify-receipts`, `scripts/run_redteam_suite.py`.
- Evidence format docs: `docs/PROTOCOLS.md`, `docs/INTEGRATIONS.md`.

**Partner onboarding checklist (to be executed under human gate)**

1. Execute mutual NDA and partner agreement (legal review required).
2. Agree support/SLA boundaries — no 24/7 SLA is offered or implied by this repository.
3. Train partner staff on the honest maturity matrix (what is local-tested vs `STUBBED`/`UNVERIFIED`/planned).
4. Provision partner sandbox from a signed release with pinned digests; never share production signing keys.
5. Define escalation + disclosure path consistent with coordinated disclosure (`docs/adr/0011-phase6-a2a-memory-pqc-agility.md` non-guarantees).
6. Track pipeline in the founder CRM; do not represent partner interest as active channel or revenue.

**Current verified channel count:** `0` signed SI/MSSP agreements, `0` partner-attributed revenue. Target metrics in the roadmap (`>=88` Team + `>=18` Enterprise VPC accounts, `~$963.7K ARR`, active SI/MSSP channel) are goals, **not** results.

## 3. Non-dilutive credits, grants & patent rebates (status: **NOT APPLIED**)

| Program (roadmap reference) | Target (unverified planning figure) | Status |
| :--- | :--- | :--- |
| Google Cloud startup credits | up to `$350K` (roadmap figure; verify current terms) | Not applied — human gate |
| Microsoft for Startups Azure credits | up to `$150K` (roadmap figure; verify current terms) | Not applied — human gate |
| Startup India / DPIIT recognition | eligibility unverified | Not applied — legal/founder gate |
| Karnataka patent subsidy / rebate | eligibility and amount unverified | Not applied — legal/founder gate |

Do not submit applications, create accounts, accept terms, or publish eligibility/amount claims without explicit human approval and primary-source verification.
