# Integrations — Khaquon (`caplane-*`)

Khaquon is designed to sit beside existing MCP clients, CI pipelines, SIEMs, and compliance workflows. Everything listed here is local-first and opt-in; none of these integrations are required to run the scanner or the verifier.

## MCP Clients & Agent Frameworks

- **Stdio proxy:** wrap an existing MCP server command:
  `caplane-proxy --stdio -- <upstream_cmd> [args...]`
  The upstream inherits only sanitized runtime environment keys; vault secrets stay in the proxy/`SecretlessVault` path. A variable named with `--pass-env` (which `wrap-config` adds for each name in a server's `env` block) does reach the upstream, secrets included, so a wrapped server is not secretless.
- **Loopback HTTP proxy:** point an MCP HTTP client at `http://127.0.0.1:<port>` while `caplane-proxy --http-listen 127.0.0.1:<port> --upstream <http_url>` enforces policy, approvals, and receipts.
- **Modes:** `shadow` (observe + receipt), `enforce` (block policy violations), `lockdown` (deny by default; only explicitly allowed calls pass).
- **Non-guarantee:** MCP client/server behavior varies; test against your pinned client and server versions.

## CI / Pre-Commit Gates

```bash
# Offline-first scan with SARIF 2.1.0 output (clean UTF-8 without BOM)
caplane-scan scan . --format sarif --fail-on high --output scan.sarif

# Scan with opt-in noise reduction (records skipped paths in skipped_reasons)
caplane-scan scan . --exclude-tests-docs --fail-on high --output scan.sarif

# Verify an agent skill/instruction file before loading it
caplane-scan verify-skill path/to/SKILL.md

# Offline receipt chain verification (V2)
caplane-verify receipts.jsonl --v2 --session <session-id> --pubkey <hex>

# Local release artifact staging (5 binaries + SHA256SUMS; no publish)
./scripts/release.sh dist
```

- **SARIF upload:** `scan.sarif` is SARIF 2.1.0 with `KHAQ-*` rule metadata; upload handling stays in your CI provider.
- `--online-osv` is disabled by default; enabling it requires explicit opt-in and outbound network access from the CI job.
- **Non-guarantee:** `caplane-scan` is a heuristic static scanner, not a compiler-level proof of safety.

## SIEM / OpenTelemetry / Webhooks

- `caplane-proxy` emits SIEM/OTel-formatted records derived from `ReceiptV2` events.
- Webhook receivers must be configured explicitly; endpoints are validated by the SSRF-safe HMAC webhook module (loopback, private, link-local, metadata, and reserved ranges are rejected; trailing-dot normalization is checked).
- `caplane-server` exposes `webhookRules` in `/api/status` and accepts `POST /api/webhooks` under RBAC/CSRF rules.
- **Non-guarantee:** delivery semantics (retry, ordering, at-least-once) depend on the receiving system; receipts are the source of truth.

## Control Plane & Compliance Exports

- `khaquon serve --bind 127.0.0.1:8484` starts the loopback UI/API.
- Roles: `admin`, `approver`, `auditor`, `readonly`; session cookies are `HttpOnly; SameSite=Strict` with `Secure` behind TLS-terminating `X-Forwarded-Proto: https`.
- Read-only compliance endpoints:
  - `GET /api/compliance/soc2` (SOC 2 CC6/CC7 evidence export)
  - `GET /api/compliance/dpdp` (India DPDP 72-hour breach schema template)
  - `GET /api/compliance/eu-ai-act` (EU AI Act Art. 15 mapping)
  - `GET /api/compliance/cbom` (CycloneDX 1.7 CBOM; requires `cbom_root` config)
- **Non-guarantee:** these are evidence/template exports. They do **not** constitute SOC 2 Type II attestation, legal advice, or regulatory certification. Human counsel/auditor review is required.

## Sandbox & Policy Generation

- `caplane-sandbox`: fail-closed `IsolationLevel`/`enforce_min_isolation`, strict argv/egress validators, Wasmtime adapter behind `--features wasm`, Firecracker/KVM adapter behind `--features kvm`.
- `caplane-policy-gen`: derives least-privilege policy diffs from verified signed shadow `ReceiptV2` JSONL; human review is required before enforcing generated policies.
- **Non-guarantee:** live Firecracker guest boot is **UNVERIFIED**; only configuration and gate logic are locally tested.

## Deployment Artifacts

- `Dockerfile` (non-root `uid=10001`), `docker-compose.yml`, `systemd/` unit templates, `.github/workflows/ci.yml`, and `.github/workflows/release.yml` (5-target matrix on `v*` tags).
- `scripts/e2e_launch_verify.py` exercises the five release binaries, server CSP/auth/Host/413/CSRF flows, proxy allow/rug-pull/secret-env block, verifier tamper detection, scanner self-test/scan/cbom, and benchmark smoke run locally.

## External Gates Before Production

The following remain **unverified/stubbed/planned** and must not be represented as delivered:

- Independent third-party penetration test and cross-vendor security audit.
- FIPS-validated `ML-DSA-65` + NIST KATs (currently fail-closed stub).
- Live Firecracker/libkrun guest boot with signed kernel/rootfs artifacts.
- `SPIFFE`/`mTLS` CA wiring (currently stubbed).
- SOC 2 Type II attestation.
- Continuous fuzzing (`cargo-fuzz`) across the full parser surface and broader SAST coverage.
