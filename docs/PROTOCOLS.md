# Protocols — Khaquon (`caplane-*`)

This document lists the wire formats and protocol surfaces implemented locally, plus explicit compatibility limits and non-guarantees.

## MCP Proxy (`caplane-proxy`)

Two transports are supported:

1. **Stdio**: `caplane-proxy --stdio -- <upstream_cmd> [args...]`
   - Proxies newline-delimited JSON-RPC 2.0 messages between stdin/stdout and the upstream child process.
   - Upstream is spawned with `env_clear()` and a sanitized environment (see [ARCHITECTURE.md](ARCHITECTURE.md)). Secret-looking and injection env keys are always stripped, even if copied from the host.
   - Missing upstream binaries report an actionable error (`executable not found`, PATH/full-path guidance) and exit non-zero.
2. **Loopback Streamable HTTP**: `caplane-proxy --http-listen 127.0.0.1:<port> --upstream <http_url>`
   - Default refuses non-loopback binds; `Host`/`Origin` checked against DNS-rebinding guard.
   - `1 MiB` request body cap; `64`-level JSON depth guard; strict JSON parsing (no ambiguous encodings).
   - Flags: `--policy <path>`, `--receipt-log <path>`, `--mode shadow|enforce|lockdown`.

### MCP Protocol Version

- Targeted protocol revision: `2026-07-28` (stateless MCP stdio + Streamable HTTP surface implemented in this workspace).
- Methods exercised by integration tests include `initialize`, `tools/list`, and `tools/call`.
- **Non-guarantee:** this is a local implementation, not a claim of conformance certification against any external MCP conformance suite.

### Tool Pinning & Approvals

- Upstream tool schemas are hashed (SHA-256) and pinned; schema drift triggers a rug-pull alert/block depending on mode.
- Step-up approvals are single-use, `agent_id`-bound, short-TTL, and bound to a canonical args hash with nonce replay protection.
- **Non-guarantee:** approval authenticity depends on operator key hygiene; there is no built-in HSM requirement.

### Receipts & Evidence

- `ReceiptV2` records are Ed25519-signed, hash-chained JSONL with checkpoints and Merkle roots bound to `total_leaves`.
- `--receipt-log <path>` is append-only with `0o600` and `sync_all()` on Unix.
- `caplane-verify` validates chains offline; 1-byte payload/signature tampering, reordering, truncation, and wrong pubkey fail closed.
- SIEM/OTel record emission and HMAC-signed webhooks are outbound integrations; webhook targets are SSRF-filtered (loopback, RFC1918, link-local, metadata, reserved IPv4/IPv6 ranges, trailing dots).
- **Non-guarantee:** `ML-DSA-65` post-quantum signatures are a fail-closed stub; only Ed25519 is implemented.

## Control Plane HTTP API (`khaquon serve`)

- Loopback only. JSON responses, `Cache-Control: no-store`, strict CSP, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`.
- Static/UI routes: `GET /`, `GET /static/app.css`, `GET /static/app.js`, `GET /app.css`, `GET /app.js`, `GET /manifest.webmanifest`, `GET /health`.
- Authenticated API routes (cookie session + `X-CSRF-Token` on mutating cookie requests, or `X-Api-Key` where documented):
  - `POST /api/login`, `POST /api/logout`
  - `GET /api/status`, `GET /api/events`, `GET /api/receipts`, `GET /api/cbom`
  - `POST /api/approvals/:id/approve`, `POST /api/approvals/:id/deny`, `POST /api/approvals/decide`
  - `GET /api/compliance/soc2`, `GET /api/compliance/dpdp`, `GET /api/compliance/eu-ai-act`, `GET /api/compliance/cbom`
  - `POST /api/keys/mint`, `POST /api/kill-switch`, `POST /api/webhooks`
- RBAC: `readonly`/`approver`/`auditor`/`admin` capabilities are enforced server-side; unauthorized export/mutation fails closed with `403`.
- `.webmanifest` is served as `application/manifest+json; charset=utf-8`.

## Scanner Formats (`caplane-scan`)

- `scan --format terminal|json|sarif`
- **SARIF 2.1.0**: `version: "2.1.0"`, `runs[0].tool.driver.rules[]` with `KHAQ-*` IDs, `defaultConfiguration.level`, `shortDescription.text`, `help.text`, OWASP properties; `runs[0].results[]` with `ruleId`, `level`, `message`, `locations[].physicalLocation.artifactLocation.uri` (percent-encoded) and `region.startLine`.
- `--output <file>` writes UTF-8 **without** BOM (avoids PowerShell redirection BOM hazards). Output bytes are rejected if they start with a UTF-8 or UTF-16 BOM in tests.
- `cbom` emits CycloneDX 1.7 JSON (static heuristic; `ML-DSA-65` marked stubbed).
- `verify-skill` screens skill/instruction files for hidden Unicode and risky directives.
- `verify-receipts` delegates to receipt chain verification.

## Release Packaging

- `.github/workflows/release.yml` triggers on `v*` tags (or manual dispatch for build-only runs) and builds a 5-target matrix: `x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`, `x86_64-apple-darwin`, `aarch64-apple-darwin`, `x86_64-pc-windows-msvc`.
- Each target ships `khaquon`, `caplane-proxy`, `caplane-scan`, `caplane-verify`, `caplane-bench` in `khaquon-<os>-<arch>.tar.gz` (Unix) or `.zip` (Windows) with per-archive `.sha256` files; the release job also publishes the five flat Windows `.exe` binaries and a combined `SHA256SUMS` (verified with `sha256sum -c`; 10 artifacts, published for `v0.2.1`).
- `scripts/release.sh` stages the same five local binaries plus `SHA256SUMS` and never uploads or publishes.

## Explicit Non-Guarantees

- No live Firecracker microVM boot in protocol tests (**UNVERIFIED**).
- No FIPS-validated `ML-DSA-65` or `SPIFFE`/`mTLS` CA (**STUBBED**).
- No claim of third-party penetration testing or SOC 2 Type II attestation.
