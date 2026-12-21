# Architecture — Khaquon (`caplane-*`)

Khaquon is a local-first, fail-closed security plane for MCP servers, AI agents, and tool-execution pipelines. It is a single Rust workspace (edition 2021, Apache-2.0, `[workspace.lints.rust] unsafe_code = "forbid"`) that compiles to five release binaries plus library crates.

## Release Binaries

| Binary | Crate | Role |
|---|---|---|
| `khaquon` | `caplane-server` | Loopback control-plane UI + API (`khaquon serve`) |
| `caplane-proxy` | `caplane-proxy` | MCP stdio and loopback Streamable HTTP enforcement proxy |
| `caplane-scan` | `caplane-scan` | Offline-first scanner, CycloneDX 1.7 CBOM, skill verifier, receipt verifier |
| `caplane-verify` | `caplane-receipts` | Offline Ed25519 `ReceiptV2` chain verifier |
| `caplane-bench` | `caplane-bench` | Reproducible in-process and loopback HTTP benchmark |

Supporting library crates: `caplane-core` (canonicalization, typed arg schemas, hidden-Unicode hygiene, taint/temporal `Gate`), `caplane-sandbox` (fail-closed isolation gates and adapters), `caplane-policy-gen` (shadow-receipt policy diff generator).

## Data Flow (Fail-Closed)

1. **Ingress** — an agent/tool call arrives at `caplane-proxy` over stdio JSON-RPC or loopback Streamable HTTP with a `1 MiB` body cap and `64`-level JSON depth guard.
2. **Identity & session** — PKCE S256, EdDSA JWT, `Host`/`Origin` DNS-rebinding guard, session/rate/budget state.
3. **Canonicalize & screen** — `caplane-core` strict JSON canonicalizer rejects ambiguous encodings; hidden Unicode (Bidi controls, tag characters, zero-width) is screened before policy evaluation.
4. **Policy Gate** — typed argument schemas (`PathWithinRoot`, `UrlAllowlist`, `SqlGuard`, `BoundedInt`, `EnumSet`), per-session taint/temporal gate, tool-schema SHA-256 pinning, kill switch, circuit breaker.
5. **Approvals** — high-risk calls require single-use, `agent_id`-bound, short-TTL step-up approval with canonical args hash and nonce replay protection.
6. **Egress** — upstream child processes are started with `env_clear()` and an explicit allowlist that always strips secret-looking and injection keys via `SecretlessVault::build_sanitized_command`. Only minimal non-secret host runtime keys (`PATH` on all platforms; `SystemRoot`, `WINDIR`, `ComSpec`, `PATHEXT`, `TEMP`, `TMP` on Windows) are propagated for ordinary child processes.
7. **Evidence** — Ed25519 hash-chained `ReceiptV2` JSONL (append-only, `0o600` on Unix, `sync_all()`), SIEM/OTel record emission, optional HMAC-signed SSRF-safe webhooks.

## Control Plane (`khaquon serve`)

- Binds loopback only (`bind_loopback` rejects non-loopback addresses).
- Strict CSP on every response: `default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`.
- Embedded UI (`crates/caplane-server/src/ui.rs`) has no inline scripts/styles, no external CDN/fonts, no `innerHTML`/`outerHTML`/`insertAdjacentHTML`/`document.write`/`eval`/`new Function`, no `localStorage` secret storage, and renders exclusively with `createElement` + `textContent`.
- Routes: `/`, `/static/app.css`, `/static/app.js`, `/app.css`, `/app.js`, `/manifest.webmanifest`, `/health`, plus `/api/*`.
- Auth: hashed `khq_` API keys (SHA-256 at rest, shown once), `HttpOnly; SameSite=Strict` cookie sessions (automatic `Secure` behind `X-Forwarded-Proto: https`), CSRF token on mutating cookie routes, RBAC roles `admin`, `approver`, `auditor`, `readonly`.
- Request hardening: single `Host`/`Origin`/`Content-Length`, no `Transfer-Encoding`, per-IP auth rate limits, bounded headers/bodies, fail-closed errors.

## Scanner (`caplane-scan`)

- Read-only, offline by default (`--online-osv` disabled by default), bounded non-symlink file reads.
- Outputs terminal, JSON, and SARIF 2.1.0 (`--format sarif`, UTF-8 without BOM via `--output`). SARIF rules carry `KHAQ-*` IDs, default levels, short descriptions, help text, percent-encoded `artifactLocation.uri`, and OWASP properties.
- Secret redaction is applied across terminal, JSON, and SARIF outputs.
- CycloneDX 1.7 Agent-CBOM over components detected in repository files; labels are static heuristic observations.

## State & Trust Boundaries

- `caplane-server` holds in-memory control-plane state (fleet inventory, pending approvals, events, receipts, webhook rules) behind `Arc<Mutex<...>>`; there is no default multi-tenant persistence.
- `caplane-scan` consumes untrusted repos/configs/lockfiles; `caplane-proxy` consumes untrusted MCP messages; `caplane-server` consumes operator browser input over loopback. Details and explicit non-guarantees live in [THREAT_MODEL.md](THREAT_MODEL.md).

## Explicit Non-Guarantees / Stubs

- FIPS-validated `ML-DSA-65` + NIST KATs: **STUBBED** (fail-closed).
- `SPIFFE`/`mTLS` CA wiring: **STUBBED**.
- Live Firecracker guest boot: **UNVERIFIED** (config/gates tested only).
- Independent third-party pentest and SOC 2 Type II: **not performed / planned**, not claimed.
- Compromised host OS/kernel/root attacker, compromised DB roles, and complete DLP/prompt-injection prevention are out of scope.
