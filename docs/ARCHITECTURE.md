# Architecture — Khaquon (`caplane-*`)

Khaquon is a local-first, fail-closed security plane for MCP servers, AI agents, and tool-execution pipelines. It is a single Rust workspace (edition 2021, Apache-2.0, `[workspace.lints.rust] unsafe_code = "forbid"`) that compiles to five release binaries plus library crates.

## Release Binaries

| Binary | Crate | Role |
|---|---|---|
| `khaquon` | `caplane-server` | Loopback control-plane UI + API (`khaquon serve`) |
| `caplane-proxy` | `caplane-proxy` | MCP stdio and Streamable HTTP enforcement proxy (loopback by default; non-loopback requires `--allow-non-loopback`), A2A delegation verifier, memory-write screening |
| `caplane-scan` | `caplane-scan` | Offline-first scanner, CycloneDX 1.7 CBOM with PQC mandate summary, `pqc-status`, skill verifier, receipt verifier |
| `caplane-verify` | `caplane-receipts` | Offline Ed25519 `ReceiptV2` chain verifier |
| `caplane-bench` | `caplane-bench` | Reproducible in-process and loopback HTTP benchmark |

Supporting library crates: `caplane-core` (canonicalization, typed arg schemas, hidden-Unicode hygiene, taint/temporal `Gate`), `caplane-sandbox` (fail-closed isolation gates and adapters), `caplane-policy-gen` (shadow-receipt policy diff generator).

## Data Flow (Fail-Closed)

1. **Ingress** — an agent/tool call arrives at `caplane-proxy` over stdio JSON-RPC or Streamable HTTP (loopback `127.0.0.1` by default; other bind addresses require explicit `--allow-non-loopback`) with a `1 MiB` body cap and `64`-level JSON depth guard.
2. **Identity & session** — the proxy does not authenticate callers (`caplane-proxy::auth` has EdDSA JWT and PKCE S256 checks as library code that the proxy does not call). `Host`/`Origin` DNS-rebinding guard (`localhost`/`127.0.0.1` plus explicit validated `--allowed-host` hostnames; `Origin` must be plain-HTTP same-origin with the validated `Host` including port, or an explicit exact `--allowed-origin`; cross-port origins rejected), session/rate/budget state. `POST /mcp` requires `Content-Type: application/json`. A2A delegation calls use `ProxyEngine::handle_delegated_tool_call`: `A2aDelegationVerifier` checks the `verify_strict` Ed25519 signature over a `CAPLANE-A2A-V1\0` length-prefixed preimage, rejects weak/small-order keys, checks the trusted caller key registry, TTL `<= 1h`, hop range `1..=8`, lineage/binding/scope attenuation, scope→tool authorization, multi-hop parent linkage against previously verified envelopes, and a bounded single-use replay cache with expiry pruning; the call binding checks target agent, session, signed tool, and canonical args before consuming the nonce. Replay/parent state is per-process.
3. **Canonicalize & screen** — `caplane-core` strict JSON canonicalizer rejects ambiguous encodings; hidden Unicode (Bidi controls, tag characters, zero-width) is screened before policy evaluation. For persistent memory-write tools (tokenized `memory`/`memories`/`remember`/observations/entities name variants, including camelCase and `:`/`.`/`-`/`/` separators), `screen_memory_write` enforces a `64 KiB` cap, homoglyph/punctuation/JSON-leaf views, injection phrases, and credential markers; rejections are recorded in a bounded `MemoryQuarantineLedger` (domain-separated SHA-256 correlation fingerprint + reason code only — not a confidentiality control), and memory-rejection receipts store redacted args metadata instead of raw canonical args.
4. **Policy Gate** — typed argument schemas (`PathWithinRoot`, `UrlAllowlist`, `SqlGuard`, `BoundedInt`, `EnumSet`), per-session taint/temporal gate, tool-schema SHA-256 pinning, kill switch, circuit breaker. The taint part engages only for tools declared in the policy's `untrusted_sources` (see [PROTOCOLS.md](PROTOCOLS.md#untrusted-sources-taint-lock)).
5. **Approvals** — high-risk calls require single-use, `agent_id`-bound, short-TTL step-up approval with canonical args hash and nonce replay protection.
6. **Egress** — upstream child processes are started with `env_clear()` and an explicit allowlist that always strips secret-looking and injection keys via `SecretlessVault::build_sanitized_command`; the exception is a variable named with `--pass-env`, which is forwarded even when it holds a secret. Only minimal non-secret host runtime keys (`PATH` on all platforms; `SystemRoot`, `WINDIR`, `ComSpec`, `PATHEXT`, `TEMP`, `TMP` on Windows) are propagated for ordinary child processes.
7. **Evidence** — Ed25519 hash-chained `ReceiptV2` JSONL (append-only, `0o600` on Unix, `sync_all()`). The proxy also keeps the latest SIEM and span records in memory (at most 10,000 of each), but SIEM/OTel export and HMAC-signed webhooks are library code it does not wire: it sends neither anywhere. `caplane-receipts::pqc` defines the non-downgradeable hybrid signature contract (`MlDsa65`/hybrid fail closed as `STUBBED`).

## Control Plane (`khaquon serve`)

- Binds loopback only (`bind_loopback` rejects non-loopback addresses).
- Strict CSP on every response: `default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`.
- Embedded UI (`crates/caplane-server/src/ui.rs`) has no inline scripts/styles, no external CDN/fonts, no `innerHTML`/`outerHTML`/`insertAdjacentHTML`/`document.write`/`eval`/`new Function`, no `localStorage` secret storage, and renders exclusively with `createElement` + `textContent`.
- Routes: `/`, `/static/app.css`, `/static/app.js`, `/app.css`, `/app.js`, `/manifest.webmanifest`, `/health`, plus `/api/*`.
- Auth: hashed `khq_` API keys (SHA-256 at rest, shown once), `HttpOnly; SameSite=Strict` cookie sessions (automatic `Secure` behind `X-Forwarded-Proto: https`), CSRF token on mutating cookie routes, RBAC roles `admin`, `approver`, `auditor`, `readonly`.
- Request hardening: single `Host`/`Origin`/`Content-Length`, no `Transfer-Encoding`, per-IP auth rate limits, bounded headers/bodies, fail-closed errors.

## Proxy HTTP Hardening

- `Host`/`Origin` guard: `Host` must be an allowed host (strict host/port syntax, IPv6 brackets validated); `Origin`, when present, must be plain-HTTP same-origin with the request `Host` host and effective port or an explicitly configured exact origin. `--allowed-host` never synthesizes bare origins; `--allowed-origin` validates and normalizes exact `scheme://host[:port]` values.
- `POST /mcp` requires `Content-Type: application/json` (parameters such as `charset` allowed); missing or other media types return `415`.
- Policy JSON loader: `#[serde(deny_unknown_fields)]`, `version == 1` enforced at load, and non-empty unimplemented `egress_allowlist` rejected fail-closed.

## Scanner (`caplane-scan`)

- Read-only, offline by default (`--online-osv` disabled by default), bounded non-symlink file reads.
- Outputs terminal, JSON, and SARIF 2.1.0 (`--format sarif`, UTF-8 without BOM via `--output`). SARIF rules carry `KHAQ-*` IDs, default levels, short descriptions, help text, percent-encoded `artifactLocation.uri`, and OWASP properties.
- Secret redaction is applied across terminal, JSON, and SARIF outputs.
- CycloneDX 1.7 Agent-CBOM over components detected in repository files; labels are static heuristic observations. An additive `pqcComplianceSummary` maps observations to six policy references (OMB M-26-15, CNSA 2.0, NIST IR 8547, EU, UK NCSC, India CII) labelled `static-heuristic-not-certification` with `legal-applicability: not-assessed`; caveat notes citations are unverified roadmap references requiring primary-source confirmation and that matches can include the scanner's own rules/comments/test fixtures (triage required).
- `pqc-status` reports honest post-quantum readiness (`ed25519` active; `fips_validated: false`; `nist_kats_pinned: false`; `downgrade_permitted: false`).

## Deployment Blueprint (`deploy/enterprise-vpc/`)

- Hardened Kubernetes reference manifests (`Namespace`, fail-closed empty `ConfigMap` policy, `Deployment`, `Service`, default-deny `NetworkPolicy`): restricted Pod Security labels, non-root `uid=10001`, read-only root filesystem, dropped capabilities, `RuntimeDefault` seccomp, no ambient service-account token, explicit `--allow-non-loopback` + Service-DNS `--allowed-host` allowlist, TCP probes, non-optional KMS/HSM secret reference, NetworkPolicy ingress only on TCP `8585` from same-namespace pods, and DNS + same-namespace upstream egress only (link-local metadata never allowed).
- **Reference only:** syntax-checked locally; not deployed to a live Kubernetes cluster or customer VPC. Caller identity (`agent_id`/`session_id`) is client-asserted (no built-in HTTP auth; `SPIFFE`/mTLS `STUBBED`), and A2A replay/parent state is per-process across replicas.

## State & Trust Boundaries

- `caplane-server` holds in-memory control-plane state (fleet inventory, pending approvals, events, receipts, webhook rules) behind `Arc<Mutex<...>>`; there is no default multi-tenant persistence.
- `caplane-scan` consumes untrusted repos/configs/lockfiles; `caplane-proxy` consumes untrusted MCP messages; `caplane-server` consumes operator browser input over loopback. Details and explicit non-guarantees live in [THREAT_MODEL.md](THREAT_MODEL.md).

## Explicit Non-Guarantees / Stubs

- FIPS-validated `ML-DSA-65` + NIST KATs: **STUBBED** (fail-closed).
- `SPIFFE`/`mTLS` CA wiring: **STUBBED**.
- Live Firecracker guest boot: **UNVERIFIED** (config/gates tested only).
- Independent third-party pentest and SOC 2 Type II: **not performed / planned**, not claimed.
- Live A2A transport integration, persistent cross-process memory quarantine, and live Enterprise VPC deployment: not implemented/not performed.
- Compromised host OS/kernel/root attacker, compromised DB roles, and complete DLP/prompt-injection prevention are out of scope.
