# Changelog

## 0.1.0 (2026-12-20 — Local Pre-Release)
- `caplane-core`: M1a-F004 typed schemas, strict ASCII SQL lexer + pure-function allowlist, expanded hidden-Unicode scanner, per-session taint/temporal `Gate`, iterative `CanonicalValue` traits (AUDIT-020..023).
- `caplane-receipts`: M2-close `ReceiptV2`, checkpoints, trust bundles, Merkle root `total_leaves` binding, `caplane-verify` strict CLI & single-open bounded reads.
- `caplane-scan` (Apache-2.0): Offline-first `scan`, CycloneDX 1.7 `cbom`, `verify-skill`, `verify-receipts`, `self-test`, synthetic fixtures (AUDIT-024).
- `caplane-proxy`: Stateless `2026-07-28` MCP stdio + loopback Streamable HTTP proxy, PKCE S256, EdDSA JWT, DNS-rebinding guard, `SecretlessVault`, tool pinning, single-use `agent_id`-bound approvals, circuit breaker, memory screening, SSRF-safe HMAC webhooks, V2 receipt chaining + SIEM/OTel (AUDIT-025).
- `caplane-sandbox`: Fail-closed `IsolationLevel`/`enforce_min_isolation`, strict argv/egress validators, Wasmtime (`wasm`) & Firecracker (`kvm`) adapters (AUDIT-026).
- `caplane-policy-gen`: Signed shadow `ReceiptV2` -> least-privilege policy diff generator (AUDIT-027).
- `caplane-server`: `khaquon serve` loopback control-plane UI/API with strict CSP, RBAC, hashed `khq_` keys, `HttpOnly; SameSite=Strict` cookies, CSRF, concurrency cap, compliance exports (AUDIT-027).
- `caplane-bench`, packaging (`Dockerfile`, `docker-compose.yml`, `systemd`, scripts), CI workflows, OSS docs.
