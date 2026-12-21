# Changelog

## 0.2.1 (2026-12-21 - Release Hardening & Documentation Sync)
- **Release pipeline:** `.github/workflows/release.yml` now builds a 5-target matrix on `v*` tags (Linux x86_64/aarch64, macOS x86_64/aarch64, Windows x86_64), packages all five binaries (`khaquon`, `caplane-proxy`, `caplane-scan`, `caplane-verify`, `caplane-bench`) into per-target archives with `.sha256` files, verifies a combined `SHA256SUMS`, and publishes GitHub Release assets. `scripts/release.sh` now stages all five local binaries plus `SHA256SUMS` (no upload).
- **Windows proxy ergonomics:** `SecretlessVault::build_sanitized_command` still calls `env_clear()` and strips secret-looking/injection keys, but now propagates minimal non-secret host runtime keys even with an empty allowlist (`PATH` on all platforms; `SystemRoot`, `WINDIR`, `ComSpec`, `PATHEXT`, `TEMP`, `TMP` on Windows) so ordinary `.exe`/`.cmd` upstreams can start. Spawn failures distinguish `NotFound` (actionable PATH/full-path hint) and `PermissionDenied` (policy hint) with exit code `2`.
- **Server UI refresh:** `khaquon serve` now embeds an obsidian-slate control plane with fleet/approval/event/receipt views rendered exclusively via `createElement` + `textContent`, adds `/manifest.webmanifest`, `/app.css`, and `/app.js` routes (keeping `/static/*`), and preserves strict CSP, loopback guard, Host/Origin DNS-rebinding guard, RBAC, CSRF, and body limits.
- **Scanner SARIF verification:** added integration coverage asserting SARIF 2.1.0 rule catalog (`KHAQ-*` IDs, levels, short descriptions, help), result levels/locations, and clean UTF-8 output without BOM for `--format sarif --output`.
- **Encoding hygiene:** stripped UTF-8 BOMs and normalized line endings in `caplane-core` (`error.rs`, `edge_cases.rs`, `prop.rs`) and `caplane-receipts/Cargo.toml`.
- **Docs:** added `docs/ARCHITECTURE.md`, `docs/PROTOCOLS.md`, and `docs/INTEGRATIONS.md`.
- **External Phase 3 items remain unverified/stubbed/planned:** independent third-party pentest & cross-vendor audit, FIPS-validated `ML-DSA-65` + NIST KATs, live Firecracker microVM guest boot, `SPIFFE`/`mTLS` CA wiring, and SOC 2 Type II.

## 0.2.0 (2026-12-21 — Local Production-Readiness Release)
- **`caplane-proxy` CLI binary:** Dedicated release binary supporting `--stdio -- <upstream_cmd> [args...]` (sanitized env via `SecretlessVault`) and `--http-listen 127.0.0.1:<port> --upstream <http_url>`, `--policy <path>`, `--receipt-log <path>` (append-only Ed25519 hash-chained `ReceiptV2` JSONL with `0o600` on Unix + `sync_all()`), `--mode shadow|enforce|lockdown`, `1 MiB` body cap, and `64`-level JSON depth guard. Default refuses non-loopback binds.
- **`khaquon serve` (`caplane-server`):** Hardened with `default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`, automatic `Secure` cookie flag behind `X-Forwarded-Proto: https`, `1 MiB` body cap (`413`), per-IP rate limiting on `/api/login` and mutating routes, live endpoints (`GET /api/events`, `GET /api/receipts`, `GET /api/cbom`, `POST /api/approvals/:id/approve`, `POST /api/approvals/:id/deny`, `POST /api/logout`), and safe DOM login/console UI.
- **`caplane-scan` (`QYM-042` precision reducers):** `--exclude-tests-docs` now skips localized `README.*.md` files; `KHAQ-UNI-001` downgrades contextual Persian/Arabic ZWNJ (`U+200C`) in markdown docs (with anti-masking re-scans so bidi overrides `U+202A–U+202E`, `U+2066–U+2069`, and tag chars `U+E0000–U+E007F` remain `Critical` everywhere).
- **`caplane-receipts`:** Added explicit CLI tamper tests verifying valid chains exit `0`, while 1-byte payload flip, 1-byte signature flip, reordering, truncation, and wrong pubkey all exit non-zero.
- **Packaging:** `Dockerfile` now ships `khaquon`, `caplane-proxy`, `caplane-scan`, and `caplane-verify` as non-root `uid=10001`.
- **External Phase 3 items remain unverified/stubbed/planned:** independent third-party pentest & cross-vendor audit, FIPS-validated `ML-DSA-65` + NIST KATs, live Firecracker microVM guest boot, `SPIFFE`/`mTLS` CA wiring, and SOC 2 Type II.

## 0.1.1 (2026-12-21)
- Reduced false positives from 24-repo public MCP dogfood (`SEC-002` `7 -> 1`, `SUP-003` `8 -> 0`, `SUP-004` `16 -> 8`, clause-based `SQL-001`).

## 0.1.0 (2026-12-20 — Local Pre-Release)
- `caplane-core`: M1a-F004 typed schemas, strict ASCII SQL lexer + pure-function allowlist, expanded hidden-Unicode scanner, per-session taint/temporal `Gate`, iterative `CanonicalValue` traits (AUDIT-020..023).
- `caplane-receipts`: M2-close `ReceiptV2`, checkpoints, trust bundles, Merkle root `total_leaves` binding, `caplane-verify` strict CLI & single-open bounded reads.
- `caplane-scan` (Apache-2.0): Offline-first `scan`, CycloneDX 1.7 `cbom`, `verify-skill`, `verify-receipts`, `self-test`, synthetic fixtures (AUDIT-024).
- `caplane-proxy`: Stateless `2026-07-28` MCP stdio + loopback Streamable HTTP proxy, PKCE S256, EdDSA JWT, DNS-rebinding guard, `SecretlessVault`, tool pinning, single-use `agent_id`-bound approvals, circuit breaker, memory screening, SSRF-safe HMAC webhooks, V2 receipt chaining + SIEM/OTel (AUDIT-025).
- `caplane-sandbox`: Fail-closed `IsolationLevel`/`enforce_min_isolation`, strict argv/egress validators, Wasmtime (`wasm`) & Firecracker (`kvm`) adapters (AUDIT-026).
- `caplane-policy-gen`: Signed shadow `ReceiptV2` -> least-privilege policy diff generator (AUDIT-027).
- `caplane-server`: `khaquon serve` loopback control-plane UI/API with strict CSP, RBAC, hashed `khq_` keys, `HttpOnly; SameSite=Strict` cookies, CSRF, concurrency cap, compliance exports (AUDIT-027).
- `caplane-bench`, packaging (`Dockerfile`, `docker-compose.yml`, `systemd`, scripts), CI workflows, OSS docs.
