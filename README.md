# Khaquon (`caplane-*`)

Local-first, fail-closed security plane for MCP servers, AI agents, and tool-execution pipelines.

> **Security honesty:** Khaquon does **not** claim "100% secure" or "zero risk". Every guarantee is bounded and documented in [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md), with measurements in [docs/BENCHMARKS.md](docs/BENCHMARKS.md) and control mappings in [docs/COMPLIANCE_MAPPING.md](docs/COMPLIANCE_MAPPING.md). All workspace crates are licensed **Apache-2.0** and enforce `[workspace.lints.rust] unsafe_code = "forbid"`.

## 5-Minute Quickstart

Start with `caplane-scan` (offline-first scanner, CycloneDX 1.7 CBOM, and skill verifier), then verify the core policy engine and offline receipt verifier:

```bash
# 1. Run the offline-first scanner self-test (Apache-2.0)
cargo run -p caplane-scan -- self-test

# 2. Scan a repository and emit SARIF 2.1.0 (UTF-8 without BOM via --output)
cargo run -p caplane-scan -- scan crates/caplane-scan/tests/fixtures --format sarif --fail-on high --output scan.sarif

# 3. Generate a CycloneDX 1.7 CBOM (static heuristic)
cargo run -p caplane-scan -- cbom crates --output cbom.json

# 4. Verify an agent skill / instruction file before loading it
cargo run -p caplane-scan -- verify-skill path/to/SKILL.md

# 5. Run the full workspace test suite (caplane-core, caplane-receipts, and all crates)
cargo test --workspace

# 6. Experimental/alpha: start the local loopback control-plane UI (127.0.0.1:8484)
cargo run -p caplane-server -- serve --bind 127.0.0.1:8484
```

### Install a Published Release or Build From Source
- **Published `v0.2.2` release (Linux, macOS, Windows):** https://github.com/quanyom-security/khaquon/releases/tag/v0.2.2 - Linux x86_64/aarch64 and macOS x86_64/aarch64 `.tar.gz` archives, a Windows x86_64 `.zip` archive, five flat Windows x86_64 `.exe` binaries, and a combined `SHA256SUMS` (11 hashed artifacts + `SHA256SUMS`, 12 uploaded release assets), with GitHub build attestations.
- **Fail-closed installers:** `iwr -useb https://quanyom.com/install.ps1 | iex` (Windows PowerShell; five flat `.exe` binaries) or `curl -fsSL https://quanyom.com/install.sh | sh` (Linux/macOS x86_64/aarch64 from the verified `.tar.gz` archive; Git Bash / MSYS2 / Cygwin from the verified flat `.exe` binaries; unsupported platforms fail closed with source-build steps). Both verify `SHA256SUMS` before installing.
- **Local release staging and automation:** `scripts/release.sh dist` builds and stages all six local binaries plus `SHA256SUMS` without publishing. `.github/workflows/release.yml` builds the 5-target archive matrix (Linux x86_64/aarch64, macOS x86_64/aarch64, Windows x86_64) on `v*` tags and publishes archives, flat Windows binaries, and the combined `SHA256SUMS` to GitHub Releases (published for `v0.2.2`).

### Documentation
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) - crates, trust boundaries, and request flow.
- [docs/PROTOCOLS.md](docs/PROTOCOLS.md) - CLI surfaces, wire protocols, and release pipeline.
- [docs/INTEGRATIONS.md](docs/INTEGRATIONS.md) - local CI, container, systemd, and SIEM/OTel usage.
- [CHANGELOG.md](CHANGELOG.md) - `0.2.1` hardening and docs changes.
- [docs/COMPLIANCE_PACKS.md](docs/COMPLIANCE_PACKS.md) - enterprise control-vs-gap matrix (including Phase 6 A2A, memory quarantine, PQC status, and VPC blueprint).
- [docs/ENTERPRISE_PACKAGING.md](docs/ENTERPRISE_PACKAGING.md) - Enterprise VPC / SI-MSSP / non-dilutive funding packaging (planning only; no customers or ARR claimed).
- [deploy/enterprise-vpc/README.md](deploy/enterprise-vpc/README.md) - hardened Kubernetes reference blueprint (not deployed to a live cluster).

### Scanner Noise-Reduction Flags
- `--exclude-tests-docs` (opt-in): skips `docs/`, `test/`, `tests/`, `__tests__/`, `i18n/`, `*.test.*`, `*.spec.*`, `README.md`, and localized `README.*.md` while recording every skipped path in `skipped_reasons`.
- `--strict-unicode` (opt-in): promotes leading file-start `U+FEFF` BOMs, standalone `U+FE0F` emoji variation selectors, and contextual Persian/Arabic `U+200C` ZWNJ in markdown docs back to `Critical`. Bidi controls (`U+202A–U+202E`, `U+2066–U+2069`, `U+061C`), tag characters (`U+E0000..=U+E007F`), and other zero-width controls remain `Critical` everywhere (with anti-masking re-scans).
- `--output <file>`: writes clean UTF-8 without BOM (safer than shell redirection on Windows/PowerShell).

## Workspace Crates & Honest Maturity Matrix

| Crate | Purpose | License | Maturity / Local Status |
|---|---|---|---|
| `caplane-scan` | Offline-first MCP/config/supply-chain scanner (`scan`), CycloneDX 1.7 CBOM (`cbom`, with PQC mandate summary), `verify-skill`, `verify-receipts`, `pqc-status`, `self-test` | Apache-2.0 | **Ready for local triage** (`53` tests; SARIF 2.1.0 rule-catalog/no-BOM output covered; `--online-osv` disabled by default; QYM-042 dogfood: 381/500 repos ok, 0 crashes) |
| `caplane-core` | Strict JSON canonicalizer, typed `ArgSchema` (`PathWithinRoot`, `UrlAllowlist`, `SqlGuard`, `BoundedInt`, `EnumSet`), hidden-Unicode hygiene, per-session taint/temporal `Gate`, `KillSwitch` | Apache-2.0 | **Core library** (`80` tests) |
| `caplane-receipts` | Ed25519 hash-chained `ReceiptEnvelope` V1 & `ReceiptV2`, checkpoints, trust bundles, Merkle roots with size binding, `caplane-verify` offline CLI, PQC hybrid policy contract | Apache-2.0 | **Core library** (`47` tests; `ML-DSA-65` is `STUBBED`, fail-closed, no silent downgrade) |
| `caplane-proxy` | Stateless `2026-07-28` MCP proxy (stdio + loopback Streamable HTTP), PKCE S256, EdDSA JWT, `Host`/`Origin` DNS-rebinding guard with port-exact same-origin check, `--allowed-host` / `--allowed-origin` allowlists, `Content-Type: application/json` enforcement on `POST /mcp`, vault `env_clear()` + minimal host runtime env keys, actionable spawn errors, fail-closed policy loading (unknown fields/version/`egress_allowlist`), tool pinning, single-use approvals, circuit breaker, memory-write screen + bounded quarantine ledger (redacted rejection receipts), A2A delegation verifier (signed tool, scope→tool authorization, multi-hop parent linkage, per-process replay cache), SSRF-safe HMAC webhooks, V2 receipt chaining + SIEM/OTel | Apache-2.0 | **Experimental / Alpha** (`caplane-proxy enforce`; `83` tests; standard MCP `tools/list`/`tools/call` and decoy tools; `SPIFFE` is `STUBBED`) |
| `caplane-sandbox` | `SandboxBackend` trait, fail-closed `enforce_min_isolation`, argv/egress validation, Wasmtime (`--features wasm`) & Firecracker/KVM (`--features kvm`) adapters | Apache-2.0 | **Experimental / Alpha** (`4` tests; config/gates tested; live Firecracker guest boot **`UNVERIFIED`**) |
| `caplane-policy-gen` | Least-privilege typed policy diff generator from verified signed shadow `ReceiptV2` JSONL (human review required) | Apache-2.0 | **Experimental / Alpha** (`9` tests) |
| `khaquon-desktop-core` + `apps/khaquon-desktop` | Windows desktop and tray app (Tauri v2): local scan and CBOM, loopback proxy with emergency stop, red-team suite, offline receipt check, evidence pack export | Apache-2.0 | **Experimental / Alpha** (`20` core tests; the installers are **unsigned** and not published) |
| `caplane-server` | `khaquon serve` loopback control-plane UI/API (obsidian-slate embedded console, `createElement`/`textContent` only, zero CDN, strict CSP, RBAC, hashed `khq_` keys, `HttpOnly; SameSite=Strict` cookies, CSRF, compliance exports, `/manifest.webmanifest` and `/app.css`/`/app.js` aliases) | Apache-2.0 | **Experimental / Alpha** (`17` tests) |
| `caplane-bench` | Reproducible end-to-end loopback HTTP & in-process pipeline benchmark | Apache-2.0 | Local measurement tool (see [docs/BENCHMARKS.md](docs/BENCHMARKS.md)) |

## External Gates Before Production Release
- Independent third-party penetration test and cross-vendor security audit (internal reviews are not independent third-party audits).
- FIPS-validated `ML-DSA-65` module + NIST KATs (currently fail-closed stub).
- Live Firecracker/libkrun guest boot test with signed kernel/rootfs artifacts (currently `UNVERIFIED`).
- Continuous fuzzing (`cargo-fuzz`) and broader SAST (`semgrep`) coverage; `cargo-audit` / `cargo-deny` configs are included in `.cargo/audit.toml` and `deny.toml` (with `RUSTSEC-2026-0620` documented ignore for nightly AVX-512 builds on `curve25519-dalek 4.1.3`).
- SOC 2 Type II attestation and external production deployment validation (the `deploy/enterprise-vpc/` references are syntax-checked blueprints, not a deployed customer environment).
- Enterprise VPC customers, ARR, signed SI/MSSP partners, cloud credits, and patent rebates are business goals, not claimed results.

## License
Licensed under the Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE)).
