# Khaquon (`caplane-*`)

Local-first, fail-closed security plane for MCP servers, AI agents, and tool-execution pipelines.

> **Security honesty:** Khaquon does **not** claim "100% secure" or "zero risk". Every guarantee is bounded, documented in `docs/THREAT_MODEL.md`, and tracked in `CLAIMS.md` with honest maturity tags (`VERIFIED`, `PARTIAL`, `UNVERIFIED`, `STUBBED`, `PLANNED`). All crates enforce `[workspace.lints.rust] unsafe_code = "forbid"`.

## 5-Minute Quickstart

```bash
# 1. Verify workspace & run tests
cargo test --workspace

# 2. Run the offline-first scanner self-test (Apache-2.0)
cargo run -p caplane-scan -- self-test

# 3. Scan a directory and emit SARIF 2.1.0
cargo run -p caplane-scan -- scan crates/caplane-scan/tests/fixtures --format sarif --fail-on high

# 4. Generate a CycloneDX 1.7 CBOM (static heuristic)
cargo run -p caplane-scan -- cbom crates --format json

# 5. Start the local loopback control-plane UI (127.0.0.1:8484)
cargo run -p caplane-server -- serve --bind 127.0.0.1:8484
```

## Workspace Crates & Honest Maturity Matrix

| Crate | Purpose | License | Local Status |
|---|---|---|---|
| `caplane-core` | Strict JSON canonicalizer, typed `ArgSchema` (`PathWithinRoot`, `UrlAllowlist`, `SqlGuard`, `BoundedInt`, `EnumSet`), hidden-Unicode hygiene, per-session taint/temporal `Gate`, `KillSwitch` | UNLICENSED (pre-release) | `VERIFIED` (local, 79 tests) |
| `caplane-receipts` | Ed25519 hash-chained `ReceiptEnvelope` V1 & `ReceiptV2`, checkpoints, trust bundles, Merkle roots with size binding, `caplane-verify` offline CLI | UNLICENSED (pre-release) | `VERIFIED` (local, 43 tests; `ML-DSA-65` is `STUBBED`) |
| `caplane-scan` | Offline-first MCP/config/supply-chain scanner, CycloneDX 1.7 CBOM, `verify-skill`, `verify-receipts`, `self-test` | Apache-2.0 | `VERIFIED` (local, 7 tests; `--online-osv` disabled) |
| `caplane-proxy` | Stateless `2026-07-28` MCP proxy (stdio + loopback Streamable HTTP), PKCE S256, EdDSA JWT, DNS-rebinding guard, vault `env_clear()`, tool pinning, single-use approvals, circuit breaker, memory screen, SSRF-safe HMAC webhooks, V2 receipt chaining + SIEM/OTel | UNLICENSED (pre-release) | `VERIFIED` (local, 5 tests; `SPIFFE` is `STUBBED`) |
| `caplane-sandbox` | `SandboxBackend` trait, fail-closed `enforce_min_isolation`, argv/egress validation, Wasmtime (`--features wasm`) & Firecracker/KVM (`--features kvm`) adapters | UNLICENSED (pre-release) | `VERIFIED` config/gates; live Firecracker boot `UNVERIFIED` |
| `caplane-policy-gen` | Least-privilege typed policy diff generator from verified signed shadow `ReceiptV2` JSONL (human review required) | UNLICENSED (pre-release) | `VERIFIED` (local, 1 test) |
| `caplane-server` | `khaquon serve` loopback control-plane UI/API (zero CDN, zero `innerHTML`, strict CSP, RBAC, hashed `khq_` keys, `HttpOnly; SameSite=Strict` cookies, CSRF, compliance exports) | UNLICENSED (pre-release) | `VERIFIED` (local, 1 test) |
| `caplane-bench` | Reproducible end-to-end loopback HTTP & in-process pipeline benchmark | UNLICENSED (pre-release) | Local measurement tool (see `docs/BENCHMARKS.md`) |

## External Gates Before Production Release
- Independent third-party penetration test and cross-vendor audit (local audits `AUDIT-023..027` carry a same-family review caveat).
- FIPS-validated `ML-DSA-65` module + NIST KATs (currently fail-closed stub).
- Live Firecracker/libkrun guest boot test with signed kernel/rootfs artifacts (WSL `/dev/kvm` is rw; VMM/artifacts absent).
- Dependency advisory/license scanning (`cargo-audit`, `cargo-deny`, `cargo-fuzz`, `semgrep` not installed locally).
- SOC 2 Type II attestation / external production deployment validation.
