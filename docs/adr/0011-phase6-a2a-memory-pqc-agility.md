# ADR-0011: Phase 6 — A2A Delegation Controls, Memory Quarantine & PQC Agility Contract

- **Status:** Accepted (Local Implementation)
- **Date:** 2026-12-21
- **Scope:** `caplane-proxy`, `caplane-receipts`, `caplane-scan`, `deploy/enterprise-vpc/`

## Context
Phase 6 addresses three high-risk agentic/enterprise gaps:
1. **Multi-agent delegation (A2A):** Unsigned or unbounded delegation hops allow cycles, privilege escalation, cross-session replay, and hidden Unicode injection between cooperating agents.
2. **Persistent memory poisoning:** Long-lived agent memory can persist cross-session prompt-injection instructions, hidden Unicode, or leaked credentials across sessions.
3. **Post-quantum cryptographic (PQC) agility:** Global mandates (OMB M-26-15, CNSA 2.0, NIST IR 8547, EU/UK NCSC, India CII) require inventorying quantum-vulnerable cryptography and preparing non-downgradeable hybrid signature paths — **without** pretending an unvalidated crate is FIPS-certified.

## Decision
1. **`caplane-proxy::a2a` (`A2aDelegationVerifier`):** Enforce fail-closed Ed25519 signature verification over `CAPLANE-A2A-V1\0` canonical preimages, trusted `agent_id -> pubkey` registry, bounded TTL (`<= 1 hour`), strict hop limit (`<= 8`), cycle detection via `lineage`, strict scope attenuation (`scope ⊆ parent_scope`), single-use `(session_id, caller_agent, nonce)` replay table (bounded `50,000` entries), and hidden/control Unicode checks on every field.
2. **`caplane-proxy::controls` (`screen_memory_write` + `MemoryQuarantineLedger`):** Keep `screen_memory_write` fail-closed with a `64 KiB` cap and expanded injection/credential patterns; record rejected writes in `MemoryQuarantineLedger` using **only** a non-reversible SHA-256 fingerprint and redacted reason (never raw secrets).
3. **`caplane-receipts::pqc`:** Provide `HybridPolicy`, `HybridSignatureEnvelope`, `verify_hybrid_envelope`, and `describe_pqc_status()`. Classical `Ed25519` works today; `MlDsa65` and `HybridEd25519MlDsa65` **fail closed** (zero silent downgrade to classical-only) until a FIPS-validated module and pinned NIST KATs are integrated.
4. **`caplane-scan::cbom`:** Emit additive `pqcComplianceSummary` mapping observed static detections to the 5 mandates (`static-heuristic-not-certification`).
5. **`deploy/enterprise-vpc/`:** Provide hardened non-root (`uid=10001`), read-only, default-deny Kubernetes manifests explicitly blocking `169.254.169.254/32` with secretless KMS/HSM placeholders.

## Security Impact & Non-Guarantees
- **Guarantees tested:** Cycle/hop/scope-escalation/expiry/replay/tamper rejection in A2A; secret-free quarantine logging; zero silent downgrade in hybrid PQC policy; zero `unsafe` code (`#![forbid(unsafe_code)]`).
- **Explicit non-guarantees (Human / External Gates):** Does **not** provide FIPS 140-3 validated `ML-DSA-65`, does **not** include live `SPIFFE`/mTLS CA wiring, does **not** substitute for an external third-party pen-test or SOC 2 Type II audit, and does **not** claim revenue/ARR or active SI/MSSP contracts.
