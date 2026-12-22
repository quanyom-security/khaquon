# PHASE 6 -- Adversarial Security Review (`f94a738` + working tree)

- **Date:** 2026-12-22
- **Reviewer:** fresh-context adversarial reviewer (read-only; only this file written)
- **Target:** `C:\dev\khaquon-public` at `HEAD f94a738` plus uncommitted working-tree changes (`git diff --stat HEAD`: 13 files changed, 489 insertions(+), 83 deletions(-)) and untracked files.
- **Scope:** `caplane-proxy::a2a`, `caplane-proxy::controls` (memory screen + quarantine ledger), `caplane-proxy::proxy` / `main` / `telemetry`, `caplane-receipts::pqc` / `v2`, `caplane-scan::cbom`, `deploy/enterprise-vpc/*`, and the Phase 6 claims in `README.md`, `CHANGELOG.md`, `docs/*`, `docs/adr/0011-*`.
- **Method:** static heuristic/design review plus targeted local CLI probes against the prebuilt `target\debug\caplane-proxy.exe` and `target\debug\caplane-scan.exe`. No third-party servers were contacted; no repository files were modified except this report.

> **Limits:** This is not a proof of absence, not a third-party audit, and not a claim that the code is "100% secure." Findings are based on code inspection and the quoted local commands; no live A2A transport, Kubernetes cluster, or FIPS module was available to test.

## Verdict Summary

**No Critical findings. High findings exist: 2.**

| ID | Severity | Finding | Key evidence |
|---|---|---|---|
| H-1 | **High** | Rejected memory-write secrets/prompt-injection content are written verbatim into signed receipts (`receipts.jsonl`) | `proxy.rs:290-318`, `telemetry.rs:84-92,143-145`, `v2.rs:66`; confirmed by local CLI probe |
| H-2 | **High** | `handle_delegated_tool_call` does not bind `tool` or enforce the signed A2A `scope`; a narrow-scope delegation can invoke any policy-allowed tool | `proxy.rs:139-165`, `a2a.rs:32-49,99-121`; scope never referenced in `proxy.rs`; test at `proxy_integration.rs:945-984` |
| M-1 | Medium | Memory-write screening is skipped for common tool naming forms (`memoryWrite`, `add_observations`, `memory:add_observations`) and split-field phrases | `proxy.rs:261-290`; CLI probes B-E vs controls F-G |
| M-2 | Medium | Replay cache is per-process, non-expiring: replay across replicas/restarts within TTL; permanent fail-closed exhaustion at 50,000 entries | `a2a.rs:27,173-176,347-363`, `k8s-deployment.yaml:61` |
| M-3 | Medium | Reference VPC manifest exposes an unauthenticated stateless proxy to every cluster pod; `agent_id`/`session_id` are client-asserted | `k8s-deployment.yaml:88-96,194-201`, `proxy.rs:452-475,540-700`, `deploy/enterprise-vpc/README.md:8-12` |
| M-4 | Medium | Scope/lineage/hop validation is single-envelope and self-asserted (no root grant/chain); hop bounds mismatch docs (`current_hop=0` accepted, `8` unreachable) | `a2a.rs:207-218,242-294`, `docs/PROTOCOLS.md:41`, `docs/THREAT_MODEL.md:8,29` |
| L-1 | Low | Non-strict Ed25519 verification (`verify` vs `verify_strict`) and length-only key registration allow weak/low-order registered keys | `a2a.rs:183-193,344`, `pqc.rs:139`; contrast `auth.rs:162` |
| L-2 | Low | Quarantine ledger claims ("only fingerprint + reason code", "non-reversible") are inaccurate/overstated; deterministic public-domain hash is guess-confirmable and correlatable | `controls.rs:222-229,364-374,415-422`; `ADR-0011:15`, `ARCHITECTURE.md:21`, `COMPLIANCE_PACKS.md:17` vs `PROTOCOLS.md:49` |
| L-3 | Low | CBOM `pqcAssetsObserved` self-matches scanner rules/comments/test fixtures; `OMB M-26-15` reference has no primary-source citation in repo | `cbom.rs:152,164,277-298,340-405`; `COMPLIANCE_MAPPING.md:10`; local `cbom crates` output |
| L-4 | Low | Delegated-call receipts omit delegation provenance (caller, task, signed nonce, scope, lineage, hop) | `proxy.rs:139-165`, `telemetry.rs:84-92` |
| L-5 | Low | Policy loader silently ignores unknown/typo'd fields (no `deny_unknown_fields`; version checked only at call time) | `main.rs:40-60,114-140`, `policy.rs:110` |
| Info | Info | Workspace hygiene: untracked `sync_notion.py` (external Notion API script) and `docs/ENTERPRISE_PACKAGING.md`; README test counts verified accurate | `git status`; `cargo test` outputs below |

---

## High Findings

### H-1 (High): Rejected memory-write content (including credentials) is persisted verbatim in signed receipts

**Location**
- `crates/caplane-proxy/src/proxy.rs:290-318` -- memory screen rejection path; at lines 302-313 it calls `self.ledger.record(..., &canonical_args, ...)`.
- `crates/caplane-proxy/src/telemetry.rs:84-92` -- receipt payload embeds `"args": canonical_args_json`; lines 143-145 append the signed receipt to JSONL.
- `crates/caplane-receipts/src/v2.rs:66` -- `ReceiptV2.payload_canonical_json` stores that payload verbatim in the hash-chained receipt.
- `deploy/enterprise-vpc/k8s-deployment.yaml:101-102,157-161` -- receipts are written to `/var/lib/khaquon/receipts.jsonl` (bounded `emptyDir`; intended for SIEM shipping in production).
- Claim context: `docs/THREAT_MODEL.md:9,30`, `docs/ARCHITECTURE.md:21`, `README.md:57` advertise a "secret-free quarantine ledger" / raw-content mitigation for memory-write screening.

**Finding / concrete failure mode**
`screen_memory_write` correctly refuses to store raw content in `MemoryQuarantineLedger` (confirmed by `controls.rs:401-423` and `quarantine_ledger_is_bounded_and_never_stores_raw_secret`). However, the same rejection path immediately records the full `canonical_args` in the signed receipt. Any secret or prompt-injection payload rejected by the screen is therefore written in cleartext to the append-only, hash-chained receipt log -- and from there to any SIEM/log copy -- defeating the "secret-free" handling and creating an immutable secret-retention problem that cannot be redacted without breaking the chain.

**Verified local evidence** (request through `target\debug\caplane-proxy.exe --stdio --mode enforce`; temp policy/receipt files under `%TEMP%\opencode\khaquon-phase6-review2`, deleted after the probe):

- Policy: `allowed_tools:["memory.write"]`, `tool_effects:{"memory.write":"mutating"}`, matching SHA-256 `tool_pins` entry.
- Request args: `{"note":"ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"}`.
- Actual output:

```
{"error":{"code":-32001,"message":"forbidden: memory write quarantined: credential material detected"},"id":1,"jsonrpc":"2.0"}
   receipts contains secret? True
--- receipts.jsonl payload ---
{"agent":"a1","args":"{\"note\":\"ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789\"}","decision":"deny_memory_screen","mode":"enforce","reason":"memory write quarantined: credential material detected","tool":"memory.write"}
```

**Test gap:** `crates/caplane-proxy/tests/proxy_integration.rs:888-900` serializes only `eng.memory_quarantine` and asserts the phrase is absent; it never inspects `eng.ledger.receipts`, the emitted `SiemEvent`/payload, or a receipt log file.

**Suggested fix**
- For `deny_memory_screen` (and other secret-sensitive denial classes), do not pass raw `canonical_args` into `ReceiptLedger::record`. Record a redacted/hash-only representation (e.g., `args_sha256`, `args_bytes`, `redacted: true`, reason code) in `payload_canonical_json`; compute the hash-chain event hash over the redacted payload.
- Review other receipt/approval surfaces: `canonical_args_preview` at `proxy.rs:365-373` takes the first 200 chars of args for step-up approvals; if a sensitive tool bypasses the name heuristic (M-1), that preview can also expose secrets. Consider a sensitivity classification/redaction flag there too.
- Add regression tests asserting that for every rejected memory-tool variant, neither `eng.ledger.receipts` nor the persisted receipt JSONL contains the secret/content, while receipt decision and chain verification still succeed.
