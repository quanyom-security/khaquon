# Threat Model — Khaquon (`caplane-*`)

## Assets Protected
- Tool-execution authority (filesystem, SQL, outbound HTTP, shell/sandbox)
- Agent credentials and API keys (never injected into child env)
- Audit trail integrity (`ReceiptV2` hash chains, checkpoints, Merkle roots)
- Approval integrity (canonical args hash, `agent_id`, `session_id`, `nonce`, short TTL)
- Delegation authority across agents (`SignedA2aEnvelope` signature, scope attenuation, lineage/hop bounds, single-use nonce)
- Persistent agent memory integrity (memory-write screening + bounded quarantine ledger with raw-content-free receipts)

## Trust Boundaries
1. Untrusted LLM/MCP inputs -> `caplane-core` canonicalizer & typed `Gate`
2. Untrusted remote MCP servers -> `caplane-proxy` schema hash pinning & DNS-rebinding guard
3. Untrusted skills/configs/lockfiles -> `caplane-scan` bounded non-symlink reader & redaction
4. Untrusted tool code -> `caplane-sandbox` (`WasmCapability` / `HardwareKvm`, fail-closed)
5. Operator browser -> `caplane-server` loopback HTTP, CSP, RBAC, CSRF, `HttpOnly; SameSite=Strict`
6. Untrusted peer agents -> `caplane-proxy::a2a` `A2aDelegationVerifier` (trusted caller key registry with weak-key rejection, `verify_strict` Ed25519 preimage, signed tool + scope→tool authorization, scope/lineage/hop checks, multi-hop parent linkage, per-process replay cache) and `ProxyEngine::handle_delegated_tool_call` binding
7. Untrusted/customer VPC network -> `deploy/enterprise-vpc/` hardened Kubernetes reference blueprint (non-root, read-only rootfs, same-namespace ingress, default-deny NetworkPolicy with no metadata egress; not deployed here)

## Threats Addressed (Locally Tested)
- Parser differentials & hidden/Bidi/tag/variation-selector Unicode smuggling
- Confused deputy mutations after untrusted reads (per-session taint `Gate`, only for tools declared in `untrusted_sources`; the caller-chosen `session_id` is not authenticated)
- SQL read-only/row-cap bypasses (`U&`, `[...]`, comments, `INTO`, side-effecting functions, nested `LIMIT`)
- Rug-pull tool-schema drift (SHA-256 hash pinning)
- Approval arg-swap, cross-agent reuse, and nonce replay
- HTTP smuggling (duplicate `Host`/`Origin`/`Content-Type`/`Content-Length`, `Transfer-Encoding`), `text/plain` CORS-simple POSTs (`415`), cross-port/`https` origin rebinding attacks (`403`), and policy JSON unknown-field/version ambiguity
- Webhook SSRF in the library module, which the proxy does not wire (loopback, RFC1918, link-local, metadata, trailing dots, reserved IPv6/IPv4 CIDRs)
- Secret leakage in child process environments (`env_clear()` + injection/secret denylist) and scan outputs
- A2A delegation preimage/scope/lineage/target/session/tool/args swaps, scope escalation, wildcard scopes, hop-range/limit and TTL abuse, hidden Unicode, untrusted callers, weak keys, replay, and orphan/unlinked multi-hop children
- Memory-write prompt-injection phrases, hidden Unicode/homoglyphs, split JSON-field/token payloads, credential markers, oversized payloads, common tool-name variants, and raw-content exposure in the quarantine ledger or signed receipts (redacted args metadata)
- Silent post-quantum downgrade (`HybridEd25519MlDsa65` / `MlDsa65Only` fail closed); non-strict Ed25519 signature acceptance (`verify_strict`)

## Explicit Non-Guarantees / Out of Scope
- Compromised host OS/kernel or root attacker
- Database roles that allow write/file access (DB read-only role remains authoritative)
- Symlink/reparse races in external filesystem consumers (`openat2`/final-path checks required)
- External checkpoint authenticity, wall-clock trust, and cross-epoch consistency
- Complete DLP or prompt-injection prevention (memory screening is deterministic static defense-in-depth; quarantine ledger is per-process in-memory; fingerprint is a guessable correlation identifier, not encryption)
- Post-quantum `ML-DSA-65` and `SPIFFE`/`mTLS` (currently fail-closed stubs)
- Per-process A2A replay/verified-parent state (replicas and restarts do not share state, so cross-replica replay prevention requires a single replica, sticky routing, or an external shared replay store); multi-hop verification requires the verifier to have observed the parent envelope; delegated-call receipts do not record full delegation provenance
- Unauthenticated proxy transport and client-asserted `agent_id`/`session_id` (no built-in HTTP caller auth; restrict callers with network policy/mTLS/TLS-terminating ingress once wired)
- Live A2A transport wiring, live VPC cluster deployment, third-party pentest, SOC 2 Type II, customers/revenue; CBOM/PQC policy citations are unverified static-heuristic references (may self-match scanner rules/comments/tests), not legal/compliance conclusions
