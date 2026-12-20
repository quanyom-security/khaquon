# Threat Model — Khaquon (`caplane-*`)

## Assets Protected
- Tool-execution authority (filesystem, SQL, outbound HTTP, shell/sandbox)
- Agent credentials and API keys (never injected into child env)
- Audit trail integrity (`ReceiptV2` hash chains, checkpoints, Merkle roots)
- Approval integrity (canonical args hash, `agent_id`, `session_id`, `nonce`, short TTL)

## Trust Boundaries
1. Untrusted LLM/MCP inputs -> `caplane-core` canonicalizer & typed `Gate`
2. Untrusted remote MCP servers -> `caplane-proxy` schema hash pinning & DNS-rebinding guard
3. Untrusted skills/configs/lockfiles -> `caplane-scan` bounded non-symlink reader & redaction
4. Untrusted tool code -> `caplane-sandbox` (`WasmCapability` / `HardwareKvm`, fail-closed)
5. Operator browser -> `caplane-server` loopback HTTP, CSP, RBAC, CSRF, `HttpOnly; SameSite=Strict`

## Threats Addressed (Locally Tested)
- Parser differentials & hidden/Bidi/tag/variation-selector Unicode smuggling
- Confused deputy mutations after untrusted reads (per-session taint `Gate`)
- SQL read-only/row-cap bypasses (`U&`, `[...]`, comments, `INTO`, side-effecting functions, nested `LIMIT`)
- Rug-pull tool-schema drift (SHA-256 hash pinning)
- Approval arg-swap, cross-agent reuse, and nonce replay
- HTTP smuggling (duplicate `Host`/`Origin`/`Content-Length`, `Transfer-Encoding`) & DNS rebinding
- Webhook SSRF (loopback, RFC1918, link-local, metadata, trailing dots, reserved IPv6/IPv4 CIDRs)
- Secret leakage in child process environments (`env_clear()` + injection/secret denylist) and scan outputs

## Explicit Non-Guarantees / Out of Scope
- Compromised host OS/kernel or root attacker
- Database roles that allow write/file access (DB read-only role remains authoritative)
- Symlink/reparse races in external filesystem consumers (`openat2`/final-path checks required)
- External checkpoint authenticity, wall-clock trust, and cross-epoch consistency
- Complete DLP or prompt-injection prevention (memory screening is defense-in-depth)
- Post-quantum `ML-DSA-65` and `SPIFFE`/`mTLS` (currently fail-closed stubs)
