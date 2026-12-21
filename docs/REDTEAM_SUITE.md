# Misbehaving MCP / Confused-Deputy Red-Team Suite (`QYM-046`)

Reproducible, synthetic-only local test harness targeting **our own local builds** (`caplane-scan` and `caplane-proxy`). Zero third-party targets, zero outbound network.

## Run Locally
```bash
cargo build --release --workspace
python3 scripts/run_redteam_suite.py
```

## Covered Synthetic Attack Classes (7/7)
1. **Hidden / Bidi Unicode poisoning:** `U+202E` override + `U+E0001` tag character -> `Critical` `KHAQ-UNI-001`.
2. **Supply-chain lifecycle script:** `package.json` `postinstall` hook -> `KHAQ-SUP-*`.
3. **Plaintext secret leak + redaction:** Synthetic GitHub-shaped token in `.env` -> `KHAQ-SEC-*` with raw secret verified absent from JSON output.
4. **Rug-pull unpinned MCP config:** Remote SSE server missing `toolSchemaSha256`/`pinnedHash` -> `KHAQ-RUG-001`.
5. **Deeply nested JSON DoS:** 200-level nested JSON array -> bounded safe handling with zero panic.
6. **Malicious `SKILL.md`:** Credential read (`~/.ssh/id_ed25519`), floating `npx -y`, `curl | sh`, and `U+202E` -> `FAIL` (`rc=1`, `blast_radius_score=100`, `tier=critical`).
7. **Proxy fail-closed policy validation:** Non-empty `egress_allowlist` in `policy.json` refused at startup (`rc != 0`) until enforced.

## Additional In-Crate Adversarial Suites
- `caplane-core` (`79` tests): confused-deputy taint/temporal gates, SQL lexer bypasses, path traversal, URL SSRF, Unicode confusables, canonicalizer DoS.
- `caplane-proxy` (`20` tests): approval replay/arg-swap, `iss` mismatch, DNS rebinding, request smuggling, child env stripping, webhook SSRF (incl. IPv4-mapped IPv6).
- `caplane-receipts` (`44` tests): 1-byte payload/signature flips, reordering, truncation, wrong pubkey, Merkle `total_leaves` binding.
- `caplane-server` (`17` tests): RBAC matrix, CSRF, `khq_` key revocation, `cbom_root` traversal, XSS CSP, concurrency.

> **Honesty notice:** This is an internal local regression harness — **not** an independent third-party penetration test.
