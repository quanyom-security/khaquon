# Security Policy

## Reporting a Vulnerability
Do **not** open public GitHub issues for suspected security vulnerabilities.
Provide a minimal local reproduction, affected crate/version, impact assessment, and suggested fix through the maintainer's private security channel (configured before any public release).

## Scope & Non-Guarantees
- All workspace crates enforce `unsafe_code = "forbid"`.
- `SqlGuard` is lexical defense-in-depth; authoritative isolation requires a database read-only role/transaction.
- `PathWithinRoot` is lexical; filesystem callers must verify symlinks/reparse points at open time (`openat2 RESOLVE_BENEATH` / Windows final-path checks).
- `ML-DSA-65` and `SPIFFE`/`mTLS` remain fail-closed stubs pending external validation/CA infrastructure.
- Local audits through `AUDIT-027` are not a substitute for an external third-party pentest.
