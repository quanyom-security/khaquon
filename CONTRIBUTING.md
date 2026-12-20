# Contributing to Khaquon

1. Keep every file UTF-8 (no BOM) with Unix LF (`\n`).
2. Never add `unsafe` code (`[workspace.lints.rust] unsafe_code = "forbid"`).
3. Never delete existing tests (test-count ratchet per crate may only increase).
4. Zero `.unwrap()`, `.expect()`, or panicking indexing on untrusted input paths.
5. Run before submitting any change:
   ```bash
   cargo fmt --all -- --check
   cargo clippy --workspace --all-targets -- -D warnings
   cargo test --workspace
   ```
6. Update `CLAIMS.md` honestly (`VERIFIED` / `PARTIAL` / `UNVERIFIED` / `STUBBED` / `PLANNED`). Never claim "100% secure".
