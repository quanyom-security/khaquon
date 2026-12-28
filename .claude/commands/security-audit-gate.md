Run the mandatory **Quanyom DevSecOps Security & Release Gate** without loops (max 2 fix attempts):

1. Check `git status -sb` and verify ZERO protected paths (`sync_notion.py`, `.env.local`, `.vercel/`, `C:\dev\caplane`, `/engagements/`) are modified or staged.
2. Run:
   - `cargo fmt --all -- --check`
   - `cargo clippy --workspace --all-targets -- -D warnings`
   - `cargo test --workspace`
   - `cargo test -p caplane-sandbox --features wasm`
   - `python3 scripts/run_redteam_suite.py`
   - `cargo audit --no-yanked -D warnings`
   - `gitleaks detect --no-git -s .`
   - `./target/release/caplane-scan pqc-status` (or `cargo run -q -p caplane-scan -- pqc-status`)
3. Invoke `@devsecops-redteam-auditor` on all files changed since `origin/main`.
4. Return a binary `GO` or `NO-GO` verdict with exact command exit codes and any remaining Human Gates.
