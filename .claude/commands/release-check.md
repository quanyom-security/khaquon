---
description: Run the Rust, desktop and release gates from CLAUDE.md and report each exit code
---
Run the release gates on the current commit. Change no source, test or threshold, and push, tag and publish nothing.
Fix at most twice per failing check, and only if the user asked for fixes. Run from the repository root in Git Bash.
Record each exit code before summarizing output. A skipped or blocked check is never a pass.

1. `git status -sb` and `git rev-parse HEAD`: no protected path (CLAUDE.md section 4) modified or staged.
2. `cargo fmt --all -- --check`
3. `cargo clippy --workspace --all-targets -- -D warnings`
4. `cargo test --workspace` (report the count beside the CLAUDE.md baseline)
5. `cargo test -p caplane-sandbox --features wasm`
6. `python scripts/run_redteam_suite.py`
7. `cargo audit --no-yanked -D warnings`
8. gitleaks on committed files only, so untracked files are never read. An empty or failed export is a failure:
   `set -o pipefail; d=$(mktemp -d) && git archive HEAD | tar -x -C "$d" && test -f "$d/Cargo.toml" && gitleaks detect --no-git --redact -s "$d"; echo $?; rm -rf "$d"`
   Also scan staged changes (`gitleaks protect --staged --redact`) and history (`gitleaks detect --redact -s .`).
   If `gitleaks` is not on PATH, try `wsl -e gitleaks`.
8b. Desktop app, a separate workspace that steps 2 to 7 do not fully cover:
    `npm ci --prefix apps/khaquon-desktop && npm --prefix apps/khaquon-desktop run build`
    `cargo fmt --manifest-path apps/khaquon-desktop/src-tauri/Cargo.toml -- --check`
    `cargo clippy --locked --manifest-path apps/khaquon-desktop/src-tauri/Cargo.toml --all-targets -- -D warnings`
    `cargo audit --no-yanked -D warnings --file apps/khaquon-desktop/src-tauri/Cargo.lock`
9. `winget validate --manifest packaging/winget/DRAFT_ONLY_Quanyom.Khaquon.yaml`
10. LF checksums: each `SHA256SUMS` built or downloaded for this release has no carriage return
    (`tr -cd '\r' < SHA256SUMS | wc -c` prints 0; `grep -c $'\r'` counts every line in Git Bash) and passes `sha256sum -c`. The combined file is assembled only by the
    tag-triggered publish job, so a `workflow_dispatch` dry run does not prove it.

End with `GO` or `NO-GO`, the exit code table, and the gates that only a person can close
(`docs/ops/LAUNCH_CHECKLIST_v0.2.2.md`).
