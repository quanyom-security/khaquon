# Active Plan (`2026-12-22`)

## Tracks
- [x] Inspect git status, audit reports (`PHASE6-REVIEW.md`, `PHASE6-REDTEAM.md`), and prior fixes
- [x] **Track A:** Pass `fmt`, `clippy -D warnings`, `cargo test --workspace` (`225/225`), `cargo build --release --workspace`, `cargo audit --no-yanked -D warnings`, `scripts/run_redteam_suite.py` (`7/7`), `gitleaks`; commit & push Phase 6 hardening
- [x] **Track B:** Create `action.yml`, verify non-root `Dockerfile` (`USER 10001:10001`), Homebrew formula (`packaging/homebrew/khaquon.rb`), `DRAFT ONLY` winget manifest (`packaging/winget/DRAFT_ONLY_Quanyom.Khaquon.yaml`), verify `caplane-sandbox --features wasm` (`check` + `test` `4/4`) & `release.yml` `SHA256SUMS` LF normalization (`tr -d '\r'`, `draft=false`)
- [ ] **Track C:** Add zero-JS SEO pages (`/rules/*`, `/integrations/*`), `robots.txt`, `sitemap.xml`, `/badge/scanned.svg`, expanded `/llms.txt`, PR Markdown summary card on `/grade`, Team/VPC PLG hooks; pass audits & deploy to `https://quanyom.com`
- [ ] **Track D:** Sync Founder OS Google Sheet (`Tasks`, `Roadmap & Gates`, `Daily Log`) without touching formulas; output Human Gate Checklist

## Protected Paths (Never Touch)
- `C:\dev\caplane`, `/engagements/`, `sync_notion.py`, `.env.local`, `.vercel/`, `.gitignore`, `C:\dev\mcp-dogfood\dataset-qym-042\`, Netlify DNS records
