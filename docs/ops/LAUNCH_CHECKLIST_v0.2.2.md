# v0.2.2 launch checklist

Verdict: **NO-GO** until every blocking row is met. Drafted with Gemini in Google AI Studio on 29 December 2026, then
edited; the status column is from checks run in this repository, not from the model.

| Check | Proof needed | Status on 29 December 2026 |
|---|---|---|
| Independent review of the exact commit | Written result naming the commit | DONE, result NO-GO: AI review of `4659e5e` and `dc6a417` on 29 December, no Critical or High. No human review. See open findings below |
| Format, lint, tests, audits, red-team suite | Exit code 0 for each gate in `CLAUDE.md` | MET at `4659e5e`: CI run `52517309088` passed; local rerun passed (313 tests, wasm 4/4, red-team 20/20, cargo audit) |
| No secrets in the change | gitleaks clean on the staged commit | MET for committed files at `4659e5e` and `dc6a417`. History of `khaquon-public` has 1 `github-pat` hit (`5b83b70`, `scripts/run_redteam_suite.py:77`, a variable named `fake_secret`): owner to confirm it is synthetic |
| Installer checksums published | A `SHA256SUMS` attached beside the installers | OPEN: attach by hand. Dry runs skip the publish job that assembles the combined `SHA256SUMS`; its commands passed on stand-in files (LF only) |
| Windows installers | Signature and SHA-256 | OPEN: built, unsigned |
| Known limitations published | `docs/COMPETITIVE_MATRIX_AND_LIMITATIONS.md` | MET |
| Real client test | Wrapped server used in Cursor and Claude Desktop | OPEN: no Cursor or Claude Desktop MCP config found on this machine. A stub stdio server passed (see below) |
| API container | Built and probed | MET: deployed to Cloud Run as image tag `abb7cdc`; `/api/health` 200 reporting version `0.2.1` |
| Database row-level security | `verify-supabase-rls.sql` on the real project | OPEN: the real project lists 8 tables with RLS enabled and 0 rows; both functions from `0002` exist; `verify-supabase-rls.sql` not yet run there |
| Mail and DNS records unchanged | Read-only snapshot compared with a baseline | OPEN: no baseline recorded |
| No service account keys | `gcloud iam service-accounts keys list --managed-by=user` is empty | MET on 29 December for the deploy account (0 keys) |
| API runs as its own low-privilege account | `gcloud run services describe` | MET for identity: runs as `quanyom-api@quanyom-anti-gravity` (roles not reviewed) |
| Deployed image matches the reviewed commit | Image digest and commit | OPEN: tag `abb7cdc`, digest not compared. API sources are unchanged from `abb7cdc` to `dc6a417` |
| Legal pages | Counsel review | OPEN |

Most likely to go wrong: launching before review; editing DNS during the pending Workspace verification; creating a
key file "just to unblock" a deploy; changing code after review; claiming more than the tests show.

## Evidence recorded 29 December 2026

- Commits: `khaquon-public` `4659e5e25f06b9f9fae724e8871aad2476338b72`; `quanyom-ui` `dc6a417de9f88fb10d871c256b03c8dd723730db`.
- Dry runs on `4659e5e`: `release.yml` `52518705711` (5 targets passed; publish and attest skipped) and `windows-release.yml` `52518712609` (passed, unsigned installers). Artifacts were not downloaded.
- Wrap and unwrap, stub stdio server, `caplane-proxy` built from `4659e5e`: dry run wrote nothing; wrapped `initialize`, `tools/list`, `tools/call` succeeded; 2 V2 receipts verified (`caplane-verify --v2`), tampered log exit 2; HTTP mode on `127.0.0.1` gave `/health` 200 and one tool call.
- Unwrap restores the same JSON. It is byte-for-byte only if the file was already in the form the proxy writes (2-space indent, sorted keys, final newline); otherwise use the saved backup.
- Vercel: the live site is a command-line deploy made before `dc6a417` was committed, so it is labelled `abb7cdc`. The live pricing page differs from a local `dc6a417` build only in the stylesheet file name.

## Open review findings

Blocking a tag or a public flip:

- Fixed, not yet committed or run on GitHub: `release.yml` now publishes and attests only after a `verify` job
  (fmt, clippy, tests, wasm, red-team, audit). That job has not run on Linux; prove it with a `workflow_dispatch` run.
- Fixed, not yet committed: `LICENSE-APACHE` now holds the full Apache-2.0 text.
- Release archives carry no third-party notices.
- Internal planning and setup documents (`docs/ops/`, `specs/`, parts of `docs/`) would become public, and stay in history.
- Some commits, including tagged releases, carry a personal email address in their metadata.
- `.claude/settings.json` is tracked and was not reviewed.

Also open: provenance attestation is skipped while the repository is private; `--clobber` lets a re-run replace
published files; re-wrapping drops a hand-added `--pass-env`; `action.yml` uses a mutable action tag;
`.gitignore` does not list the local research files; the API reports version `0.2.1`.
