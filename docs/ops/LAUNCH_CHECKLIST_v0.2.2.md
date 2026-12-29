# v0.2.2 launch checklist

Verdict: **NO-GO** until every blocking row is met. Drafted with Gemini in Google AI Studio on 29 December 2026, then
edited; the status column is from checks run in this repository, not from the model.

| Check | Proof needed | Status on 29 December 2026 |
|---|---|---|
| Independent review of the exact commit | Written result naming the commit | OPEN |
| Format, lint, tests, audits, red-team suite | Exit code 0 for each gate in `CLAUDE.md` | MET locally; CI has not run on this work |
| No secrets in the change | gitleaks clean on the staged commit | MET on the working tree; repeat on the commit |
| Installer checksums published | A `SHA256SUMS` attached beside the installers | OPEN: attach by hand |
| Windows installers | Signature and SHA-256 | OPEN: built, unsigned |
| Known limitations published | `docs/COMPETITIVE_MATRIX_AND_LIMITATIONS.md` | MET |
| Real client test | Wrapped server used in Cursor and Claude Desktop | OPEN |
| API container | Built and probed | MET locally: non-root, read-only, health 200, unsigned webhook 401 |
| Database row-level security | `verify-supabase-rls.sql` on the real project | OPEN: tested on a local stand-in only |
| Mail and DNS records unchanged | Read-only snapshot compared with a baseline | OPEN: no baseline recorded |
| No service account keys | `gcloud iam service-accounts keys list --managed-by=user` is empty | MET on 29 December for the deploy account (0 keys) |
| API runs as its own low-privilege account | `gcloud run services describe` | OPEN: scripts set it; never deployed |
| Deployed image matches the reviewed commit | Image digest and commit | OPEN |
| Legal pages | Counsel review | OPEN |

Most likely to go wrong: launching before review; editing DNS during the pending Workspace verification; creating a
key file "just to unblock" a deploy; changing code after review; claiming more than the tests show.
