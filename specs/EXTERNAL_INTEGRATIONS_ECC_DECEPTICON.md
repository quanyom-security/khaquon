# External integrations: `affaan-m/ecc` and `BitterSecurity/Decepticon`

Reviewed 29 December 2026, read-only through the GitHub API (licence files, top-level layout, README, and ecc's
`verification-loop` skill). Nothing was cloned, installed or run. This was not a code or security audit of either project.

| Project | Licence | Taken | Not taken |
|---|---|---|---|
| `affaan-m/ecc` (agent harness) | MIT | One practice, written in our own words: record exit status before summarizing, and never report skipped or blocked checks as passing (`.claude/commands/`) | Its hooks, skills, agents, installers and MCP configs. Our `.claude/settings.json` hooks and deny rules are unchanged |
| `BitterSecurity/Decepticon` (autonomous offensive agent, Python and Docker) | Apache-2.0 | Nothing | All code. An autonomous attack agent does not belong in a local defensive tool, and its installer is a piped remote script |

No third-party code or assets were copied, so no `THIRD_PARTY_NOTICES.md` is needed.

## Added alongside this review (original work)

`decoy_tools` in `caplane-proxy`: a general honeytoken idea applied to MCP tool names. It was not derived from either
project. It is part of Community OSS (`$0`). The red-team suite gained no network-facing capability, so it has no
target and no `--scope` option; it still tests only the local binaries with synthetic files.

Team, Red-Team + RAG and Enterprise entitlements are unchanged.
