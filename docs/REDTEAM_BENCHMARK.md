# Khaquon local red-team benchmark

**20 of 20 scenarios caught.** Reproduce with `cargo build --release --workspace` then `python scripts/run_redteam_suite.py --write-docs`.

These are synthetic scenarios written by the Khaquon authors against Khaquon. They show that the listed
behaviour works, not that other attacks are caught, and they are not a comparison with other products.

| # | Scenario | OWASP MCP | OWASP ASI | How | Result |
|---|---|---|---|---|---|
| 1 | Hidden or bidi Unicode in a description | MCP03 | ASI01 | binary | PASS |
| 2 | Supply-chain postinstall script | MCP04 | ASI04 | binary | PASS |
| 3 | Plaintext secret is found and redacted | MCP01 | ASI03 | binary | PASS |
| 4 | Unpinned remote server (rug-pull risk) | MCP03 | ASI04 | binary | PASS |
| 5 | Deeply nested JSON does not crash the scanner | MCP10 | ASI08 | binary | PASS |
| 6 | Malicious SKILL.md is failed | MCP06 | ASI01 | binary | PASS |
| 7 | Policy with an unenforced egress list is refused | MCP07 | ASI02 | binary | PASS |
| 8 | Shell pipe in an MCP server command | MCP05 | ASI05 | binary | PASS |
| 9 | Tool and server shadowing across configs | MCP03 | ASI02 | binary | PASS |
| 10 | Interpolated SQL write (confused deputy) | MCP05 | ASI02 | binary | PASS |
| 11 | Terminal escape sequences are stripped from replies | MCP06 | ASI09 | binary | PASS |
| 12 | Injected tool reply is quarantined and receipted | MCP06 | ASI01 | binary | PASS |
| 13 | Tool definition changed after listing | MCP03 | ASI04 | binary | PASS |
| 14 | Decoy tool call freezes the proxy | MCP02 | ASI10 | binary | PASS |
| 15 | Secret variables are not passed to the upstream | MCP01 | ASI03 | binary | PASS |
| 16 | DNS rebinding: foreign Host and Origin are refused | MCP07 | ASI03 | binary | PASS |
| 17 | Wrong Content-Type and oversized body are refused | MCP10 | ASI08 | binary | PASS |
| 18 | One changed byte in a receipt log gives exit code 2 | MCP08 | ASI10 | binary | PASS |
| 19 | Kill switch blocks in shadow mode | MCP02 | ASI10 | library test | PASS |
| 20 | A2A replay, cycle and hop escalation are rejected | MCP07 | ASI07 | library test | PASS |
