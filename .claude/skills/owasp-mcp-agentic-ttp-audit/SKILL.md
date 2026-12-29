---
name: owasp-mcp-agentic-ttp-audit
description: Review a change against the OWASP MCP Top 10, the OWASP Agentic Top 10 and MITRE ATLAS before calling it done.
---

Review only the changed code. For each risk that the change touches, name a concrete failing input, reproduce it if
you can, and report file and line. "Not applicable" is a valid answer; do not invent findings.

| ID | Risk | Ask of the change |
|---|---|---|
| MCP01 | Token mismanagement and secret exposure | Can a secret reach a log, receipt, report, argument list or the upstream environment? |
| MCP02 | Privilege escalation via scope creep | Can a caller reach a tool, scope or command it was not granted? |
| MCP03 | Tool poisoning | Can a changed, duplicated or hidden tool definition get through? |
| MCP04 | Supply chain and dependency tampering | Is anything fetched or run without a pinned version or hash? |
| MCP05 | Command injection and execution | Does untrusted text reach a shell, SQL, path or process argument? |
| MCP06 | Intent flow subversion | Can text from a tool or file change what the agent does? |
| MCP07 | Insufficient authentication and authorization | Is every check fail-closed, including Host, Origin and signatures? |
| MCP08 | Lack of audit and telemetry | Can an action happen, or be refused, without a receipt? |
| MCP09 | Shadow MCP servers | Can a server be added or replaced without anyone seeing it? |
| MCP10 | Context injection and over-sharing | Is input bounded in size, depth and time? Is more returned than needed? |
| ASI01 | Agent goal hijack | As MCP06, across a whole session. |
| ASI02 | Tool misuse and exploitation | Can an allowed tool be driven to a harmful use by its arguments? |
| ASI03 | Identity and privilege abuse | Can one identity borrow another's grant, session or approval? |
| ASI04 | Agentic supply chain | As MCP04, including skills, prompts and hooks. |
| ASI05 | Unexpected code execution | Can data become code? |
| ASI06 | Memory and context poisoning | Can hostile content persist into a later session? |
| ASI07 | Insecure inter-agent communication | Is delegation signed, scoped, single-use and depth-limited? |
| ASI08 | Cascading failures | Can one slow or broken part stall or flood the rest? |
| ASI09 | Human-agent trust exploitation | Can output mislead the person reading it (escapes, bidi, look-alikes)? |
| ASI10 | Rogue agents | Can a misbehaving agent be stopped, and stays stopped? |

MITRE ATLAS (confirm IDs at https://atlas.mitre.org): AML.T0051 prompt injection, AML.T0054 jailbreak, AML.T0057
data leakage, AML.T0010 supply chain compromise.

Never read protected paths (section 4 of `khaquon-public/CLAUDE.md`). Say which checks you ran and which you skipped.
