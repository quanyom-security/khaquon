# Competitive matrix and honest limitations

Checked 29 December 2026. "Their docs" means what each project or vendor says about itself (GitHub README or home
page, linked below). We did not install, run or benchmark any of them, so this compares stated scope, not
effectiveness. Where a cell says "not seen", we did not find it in what we read; that is not a claim it is missing.
Khaquon entries describe the current source, which is **ahead of the v0.2.1 release**.

| Project | What it is | Licence | Overlap with Khaquon | Where it goes further than Khaquon |
|---|---|---|---|---|
| [Pipelock](https://github.com/pipelab-org/pipelock) (v3.9.0) | Network and MCP firewall with signed action receipts | Apache-2.0 (paid tiers exist) | MCP proxy that scans tool descriptions, arguments and responses; offline-verifiable signed receipts; static HTML evidence reports | HTTP, WebSocket and A2A egress scanning, secret-exfiltration and SSRF controls on traffic, host containment options, signed releases with provenance |
| [Snyk Agent Scan](https://github.com/snyk/agent-scan) | Scanner for agents, MCP servers and skills | Apache-2.0, needs a Snyk API token | Config and skill scanning, prompt-injection and sensitive-data checks | Discovers installed agents machine-wide and connects to servers to read their tool descriptions |
| [Ramparts](https://github.com/highflame-ai/ramparts) | MCP and skill scanner | Apache-2.0 | Static checks, SARIF, OWASP mapping | Scans live servers, YARA rules with decoding passes, OSV lookups for server packages |
| [ToolHive](https://github.com/stacklok/toolhive) | Platform that runs MCP servers in containers | Apache-2.0 | Gateway in front of servers, client integration, desktop app | Container isolation per server, identity and access policy, registry, Kubernetes operator |
| [mcp-context-protector](https://github.com/trailofbits/mcp-context-protector) (archived) | Security wrapper for MCP servers | Apache-2.0 | Configuration pinning, ANSI sanitization, response quarantine | Trust-on-first-use approval, pluggable guardrail models, review and release of quarantined responses, pinning of server instructions |
| [Lasso MCP Gateway](https://github.com/lasso-security/mcp-gateway) | Plugin gateway for MCP servers | MIT | Request and response screening, config wrapping | Secret and PII masking plugins; optional hosted guardrail (API key) |
| [Cisco MCP Scanner](https://github.com/cisco-ai-defense/mcp-scanner) | Scanner for MCP servers (only its repository and search listing were checked) | See repository | MCP scanning | Not reviewed in detail |
| [Lakera / Check Point AI Guardrails](https://docs.lakera.ai/docs/quickstart) | Hosted guardrail API | Commercial | Prompt-injection screening | Model-based detection across many attack styles, PII and content checks |
| [C1.ai](https://www.c1.ai) | Identity governance for people, non-human identities and agents | Commercial | Credential handling outside agent context | Identity lifecycle, access reviews, runtime governance, discovery of unsanctioned tools |

**Not reviewed** (no claim is made about them): Akto, Harmonic Security, Knostic, Zenity, Noma, Onyx, Runlayer,
MintMCP, Aembit, Speakeasy, Docker MCP Gateway, Microsoft MCP Gateway, IBM ContextForge, Prisma AIRS, CrowdStrike
Falcon AIDR, Cloudflare MCP Portals, AWS AgentCore.

## Where a narrow opening looks real
Windows-first, offline, no account, no container: a desktop console and a proxy that wraps `.cmd` shim servers,
decisions made without a model, and receipts verifiable offline. This describes our own design. It does not say
others lack each part, and Pipelock in particular also issues offline-verifiable receipts.

## What Khaquon offers, stated narrowly

- One Apache-2.0 Rust workspace (`#![forbid(unsafe_code)]`) that works offline with no account: static scan,
  CycloneDX 1.7 CBOM, proxy, offline receipt verification, evidence dossier and a Windows desktop and tray app.
- Deterministic decisions: an allowlist, typed argument rules and a pinned hash of each tool definition. Nothing is
  decided by a model.
- Decoy tools that freeze the proxy when called.
- `wrap-config` with a dry run, backup and `--unwrap`.

We do **not** claim to be better than the projects above at detecting attacks. Several of them detect more.

## Honest limitations and threat boundaries

### Mediation
- The proxy only sees calls routed through it. An agent with a shell, file or network tool of its own, or a config
  that lists a server directly, bypasses it completely.
- Preventing bypass needs operating-system controls: a container or VM, a restricted user account, and egress rules.
  Khaquon does not provide these (its sandbox adapters are experimental).
- One proxy wraps one server. It cannot see tool names colliding across servers at run time.
- Resources, prompts, sampling and server-initiated streams are not proxied.

### Detection
- Response screening is a short list of English override phrases plus removal of terminal escapes and known invisible
  and bidi characters (joiners and emoji variation selectors stay, so they can still carry hidden data). Rewording, other languages, encodings or images get past it. It is a tripwire, not a classifier.
- Scanner rules are static heuristics. No findings does not mean safe.
- Shadowing detection sees only server names and the tool names written in config files.

### Evidence
- A verified receipt chain proves the listed receipts were not altered after signing. It does **not** prove that the
  log is complete, that the host was honest, or that every action was mediated.
- Whoever holds the signing seed can produce a new, valid chain. Keep checkpoints somewhere the host cannot rewrite.
- Canonical JSON uses RFC 8785 key ordering, but strings are NFC-normalized and numbers are not reformatted, so it is
  not a full RFC 8785 implementation.

### Operation
- Calls are handled one at a time, so a slow upstream delays every client of that proxy.
- The command-line proxy keeps its receipts in memory without limit.

### Status of other items
| Item | Status |
|---|---|
| Local scanner, CBOM, proxy, receipt verification, desktop app | In the source; newer features not in a release |
| Team sync, CI dashboards, hosted vault | PLANNED (beta waitlist) |
| Continuous Strike runner, RAG Shield | PLANNED |
| Firecracker/libkrun guest boot (<50 ms p99) | UNVERIFIED |
| ML-DSA-65 + NIST KATs, SPIFFE/mTLS CA | STUBBED |
| Okta/Entra SSO, SIEM ingestion, external pentest, SOC 2 Type II, live merchant-of-record checkout | PLANNED |
