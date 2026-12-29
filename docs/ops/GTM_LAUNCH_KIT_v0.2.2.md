# v0.2.2 launch kit (DRAFT ONLY: nothing has been posted, sent or submitted)

Do not use any of this until v0.2.2 is released, the repository is public and the links work.

## Facts you may quote
- Apache-2.0 Rust, `#![forbid(unsafe_code)]`; works offline with no account; uploads nothing.
- Proxy round trip 0.46-0.61 ms median and 0.99-1.40 ms p95, local benchmark, tool list answered in process.
- 313 Rust tests; 20 of 20 synthetic attack scenarios written by us against our own tool. Not a comparison.
- Offline-verifiable Ed25519 receipts; CycloneDX 1.7 CBOM; findings tagged with OWASP MCP and Agentic IDs.
- Windows desktop app; installers are unsigned.
- Say also: response screening is phrase matching and can be evaded; the proxy only sees what is routed through it.

## Show HN
Hacker News does not allow generated or AI-edited text, so **write this post yourself**. Cover: what you built, why
you built it, what it does not do, and how to try it. Link the repository, not the pricing page.

## r/mcp and r/cybersecurity (read each community's self-promotion rules first)
> **I built an offline scanner and proxy for MCP servers (Apache-2.0, Rust)**
> It scans MCP configs for plaintext secrets, piped installers and unpinned packages, and can sit in front of a stdio
> server to pin tool definitions and keep signed receipts. Nothing is uploaded. It is early: installers are unsigned
> and reply screening is simple phrase matching. I would like to hear where it gets your config wrong.

## LinkedIn
> Khaquon v0.2.2: a local, open-source security check for the tools your AI agents call. Scan MCP configs, pin tool
> definitions and keep receipts you can verify offline. No account, nothing uploaded.

## X
> Offline MCP security: scan configs, pin tools, verify signed receipts. Apache-2.0, Rust, Windows app. Nothing
> uploaded.

## Directory submissions
- [Puliczek/awesome-mcp-security](https://github.com/Puliczek/awesome-mcp-security), Tools section:
  `Khaquon - Offline MCP config scanner and local proxy with tool pinning and signed receipts (Rust, Apache-2.0).`
- `awesome-mcp-servers` lists MCP servers. Khaquon is not one, so do not submit it there.
- OWASP GenAI: propose it for their tool listings only after release, using their current submission form.

## Audit Bridge, one page for a security lead
**Problem.** Your developers connect AI assistants to tools through MCP. Those configs hold credentials, run
downloaded packages and change without review.
**What you get** (US$2.5K-7.5K, creditable to a first-year VPC agreement): a scan of the configs you choose, a
cryptography inventory, a proxy trial in shadow (observe-only) mode, and a written evidence pack with findings and fixes.
**What it is not.** Not a penetration test, certification or guarantee. Scope is agreed in writing first.

## Enterprise roadmap, honestly
| Item | Status |
|---|---|
| Okta / Entra SSO, SIEM ingestion | PLANNED |
| FIPS 204 ML-DSA-65 with NIST KATs | STUBBED |
| SPIFFE / mTLS CA | STUBBED |
| Firecracker KVM guest boot (<50 ms p99) | UNVERIFIED |
| SOC 2 Type II, third-party penetration test | PLANNED |
| RAG Shield runtime, live billing | PLANNED |

## After deploy: search checklist
1. Confirm `/pricing`, `/legal/privacy` and `/sitemap.xml` return 200, and the home page links to the repository.
2. Verify the domain in Google Search Console and Bing Webmaster Tools and submit the sitemap. Do not change
   existing DNS records; adding a verification record needs your approval.
3. Check that the Search Console generative AI setting is set to include.
4. Two SEO plugins are enabled. Turn one off, then run `/seo audit https://quanyom.com`.
5. Fix: `/services` duplicates `/pricing`; `/logo-design` and `/cosmos` should be noindex; pick one trailing-slash
   form; add index pages for guides, rules and integrations.
6. First content: per-client `mcp.json` secret how-tos, pinning changed tool descriptions, offline scanning, and
   rule pages that show false-positive examples. No search volumes were measured.
