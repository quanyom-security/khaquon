# Protocols — Khaquon (`caplane-*`)

This document lists the wire formats and protocol surfaces implemented locally, plus explicit compatibility limits and non-guarantees.

## MCP Proxy (`caplane-proxy`)

Two transports are supported:

1. **Stdio**: `caplane-proxy --stdio -- <upstream_cmd> [args...]`
   - Proxies newline-delimited JSON-RPC 2.0 messages between stdin/stdout and the upstream child process.
   - Upstream is spawned with `env_clear()` and a sanitized environment (see [ARCHITECTURE.md](ARCHITECTURE.md)). Secret-looking and injection env keys are always stripped, even if copied from the host.
   - Missing upstream binaries report an actionable error (`executable not found`, PATH/full-path guidance) and exit non-zero.
2. **Streamable HTTP (loopback by default)**: `caplane-proxy --http-listen 127.0.0.1:<port> --upstream <http_url>`
   - Default refuses non-loopback binds (requires explicit `--allow-non-loopback`); `Host`/`Origin` are checked against the DNS-rebinding guard. `localhost`/`127.0.0.1` are always allowed; any additional bare hostname (for example an in-cluster Kubernetes Service DNS name) must be added with a repeatable `--allowed-host <hostname>` flag (scheme, port, wildcard, userinfo, underscore, and whitespace forms are rejected at startup, never trimmed). `--allowed-host` adds hostnames to the `Host` allowlist only.
   - Browser `Origin` headers must either be plain-HTTP same-origin with the validated `Host` (same host and effective port; cross-port `http://localhost:<other>` origins are rejected) or match an explicit exact `--allowed-origin <scheme://host[:port]>` (repeatable; no path, query, fragment, userinfo, or whitespace; default ports normalized). `https` origins require explicit `--allowed-origin`.
   - `POST /mcp` requires `Content-Type: application/json` (media type parsed before `;` parameters); missing/other media types return `415`, duplicate `Content-Type` returns `400`.
   - `1 MiB` request body cap; `64`-level JSON depth guard; strict JSON parsing (no ambiguous encodings).
   - Flags: `--policy <path>`, `--receipt-log <path>`, `--mode shadow|enforce|lockdown`, `--allow-non-loopback`, `--allowed-host <hostname>` (repeatable), `--allowed-origin <scheme://host[:port]>` (repeatable). Policy JSON rejects unknown fields and any `version != 1` fail-closed.

### MCP Protocol Version

- Targeted protocol revision: `2026-07-28` (stateless MCP stdio + Streamable HTTP surface implemented in this workspace).
- Methods implemented: `initialize`, `ping`, `tools/list`, `tools/call` and `notifications/*` (answered with no body, `202` over HTTP). Resources, prompts, sampling and server-initiated streams are not proxied; `GET`/`DELETE /mcp` return `405`.
- `tools/call` accepts both the standard MCP `{name, arguments}` shape and the Khaquon envelope (`agent_id`, `session_id`, `tool`, `schema_json`, `args_json`). Standard clients are recorded as agent `mcp-client`, with one session per proxy process, so a tripped circuit breaker lasts until the proxy restarts. They cannot supply approval tokens, so a step-up is returned as a refusal unless [hosted approvals](#hosted-approvals) are configured.
- In `enforce` mode `tools/list` returns only tools that are in `allowed_tools` and match their `tool_pins` hash. For standard clients the hash covers the whole tool definition the upstream serves (name, description, schemas). A hidden tool's current hash is printed to stderr so it can be reviewed and pinned. The definition is read again before every call, and a name the upstream lists twice is refused. In `enforce` mode an envelope call is also checked against the current definition (whole, or its `inputSchema`) when the upstream returns a tool list; an upstream with no list is checked only against the schema the caller sends. Token and cost budgets do not apply to standard clients, which send no estimate.
- `decoy_tools` in the policy are trap tools listed beside the real ones. A call to one is blocked in every mode, receipted as `deny_decoy`, never forwarded, and freezes the whole proxy: in `enforce` mode every later call is refused until restart, whatever session or agent it names.
- Upstreams: a stdio server is given the MCP `initialize` handshake. An HTTP upstream must be stateless (no `Mcp-Session-Id`) and reply with plain JSON, not SSE. A client has 10 s to send its whole HTTP request, and a call waits at most 30 s for an earlier one before `503` (at most 16 wait; the rest are refused at once). A `503` call was not run and leaves no receipt. `/health` and Host/Origin refusals never wait. An upstream request is abandoned after 10 s over HTTP and 30 s over stdio (120 s for the first stdio `initialize`). A stdio upstream that times out is shut down with its child processes, and the proxy must be restarted. Calls are handled one at a time, so a slow upstream delays other clients of the same proxy.

### Untrusted sources (taint lock)

The optional policy field `untrusted_sources` maps a tool name to a source label:

```json
{
  "version": 1,
  "allowed_tools": ["web.fetch", "fs.read", "email.send"],
  "untrusted_sources": { "web.fetch": "web" },
  "tool_effects": {
    "web.fetch": "read_untrusted",
    "fs.read": "read_trusted",
    "email.send": "egress"
  }
}
```

- When the proxy forwards a call to a listed tool, it marks that session as having read the source. This applies to both `tools/call` shapes and to delegated calls. The mark is set before forwarding, so a failed or quarantined reply counts too. A call that is not forwarded does not count.
- In a tainted session, `mutating`, `egress` and unclassified tools are denied, `bulk_read` and `read_untrusted` tools need a step-up approval, and `read_trusted` tools are allowed. Without [hosted approvals](#hosted-approvals) the shipped proxy has no way to grant that approval (standard MCP clients cannot send one, and no command issues one), so those tools stay refused until a restart. `tool_effects` from the policy file is the whole classification: there are no defaults, so list every tool that should stay usable.
- In `enforce` mode a denied call is not forwarded. In `shadow` mode it is receipted as `deny` and forwarded, as for other policy denials.
- Labels `email`, `ticket`, `web` and `external_doc` always taint. `local_config`, `trusted`, `local`, `config` and `policy` never do. Any other label taints unless `taint_unknown_sources` is `false`. Labels ignore ASCII case and surrounding spaces; tool names must match exactly.
- The mark lasts until the proxy restarts. An approval allows one call and does not clear it.
- A tool in `untrusted_sources` must be in `allowed_tools`; the policy is rejected otherwise. A trusted label is accepted and never taints.
- Without the field, no session is ever tainted.
- **Limits:** the proxy does not inspect content, so only the listed tools taint. The envelope `session_id` is chosen by the caller and is not authenticated: a caller that changes it gets a clean session, so this does not contain a caller that is itself hostile. All standard MCP clients of one proxy process share one session.

### Connecting Cursor or Claude Desktop (stdio)

Add to `.cursor/mcp.json` or `claude_desktop_config.json`, with your own paths and a pinned server version:

```json
{
  "mcpServers": {
    "guarded-files": {
      "command": "caplane-proxy",
      "args": ["--stdio", "--policy", "C:\\khaquon\\policy.json", "--receipt-log", "C:\\khaquon\\receipts.jsonl",
               "--", "npx", "-y", "@modelcontextprotocol/server-filesystem@<version>", "C:\\work"]
    }
  }
}
```

The upstream is started with a cleared environment, so a server that reads an API key from its environment will not receive it. Path arguments are checked by the policy: `deny_path_traversal_and_absolute` (default `true`) refuses absolute paths.

### Reply screening
- Every upstream reply is stripped of terminal escape sequences, other control characters (except tab and newlines) and known invisible and bidi characters (joiners and emoji variation selectors stay, and are ignored when matching phrases) before it reaches the client. Definitions returned by `tools/list` are cleaned the same way.
- A reply containing a known override phrase is quarantined: the client gets a refusal, and a `block_response` receipt records the SHA-256 and size of the reply, not its text. In `shadow` mode it is recorded and passed. This is phrase matching and can be evaded.

### Pre-commit scan (`caplane-scan git-diff`)
- Without flags it scans working-tree changes and untracked files (ignored files are not scanned); `--staged` scans the index. Binary files and submodules are listed as `NOT checked`. A file that is not UTF-8 text, or a config that is not strict JSON, is an error.
- `--stdin` judges only what the diff contains, so it refuses edited configs, renames, quoted paths, word diffs, several commits touching one file, coloured, cut-off and non-diff input. Prefer `--staged` in hooks.

### Wrapping existing client configs
- `caplane-proxy wrap-config <mcp.json> --policy <p> [--mode shadow|enforce] [--apply]` puts the proxy in front of each stdio server. Without `--apply` it only reports. With it, the original is copied to `khaquon/backups` in your user data directory (not beside the config, because it may hold `env` secrets) and the file is replaced atomically (keys are re-sorted). `--unwrap --apply` restores the commands.
- Options you add yourself, such as `--receipt-log`, survive a re-run. A server whose `env` names a variable the proxy will not forward (`PATH`, `NODE_OPTIONS`, `PYTHONPATH` and similar) is left unwrapped. `env` values stay in the config. Their names are passed with `--pass-env`, and those variables, secrets included, reach the upstream as before. Loader and interpreter injection variables are refused. Remote (`url`) servers and files with comments are not handled. Links are refused.
- In `enforce` mode tools need `allowed_tools` and `tool_pins`; start with `--mode shadow` to observe.

### Tool Pinning & Approvals

- Upstream tool schemas are hashed (SHA-256) and pinned; schema drift triggers a rug-pull alert/block depending on mode.
- Step-up approvals are single-use, `agent_id`-bound, short-TTL, and bound to a canonical args hash with nonce replay protection.
- **Non-guarantee:** approval authenticity depends on operator key hygiene; there is no built-in HSM requirement.

### Hosted approvals

Opt-in, `enforce` mode, tested against a local fake server only. The control plane itself is not part of this repository.

```
KHAQUON_API_KEY=... caplane-proxy ... --control-plane https://control.example.com/api/v1 \
  --org-id <org> --approval-pubkey <64 hex> [--api-key-env NAME] [--approval-wait-secs 60]
```

A call that needs a step-up, and carries no local approval token, is held while the proxy asks. `https` is required; `http` is accepted only for `127.0.0.0/8` and `[::1]`. Both requests send `Authorization: Bearer <key>`. Redirects are not followed, environment proxy variables are ignored, TLS roots are the bundled Mozilla set (a private CA is not supported), and replies are capped at 16 KiB.

`POST {url}/approvals` (`Content-Type: application/json`, at most 16 KiB):

```json
{"v":1,"agent_id":"mcp-client","session_id":"mcp-0f3a","tool":"report.export",
 "arg_keys":["limit","table"],"args_sha256":"<64 hex>","args_bytes":42,
 "nonce":"<32 hex>","expires_at_unix_ms":1800000300000}
```

No argument value is sent. `arg_keys` are the sorted top-level key names (empty if the arguments are not an object). The organisation is not sent: the server takes it from the key. Expiry is the call time plus 5 minutes. Reply: any `2xx` with `{"id":"<1 to 128 of A-Za-z0-9_->"}`; other members are ignored.

`GET {url}/approvals/{id}`, every 2 s:

```json
{"status":"pending"}
{"status":"decided","signature":"<128 hex>","decision":{"v":1,"org_id":"...","approval_id":"...",
 "agent_id":"...","session_id":"...","tool":"...","args_sha256":"...","nonce":"...",
 "decision":"approve","expires_at_unix_ms":1800000300000}}
```

Members beside `status`, `decision` and `signature` are ignored; `decision` takes exactly the members shown. `decision.decision` is `approve` or `deny`. Every other member must equal what the proxy asked for, its configured organisation and the id it was given. Any other `status` ends the wait with a denial.

`signature` is Ed25519 (hex) by the pinned key over: the bytes `KHAQUON-CONTROL-APPROVAL-V1\0`; then `org_id`, `approval_id`, `agent_id`, `session_id`, `tool`, `args_sha256`, `nonce`, `decision`, each as a big-endian `u64` byte length followed by the UTF-8 bytes; then `expires_at_unix_ms` as a big-endian `u64`.

Test vector (signing seed: 32 bytes of `0x09`; public key `fd1724385aa0c75b64fb78cd602fa1d991fdebf76b13c58ed702eac835e9f618`): `org-1`, `apr-1`, `agent-1`, `session-1`, `email.send`, the SHA-256 of `{"to":"a@example.com"}`, nonce `000102030405060708090a0b0c0d0e0f`, `approve`, `1800000000000`. SHA-256 of the signing bytes: `642134b30c7fb3d7d27104c273a930466ef079235b3415589aa8293033010d1b`. Signature: `452081d5fb6b4dff7cd0b31ec9737032e21ceb7a4aff18cd5583ed1e417c061b16a88b5b824c12268aab6450106a3f4bc1bca3a27fdcafb72bbb7bda2844af06`.

- A decision is used for the one call that asked for it. Each request has a new random nonce, so an earlier decision does not verify.
- The call is denied on a refusal, a bad or mismatched signature, a `4xx` other than `429` on a poll, any failure of the `POST`, or when no decision arrives within the wait (1 to 300 s, default 60). Outages, `429` and `5xx` while polling are retried until then.
- The proxy handles one call at a time, so while it waits, other calls wait up to 30 s and then get `503`. Your MCP client may give up before the approval wait ends.

### Receipts & Evidence

- A receipt payload (the signed `payload_canonical_json`, keys sorted) has one of two forms. The envelope is `ReceiptV2` in both, and `caplane-verify` checks both the same way.
  - **Inline** (default): `agent`, `args`, `decision`, `mode`, `reason`, `tool`. `args` is a **string** holding the canonical argument JSON. For a quarantined memory write it holds redaction metadata instead, and for a `block_response` receipt the reply's digest and size.
  - **Digest**: `agent`, `args`, `args_bytes`, `args_sha256`, `decision`, `mode`, `reason`, `tool`. `args` is JSON **`null`**, `args_sha256` is the lowercase hex SHA-256 of the canonical argument JSON and `args_bytes` its UTF-8 length. A `block_response` receipt adds `response_bytes` and `response_sha256` (between `reason` and `tool`).
- **Telling them apart:** `args === null` is the digest form and `typeof args === "string"` is inline. A caller cannot forge this, because inline arguments are always a string. A service that must not accept arguments should require `args` to be `null` and `args_sha256` to be present, on every line.
- `--receipt-args digest` uses the digest form for every receipt. In the default mode it is used only when an inline payload would pass 32 KiB, so a default log mixes both.
- In digest mode `reason` can still name argument keys and policy terms, though not argument values from the built-in checks. A digest is not secrecy for guessable arguments: a short or predictable value can be recovered by trying candidates. The setting does not change what is kept for reply screening or memory quarantine in process.

- `ReceiptV2` records are Ed25519-signed, hash-chained JSONL with checkpoints and Merkle roots bound to `total_leaves`.
- `--receipt-log <path>` is append-only with `0o600` and `sync_all()` on Unix.
- `caplane-verify` validates chains offline; 1-byte payload/signature tampering, reordering, truncation, and wrong pubkey fail closed.
- SIEM/OTel export (`ReceiptLedger::export_siem_jsonl`) and HMAC-signed webhooks (`caplane-proxy::webhook`, with an SSRF filter for loopback, RFC1918, link-local, metadata, reserved IPv4/IPv6 ranges and trailing dots) are library code that the proxy does not wire. Nothing is exported or sent. The in-memory records keep at most the latest 10,000 of each; the receipt log is not affected.
- The library also has EdDSA JWT and PKCE S256 checks (`caplane-proxy::auth`). The proxy does not call them, so it does not authenticate callers, and no identity provider has been tested.
- **Non-guarantee:** `ML-DSA-65` post-quantum signatures are a fail-closed stub; only Ed25519 is implemented. `caplane-receipts::pqc` exposes the hybrid policy contract (`HybridPolicy`, `HybridSignatureEnvelope`, `verify_hybrid_envelope`, `describe_pqc_status`); `HybridEd25519MlDsa65` and `MlDsa65Only` fail closed with zero silent downgrade, and `caplane-scan pqc-status` reports the current readiness honestly (`fips_validated: false`, `nist_kats_pinned: false`, `downgrade_permitted: false`).

### A2A Delegation (`caplane-proxy::a2a`)

- `SignedA2aEnvelope` binds `caller_agent`, `target_agent`, `session_id`, `task_id`, `tool`, `scope`, `parent_scope`, `lineage`, `max_hops`, `parent_sig_sha256`, `current_hop`, `nonce`, `issued_at_unix_ms`, `expires_at_unix_ms`, and `canonical_payload` under an Ed25519 signature over a domain-separated (`CAPLANE-A2A-V1\0`), length-prefixed canonical preimage (no comma/separator ambiguity).
- `A2aDelegationVerifier` checks: caller registered in a trusted `agent_id -> pubkey` registry (rejects weak/small-order Ed25519 points); `verify_strict` signature; TTL `<= 1 hour`; `current_hop` in `1..=8`; `lineage.len() == current_hop` with last element equal to `caller_agent`; `target_agent == caller_agent` rejected; no duplicate/empty/wildcard scopes; `scopes ⊆ parent_scopes`; at least one granted scope authorizes the signed `tool` (exact `tool`, `tool:<tool>`, or `<resource>:<action>` matching the dotted tool name); multi-hop children (`current_hop > 1`) must reference via `parent_sig_sha256` a parent envelope previously verified by the same verifier and match its session/task/target identity, hop progression, `max_hops`, validity window, parent scope set, and lineage; payload `<= 64 KiB`; no hidden/control Unicode in string fields; single-use `(session_id, caller_agent, nonce)` replay cache bounded at `50,000` entries with expired entries pruned.
- `ProxyEngine::handle_delegated_tool_call` binds the envelope to the concrete call before consuming the nonce: `target_agent == env.agent_id`, matching `session_id`, signed `tool == env.tool`, and canonicalized `env.args_json` equal to the signed `canonical_payload`, then dispatches through the normal policy/receipt pipeline.
- **Non-guarantee:** this is a local verifier and call-binding contract tested in-process; it is not wired to an external A2A transport, live `SPIFFE`/mTLS identity remains `STUBBED`, replay/verified-parent state is per-process (not shared across replicas or restarts), and delegated-call receipts record the bound tool/session/payload decision but not full delegation provenance (caller, task, scope, lineage, signed nonce).

### Persistent Memory-Write Screening (`caplane-proxy::controls`)

- `screen_memory_write` rejects payloads over `64 KiB` and returns a structured `MemoryScreenRejection { code, detail }` with reason codes `hidden_unicode`, `prompt_injection`, `credential_material`, and `size_cap`. Screening includes whitespace normalization, fullwidth/Cyrillic/Greek homoglyph folding, punctuation-stripped phrase views, and JSON leaf views (space-joined and concatenated) so split-field/split-token payloads are inspected.
- The proxy applies conservative tool-name classification (tokenized on `.`/`:`/`/`/`_`/`-` and camelCase; `memory`/`memories`/`remember`/`observation`/`observations`/`entity`/`entities`/`relation`/`relations` names are screened unless an explicit read verb is present, and unknown verbs fail closed). Name variants such as `memory:write`, `memoryWrite`, `writeMemory`, `rememberFact`, `memory.modify`, `memory.persist`, `memory.record`, `add_observations`, and `create_entities` are screened before upstream dispatch.
- Rejected writes are recorded in a bounded `MemoryQuarantineLedger` (default `10,000` entries, oldest evicted with a counter) containing only the reason code, bounded agent/session/tool labels, timestamp, and a domain-separated SHA-256 fingerprint (`CAPLANE-MEMORY-QUARANTINE-V1\0`) — never raw content or credentials. The fingerprint is a deterministic correlation identifier, not a confidentiality mechanism (low-entropy content can be guess-confirmed).
- For memory-screen rejections, every receipt recorded by the proxy (including shadow-mode, lockdown, pin, rate-limit, and policy decision paths) uses redacted args metadata (`args_redacted: true`, `classification`, `reason_code`, `fingerprint_sha256`, `args_bytes`) instead of raw canonical args, and pending-approval previews use the same redacted string.
- **Non-guarantee:** deterministic static heuristic screening is defense-in-depth, not a guarantee against all poisoned content, and the ledger is in-memory per process (no persistent cross-process quarantine store).

## Control Plane HTTP API (`khaquon serve`)

- Loopback only. JSON responses, `Cache-Control: no-store`, strict CSP, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`.
- Static/UI routes: `GET /`, `GET /static/app.css`, `GET /static/app.js`, `GET /app.css`, `GET /app.js`, `GET /manifest.webmanifest`, `GET /health`.
- Authenticated API routes (cookie session + `X-CSRF-Token` on mutating cookie requests, or `X-Api-Key` where documented):
  - `POST /api/login`, `POST /api/logout`
  - `GET /api/status`, `GET /api/events`, `GET /api/receipts`, `GET /api/cbom`
  - `POST /api/approvals/:id/approve`, `POST /api/approvals/:id/deny`, `POST /api/approvals/decide`
  - `GET /api/compliance/soc2`, `GET /api/compliance/dpdp`, `GET /api/compliance/eu-ai-act`, `GET /api/compliance/cbom`
  - `POST /api/keys/mint`, `POST /api/kill-switch`
- RBAC: `readonly`/`approver`/`auditor`/`admin` capabilities are enforced server-side; unauthorized export/mutation fails closed with `403`.
- `.webmanifest` is served as `application/manifest+json; charset=utf-8`.

## Scanner Formats (`caplane-scan`)

- `scan --format terminal|json|sarif`
- **SARIF 2.1.0**: `version: "2.1.0"`, `runs[0].tool.driver.rules[]` with `KHAQ-*` IDs, `defaultConfiguration.level`, `shortDescription.text`, `help.text`, OWASP properties; `runs[0].results[]` with `ruleId`, `level`, `message`, `locations[].physicalLocation.artifactLocation.uri` (percent-encoded) and `region.startLine`.
- `--output <file>` writes UTF-8 **without** BOM (avoids PowerShell redirection BOM hazards). Output bytes are rejected if they start with a UTF-8 or UTF-16 BOM in tests.
- `cbom` emits CycloneDX 1.7 JSON (static heuristic; `ML-DSA-65` marked stubbed) with an additive `pqcComplianceSummary` mapping observed static detections to six policy references (OMB M-26-15, CNSA 2.0, NIST IR 8547, EU, UK NCSC, India CII) labelled `static-heuristic-not-certification` with `legal-applicability: not-assessed` — policy references are unverified roadmap citations (consult primary sources), not legal advice or a compliance assessment. Static matches can include the scanner's own rule tables, comments, and test fixtures when scanning this repository; triage every finding rather than treating counts as an inventory of deployed cryptography.
- `pqc-status` prints honest JSON readiness for post-quantum signature migration (active `ed25519`; upgrade target `hybrid_ed25519_mldsa65`; `fips_validated: false`; `nist_kats_pinned: false`; `mldsa65_backend_available: false`; `downgrade_permitted: false`).
- `verify-skill` screens skill/instruction files for hidden Unicode and risky directives.
- `verify-receipts` delegates to receipt chain verification.

## Release Packaging

- `.github/workflows/release.yml` triggers on `v*` tags (or manual dispatch for build-only runs) and builds a 5-target matrix: `x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`, `x86_64-apple-darwin`, `aarch64-apple-darwin`, `x86_64-pc-windows-msvc`.
- Each target ships `khaquon`, `caplane-proxy`, `caplane-scan`, `caplane-report`, `caplane-verify`, `caplane-bench` in `khaquon-<os>-<arch>.tar.gz` (Unix) or `.zip` (Windows) with per-archive `.sha256` files; the release job also publishes the five flat Windows `.exe` binaries and a combined `SHA256SUMS` (verified with `sha256sum -c`; 10 artifacts, published for `v0.2.1`).
- `scripts/release.sh` stages the same six local binaries plus `SHA256SUMS` and never uploads or publishes.

## Explicit Non-Guarantees

- No live Firecracker microVM boot in protocol tests (**UNVERIFIED**).
- No FIPS-validated `ML-DSA-65` or `SPIFFE`/`mTLS` CA (**STUBBED**), and no live A2A transport integration.
- No claim of third-party penetration testing, SOC 2 Type II attestation, live Enterprise VPC deployment, customers, ARR, or signed SI/MSSP partners.
