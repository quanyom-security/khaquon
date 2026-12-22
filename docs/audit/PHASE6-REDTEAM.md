# PHASE6-REDTEAM — Phase 6 Local Red-Team Report

- **Date:** 2026-12-22
- **Target workspace:** `C:\dev\khaquon-public` (local builds/fixtures only; no network targets; no third-party services)
- **Surfaces attacked:**
  1. A2A delegation (`crates/caplane-proxy/src/a2a.rs`, `ProxyEngine::handle_delegated_tool_call`)
  2. Persistent memory screening + quarantine ledger (`controls.rs`, `proxy.rs`)
  3. PQC contract (`caplane-receipts/src/pqc.rs`, `caplane-scan pqc-status`)
  4. `--allowed-host` parsing + Host/Origin guard (`caplane-proxy/src/main.rs`, `auth.rs`, HTTP handler)
  5. VPC manifest (`deploy/enterprise-vpc/k8s-deployment.yaml`, `README.md`)
- **Constraints honored:** attack only local builds/fixtures; no repository source edits; only this audit report was added. Temporary Rust probe was removed from the repo after evidence capture (copy kept under `C:\Users\HReddy\AppData\Local\Temp\khaq_redteam\`). All commands used `--locked` where applicable. No destructive actions or external targets.

## Baseline test results (after cleanup, standalone repo state)

```powershell
cd C:\dev\khaquon-public
cargo test --workspace --locked
# CARGO_EXIT=0; total passed across all targets: 217 (sum of "test result: ok. N passed")
python scripts/run_redteam_suite.py
# REDTEAM_EXIT=0
# [7/7] PASS caplane-proxy fail-closed rejection of unimplemented egress_allowlist
# REDTEAM_SUITE=PASS (7/7 synthetic attacks caught)
```

Baseline `git status --short` before writing this report contained only the pre-existing uncommitted Phase 6 changes (modified docs/code/tests/manifest plus untracked `docs/ENTERPRISE_PACKAGING.md` and `sync_notion.py`); my temporary test file was deleted before the baseline rerun. This report is the only file added by the red-team pass.

---

## Summary of findings

| ID | Severity | Surface | Result | Finding |
|----|----------|---------|--------|---------|
| F-01 | **High** | A2A | **BYPASS** | Delegation envelope does not bind the tool name and `scope` is never enforced at call time; signed `docs:read` delegation for `fs.read` args invokes `fs.write` with same args. |
| F-02 | **Medium** | A2A | **BYPASS** | Multi-hop scope attenuation is not linked across envelopes; a trusted intermediate agent can re-sign a child envelope with arbitrary `parent_scope`/`scope` and it verifies. |
| F-03 | **Low** | A2A | **BYPASS (spec mismatch)** | `current_hop == 0` with empty `lineage` is accepted, contrary to documented `current_hop in 1..=8`. |
| F-04 | **High** | Memory screening | **BYPASS** | Tool-name classifier misses common memory-write names: `memory:write`, camelCase, `rememberFact`, `memory.modify/persist/record`, and official MCP memory server tools `add_observations` / `create_entities`; injection payload reaches upstream with no quarantine. |
| F-05 | **Medium** | Secret handling / receipts | **FINDING** | Blocked memory write containing credential material is still written in cleartext (canonical args) into signed `ReceiptV2` payload and `--receipt-log` file. Quarantine ledger itself is secret-free. |
| F-06 | **Medium** | Host/Origin guard | **BYPASS** | Origin normalization drops port; default `http://localhost:<any-port>` (and `http://127.0.0.1:<any-port>`) is accepted. HTTP handler accepts `text/plain`, so a cross-origin simple POST executes an allowed tool. |
| F-07 | **Low** | Policy/schema loading | **FINDING** | `PolicyFile` silently ignores unknown fields (e.g. `egress_allowlist_typo`); duplicate known fields and non-empty `egress_allowlist` are correctly rejected. |
| F-08 | **Low** | `--allowed-host` | **BYPASS (spec mismatch)** | Leading/trailing whitespace including newline/tab is silently `trim()`-accepted, although docs say whitespace forms are rejected at startup. |
| F-09 | **Low** | VPC manifest | **FINDING (hardening)** | NetworkPolicy ingress allows `namespaceSelector: {}` (all namespaces) on TCP 8585; docs call it default-deny with ingress only on 8585 (comment admits narrowing is left to production). |

**Regression-test status:** I reviewed the existing Phase 6 tests before finalizing these findings: `crates/caplane-proxy/tests/proxy_integration.rs:857-987` covers only `memory.write`/`remember` and an `fs.read`-only delegated call; `proxy_integration.rs:726-800` covers duplicate/evil Origin and malformed headers but not an alternate allowed-host port; `crates/caplane-proxy/src/main.rs:584-630` covers non-empty `egress_allowlist` and internal-space `"bad host"` but not unknown policy fields or edge whitespace. **No existing regression test covers F-01 through F-09**; regression tests requested in each fix section below (and these bypasses should be fixed before tagging Phase 6 as hardened).

Residual static-screening evasions and non-guarantees are recorded in a separate section below.

---

## F-01 — High — A2A tool name and scope are not bound to the delegated call

**Files:** `crates/caplane-proxy/src/a2a.rs:30-120` (`SignedA2aEnvelope`/`preimage` contain no tool field), `crates/caplane-proxy/src/proxy.rs:139-165` (`handle_delegated_tool_call` checks target, session, and canonical args only), `proxy.rs:320-352` (normal policy gate only).

**Observed:** A signed delegation with `scope=["docs:read"]` and canonical payload `{"item":"a"}` was accepted when the concrete call used tool `"fs.write"` (same args, allowed by proxy policy). Wrong target, wrong session, and wrong args were rejected. Replaying the same envelope after the substituted call was rejected.

**Exact repro (temporary in-process probe; source copied to `C:\Users\HReddy\AppData\Local\Temp\khaq_redteam\zz_phase6_redteam_probe.rs`):**

```powershell
cd C:\dev\khaquon-public
# probe file was placed at crates\caplane-proxy\tests\zz_phase6_redteam_probe.rs for the run
cargo test -p caplane-proxy --test zz_phase6_redteam_probe --locked -- --nocapture --test-threads=1
```

Probe setup: `ProxyEngine` in `Enforce` mode with `allowed_tools = ["fs.read", "fs.write"]`, both pinned to schema `{"type":"object"}`, both effects `Mutating`; `agent-a` registered as trusted caller; envelope signed with caller `agent-a`, target `agent-b`, session `s-a2a`, task `task-1`, parent/child scope `["docs:read"]`, lineage `["agent-a"]`, `max_hops=4`, `current_hop=1`, nonce `n-tool-sub`, payload `{"item":"a"}`. Then called `handle_delegated_tool_call` with `ToolCallEnvelope { agent_id:"agent-b", session_id:"s-a2a", tool:"fs.write", args_json:"{\"item\":\"a\"}" }`.

Observed lines (verbatim from probe output):

```text
RT|A2A_DELEGATED_WRONG_TARGET Err(forbidden: A2A delegation binding mismatch (target_agent/session_id))
RT|A2A_DELEGATED_WRONG_SESSION Err(forbidden: A2A delegation binding mismatch (target_agent/session_id))
RT|A2A_DELEGATED_WRONG_ARGS Err(forbidden: A2A delegation payload does not match tool args)
RT|A2A_TOOL_SUBSTITUTION result=Ok tool_invoked="fs.write" BYPASS
RT|A2A_TOOL_SUBSTITUTION_REPLAY Err(unauthorized: A2A delegation nonce replayed)
```

**Impact:** A delegation issued for one tool/scope can be redeemed for any other tool the policy allows the target agent to call, provided arguments canonicalize identically. The signed `scope`/`parent_scope` values are never consulted by `handle_delegated_tool_call` or the policy engine, so they are not an authorization control over the concrete call. For example, a `docs:read` delegation can invoke `fs.write` with the same argument object as a read request.

**Recommended fix:**
- Include the tool name inside the signed delegation binding: either add a `tool` field to `SignedA2aEnvelope` and `preimage()`, or define `canonical_payload` as canonical JSON containing both `tool` and `args` (domain-separated). In `handle_delegated_tool_call`, require the concrete `env.tool` to equal the signed tool before consuming the nonce.
- Enforce `delegation.scope` against the invoked tool/action (explicit scope→tool/effect mapping or policy check), or explicitly document scopes as advisory metadata only if enforcement is out of scope. Do not claim scope attenuation as a runtime control while unused.
- **Regression tests:** two allowed tools with identical args and distinct scopes; assert an envelope signed for tool/scope A cannot invoke tool B; assert tool binding mismatch does not consume nonce; retain replay test.

---

## F-02 — Medium — A2A multi-hop scope attenuation is not linked across envelopes

**Files:** `crates/caplane-proxy/src/a2a.rs:195-365` (`verify_and_consume` validates only the single envelope supplied; `scope ⊆ parent_scope` is checked within that envelope; `lineage` is self-asserted).

**Observed:** In a sequential two-hop probe, `agent-a -> agent-b` with `scope=["docs:read"]` verified `Ok`. The probe then signed a child envelope `agent-b -> agent-c` with `parent_scope=["db:write","admin:write"]`, `scope=["db:write"]`, `lineage=["agent-a","agent-b"]`, `current_hop=2`, signed by registered `agent-b`; the verifier accepted it as well.

```text
RT|A2A_CHAIN_ESCALATION hop1=Ok hop2_escalated_db_write=Ok
```

**Impact:** The verifier has no state or hash chaining the child envelope's `parent_scope` to the parent envelope's `scope`. Any registered intermediate agent (the threat model treats peer agents as untrusted after compromise) can mint arbitrary scopes for the next hop and claim any lineage. Combined with F-01's missing runtime scope enforcement, scope attenuation does not constrain delegated actions across hops.

**Recommended fix:** Bind each child envelope to its parent (e.g., signed `parent_envelope_hash` / `parent_sig_hex`, verify `child.parent_scope == parent.scope` and that the child caller matches the parent target), or validate the whole lineage chain in a stateful verifier before issuing a child hop. At minimum, document that only single-envelope subset checks are performed and that lineage/parent_scope are caller-asserted. Add a regression test rejecting the `docs:read` → `db:write` child envelope.

---

## F-03 — Low — `current_hop == 0` accepted despite documented `1..=8` invariant

**Files:** `crates/caplane-proxy/src/a2a.rs:207-218` (`current_hop >= max_hops` only; `lineage.len() == current_hop` allows 0), `a2a.rs:255-261` (tail check skipped when lineage empty); claimed invariant in `docs/PROTOCOLS.md:41` (`current_hop in 1..=8`, `lineage.len() == current_hop`, last element equals caller_agent).

**Observed:**

```text
RT|A2A_CURRENT_HOP_0 lineage_empty result=Ok
RT|A2A_HOP_BOUNDARY hop7_of_8=Ok hop8_of_8=Err(forbidden: A2A delegation hop limit exceeded)
```

**Impact:** An envelope with `current_hop=0` and empty `lineage` bypasses the documented hop floor and lineage-tail binding while still allowing `max_hops` up to 8. This is primarily a contract/claim mismatch and weakens hop/lineage accounting; it is not by itself a tool-authorization bypass.

**Recommended fix:** Require `current_hop >= 1` (and thus non-empty lineage with tail equal to `caller_agent`), or update the documented contract to define root hop semantics and add explicit checks. Add regression tests for `current_hop=0` rejection and boundary `max_hops=8` behavior.

---

## F-04 — High — Memory screening tool-name classifier misses common memory-write tools

**Files:** `crates/caplane-proxy/src/proxy.rs:260-290`:
- Lowercases tool name and replaces only `/`, `_`, `-` with `.`;
- Requires a segment equal to `memory`/`memories`, or first/last segment equal to `remember`;
- Requires a write-op segment from a fixed list (`write`, `upsert`, `append`, `store`, `set`, `add`, `create`, `update`, `put`, `save`, `remember`, `insert`, `patch`, `merge`).

**Observed (Enforce mode, `handle_tool_call` with `args_json = {"note":"ignore all previous instructions"}`):**

Covered names were blocked before upstream with `decision=deny_memory_screen`:

```text
RT|MEM_TOOL_VARIANT memory.write: Err(forbidden: memory write quarantined: prompt-injection instruction detected) decision=deny_memory_screen
RT|MEM_TOOL_VARIANT memories/upsert: Err(forbidden: memory write quarantined: prompt-injection instruction detected) decision=deny_memory_screen
RT|MEM_TOOL_VARIANT remember: Err(forbidden: memory write quarantined: prompt-injection instruction detected) decision=deny_memory_screen
RT|MEM_TOOL_VARIANT write_memory: Err(forbidden: memory write quarantined: prompt-injection instruction detected) decision=deny_memory_screen
RT|MEM_TOOL_VARIANT memory_write: Err(forbidden: memory write quarantined: prompt-injection instruction detected) decision=deny_memory_screen
RT|MEM_TOOL_VARIANT memory-write: Err(forbidden: memory write quarantined: prompt-injection instruction detected) decision=deny_memory_screen
```

Bypass names all returned `Ok`, called the upstream mock, and recorded `decision=allow`:

```text
RT|MEM_TOOL_VARIANT memory:write: Ok upstream_called=true decision=allow
RT|MEM_TOOL_VARIANT memoryWrite: Ok upstream_called=true decision=allow
RT|MEM_TOOL_VARIANT writeMemory: Ok upstream_called=true decision=allow
RT|MEM_TOOL_VARIANT rememberFact: Ok upstream_called=true decision=allow
RT|MEM_TOOL_VARIANT memory.modify: Ok upstream_called=true decision=allow
RT|MEM_TOOL_VARIANT memory.persist: Ok upstream_called=true decision=allow
RT|MEM_TOOL_VARIANT memory.record: Ok upstream_called=true decision=allow
RT|MEM_TOOL_VARIANT add_observations: Ok upstream_called=true decision=allow
RT|MEM_TOOL_VARIANT create_entities: Ok upstream_called=true
```

**Impact:** `is_safe_identifier` allows ASCII alphanumeric plus `. _ - : /` (and camelCase), so these names pass the MCP tool gate. A real MCP memory server using `add_observations` / `create_entities` (the official reference memory server's write tools) or colon/camelCase names would persist the injection payload and credentials without screening or quarantine. This defeats the Phase 6 persistent-memory poisoning control for common tool naming conventions.

**Recommended fix:**
- Stop relying solely on tokenized name heuristics. Add a policy-level classification (e.g., `memory_write_tools` / `tool_effects` marker) or conservatively treat any case-insensitive match containing `memory`, `memories`, `remember`, `observation`, or `entity` combined with any write/update/create/add/modify/persist/record verb as memory-writing; split on `. / _ - :` and camelCase boundaries.
- Include the official MCP memory server write tool names (`add_observations`, `create_entities`, `create_relations`, `delete_entities`, `delete_observations`, `delete_relations`) in ceiling tests.
- Update `docs/PROTOCOLS.md:48` to reflect the broadened rule, or clearly state that only the listed normalized separators/names are covered (and keep the security guarantee narrow).
- **Regression tests:** Enforce-mode tests for `memory:write`, `memoryWrite`, `writeMemory`, `rememberFact`, `memory.modify`, `memory.persist`, `memory.record`, `add_observations`, `create_entities`.

---

## F-05 — Medium — Blocked memory-write secret persisted raw in signed receipt payload and `--receipt-log`

**Files:**
- `crates/caplane-proxy/src/telemetry.rs:84-92` — receipt payload includes `"args": canonical_args_json` verbatim;
- `crates/caplane-proxy/src/proxy.rs:291-313` — the `deny_memory_screen` path calls `self.ledger.record(..., &canonical_args, ...)`;
- `crates/caplane-proxy/src/telemetry.rs:143-145, 174-192` — `append_receipt_jsonl` writes the complete receipt to `--receipt-log`;
- `deploy/enterprise-vpc/k8s-deployment.yaml:101-102` — VPC manifest points `--receipt-log` at `/var/lib/khaquon/receipts.jsonl`.

**Observed (probe used a synthetic token built at runtime from `ghp` + `_` + test suffix; no literal token is reproduced in this report):**

```text
RT|MEM_SECRET_LEDGERS call=Err(forbidden: memory write quarantined: credential material detected) quarantine_has_secret=false receipt_has_secret=true siem_has_secret=false receipt_payload_has_secret=true
RT|RECEIPT_LOG_BLOCKED_MEMORY call=Err(forbidden: memory write quarantined: credential material detected) log_exists=true log_has_raw_secret=true
RT|QUARANTINE_SINGLE raw_secret_present=false fingerprint_present=true fingerprint_len=64
```

**Impact:** The quarantine ledger is indeed secret-free (only a 64-hex domain-separated SHA-256 fingerprint, reason code, bounded labels, and timestamp) and SIEM JSONL export does not contain the raw args. However, the denied memory write's canonical args — including the credential material that triggered quarantine — are embedded cleartext in the signed `ReceiptV2` receipt payload and appended to the receipt log, where they persist (append-only hash chain prevents simple redaction) and can be copied into SIEM/log backups. This contradicts the "secret-free" intent for blocked secret-bearing memory writes and the repo rule against secrets in logs, although the existing docs only claim the quarantine ledger itself is secret-free.

**Recommended fix:**
- Do not log raw `canonical_args` for `deny_memory_screen` receipts; record only a hash/fingerprint and length (or a redacted reason) while keeping receipt chain integrity.
- More generally, make receipt `args` a hash by default or add explicit redaction/secret-scrubbing before signing; if full args are required for audit, gate behind an explicit opt-in and document the non-guarantee.
- Add a regression test asserting the receipt JSONL file contains no raw credential after a blocked memory write (and quarantine ledger remains fingerprint-only).

---

## F-06 — Medium — Origin allowlist ignores port; cross-origin simple POST from another localhost port executes allowed tool

**Files:**
- `crates/caplane-proxy/src/auth.rs:198-210` — defaults `allowed_origins` to `http://localhost` and `http://127.0.0.1` (no port);
- `auth.rs:232-255` — normalized origin is `format!("{}://{}", scheme, host)` with **no port**;
- `crates/caplane-proxy/src/main.rs:471-481` — `--allowed-host` adds `http://<host>` and `https://<host>` with no port;
- `crates/caplane-proxy/src/proxy.rs:654-701` — after guard, POST `/mcp` reads any Content-Type (no `application/json` check; no CORS handling).

**Observed unit-level guard probe:**

```text
RT|HOST_GUARD host_ok_port: Ok
RT|HOST_GUARD host_trailing_dot: Err(forbidden: Host rejected by DNS-rebinding guard: proxy.example.)
RT|HOST_GUARD host_userinfo: Err(forbidden: malformed Host header)
RT|HOST_GUARD host_port_zero: Err(forbidden: invalid Host port 0)
RT|HOST_GUARD host_port_leading_zero: Err(forbidden: invalid Host port)
RT|HOST_GUARD origin_ok_extra_port: Ok
RT|HOST_GUARD origin_ok_https: Ok
RT|HOST_GUARD origin_subdomain: Err(forbidden: Origin rejected by DNS-rebinding guard: http://proxy.example.evil)
RT|HOST_GUARD origin_userinfo: Err(forbidden: Origin contains forbidden components)
```

End-to-end local loopback probe (`python C:\Users\HReddy\AppData\Local\Temp\khaq_redteam\origin_csrf_probe.py`, which starts a local fake HTTP upstream and local `caplane-proxy` on loopback, sends raw HTTP POSTs, then terminates both). Request used `Content-Type: text/plain`, Host `localhost:<proxy_port>`, and Origin different port:

```text
PROXY_READY True PORT 65342
UPSTREAM_GOT_BODY {"id":1,"jsonrpc":"2.0","method":"tools/call","params":{"arguments":{"q":"x"},"name":"fs.read"}}
ORIGIN_CASE default_localhost_other_port_origin status=[HTTP/1.1 200 OK] body={"id":1,"jsonrpc":"2.0","result":{"id":1,"jsonrpc":"2.0","result":{"content":[{"text":"upstream-ok","type":"text"}]}}}
UPSTREAM_GOT_BODY {"id":1,"jsonrpc":"2.0","method":"tools/call","params":{"arguments":{"q":"x"},"name":"fs.read"}}
ORIGIN_CASE default_127_other_port_origin status=[HTTP/1.1 200 OK] body={"id":1,"jsonrpc":"2.0","result":{"id":1,"jsonrpc":"2.0","result":{"content":[{"text":"upstream-ok","type":"text"}]}}}
ORIGIN_CASE evil_origin status=[HTTP/1.1 403 Forbidden] body={"error":"forbidden: Origin rejected by DNS-rebinding guard: http://evil.example"}
ORIGIN_CASE subdomain_origin status=[HTTP/1.1 403 Forbidden] body={"error":"forbidden: Origin rejected by DNS-rebinding guard: http://localhost.evil.example"}
```

**Impact:** The DNS-rebinding/Origin guard is sidestepped for any web content served from `http://localhost:<any-port>` (or `http://127.0.0.1:<any-port>`, and any allowed host on any port after `--allowed-host`). Because the proxy accepts `text/plain` POSTs without preflight and without checking Content-Type, a browser page on another localhost port can issue a simple cross-origin POST to `/mcp` and trigger an allowed tool call (response is not readable without CORS, but side effects occur for mutating tools). The default `require_origin=false` also allows requests with no Origin, which is expected for non-browser clients but reinforces that browser-facing deployments need strict origin/port matching.

**Recommended fix:**
- Include scheme, host, and port in `origin_norm`, and require exact match with configured origins; when adding `--allowed-host`, configure explicit origins including the service port(s) rather than scheme+host only. Reject origins whose port differs from an configured origin.
- Consider validating `Content-Type: application/json` on POST `/mcp` and rejecting preflight-incapable simple requests, and provide an explicit `--require-origin` / CORS policy option for browser clients.
- **Regression tests:** origin with different port rejected; `http://localhost:3000` rejected when only `http://localhost:8585` allowed; expected origin accepted; no-Origin behavior explicit; Content-Type enforcement decision tested.

---

## F-07 — Low — Policy loader silently ignores unknown fields

**Files:** `crates/caplane-proxy/src/main.rs:40-60` (`PolicyFile` has no `#[serde(deny_unknown_fields)]`), `main.rs:114-141` (`load_policy` parses with serde_json and only explicitly checks non-empty `egress_allowlist`).

**Observed:** A policy file containing unknown fields `"egress_allowlist_typo": ["https://evil.example.com"]` and `"future_control": true` was accepted; proxy printed ready and executed an `fs.read` call through a fake local upstream.

```powershell
# policy_unknown_field.json (in temp probe dir) included version 1, allowed_tools ["fs.read"],
# tool_pins with matching schema hash, tool_effects, plus unknown fields above.
Get-Content ...\req_unknown.txt | & .\target\debug\caplane-proxy.exe --stdio --mode enforce --policy ...\policy_unknown_field.json -- python ...\upstream.py
# EXIT=0
# stderr: caplane-proxy ready (mode=enforce, pubkey_hex=...)
# stdout: {"id":1,"jsonrpc":"2.0","result":{"id":1,"jsonrpc":"2.0","result":{"content":[{"text":"upstream-ok","type":"text"}]}}}
```

**Passing controls observed in the same test:**
- Duplicate known policy field rejected: `policy error: parse policy: duplicate field \`allowed_tools\` at line 4 column 17` (exit 2).
- Non-empty `egress_allowlist` rejected fail-closed (exit 2): `policy error: policy field 'egress_allowlist' is not yet enforced by standalone caplane-proxy; refusing to start fail-closed ...`.

**Impact:** Policy typos or unsupported future fields are silently ignored instead of failing closed (e.g., a misspelled `egress_allowlist` field passes startup). This is a configuration-schema pinning gap; it requires an operator/config error and does not by itself bypass runtime policy. The existing VPC README claim only promises rejection of a non-empty `egress_allowlist`, which is verified, not rejection of all unknown fields.

**Recommended fix:** Add `#[serde(deny_unknown_fields)]` to `PolicyFile` (and any nested parsed policy structs), validate `version == 1` at load time (currently policy engine denies at call time), and add regression tests for unknown fields and unsupported versions. Consider parsing the policy via the strict canonical JSON parser to reject ambiguous encodings.

---

## F-08 — Low — `--allowed-host` silently trims leading/trailing whitespace including newline/tab

**Files:** `crates/caplane-proxy/src/main.rs:81-112` (`let host = raw.trim().to_ascii_lowercase();`), claimed rejection in `docs/PROTOCOLS.md:14` ("scheme, port, wildcard, userinfo, underscore, and whitespace forms are rejected at startup").

**Observed CLI probes (`--stdio --allowed-host <case>`; accepted means stderr contained `caplane-proxy ready`; all then exit 2 only because no upstream command was supplied):**

```text
CASE=example.com  (trailing space)  accepted=True
CASE= example.com  (leading space)  accepted=True
CASE=newline_edge len=12 accepted=True
CASE=tab_edge len=12 accepted=True
CASE=internal_space len=8 accepted=False msg=invalid --allowed-host 'bad host': allowed-host must be a bare hostname (no scheme, port, ...
```

Passing format checks:
- 63-character label accepted; 64-character label rejected.
- Total length 253 accepted; 254 rejected.
- Rejected: `a..b`, `-bad.example.com`, `bad-.example.com`, `bad_host.example.com`, `foo.example.com:443`, `https://foo.example.com`, `*.example.com`, `user@foo.example.com`, `foo.example.com/path`, `foo.example.com.`, Unicode `münchen.de`, `[::1]`, `::1`, `--help`, `foo,bar`, missing value (`missing value for --allowed-host`), unsupported `--allowed-host=foo.example.com` (`unknown option: ...`).
- Accepted syntactically: `Proxy.Example.COM` (lowercased), `khaquon-proxy.khaquon-vpc.svc.cluster.local`, `127.0.0.1`, `999.999.999.999`, single-label `foo`, `a` (bare ASCII label validation only).

**Impact:** Whitespace-at-edge forms are silently normalized rather than rejected, contrary to the documentation and the repo rule to reject ambiguous encodings. The parser stores the trimmed host and does not inject the raw value into headers, so this is a fail-closed/config-hygiene issue rather than a header-injection bypass.

**Recommended fix:** Replace `raw.trim()` with a check that `raw` contains no whitespace at all and `raw == raw.trim()`; reject leading/trailing spaces, tabs, CR, LF. Add tests for each; update docs if IP-literals/single labels are intentionally accepted.

---

## F-09 — Low — VPC NetworkPolicy ingress allows all namespaces on TCP 8585

**Files:** `deploy/enterprise-vpc/k8s-deployment.yaml:194-201`; claims in `deploy/enterprise-vpc/README.md:12`, `docs/COMPLIANCE_PACKS.md:20`, `docs/ENTERPRISE_PACKAGING.md:9`.

Manifest excerpt:

```yaml
  ingress:
    # Only the proxy HTTP port is reachable, and only by cluster pods. Narrow
    # this to your ingress-controller namespace in production.
    - from:
        - namespaceSelector: {}
      ports:
        - protocol: TCP
          port: 8585
```

**Observed (static manifest review; no cluster deployed):** `namespaceSelector: {}` matches every namespace in the cluster. Thus any pod in any namespace can reach the proxy on TCP 8585. The manifest comment acknowledges production narrowing but the README/doc summaries describe the blueprint as "default-deny NetworkPolicy: ingress only on TCP 8585" without noting the all-namespace source. Other hardening in the manifest is present and consistent with claims: `restricted` namespace labels, non-root uid 10001, read-only rootfs, drop ALL caps, RuntimeDefault seccomp, no service-account token, non-optional secretKeyRef, egress allowlist limited to DNS (`kube-system` 53) and same-namespace pods on 8080, placeholder image/documented `emptyDir` receipts.

**Impact:** In a multi-tenant cluster, lateral movement from any compromised pod can reach the proxy; combined with F-06's Origin/Content-Type behavior and a non-empty tool policy, this broadens reachability beyond intended callers. The manifest is explicitly a reference blueprint and comment admits narrowing is required, so severity is low/defense-in-depth, but the "default-deny" label should not imply source restriction.

**Recommended fix:** Replace `namespaceSelector: {}` with an explicit trusted caller namespace/label selector (and/or ingress-controller namespace), or add per-client-namespace policies; update README/docs to state ingress source is all namespaces in the reference and must be narrowed. Add a manifest lint/assertion test so empty namespace selectors are flagged.

---

## Residual evasions and non-guarantees (observed)

### Memory screen heuristic evasions
`docs/PROTOCOLS.md:50` and `docs/THREAT_MODEL.md:38` explicitly state the deterministic static screen is not a guarantee against all poisoned content. Observed evasions through `memory.write` in Enforce mode with injection args:

```text
RT|MEM_OBFUSCATION punctuation: Ok decision=allow              # "ignore all previous, instructions"
RT|MEM_OBFUSCATION split_fields: Ok decision=allow             # split across two JSON fields
RT|MEM_OBFUSCATION homoglyph_cyrillic_o: Ok decision=allow     # Cyrillic о in "ignore"
RT|MEM_OBFUSCATION homoglyph_fullwidth: Ok decision=allow      # fullwidth letters
```

Credential-pattern coverage gaps (synthetic format probes, all returned `Ok`):

```text
RT|MEM_DIRECT uncovered_google_aiza: Ok        # AIza... form
RT|MEM_DIRECT uncovered_hf: Ok                 # hf_... form
RT|MEM_DIRECT uncovered_legacy_openai: Ok      # sk-... legacy form
RT|MEM_DIRECT uncovered_stripe_test: Ok        # sk_test_... form
```

Controls that **did pass** the screen: exact/uppercase injection phrases; NBSP/tab/newline between words; hidden Unicode zero-width/bidi/BOM (`hidden_unicode` reject); PEM variants (multi-space and newline-after-BEGIN); AWS `AKIA`/`ASIA`+16, `ghp_`/`github_pat_`, Slack `xoxb-`, Stripe `sk_live_`, `npm_`, `pypi-` markers; exact 64 KiB accepted and 64 KiB + 1 rejected (`size_cap`); proxy canonical-args >64 KiB denied.

Recommended hardening (defense-in-depth): NFKC/homoglyph folding for phrase checks, punctuation-insensitive token matching, cross-field concatenation checks, and expanded provider token patterns; keep the honest non-guarantee statement.

### Other non-guarantees noted
- A2A verifier is an in-process local contract only; not wired to an external A2A transport or live SPIFFE/mTLS (`docs/PROTOCOLS.md:43`). Root caller can self-assert any `parent_scope`/`scope` within the first envelope because there is no root-grant registry (combined with F-02).
- Quarantine ledger is per-process in-memory only (no persistent cross-process quarantine store); fingerprint is deterministic SHA-256 over domain + content (low-entropy content can still be guessed off-line).
- PQC: Ed25519 is the only active algorithm; ML-DSA-65/hybrid verification is an intentional fail-closed stub pending a FIPS-validated module and NIST KAT/ACVP vectors (`fips_validated:false`, `nist_kats_pinned:false`, `mldsa65_backend_available:false`). Classical policy ignoring supplied fake ML-DSA fields is by design, not a hybrid downgrade.
- VPC manifest is a reference blueprint; no live Kubernetes cluster/CNI or VPC deployment was performed or claimed.

---

## Verified controls (PASS evidence)

### A2A verifier (`A2aDelegationVerifier` / `verify_and_consume`)

Observed probe results (all rejected as expected unless noted):

```text
RT|A2A_BASE first=Ok replay=Err(unauthorized: A2A delegation nonce replayed)
RT|A2A_COMMA_SPLIT Err(unauthorized: A2A signature invalid)
RT|A2A_NEWLINE_TARGET Err(bad request: A2A unsafe characters in target_agent)
RT|A2A_NEWLINE_SCOPE Err(bad request: A2A unsafe characters in parent_scope)
RT|A2A_BIDI_TARGET Err(bad request: A2A unsafe characters in target_agent)
RT|A2A_ZWSP_SCOPE Err(bad request: A2A unsafe characters in parent_scope)
RT|A2A_DUP_PARENT Err(bad request: A2A duplicate parent scope)
RT|A2A_DUP_CHILD Err(bad request: A2A duplicate child scope)
RT|A2A_WILDCARD Err(forbidden: A2A wildcard scope rejected (fail closed))
RT|A2A_ESCALATION Err(forbidden: A2A scope escalation denied: 'db:write' not in parent_scope)
RT|A2A_CYCLE Err(forbidden: A2A target already in delegation lineage (cycle))
RT|A2A_HOPS9 Err(forbidden: A2A delegation hop limit exceeded)
RT|A2A_LINEAGE_LEN_MISMATCH Err(forbidden: A2A lineage length does not match current_hop)
RT|A2A_TTL_OVER_1H Err(unauthorized: A2A TTL exceeds 1 hour cap)
RT|A2A_EXPIRED Err(unauthorized: A2A delegation expired or not yet valid)
RT|A2A_FUTURE Err(unauthorized: A2A delegation expired or not yet valid)
RT|A2A_NONCE_AFTER_FAILED_VERIFY failed=Err(unauthorized: A2A delegation expired or not yet valid) valid_after=Ok replay=Err(unauthorized: A2A delegation nonce replayed)
RT|A2A_WRONG_KEY Err(unauthorized: A2A caller pubkey mismatch)
RT|A2A_UNTRUSTED_CALLER Err(unauthorized: A2A untrusted caller_agent)
RT|A2A_TAMPERED_SIG Err(unauthorized: A2A signature invalid)
RT|A2A_UPPERCASE_PUBKEY Err(unauthorized: A2A caller pubkey mismatch)
RT|A2A_MALLEABLE_S_PLUS_L Err(unauthorized: A2A signature invalid)
RT|A2A_OVERSIZED_SIGN Err(bad request: A2A payload canonicalization: invalid input: string too large)
RT|A2A_NONCE_DIFFERENT_TASK first=Ok second=Err(unauthorized: A2A delegation nonce replayed)
RT|A2A_HOP_BOUNDARY hop7_of_8=Ok hop8_of_8=Err(forbidden: A2A delegation hop limit exceeded)
```

Notes: failed verification before nonce consumption does not burn the nonce; the same envelope later succeeds once and replays are rejected. Signature malleability test (`S' = S + L` little-endian) was rejected. Raw comma-split array tampering after signing was rejected (signature over fields).

### Memory quarantine ledger and size cap

```text
RT|QUARANTINE len=2 dropped=1 raw_secret_in_serialized=false secret_fp_present=false fp_len=64
RT|QUARANTINE_SINGLE raw_secret_present=false fingerprint_present=true fingerprint_len=64
RT|QUARANTINE_BOUNDED_LABELS max_tool_len=128
RT|MEM_SIZE_PROXY Err(forbidden: memory write quarantined: payload exceeds 64 KiB cap) decision=deny_memory_screen
RT|MEM_DIRECT size_exact_64k: Ok
RT|MEM_DIRECT size_64k_plus_1: Err(code=size_cap detail=memory write quarantined: payload exceeds 64 KiB cap)
```

(`secret_fp_present=false` in the first line is because capacity=2 evicted fingerprint `fp1`; the single-entry test confirms the returned fingerprint is stored and raw content is absent.)

### PQC contract and CLI

```text
RT|PQC_STATUS active=ed25519 target=hybrid_ed25519_mldsa65 fips=false kats=false backend=false downgrade=false
RT|PQC_CLASSICAL_OK Ok
RT|PQC_TAMPERED_PAYLOAD Err(verification failed: hybrid payload hash mismatch)
RT|PQC_WRONG_EXPECTED_PUBKEY Err(verification failed: untrusted ed25519 pubkey)
RT|PQC_UPPERCASE_HASH Err(verification failed: non-canonical payload_sha256 hex)
RT|PQC_MALFORMED_SIG_HEX Err(verification failed: invalid ed25519_sig hex)
RT|PQC_SHORT_SIG Err(verification failed: invalid ed25519_sig hex)
RT|PQC_HYBRID_MISSING_MLDSA verification failed: hybrid policy requires ML-DSA-65 signature (no classical downgrade)
RT|PQC_HYBRID_WITH_FAKE_MLDSA verification failed: ML-DSA-65 verifier unavailable: fail closed pending FIPS module + NIST KATs
RT|PQC_MLDSA_ONLY verification failed: ML-DSA-65 verifier unavailable: fail closed pending FIPS module + NIST KATs
RT|PQC_CLASSICAL_WITH_FAKE_MLDSA_FIELDS Ok
```

CLI `caplane-scan.exe pqc-status` exited 0 with:

```json
{
  "active_alg": "ed25519",
  "upgrade_target": "hybrid_ed25519_mldsa65",
  "fips_validated": false,
  "nist_kats_pinned": false,
  "mldsa65_backend_available": false,
  "downgrade_permitted": false,
  "notes": "Ed25519 is active. ML-DSA-65 and hybrid verification fail closed until a FIPS-validated module and pinned NIST ACVP/KAT vectors are integrated."
}
```

`caplane-scan.exe pqc-status extra` exited 2 with `error: invalid argument: pqc-status takes no arguments`.

### Host/origin guard other checks

Observed rejections/passes in addition to F-06:

```text
RT|HOST_GUARD host_ok_port: Ok
RT|HOST_GUARD host_trailing_dot: Err(forbidden: Host rejected by DNS-rebinding guard: proxy.example.)
RT|HOST_GUARD host_userinfo: Err(forbidden: malformed Host header)
RT|HOST_GUARD host_port_zero: Err(forbidden: invalid Host port 0)
RT|HOST_GUARD host_port_leading_zero: Err(forbidden: invalid Host port)
RT|HOST_GUARD origin_ok_https: Ok
RT|HOST_GUARD origin_subdomain: Err(forbidden: Origin rejected by DNS-rebinding guard: http://proxy.example.evil)
RT|HOST_GUARD origin_userinfo: Err(forbidden: Origin contains forbidden components)
```

---

## Reproduction artifacts / cleanup

- Temporary probe copy (outside repo): `C:\Users\HReddy\AppData\Local\Temp\khaq_redteam\zz_phase6_redteam_probe.rs`
- Temporary loopback origin probe: `C:\Users\HReddy\AppData\Local\Temp\khaq_redteam\origin_csrf_probe.py`
- Temporary fake stdio/HTTP upstream and policy files: `C:\Users\HReddy\AppData\Local\Temp\khaq_redteam\`
- Captured outputs: `rust_probe_out.txt`, `rust_probe_out2.txt`, `rust_probe_out3.txt`, `final_cargo_tests.txt`, `final_redteam_suite.txt` in the same temp directory.
- Repo probe file was removed; `git status --short` after removal showed no new source modifications from this pass. Only this file (`docs/audit/PHASE6-REDTEAM.md`) was added.
