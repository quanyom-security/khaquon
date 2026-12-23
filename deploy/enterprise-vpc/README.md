# Enterprise VPC Deployment Blueprint (`Phase 6` — Reference Only)

Hardened Kubernetes reference manifests (`k8s-deployment.yaml`) for customer-managed VPC deployments of **Khaquon** (`caplane-proxy`).

## Hardening applied in the manifest

- Pod Security `restricted` namespace labels; `runAsNonRoot: true`, `runAsUser: 10001`, `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, `capabilities.drop: ["ALL"]`, `seccompProfile: RuntimeDefault`, `automountServiceAccountToken: false`.
- **Explicit non-loopback opt-in:** the proxy binds `0.0.0.0:8585` only with `--allow-non-loopback`, and the `Host` DNS-rebinding allowlist is extended only for the in-cluster Service DNS names via `--allowed-host`. Pod-IP `Host` headers are still rejected by design. `--allowed-origin <scheme://host[:port]>` (exact, validated) can admit a TLS-terminated browser origin when needed; it is not required for machine clients without an `Origin` header.
- **TCP probes** (`tcpSocket` on port `8585`) because kubelet HTTP probes send a pod-IP `Host` header that the DNS-rebinding guard correctly rejects.
- **Fail-closed starter policy:** the `khaquon-policy` ConfigMap allows zero tools until an operator adds reviewed allowlists and SHA-256 tool-schema pins. The policy loader rejects unknown policy fields, unsupported policy versions, and a non-empty `egress_allowlist` (not enforced by the standalone proxy) instead of silently ignoring them.
- **No ambient secrets:** `KHAQUON_SIGNING_KEY_HEX` is a non-optional reference to `khaquon-kms-signing-key`; the pod stays pending/failed closed until an operator provisions it from KMS/HSM or External Secrets. No key material is stored in Git.
- **Default-deny NetworkPolicy:** ingress only on TCP `8585` and only from pods in the same `khaquon-vpc` namespace; egress only DNS (`kube-system`, UDP/TCP 53) and the same-namespace upstream placeholder on TCP `8080`. Link-local metadata (`169.254.169.254/32`) and public/RFC1918 egress are denied because egress is an allowlist. To admit a separate client/ingress namespace, add an explicit `namespaceSelector` matching that namespace; never use `namespaceSelector: {}`. Add a single-destination `ipBlock` rule for any approved external upstream — never `0.0.0.0/0`.
- **Host/Origin and Content-Type guard:** browser `Origin` headers must be plain-HTTP same-origin with the request `Host` authority (including port) or match an explicit exact `--allowed-origin`; cross-port `http://localhost:<other>` and unconfigured `https` origins are rejected, and `POST /mcp` requires `Content-Type: application/json` (415 otherwise). `--allowed-host` only adds hostnames to the Host allowlist; it does not add bare cross-origin origins. The policy loader rejects unknown fields, `version != 1`, and non-empty `egress_allowlist`.

## Before production rollout

1. Replace the placeholder `image:` with your signed build pinned to a verified immutable `@sha256:...` digest. No published container image is verified in this environment.
2. Provision `khaquon-kms-signing-key` (`ed25519-seed-hex`) via External Secrets Operator or a KMS/HSM CSI driver (never commit keys into Git).
3. Replace the empty `policy.json` ConfigMap with reviewed least-privilege tool allowlists and tool-schema pins.
4. Point `--upstream` at your real in-cluster/VPC MCP upstream Service; the manifest's `mcp-upstream:8080` is a placeholder and calls fail unless it exists.
5. Replace the bounded `emptyDir` receipt volume with a persistent append-only volume + SIEM shipper (the reference volume is for local smoke testing only and loses receipts on restart).
6. Confirm your CNI actually enforces `NetworkPolicy`; add cloud IMDSv2 / metadata-network controls as defense-in-depth.

## Honest Boundaries (not claimed)

- **Not deployed here:** these manifests are a reference blueprint and were syntax-checked locally, not rolled out to a live Kubernetes cluster or customer VPC. No cloud account, cluster, or production deployment is claimed.
- **Unauthenticated proxy transport / client-asserted identity:** the HTTP surface has no built-in caller authentication or A2A transport; `agent_id`/`session_id` in MCP requests are client-asserted. Restrict callers with NetworkPolicy/mTLS/TLS-terminating ingress and treat `SPIFFE`/mTLS as `STUBBED` until wired.
- **Per-process A2A replay state:** the replay cache and verified-envelope registry are in-memory per process. With `replicas: 2`, a delegation consumed by one pod is not known to the other pod; use a single replica, sticky session routing, or a shared replay store before relying on cross-replica replay prevention. Entries are pruned after envelope expiry.
- **Not yet shipped / unverified:** FIPS 140-3 validated `ML-DSA-65` + NIST KATs (fail-closed stub today), live `SPIFFE`/mTLS CA wiring (`STUBBED`), live Firecracker guest boot (`UNVERIFIED`), independent third-party penetration test, SOC 2 Type II attestation.
- **Commercial / GTM items (human-gated):** Enterprise VPC pricing (`$18K–$54K` ACV), SI/MSSP channel agreements, non-dilutive GCP/Azure credits, patent rebates, and ARR targets (`>=88` Team + `18` Enterprise VPC accounts) are business goals, **not** claimed achievements.
