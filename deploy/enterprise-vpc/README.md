# Enterprise VPC Deployment Blueprint (`Phase 6` — Reference Only)

Hardened Kubernetes reference manifests (`k8s-deployment.yaml`) for customer-managed VPC deployments of **Khaquon** (`caplane-proxy`).

## Hardening applied in the manifest

- Pod Security `restricted` namespace labels; `runAsNonRoot: true`, `runAsUser: 10001`, `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, `capabilities.drop: ["ALL"]`, `seccompProfile: RuntimeDefault`, `automountServiceAccountToken: false`.
- **Explicit non-loopback opt-in:** the proxy binds `0.0.0.0:8585` only with `--allow-non-loopback`, and the Host/Origin DNS-rebinding allowlist is extended only for the in-cluster Service DNS names via `--allowed-host`. Pod-IP `Host` headers are still rejected by design.
- **TCP probes** (`tcpSocket` on port `8585`) because kubelet HTTP probes send a pod-IP `Host` header that the DNS-rebinding guard correctly rejects.
- **Fail-closed starter policy:** the `khaquon-policy` ConfigMap allows zero tools until an operator adds reviewed allowlists and SHA-256 tool-schema pins. The policy loader rejects a non-empty `egress_allowlist` (not enforced by the standalone proxy) instead of silently ignoring it.
- **No ambient secrets:** `KHAQUON_SIGNING_KEY_HEX` is a non-optional reference to `khaquon-kms-signing-key`; the pod stays pending/failed closed until an operator provisions it from KMS/HSM or External Secrets. No key material is stored in Git.
- **Default-deny NetworkPolicy:** ingress only on TCP `8585`; egress only DNS (`kube-system`, UDP/TCP 53) and the same-namespace upstream placeholder on TCP `8080`. Link-local metadata (`169.254.169.254/32`) and public/RFC1918 egress are denied because egress is an allowlist. Add a single-destination `ipBlock` rule for any approved external upstream — never `0.0.0.0/0`.

## Before production rollout

1. Replace the placeholder `image:` with your signed build pinned to a verified immutable `@sha256:...` digest. No published container image is verified in this environment.
2. Provision `khaquon-kms-signing-key` (`ed25519-seed-hex`) via External Secrets Operator or a KMS/HSM CSI driver (never commit keys into Git).
3. Replace the empty `policy.json` ConfigMap with reviewed least-privilege tool allowlists and tool-schema pins.
4. Point `--upstream` at your real in-cluster/VPC MCP upstream Service; the manifest's `mcp-upstream:8080` is a placeholder and calls fail unless it exists.
5. Replace the bounded `emptyDir` receipt volume with a persistent append-only volume + SIEM shipper (the reference volume is for local smoke testing only and loses receipts on restart).
6. Confirm your CNI actually enforces `NetworkPolicy`; add cloud IMDSv2 / metadata-network controls as defense-in-depth.

## Honest Boundaries (not claimed)

- **Not deployed here:** these manifests are a reference blueprint and were syntax-checked locally, not rolled out to a live Kubernetes cluster or customer VPC. No cloud account, cluster, or production deployment is claimed.
- **Not yet shipped / unverified:** FIPS 140-3 validated `ML-DSA-65` + NIST KATs (fail-closed stub today), live `SPIFFE`/mTLS CA wiring (`STUBBED`), live Firecracker guest boot (`UNVERIFIED`), independent third-party penetration test, SOC 2 Type II attestation.
- **Commercial / GTM items (human-gated):** Enterprise VPC pricing (`$18K–$54K` ACV), SI/MSSP channel agreements, non-dilutive GCP/Azure credits, patent rebates, and ARR targets (`>=88` Team + `18` Enterprise VPC accounts) are business goals, **not** claimed achievements.
