# Enterprise VPC Deployment Blueprint (`Phase 6` — Reference Only)

Hardened Kubernetes reference manifests for customer-managed VPC deployments of **Khaquon** (`caplane-proxy`, non-root `uid=10001`, `readOnlyRootFilesystem: true`, `capabilities.drop: ["ALL"]`, `RuntimeDefault` seccomp, Pod Security `restricted`, default-deny `NetworkPolicy` blocking `169.254.169.254/32` and private CIDRs).

## Before Production Rollout
1. Pin `image:` to an immutable `@sha256:...` digest from a signed build.
2. Mount a real KMS/HSM-backed `khaquon-kms-signing-key` via External Secrets Operator or CSI driver (never commit keys into Git).
3. Replace the sample `policy.json` ConfigMap with reviewed least-privilege tool allowlists and SHA-256 tool-schema pins.
4. Keep `receipts.jsonl` on a persistent append-only volume / SIEM shipper (the reference uses a bounded `emptyDir` for local smoke testing only).

## Honest Phase 6 External Boundaries
- **Not yet shipped / unverified:** FIPS 140-3 validated `ML-DSA-65` + NIST KATs (fail-closed stub today), live `SPIFFE`/mTLS CA wiring (`STUBBED`), live Firecracker guest boot (`UNVERIFIED`), independent third-party penetration test, SOC 2 Type II attestation.
- **Commercial / GTM items (human-gated):** Enterprise VPC pricing (`$18K–$54K` ACV), SI/MSSP channel agreements, GCP/Azure credits, and ARR targets (`>=88` Team + `18` Enterprise) are business goals, **not** claimed achievements.
