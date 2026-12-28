Audit the entire codebase (`apps/khaquon-desktop`, `crates/`, `quanyom-ui`, `api/`, `supabase/`) against the authoritative 4-tier pricing model:

- **Community OSS (`$0 forever`, Apache-2.0):** Local CLI + Desktop, `<=3` local policy packs, `caplane-scan` + CycloneDX 1.7 CBOM, offline Ed25519 `ReceiptV2` (`rc=2`), QYM-042 dataset. Must NEVER break on SaaS cancel or offline mode.
- **Team PLG SaaS (`$159–$319/mo` annual | `$199–$399/mo` monthly):** Triggers at `>3` shared policies OR `>100,000` calls/mo; central policy distribution & drift alerts, CI SARIF dashboards & PR history, managed `SecretlessVault` connector templates.
- **Red-Team + RAG Pro Add-On (`+$119–$239/mo` annual | `+$149–$299/mo` monthly):** Requires Team PLG; continuous `Khaquon Strike v1` CI regression runs, retrieval chunk taint-tagging & provenance policies, scheduled prompt-mutation & confused-deputy suites.
- **Enterprise VPC (`$18K–$54K ACV`):** Self-hosted VPC K8s deployment, founder-led review, 100% Audit Bridge credit; honest roadmap labels on Okta/Entra SSO, SIEM, SPIFFE/mTLS, FIPS 204 `ML-DSA-65`, SOC 2 Type II.

Flag any mismatch in price strings, entitlement thresholds, UI badges, or unverified claims, and patch verified mismatches cleanly.
