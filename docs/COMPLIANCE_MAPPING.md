# Compliance Mapping — Khaquon

| Framework | Control Area | Khaquon Implementation | Status |
|---|---|---|---|
| OWASP MCP Top 10 (2025) | `MCP01:2025`–`MCP10:2025` | Mapped in `caplane-scan` rules & `caplane-proxy` controls | Local heuristic + runtime controls |
| OWASP ASI | `ASI01`–`ASI10` | Mapped in `caplane-scan` rules & `verify-skill` | Local heuristic + runtime controls |
| SOC 2 | `CC6` / `CC7` | RBAC, SHA-256 hashed `khq_` keys, drift alerts, kill switch, read-only export (`/api/compliance/soc2`) | Evidence export only (no Type II attestation) |
| India DPDP Act 2023 | 72-hr breach reporting | Draft export schema (`/api/compliance/dpdp`) | Schema template for legal review |
| EU AI Act | Art. 15 | Signed receipts, tool pinning, kill switch (`/api/compliance/eu-ai-act`) | Local controls; external pentest pending |
| OMB M-26-15 / CISA | CycloneDX 1.7 CBOM | `caplane-scan cbom` & `/api/compliance/cbom` (explicit `cbom_root` required) | Static heuristic observations (can self-match scanner rules/comments/tests); `ML-DSA-65` stubbed; policy citations unverified roadmap references requiring primary-source confirmation — not a compliance assessment |
