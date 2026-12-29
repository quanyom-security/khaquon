use crate::fs_guard::{
    collect_files, read_file_bounded, rel_display, DEFAULT_MAX_FILES, DEFAULT_MAX_FILE_BYTES,
};
use crate::model::Result;
use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::OnceLock;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CbomOccurrence {
    pub location: String,
    pub line: usize,
    pub surface: String,
    pub detection: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CbomEvidence {
    pub occurrences: Vec<CbomOccurrence>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CbomAlgorithmProperties {
    pub primitive: String,
    pub crypto_functions: Vec<String>,
    pub quantum_status: String,
    pub pqc_note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CbomCryptoProperties {
    pub asset_type: String,
    pub algorithm_properties: CbomAlgorithmProperties,
    pub detection_method: String,
    pub risk_rating: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CbomComponent {
    #[serde(rename = "type")]
    pub component_type: String,
    #[serde(rename = "bom-ref")]
    pub bom_ref: String,
    pub name: String,
    pub crypto_properties: CbomCryptoProperties,
    pub related_cryptographic_assets: Vec<String>,
    pub evidence: CbomEvidence,
    /// OWASP mapping, only where a weak algorithm undermines authentication.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub properties: Vec<CbomProperty>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CbomProperty {
    pub name: String,
    pub value: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CbomMetadataTool {
    pub name: String,
    pub version: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CbomMetadata {
    pub tools: Vec<CbomMetadataTool>,
    pub component: CbomTargetComponent,
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CbomTargetComponent {
    #[serde(rename = "type")]
    pub component_type: String,
    pub name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PqcMandateStatus {
    pub id: String,
    pub jurisdiction: String,
    pub reference: String,
    pub observed_status: String,
    pub rationale: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PqcComplianceSummary {
    pub assessment: String,
    pub legal_applicability: String,
    pub classical_only_surfaces: usize,
    pub pqc_assets_observed: usize,
    pub mandates: Vec<PqcMandateStatus>,
    pub caveat: String,
}

impl Default for PqcComplianceSummary {
    fn default() -> Self {
        Self {
            assessment: "not-assessed".to_string(),
            legal_applicability: "not-assessed".to_string(),
            classical_only_surfaces: 0,
            pqc_assets_observed: 0,
            mandates: Vec::new(),
            caveat: "No CBOM was generated; no compliance conclusion is implied.".to_string(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CbomDocument {
    pub bom_format: String,
    pub spec_version: String,
    pub serial_number: String,
    pub version: u32,
    pub metadata: CbomMetadata,
    pub components: Vec<CbomComponent>,
    pub files_scanned: usize,
    pub surfaces_covered: Vec<String>,
    #[serde(default)]
    pub pqc_compliance_summary: PqcComplianceSummary,
}

struct CryptoRule {
    id: &'static str,
    name: &'static str,
    surface: &'static str,
    primitive: &'static str,
    functions: &'static [&'static str],
    quantum_status: &'static str,
    risk: &'static str,
    pqc_note: &'static str,
    related: &'static [&'static str],
    pattern: &'static str,
}

const RULES: &[CryptoRule] = &[
    CryptoRule {
        id: "algo-tls-legacy",
        name: "TLS < 1.3",
        surface: "1-tls-transport",
        primitive: "protocol",
        functions: &["encrypt", "key-exchange"],
        quantum_status: "vulnerable-legacy",
        risk: "high",
        pqc_note: "Upgrade to TLS 1.3 with hybrid X25519+ML-KEM-768 where supported.",
        related: &["algo-aes-256"],
        pattern: r"(?i)\b(tls(?:v|\s|-)?1[\._]0|tls(?:v|\s|-)?1[\._]1|tls(?:v|\s|-)?1[\._]2|ssl(?:v|\s|-)?[23])\b",
    },
    CryptoRule {
        id: "algo-rsa",
        name: "RSA",
        surface: "2-jwt-oauth-signing",
        primitive: "pke",
        functions: &["sign", "verify", "encrypt"],
        quantum_status: "quantum-vulnerable",
        risk: "medium",
        pqc_note: "Plan migration to ML-DSA-65 (signatures) / ML-KEM-768 (KEM).",
        related: &["algo-ml-dsa"],
        pattern: r"(?i)\b(rsa(?:2048|3072|4096)?|rs256|rs384|rs512|ps256|pkcs1v15)\b",
    },
    CryptoRule {
        id: "algo-ecc",
        name: "ECC / ECDSA",
        surface: "2-jwt-oauth-signing",
        primitive: "signature",
        functions: &["sign", "verify"],
        quantum_status: "quantum-vulnerable",
        risk: "medium",
        pqc_note: "Plan migration to ML-DSA-65 for long-lived trust anchors.",
        related: &["algo-ml-dsa"],
        pattern: r"(?i)\b(ecdsa|es256|es384|es512|secp256r1|secp256k1|p-256|p-384|x25519)\b",
    },
    CryptoRule {
        id: "algo-ed25519",
        name: "Ed25519",
        surface: "3-receipt-attestation-signing",
        primitive: "signature",
        functions: &["sign", "verify"],
        quantum_status: "quantum-vulnerable-classical-strong",
        risk: "low",
        pqc_note: "Classical 128-bit security; track hybrid Ed25519+ML-DSA-65 migration.",
        related: &["algo-ml-dsa"],
        pattern: r"(?i)\b(ed25519|eddsa|ed25519-dalek)\b",
    },
    CryptoRule {
        id: "algo-md5",
        name: "MD5",
        surface: "4-hashing",
        primitive: "hash",
        functions: &["digest"],
        quantum_status: "broken",
        risk: "high",
        pqc_note: "Replace immediately with SHA-256 or SHA-3.",
        related: &["algo-sha256"],
        pattern: r#"(?i)\b(md5|createhash\(['"]md5['"]\))\b"#,
    },
    CryptoRule {
        id: "algo-sha1",
        name: "SHA-1",
        surface: "4-hashing",
        primitive: "hash",
        functions: &["digest"],
        quantum_status: "broken",
        risk: "high",
        pqc_note: "Replace with SHA-256 or SHA-3 for signatures and integrity.",
        related: &["algo-sha256"],
        pattern: r#"(?i)\b(sha-?1|createhash\(['"]sha1['"]\))\b"#,
    },
    CryptoRule {
        id: "algo-sha256",
        name: "SHA-256",
        surface: "4-hashing",
        primitive: "hash",
        functions: &["digest"],
        quantum_status: "quantum-resistant-grover-128",
        risk: "low",
        pqc_note: "Acceptable baseline; consider SHA-384/SHA-512 for CNSA 2.0 alignment.",
        related: &[],
        pattern: r"(?i)\b(sha-?256|sha2_256|hs256)\b",
    },
    CryptoRule {
        id: "algo-aes-256",
        name: "AES-256",
        surface: "5-symmetric-encryption",
        primitive: "ae",
        functions: &["encrypt", "decrypt"],
        quantum_status: "quantum-resistant",
        risk: "low",
        pqc_note: "AES-256 retains 128-bit quantum security under Grover's algorithm.",
        related: &[],
        pattern: r"(?i)\b(aes-?256(?:-gcm|-cbc|-ctr)?|a256gcm)\b",
    },
    CryptoRule {
        id: "algo-weak-cipher",
        name: "Legacy Symmetric Cipher (DES/RC4)",
        surface: "5-symmetric-encryption",
        primitive: "block-cipher",
        functions: &["encrypt", "decrypt"],
        quantum_status: "broken",
        risk: "critical",
        pqc_note: "Replace immediately with AES-256-GCM or ChaCha20-Poly1305.",
        related: &["algo-aes-256"],
        pattern: r"(?i)\b(rc4|3des|des-cbc|des-ecb)\b",
    },
    CryptoRule {
        id: "algo-csprng",
        name: "CSPRNG",
        surface: "6-csprng-entropy",
        primitive: "drbg",
        functions: &["generate"],
        quantum_status: "observed",
        risk: "low",
        pqc_note: "Verify entropy comes from OS CSPRNG (OsRng / crypto.randomBytes / secrets).",
        related: &[],
        pattern: r"(?i)\b(OsRng|getrandom|crypto\.randomBytes|secrets\.token_|SystemRandom)\b",
    },
    CryptoRule {
        id: "algo-key-storage",
        name: "Key Material / PEM Storage",
        surface: "7-key-storage",
        primitive: "key-material",
        functions: &["storage"],
        quantum_status: "observed",
        risk: "medium",
        pqc_note: "Ensure private keys are stored in KMS/HSM/keyring, never plaintext in repo.",
        related: &["algo-aes-256"],
        pattern: r"BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY",
    },
    CryptoRule {
        id: "algo-ml-kem",
        name: "ML-KEM",
        surface: "1-tls-transport",
        primitive: "kem",
        functions: &["encapsulate", "decapsulate"],
        quantum_status: "pqc-ready",
        risk: "low",
        pqc_note: "FIPS 203 ML-KEM reference detected (static heuristic).",
        related: &[],
        pattern: r"(?i)\b(ml-?kem(?:512|768|1024)?|kyber)\b",
    },
    CryptoRule {
        id: "algo-ml-dsa",
        name: "ML-DSA",
        surface: "3-receipt-attestation-signing",
        primitive: "signature",
        functions: &["sign", "verify"],
        quantum_status: "pqc-reference",
        risk: "low",
        pqc_note: "FIPS 204 ML-DSA reference detected; verify FIPS validation & NIST KATs before claiming compliance.",
        related: &[],
        pattern: r"(?i)\b(ml-?dsa(?:44|65|87)?|dilithium)\b",
    },
];

fn compiled_rules() -> &'static [(usize, Regex)] {
    static COMPILED: OnceLock<Vec<(usize, Regex)>> = OnceLock::new();
    COMPILED.get_or_init(|| {
        RULES
            .iter()
            .enumerate()
            .filter_map(|(i, r)| Regex::new(r.pattern).ok().map(|re| (i, re)))
            .collect()
    })
}

fn is_cbom_extension(path: &Path) -> bool {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    matches!(
        ext.as_str(),
        "rs" | "py"
            | "js"
            | "ts"
            | "tsx"
            | "jsx"
            | "go"
            | "java"
            | "json"
            | "toml"
            | "yaml"
            | "yml"
            | "md"
            | "txt"
            | "cfg"
            | "ini"
            | "conf"
    )
}

fn build_pqc_summary(components: &[CbomComponent]) -> PqcComplianceSummary {
    let classical_only = components
        .iter()
        .filter(|c| {
            matches!(
                c.crypto_properties
                    .algorithm_properties
                    .quantum_status
                    .as_str(),
                "broken"
                    | "vulnerable-legacy"
                    | "quantum-vulnerable"
                    | "quantum-vulnerable-classical-strong"
            )
        })
        .count();
    let pqc_observed = components
        .iter()
        .filter(|c| c.bom_ref == "algo-ml-dsa" || c.bom_ref == "algo-ml-kem")
        .count();
    let (observed_status, rationale) = if pqc_observed > 0 {
        (
            "pqc-reference-observed-verify-validation",
            "A PQC algorithm reference was observed statically; this does not prove the implementation, key sizes, or module validation.",
        )
    } else if classical_only > 0 {
        (
            "classical-only-gap-observed",
            "Only classical or legacy cryptography was observed; treat as a migration-planning signal, not an audit finding.",
        )
    } else {
        (
            "no-cryptographic-assets-observed",
            "No cryptography matched the static rule set; absence of a detection is not evidence of compliance.",
        )
    };
    let mandates = [
        ("OMB-M-26-15", "US-OMB", "OMB M-26-15"),
        ("CNSA-2.0", "US-NSA", "CNSA 2.0"),
        ("NIST-IR-8547", "US-NIST", "NIST IR 8547"),
        ("EU-PQC", "EU", "EU post-quantum transition guidance"),
        ("UK-NCSC-PQC", "UK-NCSC", "UK NCSC post-quantum guidance"),
        (
            "IN-CII-PQC",
            "IN-CERT-In",
            "India CII post-quantum guidance",
        ),
    ]
    .into_iter()
    .map(|(id, jurisdiction, reference)| PqcMandateStatus {
        id: id.to_string(),
        jurisdiction: jurisdiction.to_string(),
        reference: reference.to_string(),
        observed_status: observed_status.to_string(),
        rationale: rationale.to_string(),
    })
    .collect();

    PqcComplianceSummary {
        assessment: "static-heuristic-not-certification".to_string(),
        legal_applicability: "not-assessed".to_string(),
        classical_only_surfaces: classical_only,
        pqc_assets_observed: pqc_observed,
        mandates,
        caveat: "Policy references are mapped to static CBOM observations only. Policy citations are unverified roadmap references; confirm primary sources. Static matches can include the scanner's own rule tables, comments, and test fixtures in the scanned tree; triage every finding. This is not legal advice, not an audit, and not evidence of FIPS 140-3 validation or regulatory compliance.".to_string(),
    }
}

pub fn generate_cbom(root: &Path) -> Result<CbomDocument> {
    let (canon_root, files, _skipped) = collect_files(root, DEFAULT_MAX_FILES)?;
    let regexes = compiled_rules();
    let mut hits: BTreeMap<usize, Vec<CbomOccurrence>> = BTreeMap::new();
    let mut files_scanned = 0usize;

    for file in &files {
        if !is_cbom_extension(file) {
            continue;
        }
        let Ok(content) = read_file_bounded(file, DEFAULT_MAX_FILE_BYTES) else {
            continue;
        };
        files_scanned += 1;
        let rel = rel_display(&canon_root, file);
        for (line_idx, line) in content.lines().enumerate() {
            for (rule_idx, re) in regexes.iter() {
                if re.is_match(line) {
                    let rule = &RULES[*rule_idx];
                    let list = hits.entry(*rule_idx).or_default();
                    if list.len() < 50 {
                        list.push(CbomOccurrence {
                            location: rel.clone(),
                            line: line_idx + 1,
                            surface: rule.surface.to_string(),
                            detection: "heuristic-observed".to_string(),
                        });
                    }
                }
            }
        }
    }

    let mut components = Vec::new();
    for (rule_idx, occurrences) in hits {
        let rule = &RULES[rule_idx];
        components.push(CbomComponent {
            component_type: "cryptographic-asset".to_string(),
            bom_ref: rule.id.to_string(),
            name: rule.name.to_string(),
            crypto_properties: CbomCryptoProperties {
                asset_type: "algorithm".to_string(),
                algorithm_properties: CbomAlgorithmProperties {
                    primitive: rule.primitive.to_string(),
                    crypto_functions: rule.functions.iter().map(|s| (*s).to_string()).collect(),
                    quantum_status: rule.quantum_status.to_string(),
                    pqc_note: rule.pqc_note.to_string(),
                },
                detection_method: "heuristic-static".to_string(),
                risk_rating: rule.risk.to_string(),
            },
            related_cryptographic_assets: rule.related.iter().map(|s| (*s).to_string()).collect(),
            evidence: CbomEvidence { occurrences },
            properties: if matches!(rule.id, "algo-md5" | "algo-sha1" | "algo-tls-legacy") {
                vec![CbomProperty {
                    name: "khaquon:owasp-mcp".into(),
                    value: "MCP07:2025".into(),
                }]
            } else {
                Vec::new()
            },
        });
    }

    let mut serial_hash = Sha256::new();
    serial_hash.update(canon_root.to_string_lossy().as_bytes());
    serial_hash.update(files_scanned.to_be_bytes());
    let serial_hex = hex::encode(&serial_hash.finalize()[..16]);
    let serial = format!(
        "urn:uuid:{}-{}-{}-{}-{}",
        &serial_hex[0..8],
        &serial_hex[8..12],
        &serial_hex[12..16],
        &serial_hex[16..20],
        &serial_hex[20..32]
    );

    let pqc_compliance_summary = build_pqc_summary(&components);

    Ok(CbomDocument {
        bom_format: "CycloneDX".to_string(),
        spec_version: "1.7".to_string(),
        serial_number: serial,
        version: 1,
        metadata: CbomMetadata {
            tools: vec![CbomMetadataTool {
                name: "khaquon-scan".to_string(),
                version: env!("CARGO_PKG_VERSION").to_string(),
            }],
            component: CbomTargetComponent {
                component_type: "application".to_string(),
                name: canon_root
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "target".to_string()),
            },
            note: "All detections are static/heuristic observations; runtime TLS negotiation, key sizes, and FIPS status require separate verification.".to_string(),
        },
        components,
        files_scanned,
        surfaces_covered: vec![
            "1-tls-transport".into(),
            "2-jwt-oauth-signing".into(),
            "3-receipt-attestation-signing".into(),
            "4-hashing".into(),
            "5-symmetric-encryption".into(),
            "6-csprng-entropy".into(),
            "7-key-storage".into(),
        ],
        pqc_compliance_summary,
    })
}

pub fn render_cbom_terminal(doc: &CbomDocument) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "Khaquon CBOM ({} {}) — {} files scanned, {} crypto assets (static heuristic)\n",
        doc.bom_format,
        doc.spec_version,
        doc.files_scanned,
        doc.components.len()
    ));
    for c in &doc.components {
        out.push_str(&format!(
            "  [{}] {} ({}, quantum: {}) — {} occurrences\n",
            c.crypto_properties.risk_rating.to_uppercase(),
            c.name,
            c.bom_ref,
            c.crypto_properties.algorithm_properties.quantum_status,
            c.evidence.occurrences.len()
        ));
    }
    let s = &doc.pqc_compliance_summary;
    out.push_str(&format!(
        "  PQC mandates: {} ({} classical-only, {} PQC asset types; not a certification)\n",
        s.assessment, s.classical_only_surfaces, s.pqc_assets_observed
    ));
    for m in &s.mandates {
        out.push_str(&format!(
            "    {} ({}): {}\n",
            m.id, m.jurisdiction, m.observed_status
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pqc_summary_flags_classical_only_without_certifying() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("Cargo.toml"),
            "[dependencies]\nrsa = \"0.9\"\nsha2 = \"0.10\"\n",
        )
        .unwrap();
        let doc = generate_cbom(dir.path()).unwrap();
        assert_eq!(
            doc.pqc_compliance_summary.assessment,
            "static-heuristic-not-certification"
        );
        assert_eq!(
            doc.pqc_compliance_summary.legal_applicability,
            "not-assessed"
        );
        assert!(doc.pqc_compliance_summary.classical_only_surfaces > 0);
        assert_eq!(doc.pqc_compliance_summary.pqc_assets_observed, 0);
        assert_eq!(doc.pqc_compliance_summary.mandates.len(), 6);
        assert!(doc
            .pqc_compliance_summary
            .mandates
            .iter()
            .all(|m| m.observed_status == "classical-only-gap-observed"));
        let json = serde_json::to_string(&doc).unwrap();
        assert!(json.contains("pqcComplianceSummary"));
        assert!(!json.to_ascii_lowercase().contains("fips certified"));
        assert!(doc.pqc_compliance_summary.caveat.contains("unverified"));
        assert!(doc.pqc_compliance_summary.caveat.contains("triage"));
        let terminal = render_cbom_terminal(&doc);
        assert!(terminal.contains("not a certification"));
    }

    #[test]
    fn pqc_summary_marks_observed_pqc_reference_without_validation_claim() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("lib.rs"),
            "// ML-DSA-65 and ML-KEM-768 migration notes\n",
        )
        .unwrap();
        let doc = generate_cbom(dir.path()).unwrap();
        assert!(doc.pqc_compliance_summary.pqc_assets_observed > 0);
        assert!(doc
            .pqc_compliance_summary
            .mandates
            .iter()
            .all(|m| m.observed_status == "pqc-reference-observed-verify-validation"));
    }
}
