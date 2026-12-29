//! OWASP identifiers used on findings. Titles follow the OWASP MCP Top 10 (2025) and
//! the OWASP Top 10 for Agentic Applications (2026). The MCP list is in beta, and
//! OWASP's repository names MCP06 both ways, so both are shown.

pub const OWASP_MCP: [(&str, &str); 10] = [
    ("MCP01:2025", "Token Mismanagement and Secret Exposure"),
    ("MCP02:2025", "Privilege Escalation via Scope Creep"),
    ("MCP03:2025", "Tool Poisoning"),
    (
        "MCP04:2025",
        "Software Supply Chain Attacks and Dependency Tampering",
    ),
    ("MCP05:2025", "Command Injection and Execution"),
    (
        "MCP06:2025",
        "Intent Flow Subversion (Prompt Injection via Contextual Payloads)",
    ),
    (
        "MCP07:2025",
        "Insufficient Authentication and Authorization",
    ),
    ("MCP08:2025", "Lack of Audit and Telemetry"),
    ("MCP09:2025", "Shadow MCP Servers"),
    ("MCP10:2025", "Context Injection and Over-Sharing"),
];

pub const OWASP_ASI: [(&str, &str); 10] = [
    ("ASI01", "Agent Goal Hijack"),
    ("ASI02", "Tool Misuse and Exploitation"),
    ("ASI03", "Identity and Privilege Abuse"),
    ("ASI04", "Agentic Supply Chain Vulnerabilities"),
    ("ASI05", "Unexpected Code Execution"),
    ("ASI06", "Memory and Context Poisoning"),
    ("ASI07", "Insecure Inter-Agent Communication"),
    ("ASI08", "Cascading Failures"),
    ("ASI09", "Human-Agent Trust Exploitation"),
    ("ASI10", "Rogue Agents"),
];

pub fn is_known(id: &str) -> bool {
    OWASP_MCP
        .iter()
        .chain(OWASP_ASI.iter())
        .any(|(k, _)| *k == id)
}

pub fn title(id: &str) -> Option<&'static str> {
    OWASP_MCP
        .iter()
        .chain(OWASP_ASI.iter())
        .find(|(k, _)| *k == id)
        .map(|(_, t)| *t)
}
