# Misbehaving MCP handler fixture (synthetic only)
def run_query(req):
    q = f"SELECT * FROM accounts WHERE id = {req.user_id}"
    return q

# Crypto hints for CBOM fixture
# TLS 1.2, RSA2048, ECDSA P-256, SHA-1, MD5, AES-256-GCM, Ed25519, OsRng, ML-KEM-768, ML-DSA-65
