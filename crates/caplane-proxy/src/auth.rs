use crate::adapters::{ProxyError, Result};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

/// Verify OAuth 2.1 PKCE S256 (`BASE64URL(SHA256(verifier)) == challenge`).
pub fn verify_pkce_s256(code_verifier: &str, code_challenge: &str) -> Result<()> {
    if code_verifier.len() < 43 || code_verifier.len() > 128 {
        return Err(ProxyError::Unauthorized(
            "PKCE code_verifier length out of bounds (43..=128)".into(),
        ));
    }
    if !code_verifier
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
    {
        return Err(ProxyError::Unauthorized(
            "PKCE code_verifier contains invalid chars".into(),
        ));
    }
    let digest = Sha256::digest(code_verifier.as_bytes());
    let computed = URL_SAFE_NO_PAD.encode(digest);
    let eq = computed.as_bytes().ct_eq(code_challenge.as_bytes());
    if bool::from(eq) {
        Ok(())
    } else {
        Err(ProxyError::Unauthorized(
            "PKCE S256 challenge mismatch".into(),
        ))
    }
}

/// Issuer-keyed OAuth token store preventing cross-issuer token confusion.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct TokenVaultKey {
    pub issuer: String,
    pub resource: String,
    pub session_id: String,
}

#[derive(Default)]
pub struct IssuerIsolatedTokenStore {
    tokens: BTreeMap<TokenVaultKey, (String, Zeroizing<String>)>,
}

impl IssuerIsolatedTokenStore {
    pub fn store(
        &mut self,
        issuer: &str,
        resource: &str,
        session_id: &str,
        token: String,
    ) -> Result<()> {
        if issuer.is_empty() || resource.is_empty() || session_id.is_empty() || token.is_empty() {
            return Err(ProxyError::BadRequest(
                "empty token store key or value".into(),
            ));
        }
        let key = TokenVaultKey {
            issuer: issuer.to_string(),
            resource: resource.to_string(),
            session_id: session_id.to_string(),
        };
        self.tokens
            .insert(key, (issuer.to_string(), Zeroizing::new(token)));
        Ok(())
    }

    pub fn fetch_for_issuer(
        &self,
        expected_issuer: &str,
        resource: &str,
        session_id: &str,
    ) -> Result<&str> {
        let key = TokenVaultKey {
            issuer: expected_issuer.to_string(),
            resource: resource.to_string(),
            session_id: session_id.to_string(),
        };
        let (bound_iss, token) = self
            .tokens
            .get(&key)
            .ok_or_else(|| ProxyError::Unauthorized("no token bound to issuer/resource".into()))?;
        if bound_iss != expected_issuer {
            return Err(ProxyError::Unauthorized("issuer binding mismatch".into()));
        }
        Ok(token.as_str())
    }
}

/// EdDSA JWT header and claims validator, fail-closed on alg=none/unknown.
/// Library code only: the proxy does not call it, and no identity provider has been tested.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JwtHeader {
    pub alg: String,
    #[serde(default)]
    pub kid: Option<String>,
    #[serde(default)]
    pub crit: Option<Vec<String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JwtClaims {
    pub iss: String,
    pub aud: String,
    pub sub: String,
    pub exp: u64,
    #[serde(default)]
    pub nbf: u64,
    #[serde(default)]
    pub scope: Option<String>,
}

pub fn validate_eddsa_jwt(
    jwt: &str,
    expected_iss: &str,
    expected_aud: &str,
    verifying_key_hex: &str,
    now_unix_s: u64,
) -> Result<JwtClaims> {
    let mut parts = jwt.split('.');
    let (Some(h_b64), Some(p_b64), Some(s_b64), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(ProxyError::Unauthorized("malformed JWT structure".into()));
    };
    let h_bytes = URL_SAFE_NO_PAD
        .decode(h_b64)
        .map_err(|_| ProxyError::Unauthorized("invalid JWT header encoding".into()))?;
    let header: JwtHeader = serde_json::from_slice(&h_bytes)
        .map_err(|_| ProxyError::Unauthorized("invalid JWT header json".into()))?;
    if header.alg != "EdDSA" {
        return Err(ProxyError::Unauthorized(format!(
            "unsupported or forbidden JWT alg: {}",
            header.alg
        )));
    }
    if header.crit.as_ref().is_some_and(|c| !c.is_empty()) {
        return Err(ProxyError::Unauthorized(
            "unsupported critical JWT header parameter".into(),
        ));
    }
    let pk_bytes = hex::decode(verifying_key_hex)
        .map_err(|_| ProxyError::Unauthorized("invalid verifying key hex".into()))?;
    let pk_arr: [u8; 32] = pk_bytes
        .try_into()
        .map_err(|_| ProxyError::Unauthorized("invalid Ed25519 key length".into()))?;
    let vk = VerifyingKey::from_bytes(&pk_arr)
        .map_err(|_| ProxyError::Unauthorized("invalid Ed25519 public key".into()))?;
    let sig_bytes = URL_SAFE_NO_PAD
        .decode(s_b64)
        .map_err(|_| ProxyError::Unauthorized("invalid JWT sig encoding".into()))?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| ProxyError::Unauthorized("invalid Ed25519 sig length".into()))?;
    let sig = Signature::from_bytes(&sig_arr);
    let signing_input = format!("{h_b64}.{p_b64}");
    vk.verify_strict(signing_input.as_bytes(), &sig)
        .map_err(|_| ProxyError::Unauthorized("JWT signature invalid".into()))?;

    let p_bytes = URL_SAFE_NO_PAD
        .decode(p_b64)
        .map_err(|_| ProxyError::Unauthorized("invalid JWT payload encoding".into()))?;
    let claims: JwtClaims = serde_json::from_slice(&p_bytes)
        .map_err(|_| ProxyError::Unauthorized("invalid JWT claims json".into()))?;
    if expected_iss.is_empty() || expected_aud.is_empty() || claims.sub.is_empty() {
        return Err(ProxyError::Unauthorized(
            "JWT missing required iss/aud/sub".into(),
        ));
    }
    if claims.iss != expected_iss {
        return Err(ProxyError::Unauthorized("JWT iss mismatch".into()));
    }
    if claims.aud != expected_aud {
        return Err(ProxyError::Unauthorized("JWT aud mismatch".into()));
    }
    if claims.nbf > now_unix_s {
        return Err(ProxyError::Unauthorized("JWT not yet valid".into()));
    }
    if claims.exp <= now_unix_s {
        return Err(ProxyError::Unauthorized("JWT expired".into()));
    }
    Ok(claims)
}

/// Strict `Host` / `Origin` DNS-rebinding guard (ON by default).
///
/// When an `Origin` header is present, it must either match an explicitly
/// configured exact origin (`scheme://host[:port]`) or be a plain-HTTP
/// same-origin request: the request in this server is cleartext HTTP, so a
/// Host-matched origin must use `http` and match the validated `Host` host and
/// effective port. Ports are never ignored; cross-port localhost origins and
/// `https` origins (unless explicitly configured) are rejected.
#[derive(Debug, Clone)]
pub struct HostOriginGuard {
    pub allowed_hosts: BTreeSet<String>,
    pub allowed_origins: BTreeSet<String>,
    pub require_origin: bool,
}

impl Default for HostOriginGuard {
    fn default() -> Self {
        let mut allowed_hosts = BTreeSet::new();
        allowed_hosts.insert("127.0.0.1".into());
        allowed_hosts.insert("localhost".into());
        // Same-origin requests are matched against the Host header; additional
        // cross-origin entries must be configured explicitly with scheme+host+port.
        let allowed_origins = BTreeSet::new();
        Self {
            allowed_hosts,
            allowed_origins,
            require_origin: false,
        }
    }
}

impl HostOriginGuard {
    pub fn check(&self, host_header: Option<&str>, origin_header: Option<&str>) -> Result<()> {
        let host_raw = host_header
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ProxyError::Forbidden("missing Host header".into()))?;
        let (host_only, host_port) = strip_port_strict(host_raw)?;
        let host_lc = host_only.to_ascii_lowercase();
        if !self.allowed_hosts.contains(&host_lc) {
            return Err(ProxyError::Forbidden(format!(
                "Host rejected by DNS-rebinding guard: {host_lc}"
            )));
        }
        let host_port_eff = host_port.unwrap_or(80);
        match origin_header.map(str::trim).filter(|s| !s.is_empty()) {
            None if self.require_origin => {
                Err(ProxyError::Forbidden("missing Origin header".into()))
            }
            None => Ok(()),
            Some(origin) => {
                let parsed = url::Url::parse(origin)
                    .map_err(|_| ProxyError::Forbidden("malformed Origin header".into()))?;
                if !parsed.username().is_empty()
                    || parsed.password().is_some()
                    || parsed.query().is_some()
                    || parsed.fragment().is_some()
                    || !(parsed.path().is_empty() || parsed.path() == "/")
                {
                    return Err(ProxyError::Forbidden(
                        "Origin contains forbidden components".into(),
                    ));
                }
                let scheme = parsed.scheme().to_ascii_lowercase();
                if scheme != "http" && scheme != "https" {
                    return Err(ProxyError::Forbidden(
                        "Origin scheme rejected by DNS-rebinding guard".into(),
                    ));
                }
                let origin_host = parsed.host_str().unwrap_or("").to_ascii_lowercase();
                if origin_host.is_empty() {
                    return Err(ProxyError::Forbidden("Origin missing host".into()));
                }
                let origin_port = parsed.port_or_known_default();
                let origin_norm = match parsed.port() {
                    Some(p) => format!("{scheme}://{origin_host}:{p}"),
                    None => format!("{scheme}://{origin_host}"),
                };
                if self.allowed_origins.contains(&origin_norm) {
                    return Ok(());
                }
                // Same-origin only: plain HTTP, and host + effective port must both match.
                if scheme == "http" && origin_host == host_lc && origin_port == Some(host_port_eff)
                {
                    return Ok(());
                }
                Err(ProxyError::Forbidden(format!(
                    "Origin rejected by DNS-rebinding guard: {origin_norm}"
                )))
            }
        }
    }
}

/// Parse and normalize an explicitly allowed exact Origin for
/// `HostOriginGuard::allowed_origins`: `http://` or `https://`, host, optional
/// port, and nothing else (no userinfo, path, query, or fragment). The returned
/// lowercase `scheme://host[:port]` matches the guard's normalization (default
/// ports are omitted by the URL parser).
pub fn normalize_exact_origin(raw: &str) -> Result<String> {
    if raw.is_empty() || raw.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(ProxyError::BadRequest(
            "origin must not be empty or contain whitespace/control characters".into(),
        ));
    }
    let parsed = url::Url::parse(raw)
        .map_err(|_| ProxyError::BadRequest("malformed allowed-origin URL".into()))?;
    if !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
        || !(parsed.path().is_empty() || parsed.path() == "/")
    {
        return Err(ProxyError::BadRequest(
            "allowed-origin must be scheme://host[:port] with no path, query, fragment, or userinfo"
                .into(),
        ));
    }
    let scheme = parsed.scheme().to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return Err(ProxyError::BadRequest(
            "allowed-origin scheme must be http or https".into(),
        ));
    }
    let Some(host) = parsed.host_str() else {
        return Err(ProxyError::BadRequest(
            "allowed-origin is missing a host".into(),
        ));
    };
    let host = host.to_ascii_lowercase();
    Ok(match parsed.port() {
        Some(p) => format!("{scheme}://{host}:{p}"),
        None => format!("{scheme}://{host}"),
    })
}

fn parse_strict_port(port: &str) -> Result<u16> {
    if port.is_empty()
        || !port.bytes().all(|b| b.is_ascii_digit())
        || (port.len() > 1 && port.starts_with('0'))
    {
        return Err(ProxyError::Forbidden("invalid Host port".into()));
    }
    let p: u16 = port
        .parse()
        .map_err(|_| ProxyError::Forbidden("invalid Host port".into()))?;
    if p == 0 {
        return Err(ProxyError::Forbidden("invalid Host port 0".into()));
    }
    Ok(p)
}

fn strip_port_strict(host_hdr: &str) -> Result<(&str, Option<u16>)> {
    if host_hdr.contains('@')
        || host_hdr.contains('/')
        || host_hdr.contains('\\')
        || host_hdr
            .chars()
            .any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(ProxyError::Forbidden("malformed Host header".into()));
    }
    if let Some(rest) = host_hdr.strip_prefix('[') {
        let (addr, tail) = rest
            .split_once(']')
            .ok_or_else(|| ProxyError::Forbidden("malformed IPv6 Host".into()))?;
        addr.parse::<std::net::Ipv6Addr>()
            .map_err(|_| ProxyError::Forbidden("invalid IPv6 Host literal".into()))?;
        if let Some(port) = tail.strip_prefix(':') {
            let p = parse_strict_port(port)?;
            return Ok((addr, Some(p)));
        } else if !tail.is_empty() {
            return Err(ProxyError::Forbidden("malformed IPv6 Host suffix".into()));
        }
        return Ok((addr, None));
    }
    if host_hdr.matches(':').count() > 1 {
        return Err(ProxyError::Forbidden(
            "unbracketed IPv6 Host rejected".into(),
        ));
    }
    if let Some((h, port)) = host_hdr.rsplit_once(':') {
        let p = parse_strict_port(port)?;
        Ok((h, Some(p)))
    } else {
        Ok((host_hdr, None))
    }
}

/// WorkloadIdentity trait (SPIFFE/mTLS). External CA integration is STUBBED.
pub trait WorkloadIdentity: Send + Sync {
    fn spiffe_id(&self) -> Result<String>;
    fn is_live_ca_backed(&self) -> bool;
}

pub struct StubbedSpiffeIdentity;

impl WorkloadIdentity for StubbedSpiffeIdentity {
    fn spiffe_id(&self) -> Result<String> {
        Err(ProxyError::Stubbed(
            "SPIFFE/mTLS workload identity requires external CA / SPIRE socket (STUBBED)".into(),
        ))
    }

    fn is_live_ca_backed(&self) -> bool {
        false
    }
}
