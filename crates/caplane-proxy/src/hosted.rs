//! Opt-in hosted step-up approvals.
//!
//! The control plane is told the tool name, the argument key names and a SHA-256
//! of the canonical arguments, never an argument value. Only a decision signed by
//! the pinned Ed25519 key, over exactly this request, lets a call through. Every
//! other outcome (refusal, timeout, outage, bad reply) denies.
//!
//! Wire format: `docs/PROTOCOLS.md`, "Hosted approvals".

use ed25519_dalek::{Signature, VerifyingKey};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

pub const DECISION_DOMAIN: &[u8] = b"KHAQUON-CONTROL-APPROVAL-V1\0";
/// Lifetime of an approval request, and so the longest wait.
pub const APPROVAL_TTL_MS: u64 = 300_000;
pub const DEFAULT_WAIT: Duration = Duration::from_secs(60);
/// Two seconds keeps one waiting call inside a 60 requests per minute key limit.
const POLL_INTERVAL: Duration = Duration::from_secs(2);
const HTTP_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_REQUEST_BYTES: usize = 16 * 1024;
const MAX_REPLY_BYTES: u64 = 16 * 1024;

/// The fields a decision signature covers.
#[derive(Debug, Clone, Copy)]
pub struct DecisionBinding<'a> {
    pub org_id: &'a str,
    pub approval_id: &'a str,
    pub agent_id: &'a str,
    pub session_id: &'a str,
    pub tool: &'a str,
    pub args_sha256: &'a str,
    pub nonce: &'a str,
    /// `approve` or `deny`.
    pub decision: &'a str,
    pub expires_at_unix_ms: u64,
}

/// Domain, then each string as a big-endian `u64` byte length and its bytes, then
/// the expiry as a big-endian `u64`.
pub fn decision_signing_bytes(b: &DecisionBinding<'_>) -> Vec<u8> {
    let mut out = DECISION_DOMAIN.to_vec();
    for field in [
        b.org_id,
        b.approval_id,
        b.agent_id,
        b.session_id,
        b.tool,
        b.args_sha256,
        b.nonce,
        b.decision,
    ] {
        out.extend_from_slice(&(field.len() as u64).to_be_bytes());
        out.extend_from_slice(field.as_bytes());
    }
    out.extend_from_slice(&b.expires_at_unix_ms.to_be_bytes());
    out
}

/// One call that needs a decision.
#[derive(Debug, Clone, Copy)]
pub struct ApprovalQuery<'a> {
    pub agent_id: &'a str,
    pub session_id: &'a str,
    pub tool: &'a str,
    pub canonical_args_json: &'a str,
    pub now_unix_ms: u64,
}

#[derive(Deserialize)]
struct Created {
    id: String,
}

#[derive(Deserialize)]
struct Status {
    status: String,
    #[serde(default)]
    decision: Option<Decision>,
    #[serde(default)]
    signature: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Decision {
    v: u32,
    org_id: String,
    approval_id: String,
    agent_id: String,
    session_id: String,
    tool: String,
    args_sha256: String,
    nonce: String,
    decision: String,
    expires_at_unix_ms: u64,
}

pub struct HostedApprovals {
    base_url: String,
    org_id: String,
    key: VerifyingKey,
    authorization: Zeroizing<String>,
    wait: Duration,
    poll: Duration,
    agent: ureq::Agent,
}

/// `https`, or `http` to a literal loopback address. Returns the URL without a
/// trailing slash and whether it is plain HTTP.
fn parse_base_url(raw: &str) -> Result<(String, bool), String> {
    if raw
        .chars()
        .any(|c| c.is_whitespace() || c.is_control() || c == '\\')
    {
        return Err("control-plane url has whitespace, control or backslash characters".into());
    }
    let url = url::Url::parse(raw).map_err(|e| format!("invalid control-plane url: {e}"))?;
    if !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || url.host().is_none()
    {
        return Err("control-plane url needs a host and no userinfo, query or fragment".into());
    }
    let plain = match url.scheme() {
        "https" => false,
        "http" => {
            let loopback = match url.host() {
                Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
                Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
                _ => false,
            };
            if !loopback {
                return Err(
                    "control-plane url must be https (http only for 127.0.0.0/8 or [::1])".into(),
                );
            }
            true
        }
        _ => return Err("control-plane url must be https".into()),
    };
    Ok((url.as_str().trim_end_matches('/').to_string(), plain))
}

/// Server-issued ids go into a request path and a receipt.
fn is_safe_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

impl HostedApprovals {
    pub fn new(
        base_url: &str,
        org_id: &str,
        approval_pubkey_hex: &str,
        api_key: Zeroizing<String>,
        wait: Duration,
    ) -> Result<Self, String> {
        let (base_url, plain) = parse_base_url(base_url)?;
        if !is_safe_id(org_id) {
            return Err("org id must be 1 to 128 letters, digits, '-' or '_'".into());
        }
        let key = hex::decode(approval_pubkey_hex)
            .ok()
            .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
            .and_then(|bytes| VerifyingKey::from_bytes(&bytes).ok())
            .filter(|key| !key.is_weak())
            .ok_or("approval public key must be a 64 hex character Ed25519 key")?;
        // The value itself is never put in an error.
        if api_key.is_empty()
            || api_key.len() > 256
            || !api_key.bytes().all(|b| b.is_ascii_graphic())
        {
            return Err("api key must be 1 to 256 printable ASCII characters".into());
        }
        if wait.is_zero() || wait > Duration::from_millis(APPROVAL_TTL_MS) {
            return Err("approval wait must be between 1 and 300 seconds".into());
        }
        let agent = ureq::Agent::config_builder()
            .https_only(!plain)
            .http_status_as_error(false)
            .max_redirects(0)
            // Environment proxies are ignored: the API key goes only to this URL.
            .proxy(None)
            .build()
            .into();
        Ok(Self {
            base_url,
            org_id: org_id.to_string(),
            key,
            authorization: Zeroizing::new(format!("Bearer {}", api_key.as_str())),
            wait,
            poll: POLL_INTERVAL,
            agent,
        })
    }

    /// Shorter polling, for tests against a local server.
    pub fn set_poll_interval(&mut self, poll: Duration) {
        self.poll = poll.max(Duration::from_millis(10));
    }

    /// Ask for a decision and wait for it. `Ok` is the id of a verified
    /// approval, good for this one call. `Err` says why the call is denied and
    /// never repeats text from the server.
    pub fn obtain(&self, query: &ApprovalQuery<'_>) -> Result<String, String> {
        let deadline = Instant::now() + self.wait;
        let args_sha256 = hex::encode(Sha256::digest(query.canonical_args_json.as_bytes()));
        let nonce = hex::encode(rand::random::<[u8; 16]>());
        let expires_at = query.now_unix_ms.saturating_add(APPROVAL_TTL_MS);
        let mut arg_keys: Vec<String> =
            match serde_json::from_str::<Value>(query.canonical_args_json) {
                Ok(Value::Object(map)) => map.into_iter().map(|(key, _)| key).collect(),
                _ => Vec::new(),
            };
        arg_keys.sort();
        let body = json!({
            "v": 1,
            "agent_id": query.agent_id,
            "session_id": query.session_id,
            "tool": query.tool,
            "arg_keys": arg_keys,
            "args_sha256": args_sha256,
            "args_bytes": query.canonical_args_json.len(),
            "nonce": nonce,
            "expires_at_unix_ms": expires_at,
        })
        .to_string();
        if body.len() > MAX_REQUEST_BYTES {
            return Err("approval request is too large".into());
        }

        let (status, reply) =
            self.post(&format!("{}/approvals", self.base_url), &body, deadline)?;
        if !(200..300).contains(&status) {
            return Err(format!("control plane refused the request (HTTP {status})"));
        }
        let id = serde_json::from_str::<Created>(&reply)
            .ok()
            .map(|created| created.id)
            .filter(|id| is_safe_id(id))
            .ok_or("malformed reply from the control plane")?;
        let url = format!("{}/approvals/{id}", self.base_url);

        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err("timed out waiting for a decision".into());
            }
            std::thread::sleep(self.poll.min(left));
            // Outages and rate limits are retried until the deadline.
            let Ok((status, reply)) = self.get(&url, deadline) else {
                continue;
            };
            if status == 429 || status >= 500 {
                continue;
            }
            if !(200..300).contains(&status) {
                return Err(format!("control plane refused the poll (HTTP {status})"));
            }
            let reply: Status = serde_json::from_str(&reply)
                .map_err(|_| "malformed reply from the control plane")?;
            match reply.status.as_str() {
                "pending" => continue,
                "decided" => {}
                _ => return Err("the request was closed without a decision".into()),
            }
            let (Some(decision), Some(signature)) = (reply.decision, reply.signature) else {
                return Err("malformed reply from the control plane".into());
            };
            let expected = DecisionBinding {
                org_id: &self.org_id,
                approval_id: &id,
                agent_id: query.agent_id,
                session_id: query.session_id,
                tool: query.tool,
                args_sha256: &args_sha256,
                nonce: &nonce,
                decision: &decision.decision,
                expires_at_unix_ms: expires_at,
            };
            self.verify(&decision, &signature, &expected)?;
            return match decision.decision.as_str() {
                "approve" => Ok(id),
                "deny" => Err("denied by an approver".into()),
                _ => Err("unknown decision".into()),
            };
        }
    }

    fn verify(
        &self,
        got: &Decision,
        signature_hex: &str,
        expected: &DecisionBinding<'_>,
    ) -> Result<(), String> {
        if got.v != 1
            || got.org_id != expected.org_id
            || got.approval_id != expected.approval_id
            || got.agent_id != expected.agent_id
            || got.session_id != expected.session_id
            || got.tool != expected.tool
            || got.args_sha256 != expected.args_sha256
            || got.nonce != expected.nonce
            || got.expires_at_unix_ms != expected.expires_at_unix_ms
        {
            return Err("decision is for a different request".into());
        }
        let signature = hex::decode(signature_hex)
            .ok()
            .and_then(|bytes| <[u8; 64]>::try_from(bytes).ok())
            .ok_or("bad decision signature")?;
        self.key
            .verify_strict(
                &decision_signing_bytes(expected),
                &Signature::from_bytes(&signature),
            )
            .map_err(|_| "bad decision signature".into())
    }

    fn timeout(deadline: Instant) -> Result<Duration, String> {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err("timed out waiting for a decision".into());
        }
        Ok(left.min(HTTP_TIMEOUT))
    }

    fn post(&self, url: &str, body: &str, deadline: Instant) -> Result<(u16, String), String> {
        let response = self
            .agent
            .post(url)
            .config()
            .timeout_global(Some(Self::timeout(deadline)?))
            .build()
            .header("Authorization", self.authorization.as_str())
            .header("Content-Type", "application/json")
            .send(body);
        read_reply(response)
    }

    fn get(&self, url: &str, deadline: Instant) -> Result<(u16, String), String> {
        let response = self
            .agent
            .get(url)
            .config()
            .timeout_global(Some(Self::timeout(deadline)?))
            .build()
            .header("Authorization", self.authorization.as_str())
            .call();
        read_reply(response)
    }
}

fn read_reply(
    response: Result<ureq::http::Response<ureq::Body>, ureq::Error>,
) -> Result<(u16, String), String> {
    let unreachable = |_| "control plane is unreachable".to_string();
    let mut response = response.map_err(unreachable)?;
    let status = response.status().as_u16();
    let body = response
        .body_mut()
        .with_config()
        .limit(MAX_REPLY_BYTES)
        .read_to_string()
        .map_err(unreachable)?;
    Ok((status, body))
}

#[cfg(test)]
mod tests {
    use super::*;
    use caplane_receipts::Keypair;

    fn client(url: &str) -> Result<HostedApprovals, String> {
        HostedApprovals::new(
            url,
            "org-1",
            &Keypair::from_seed_32([9; 32]).verifying_key_hex(),
            Zeroizing::new("test-key".into()),
            DEFAULT_WAIT,
        )
    }

    #[test]
    fn plain_http_is_for_literal_loopback_only() {
        for ok in [
            "https://control.example.com/api/v1",
            "http://127.0.0.1:9000",
            "http://[::1]:9000/v1/",
        ] {
            assert!(client(ok).is_ok(), "{ok}");
        }
        for bad in [
            "http://localhost:9000",
            "http://example.com",
            "http://10.0.0.1",
            "ftp://127.0.0.1",
            "https://user@example.com",
            "https://example.com/?q=1",
            "https://example.com/#f",
            "https://example.com/a b",
            "642134b30c7fb3d7d27104c273a930466ef079235b3415589aa8293033010d1b",
        ] {
            assert!(client(bad).is_err(), "{bad:?}");
        }
    }

    /// The test vector in `docs/PROTOCOLS.md`, for server implementations.
    #[test]
    fn signing_bytes_match_the_documented_vector() {
        let bytes = decision_signing_bytes(&DecisionBinding {
            org_id: "org-1",
            approval_id: "apr-1",
            agent_id: "agent-1",
            session_id: "session-1",
            tool: "email.send",
            args_sha256: &hex::encode(Sha256::digest(br#"{"to":"a@example.com"}"#)),
            nonce: "000102030405060708090a0b0c0d0e0f",
            decision: "approve",
            expires_at_unix_ms: 1_800_000_000_000,
        });
        let signer = Keypair::from_seed_32([9; 32]);
        assert_eq!(
            hex::encode(Sha256::digest(&bytes)),
            "642134b30c7fb3d7d27104c273a930466ef079235b3415589aa8293033010d1b",
        );
        assert_eq!(
            signer.verifying_key_hex(),
            "fd1724385aa0c75b64fb78cd602fa1d991fdebf76b13c58ed702eac835e9f618"
        );
        assert_eq!(
            signer.sign(&bytes),
            "452081d5fb6b4dff7cd0b31ec9737032e21ceb7a4aff18cd5583ed1e417c061b16a88b5b824c12268aab6450106a3f4bc1bca3a27fdcafb72bbb7bda2844af06"
        );
    }
}
