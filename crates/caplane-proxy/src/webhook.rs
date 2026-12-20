use crate::adapters::{ProxyError, Result};
use ipnet::IpNet;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::net::IpAddr;
use url::Url;

/// RFC 2104 HMAC-SHA256 implemented cleanly over `sha2::Sha256`.
pub fn hmac_sha256_hex(secret: &[u8], message: &[u8]) -> String {
    const BLOCK_SIZE: usize = 64;
    let mut key_block = [0u8; BLOCK_SIZE];
    if secret.len() > BLOCK_SIZE {
        let h = Sha256::digest(secret);
        key_block[..32].copy_from_slice(&h);
    } else {
        key_block[..secret.len()].copy_from_slice(secret);
    }
    let mut ipad = [0x36u8; BLOCK_SIZE];
    let mut opad = [0x5cu8; BLOCK_SIZE];
    for i in 0..BLOCK_SIZE {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(message);
    let inner_digest = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_digest);
    hex::encode(outer.finalize())
}

#[derive(Debug, Default)]
pub struct WebhookDispatcher {
    pub allowlisted_hosts: BTreeSet<String>,
    pub allow_private_ips: bool,
}

#[derive(Debug, Clone)]
pub struct SignedWebhookPayload {
    pub target_url: String,
    pub body: String,
    pub signature_header: String,
}

fn is_blocked_ip(ip: IpAddr) -> bool {
    let blocked_v4 = [
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.0.0.0/24",
        "192.0.2.0/24",
        "192.168.0.0/16",
        "198.18.0.0/15",
        "198.51.100.0/24",
        "203.0.113.0/24",
        "224.0.0.0/4",
        "240.0.0.0/4",
        "255.255.255.255/32",
    ];
    let blocked_v6 = [
        "::/128",
        "::1/128",
        "64:ff9b::/96",
        "64:ff9b:1::/48",
        "2001::/32",
        "2002::/16",
        "fc00::/7",
        "fe80::/10",
        "ff00::/8",
    ];
    match ip {
        IpAddr::V4(v4) => blocked_v4.iter().any(|cidr| {
            cidr.parse::<IpNet>()
                .is_ok_and(|net| net.contains(&IpAddr::V4(v4)))
        }),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_blocked_ip(IpAddr::V4(mapped));
            }
            if v6.segments()[0..6] == [0, 0, 0, 0, 0, 0] {
                let compat = std::net::Ipv4Addr::from(
                    ((v6.segments()[6] as u32) << 16) | (v6.segments()[7] as u32),
                );
                return is_blocked_ip(IpAddr::V4(compat));
            }
            blocked_v6.iter().any(|cidr| {
                cidr.parse::<IpNet>()
                    .is_ok_and(|net| net.contains(&IpAddr::V6(v6)))
            })
        }
    }
}

impl WebhookDispatcher {
    /// Validate webhook target against SSRF rules (blocks loopback, RFC1918, link-local,
    /// metadata endpoints, reserved IPv4/IPv6 ranges, trailing dots, and non-HTTPS unless
    /// explicitly allowlisted) and sign body with HMAC-SHA256.
    pub fn prepare_signed(
        &self,
        url_str: &str,
        body: &str,
        hmac_secret: &[u8],
    ) -> Result<SignedWebhookPayload> {
        if hmac_secret.is_empty() {
            return Err(ProxyError::BadRequest(
                "webhook hmac secret cannot be empty".into(),
            ));
        }
        let parsed = Url::parse(url_str)
            .map_err(|_| ProxyError::SsrfBlocked("invalid webhook URL".into()))?;
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(ProxyError::SsrfBlocked(
                "userinfo in webhook URL forbidden".into(),
            ));
        }
        let raw_host = parsed
            .host_str()
            .ok_or_else(|| ProxyError::SsrfBlocked("missing webhook host".into()))?
            .to_ascii_lowercase();
        let host = raw_host.trim_end_matches('.');
        let explicit_allow = self.allowlisted_hosts.contains(host);
        if parsed.scheme() != "https" && !(explicit_allow && parsed.scheme() == "http") {
            return Err(ProxyError::SsrfBlocked(
                "webhook scheme must be https".into(),
            ));
        }
        if !explicit_allow && !self.allow_private_ips {
            if matches!(
                host,
                "localhost"
                    | "localhost.localdomain"
                    | "metadata.google.internal"
                    | "metadata.goog"
                    | "metadata.azure.internal"
            ) || host.ends_with(".localhost")
                || host.ends_with(".nip.io")
                || host.ends_with(".localtest.me")
            {
                return Err(ProxyError::SsrfBlocked(format!(
                    "webhook host blocked by SSRF guard: {host}"
                )));
            }
            let stripped = host.trim_start_matches('[').trim_end_matches(']');
            if let Ok(ip) = stripped.parse::<IpAddr>() {
                if is_blocked_ip(ip) {
                    return Err(ProxyError::SsrfBlocked(format!(
                        "webhook IP blocked by SSRF guard: {ip}"
                    )));
                }
            }
        }
        let sig = hmac_sha256_hex(hmac_secret, body.as_bytes());
        Ok(SignedWebhookPayload {
            target_url: parsed.as_str().to_string(),
            body: body.to_string(),
            signature_header: format!("sha256={sig}"),
        })
    }
}
