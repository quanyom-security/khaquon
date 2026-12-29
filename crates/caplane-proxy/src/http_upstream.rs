//! Bounded plain-HTTP JSON-RPC upstream.

use crate::adapters::{ProxyError, Result};
use crate::proxy::{McpUpstream, MAX_BODY_BYTES};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

const UPSTREAM_DEADLINE: Duration = Duration::from_secs(10);
const CONNECT_DEADLINE: Duration = Duration::from_secs(3);

/// Bounded HTTP/1.1 upstream forwarding client (`http://host:port/path`).
pub struct HttpUpstream {
    host_header: String,
    connect_addr: String,
    path: String,
}

impl HttpUpstream {
    /// Permissive `http://` parser used by the CLI.
    pub fn parse(raw_url: &str) -> std::result::Result<Self, String> {
        let u = url::Url::parse(raw_url).map_err(|e| format!("invalid upstream url: {e}"))?;
        if u.scheme() != "http" {
            return Err(
                "only http:// upstream URLs are supported directly (terminate TLS via sidecar)"
                    .into(),
            );
        }
        let host = u.host_str().ok_or("upstream url missing host")?;
        let port = u.port().unwrap_or(80);
        // `host_str` already brackets IPv6 literals.
        let connect_addr = if host.contains(':') && !host.starts_with('[') {
            format!("[{host}]:{port}")
        } else {
            format!("{host}:{port}")
        };
        let host_header = if u.port().is_some() {
            format!("{host}:{port}")
        } else {
            host.to_string()
        };
        let path = if u.path().is_empty() {
            "/".to_string()
        } else {
            u.path().to_string()
        };
        Ok(Self {
            host_header,
            connect_addr,
            path,
        })
    }

    /// Strict parser for the desktop app: a literal loopback IP with an explicit
    /// port and no userinfo, query or fragment. DNS names, `localhost` included,
    /// are rejected so resolution can never move the upstream off this machine.
    pub fn parse_loopback(raw_url: &str) -> std::result::Result<Self, String> {
        if raw_url
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || c == '\\')
        {
            return Err("upstream url contains whitespace, control or backslash".into());
        }
        let u = url::Url::parse(raw_url).map_err(|e| format!("invalid upstream url: {e}"))?;
        let loopback = match u.host() {
            Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
            Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
            _ => false,
        };
        if !loopback {
            return Err("upstream must be a literal 127.0.0.0/8 or [::1] address".into());
        }
        if !u.username().is_empty()
            || u.password().is_some()
            || u.query().is_some()
            || u.fragment().is_some()
        {
            return Err("upstream url must not carry userinfo, query or fragment".into());
        }
        // `Url` drops a default `:80`, so look for the port in the raw text.
        let authority = raw_url
            .split_once("://")
            .map(|(_, rest)| rest.split('/').next().unwrap_or(""))
            .unwrap_or("");
        let explicit_port = authority
            .rsplit_once(':')
            .is_some_and(|(_, p)| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()));
        if !explicit_port || authority.contains('@') || u.port_or_known_default() == Some(0) {
            return Err("upstream url needs an explicit non-zero port and no userinfo".into());
        }
        let mut upstream = Self::parse(raw_url)?;
        let port = u.port_or_known_default().unwrap_or(80);
        upstream.host_header = format!("{}:{port}", u.host_str().unwrap_or_default());
        Ok(upstream)
    }

    /// The `host:port` this upstream connects to.
    pub fn connect_addr(&self) -> &str {
        &self.connect_addr
    }
}

/// Try every address the name resolves to (`localhost` is often `::1` first).
fn connect(address: &str, deadline: Instant) -> Result<TcpStream> {
    let mut last = "did not resolve".to_string();
    for candidate in address.to_socket_addrs().into_iter().flatten() {
        let Some(left) = deadline.checked_duration_since(Instant::now()) else {
            break;
        };
        match TcpStream::connect_timeout(&candidate, left.min(CONNECT_DEADLINE)) {
            Ok(stream) => return Ok(stream),
            Err(e) => last = e.to_string(),
        }
    }
    Err(ProxyError::Internal(format!("connect upstream: {last}")))
}

impl McpUpstream for HttpUpstream {
    fn call_tool(&self, tool: &str, canonical_args_json: &str) -> Result<Value> {
        let args_val: Value = serde_json::from_str(canonical_args_json).unwrap_or(Value::Null);
        self.rpc("tools/call", json!({ "name": tool, "arguments": args_val }))
    }

    fn list_tools(&self) -> Result<Vec<Value>> {
        crate::mcp::collect_tools(|params| self.rpc("tools/list", params))
    }
}

impl HttpUpstream {
    fn rpc(&self, method: &str, params: Value) -> Result<Value> {
        let body = serde_json::to_string(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": method,
            "params": params
        }))
        .map_err(|e| ProxyError::Internal(e.to_string()))?;

        let deadline = Instant::now() + UPSTREAM_DEADLINE;
        let mut stream = connect(&self.connect_addr, deadline)?;
        let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
        let req = format!(
            "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            self.path,
            self.host_header,
            body.len(),
            body
        );
        stream
            .write_all(req.as_bytes())
            .and_then(|_| stream.flush())
            .map_err(|e| ProxyError::Internal(format!("send upstream: {e}")))?;

        // A per-read timeout alone lets a slow upstream hold the engine for ever.
        let mut resp = Vec::new();
        let mut chunk = [0u8; 8192];
        loop {
            let left = deadline
                .checked_duration_since(Instant::now())
                .filter(|d| !d.is_zero())
                .ok_or_else(|| ProxyError::Internal("upstream timed out".into()))?;
            let _ = stream.set_read_timeout(Some(left));
            let n = stream
                .read(&mut chunk)
                .map_err(|e| ProxyError::Internal(format!("read upstream: {e}")))?;
            if n == 0 {
                break;
            }
            resp.extend_from_slice(&chunk[..n]);
            if resp.len() > MAX_BODY_BYTES + 16_384 {
                return Err(ProxyError::Internal("upstream response too large".into()));
            }
        }
        let text = std::str::from_utf8(&resp)
            .map_err(|_| ProxyError::Internal("invalid utf-8 from upstream".into()))?;
        if !text
            .split_whitespace()
            .nth(1)
            .is_some_and(|s| s.starts_with('2'))
        {
            return Err(ProxyError::Internal(
                "upstream returned an error status".into(),
            ));
        }
        let Some((_hdrs, resp_body)) = text.split_once("\r\n\r\n") else {
            return Err(ProxyError::Internal(
                "malformed upstream http response".into(),
            ));
        };
        let reply: Value = serde_json::from_str(resp_body.trim())
            .map_err(|e| ProxyError::Internal(format!("upstream json error: {e}")))?;
        // Every request is sent as id 1; another id answers something else.
        if reply.get("id").is_some_and(|id| !id.is_null() && *id != 1) {
            return Err(ProxyError::Internal("upstream reply id mismatch".into()));
        }
        Ok(reply)
    }
}

#[cfg(test)]
mod tests {
    use super::HttpUpstream;

    #[test]
    fn loopback_parser_accepts_only_literal_loopback_with_port() {
        for (ok, addr) in [
            ("http://127.0.0.1:9000/mcp", "127.0.0.1:9000"),
            ("http://127.5.6.7:80", "127.5.6.7:80"),
            ("http://[::1]:9000/mcp", "[::1]:9000"),
        ] {
            let up = HttpUpstream::parse_loopback(ok).map(|u| u.connect_addr().to_string());
            assert_eq!(up.as_deref(), Ok(addr), "{ok}");
        }
        for bad in [
            "http://localhost:9000",
            "http://example.com:9000",
            "http://192.168.1.10:9000",
            "http://10.0.0.1:9000",
            "http://0.0.0.0:9000",
            "http://[::]:9000",
            "http://[::ffff:127.0.0.1]:9000",
            "https://127.0.0.1:9000",
            "http://127.0.0.1",
            "http://127.0.0.1:0",
            "http://user@127.0.0.1:9000",
            "http://@127.0.0.1:9000",
            "http://127.0.0.1:9000/mcp?x=1",
            "http://127.0.0.1:9000/mcp#f",
            "http://127.0.0.1:9000/mcp\r\nX: 1",
            "http:\\\\127.0.0.1:9000",
            "",
        ] {
            assert!(HttpUpstream::parse_loopback(bad).is_err(), "{bad:?}");
        }
    }
}
