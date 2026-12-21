use crate::compliance::{
    export_dpdp_72h_schema, export_eu_ai_act_art15, export_omb_m2615_cbom, export_soc2_cc6_cc7,
};
use crate::security::{AuthStore, Role};
use crate::state::ControlPlaneState;
use crate::ui::{APP_CSS, APP_JS, INDEX_HTML, MANIFEST_JSON};
use caplane_scan::cbom::generate_cbom;
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const MAX_HEADER_BYTES: usize = 16 * 1024;
const MAX_BODY_BYTES: usize = 1024 * 1024;
const CSP_HEADER: &str = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn read_line_bounded<R: BufRead>(
    reader: &mut R,
    max_bytes: usize,
) -> std::io::Result<Option<Vec<u8>>> {
    let mut buf = Vec::new();
    let n = reader
        .take((max_bytes.saturating_add(1)) as u64)
        .read_until(b'\n', &mut buf)?;
    if n == 0 {
        return Ok(None);
    }
    if buf.len() > max_bytes {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "line too long",
        ));
    }
    Ok(Some(buf))
}

fn extract_cookie<'a>(cookie_header: Option<&'a str>, name: &str) -> Option<&'a str> {
    let hdr = cookie_header?;
    for part in hdr.split(';') {
        let p = part.trim();
        if let Some((k, v)) = p.split_once('=') {
            if k.trim() == name {
                return Some(v.trim());
            }
        }
    }
    None
}

fn write_response(
    stream: &mut TcpStream,
    status: u16,
    content_type: &str,
    body: &str,
    extra_headers: &[(&str, &str)],
) {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        413 => "Payload Too Large",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        _ => "Internal Server Error",
    };
    let mut hdr = format!(
        "HTTP/1.1 {status} {reason}\r\n\
         Content-Type: {content_type}\r\n\
         Content-Length: {}\r\n\
         Content-Security-Policy: {CSP_HEADER}\r\n\
         X-Content-Type-Options: nosniff\r\n\
         X-Frame-Options: DENY\r\n\
         Referrer-Policy: no-referrer\r\n\
         Cache-Control: no-store\r\n\
         Connection: close\r\n",
        body.len()
    );
    for (k, v) in extra_headers {
        hdr.push_str(&format!("{k}: {v}\r\n"));
    }
    hdr.push_str("\r\n");
    let _ = stream.write_all(hdr.as_bytes());
    let _ = stream.write_all(body.as_bytes());
    let _ = stream.flush();
}

pub fn bind_loopback(addr: &str) -> std::result::Result<TcpListener, String> {
    let sa: SocketAddr = addr
        .parse()
        .map_err(|_| format!("invalid socket address: {addr}"))?;
    if !sa.ip().is_loopback() {
        return Err(format!("refusing non-loopback bind address: {addr}"));
    }
    TcpListener::bind(sa).map_err(|e| format!("bind {addr}: {e}"))
}

pub fn handle_connection(mut stream: TcpStream, state: &Arc<Mutex<ControlPlaneState>>) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    let peer_ip = stream
        .peer_addr()
        .map(|a| a.ip().to_string())
        .unwrap_or_else(|_| "unknown".into());
    let mut reader = BufReader::new(match stream.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    });

    let req_bytes = match read_line_bounded(&mut reader, 2048) {
        Ok(Some(b)) => b,
        Ok(None) => return,
        Err(_) => {
            write_response(
                &mut stream,
                400,
                "application/json",
                r#"{"error":"bad request line"}"#,
                &[],
            );
            return;
        }
    };
    let Ok(req_line) = std::str::from_utf8(&req_bytes) else {
        write_response(
            &mut stream,
            400,
            "application/json",
            r#"{"error":"invalid utf-8"}"#,
            &[],
        );
        return;
    };
    let parts: Vec<&str> = req_line.trim_end_matches(['\r', '\n']).split(' ').collect();
    if parts.len() != 3 || !matches!(parts[2], "HTTP/1.1" | "HTTP/1.0") {
        write_response(
            &mut stream,
            400,
            "application/json",
            r#"{"error":"malformed request line"}"#,
            &[],
        );
        return;
    }
    let (method, path) = (parts[0], parts[1]);

    let mut total_hdr = 0usize;
    let mut host: Option<String> = None;
    let mut origin: Option<String> = None;
    let mut cookie: Option<String> = None;
    let mut api_key: Option<String> = None;
    let mut csrf_hdr: Option<String> = None;
    let mut content_len: Option<usize> = None;
    let mut forwarded_proto: Option<String> = None;

    loop {
        let h_bytes = match read_line_bounded(&mut reader, MAX_HEADER_BYTES) {
            Ok(Some(b)) => b,
            Ok(None) => break,
            Err(_) => {
                write_response(
                    &mut stream,
                    431,
                    "application/json",
                    r#"{"error":"header too large"}"#,
                    &[],
                );
                return;
            }
        };
        if h_bytes == b"\r\n" || h_bytes == b"\n" {
            break;
        }
        total_hdr += h_bytes.len();
        if total_hdr > MAX_HEADER_BYTES {
            write_response(
                &mut stream,
                431,
                "application/json",
                r#"{"error":"headers too large"}"#,
                &[],
            );
            return;
        }
        let Ok(h) = std::str::from_utf8(&h_bytes) else {
            write_response(
                &mut stream,
                400,
                "application/json",
                r#"{"error":"invalid utf-8 header"}"#,
                &[],
            );
            return;
        };
        let Some((k, v)) = h.split_once(':') else {
            write_response(
                &mut stream,
                400,
                "application/json",
                r#"{"error":"malformed header"}"#,
                &[],
            );
            return;
        };
        if k.chars().any(char::is_whitespace) || k.is_empty() {
            write_response(
                &mut stream,
                400,
                "application/json",
                r#"{"error":"invalid header name"}"#,
                &[],
            );
            return;
        }
        let kl = k.to_ascii_lowercase();
        let val = v.trim();
        macro_rules! set_unique {
            ($slot:expr, $label:expr) => {
                if $slot.is_some() {
                    write_response(
                        &mut stream,
                        400,
                        "application/json",
                        concat!(r#"{"error":"duplicate "#, $label, r#""}"#),
                        &[],
                    );
                    return;
                }
                $slot = Some(val.to_string());
            };
        }
        match kl.as_str() {
            "host" => {
                set_unique!(host, "Host");
            }
            "origin" => {
                set_unique!(origin, "Origin");
            }
            "transfer-encoding" => {
                write_response(
                    &mut stream,
                    400,
                    "application/json",
                    r#"{"error":"Transfer-Encoding rejected"}"#,
                    &[],
                );
                return;
            }
            "content-length" => {
                if content_len.is_some() {
                    write_response(
                        &mut stream,
                        400,
                        "application/json",
                        r#"{"error":"duplicate Content-Length"}"#,
                        &[],
                    );
                    return;
                }
                if val.is_empty() || !val.bytes().all(|b| b.is_ascii_digit()) {
                    write_response(
                        &mut stream,
                        400,
                        "application/json",
                        r#"{"error":"invalid Content-Length"}"#,
                        &[],
                    );
                    return;
                }
                match val.parse::<usize>() {
                    Ok(l) if l <= MAX_BODY_BYTES => content_len = Some(l),
                    _ => {
                        write_response(
                            &mut stream,
                            413,
                            "application/json",
                            r#"{"error":"body too large"}"#,
                            &[],
                        );
                        return;
                    }
                }
            }
            "cookie" => {
                set_unique!(cookie, "Cookie");
            }
            "x-api-key" => {
                set_unique!(api_key, "X-Api-Key");
            }
            "x-csrf-token" => {
                set_unique!(csrf_hdr, "X-Csrf-Token");
            }
            "x-forwarded-proto" => {
                forwarded_proto = Some(val.to_ascii_lowercase());
            }
            _ => {}
        }
    }

    // Read body BEFORE locking global state so slow clients cannot stall other requests.
    if method == "GET" && content_len.unwrap_or(0) > 0 {
        write_response(
            &mut stream,
            400,
            "application/json",
            r#"{"error":"GET must not carry a body"}"#,
            &[],
        );
        return;
    }
    let mut body_bytes = vec![0u8; content_len.unwrap_or(0)];
    if !body_bytes.is_empty() && reader.read_exact(&mut body_bytes).is_err() {
        write_response(
            &mut stream,
            400,
            "application/json",
            r#"{"error":"incomplete body"}"#,
            &[],
        );
        return;
    }
    let body_str = match std::str::from_utf8(&body_bytes) {
        Ok(s) => s,
        Err(_) => {
            write_response(
                &mut stream,
                400,
                "application/json",
                r#"{"error":"invalid utf-8 body"}"#,
                &[],
            );
            return;
        }
    };

    // Short-lived lock for auth, Host/Origin check, and state transitions.
    let cbom_root_to_scan = {
        let mut st = match state.lock() {
            Ok(g) => g,
            Err(_) => {
                write_response(
                    &mut stream,
                    500,
                    "application/json",
                    r#"{"error":"lock error"}"#,
                    &[],
                );
                return;
            }
        };

        if let Err(e) = st
            .host_origin_guard
            .check(host.as_deref(), origin.as_deref())
        {
            write_response(
                &mut stream,
                403,
                "application/json",
                &json!({ "error": e.to_string() }).to_string(),
                &[],
            );
            return;
        }

        match (method, path) {
            ("GET", "/") => {
                write_response(
                    &mut stream,
                    200,
                    "text/html; charset=utf-8",
                    INDEX_HTML,
                    &[],
                );
                return;
            }
            ("GET", "/static/app.css") | ("GET", "/app.css") => {
                write_response(&mut stream, 200, "text/css; charset=utf-8", APP_CSS, &[]);
                return;
            }
            ("GET", "/static/app.js") | ("GET", "/app.js") => {
                write_response(
                    &mut stream,
                    200,
                    "application/javascript; charset=utf-8",
                    APP_JS,
                    &[],
                );
                return;
            }
            ("GET", "/manifest.webmanifest") => {
                write_response(
                    &mut stream,
                    200,
                    "application/manifest+json; charset=utf-8",
                    MANIFEST_JSON,
                    &[],
                );
                return;
            }
            ("GET", "/health") => {
                write_response(
                    &mut stream,
                    200,
                    "application/json",
                    r#"{"status":"ok","product":"Khaquon"}"#,
                    &[],
                );
                return;
            }
            _ => {}
        }

        let now = now_ms();
        if method == "POST" && path == "/api/login" {
            if !st.auth.check_auth_rate_limit(&peer_ip, now) {
                write_response(
                    &mut stream,
                    429,
                    "application/json",
                    r#"{"error":"rate limit exceeded"}"#,
                    &[],
                );
                return;
            }
            let Ok(v) = serde_json::from_str::<Value>(body_str) else {
                write_response(
                    &mut stream,
                    400,
                    "application/json",
                    r#"{"error":"invalid json"}"#,
                    &[],
                );
                return;
            };
            let key = v.get("apiKey").and_then(|x| x.as_str()).unwrap_or("");
            let Some(role) = st.auth.verify_api_key(key) else {
                write_response(
                    &mut stream,
                    401,
                    "application/json",
                    r#"{"error":"invalid api key"}"#,
                    &[],
                );
                return;
            };
            let (raw_cookie, csrf) = st.auth.create_session(role, now, 3_600_000);
            let secure_attr = if forwarded_proto.as_deref() == Some("https") {
                "; Secure"
            } else {
                ""
            };
            let set_cookie =
                format!("khaquon_sid={raw_cookie}; HttpOnly; SameSite=Strict{secure_attr}; Path=/");
            let resp = json!({ "role": role, "csrfToken": csrf }).to_string();
            write_response(
                &mut stream,
                200,
                "application/json",
                &resp,
                &[("Set-Cookie", &set_cookie)],
            );
            return;
        }

        let (role, is_cookie_auth, session_opt) =
            if let Some(sid) = extract_cookie(cookie.as_deref(), "khaquon_sid") {
                match st.auth.verify_session(sid, now) {
                    Some(s) => (s.role, true, Some(s)),
                    None => {
                        write_response(
                            &mut stream,
                            401,
                            "application/json",
                            r#"{"error":"invalid or expired session"}"#,
                            &[],
                        );
                        return;
                    }
                }
            } else if let Some(k) = api_key.as_deref() {
                if !st.auth.check_auth_rate_limit(&peer_ip, now) {
                    write_response(
                        &mut stream,
                        429,
                        "application/json",
                        r#"{"error":"rate limit exceeded"}"#,
                        &[],
                    );
                    return;
                }
                match st.auth.verify_api_key(k) {
                    Some(r) => (r, false, None),
                    None => {
                        write_response(
                            &mut stream,
                            401,
                            "application/json",
                            r#"{"error":"invalid api key"}"#,
                            &[],
                        );
                        return;
                    }
                }
            } else {
                write_response(
                    &mut stream,
                    401,
                    "application/json",
                    r#"{"error":"authentication required"}"#,
                    &[],
                );
                return;
            };

        if method == "POST" && is_cookie_auth {
            let ok = session_opt
                .as_ref()
                .is_some_and(|s| AuthStore::verify_csrf(s, csrf_hdr.as_deref().unwrap_or("")));
            if !ok {
                write_response(
                    &mut stream,
                    403,
                    "application/json",
                    r#"{"error":"invalid or missing CSRF token"}"#,
                    &[],
                );
                return;
            }
        }

        if method == "POST" && !st.auth.check_mutate_rate_limit(&peer_ip, now) {
            write_response(
                &mut stream,
                429,
                "application/json",
                r#"{"error":"rate limit exceeded"}"#,
                &[],
            );
            return;
        }

        if method == "POST" && path == "/api/logout" {
            if let Some(sid) = extract_cookie(cookie.as_deref(), "khaquon_sid") {
                st.auth.remove_session(sid);
            }
            write_response(
                &mut stream,
                200,
                "application/json",
                r#"{"ok":true}"#,
                &[(
                    "Set-Cookie",
                    "khaquon_sid=; HttpOnly; SameSite=Strict; Max-Age=0; Path=/",
                )],
            );
            return;
        }

        if method == "POST"
            && path.starts_with("/api/approvals/")
            && (path.ends_with("/approve") || path.ends_with("/deny"))
        {
            if !role.can_approve() {
                write_response(
                    &mut stream,
                    403,
                    "application/json",
                    r#"{"error":"role lacks approver permission"}"#,
                    &[],
                );
                return;
            }
            let rest = &path["/api/approvals/".len()..];
            let (id, decision) = if let Some(prefix) = rest.strip_suffix("/approve") {
                (prefix, "approve")
            } else if let Some(prefix) = rest.strip_suffix("/deny") {
                (prefix, "deny")
            } else {
                write_response(
                    &mut stream,
                    400,
                    "application/json",
                    r#"{"error":"invalid approval route"}"#,
                    &[],
                );
                return;
            };
            if id.is_empty() || id.contains('/') || !st.pending_approvals.contains_key(id) {
                write_response(
                    &mut stream,
                    404,
                    "application/json",
                    r#"{"error":"approval not found"}"#,
                    &[],
                );
                return;
            }
            let removed = st.pending_approvals.remove(id);
            st.approval_decisions
                .insert(id.to_string(), decision.to_string());
            st.events.push(json!({
                "timestampUnixMs": now,
                "kind": "approval_decision",
                "approvalId": id,
                "decision": decision,
                "role": role,
                "tool": removed.as_ref().map(|r| r.tool.as_str()).unwrap_or(""),
            }));
            st.receipts.push(json!({
                "timestampUnixMs": now,
                "approvalId": id,
                "decision": decision,
                "role": role,
            }));
            write_response(
                &mut stream,
                200,
                "application/json",
                &json!({ "ok": true, "approvalId": id, "decision": decision }).to_string(),
                &[],
            );
            return;
        }

        match (method, path) {
            ("GET", "/api/status") if role.can_read_inventory() => {
                let pending: Vec<_> = st.pending_approvals.values().cloned().collect();
                let body = json!({
                    "mode": st.global_mode,
                    "globalKillSwitch": st.global_kill_switch,
                    "fleet": st.fleet,
                    "pendingApprovals": pending,
                    "webhookRules": st.webhook_rules,
                })
                .to_string();
                write_response(&mut stream, 200, "application/json", &body, &[]);
                return;
            }
            ("GET", "/api/events") if role.can_read_inventory() => {
                let body = json!({ "events": st.events }).to_string();
                write_response(&mut stream, 200, "application/json", &body, &[]);
                return;
            }
            ("GET", "/api/receipts") if role.can_read_inventory() => {
                let body = json!({ "receipts": st.receipts }).to_string();
                write_response(&mut stream, 200, "application/json", &body, &[]);
                return;
            }
            ("GET", "/api/cbom") if role.can_export_compliance() => st.cbom_root.clone(),
            ("GET", "/api/cbom") => {
                write_response(
                    &mut stream,
                    403,
                    "application/json",
                    r#"{"error":"role lacks auditor permission"}"#,
                    &[],
                );
                return;
            }
            ("POST", "/api/approvals/decide") if role.can_approve() => {
                let Ok(v) = serde_json::from_str::<Value>(body_str) else {
                    write_response(
                        &mut stream,
                        400,
                        "application/json",
                        r#"{"error":"invalid json"}"#,
                        &[],
                    );
                    return;
                };
                let id = v.get("approvalId").and_then(|x| x.as_str()).unwrap_or("");
                let decision = v.get("decision").and_then(|x| x.as_str()).unwrap_or("");
                if !matches!(decision, "approve" | "deny") || !st.pending_approvals.contains_key(id)
                {
                    write_response(
                        &mut stream,
                        400,
                        "application/json",
                        r#"{"error":"invalid approvalId or decision"}"#,
                        &[],
                    );
                    return;
                }
                st.pending_approvals.remove(id);
                st.approval_decisions
                    .insert(id.to_string(), decision.to_string());
                write_response(
                    &mut stream,
                    200,
                    "application/json",
                    &json!({ "ok": true, "approvalId": id, "decision": decision }).to_string(),
                    &[],
                );
                return;
            }
            ("POST", "/api/approvals/decide") => {
                write_response(
                    &mut stream,
                    403,
                    "application/json",
                    r#"{"error":"role lacks approver permission"}"#,
                    &[],
                );
                return;
            }
            ("POST", "/api/keys/mint") if role.can_manage_keys_or_mode() => {
                let Ok(v) = serde_json::from_str::<Value>(body_str) else {
                    write_response(
                        &mut stream,
                        400,
                        "application/json",
                        r#"{"error":"invalid json"}"#,
                        &[],
                    );
                    return;
                };
                let label = v.get("label").and_then(|x| x.as_str()).unwrap_or("api-key");
                if label.is_empty() || label.len() > 64 {
                    write_response(
                        &mut stream,
                        400,
                        "application/json",
                        r#"{"error":"label must be 1..=64 bytes"}"#,
                        &[],
                    );
                    return;
                }
                let new_role: Role = match v
                    .get("role")
                    .and_then(|x| serde_json::from_value(x.clone()).ok())
                {
                    Some(r) => r,
                    None => {
                        write_response(
                            &mut stream,
                            400,
                            "application/json",
                            r#"{"error":"invalid role"}"#,
                            &[],
                        );
                        return;
                    }
                };
                let (meta, plaintext) = st.auth.mint_api_key(label, new_role, now);
                let resp = json!({ "keyId": meta.key_id, "role": meta.role, "apiKey": plaintext, "note": "Shown once; only SHA-256 hash is stored at rest." }).to_string();
                write_response(&mut stream, 200, "application/json", &resp, &[]);
                return;
            }
            ("POST", "/api/kill-switch") if role.can_manage_keys_or_mode() => {
                let Ok(v) = serde_json::from_str::<Value>(body_str) else {
                    write_response(
                        &mut stream,
                        400,
                        "application/json",
                        r#"{"error":"invalid json"}"#,
                        &[],
                    );
                    return;
                };
                let Some(enabled) = v.get("enabled").and_then(|x| x.as_bool()) else {
                    write_response(
                        &mut stream,
                        400,
                        "application/json",
                        r#"{"error":"enabled boolean required"}"#,
                        &[],
                    );
                    return;
                };
                st.global_kill_switch = enabled;
                write_response(
                    &mut stream,
                    200,
                    "application/json",
                    &json!({ "globalKillSwitch": enabled }).to_string(),
                    &[],
                );
                return;
            }
            ("GET", "/api/compliance/soc2") if role.can_export_compliance() => {
                let v = export_soc2_cc6_cc7(&st.fleet, st.pending_approvals.len());
                write_response(&mut stream, 200, "application/json", &v.to_string(), &[]);
                return;
            }
            ("GET", "/api/compliance/dpdp") if role.can_export_compliance() => {
                let v = export_dpdp_72h_schema("draft-001", "Template export");
                write_response(&mut stream, 200, "application/json", &v.to_string(), &[]);
                return;
            }
            ("GET", "/api/compliance/eu-ai-act") if role.can_export_compliance() => {
                let v = export_eu_ai_act_art15(&st.fleet);
                write_response(&mut stream, 200, "application/json", &v.to_string(), &[]);
                return;
            }
            ("GET", "/api/compliance/cbom") if role.can_export_compliance() => st.cbom_root.clone(),
            ("GET", p) if p.starts_with("/api/compliance/") && !role.can_export_compliance() => {
                write_response(
                    &mut stream,
                    403,
                    "application/json",
                    r#"{"error":"role lacks auditor permission"}"#,
                    &[],
                );
                return;
            }
            ("POST", "/api/keys/mint") | ("POST", "/api/kill-switch") => {
                write_response(
                    &mut stream,
                    403,
                    "application/json",
                    r#"{"error":"role lacks admin permission"}"#,
                    &[],
                );
                return;
            }
            _ => {
                write_response(
                    &mut stream,
                    404,
                    "application/json",
                    r#"{"error":"not found"}"#,
                    &[],
                );
                return;
            }
        }
    };

    // Execute CBOM scan OUTSIDE global state lock; disabled unless explicit valid cbom_root configured.
    match cbom_root_to_scan {
        None => write_response(
            &mut stream,
            404,
            "application/json",
            r#"{"error":"cbom export disabled (configure explicit cbom_root)"}"#,
            &[],
        ),
        Some(root) => {
            if !root.is_absolute()
                || root
                    .components()
                    .any(|c| matches!(c, std::path::Component::ParentDir))
            {
                write_response(
                    &mut stream,
                    400,
                    "application/json",
                    r#"{"error":"invalid cbom_root path"}"#,
                    &[],
                );
                return;
            }
            let meta = match std::fs::symlink_metadata(&root) {
                Ok(m) => m,
                Err(_) => {
                    write_response(
                        &mut stream,
                        404,
                        "application/json",
                        r#"{"error":"cbom_root not found"}"#,
                        &[],
                    );
                    return;
                }
            };
            if meta.file_type().is_symlink() || !meta.is_dir() {
                write_response(
                    &mut stream,
                    400,
                    "application/json",
                    r#"{"error":"cbom_root must be a non-symlink directory"}"#,
                    &[],
                );
                return;
            }
            match generate_cbom(&root) {
                Ok(cbom) => {
                    let v = export_omb_m2615_cbom(&cbom);
                    write_response(&mut stream, 200, "application/json", &v.to_string(), &[]);
                }
                Err(_) => write_response(
                    &mut stream,
                    500,
                    "application/json",
                    r#"{"error":"cbom generation failed"}"#,
                    &[],
                ),
            }
        }
    }
}
