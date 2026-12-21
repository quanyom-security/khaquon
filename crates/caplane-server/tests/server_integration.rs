#![forbid(unsafe_code)]

use caplane_proxy::approvals::PendingApproval;
use caplane_server::compliance::FleetEntry;
use caplane_server::security::Role;
use caplane_server::server::{bind_loopback, handle_connection};
use caplane_server::state::ControlPlaneState;
use serde_json::Value;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::thread;

fn spawn_one_shot(
    st: ControlPlaneState,
    count: usize,
) -> (
    SocketAddr,
    Arc<Mutex<ControlPlaneState>>,
    thread::JoinHandle<()>,
) {
    let listener = bind_loopback("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let shared = Arc::new(Mutex::new(st));
    let shared_srv = Arc::clone(&shared);
    let handle = thread::spawn(move || {
        for _ in 0..count {
            if let Ok((stream, _)) = listener.accept() {
                handle_connection(stream, &shared_srv);
            }
        }
    });
    (addr, shared, handle)
}

fn send(addr: SocketAddr, req: &str) -> String {
    let mut s = TcpStream::connect(addr).unwrap();
    s.write_all(req.as_bytes()).unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).unwrap();
    out
}

fn login_cookie(addr: SocketAddr, api_key: &str) -> (String, String) {
    let port = addr.port();
    let body = format!("{{\"apiKey\":\"{api_key}\"}}");
    let resp = send(
        addr,
        &format!(
            "POST /api/login HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        ),
    );
    assert!(resp.starts_with("HTTP/1.1 200 OK"), "login failed: {resp}");
    assert!(resp.contains("HttpOnly; SameSite=Strict"));
    let sid = resp
        .lines()
        .find(|l| l.starts_with("Set-Cookie:"))
        .unwrap()
        .split("khaquon_sid=")
        .nth(1)
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();
    let json_part = resp.split("\r\n\r\n").nth(1).unwrap();
    let val: Value = serde_json::from_str(json_part).unwrap();
    let csrf = val["csrfToken"].as_str().unwrap().to_string();
    (sid, csrf)
}

fn seed_state() -> (ControlPlaneState, String, String, String, String) {
    let mut st = ControlPlaneState::default();
    st.fleet.push(FleetEntry {
        server_id: "srv-1".into(),
        owner: "platform".into(),
        pinned_schema_sha256: "aa".repeat(32),
        drift_alert: false,
        mode: "enforce".into(),
        killed: false,
        calls_total: 42,
        errors_total: 0,
        estimated_usd: 0.12,
    });
    st.pending_approvals.insert(
        "apr-1".into(),
        PendingApproval {
            approval_id: "apr-1".into(),
            session_id: "s1".into(),
            agent_id: "a1".into(),
            tool: "bulk.read".into(),
            canonical_args_hash: "bb".repeat(32),
            canonical_args_preview: "{}".into(),
            reason: "tainted".into(),
            created_unix_ms: 1_700_000_000_000,
            expires_unix_ms: 1_700_000_300_000,
        },
    );
    let now = 1_700_000_000_000;
    let (_, admin_key) = st.auth.mint_api_key("admin", Role::Admin, now);
    let (_, approver_key) = st.auth.mint_api_key("approver", Role::Approver, now);
    let (_, auditor_key) = st.auth.mint_api_key("auditor", Role::Auditor, now);
    let (_, ro_key) = st.auth.mint_api_key("ro", Role::ReadOnly, now);
    (st, admin_key, approver_key, auditor_key, ro_key)
}

#[test]
fn server_enforces_loopback_csp_rbac_csrf_cookies_and_compliance_exports() {
    assert!(bind_loopback("0.0.0.0:0").is_err());
    let (st, admin_key, _, _, ro_key) = seed_state();
    let (addr, _, handle) = spawn_one_shot(st, 9);
    let port = addr.port();

    let idx = send(
        addr,
        &format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"),
    );
    assert!(idx.starts_with("HTTP/1.1 200 OK"));
    assert!(idx.contains("Content-Security-Policy: default-src 'none'; script-src 'self'"));
    assert!(!idx.contains("innerHTML"));

    let rebind = send(addr, "GET / HTTP/1.1\r\nHost: evil.example\r\n\r\n");
    assert!(rebind.starts_with("HTTP/1.1 403 Forbidden"));

    let unauth = send(
        addr,
        &format!("GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"),
    );
    assert!(unauth.starts_with("HTTP/1.1 401 Unauthorized"));

    let ro_ok = send(
        addr,
        &format!(
            "GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-Api-Key: {ro_key}\r\n\r\n"
        ),
    );
    assert!(ro_ok.starts_with("HTTP/1.1 200 OK"));
    let ro_comp = send(
        addr,
        &format!("GET /api/compliance/soc2 HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-Api-Key: {ro_key}\r\n\r\n"),
    );
    assert!(ro_comp.starts_with("HTTP/1.1 403 Forbidden"));

    let (sid, csrf) = login_cookie(addr, &admin_key);
    let ks_body = r#"{"enabled":true}"#;
    let no_csrf = send(
        addr,
        &format!(
            "POST /api/kill-switch HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nCookie: khaquon_sid={sid}\r\nContent-Length: {}\r\n\r\n{ks_body}",
            ks_body.len()
        ),
    );
    assert!(no_csrf.starts_with("HTTP/1.1 403 Forbidden"));

    let ok_csrf = send(
        addr,
        &format!(
            "POST /api/kill-switch HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nCookie: khaquon_sid={sid}\r\nX-CSRF-Token: {csrf}\r\nContent-Length: {}\r\n\r\n{ks_body}",
            ks_body.len()
        ),
    );
    assert!(ok_csrf.starts_with("HTTP/1.1 200 OK"));

    let soc2 = send(
        addr,
        &format!("GET /api/compliance/soc2 HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nCookie: khaquon_sid={sid}\r\n\r\n"),
    );
    assert!(soc2.starts_with("HTTP/1.1 200 OK"));
    assert!(soc2.contains("SOC 2 (CC6 / CC7)"));
    handle.join().unwrap();
}

#[test]
fn rbac_readonly_denied_all_mutating_and_compliance_routes() {
    let (st, _, _, _, ro_key) = seed_state();
    let (addr, _, handle) = spawn_one_shot(st, 6);
    let p = addr.port();
    for (method, path, body) in [
        ("POST", "/api/kill-switch", r#"{"enabled":true}"#),
        ("POST", "/api/keys/mint", r#"{"label":"x","role":"admin"}"#),
        (
            "POST",
            "/api/approvals/decide",
            r#"{"approvalId":"apr-1","decision":"approve"}"#,
        ),
        ("GET", "/api/compliance/soc2", ""),
        ("GET", "/api/compliance/dpdp", ""),
        ("GET", "/api/compliance/eu-ai-act", ""),
    ] {
        let resp = send(
            addr,
            &format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{p}\r\nX-Api-Key: {ro_key}\r\nContent-Length: {}\r\n\r\n{body}", body.len()),
        );
        assert!(
            resp.starts_with("HTTP/1.1 403 Forbidden"),
            "{method} {path}: {resp}"
        );
    }
    handle.join().unwrap();
}

#[test]
fn rbac_approver_can_decide_but_cannot_toggle_kill_mint_keys_or_export() {
    let (st, _, approver_key, _, _) = seed_state();
    let (addr, _, handle) = spawn_one_shot(st, 4);
    let p = addr.port();
    let ks = send(
        addr,
        &format!("POST /api/kill-switch HTTP/1.1\r\nHost: 127.0.0.1:{p}\r\nX-Api-Key: {approver_key}\r\nContent-Length: 16\r\n\r\n{{\"enabled\":true}}"),
    );
    assert!(ks.starts_with("HTTP/1.1 403 Forbidden"));
    let mint = send(
        addr,
        &format!("POST /api/keys/mint HTTP/1.1\r\nHost: 127.0.0.1:{p}\r\nX-Api-Key: {approver_key}\r\nContent-Length: 28\r\n\r\n{{\"label\":\"x\",\"role\":\"admin\"}}"),
    );
    assert!(mint.starts_with("HTTP/1.1 403 Forbidden"));
    let exp = send(
        addr,
        &format!("GET /api/compliance/soc2 HTTP/1.1\r\nHost: 127.0.0.1:{p}\r\nX-Api-Key: {approver_key}\r\n\r\n"),
    );
    assert!(exp.starts_with("HTTP/1.1 403 Forbidden"));
    let dec_body = r#"{"approvalId":"apr-1","decision":"deny"}"#;
    let dec = send(
        addr,
        &format!("POST /api/approvals/decide HTTP/1.1\r\nHost: 127.0.0.1:{p}\r\nX-Api-Key: {approver_key}\r\nContent-Length: {}\r\n\r\n{dec_body}", dec_body.len()),
    );
    assert!(dec.starts_with("HTTP/1.1 200 OK"));
    handle.join().unwrap();
}

#[test]
fn rbac_auditor_can_export_but_cannot_mutate_or_approve() {
    let (st, _, _, auditor_key, _) = seed_state();
    let (addr, _, handle) = spawn_one_shot(st, 5);
    let p = addr.port();
    for path in [
        "/api/compliance/soc2",
        "/api/compliance/dpdp",
        "/api/compliance/eu-ai-act",
    ] {
        let r = send(
            addr,
            &format!(
                "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{p}\r\nX-Api-Key: {auditor_key}\r\n\r\n"
            ),
        );
        assert!(r.starts_with("HTTP/1.1 200 OK"), "{path}: {r}");
    }
    let dec = send(
        addr,
        &format!("POST /api/approvals/decide HTTP/1.1\r\nHost: 127.0.0.1:{p}\r\nX-Api-Key: {auditor_key}\r\nContent-Length: 40\r\n\r\n{{\"approvalId\":\"apr-1\",\"decision\":\"deny\"}}"),
    );
    assert!(dec.starts_with("HTTP/1.1 403 Forbidden"));
    let ks = send(
        addr,
        &format!("POST /api/kill-switch HTTP/1.1\r\nHost: 127.0.0.1:{p}\r\nX-Api-Key: {auditor_key}\r\nContent-Length: 16\r\n\r\n{{\"enabled\":true}}"),
    );
    assert!(ks.starts_with("HTTP/1.1 403 Forbidden"));
    handle.join().unwrap();
}

#[test]
fn unauthenticated_requests_to_every_protected_endpoint_return_401() {
    let (st, _, _, _, _) = seed_state();
    let (addr, _, handle) = spawn_one_shot(st, 9);
    let p = addr.port();
    for (method, path, body) in [
        ("GET", "/api/status", ""),
        ("POST", "/api/approvals/decide", "{}"),
        ("POST", "/api/keys/mint", "{}"),
        ("POST", "/api/kill-switch", "{}"),
        ("POST", "/api/webhooks", "{}"),
        ("GET", "/api/compliance/soc2", ""),
        ("GET", "/api/compliance/dpdp", ""),
        ("GET", "/api/compliance/eu-ai-act", ""),
        ("GET", "/api/compliance/cbom", ""),
    ] {
        let resp = send(
            addr,
            &format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{p}\r\nContent-Length: {}\r\n\r\n{body}", body.len()),
        );
        assert!(
            resp.starts_with("HTTP/1.1 401 Unauthorized"),
            "{method} {path}: {resp}"
        );
    }
    handle.join().unwrap();
}

#[test]
fn webhook_modify_route_fails_closed_for_lower_roles_and_admin() {
    let (st, admin_key, _, _, ro_key) = seed_state();
    let (addr, _, handle) = spawn_one_shot(st, 2);
    let p = addr.port();
    for key in [ro_key, admin_key] {
        let resp = send(
            addr,
            &format!("POST /api/webhooks HTTP/1.1\r\nHost: 127.0.0.1:{p}\r\nX-Api-Key: {key}\r\nContent-Length: 2\r\n\r\n{{}}"),
        );
        assert!(
            resp.starts_with("HTTP/1.1 403 Forbidden")
                || resp.starts_with("HTTP/1.1 404 Not Found"),
            "unexpected status: {resp}"
        );
    }
    handle.join().unwrap();
}

#[test]
fn missing_and_invalid_csrf_rejected_on_all_cookie_post_routes() {
    let (st, admin_key, _, _, _) = seed_state();
    let (addr, _, handle) = spawn_one_shot(st, 7);
    let p = addr.port();
    let (sid, _) = login_cookie(addr, &admin_key);
    for (path, body) in [
        ("/api/kill-switch", r#"{"enabled":true}"#),
        ("/api/keys/mint", r#"{"label":"k","role":"readonly"}"#),
        (
            "/api/approvals/decide",
            r#"{"approvalId":"apr-1","decision":"approve"}"#,
        ),
    ] {
        let no_csrf = send(
            addr,
            &format!("POST {path} HTTP/1.1\r\nHost: 127.0.0.1:{p}\r\nCookie: khaquon_sid={sid}\r\nContent-Length: {}\r\n\r\n{body}", body.len()),
        );
        assert!(
            no_csrf.starts_with("HTTP/1.1 403 Forbidden"),
            "missing csrf {path}"
        );
        let bad_csrf = send(
            addr,
            &format!("POST {path} HTTP/1.1\r\nHost: 127.0.0.1:{p}\r\nCookie: khaquon_sid={sid}\r\nX-CSRF-Token: deadbeef\r\nContent-Length: {}\r\n\r\n{body}", body.len()),
        );
        assert!(
            bad_csrf.starts_with("HTTP/1.1 403 Forbidden"),
            "bad csrf {path}"
        );
    }
    handle.join().unwrap();
}

#[test]
fn host_and_origin_dns_rebinding_rejected() {
    let (st, _, _, _, _) = seed_state();
    let (addr, _, handle) = spawn_one_shot(st, 4);
    let p = addr.port();
    for hdrs in [
        "Host: evil.com".to_string(),
        format!("Host: 127.0.0.1:{p}\r\nOrigin: https://attacker.evil"),
        format!("Host: 127.0.0.1:{p}\r\nOrigin: http://evil@127.0.0.1:{p}"),
        format!("Host: evil.com\r\nHost: 127.0.0.1:{p}"),
    ] {
        let resp = send(addr, &format!("GET /health HTTP/1.1\r\n{hdrs}\r\n\r\n"));
        assert!(
            resp.starts_with("HTTP/1.1 403 Forbidden")
                || resp.starts_with("HTTP/1.1 400 Bad Request"),
            "rebinding not blocked: {hdrs} -> {resp}"
        );
    }
    handle.join().unwrap();
}

#[test]
fn xss_payload_served_under_strict_csp_and_static_js_has_no_inner_html() {
    let (mut st, _, _, _, ro_key) = seed_state();
    st.fleet.push(FleetEntry {
        server_id: "<script>alert(1)</script>".into(),
        owner: "<img src=x onerror=alert(2)>".into(),
        pinned_schema_sha256: "cc".repeat(32),
        drift_alert: true,
        mode: "enforce".into(),
        killed: false,
        calls_total: 1,
        errors_total: 0,
        estimated_usd: 0.0,
    });
    st.pending_approvals
        .get_mut("apr-1")
        .unwrap()
        .canonical_args_preview = "<svg onload=alert(3)>".into();
    let (addr, _, handle) = spawn_one_shot(st, 3);
    let p = addr.port();

    let status = send(
        addr,
        &format!("GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:{p}\r\nX-Api-Key: {ro_key}\r\n\r\n"),
    );
    assert!(status.starts_with("HTTP/1.1 200 OK"));
    assert!(status.contains("Content-Type: application/json"));
    assert!(status.contains("Content-Security-Policy: default-src 'none'; script-src 'self'"));
    assert!(status.contains("X-Content-Type-Options: nosniff"));

    let js = send(
        addr,
        &format!("GET /static/app.js HTTP/1.1\r\nHost: 127.0.0.1:{p}\r\n\r\n"),
    );
    assert!(!js.contains("innerHTML"));
    assert!(!js.contains("outerHTML"));
    assert!(!js.contains("localStorage"));
    assert!(js.contains("textContent"));

    let html = send(
        addr,
        &format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{p}\r\n\r\n"),
    );
    assert!(!html.contains("http://") && !html.contains("https://"));
    handle.join().unwrap();
}

#[test]
fn static_aliases_and_manifest_are_served_under_strict_csp_without_unsafe_sinks() {
    let (st, _, _, _, _) = seed_state();
    let (addr, _, handle) = spawn_one_shot(st, 7);
    let p = addr.port();
    for (path, ctype, must_contain) in [
        ("/static/app.css", "Content-Type: text/css", "--bg:"),
        ("/app.css", "Content-Type: text/css", "--bg:"),
        (
            "/static/app.js",
            "Content-Type: application/javascript",
            "textContent",
        ),
        (
            "/app.js",
            "Content-Type: application/javascript",
            "textContent",
        ),
        (
            "/manifest.webmanifest",
            "Content-Type: application/manifest+json",
            "\"start_url\": \"/\"",
        ),
    ] {
        let r = send(
            addr,
            &format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{p}\r\n\r\n"),
        );
        assert!(r.starts_with("HTTP/1.1 200 OK"), "{path}: {r}");
        assert!(r.contains(ctype), "{path} wrong content-type: {r}");
        assert!(
            r.contains(
                "Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'"
            ),
            "{path} missing strict CSP: {r}"
        );
        assert!(
            r.contains(must_contain),
            "{path} body missing {must_contain}"
        );
        for forbidden in [
            "innerHTML",
            "outerHTML",
            "insertAdjacentHTML",
            "eval(",
            "new Function",
            "Math.random",
        ] {
            assert!(
                !r.contains(forbidden),
                "{path} contains forbidden {forbidden}"
            );
        }
    }
    let css = send(
        addr,
        &format!("GET /app.css HTTP/1.1\r\nHost: 127.0.0.1:{p}\r\n\r\n"),
    );
    assert!(!css.contains("Math.random"));
    let js = send(
        addr,
        &format!("GET /app.js HTTP/1.1\r\nHost: 127.0.0.1:{p}\r\n\r\n"),
    );
    assert!(!js.contains("localStorage") && !js.contains("sessionStorage"));
    assert!(!js.contains("document.write"));
    handle.join().unwrap();
}

#[test]
fn revoked_api_key_fails_immediately_and_list_keys_never_leaks_raw_or_hash() {
    let mut st = ControlPlaneState::default();
    let (meta, raw_key) = st.auth.mint_api_key("ephemeral", Role::Admin, 1000);
    assert_eq!(st.auth.verify_api_key(&raw_key), Some(Role::Admin));
    let listed = st.auth.list_keys_redacted();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].key_hash_sha256_hex, "<hashed-at-rest>");
    assert!(!listed[0].key_hash_sha256_hex.contains(&raw_key));

    assert!(st.auth.revoke_key(&meta.key_id));
    let (addr, _, handle) = spawn_one_shot(st, 2);
    let p = addr.port();
    let r = send(
        addr,
        &format!("GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:{p}\r\nX-Api-Key: {raw_key}\r\n\r\n"),
    );
    assert!(r.starts_with("HTTP/1.1 401 Unauthorized"));
    let login = send(
        addr,
        &format!(
            "POST /api/login HTTP/1.1\r\nHost: 127.0.0.1:{p}\r\nContent-Length: {}\r\n\r\n{{\"apiKey\":\"{raw_key}\"}}",
            13 + raw_key.len()
        ),
    );
    assert!(login.starts_with("HTTP/1.1 401 Unauthorized"));
    handle.join().unwrap();
}

#[test]
fn status_endpoint_never_echoes_minted_api_keys() {
    let (st, admin_key, _, _, _) = seed_state();
    let (addr, _, handle) = spawn_one_shot(st, 2);
    let p = addr.port();
    let mint_body = r#"{"label":"tok","role":"readonly"}"#;
    let mint = send(
        addr,
        &format!(
            "POST /api/keys/mint HTTP/1.1\r\nHost: 127.0.0.1:{p}\r\nX-Api-Key: {admin_key}\r\nContent-Length: {}\r\n\r\n{mint_body}",
            mint_body.len()
        ),
    );
    assert!(mint.starts_with("HTTP/1.1 200 OK"));
    let body = mint.split("\r\n\r\n").nth(1).unwrap();
    let minted_val: Value = serde_json::from_str(body).unwrap();
    let new_key = minted_val["apiKey"].as_str().unwrap();
    assert!(new_key.starts_with("khq_"));

    let status = send(
        addr,
        &format!(
            "GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:{p}\r\nX-Api-Key: {admin_key}\r\n\r\n"
        ),
    );
    assert!(status.starts_with("HTTP/1.1 200 OK"));
    assert!(!status.contains(new_key));
    assert!(!status.contains(&admin_key));
    handle.join().unwrap();
}

#[test]
fn cbom_root_traversal_relative_and_missing_fail_closed() {
    let bad_roots = [
        PathBuf::from("../etc"),
        PathBuf::from("relative/dir"),
        PathBuf::from("/nonexistent/khaquon-cbom-root-xyz"),
    ];
    for root in bad_roots {
        let (mut st, _, _, auditor_key, _) = seed_state();
        st.cbom_root = Some(root.clone());
        let (addr, _, handle) = spawn_one_shot(st, 1);
        let p = addr.port();
        let resp = send(
            addr,
            &format!("GET /api/compliance/cbom HTTP/1.1\r\nHost: 127.0.0.1:{p}\r\nX-Api-Key: {auditor_key}\r\n\r\n"),
        );
        assert!(
            resp.starts_with("HTTP/1.1 400 Bad Request")
                || resp.starts_with("HTTP/1.1 404 Not Found"),
            "root {root:?} should fail closed: {resp}"
        );
        handle.join().unwrap();
    }
}

#[test]
fn cbom_root_unset_returns_404_disabled() {
    let (st, admin_key, _, _, _) = seed_state();
    let (addr, _, handle) = spawn_one_shot(st, 1);
    let p = addr.port();
    let resp = send(
        addr,
        &format!("GET /api/compliance/cbom HTTP/1.1\r\nHost: 127.0.0.1:{p}\r\nX-Api-Key: {admin_key}\r\n\r\n"),
    );
    assert!(resp.starts_with("HTTP/1.1 404 Not Found"));
    handle.join().unwrap();
}

#[test]
fn oversized_body_and_smuggling_headers_rejected_without_panic() {
    let (st, admin_key, _, _, _) = seed_state();
    let (addr, _, handle) = spawn_one_shot(st, 4);
    let p = addr.port();
    let too_big = send(
        addr,
        &format!(
            "POST /api/login HTTP/1.1\r\nHost: 127.0.0.1:{p}\r\nContent-Length: 1048577\r\n\r\n"
        ),
    );
    assert!(too_big.starts_with("HTTP/1.1 413 Payload Too Large"));

    let chunked = send(
        addr,
        &format!("POST /api/login HTTP/1.1\r\nHost: 127.0.0.1:{p}\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"),
    );
    assert!(chunked.starts_with("HTTP/1.1 400 Bad Request"));

    let dup_cookie = send(
        addr,
        &format!(
            "GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:{p}\r\nCookie: a=1\r\nCookie: b=2\r\n\r\n"
        ),
    );
    assert!(dup_cookie.starts_with("HTTP/1.1 400 Bad Request"));

    let get_body = send(
        addr,
        &format!("GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:{p}\r\nX-Api-Key: {admin_key}\r\nContent-Length: 2\r\n\r\n{{}}"),
    );
    assert!(get_body.starts_with("HTTP/1.1 400 Bad Request"));
    handle.join().unwrap();
}

#[test]
fn concurrent_requests_succeed_cleanly_without_panic() {
    let (st, admin_key, _, _, ro_key) = seed_state();
    let (addr, _, srv) = spawn_one_shot(st, 16);
    let p = addr.port();
    let mut workers = Vec::new();
    for i in 0..16 {
        let key = if i % 2 == 0 {
            admin_key.clone()
        } else {
            ro_key.clone()
        };
        workers.push(thread::spawn(move || {
            let r = send(
                addr,
                &format!(
                    "GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:{p}\r\nX-Api-Key: {key}\r\n\r\n"
                ),
            );
            assert!(
                r.starts_with("HTTP/1.1 200 OK") || r.starts_with("HTTP/1.1 429 Too Many Requests"),
                "worker {i}: {r}"
            );
            r.starts_with("HTTP/1.1 200 OK")
        }));
    }
    let ok_count = workers
        .into_iter()
        .filter(|_| true)
        .map(|w| w.join().unwrap())
        .filter(|ok| *ok)
        .count();
    assert_eq!(ok_count, 10, "expected 10 allowed and 6 rate-limited");
    srv.join().unwrap();
}

#[test]
fn kill_switch_rejects_missing_or_non_boolean_enabled_field() {
    let (st, admin_key, _, _, _) = seed_state();
    let (addr, _, handle) = spawn_one_shot(st, 2);
    let p = addr.port();
    for body in [r#"{}"#, r#"{"enabled":"true"}"#] {
        let resp = send(
            addr,
            &format!("POST /api/kill-switch HTTP/1.1\r\nHost: 127.0.0.1:{p}\r\nX-Api-Key: {admin_key}\r\nContent-Length: {}\r\n\r\n{body}", body.len()),
        );
        assert!(
            resp.starts_with("HTTP/1.1 400 Bad Request"),
            "body {body}: {resp}"
        );
    }
    handle.join().unwrap();
}
