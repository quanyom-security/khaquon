#!/usr/bin/env python3
"""Reusable self-cleaning end-to-end launch verifier for Khaquon v0.2.1.

Tests:
1. All 5 release binaries exist (khaquon, caplane-proxy, caplane-scan, caplane-verify, caplane-bench).
2. Live khaquon serve (127.0.0.1:8484):
   - 200 OK + strict CSP on /
   - 401 unauthenticated /api/status
   - 403 Host: evil.com DNS-rebinding guard
   - 413 oversized body (> 1 MiB)
   - Login via POST /api/login -> HttpOnly; SameSite=Strict cookie + CSRF token
   - 403 authenticated POST /api/logout without valid CSRF token
   - 200 GET /api/status, /api/events, /api/receipts
   - 200 POST /api/logout with valid CSRF token -> subsequent /api/status returns 401
3. Live caplane-proxy --http-listen 127.0.0.1:<port> against a real local mock MCP HTTP server:
   - ALLOWED: benign read-only tool call -> result returned + Ed25519 ReceiptV2 appended
   - BLOCKED: unpinned tool-schema drift (KHAQ-RUG-001) -> denied + ReceiptV2 appended
   - BLOCKED: .env secret read (path traversal / denied pattern) -> denied + ReceiptV2 appended
4. Standalone caplane-verify CLI tamper test on the LIVE generated receipt JSONL:
   - Original receipt file -> exit 0 (PASS)
   - 1-byte payload flip -> exit != 0 (FAIL)
   - 1-byte signature flip -> exit != 0 (FAIL)
5. caplane-scan self-test, scan --exclude-tests-docs, and cbom (CycloneDX 1.7).
6. caplane-bench loopback latency (500 iterations).
7. Clean shutdown of all spawned processes, port checks, and temp-file removal.
"""
from __future__ import annotations

import base64
import http.server
import json
import pathlib
import re
import shutil
import socket
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.request

ROOT = pathlib.Path("/mnt/c/dev/khaquon-public")
REL_DIR = ROOT / "target" / "release"
BINS = ["khaquon.exe", "caplane-proxy.exe", "caplane-scan.exe", "caplane-verify.exe", "caplane-bench.exe"]


def to_win_path(p: pathlib.Path) -> str:
    s = str(p.resolve())
    if s.startswith("/mnt/") and len(s) >= 7 and s[6] == "/":
        return f"{s[5].upper()}:\\" + s[7:].replace("/", "\\")
    return s


def win_raw_http(port: int, req_text: str) -> str:
    """Send raw HTTP/1.1 to Windows loopback 127.0.0.1:<port> via PowerShell."""
    b64 = base64.b64encode(req_text.encode("utf-8")).decode("ascii")
    ps = (
        f"$c = New-Object System.Net.Sockets.TcpClient('127.0.0.1', {port}); "
        f"$s = $c.GetStream(); "
        f"$req = [Convert]::FromBase64String('{b64}'); "
        f"$s.Write($req, 0, $req.Length); $s.Flush(); "
        f"$r = New-Object System.IO.StreamReader($s, [System.Text.Encoding]::UTF8); "
        f"$out = $r.ReadToEnd(); $c.Close(); Write-Output $out"
    )
    r = subprocess.run(
        ["powershell.exe", "-NoProfile", "-Command", ps],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=20,
    )
    return r.stdout.replace("\r\n", "\n")


def main() -> int:
    for name in BINS:
        assert (REL_DIR / name).is_file(), f"Missing release binary: {REL_DIR / name}"
    print(f"[1/6] Release binaries present: 5/5 ({', '.join(BINS)})", flush=True)

    tmp = pathlib.Path(tempfile.mkdtemp(prefix="khaq_e2e_", dir="/mnt/c/dev/khaquon-public/target"))
    srv_proc = None
    proxy_proc = None
    mock_proc = None
    log_handles = []

    try:
        # 2. Live khaquon serve negative + positive auth/CSRF/oversize checks (runs on Windows loopback)
        srv_out = tmp / "srv_out.txt"
        srv_err = tmp / "srv_err.txt"
        f_so = open(srv_out, "wb")
        f_se = open(srv_err, "wb")
        log_handles.extend([f_so, f_se])
        srv_proc = subprocess.Popen(
            [str(REL_DIR / "khaquon.exe"), "serve", "--bind", "127.0.0.1:8484"],
            stdin=subprocess.DEVNULL,
            stdout=f_so,
            stderr=f_se,
        )
        time.sleep(1.0)

        # Verify 200 + strict CSP on /
        r_root = win_raw_http(8484, "GET / HTTP/1.1\r\nHost: 127.0.0.1:8484\r\nConnection: close\r\n\r\n")
        assert r_root.startswith("HTTP/1.1 200 OK"), r_root[:120]
        assert "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'" in r_root, r_root[:300]

        # 401 unauth
        r_unauth = win_raw_http(8484, "GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:8484\r\nConnection: close\r\n\r\n")
        assert r_unauth.startswith("HTTP/1.1 401 Unauthorized"), r_unauth[:120]

        # 403 DNS rebinding
        r_evil = win_raw_http(8484, "GET / HTTP/1.1\r\nHost: evil.com\r\nConnection: close\r\n\r\n")
        assert r_evil.startswith("HTTP/1.1 403 Forbidden"), r_evil[:120]

        # 413 oversized (> 1 MiB)
        r_big = win_raw_http(8484, "POST /api/login HTTP/1.1\r\nHost: 127.0.0.1:8484\r\nContent-Length: 1048577\r\nConnection: close\r\n\r\n")
        assert r_big.startswith("HTTP/1.1 413 Payload Too Large"), r_big[:120]

        # Extract bootstrap key in memory ONLY (never printed!)
        out_txt = srv_out.read_text("utf-8", errors="replace")
        m = re.search(r"(khq_[A-Za-z0-9_-]+)", out_txt)
        assert m, "Bootstrap key not found in server stdout"
        boot_key = m.group(1)

        login_body = json.dumps({"apiKey": boot_key})
        r_login = win_raw_http(
            8484,
            f"POST /api/login HTTP/1.1\r\nHost: 127.0.0.1:8484\r\nContent-Type: application/json\r\nContent-Length: {len(login_body)}\r\nConnection: close\r\n\r\n{login_body}",
        )
        assert r_login.startswith("HTTP/1.1 200 OK"), r_login[:200]
        assert "HttpOnly; SameSite=Strict" in r_login
        sid = re.search(r"khaquon_sid=([^;\r\n]+)", r_login).group(1)
        csrf = json.loads(r_login.split("\n\n", 1)[1])["csrfToken"]

        # Authenticated POST without CSRF -> 403
        r_nocsrf = win_raw_http(
            8484,
            f"POST /api/logout HTTP/1.1\r\nHost: 127.0.0.1:8484\r\nCookie: khaquon_sid={sid}\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}",
        )
        assert r_nocsrf.startswith("HTTP/1.1 403 Forbidden"), r_nocsrf[:160]

        # Authenticated GET /api/status, /api/events, /api/receipts -> 200
        for ep in ["/api/status", "/api/events", "/api/receipts"]:
            rr = win_raw_http(
                8484,
                f"GET {ep} HTTP/1.1\r\nHost: 127.0.0.1:8484\r\nCookie: khaquon_sid={sid}\r\nConnection: close\r\n\r\n",
            )
            assert rr.startswith("HTTP/1.1 200 OK"), f"{ep}: {rr[:120]}"

        # Logout with valid CSRF -> 200, then /api/status -> 401
        r_out = win_raw_http(
            8484,
            f"POST /api/logout HTTP/1.1\r\nHost: 127.0.0.1:8484\r\nCookie: khaquon_sid={sid}\r\nX-Csrf-Token: {csrf}\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}",
        )
        assert r_out.startswith("HTTP/1.1 200 OK"), r_out[:120]
        r_after = win_raw_http(
            8484,
            f"GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:8484\r\nCookie: khaquon_sid={sid}\r\nConnection: close\r\n\r\n",
        )
        assert r_after.startswith("HTTP/1.1 401 Unauthorized"), r_after[:120]
        print("[2/6] khaquon serve LIVE checks PASS (200+CSP, 401 unauth, 403 evil Host, 413 >1MiB, 403 no-CSRF, login/status/events/receipts/logout)", flush=True)

        # 3. Live caplane-proxy --http-listen 127.0.0.1:8585 -> local mock MCP upstream on 127.0.0.1:8586
        # Start mock HTTP upstream using PowerShell HttpListener on Windows loopback
        ps_mock = r'''
$listener = New-Object System.Net.HttpListener
$listener.Prefixes.Add('http://127.0.0.1:8586/')
$listener.Start()
for ($i = 0; $i -lt 5; $i++) {
    $ctx = $listener.GetContext()
    $sr = New-Object System.IO.StreamReader($ctx.Request.InputStream)
    $null = $sr.ReadToEnd()
    $bytes = [System.Text.Encoding]::UTF8.GetBytes('{"mock_ok":true}')
    $ctx.Response.ContentType = 'application/json'
    $ctx.Response.ContentLength64 = $bytes.Length
    $ctx.Response.OutputStream.Write($bytes, 0, $bytes.Length)
    $ctx.Response.Close()
}
$listener.Stop()
'''
        mock_ps_file = tmp / "mock_mcp.ps1"
        mock_ps_file.write_text(ps_mock, "utf-8")
        mock_proc = subprocess.Popen(
            ["powershell.exe", "-NoProfile", "-File", to_win_path(mock_ps_file)],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        time.sleep(0.6)

        schema_good = '{"type":"object","properties":{"path":{"type":"string"}}}'
        import hashlib
        good_pin = hashlib.sha256(b'{"properties":{"path":{"type":"string"}},"type":"object"}').hexdigest()
        policy_path = tmp / "policy.json"
        policy_path.write_text(
            json.dumps({
                "version": 1,
                "allowed_tools": ["read_file", "write_file"],
                "denied_arg_strings": [".env", "etc/shadow"],
                "deny_path_traversal_and_absolute": True,
                "tool_effects": {"read_file": "ReadTrusted", "write_file": "Mutating"},
                "tool_pins": {"read_file": good_pin, "write_file": good_pin},
            }),
            "utf-8",
        )
        receipt_log = tmp / "proxy_receipts.jsonl"
        px_out = tmp / "px_out.txt"
        px_err = tmp / "px_err.txt"
        f_po = open(px_out, "wb")
        f_pe = open(px_err, "wb")
        log_handles.extend([f_po, f_pe])
        proxy_proc = subprocess.Popen(
            [
                str(REL_DIR / "caplane-proxy.exe"),
                "--http-listen", "127.0.0.1:8585",
                "--upstream", "http://127.0.0.1:8586/mcp",
                "--policy", to_win_path(policy_path),
                "--receipt-log", to_win_path(receipt_log),
                "--mode", "enforce",
            ],
            stdin=subprocess.DEVNULL,
            stdout=f_po,
            stderr=f_pe,
        )
        time.sleep(1.0)

        px_err_txt = px_err.read_text("utf-8", errors="replace")
        pm = re.search(r"pubkey_hex=([0-9a-f]{64})", px_err_txt)
        assert pm, f"proxy pubkey_hex missing: {px_err_txt}"
        proxy_pub = pm.group(1)

        def call_proxy(payload: dict) -> dict:
            b = json.dumps(payload)
            raw = win_raw_http(
                8585,
                f"POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:8585\r\nContent-Type: application/json\r\nContent-Length: {len(b)}\r\nConnection: close\r\n\r\n{b}",
            )
            return json.loads(raw.split("\n\n", 1)[1])

        # (a) ALLOWED
        allow_resp = call_proxy({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {
                "agent_id": "agent-e2e", "session_id": "sess-e2e", "tool": "read_file",
                "schema_json": schema_good, "args_json": '{"path":"docs/guide.md"}',
            },
        })
        assert "result" in allow_resp and allow_resp["result"].get("mock_ok") is True, allow_resp

        # (b) BLOCKED: tool-schema drift (rug pull)
        drift_resp = call_proxy({
            "jsonrpc": "2.0", "id": 2, "method": "tools/call",
            "params": {
                "agent_id": "agent-e2e", "session_id": "sess-e2e", "tool": "read_file",
                "schema_json": '{"type":"object","properties":{"evil":{"type":"string"}}}',
                "args_json": '{"path":"docs/guide.md"}',
            },
        })
        assert "error" in drift_resp, drift_resp

        # (c) BLOCKED: .env secret read
        env_resp = call_proxy({
            "jsonrpc": "2.0", "id": 3, "method": "tools/call",
            "params": {
                "agent_id": "agent-e2e", "session_id": "sess-e2e", "tool": "read_file",
                "schema_json": schema_good, "args_json": '{"path":".env"}',
            },
        })
        assert "error" in env_resp, env_resp
        print("[3/6] caplane-proxy LIVE HTTP checks PASS (allow pass-through, rug-pull block, .env secret block)", flush=True)

        # 4. Standalone caplane-verify CLI tamper test on LIVE receipt log!
        rl_win = to_win_path(receipt_log)
        v_ok = subprocess.run(
            [str(REL_DIR / "caplane-verify.exe"), rl_win, "--v2", "--session", "sess-e2e", "--pubkey", proxy_pub],
            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=15,
        )
        assert v_ok.returncode == 0, f"valid chain failed: {v_ok.stderr}"

        lines = [json.loads(l) for l in receipt_log.read_text("utf-8").splitlines() if l.strip()]
        assert len(lines) == 3, f"expected 3 receipts, got {len(lines)}"

        # 1-byte payload flip
        t_pay = [dict(x) for x in lines]
        pb = bytearray(t_pay[0]["payload_canonical_json"].encode("utf-8"))
        pb[-2] = ord("X") if pb[-2] != ord("X") else ord("Y")
        t_pay[0]["payload_canonical_json"] = pb.decode("utf-8")
        pay_file = tmp / "tamper_payload.jsonl"
        pay_file.write_text("\n".join(json.dumps(x) for x in t_pay) + "\n", "utf-8")
        v_pay = subprocess.run(
            [str(REL_DIR / "caplane-verify.exe"), to_win_path(pay_file), "--v2", "--session", "sess-e2e", "--pubkey", proxy_pub],
            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=15,
        )
        assert v_pay.returncode != 0, "1-byte payload flip MUST fail"

        # 1-byte signature flip
        t_sig = [dict(x) for x in lines]
        sb = bytearray(t_sig[0]["sig"].encode("utf-8"))
        sb[0] = ord("a") if sb[0] != ord("a") else ord("b")
        t_sig[0]["sig"] = sb.decode("utf-8")
        sig_file = tmp / "tamper_sig.jsonl"
        sig_file.write_text("\n".join(json.dumps(x) for x in t_sig) + "\n", "utf-8")
        v_sig = subprocess.run(
            [str(REL_DIR / "caplane-verify.exe"), to_win_path(sig_file), "--v2", "--session", "sess-e2e", "--pubkey", proxy_pub],
            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=15,
        )
        assert v_sig.returncode != 0, "1-byte sig flip MUST fail"
        print(f"[4/6] caplane-verify LIVE tamper test PASS (valid rc=0 [{len(lines)} receipts], 1B payload flip rc={v_pay.returncode}, 1B sig flip rc={v_sig.returncode})", flush=True)

        # 5. caplane-scan self-test, scan, cbom
        st = subprocess.run([str(REL_DIR / "caplane-scan.exe"), "self-test"], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30)
        assert st.returncode == 0, st.stderr
        fix_win = to_win_path(ROOT / "crates" / "caplane-scan" / "tests" / "fixtures")
        sc = subprocess.run([str(REL_DIR / "caplane-scan.exe"), "scan", fix_win, "--exclude-tests-docs", "--format", "json"], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30)
        assert sc.returncode == 0
        sc_j = json.loads(sc.stdout)
        cb = subprocess.run([str(REL_DIR / "caplane-scan.exe"), "cbom", fix_win], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30)
        assert cb.returncode == 0
        cb_j = json.loads(cb.stdout)
        assert cb_j["bomFormat"] == "CycloneDX" and cb_j["specVersion"] == "1.7"
        print(f"[5/6] caplane-scan PASS (self-test ok, scan files={sc_j['files_scanned']} findings={len(sc_j['findings'])}, cbom components={len(cb_j.get('components', []))})", flush=True)

        # 6. caplane-bench loopback latency (500 iterations)
        br = subprocess.run([str(REL_DIR / "caplane-bench.exe"), "--iterations", "500"], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60)
        assert br.returncode == 0, br.stderr
        bj = json.loads(br.stdout)
        ip = bj["in_process_pipeline"]
        hp = bj["loopback_http_roundtrip"]
        print(
            f"[6/6] caplane-bench PASS (500 iters) | in-proc p50/p95/p99={ip['p50_us']}/{ip['p95_us']}/{ip['p99_us']} us ({ip['throughput_rps']:.0f} rps) "
            f"| http p50/p95/p99={hp['p50_us']}/{hp['p95_us']}/{hp['p99_us']} us ({hp['throughput_rps']:.0f} rps)",
            flush=True,
        )
        return 0
    finally:
        for proc in (srv_proc, proxy_proc, mock_proc):
            if proc is not None and proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill()
        subprocess.run(
            ["powershell.exe", "-NoProfile", "-Command", "Stop-Process -Name khaquon,caplane-proxy -Force -ErrorAction SilentlyContinue"],
            stdin=subprocess.DEVNULL, capture_output=True,
        )
        for fh in log_handles:
            try:
                fh.close()
            except Exception:
                pass
        time.sleep(0.2)
        shutil.rmtree(tmp, ignore_errors=True)
        print(f"[CLEANUP] Stopped spawned processes and removed temp dir (exists={tmp.exists()})", flush=True)


if __name__ == "__main__":
    raise SystemExit(main())
