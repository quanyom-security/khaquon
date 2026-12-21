/// Embedded zero-CDN local-first control-plane HTML (no inline JS/CSS, no unsafe DOM sinks, no localStorage secrets).
pub const INDEX_HTML: &str = r##"<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="theme-color" content="#070a0f">
  <title>Khaquon Local Control Plane</title>
  <link rel="manifest" href="/manifest.webmanifest">
  <link rel="stylesheet" href="/static/app.css">
</head>
<body>
  <header class="topbar">
    <div class="brand">
      <span class="mark" aria-hidden="true"></span>
      <div>
        <h1>Khaquon Local Control Plane</h1>
        <p id="mode-banner" class="muted">Sign in required (HttpOnly cookie session).</p>
      </div>
    </div>
    <div class="topbar-actions">
      <span id="chip-mode" class="chip chip-idle">mode: -</span>
      <span id="chip-kill" class="chip chip-idle">kill switch: -</span>
      <button id="btn-refresh" type="button" class="btn btn-ghost hidden">Refresh</button>
      <button id="btn-logout" type="button" class="btn btn-ghost hidden">Sign Out</button>
    </div>
  </header>
  <main>
    <section id="login-section" class="card auth-card">
      <h2>Operator Sign In</h2>
      <p class="muted">Loopback-only control plane. Sessions use HttpOnly; SameSite=Strict cookies and CSRF tokens. API keys are shown once and stored as SHA-256 hashes only.</p>
      <form id="login-form" class="login-form">
        <label for="api-key-input">Bootstrap / Scoped API Key (<code>khq_</code>):</label>
        <div class="input-row">
          <input id="api-key-input" type="password" autocomplete="off" spellcheck="false" placeholder="khq_...">
          <button type="submit" class="btn btn-primary">Sign In</button>
        </div>
      </form>
      <p id="login-msg" class="error" role="status"></p>
    </section>
    <section id="console-section" class="hidden">
      <div class="grid">
        <article class="card">
          <h2>Fleet Inventory</h2>
          <div id="fleet-list" class="list-host"></div>
        </article>
        <article class="card">
          <h2>Pending Approvals</h2>
          <div id="approval-list" class="list-host"></div>
        </article>
      </div>
      <div class="grid">
        <article class="card">
          <h2>Live Events</h2>
          <div id="events-list" class="list-host"></div>
        </article>
        <article class="card">
          <h2>Recent Receipts</h2>
          <div id="receipts-list" class="list-host"></div>
        </article>
      </div>
      <article class="card">
        <h2>CBOM Snapshot</h2>
        <div id="cbom-view" class="list-host"></div>
      </article>
    </section>
  </main>
  <footer class="footer muted">
    <span>Local-first. Zero CDN. Strict CSP. No client-side secret storage.</span>
  </footer>
  <script src="/static/app.js"></script>
</body>
</html>
"##;

pub const MANIFEST_JSON: &str = r##"{
  "name": "Khaquon Local Control Plane",
  "short_name": "Khaquon",
  "start_url": "/",
  "display": "standalone",
  "background_color": "#070a0f",
  "theme_color": "#070a0f"
}
"##;

pub const APP_CSS: &str = r##":root {
  --bg: #070a0f;
  --bg-elev: #0c1118;
  --surface: #101722;
  --surface-2: #141e2c;
  --border: #1e2a3a;
  --border-strong: #2b3c52;
  --text: #e8eef5;
  --muted: #93a4b8;
  --subtle: #6b7d94;
  --cyan: #22d3ee;
  --cyan-soft: rgba(34, 211, 238, 0.12);
  --cyan-border: rgba(34, 211, 238, 0.35);
  --emerald: #10b981;
  --emerald-soft: rgba(16, 185, 129, 0.12);
  --emerald-border: rgba(16, 185, 129, 0.38);
  --amber: #f59e0b;
  --amber-soft: rgba(245, 158, 11, 0.12);
  --amber-border: rgba(245, 158, 11, 0.38);
  --rose: #fb7185;
  --rose-soft: rgba(251, 113, 133, 0.12);
  --rose-border: rgba(251, 113, 133, 0.38);
}
*, *::before, *::after { box-sizing: border-box; }
html { background: var(--bg); }
body {
  margin: 0;
  min-height: 100vh;
  font-family: ui-sans-serif, system-ui, -apple-system, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
  background:
    radial-gradient(ellipse 900px 420px at 12% -8%, rgba(34, 211, 238, 0.12), transparent 62%),
    radial-gradient(ellipse 760px 380px at 90% 0%, rgba(16, 185, 129, 0.08), transparent 60%),
    linear-gradient(180deg, #070a0f 0%, #090d14 50%, #070a0f 100%);
  color: var(--text);
  line-height: 1.55;
  -webkit-font-smoothing: antialiased;
}
code, pre, .mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }
.topbar {
  display: flex;
  justify-content: space-between;
  align-items: center;
  flex-wrap: wrap;
  gap: 1rem;
  padding: 1rem 1.5rem;
  border-bottom: 1px solid var(--border);
  background: rgba(12, 17, 24, 0.86);
}
.brand { display: flex; align-items: center; gap: 0.85rem; }
.mark {
  width: 34px;
  height: 34px;
  border-radius: 9px;
  background: linear-gradient(135deg, var(--cyan), var(--emerald));
  box-shadow: 0 0 22px rgba(34, 211, 238, 0.35);
  flex: 0 0 auto;
}
h1 { margin: 0; font-size: 1.12rem; letter-spacing: -0.01em; }
h2 { margin: 0 0 0.65rem; font-size: 0.96rem; letter-spacing: 0.01em; }
.muted { color: var(--muted); margin: 0.2rem 0 0; font-size: 0.82rem; }
.topbar-actions { display: flex; align-items: center; flex-wrap: wrap; gap: 0.5rem; }
.chip {
  display: inline-flex;
  align-items: center;
  gap: 0.35rem;
  padding: 0.22rem 0.6rem;
  border-radius: 999px;
  border: 1px solid var(--border-strong);
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 0.72rem;
  color: var(--muted);
  background: var(--bg-elev);
}
.chip-ok { color: #34d399; background: var(--emerald-soft); border-color: var(--emerald-border); }
.chip-warn { color: #fbbf24; background: var(--amber-soft); border-color: var(--amber-border); }
.chip-danger { color: #fb7185; background: var(--rose-soft); border-color: var(--rose-border); }
.chip-idle { color: var(--muted); }
main { max-width: 1180px; margin: 0 auto; padding: 1.5rem; }
.card {
  background: linear-gradient(180deg, rgba(16, 23, 34, 0.96), rgba(12, 17, 24, 0.96));
  border: 1px solid var(--border);
  border-radius: 12px;
  padding: 1.1rem 1.25rem;
  margin-bottom: 1.1rem;
  box-shadow: 0 10px 30px rgba(0, 0, 0, 0.28);
}
.auth-card { max-width: 640px; margin: 2rem auto; }
.login-form { margin-top: 1rem; }
.login-form label { display: block; font-size: 0.84rem; color: var(--muted); margin-bottom: 0.45rem; }
.input-row { display: flex; gap: 0.6rem; flex-wrap: wrap; }
input, button { font: inherit; }
input {
  flex: 1 1 260px;
  padding: 0.55rem 0.75rem;
  border-radius: 8px;
  border: 1px solid var(--border-strong);
  background: #06090e;
  color: var(--text);
}
input:focus { outline: 2px solid var(--cyan-border); outline-offset: 1px; }
.btn {
  padding: 0.5rem 0.9rem;
  border-radius: 8px;
  border: 1px solid var(--border-strong);
  background: var(--surface-2);
  color: var(--text);
  cursor: pointer;
  font-size: 0.84rem;
}
.btn:hover { border-color: var(--cyan-border); }
.btn-primary { background: var(--cyan-soft); border-color: var(--cyan-border); color: #a5f3fc; }
.btn-approve { background: var(--emerald-soft); border-color: var(--emerald-border); color: #6ee7b7; }
.btn-deny { background: var(--rose-soft); border-color: var(--rose-border); color: #fda4af; }
.btn-ghost { background: transparent; }
.grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(320px, 1fr)); gap: 1.1rem; }
.hidden { display: none; }
.error { color: var(--rose); font-size: 0.84rem; min-height: 1.2em; margin: 0.6rem 0 0; }
.list-host { display: grid; gap: 0.6rem; }
.row-card {
  border: 1px solid var(--border-strong);
  border-radius: 9px;
  padding: 0.7rem 0.8rem;
  background: var(--bg-elev);
}
.row-title { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.78rem; overflow-wrap: anywhere; }
.row-meta { color: var(--muted); font-size: 0.78rem; margin-top: 0.2rem; overflow-wrap: anywhere; }
.row-actions { display: flex; gap: 0.5rem; margin-top: 0.55rem; flex-wrap: wrap; }
.kv-table { width: 100%; border-collapse: collapse; font-size: 0.78rem; }
.kv-table th, .kv-table td { text-align: left; padding: 0.4rem 0.5rem; border-bottom: 1px solid var(--border); vertical-align: top; }
.kv-table th { color: var(--subtle); font-weight: 600; text-transform: uppercase; letter-spacing: 0.04em; font-size: 0.68rem; }
.kv-table td { color: var(--text); overflow-wrap: anywhere; }
pre {
  white-space: pre-wrap;
  word-break: break-word;
  background: #06090e;
  border: 1px solid var(--border);
  padding: 0.7rem;
  border-radius: 8px;
  font-size: 0.76rem;
  margin: 0;
  max-height: 360px;
  overflow: auto;
}
.empty { color: var(--subtle); font-size: 0.82rem; margin: 0; }
.footer { max-width: 1180px; margin: 0 auto; padding: 0 1.5rem 1.5rem; font-size: 0.76rem; color: var(--subtle); }
@media (max-width: 720px) {
  .topbar { padding: 0.9rem 1rem; }
  main { padding: 1rem; }
  .grid { grid-template-columns: 1fr; }
}
"##;

/// Safe DOM rendering using createElement + textContent ONLY (no unsafe DOM sinks, no localStorage).
pub const APP_JS: &str = r##"(function () {
  "use strict";
  let csrfToken = "";

  function el(tag, text, cls) {
    const node = document.createElement(tag);
    if (typeof text === "string") node.textContent = text;
    if (cls) node.className = cls;
    return node;
  }

  function clear(host) {
    if (!host) return;
    while (host.firstChild) host.removeChild(host.firstChild);
  }

  function empty(host, message) {
    clear(host);
    host.appendChild(el("p", message, "empty"));
  }

  function renderPre(containerId, val) {
    const host = document.getElementById(containerId);
    if (!host) return;
    clear(host);
    host.appendChild(el("pre", JSON.stringify(val, null, 2)));
  }

  function renderTable(host, rows, columns) {
    if (!Array.isArray(rows) || rows.length === 0) {
      host.appendChild(el("p", "No records.", "empty"));
      return;
    }
    const table = el("table", null, "kv-table");
    const thead = document.createElement("thead");
    const headRow = document.createElement("tr");
    for (const col of columns) headRow.appendChild(el("th", col));
    thead.appendChild(headRow);
    table.appendChild(thead);
    const tbody = document.createElement("tbody");
    for (const row of rows) {
      const tr = document.createElement("tr");
      for (const col of columns) {
        const raw = row && typeof row === "object" ? row[col] : "";
        const text = typeof raw === "string" ? raw : JSON.stringify(raw);
        tr.appendChild(el("td", text === undefined ? "" : text));
      }
      tbody.appendChild(tr);
    }
    table.appendChild(tbody);
    host.appendChild(table);
  }

  function renderFleet(items) {
    const host = document.getElementById("fleet-list");
    if (!host) return;
    clear(host);
    if (!Array.isArray(items) || items.length === 0) {
      host.appendChild(el("p", "No fleet servers registered.", "empty"));
      return;
    }
    for (const item of items) {
      const card = el("div", null, "row-card");
      card.appendChild(el("div", String(item.server_id || "server"), "row-title"));
      const owner = String(item.owner || "unassigned");
      const mode = String(item.mode || "unknown");
      const calls = String(item.calls_total === undefined ? 0 : item.calls_total);
      const errors = String(item.errors_total === undefined ? 0 : item.errors_total);
      const flag = item.killed ? "KILLED" : item.drift_alert ? "DRIFT" : "OK";
      card.appendChild(el("div", "owner: " + owner + " | mode: " + mode + " | status: " + flag, "row-meta"));
      card.appendChild(el("div", "calls: " + calls + " | errors: " + errors, "row-meta"));
      host.appendChild(card);
    }
  }

  async function decideApproval(id, action) {
    const path = "/api/approvals/" + encodeURIComponent(id) + "/" + action;
    const resp = await fetch(path, {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json", "X-Csrf-Token": csrfToken },
      body: "{}"
    });
    if (resp.ok) {
      await loadAll();
    }
  }

  function renderApprovals(items) {
    const host = document.getElementById("approval-list");
    if (!host) return;
    clear(host);
    if (!Array.isArray(items) || items.length === 0) {
      host.appendChild(el("p", "No pending step-up approvals.", "empty"));
      return;
    }
    for (const item of items) {
      const card = el("div", null, "row-card");
      card.appendChild(el("div", String(item.approval_id || "approval"), "row-title"));
      card.appendChild(el("div", String(item.tool || "tool") + " | " + String(item.reason || "reason"), "row-meta"));
      const actions = el("div", null, "row-actions");
      const approveBtn = el("button", "Approve", "btn btn-approve");
      approveBtn.type = "button";
      approveBtn.addEventListener("click", () => decideApproval(item.approval_id, "approve"));
      const denyBtn = el("button", "Deny", "btn btn-deny");
      denyBtn.type = "button";
      denyBtn.addEventListener("click", () => decideApproval(item.approval_id, "deny"));
      actions.appendChild(approveBtn);
      actions.appendChild(denyBtn);
      card.appendChild(actions);
      host.appendChild(card);
    }
  }

  function renderEvents(payload) {
    const host = document.getElementById("events-list");
    if (!host) return;
    clear(host);
    const events = payload && Array.isArray(payload.events) ? payload.events : [];
    if (events.length === 0) {
      host.appendChild(el("p", "No events recorded.", "empty"));
      return;
    }
    renderTable(host, events.slice().reverse().slice(0, 50), ["timestampUnixMs", "kind", "tool", "decision"]);
  }

  function renderReceipts(payload) {
    const host = document.getElementById("receipts-list");
    if (!host) return;
    clear(host);
    const receipts = payload && Array.isArray(payload.receipts) ? payload.receipts : [];
    if (receipts.length === 0) {
      host.appendChild(el("p", "No receipts recorded.", "empty"));
      return;
    }
    renderTable(host, receipts.slice().reverse().slice(0, 50), ["timestampUnixMs", "approvalId", "decision", "role"]);
  }

  function setChip(id, text, cls) {
    const chip = document.getElementById(id);
    if (!chip) return;
    chip.textContent = text;
    chip.className = "chip " + cls;
  }

  async function loadAll() {
    const banner = document.getElementById("mode-banner");
    const loginSec = document.getElementById("login-section");
    const consoleSec = document.getElementById("console-section");
    const logoutBtn = document.getElementById("btn-logout");
    const refreshBtn = document.getElementById("btn-refresh");

    const resp = await fetch("/api/status", { credentials: "same-origin" });
    if (!resp.ok) {
      banner.textContent = "Sign in required (HttpOnly cookie session).";
      loginSec.classList.remove("hidden");
      consoleSec.classList.add("hidden");
      logoutBtn.classList.add("hidden");
      refreshBtn.classList.add("hidden");
      setChip("chip-mode", "mode: -", "chip-idle");
      setChip("chip-kill", "kill switch: -", "chip-idle");
      return;
    }
    const data = await resp.json();
    banner.textContent = "Signed in. Mode and kill-switch state are read from /api/status.";
    setChip("chip-mode", "mode: " + String(data.mode), String(data.mode) === "enforce" ? "chip-ok" : "chip-warn");
    setChip(
      "chip-kill",
      "kill switch: " + String(Boolean(data.globalKillSwitch)),
      data.globalKillSwitch ? "chip-danger" : "chip-ok"
    );
    loginSec.classList.add("hidden");
    consoleSec.classList.remove("hidden");
    logoutBtn.classList.remove("hidden");
    refreshBtn.classList.remove("hidden");

    renderFleet(data.fleet);
    renderApprovals(data.pendingApprovals);

    const [evR, rcR, cbR] = await Promise.all([
      fetch("/api/events", { credentials: "same-origin" }),
      fetch("/api/receipts", { credentials: "same-origin" }),
      fetch("/api/cbom", { credentials: "same-origin" })
    ]);
    if (evR.ok) renderEvents(await evR.json());
    if (rcR.ok) renderReceipts(await rcR.json());
    if (cbR.ok) {
      renderPre("cbom-view", await cbR.json());
    } else {
      empty(document.getElementById("cbom-view"), "CBOM endpoint unavailable for this role or not configured.");
    }
  }

  document.addEventListener("DOMContentLoaded", () => {
    const form = document.getElementById("login-form");
    const msg = document.getElementById("login-msg");
    if (form) {
      form.addEventListener("submit", async (e) => {
        e.preventDefault();
        const keyInput = document.getElementById("api-key-input");
        const resp = await fetch("/api/login", {
          method: "POST",
          credentials: "same-origin",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ apiKey: keyInput.value })
        });
        keyInput.value = "";
        if (!resp.ok) {
          msg.textContent = "Sign-in failed (HTTP " + String(resp.status) + ").";
          return;
        }
        const data = await resp.json();
        csrfToken = String(data.csrfToken || "");
        msg.textContent = "";
        await loadAll();
      });
    }
    const logoutBtn = document.getElementById("btn-logout");
    if (logoutBtn) {
      logoutBtn.addEventListener("click", async () => {
        await fetch("/api/logout", {
          method: "POST",
          credentials: "same-origin",
          headers: { "X-Csrf-Token": csrfToken }
        });
        csrfToken = "";
        await loadAll();
      });
    }
    const refreshBtn = document.getElementById("btn-refresh");
    if (refreshBtn) {
      refreshBtn.addEventListener("click", () => loadAll());
    }
    loadAll();
  });
})();
"##;
