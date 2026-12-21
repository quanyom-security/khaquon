/// Embedded zero-CDN local-first control-plane HTML (no inline JS/CSS, no innerHTML, no localStorage secrets).
pub const INDEX_HTML: &str = r#"<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Khaquon Local Control Plane</title>
  <link rel="stylesheet" href="/static/app.css">
</head>
<body>
  <header>
    <div>
      <h1>Khaquon Local Control Plane</h1>
      <p id="mode-banner">Sign in required (HttpOnly cookie session).</p>
    </div>
    <button id="btn-logout" type="button" class="hidden">Sign Out</button>
  </header>
  <main>
    <section id="login-section">
      <h2>Operator Sign In</h2>
      <form id="login-form">
        <label for="api-key-input">Bootstrap / Scoped API Key (<code>khq_</code>):</label>
        <input id="api-key-input" type="password" autocomplete="off" placeholder="khq_...">
        <button type="submit">Sign In</button>
      </form>
      <p id="login-msg"></p>
    </section>
    <section id="console-section" class="hidden">
      <div class="grid">
        <article>
          <h2>Fleet Inventory</h2>
          <div id="fleet-list"></div>
        </article>
        <article>
          <h2>Pending Approvals</h2>
          <div id="approval-list"></div>
        </article>
      </div>
      <article>
        <h2>Live Events</h2>
        <div id="events-list"></div>
      </article>
      <article>
        <h2>Recent Receipts</h2>
        <div id="receipts-list"></div>
      </article>
      <article>
        <h2>CBOM Snapshot</h2>
        <div id="cbom-view"></div>
      </article>
    </section>
  </main>
  <script src="/static/app.js"></script>
</body>
</html>
"#;

pub const APP_CSS: &str = r#"body { font-family: system-ui, sans-serif; margin: 2rem; background: #070a0f; color: #e8eef5; }
header { display: flex; justify-content: space-between; align-items: center; border-bottom: 1px solid #1e2a3a; padding-bottom: 1rem; margin-bottom: 1.5rem; gap: 1rem; }
section, article { background: #101722; border: 1px solid #1e2a3a; border-radius: 10px; padding: 1rem 1.25rem; margin-bottom: 1rem; }
.grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(280px, 1fr)); gap: 1rem; }
.hidden { display: none; }
pre { white-space: pre-wrap; word-break: break-word; background: #06090e; padding: 0.75rem; border-radius: 6px; font-size: 0.82rem; }
input, button { padding: 0.45rem 0.8rem; border-radius: 6px; border: 1px solid #2b3c52; background: #0c1118; color: #e8eef5; }
button { cursor: pointer; margin-right: 0.4rem; }
.appr-row { border: 1px solid #2b3c52; border-radius: 8px; padding: 0.75rem; margin-bottom: 0.6rem; background: #0c1118; }
"#;

/// Safe DOM rendering using createElement + textContent ONLY (no unsafe DOM sinks, no localStorage).
pub const APP_JS: &str = r#"(function () {
  "use strict";
  let csrfToken = "";

  function el(tag, text, cls) {
    const node = document.createElement(tag);
    if (typeof text === "string") node.textContent = text;
    if (cls) node.className = cls;
    return node;
  }

  function renderJsonBlock(containerId, val) {
    const host = document.getElementById(containerId);
    if (!host) return;
    host.textContent = "";
    host.appendChild(el("pre", JSON.stringify(val, null, 2)));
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
    host.textContent = "";
    if (!Array.isArray(items) || items.length === 0) {
      host.appendChild(el("p", "No pending step-up approvals."));
      return;
    }
    for (const item of items) {
      const card = el("div", null, "appr-row");
      card.appendChild(el("div", item.approval_id + " · " + item.tool + " (" + item.reason + ")"));
      const approveBtn = el("button", "Approve");
      approveBtn.type = "button";
      approveBtn.addEventListener("click", () => decideApproval(item.approval_id, "approve"));
      const denyBtn = el("button", "Deny");
      denyBtn.type = "button";
      denyBtn.addEventListener("click", () => decideApproval(item.approval_id, "deny"));
      card.appendChild(approveBtn);
      card.appendChild(denyBtn);
      host.appendChild(card);
    }
  }

  async function loadAll() {
    const banner = document.getElementById("mode-banner");
    const loginSec = document.getElementById("login-section");
    const consoleSec = document.getElementById("console-section");
    const logoutBtn = document.getElementById("btn-logout");

    const resp = await fetch("/api/status", { credentials: "same-origin" });
    if (!resp.ok) {
      banner.textContent = "Sign in required (HttpOnly cookie session).";
      loginSec.classList.remove("hidden");
      consoleSec.classList.add("hidden");
      logoutBtn.classList.add("hidden");
      return;
    }
    const data = await resp.json();
    banner.textContent = "Mode: " + String(data.mode) + " | Kill switch: " + String(data.globalKillSwitch);
    loginSec.classList.add("hidden");
    consoleSec.classList.remove("hidden");
    logoutBtn.classList.remove("hidden");

    renderJsonBlock("fleet-list", data.fleet);
    renderApprovals(data.pendingApprovals);

    const [evR, rcR, cbR] = await Promise.all([
      fetch("/api/events", { credentials: "same-origin" }),
      fetch("/api/receipts", { credentials: "same-origin" }),
      fetch("/api/cbom", { credentials: "same-origin" })
    ]);
    if (evR.ok) renderJsonBlock("events-list", await evR.json());
    if (rcR.ok) renderJsonBlock("receipts-list", await rcR.json());
    if (cbR.ok) {
      renderJsonBlock("cbom-view", await cbR.json());
    } else {
      renderJsonBlock("cbom-view", { status: "disabled or unavailable (configure cbom_root)" });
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
    loadAll();
  });
})();
"#;
