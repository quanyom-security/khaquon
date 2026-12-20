/// Embedded zero-CDN local-first control-plane HTML (no inline JS, no innerHTML, no localStorage secrets).
pub const INDEX_HTML: &str = r#"<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Khaquon Local Control Plane</title>
  <link rel="stylesheet" href="/static/app.css">
</head>
<body>
  <header>
    <h1>Khaquon Control Plane</h1>
    <p id="mode-banner">Mode: loading...</p>
  </header>
  <main>
    <section>
      <h2>Fleet Inventory</h2>
      <div id="fleet-list"></div>
    </section>
    <section>
      <h2>Pending Approvals</h2>
      <div id="approval-list"></div>
    </section>
    <section>
      <h2>Webhook Rules</h2>
      <div id="webhook-list"></div>
    </section>
  </main>
  <script src="/static/app.js"></script>
</body>
</html>
"#;

pub const APP_CSS: &str = r#"body { font-family: system-ui, sans-serif; margin: 2rem; background: #0f172a; color: #e2e8f0; }
header { border-bottom: 1px solid #334155; padding-bottom: 1rem; margin-bottom: 1.5rem; }
section { background: #1e293b; border-radius: 8px; padding: 1rem; margin-bottom: 1rem; }
pre { white-space: pre-wrap; word-break: break-word; }
"#;

/// Safe DOM rendering using `createElement` + `textContent` ONLY (zero `innerHTML`, zero `localStorage`).
pub const APP_JS: &str = r#"async function loadStatus() {
  const banner = document.getElementById("mode-banner");
  const resp = await fetch("/api/status", { credentials: "same-origin" });
  if (!resp.ok) {
    banner.textContent = "Sign in required (HttpOnly cookie session).";
    return;
  }
  const data = await resp.json();
  banner.textContent = "Mode: " + String(data.mode) + " | Kill switch: " + String(data.globalKillSwitch);
  const fleetEl = document.getElementById("fleet-list");
  fleetEl.textContent = "";
  const pre = document.createElement("pre");
  pre.textContent = JSON.stringify(data.fleet, null, 2);
  fleetEl.appendChild(pre);
  const apprEl = document.getElementById("approval-list");
  apprEl.textContent = "";
  const apre = document.createElement("pre");
  apre.textContent = JSON.stringify(data.pendingApprovals, null, 2);
  apprEl.appendChild(apre);
  const whEl = document.getElementById("webhook-list");
  whEl.textContent = "";
  const wpre = document.createElement("pre");
  wpre.textContent = JSON.stringify(data.webhookRules, null, 2);
  whEl.appendChild(wpre);
}
window.addEventListener("DOMContentLoaded", loadStatus);
"#;
