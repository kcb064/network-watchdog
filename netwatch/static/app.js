/* Network Watchdog dashboard — vanilla JS, polls the JSON API. */
"use strict";

const SPARKS = {
  wan: { metric: "wan.ping.latency_ms", label: "ping latency (ms, 24h)" },
  unifi: { metric: "unifi.www.latency_ms", label: "gateway latency (ms, 24h)" },
  ha: { metric: "ha.api_latency_ms", label: "API latency (ms, 24h)" },
  adguard: { metric: "adguard.avg_processing_ms", label: "DNS processing (ms, 24h)" },
  docker: { metric: "docker.containers_running", label: "running containers (24h)" },
  truenas: { metric: "truenas.host.cpu_pct", label: "host CPU % (24h)" },
};

const CHIPS = {
  wan: [["wan.ping.latency_ms", "ping", "ms"]],
  unifi: [
    ["unifi.clients", "clients", ""],
    ["unifi.devices_upgradable", "updates", ""],
    ["unifi.www.xput_down_mbps", "down", "Mbps"],
  ],
  ha: [
    ["ha.entities_total", "entities", ""],
    ["ha.entities_unavailable", "unavailable", ""],
    ["ha.updates_available", "updates", ""],
  ],
  adguard: [
    ["adguard.queries_24h", "queries/24h", ""],
    ["adguard.blocked_pct", "blocked", "%"],
    ["adguard.avg_processing_ms", "avg", "ms"],
  ],
  docker: [
    ["docker.containers_running", "running", ""],
    ["docker.containers_total", "total", ""],
  ],
  truenas: [
    ["truenas.host.cpu_pct", "CPU", "%"],
    ["truenas.host.mem_pct", "RAM", "%"],
    ["truenas.pool.used_pct", "pool", "%"],
  ],
};

const $ = (id) => document.getElementById(id);
const esc = (s) => String(s ?? "").replace(/[&<>"']/g,
  (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

function ago(ts, now) {
  const s = Math.max(0, (now ?? Date.now() / 1000) - ts);
  if (s < 90) return `${Math.round(s)}s`;
  if (s < 5400) return `${Math.round(s / 60)}m`;
  if (s < 172800) return `${(s / 3600).toFixed(1)}h`;
  return `${(s / 86400).toFixed(1)}d`;
}
const fmtNum = (v) => Math.abs(v) >= 1000
  ? Math.round(v).toLocaleString()
  : (Math.abs(v) >= 10 || Number.isInteger(v) ? Math.round(v) : v.toFixed(1));

const RULE_OPTIONS = `
  <option value="mute:1">Mute 1 h</option>
  <option value="mute:24">Mute 24 h</option>
  <option value="mute:168">Mute 7 d</option>
  <option value="mute:0">Mute until I undo it</option>
  <option value="digest:0">Digest only (no push)</option>`;

function clock(ts) {
  const d = new Date(ts * 1000);
  const sameDay = d.toDateString() === new Date().toDateString();
  const time = d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
  return sameDay ? time : `${d.toLocaleDateString([], { weekday: "short" })} ${time}`;
}

function oneLine(text, max) {
  const flat = String(text ?? "").split(/\s*\n+\s*/).filter(Boolean).join(" · ");
  return flat.length > max ? `${flat.slice(0, max)}…` : flat;
}

function routeBadge(route) {
  if (route === "mute") return ' <span class="badge quiet">muted</span>';
  if (route === "digest") return ' <span class="badge quiet">digest only</span>';
  return "";
}

/* All dashboard actions go through here: POST, surface errors, re-render. */
async function act(url, options) {
  const r = await fetch(url, { method: "POST", ...options });
  const body = await r.json().catch(() => ({}));
  if (!r.ok) alert(body.message || body.detail || "failed");
  refresh(true);
  return body;
}

function addRule(pattern, mode, hours, note) {
  return act("/api/rules", {
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ pattern, mode, hours: Number(hours) || null, note: note || "" }),
  });
}

/* A <select> used as a menu: run the choice, then reset. */
function wireMenus(root) {
  root.querySelectorAll("select.rule-menu").forEach((sel) => {
    sel.addEventListener("change", () => {
      if (!sel.value) return;
      const [mode, hours] = sel.value.split(":");
      sel.blur();
      addRule(sel.dataset.pattern, mode, hours, sel.dataset.note);
    });
  });
}

function sparkline(series) {
  const all = series.flatMap((s) => s.points);
  if (all.length < 2) return "";
  const xs = all.map((p) => p[0]), ys = all.map((p) => p[1]);
  const x0 = Math.min(...xs), x1 = Math.max(...xs);
  const y0 = Math.min(...ys), y1 = Math.max(...ys);
  const W = 600, H = 42, PAD = 2;
  const sx = (x) => PAD + (x - x0) / (x1 - x0 || 1) * (W - 2 * PAD);
  const sy = (y) => H - PAD - (y - y0) / (y1 - y0 || 1) * (H - 2 * PAD - 10);
  const lines = series.slice(0, 4).map((s) => {
    const pts = s.points.map((p) => `${sx(p[0]).toFixed(1)},${sy(p[1]).toFixed(1)}`).join(" ");
    return `<polyline points="${pts}"/>`;
  }).join("");
  return `<svg class="spark" viewBox="0 0 ${W} ${H}" preserveAspectRatio="none">
    ${lines}<text x="${PAD}" y="10">${fmtNum(y1)}</text>
    <text x="${PAD}" y="${H - 3}">${fmtNum(y0)}</text></svg>`;
}

function chipHtml(metrics, gid) {
  const defs = CHIPS[gid] || [];
  const chips = [];
  for (const [metric, label, unit] of defs) {
    const entries = metrics[metric];
    if (!entries) continue;
    if (entries.length === 1) {
      chips.push(`<span class="chip">${esc(label)} <b>${fmtNum(entries[0].value)}${unit}</b></span>`);
    } else {
      for (const e of entries.slice(0, 4)) {
        const lv = Object.values(e.labels)[0] || "";
        chips.push(`<span class="chip">${esc(label)} ${esc(lv)} <b>${fmtNum(e.value)}${unit}</b></span>`);
      }
    }
  }
  return chips.length ? `<div class="chips">${chips.join("")}</div>` : "";
}

function checksHtml(checks, now) {
  const bad = checks.filter((c) => c.status !== "ok");
  const ok = checks.filter((c) => c.status === "ok");
  const row = (c) => `
    <div class="check">
      <span class="dot ${c.status}"></span>
      <span class="name">${esc(c.meta.name || c.key)}</span>
      <span class="msg">${esc(c.message)} · ${ago(c.since, now)}${c.flapping ? ' <span class="flap">⚡flapping</span>' : ""}${routeBadge(c.route)}</span>
      <select class="mini rule-menu" data-pattern="${esc(c.key)}" data-note="${esc(c.meta.name || c.key)}" title="Mute or reroute ${esc(c.key)}">
        <option value="">🔕</option>${RULE_OPTIONS}</select>
    </div>`;
  let html = `<div class="checks">${bad.map(row).join("")}`;
  if (ok.length) {
    html += `<button class="more-toggle" data-n="${ok.length}">▸ ${ok.length} healthy check${ok.length > 1 ? "s" : ""}</button>
      <div class="checks hidden">${ok.map(row).join("")}</div>`;
  }
  return html + "</div>";
}

function renderGroups(data, sparkData) {
  const now = data.app.now;
  $("groups").innerHTML = data.groups.map((g) => {
    const spark = SPARKS[g.id];
    const series = spark && sparkData[spark.metric];
    return `<div class="card">
      <h3><span class="dot ${g.status}"></span>${esc(g.label)}</h3>
      ${chipHtml(data.metrics, g.id)}
      ${checksHtml(g.checks, now)}
      ${series && series.length ? sparkline(series) + `<div class="muted">${esc(spark.label)}</div>` : ""}
    </div>`;
  }).join("");
  wireMenus($("groups"));
  document.querySelectorAll(".more-toggle").forEach((btn) => {
    btn.addEventListener("click", () => {
      const div = btn.nextElementSibling;
      div.classList.toggle("hidden");
      btn.textContent = (div.classList.contains("hidden") ? "▸ " : "▾ ") +
        `${btn.dataset.n} healthy check${btn.dataset.n > 1 ? "s" : ""}`;
    });
  });
}

function detailCell(i) {
  let html = esc(i.detail);
  if (i.analysis) html += `<div class="analysis">🧠 ${esc(i.analysis)}</div>`;
  return html;
}

/* Acknowledge / snooze / mute controls for one open incident. */
function incidentActions(i, now) {
  if (i.root_cause) return "";
  const q = `token=${encodeURIComponent(i.token || "")}`;
  const badges = [];
  if (i.acked) badges.push('<span class="badge quiet">acknowledged</span>');
  else if ((i.snoozed_until || 0) > now) badges.push(`<span class="badge quiet">snoozed until ${clock(i.snoozed_until)}</span>`);
  if (!i.last_notified && i.route === "push") badges.push('<span class="badge">not alerted yet</span>');
  if (i.route !== "push") badges.push(routeBadge(i.route));
  const quiet = i.acked || (i.snoozed_until || 0) > now;
  const buttons = quiet
    ? `<button class="plain inc-act" data-url="/api/incidents/${i.id}/unack?${q}">Undo</button>`
    : `<button class="plain inc-act" data-url="/api/incidents/${i.id}/ack?${q}" title="Quiet until it resolves">👍 Got it</button>
       <select class="mini snooze-menu" data-url="/api/incidents/${i.id}/snooze?${q}" title="Quiet for a while">
         <option value="">💤 Snooze</option><option value="1">1 h</option>
         <option value="8">8 h</option><option value="24">24 h</option></select>`;
  return `<div class="inc-actions">${badges.join("")}${buttons}
    <select class="mini rule-menu" data-pattern="${esc(i.key)}" data-note="${esc(i.title)}" title="Mute or reroute the check behind this incident">
      <option value="">🔕 Mute check</option>${RULE_OPTIONS}</select></div>`;
}

function wireIncidentActions(root) {
  wireMenus(root);
  root.querySelectorAll(".inc-act").forEach((btn) => {
    btn.addEventListener("click", () => { btn.disabled = true; act(btn.dataset.url); });
  });
  root.querySelectorAll(".snooze-menu").forEach((sel) => {
    sel.addEventListener("change", () => {
      if (!sel.value) return;
      sel.blur();
      act(`${sel.dataset.url}&hours=${sel.value}`);
    });
  });
}

function renderIncidents(data) {
  const now = data.app.now;
  const open = data.incidents.open.filter((i) => i.kind !== "prediction");
  const rows = [];
  for (const i of open) {
    rows.push(`<tr class="sev-${i.severity}">
      <td>🔴 ${esc(i.title)} <button class="ai-btn" data-id="${i.id}" title="AI analysis">🧠</button>
        ${incidentActions(i, now)}</td>
      <td>${detailCell(i)}</td>
      <td>open ${ago(i.opened, now)}${i.root_cause ? ` · caused by ${esc(i.root_cause)}` : ""}</td></tr>`);
  }
  for (const i of data.incidents.recent) {
    rows.push(`<tr>
      <td>✅ ${esc(i.title)}</td><td>${detailCell(i)}</td>
      <td>resolved ${ago(i.closed, now)} ago after ${ago(i.opened, i.closed)}</td></tr>`);
  }
  $("incidents").innerHTML = rows.length
    ? `<table><tr><th>Incident</th><th>Detail</th><th>When</th></tr>${rows.join("")}</table>`
    : `<div class="empty">No incidents. All quiet. 🌙</div>`;
  wireIncidentActions($("incidents"));
  document.querySelectorAll(".ai-btn").forEach((btn) => {
    btn.addEventListener("click", async () => {
      btn.disabled = true;
      btn.textContent = "⏳";
      const r = await fetch(`/api/incidents/${btn.dataset.id}/analyze`, { method: "POST" });
      const body = await r.json().catch(() => ({}));
      if (!r.ok) alert(body.message || "analysis failed");
      refresh();
    });
  });
}

function renderPredictions(data) {
  const preds = data.incidents.open.filter((i) => i.kind === "prediction");
  $("predictions-section").classList.toggle("hidden", preds.length === 0);
  $("predictions").innerHTML = preds.map((p) =>
    `<div class="prediction"><strong>${esc(p.title)}</strong><br>${esc(p.detail)}
      ${incidentActions(p, data.app.now)}</div>`
  ).join("");
  wireIncidentActions($("predictions"));
}

function renderMaintenance(data) {
  const until = data.app.maintenance_until;
  $("maint").classList.toggle("hidden", !until);
  if (until) {
    $("maint").innerHTML = `<span>🛠 Maintenance mode until <b>${clock(until)}</b> — alerts and
      automatic fixes are paused. Anything still broken when it ends is announced then.</span>
      <button class="plain" id="maint-end">End now</button>`;
    $("maint-end").addEventListener("click", () => act("/api/maintenance", { method: "DELETE" }));
  }
}

function renderRules(data) {
  const now = data.app.now;
  $("rules").innerHTML = data.rules.length
    ? `<table><tr><th>Check / pattern</th><th>Mode</th><th>Until</th><th>From</th><th></th></tr>` +
      data.rules.map((r) => `<tr>
        <td><code>${esc(r.pattern)}</code></td>
        <td>${r.mode === "mute" ? "muted" : "digest only"}</td>
        <td>${r.until ? `${clock(r.until)} (${ago(now, r.until)} left)` : "until removed"}</td>
        <td>${esc(r.note)}</td>
        <td><button class="plain rule-del" data-id="${r.id}">Remove</button></td>
      </tr>`).join("") + "</table>"
    : `<div class="empty">No rules — every check alerts normally.</div>`;
  document.querySelectorAll(".rule-del").forEach((btn) => {
    btn.addEventListener("click", () => act(`/api/rules/${btn.dataset.id}`, { method: "DELETE" }));
  });
}

function renderNotifyLog(data) {
  const now = data.app.now;
  const hour = data.app.digest_hour;
  $("log-meta").textContent =
    `${data.app.pushed_24h} pushed in the last 24 h · ` +
    (hour >= 0 ? `quiet items go out in the daily digest at ${String(hour).padStart(2, "0")}:00`
               : "daily digest is off");
  $("notify-log").innerHTML = data.notify_log.length
    ? `<table><tr><th>When</th><th>How</th><th>Notification</th><th>Message</th></tr>` +
      data.notify_log.map((n) => `<tr>
        <td>${ago(n.ts, now)} ago</td>
        <td>${n.channel === "push" ? (data.app.ntfy ? "🔔 pushed" : "🔔 alert (ntfy off)") : '<span class="badge quiet">quiet</span>'}</td>
        <td>${esc(n.title)}</td>
        <td class="msg-cell" title="${esc(n.message || "")}">${esc(oneLine(n.message, 160))}</td>
      </tr>`).join("") + "</table>"
    : `<div class="empty">Nothing sent yet.</div>`;
}

function renderApprovals(data) {
  const now = data.app.now;
  $("approvals-section").classList.toggle("hidden", data.approvals.length === 0);
  $("approvals").innerHTML = data.approvals.map((a) => `
    <div class="approval">
      <div><strong>${esc(a.label)}</strong>
        <div class="muted">requested ${ago(a.created, now)} ago · expires in ${ago(now, a.expires)}</div></div>
      <div class="btns">
        <button class="approve" data-id="${a.id}" data-token="${esc(a.token)}" data-act="approve">Approve</button>
        <button class="deny" data-id="${a.id}" data-token="${esc(a.token)}" data-act="deny">Deny</button>
      </div>
    </div>`).join("");
  document.querySelectorAll(".approval button").forEach((btn) => {
    btn.addEventListener("click", async () => {
      btn.disabled = true;
      const r = await fetch(`/api/actions/${btn.dataset.id}/${btn.dataset.act}?token=${encodeURIComponent(btn.dataset.token)}`,
        { method: "POST" });
      const body = await r.json().catch(() => ({}));
      if (!r.ok) alert(body.message || "failed");
      refresh();
    });
  });
}

function renderAudit(data) {
  const now = data.app.now;
  $("audit").innerHTML = data.audit.length
    ? `<table><tr><th>When</th><th>Action</th><th>Tier</th><th>Status</th><th>Result</th></tr>` +
      data.audit.map((a) => `<tr>
        <td>${ago(a.created, now)} ago</td><td>${esc(a.label)}</td>
        <td>${esc(a.tier)}</td><td>${esc(a.status)}</td><td>${esc(a.result || "")}</td>
      </tr>`).join("") + "</table>"
    : `<div class="empty">No remediation actions yet.</div>`;
}

function renderHeader(data) {
  const counts = { fail: 0, warn: 0 };
  for (const g of data.groups) if (counts[g.status] !== undefined) counts[g.status]++;
  const overall = $("overall");
  if (counts.fail) { overall.textContent = `${counts.fail} DOWN`; overall.className = "pill fail"; }
  else if (counts.warn) { overall.textContent = `${counts.warn} degraded`; overall.className = "pill warn"; }
  else { overall.textContent = "All systems go"; overall.className = "pill ok"; }
  $("meta").textContent =
    `up ${ago(data.app.started, data.app.now)} · ntfy ${data.app.ntfy ? "on" : "off"}` +
    (data.app.notify_queue ? ` · ${data.app.notify_queue} queued` : "");
  $("banner").classList.toggle("hidden", data.app.ntfy);
  if (!data.app.ntfy) $("banner").textContent =
    "ntfy notifications are disabled or no topic is configured — alerts only appear on this dashboard.";
}

/* Re-rendering would close a menu the user has open, so the periodic
   refresh waits (briefly) while one has focus. Actions pass force. */
let menuFocusAt = 0;
document.addEventListener("focusin", (e) => {
  if (e.target.matches && e.target.matches("select.mini")) menuFocusAt = Date.now();
});

async function refresh(force) {
  const active = document.activeElement;
  if (!force && active && active.matches("#groups select.mini, #incidents select.mini, #predictions select.mini")
      && Date.now() - menuFocusAt < 20000) return;
  try {
    const data = await (await fetch("/api/overview")).json();
    const metricsWanted = [...new Set(
      data.groups.map((g) => SPARKS[g.id]?.metric).filter(Boolean)
    )].join(",");
    let sparkData = {};
    if (metricsWanted) {
      sparkData = await (await fetch(`/api/metrics?names=${encodeURIComponent(metricsWanted)}&hours=24`)).json();
    }
    renderHeader(data);
    renderGroups(data, sparkData);
    renderPredictions(data);
    renderApprovals(data);
    renderIncidents(data);
    renderMaintenance(data);
    renderRules(data);
    renderNotifyLog(data);
    renderAudit(data);
    $("refreshed").textContent = new Date().toLocaleTimeString();
  } catch (e) {
    $("overall").textContent = "dashboard error";
    $("overall").className = "pill fail";
    console.error(e);
  }
}

$("maint-menu").addEventListener("change", (e) => {
  const hours = e.target.value;
  e.target.value = "";
  if (hours) act(`/api/maintenance?hours=${hours}`);
});
$("rule-form").addEventListener("submit", (e) => {
  e.preventDefault();
  const pattern = $("rule-pattern").value.trim();
  if (!pattern) return;
  addRule(pattern, $("rule-mode").value, $("rule-hours").value, "added on the dashboard");
  $("rule-pattern").value = "";
});
$("digest-now").addEventListener("click", async () => {
  const body = await act("/api/digest");
  if (body.title) alert(`${body.title}\n\n${body.message}`);
});

refresh(true);
setInterval(() => refresh(false), 10000);
