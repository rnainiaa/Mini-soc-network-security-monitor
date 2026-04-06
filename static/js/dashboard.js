/* ═══════════════════════════════════════════════════════════
   dashboard.js — Frontend du Mini SOC
   Socket.IO + Chart.js + Table live + Alertes
   ═══════════════════════════════════════════════════════════ */

// ────────────── Socket.IO ──────────────────────────────────
const socket = io({
  transports: ["polling", "websocket"],
  reconnection: true,
  reconnectionAttempts: Infinity,
  reconnectionDelay: 500,
  timeout: 5000,
});

setInterval(() => {
  if (socket.connected) return;
  refreshConnections();
  refreshIncidents();
}, 5000);

// ────────────── DOM refs ───────────────────────────────────
const $  = (s) => document.querySelector(s);
const el = {
  scan:       $("#st-scan"),
  total:      $("#st-total"),
  safe:       $("#st-safe"),
  suspicious: $("#st-suspicious"),
  malicious:  $("#st-malicious"),
  connBody:   $("#connBody"),
  alerts:     $("#alertsList"),
  search:     $("#searchBox"),
  filter:     $("#filterLevel"),
  clock:      $("#clock"),
  osIndicator: $("#osIndicator"),
  connPrev:   $("#connPrev"),
  connNext:   $("#connNext"),
  connPage:   $("#connPageInfo"),
  incList:    $("#incidentsList"),
  incSearch:  $("#incSearchBox"),
  incOwner:   $("#incOwnerBox"),
  incStatus:  $("#incStatus"),
  incPrev:    $("#incPrev"),
  incNext:    $("#incNext"),
  incPage:    $("#incPageInfo"),
  drawer:     $("#incidentDrawer"),
  drawerTitle: $("#drawerTitle"),
  drawerClose: $("#drawerClose"),
  drawerStatus: $("#drawerStatus"),
  drawerOwner: $("#drawerOwner"),
  drawerTags: $("#drawerTags"),
  drawerUseCase: $("#drawerUseCase"),
  drawerSevConf: $("#drawerSevConf"),
  drawerActions: $("#drawerActions"),
  drawerSave: $("#drawerSave"),
  drawerComments: $("#drawerComments"),
  drawerCommentBody: $("#drawerCommentBody"),
  drawerAddComment: $("#drawerAddComment"),
};
const navLinks = Array.from(document.querySelectorAll(".top-nav .nav-btn"));
const navSections = Array.from(document.querySelectorAll(".section-anchor"));

// ────────────── Horloge ────────────────────────────────────
function updateClock() {
  const now = new Date();
  const yyyy = String(now.getFullYear());
  const mm = String(now.getMonth() + 1).padStart(2, "0");
  const dd = String(now.getDate()).padStart(2, "0");
  const hh = String(now.getHours()).padStart(2, "0");
  const mi = String(now.getMinutes()).padStart(2, "0");
  const ss = String(now.getSeconds()).padStart(2, "0");
  el.clock.textContent = `${yyyy}-${mm}-${dd} | ${hh}:${mi}:${ss}`;
}
updateClock();
setInterval(updateClock, 1000);

// ────────────── Chart.js — config commune ──────────────────
Chart.defaults.color = "#8899aa";
Chart.defaults.borderColor = "rgba(255,255,255,.06)";
Chart.defaults.font.family = "'Cascadia Code','Consolas',monospace";
Chart.defaults.font.size = 11;

// ── Risk doughnut ──
const ctxRisk = $("#chartRisk").getContext("2d");
const chartRisk = new Chart(ctxRisk, {
  type: "doughnut",
  data: {
    labels: ["Safe", "Suspicious", "Malicious"],
    datasets: [{
      data: [0, 0, 0],
      backgroundColor: ["#00e676", "#ffaa00", "#ff3355"],
      borderWidth: 0,
    }],
  },
  options: {
    cutout: "65%",
    plugins: {
      legend: { position: "bottom", labels: { padding: 16 } },
    },
  },
});

// ── Country bar ──
const ctxCountry = $("#chartCountry").getContext("2d");
const chartCountry = new Chart(ctxCountry, {
  type: "bar",
  data: { labels: [], datasets: [{ label: "Connections", data: [], backgroundColor: "#00b8ff88", borderColor: "#00b8ff", borderWidth: 1 }] },
  options: {
    indexAxis: "y",
    plugins: { legend: { display: false } },
    scales: {
      x: { beginAtZero: true, ticks: { stepSize: 1 } },
    },
  },
});

// ── Timeline ──
const ctxTimeline = $("#chartTimeline").getContext("2d");
const chartTimeline = new Chart(ctxTimeline, {
  type: "line",
  data: {
    labels: [],
    datasets: [
      { label: "Total",      data: [], borderColor: "#00b8ff", backgroundColor: "rgba(0,184,255,.08)", fill: true, tension: .35 },
      { label: "Suspicious", data: [], borderColor: "#ffaa00", backgroundColor: "rgba(255,170,0,.08)", fill: true, tension: .35 },
      { label: "Malicious",  data: [], borderColor: "#ff3355", backgroundColor: "rgba(255,51,85,.08)", fill: true, tension: .35 },
    ],
  },
  options: {
    plugins: { legend: { position: "bottom", labels: { padding: 14 } } },
    scales: {
      y: { beginAtZero: true, ticks: { stepSize: 1 } },
    },
  },
});

// ────────────── Dernières données (pour le filtre) ─────────
let lastConnections = [];

// ────────────── Fonctions utilitaires ──────────────────────
function scoreColor(score) {
  if (score <= 30) return "#00e676";
  if (score <= 60) return "#ffaa00";
  return "#ff3355";
}

function badgeHTML(level) {
  const cls = level.toLowerCase();
  const icons = { safe: "🟢", suspicious: "🟡", malicious: "🔴" };
  return `<span class="badge ${cls}">${icons[cls] || ""} ${level}</span>`;
}

function scoreBarHTML(score) {
  const c = scoreColor(score);
  return `<span class="score-bar"><span class="score-bar-inner" style="width:${score}%;background:${c}"></span></span>${score}`;
}

function escapeHtml(s) {
  const d = document.createElement("div");
  d.textContent = s;
  return d.innerHTML;
}

function debounce(fn, ms) {
  let t = null;
  return (...args) => {
    clearTimeout(t);
    t = setTimeout(() => fn(...args), ms);
  };
}

async function fetchJSON(url) {
  const r = await fetch(url, { headers: { "Accept": "application/json" } });
  if (!r.ok) throw new Error(`HTTP ${r.status}`);
  return r.json();
}

async function sendJSON(url, method, payload) {
  const r = await fetch(url, {
    method,
    headers: { "Accept": "application/json", "Content-Type": "application/json" },
    body: JSON.stringify(payload || {}),
  });
  const data = await r.json().catch(() => ({}));
  if (!r.ok) {
    const msg = data && (data.error || data.message) ? String(data.error || data.message) : `HTTP ${r.status}`;
    throw new Error(msg);
  }
  return data;
}

function qs(params) {
  const sp = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    if (v === undefined || v === null || v === "") continue;
    sp.set(k, String(v));
  }
  return sp.toString();
}

function setSystemIndicator(system) {
  if (!el.osIndicator) return;
  const osName = system && system.os ? system.os : "Unknown";
  const mode = system && system.collector_mode ? system.collector_mode : "unknown";
  let modeLabel = "Mode: Inconnu";
  if (mode === "psutil") modeLabel = "Mode: Native (psutil)";
  else if (mode === "netstat") modeLabel = "Mode: Compatibilité (netstat)";
  el.osIndicator.textContent = `OS: ${osName} · ${modeLabel}`;
}

async function refreshSystemIndicator() {
  try {
    const data = await fetchJSON("/api/status");
    setSystemIndicator(data && data.system ? data.system : null);
  } catch (e) {
    setSystemIndicator(null);
  }
}

function setActiveNav(targetId) {
  for (const link of navLinks) {
    const href = link.getAttribute("href") || "";
    const isActive = href === `#${targetId}`;
    link.classList.toggle("active", isActive);
  }
}

function initTopNav() {
  if (!navLinks.length || !navSections.length) return;

  for (const link of navLinks) {
    link.addEventListener("click", () => {
      const href = (link.getAttribute("href") || "").replace("#", "");
      if (href) setActiveNav(href);
    });
  }

  const observer = new IntersectionObserver(
    (entries) => {
      let best = null;
      for (const entry of entries) {
        if (!entry.isIntersecting) continue;
        if (!best || entry.intersectionRatio > best.intersectionRatio) best = entry;
      }
      if (best && best.target && best.target.id) {
        setActiveNav(best.target.id);
      }
    },
    { root: null, threshold: [0.25, 0.5, 0.75] }
  );

  for (const section of navSections) observer.observe(section);
}

const state = {
  conn: { limit: 200, offset: 0, total: 0, q: "", level: "all" },
  inc:  { limit: 50, offset: 0, total: 0, q: "", status: "all", owner: "" },
  drawer: { key: null, incident: null },
};

if (el.incStatus) {
  el.incStatus.value = "all";
  state.inc.status = "all";
}

function updateConnPager() {
  const { limit, offset, total } = state.conn;
  const from = total === 0 ? 0 : offset + 1;
  const to = Math.min(offset + limit, total);
  el.connPage.textContent = `${from}–${to} / ${total}`;
  el.connPrev.disabled = offset <= 0;
  el.connNext.disabled = offset + limit >= total;
}

function updateIncPager() {
  const { limit, offset, total } = state.inc;
  const from = total === 0 ? 0 : offset + 1;
  const to = Math.min(offset + limit, total);
  el.incPage.textContent = `${from}–${to} / ${total}`;
  el.incPrev.disabled = offset <= 0;
  el.incNext.disabled = offset + limit >= total;
}

// ────────────── Rendu de la table ──────────────────────────
function renderTable(connections) {
  let html = "";
  for (const c of connections) {
    const ts = c.ts ? String(c.ts).split(" ")[1] || String(c.ts) : "—";
    const reasons = c.risk_reasons.map(escapeHtml).join("\n");
    const rowCls = c.risk_level === "Malicious"
      ? 'style="background:rgba(255,51,85,.06)"'
      : c.risk_level === "Suspicious"
      ? 'style="background:rgba(255,170,0,.04)"'
      : "";

    html += `<tr ${rowCls}>
      <td>${escapeHtml(ts)}</td>
      <td>${badgeHTML(c.risk_level)}</td>
      <td>${scoreBarHTML(c.risk_score)}</td>
      <td><strong>${escapeHtml(c.remote_ip)}</strong></td>
      <td>${c.remote_port}</td>
      <td>${c.protocol}</td>
      <td>${c.state}</td>
      <td>${escapeHtml(c.country)}${c.country_code !== "XX" ? " " + flagEmoji(c.country_code) : ""}</td>
      <td>${escapeHtml(c.org)}</td>
      <td>${escapeHtml(c.asn)}</td>
      <td>${escapeHtml(c.hostname || "—")}</td>
      <td>${escapeHtml(c.process_name)}</td>
      <td>${c.pid}</td>
      <td>${reasons ? `<span class="tip" data-tip="${escapeHtml(reasons)}">ℹ️</span>` : "—"}</td>
    </tr>`;
  }
  el.connBody.innerHTML = html;
}

// flag emoji from country code
function flagEmoji(cc) {
  if (!cc || cc === "XX") return "";
  return String.fromCodePoint(
    ...[...cc.toUpperCase()].map((c) => 0x1f1e6 - 65 + c.charCodeAt(0))
  );
}

// ────────────── Rendu des alertes ──────────────────────────
function renderAlerts(alerts) {
  if (!alerts || !alerts.length) {
    el.alerts.innerHTML = `<div class="alert-item Safe"><span class="alert-time">[—]</span> No alerts</div>`;
    return;
  }
  let html = "";
  for (let i = alerts.length - 1; i >= 0; i--) {
    const a = alerts[i];
    const cls = a.risk_level;
    html += `<div class="alert-item ${cls}">
      <span class="alert-time">[${a.timestamp}]</span>
      <span class="alert-ip">${escapeHtml(a.ip)}:${a.port}</span>
      — Score <strong>${a.risk_score}</strong>
      — ${escapeHtml(a.country)}
      — ${escapeHtml(a.process)} (PID ${a.pid})
      <div class="alert-reasons">${a.reasons.map(escapeHtml).join(" · ")}</div>
    </div>`;
  }
  el.alerts.innerHTML = html;
}

function renderIncidents(items) {
  if (!items || !items.length) {
    el.incList.innerHTML = `<div class="alert-item Suspicious"><span class="alert-time">[—]</span> No incidents</div>`;
    return;
  }

  let html = "";
  for (const it of items) {
    const level = it.max_risk_level || "Suspicious";
    const reasons = (it.last_reasons || []).map(escapeHtml).join(" · ");
    const title = `${escapeHtml(it.remote_ip)}:${it.remote_port} — ${escapeHtml(it.process_name)} (PID ${it.pid})`;
    const meta = `${escapeHtml(it.country)} — ${escapeHtml(it.org)} — ${escapeHtml(it.asn)} — ${escapeHtml(it.hostname || "—")}`;
    const status = escapeHtml((it.status || "open").toLowerCase());
    const owner = escapeHtml(it.owner || "");
    const tags = Array.isArray(it.tags) ? it.tags.join(", ") : "";

    const useCase = escapeHtml(it.use_case || "");
    const sev = escapeHtml((it.severity || "low").toLowerCase());
    const conf = escapeHtml((it.confidence || "low").toLowerCase());

    html += `<div class="incident-card" data-key="${escapeHtml(it.incident_key)}" data-ip="${escapeHtml(it.remote_ip)}">
      <div class="incident-top">
        ${badgeHTML(level)}
        <div><strong>${title}</strong></div>
      </div>
      <div class="incident-meta">Last activity: ${escapeHtml(it.last_seen)} · Occurrences: ${it.count} · Status: <strong>${status}</strong>${owner ? ` · Owner: <strong>${owner}</strong>` : ""}${tags ? ` · Tags: ${escapeHtml(tags)}` : ""}${useCase ? ` · Use case: <strong>${useCase}</strong>` : ""} · Sev/Conf: <strong>${sev}</strong>/<strong>${conf}</strong></div>
      <div class="incident-meta">${meta}${reasons ? ` · ${reasons}` : ""}</div>
      <div class="incident-actions">
        <select class="inc-status">
          <option value="open" ${status === "open" ? "selected" : ""}>open</option>
          <option value="triaged" ${status === "triaged" ? "selected" : ""}>triaged</option>
          <option value="in-progress" ${status === "in-progress" ? "selected" : ""}>in-progress</option>
          <option value="closed" ${status === "closed" ? "selected" : ""}>closed</option>
        </select>
        <input class="inc-owner" type="text" placeholder="owner" value="${owner}">
        <input class="inc-tags" type="text" placeholder="tags (csv)" value="${escapeHtml(tags)}">
        <button type="button" class="inc-save">Save</button>
        <button type="button" class="inc-open">Case notes</button>
        <button type="button" class="inc-filter">Filter IP</button>
      </div>
    </div>`;
  }
  el.incList.innerHTML = html;

  for (const card of el.incList.querySelectorAll(".incident-card")) {
    const key = card.getAttribute("data-key") || "";
    const ip = card.getAttribute("data-ip") || "";

    const btnFilter = card.querySelector(".inc-filter");
    if (btnFilter) {
      btnFilter.addEventListener("click", () => {
        el.search.value = ip;
        state.conn.q = ip;
        state.conn.offset = 0;
        refreshConnections();
        window.scrollTo({ top: 0, behavior: "smooth" });
      });
    }

    const btnOpen = card.querySelector(".inc-open");
    if (btnOpen) {
      btnOpen.addEventListener("click", () => openIncidentDrawer(key));
    }

    const btnSave = card.querySelector(".inc-save");
    if (btnSave) {
      btnSave.addEventListener("click", async () => {
        const statusEl = card.querySelector(".inc-status");
        const ownerEl = card.querySelector(".inc-owner");
        const tagsEl = card.querySelector(".inc-tags");
        const payload = {
          status: statusEl ? statusEl.value : undefined,
          owner: ownerEl ? ownerEl.value : undefined,
          tags: tagsEl ? tagsEl.value : undefined,
        };
        try {
          await sendJSON(`/api/incidents/${encodeURIComponent(key)}`, "PATCH", payload);
          refreshIncidents();
        } catch (e) {
        }
      });
    }
  }
}

function openDrawer() {
  el.drawer.classList.add("open");
  el.drawer.setAttribute("aria-hidden", "false");
}

function closeDrawer() {
  state.drawer.key = null;
  state.drawer.incident = null;
  el.drawer.classList.remove("open");
  el.drawer.setAttribute("aria-hidden", "true");
  el.drawerComments.innerHTML = "";
  el.drawerCommentBody.value = "";
  if (el.drawerUseCase) el.drawerUseCase.textContent = "—";
  if (el.drawerSevConf) el.drawerSevConf.textContent = "—";
  if (el.drawerActions) el.drawerActions.textContent = "—";
}

function renderDrawerComments(comments) {
  if (!comments || !comments.length) {
    el.drawerComments.innerHTML = `<div class="drawer-comment"><div class="c-meta">—</div><div class="c-body">No comments</div></div>`;
    return;
  }
  let html = "";
  for (const c of comments) {
    html += `<div class="drawer-comment">
      <div class="c-meta">${escapeHtml(c.ts)} · ${escapeHtml(c.author || "analyst")}</div>
      <div class="c-body">${escapeHtml(c.body || "")}</div>
    </div>`;
  }
  el.drawerComments.innerHTML = html;
}

async function openIncidentDrawer(key) {
  try {
    const data = await fetchJSON(`/api/incidents/${encodeURIComponent(key)}`);
    state.drawer.key = key;
    state.drawer.incident = data;

    el.drawerTitle.textContent = `${data.remote_ip}:${data.remote_port} — ${data.process_name}`;
    el.drawerStatus.value = (data.status || "open").toLowerCase();
    el.drawerOwner.value = data.owner || "";
    const tags = Array.isArray(data.tags) ? data.tags.join(", ") : "";
    el.drawerTags.value = tags;
    if (el.drawerUseCase) el.drawerUseCase.textContent = data.use_case || "—";
    if (el.drawerSevConf) {
      const sev = (data.severity || "low").toLowerCase();
      const conf = (data.confidence || "low").toLowerCase();
      el.drawerSevConf.textContent = `${sev} / ${conf}`;
    }
    if (el.drawerActions) {
      const actions = Array.isArray(data.actions) ? data.actions : [];
      el.drawerActions.textContent = actions.length ? actions.join(" · ") : "—";
    }
    renderDrawerComments(data.comments || []);
    openDrawer();
  } catch (e) {
  }
}

if (el.drawerClose) el.drawerClose.addEventListener("click", () => closeDrawer());
if (el.drawer) {
  el.drawer.addEventListener("click", (ev) => {
    if (ev.target === el.drawer) closeDrawer();
  });
}

if (el.drawerSave) el.drawerSave.addEventListener("click", async () => {
  const key = state.drawer.key;
  if (!key) return;
  try {
    await sendJSON(`/api/incidents/${encodeURIComponent(key)}`, "PATCH", {
      status: el.drawerStatus.value,
      owner: el.drawerOwner.value,
      tags: el.drawerTags.value,
    });
    refreshIncidents();
    const data = await fetchJSON(`/api/incidents/${encodeURIComponent(key)}`);
    state.drawer.incident = data;
    renderDrawerComments(data.comments || []);
  } catch (e) {
  }
});

if (el.drawerAddComment) el.drawerAddComment.addEventListener("click", async () => {
  const key = state.drawer.key;
  if (!key) return;
  const body = (el.drawerCommentBody.value || "").trim();
  if (!body) return;
  try {
    await sendJSON(`/api/incidents/${encodeURIComponent(key)}/comments`, "POST", {
      author: el.drawerOwner.value || "",
      body,
    });
    el.drawerCommentBody.value = "";
    const data = await fetchJSON(`/api/incidents/${encodeURIComponent(key)}`);
    state.drawer.incident = data;
    renderDrawerComments(data.comments || []);
    refreshIncidents();
  } catch (e) {
  }
});

// ────────────── Notification sonore ────────────────────────
let lastAlertCount = 0;
function playBeep() {
  try {
    const ctx = new (window.AudioContext || window.webkitAudioContext)();
    const osc = ctx.createOscillator();
    const gain = ctx.createGain();
    osc.connect(gain);
    gain.connect(ctx.destination);
    osc.frequency.value = 880;
    gain.gain.value = 0.08;
    osc.start();
    osc.stop(ctx.currentTime + 0.12);
  } catch (e) { /* ignore */ }
}

let refreshInFlight = { conn: false, inc: false };

async function refreshConnections() {
  if (refreshInFlight.conn) return;
  refreshInFlight.conn = true;
  try {
    const params = {
      limit: state.conn.limit,
      offset: state.conn.offset,
      level: state.conn.level,
      q: state.conn.q,
    };
    const data = await fetchJSON(`/api/connections?${qs(params)}`);
    state.conn.total = data.total || 0;
    lastConnections = data.items || [];
    renderTable(lastConnections);
    updateConnPager();
  } catch (e) {
    el.connBody.innerHTML = "";
    state.conn.total = 0;
    updateConnPager();
  } finally {
    refreshInFlight.conn = false;
  }
}

async function refreshIncidents() {
  if (refreshInFlight.inc) return;
  refreshInFlight.inc = true;
  try {
    const params = {
      limit: state.inc.limit,
      offset: state.inc.offset,
      status: state.inc.status,
      q: state.inc.q,
      owner: state.inc.owner,
    };
    const data = await fetchJSON(`/api/incidents?${qs(params)}`);
    state.inc.total = data.total || 0;
    renderIncidents(data.items || []);
    updateIncPager();
  } catch (e) {
    state.inc.total = 0;
    renderIncidents([]);
    updateIncPager();
  } finally {
    refreshInFlight.inc = false;
  }
}

// ────────────── Socket.IO handler ──────────────────────────
socket.on("update", (data) => {
  setSystemIndicator(data && data.system ? data.system : null);

  // Stats
  el.scan.textContent       = data.scan_number;
  el.total.textContent      = data.stats.total;
  el.safe.textContent       = data.stats.safe;
  el.suspicious.textContent = data.stats.suspicious;
  el.malicious.textContent  = data.stats.malicious;

  // Risk chart
  chartRisk.data.datasets[0].data = [
    data.risk_distribution.Safe,
    data.risk_distribution.Suspicious,
    data.risk_distribution.Malicious,
  ];
  chartRisk.update();

  // Country chart
  const countries = data.countries;
  chartCountry.data.labels = Object.keys(countries);
  chartCountry.data.datasets[0].data = Object.values(countries);
  chartCountry.update();

  // Timeline chart
  if (data.timeline && data.timeline.length) {
    chartTimeline.data.labels = data.timeline.map((t) => t.time);
    chartTimeline.data.datasets[0].data = data.timeline.map((t) => t.total);
    chartTimeline.data.datasets[1].data = data.timeline.map((t) => t.suspicious);
    chartTimeline.data.datasets[2].data = data.timeline.map((t) => t.malicious);
    chartTimeline.update();
  }

  // Table
  refreshConnections();
  refreshIncidents();

  // Alerts
  renderAlerts(data.alerts);

  // Sound for new malicious
  if (data.stats.malicious > 0 && data.alerts.length > lastAlertCount) {
    playBeep();
  }
  lastAlertCount = data.alerts.length;
});

// ────────────── Filtres (événements locaux) ────────────────
if (el.search) {
  el.search.addEventListener("input", debounce(() => {
    state.conn.q = el.search.value || "";
    state.conn.offset = 0;
    refreshConnections();
  }, 250));
}
if (el.filter) {
  el.filter.addEventListener("change", () => {
    state.conn.level = el.filter.value || "all";
    state.conn.offset = 0;
    refreshConnections();
  });
}

if (el.connPrev) {
  el.connPrev.addEventListener("click", () => {
    state.conn.offset = Math.max(0, state.conn.offset - state.conn.limit);
    refreshConnections();
  });
}
if (el.connNext) {
  el.connNext.addEventListener("click", () => {
    state.conn.offset = state.conn.offset + state.conn.limit;
    refreshConnections();
  });
}

if (el.incSearch) {
  el.incSearch.addEventListener("input", debounce(() => {
    state.inc.q = el.incSearch.value || "";
    state.inc.offset = 0;
    refreshIncidents();
  }, 250));
}
if (el.incOwner) {
  el.incOwner.addEventListener("input", debounce(() => {
    state.inc.owner = el.incOwner.value || "";
    state.inc.offset = 0;
    refreshIncidents();
  }, 250));
}
if (el.incStatus) {
  el.incStatus.addEventListener("change", () => {
    state.inc.status = el.incStatus.value || "all";
    state.inc.offset = 0;
    refreshIncidents();
  });
}

if (el.incPrev) {
  el.incPrev.addEventListener("click", () => {
    state.inc.offset = Math.max(0, state.inc.offset - state.inc.limit);
    refreshIncidents();
  });
}
if (el.incNext) {
  el.incNext.addEventListener("click", () => {
    state.inc.offset = state.inc.offset + state.inc.limit;
    refreshIncidents();
  });
}

// ────────────── Connexion feedback ─────────────────────────
socket.on("connect", () => {
  console.log("✅ Connected to Mini SOC backend");
  refreshSystemIndicator();
  refreshConnections();
  refreshIncidents();
});
socket.on("disconnect", () => {
  console.log("❌ Disconnected from Mini SOC backend");
});

initTopNav();
refreshSystemIndicator();
