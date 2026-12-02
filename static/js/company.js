/* ==========================================================================
 * TRAPWIRE — Hardened SOC Console, Hardware Mirror & Security Governance JS
 * Zero raw innerHTML of untrusted values, automatic X-CSRF-Token headers,
 * local Canvas 2D charting (no external CDN), and WebSocket auth handling.
 * ========================================================================== */

(function () {
  "use strict";

  function escHtml(str) {
    const div = document.createElement("div");
    div.textContent = str === null || str === undefined ? "" : String(str);
    return div.innerHTML;
  }

  function getCsrfToken() {
    return document.querySelector('meta[name="csrf-token"]')?.getAttribute("content") || "";
  }

  function setCsrfToken(tok) {
    if (!tok) return;
    const m = document.querySelector('meta[name="csrf-token"]');
    if (m) m.setAttribute("content", tok);
  }

  async function secFetch(url, options = {}) {
    const opts = Object.assign({}, options);
    const method = (opts.method || "GET").toUpperCase();
    const headers = new Headers(opts.headers || {});
    if (["POST", "PUT", "PATCH", "DELETE"].includes(method)) {
      headers.set("X-CSRF-Token", getCsrfToken());
    }
    opts.headers = headers;
    opts.credentials = "same-origin";
    const res = await fetch(url, opts);
    if (res.status === 401 && !url.includes("/api/auth/")) {
      showToast("Session expired or revoked. Redirecting to login.");
    }
    return res;
  }

  function showToast(message) {
    const toast = document.getElementById("workspaceToast");
    if (!toast) return;
    toast.textContent = message;
    toast.classList.remove("hidden");
    clearTimeout(showToast._t);
    showToast._t = setTimeout(() => toast.classList.add("hidden"), 3400);
  }
  window.showToast = showToast;
  window.twSecurity = { escHtml, getCsrfToken, setCsrfToken, secFetch, showToast };

  // Dynamic welcome greeting without template-injected unsafe strings
  const welcomeEl = document.getElementById("welcomeHeading");
  if (welcomeEl) {
    const hr = new Date().getHours();
    const greet = hr < 12 ? "Good morning" : hr < 17 ? "Good afternoon" : "Good evening";
    welcomeEl.textContent = `${greet}, ${window.CURRENT_USER_NAME || "Operator"}`;
  }

  // Mobile sidebar toggle
  document.getElementById("mobileMenuBtn")?.addEventListener("click", () => {
    document.getElementById("appSidebar")?.classList.toggle("mobile-open");
  });

  // CSRF-protected POST logout
  document.querySelectorAll(".js-logout-btn").forEach((btn) => {
    btn.addEventListener("click", async () => {
      try {
        await secFetch("/api/logout", { method: "POST" });
      } catch (e) {}
      window.location.href = "/company/login";
    });
  });

  // Sidebar tab switching
  const crumbTab = document.getElementById("crumbTab");
  const tabLabels = {
    orders: "Orders & Customers",
    security: "Security Center & SOC",
    projects: "Projects & Projections",
    administration: "Administration & Team",
    library: "Document Library",
    maps: "Global Locations & Maps",
    support: "Support & Help Center",
    hardware: "Physical Hardware Nodes & IoT",
    "security-admin": "Security Admin & DPDP Governance",
  };

  document.querySelectorAll(".side-link").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".side-link").forEach((b) => b.classList.remove("active"));
      document.querySelectorAll(".tab-panel").forEach((p) => p.classList.add("hidden"));
      btn.classList.add("active");
      const targetTab = document.getElementById("tab-" + btn.dataset.tab);
      if (targetTab) targetTab.classList.remove("hidden");
      if (crumbTab) crumbTab.textContent = tabLabels[btn.dataset.tab] || btn.dataset.tab;
      if (btn.dataset.tab === "security") {
        document.getElementById("alertDot")?.classList.remove("show");
      }
      if (btn.dataset.tab === "security-admin") {
        loadSecurityAdminOverview();
        loadPrivacyRequests();
      }
      document.getElementById("appSidebar")?.classList.remove("mobile-open");
    });
  });

  const ordersTab = document.getElementById("tab-orders");
  if (ordersTab) ordersTab.classList.remove("hidden");

  // ---- Orders table filtering & sorting ----
  const ordersTable = document.getElementById("ordersTable");
  if (ordersTable) {
    const tableSearch = document.getElementById("tableSearch");
    const statusChips = document.querySelectorAll("#statusChips .filter-chip");
    const tableCount = document.getElementById("tableCount");
    const noResultsMsg = document.getElementById("noResultsMsg");
    let activeStatus = "all";

    function applyFilters() {
      const currentRows = Array.from(ordersTable.querySelectorAll("tbody tr:not(.empty-state-row)"));
      if (currentRows.length === 0) {
        if (tableCount) tableCount.textContent = "0 records";
        if (noResultsMsg) noResultsMsg.style.display = "none";
        return;
      }
      const q = (tableSearch?.value || "").trim().toLowerCase();
      let visible = 0;
      currentRows.forEach((row) => {
        const matchesStatus = activeStatus === "all" || row.dataset.status === activeStatus;
        const matchesSearch = !q || (row.dataset.search || "").includes(q);
        const show = matchesStatus && matchesSearch;
        row.style.display = show ? "" : "none";
        if (show) visible += 1;
      });
      if (tableCount) tableCount.textContent = `${visible} of ${currentRows.length} records`;
      if (noResultsMsg) noResultsMsg.style.display = visible === 0 ? "block" : "none";
    }
    window.refreshOrdersFilter = applyFilters;

    tableSearch?.addEventListener("input", applyFilters);
    document.getElementById("globalSearch")?.addEventListener("input", (e) => {
      if (tableSearch) tableSearch.value = e.target.value;
      applyFilters();
    });

    statusChips.forEach((chip) => {
      chip.addEventListener("click", () => {
        statusChips.forEach((c) => c.classList.remove("active"));
        chip.classList.add("active");
        activeStatus = chip.dataset.status;
        applyFilters();
      });
    });

    let valueSortAsc = false;
    document.getElementById("sortValue")?.addEventListener("click", () => {
      valueSortAsc = !valueSortAsc;
      const tbody = ordersTable.querySelector("tbody");
      const currentRows = Array.from(ordersTable.querySelectorAll("tbody tr:not(.empty-state-row)"));
      currentRows
        .sort((a, b) => (valueSortAsc ? 1 : -1) * ((parseFloat(a.dataset.value) || 0) - (parseFloat(b.dataset.value) || 0)))
        .forEach((r) => tbody.appendChild(r));
    });
  }

  // ---- Notification & profile dropdowns ----
  function setupDropdown(btnId, menuId) {
    const btn = document.getElementById(btnId);
    const menu = document.getElementById(menuId);
    if (!btn || !menu) return;
    btn.addEventListener("click", (e) => {
      e.stopPropagation();
      const willOpen = menu.classList.contains("hidden");
      document.querySelectorAll(".dropdown-menu").forEach((m) => m.classList.add("hidden"));
      if (willOpen) menu.classList.remove("hidden");
    });
  }
  setupDropdown("notifBellBtn", "notifPanel");
  setupDropdown("profileChipBtn", "profileMenu");
  document.addEventListener("click", () => {
    document.querySelectorAll(".dropdown-menu, #socSimMenu").forEach((m) => m.classList.add("hidden"));
  });

  document.getElementById("notifViewAll")?.addEventListener("click", (e) => {
    e.preventDefault();
    document.querySelector('.side-link[data-tab="security"]')?.click();
    document.getElementById("notifPanel")?.classList.add("hidden");
  });

  function bumpNotifBadge() {
    const badge = document.getElementById("notifBadge");
    if (!badge) return;
    const current = parseInt(badge.textContent || "0", 10) || 0;
    badge.textContent = String(current + 1);
    badge.classList.add("show");
  }

  function pushNotifPanelItem(a) {
    const list = document.getElementById("notifList");
    if (!list) return;
    list.querySelector(".notif-empty")?.remove();
    const t = new Date((a.timestamp || Date.now() / 1000) * 1000).toLocaleTimeString();
    const div = document.createElement("div");
    div.className = "alert-item alert-" + escHtml(a.level || "info");
    div.style.margin = "8px";
    const bodySpan = document.createElement("span");
    bodySpan.className = "alert-body";
    const timeSpan = document.createElement("span");
    timeSpan.className = "alert-time";
    timeSpan.textContent = t;
    bodySpan.appendChild(timeSpan);
    bodySpan.appendChild(document.createTextNode(" " + String(a.message || "")));
    div.appendChild(bodySpan);
    list.prepend(div);
  }

  // Export button (authorized DPDP salted SHA-256 export)
  document.getElementById("exportBtn")?.addEventListener("click", async () => {
    try {
      const res = await secFetch("/api/export");
      if (!res.ok) {
        const j = await res.json().catch(() => ({}));
        showToast(j.detail || "Export blocked — step-up re-authentication or permission required.");
        if (res.status === 403) openModalById("reauthModal");
        return;
      }
      const payload = await res.json();
      const blob = new Blob([JSON.stringify(payload, null, 2)], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = "customer_export_hashed.json";
      a.click();
      URL.revokeObjectURL(url);
      showToast("DPDP salted SHA-256 export downloaded.");
    } catch (err) {
      showToast("Export error: " + err.message);
    }
  });

  // ==========================================================================
  // SOC TELEMETRY, XSS-SAFE ALERT STREAM & LOCAL CANVAS TIMELINE
  // ==========================================================================
  window.ALL_ALERTS = [];
  let currentFilter = "all";
  let currentSearch = "";
  let socWs = null;
  let wsReconnectTimer = null;
  let wsReconnectAttempts = 0;
  let pollingFallbackInterval = null;
  let timelineSeries = [];

  document.querySelectorAll("#alertFilterChips .filter-chip").forEach((btn) => {
    btn.addEventListener("click", () => {
      currentFilter = btn.dataset.filter || "all";
      document.querySelectorAll("#alertFilterChips .filter-chip").forEach((c) => c.classList.remove("active"));
      btn.classList.add("active");
      renderAlertFeed();
    });
  });

  document.getElementById("alertSearchInput")?.addEventListener("input", (e) => {
    currentSearch = (e.target.value || "").trim().toLowerCase();
    renderAlertFeed();
  });

  const LEVEL_BADGE_MAP = { critical: "[CRITICAL]", warning: "[WARN]", info: "[INFO]" };

  function renderAlertFeed() {
    const feed = document.getElementById("alertFeed");
    if (!feed) return;

    const filtered = window.ALL_ALERTS.filter((a) => {
      if (currentFilter === "critical" && a.level !== "critical") return false;
      if (currentFilter === "warning" && a.level !== "warning") return false;
      if (currentFilter === "canary" && !(String(a.message || "").toLowerCase().includes("canary") || (a.meta && a.meta.type === "canary_hit"))) return false;
      if (currentSearch) {
        const hay = (String(a.message || "") + " " + JSON.stringify(a.meta || {})).toLowerCase();
        if (!hay.includes(currentSearch)) return false;
      }
      return true;
    });

    feed.innerHTML = "";
    if (filtered.length === 0) {
      const empty = document.createElement("div");
      empty.className = "feed-empty-state";
      const p = document.createElement("p");
      p.textContent = currentSearch ? "No alerts match the search criteria." : "Standing by. Real-time SOC intrusion alerts will stream here instantaneously.";
      empty.appendChild(p);
      feed.appendChild(empty);
      return;
    }

    filtered.forEach((a) => {
      const div = document.createElement("div");
      div.className = "alert-item alert-" + (["critical", "warning", "info"].includes(a.level) ? a.level : "info");
      div.style.cursor = "pointer";
      div.title = "Click to inspect telemetry";
      div.addEventListener("click", () => openForensicModal(a));

      const ico = document.createElement("span");
      ico.className = "alert-ico";
      ico.style.fontFamily = "monospace";
      ico.style.fontSize = "0.72rem";
      ico.textContent = LEVEL_BADGE_MAP[a.level] || "[INFO]";

      const body = document.createElement("span");
      body.className = "alert-body";
      const timeSpan = document.createElement("span");
      timeSpan.className = "alert-time";
      timeSpan.textContent = new Date((a.timestamp || Date.now() / 1000) * 1000).toLocaleTimeString();

      body.appendChild(timeSpan);
      body.appendChild(document.createTextNode(" " + String(a.message || "") + " "));

      const meta = a.meta || {};
      const ip = meta.ip || meta.attacker_ip || "";
      const ack = meta.ack_number || "";
      if (ip) {
        const ipPill = document.createElement("span");
        ipPill.className = "toast-pill ip";
        ipPill.style.marginLeft = "6px";
        ipPill.textContent = "IP: " + ip;
        body.appendChild(ipPill);
      }
      if (ack) {
        const ackPill = document.createElement("span");
        ackPill.className = "toast-pill";
        ackPill.style.marginLeft = "6px";
        ackPill.style.color = "#10B981";
        ackPill.style.borderColor = "rgba(16,185,129,0.3)";
        ackPill.textContent = "Ref: " + ack;
        body.appendChild(ackPill);
      }

      div.appendChild(ico);
      div.appendChild(body);
      feed.appendChild(div);
    });
  }

  function updateSocAttackerCard(a) {
    if (!a) return;
    const meta = a.meta || {};
    const ip = meta.ip || meta.attacker_ip || "—";
    const isp = meta.isp || meta.attacker_isp || "—";
    const loc = meta.city && meta.country ? `${meta.city}, ${meta.country}` : (meta.country || meta.city || "—");
    const msg = String(a.message || "");

    const setT = (id, v) => { const el = document.getElementById(id); if (el) el.textContent = v; };
    if (ip !== "—") { setT("socAttackerIp", ip); setT("dossierIp", ip); }
    if (loc !== "—") { setT("socAttackerLoc", loc); setT("dossierLoc", loc); }
    if (isp !== "—") {
      setT("socAttackerIsp", isp);
      setT("dossierIsp", isp);
      const asEl = document.getElementById("socAttackerAs");
      if (asEl) {
        asEl.textContent = meta.org || isp;
      }
    }
    setT("dossierRisk", a.level === "critical" ? "HIGH RISK (ACTIVE)" : "ELEVATED");

    let threatLabel = "Surface Telemetry";
    let defcon = "DEFCON 3 · MONITORING";
    let defconClass = "defcon-3";

    if (msg.includes("SQL") || meta.attack_type === "sql_injection" || meta.type === "sqli_attack") {
      threatLabel = "SQL Injection Event";
      defcon = "DEFCON 1 · CRITICAL INTRUSION";
      defconClass = "defcon-1";
      setT("socPayloadCode", meta.payload || "SQLi signature detected");
      setT("socTargetEndpoint", meta.endpoint || meta.target || "/lab/shop/product");
    } else if (msg.includes("XSS") || meta.attack_type === "xss") {
      threatLabel = "Cross-Site Scripting (XSS)";
      defcon = a.level === "critical" ? "DEFCON 1 · CRITICAL" : "DEFCON 2 · ELEVATED";
      defconClass = a.level === "critical" ? "defcon-1" : "defcon-2";
      setT("socPayloadCode", meta.payload || "XSS probe");
      setT("socTargetEndpoint", meta.endpoint || "/lab/shop/review");
    } else if (msg.includes("BRUTE") || msg.includes("INTRUSION ATTEMPT") || meta.type === "failed_login" || meta.type === "bruteforce_start") {
      threatLabel = "Authentication / Brute-Force";
      defcon = "DEFCON 2 · AUTH MONITORING";
      defconClass = "defcon-2";
      setT("socPayloadCode", "[Credential values redacted per security policy]");
      setT("socTargetEndpoint", "/api/login (Rate Limit & Lockout Guarded)");
    } else if (msg.includes("CANARY") || meta.type === "canary_hit") {
      threatLabel = "Canary Token Triggered";
      defcon = "DEFCON 1 · ATTRIBUTED THREAT";
      defconClass = "defcon-1";
      const cs = document.getElementById("socCanaryStatus");
      if (cs) { cs.textContent = "TRIGGERED"; cs.style.color = "#EF4444"; }
    }

    setT("socAttackType", threatLabel);
    setT("socDecoyStatus", securityIsolationTag());
    setT("attackerDeceptionBadge", "● MONITORING ACTIVE");
    const defconBadge = document.getElementById("socDefconBadge");
    if (defconBadge) { defconBadge.textContent = defcon; defconBadge.className = `defcon-badge ${defconClass}`; }

    if (meta.ack_number) {
      setT("socDpbStatus", meta.authorization_status || "PENDING_REVIEW");
      setT("socDpbAck", `Ref: ${meta.ack_number}`);
    }
    if (meta.platform) setT("socAttackerOs", meta.platform);
    if (meta.screen) setT("socAttackerScreen", meta.screen);
    if (meta.cores || meta.timezone) setT("socAttackerSpecs", `${meta.cores || "—"} Cores · ${meta.timezone || "—"}`);
  }

  function securityIsolationTag() {
    return document.querySelector('meta[name="lab-enabled"]')?.getAttribute("content") === "true"
      ? "LAB ISOLATED"
      : "PRODUCTION GUARD";
  }

  // Local HTML5 Canvas 2D Threat Activity Timeline (zero external Chart.js CDN)
  function drawThreatTimeline(points) {
    const canvas = document.getElementById("threatChart");
    if (!canvas) return;
    const ctx = canvas.getContext("2d");
    const w = canvas.width = canvas.parentElement?.clientWidth || 500;
    const h = canvas.height = 135;
    ctx.clearRect(0, 0, w, h);

    // Background grid
    ctx.strokeStyle = "rgba(148, 163, 184, 0.14)";
    ctx.lineWidth = 1;
    for (let g = 1; g <= 3; g++) {
      const y = (h - 24) * (g / 4) + 8;
      ctx.beginPath();
      ctx.moveTo(28, y);
      ctx.lineTo(w - 10, y);
      ctx.stroke();
    }

    const data = points.length > 0 ? points : [{ label: "Standby", val: 0 }];
    const maxVal = Math.max(4, ...data.map((d) => d.val));
    const padL = 32;
    const padR = 14;
    const padT = 14;
    const padB = 22;
    const chartW = Math.max(40, w - padL - padR);
    const chartH = Math.max(40, h - padT - padB);

    const coords = data.map((d, idx) => {
      const x = data.length === 1 ? padL + chartW / 2 : padL + (idx / (data.length - 1)) * chartW;
      const y = padT + chartH - (d.val / maxVal) * chartH;
      return { x, y, label: d.label, val: d.val };
    });

    if (coords.length > 1) {
      ctx.beginPath();
      ctx.moveTo(coords[0].x, padT + chartH);
      coords.forEach((c) => ctx.lineTo(c.x, c.y));
      ctx.lineTo(coords[coords.length - 1].x, padT + chartH);
      ctx.closePath();
      ctx.fillStyle = "rgba(239, 68, 68, 0.18)";
      ctx.fill();

      ctx.beginPath();
      coords.forEach((c, idx) => (idx === 0 ? ctx.moveTo(c.x, c.y) : ctx.lineTo(c.x, c.y)));
      ctx.strokeStyle = "#EF4444";
      ctx.lineWidth = 2;
      ctx.stroke();
    }

    coords.forEach((c) => {
      ctx.beginPath();
      ctx.arc(c.x, c.y, 3.2, 0, Math.PI * 2);
      ctx.fillStyle = "#EF4444";
      ctx.fill();
    });

    ctx.fillStyle = "#94A3B8";
    ctx.font = "10px monospace";
    ctx.fillText(String(maxVal), 4, padT + 8);
    ctx.fillText("0", 12, padT + chartH);
    if (coords.length > 0) {
      ctx.fillText(coords[0].label, padL, h - 5);
      if (coords.length > 1) {
        ctx.fillText(coords[coords.length - 1].label, Math.max(padL, w - 70), h - 5);
      }
    }
  }

  function initThreatChart(initialAlerts) {
    const threatAlerts = (initialAlerts || []).filter((a) => a.level === "critical" || a.level === "warning").slice(-15);
    let running = 0;
    timelineSeries = threatAlerts.map((a) => {
      running += 1;
      return {
        label: new Date((a.timestamp || Date.now() / 1000) * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }),
        val: running,
      };
    });
    drawThreatTimeline(timelineSeries);
  }

  function pushThreatPoint(alert) {
    const prev = timelineSeries.length ? timelineSeries[timelineSeries.length - 1].val : 0;
    const nowStr = new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
    timelineSeries.push({ label: nowStr, val: prev + (alert.level === "critical" ? 2 : 1) });
    if (timelineSeries.length > 15) timelineSeries.shift();
    drawThreatTimeline(timelineSeries);
  }

  // ---- Authenticated WebSocket Stream ----
  function setupAlertWebSocket() {
    const badge = document.getElementById("socStreamBadge");
    const textEl = document.getElementById("socStreamText");
    function setBadge(st) {
      if (!badge || !textEl) return;
      badge.className = `soc-stream-pill ${st}`;
      textEl.textContent = st === "online" ? "LIVE WSS STREAMING" : (st === "reconnecting" ? "RECONNECTING WSS…" : "WSS UNAUTHENTICATED");
    }

    const proto = location.protocol === "https:" ? "wss" : "ws";
    try {
      socWs = new WebSocket(`${proto}://${location.host}/ws/alerts`);
    } catch (e) {
      setBadge("reconnecting");
      scheduleWsReconnect();
      return;
    }

    socWs.onopen = () => {
      setBadge("online");
      wsReconnectAttempts = 0;
      if (pollingFallbackInterval) { clearInterval(pollingFallbackInterval); pollingFallbackInterval = null; }
    };
    socWs.onmessage = (evt) => {
      try { handleIncomingAlert(JSON.parse(evt.data)); } catch (e) {}
    };
    socWs.onerror = () => setBadge("reconnecting");
    socWs.onclose = (ev) => {
      if (ev && (ev.code === 4401 || ev.code === 4403)) {
        setBadge("offline");
        return;
      }
      setBadge("reconnecting");
      scheduleWsReconnect();
    };
  }

  function scheduleWsReconnect() {
    if (wsReconnectTimer) return;
    wsReconnectAttempts += 1;
    const delay = Math.min(2500 * wsReconnectAttempts, 12000);
    wsReconnectTimer = setTimeout(() => {
      wsReconnectTimer = null;
      setupAlertWebSocket();
    }, delay);
    if (!pollingFallbackInterval) pollingFallbackInterval = setInterval(refreshAlertsHttp, 4500);
  }

  function refreshAlertsHttp() {
    secFetch("/api/alerts").then((r) => (r.ok ? r.json() : [])).then((list) => {
      if (Array.isArray(list) && list.length > window.ALL_ALERTS.length) {
        list.slice(0, list.length - window.ALL_ALERTS.length).reverse().forEach(handleIncomingAlert);
      }
    }).catch(() => {});
  }

  function handleIncomingAlert(a) {
    if (!a || (a.id && window.ALL_ALERTS.some((x) => x.id === a.id))) return;
    window.ALL_ALERTS.unshift(a);
    const totalCountEl = document.getElementById("totalAlertsCount");
    if (totalCountEl) totalCountEl.textContent = String(window.ALL_ALERTS.length);
    renderAlertFeed();
    if (a.level === "critical" && !window._breachDetectedAt) {
      window._breachDetectedAt = a.timestamp || Math.floor(Date.now() / 1000);
    }
    try { updateSocAttackerCard(a); } catch (e) {}
    try { pushThreatPoint(a); } catch (e) {}
    try { pushNotifPanelItem(a); } catch (e) {}
    try { bumpNotifBadge(); } catch (e) {}

    const dot = document.getElementById("alertDot");
    const securityTab = document.getElementById("tab-security");
    if (dot && securityTab && securityTab.classList.contains("hidden")) dot.classList.add("show");
    if (String(a.message || "").includes("BREACH REPORT")) renderSubmittedReports();
  }

  // ---- Submitted Reports + DPO Authorization (XSS-safe DOM creation) ----
  function renderSubmittedReports() {
    const box = document.getElementById("submittedReports");
    if (!box) return;
    secFetch("/api/submitted-reports")
      .then((r) => (r.ok ? r.json() : []))
      .then((list) => {
        box.innerHTML = "";
        if (!Array.isArray(list) || list.length === 0) {
          const p = document.createElement("p");
          p.className = "muted small";
          p.style.cssText = "text-align:center;padding:20px 0;";
          p.textContent = "No breach drafts or filings on record.";
          box.appendChild(p);
          return;
        }
        list.forEach((r) => {
          const t = new Date((r.submitted_at || 0) * 1000).toLocaleString();
          const div = document.createElement("div");
          div.className = "alert-item alert-critical";
          div.style.marginBottom = "8px";

          const body = document.createElement("span");
          body.className = "alert-body";
          const tsEl = document.createElement("span");
          tsEl.className = "alert-time";
          tsEl.textContent = t;

          const title = document.createElement("strong");
          title.textContent = ` ${(r.stage || "draft").toUpperCase()} · ${r.incident_id || ""} (${r.authorization_status || "PENDING_REVIEW"})`;

          const actions = document.createElement("div");
          actions.style.cssText = "margin-top:6px;display:flex;gap:8px;align-items:center;flex-wrap:wrap;";

          const dlLink = document.createElement("a");
          dlLink.href = "/api/submitted-reports/" + encodeURIComponent(r.filename || "");
          dlLink.target = "_blank";
          dlLink.className = "btn btn-outline btn-sm";
          dlLink.style.cssText = "padding:3px 8px;font-size:0.75rem;";
          dlLink.textContent = "Download PDF";

          const dpbLink = document.createElement("a");
          dpbLink.href = "/dpb/submission/" + encodeURIComponent(r.ack_number || "");
          dpbLink.target = "_blank";
          dpbLink.className = "btn btn-dark btn-sm";
          dpbLink.style.cssText = "padding:3px 8px;font-size:0.75rem;";
          dpbLink.textContent = `DPB Ref: ${r.ack_number || ""}`;

          actions.appendChild(dlLink);
          actions.appendChild(dpbLink);

          if ((r.authorization_status || "PENDING_REVIEW") === "PENDING_REVIEW" && ["Administrator", "Security Lead"].includes(window.CURRENT_USER_ROLE)) {
            const authBtn = document.createElement("button");
            authBtn.type = "button";
            authBtn.className = "btn btn-primary btn-sm";
            authBtn.style.cssText = "padding:3px 8px;font-size:0.75rem;";
            authBtn.textContent = "Authorize Filing";
            authBtn.addEventListener("click", async () => {
              const res = await secFetch(`/api/submitted-reports/${encodeURIComponent(r.ack_number)}/authorize`, {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ filing_notes: "Authorized via SOC console" }),
              });
              const d = await res.json().catch(() => ({}));
              if (res.ok && d.ok) {
                showToast(`Authorized ${r.ack_number}`);
                renderSubmittedReports();
              } else {
                showToast(d.detail || "Re-authentication required to authorize filing.");
                if (res.status === 403) openModalById("reauthModal");
              }
            });
            actions.appendChild(authBtn);
          }

          body.appendChild(tsEl);
          body.appendChild(title);
          body.appendChild(actions);
          div.appendChild(body);
          box.appendChild(div);
        });
      })
      .catch(() => {});
  }

  // Lab test vectors (only shown when lab_enabled & privileged role)
  document.getElementById("socSimBtn")?.addEventListener("click", (e) => {
    e.stopPropagation();
    document.getElementById("socSimMenu")?.classList.toggle("hidden");
  });

  document.querySelectorAll(".js-sim-event-btn").forEach((btn) => {
    btn.addEventListener("click", async () => {
      document.getElementById("socSimMenu")?.classList.add("hidden");
      const type = btn.getAttribute("data-sim-event");
      const res = await secFetch("/api/attacker-session-event", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          event: type,
          user: "lab_operator",
          tool: "Authorized Lab Vector",
          payload: type === "sqli_attack" ? "' OR 1=1--" : type,
          target: "/lab/shop/product",
        }),
      });
      if (res.ok) showToast(`Lab vector dispatched: ${type}`);
      else showToast("Lab endpoint unavailable.");
    });
  });

  // Reset telemetry (POST + CSRF + Admin + Re-auth)
  document.getElementById("resetSocBtn")?.addEventListener("click", async () => {
    if (!confirm("Reset runtime incident telemetry and alerts?")) return;
    const res = await secFetch("/api/reset-demo", { method: "POST" });
    const d = await res.json().catch(() => ({}));
    if (res.ok && d.ok) {
      window.ALL_ALERTS = [];
      timelineSeries = [];
      window._breachDetectedAt = null;
      document.getElementById("totalAlertsCount").textContent = "0";
      renderAlertFeed();
      renderSubmittedReports();
      drawThreatTimeline([]);
      showToast("Runtime telemetry reset cleanly (audit trail preserved).");
    } else {
      showToast(d.detail || "Reset requires recent re-authentication.");
      if (res.status === 403) openModalById("reauthModal");
    }
  });

  // ---- Statutory 72-hr Clock ----
  function init72HourClock() {
    const hEl = document.getElementById("clockHours");
    const mEl = document.getElementById("clockMins");
    const sEl = document.getElementById("clockSecs");
    if (!hEl || !mEl || !sEl) return;
    function renderClock() {
      if (!window._breachDetectedAt) { hEl.textContent = "72"; mEl.textContent = "00"; sEl.textContent = "00"; return; }
      const elapsed = Math.max(0, Math.floor(Date.now() / 1000 - window._breachDetectedAt));
      const rem = Math.max(0, 72 * 3600 - elapsed);
      hEl.textContent = String(Math.floor(rem / 3600)).padStart(2, "0");
      mEl.textContent = String(Math.floor((rem % 3600) / 60)).padStart(2, "0");
      sEl.textContent = String(rem % 60).padStart(2, "0");
    }
    renderClock();
    setInterval(renderClock, 1000);
  }

  // ---- Forensic Modal ----
  function openForensicModal(a) {
    const modal = document.getElementById("forensicModal");
    if (!modal) return;
    const meta = a.meta || {};
    const setT = (id, v) => { const el = document.getElementById(id); if (el) el.textContent = v; };
    const lvl = document.getElementById("fmThreatLevel");
    if (lvl) {
      lvl.textContent = a.level === "critical" ? "CRITICAL THREAT" : "SECURITY EVENT";
      lvl.className = a.level === "critical" ? "status-pill status-cancelled" : "status-pill status-shipped";
    }
    setT("fmIp", meta.ip || meta.attacker_ip || "—");
    setT("fmIsp", meta.isp || meta.attacker_isp || "—");
    setT("fmLoc", meta.city && meta.country ? `${meta.city}, ${meta.country}` : (meta.country || meta.city || "—"));
    setT("fmTime", new Date((a.timestamp || Date.now() / 1000) * 1000).toLocaleString());
    setT("fmOs", meta.platform || "—");
    setT("fmScreen", meta.screen || "—");
    setT("fmCores", meta.cores ? `${meta.cores} Cores` : "—");
    setT("fmTimezone", meta.timezone || "—");
    setT("fmPayload", meta.payload || a.message || "—");
    setT("fmAckId", meta.ack_number || "None");
    const link = document.getElementById("fmDpbLink");
    if (link) link.href = meta.ack_number ? `/dpb/submission/${encodeURIComponent(meta.ack_number)}` : "/dpb";
    modal.classList.remove("hidden");
  }
  window.openForensicModal = openForensicModal;

  function closeModalById(id) {
    const el = document.getElementById(id);
    if (el) { el.classList.add("hidden"); el.style.display = ""; }
  }
  function openModalById(id) {
    const el = document.getElementById(id);
    if (el) { el.classList.remove("hidden"); }
  }

  document.getElementById("closeForensicModalBtn")?.addEventListener("click", () => closeModalById("forensicModal"));
  document.getElementById("closeForensicFooterBtn")?.addEventListener("click", () => closeModalById("forensicModal"));
  document.getElementById("closeDocReaderBtn")?.addEventListener("click", () => closeModalById("docReaderModal"));

  // Report PDF Generation
  async function generateAndDownloadPdf() {
    const msg = document.getElementById("reportMsg");
    if (msg) { msg.textContent = "Generating DPDP breach PDF…"; msg.className = "msg"; }
    try {
      const res = await secFetch("/api/report", { method: "POST" });
      if (!res.ok) {
        const j = await res.json().catch(() => ({}));
        if (msg) { msg.textContent = j.detail || "Permission denied."; msg.className = "msg error"; }
        return;
      }
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = "DPDP_Breach_Report.pdf";
      a.click();
      URL.revokeObjectURL(url);
      if (msg) { msg.textContent = "PDF downloaded."; msg.className = "msg"; }
    } catch (err) {
      if (msg) { msg.textContent = "Download failed: " + err.message; msg.className = "msg error"; }
    }
  }
  document.getElementById("reportBtn")?.addEventListener("click", generateAndDownloadPdf);
  document.querySelectorAll(".js-download-pdf-btn").forEach((b) => b.addEventListener("click", generateAndDownloadPdf));

  // ---- Orders Create & Delete (XSS-safe DOM builders) ----
  function openOrderModal() {
    const modal = document.getElementById("addOrderModal");
    if (modal) {
      modal.classList.remove("hidden");
      modal.style.setProperty("display", "flex", "important");
      setTimeout(() => document.getElementById("ordCustomer")?.focus(), 80);
    }
  }
  function closeOrderModal() {
    const modal = document.getElementById("addOrderModal");
    if (modal) { modal.classList.add("hidden"); modal.style.display = "none"; }
  }
  document.querySelectorAll(".js-open-order-modal").forEach((b) => b.addEventListener("click", openOrderModal));
  document.getElementById("closeAddOrderModal")?.addEventListener("click", closeOrderModal);
  document.getElementById("cancelAddOrderModal")?.addEventListener("click", closeOrderModal);

  function buildOrderRowElement(r) {
    const tr = document.createElement("tr");
    tr.dataset.status = r.status || "Processing";
    tr.dataset.search = `${String(r.customer_name || "").toLowerCase()} ${String(r.order_id || "").toLowerCase()}`;
    tr.dataset.value = String(r.order_value || 0);

    const tdId = document.createElement("td");
    tdId.className = "mono";
    tdId.textContent = r.order_id || "";

    const tdCust = document.createElement("td");
    const custWrap = document.createElement("div");
    custWrap.className = "cust-cell";
    const av = document.createElement("span");
    av.className = "cust-avatar";
    av.textContent = (String(r.customer_name || "?").trim()[0] || "?").toUpperCase();
    custWrap.appendChild(av);
    custWrap.appendChild(document.createTextNode(" " + String(r.customer_name || "")));
    tdCust.appendChild(custWrap);

    const makeTd = (val, cls = "") => {
      const td = document.createElement("td");
      if (cls) td.className = cls;
      td.textContent = val || "—";
      return td;
    };

    const tdStatus = document.createElement("td");
    const pill = document.createElement("span");
    const stLower = String(r.status || "processing").toLowerCase().replace(/[^a-z]/g, "");
    pill.className = `status-pill status-${stLower}`;
    pill.textContent = r.status || "Processing";
    tdStatus.appendChild(pill);

    const tdVal = makeTd("₹" + Number(r.order_value || 0).toLocaleString("en-IN"), "mono");

    const tdAct = document.createElement("td");
    tdAct.style.textAlign = "right";
    const delBtn = document.createElement("button");
    delBtn.className = "btn-delete-order";
    delBtn.setAttribute("data-order-id", r.order_id || "");
    delBtn.title = "Delete Order";
    delBtn.style.cssText = "background:none; border:none; color:var(--text-muted); cursor:pointer; padding:4px 8px; border-radius:4px;";
    delBtn.textContent = "Delete";
    tdAct.appendChild(delBtn);

    tr.append(
      tdId, tdCust,
      makeTd(r.phone_display || "—", "mono"),
      makeTd(r.email_display || "—"),
      makeTd(r.aadhaar_display || "—", "mono"),
      makeTd(r.pan_display || "—", "mono"),
      makeTd(r.card_display || "—", "mono"),
      makeTd(r.address || "—"),
      makeTd(r.item || "—"),
      tdStatus, tdVal, tdAct
    );
    return tr;
  }

  function updateOrderStatsDisplay() {
    const tbody = document.querySelector("#ordersTable tbody");
    const rows = Array.from(tbody ? tbody.querySelectorAll("tr:not(.empty-state-row)") : []);
    const count = rows.length;
    const tc = document.getElementById("tableCount");
    if (tc) tc.textContent = `${count} records`;

    const statCards = document.querySelectorAll("#tab-orders .stats-row .stat-card");
    if (statCards[0]?.querySelector(".stat-num")) statCards[0].querySelector(".stat-num").textContent = String(count);

    let totalVal = 0;
    let delivered = 0;
    rows.forEach((r) => {
      totalVal += parseFloat(r.dataset.value) || 0;
      if (r.dataset.status === "Delivered") delivered += 1;
    });
    if (statCards[1]?.querySelector(".stat-num")) statCards[1].querySelector(".stat-num").textContent = `₹${totalVal.toLocaleString("en-IN")}`;
    if (statCards[2]?.querySelector(".stat-num")) {
      const rate = count > 0 ? ((delivered / count) * 100).toFixed(1) : "0";
      statCards[2].querySelector(".stat-num").textContent = `${rate}%`;
      const trend = statCards[2].querySelector(".stat-trend");
      if (trend) trend.textContent = `${delivered} of ${count} delivered`;
    }
  }

  document.getElementById("addOrderForm")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    const saveBtn = document.getElementById("saveAddOrderBtn");
    if (saveBtn) { saveBtn.disabled = true; saveBtn.textContent = "Saving..."; }
    const payload = {
      customer_name: (document.getElementById("ordCustomer")?.value || "").trim(),
      email: (document.getElementById("ordEmail")?.value || "").trim(),
      phone: (document.getElementById("ordPhone")?.value || "").trim(),
      item: (document.getElementById("ordItem")?.value || "").trim() || "Standard Order Item",
      order_value: Math.max(0, parseFloat(document.getElementById("ordValue")?.value || "0") || 0),
      status: document.getElementById("ordStatus")?.value || "Delivered",
      card_last4: (document.getElementById("ordCard")?.value || "").trim(),
      aadhaar: (document.getElementById("ordAadhaar")?.value || "").trim(),
      pan: (document.getElementById("ordPan")?.value || "").trim(),
      address: (document.getElementById("ordAddress")?.value || "").trim(),
    };
    try {
      const res = await secFetch("/api/orders", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      const d = await res.json().catch(() => ({}));
      if (res.ok && d.ok && d.record) {
        const tbody = document.querySelector("#ordersTable tbody");
        tbody?.querySelector(".empty-state-row")?.remove();
        tbody?.insertBefore(buildOrderRowElement(d.record), tbody.firstChild);
        updateOrderStatsDisplay();
        window.refreshOrdersFilter?.();
        closeOrderModal();
        e.target.reset();
        showToast(`Order ${d.record.order_id} added.`);
      } else {
        showToast(d.detail || d.error || "Unable to save order.");
      }
    } finally {
      if (saveBtn) { saveBtn.disabled = false; saveBtn.textContent = "Save Customer Order"; }
    }
  });

  document.getElementById("ordersTable")?.addEventListener("click", async (e) => {
    const btn = e.target.closest(".btn-delete-order");
    if (!btn) return;
    const orderId = btn.getAttribute("data-order-id");
    if (!orderId || !confirm(`Delete order ${orderId}?`)) return;
    const res = await secFetch(`/api/orders/${encodeURIComponent(orderId)}`, { method: "DELETE" });
    const d = await res.json().catch(() => ({}));
    if (res.ok && d.ok) {
      btn.closest("tr")?.remove();
      updateOrderStatsDisplay();
      window.refreshOrdersFilter?.();
      showToast(`Order ${orderId} deleted.`);
    } else {
      showToast(d.detail || d.error || "Permission denied.");
    }
  });

  // ---- Hardware Controls & Virtual OLED Mirror ----
  document.getElementById("hwTestBtn")?.addEventListener("click", async () => {
    const res = await secFetch("/api/hardware/trigger-test", { method: "POST" });
    const d = await res.json().catch(() => ({}));
    showToast(res.ok ? "Hardware test frame sent." : (d.detail || "Hardware test unauthorized."));
  });
  document.getElementById("hwSilenceBtn")?.addEventListener("click", async () => {
    const res = await secFetch("/api/hardware/silence", { method: "POST" });
    showToast(res.ok ? "Alarm silenced." : "Unauthorized.");
  });
  document.getElementById("hwMuteBtn")?.addEventListener("click", async () => {
    const res = await secFetch("/api/hardware/mute", { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}" });
    const d = await res.json().catch(() => ({}));
    showToast(res.ok ? (d.muted ? "Buzzer muted." : "Buzzer unmuted.") : "Unauthorized.");
  });

  (function setupHardwareMirror() {
    const SEV = {
      C: { name: "!! ATTACK !!", bg: "#f87171", fg: "#1b0000" },
      W: { name: "PROBE / WARN", bg: "#fbbf24", fg: "#241a00" },
      R: { name: "REPORT FILED", bg: "#34d399", fg: "#00241a" },
      T: { name: "SELF TEST", bg: "#38bdf8", fg: "#001824" },
    };
    let blink = false;
    function renderOled(hw) {
      const body = document.getElementById("oledBody");
      if (!body) return;
      const m = hw.mirror || {};
      const f = m.frame;
      const led = document.getElementById("ledRed");
      const grn = document.getElementById("ledGreen");
      const buz = document.getElementById("buzIcon");
      const header = document.getElementById("oledHeader");
      const sevEl = document.getElementById("oledSev");
      const cntEl = document.getElementById("oledCount");

      if (led) {
        if (m.led === "blink") { led.style.background = blink ? "#ef4444" : "#3f1d1d"; led.style.boxShadow = blink ? "0 0 16px 4px #ef4444" : "none"; }
        else if (m.led === "solid") { led.style.background = "#ef4444"; led.style.boxShadow = "0 0 16px 4px #ef4444"; }
        else { led.style.background = "#3f1d1d"; led.style.boxShadow = "none"; }
      }
      if (grn) {
        const armed = !hw.alarm_active;
        grn.style.background = armed ? "#22c55e" : "#14532d";
        grn.style.boxShadow = armed ? "0 0 10px 2px #22c55e" : "none";
      }
      if (buz) { buz.style.opacity = m.buzzer ? "1" : "0.3"; buz.textContent = hw.muted ? "🔇" : (m.buzzer ? "🔊" : "🔈"); }

      if (!f) {
        if (header) header.style.background = "#38bdf8";
        if (sevEl) { sevEl.style.color = "#0f172a"; sevEl.textContent = "TRAPWIRE"; }
        if (cntEl) cntEl.textContent = "";
        body.style.color = "#38bdf8";
        body.textContent = "  SOC ALERT NODE\n\n  " + (hw.muted ? "ARMED (muted)" : "ARMED — monitoring");
        return;
      }
      const s = SEV[f.sev] || SEV.C;
      if (header) header.style.background = s.bg;
      if (sevEl) { sevEl.style.color = s.fg; sevEl.textContent = s.name; }
      if (cntEl) { cntEl.style.color = s.fg; cntEl.textContent = "#" + (f.count || 0); }
      body.style.color = f.sev === "C" ? "#fca5a5" : "#7dd3fc";
      const trunc = (v, n) => (v && v.length > n ? v.slice(0, n - 1) + "…" : (v || ""));
      body.textContent = [
        "Type: " + trunc(f.type, 16),
        "IP  : " + trunc(f.ip, 16),
        "Host: " + trunc(f.loc || "local", 16),
        "Time: " + trunc(f.time, 16),
      ].join("\n");
    }

    async function poll() {
      blink = !blink;
      if (document.getElementById("virtOled")) {
        try {
          const r = await secFetch("/api/hardware/status");
          if (r.ok) {
            const d = await r.json();
            if (d?.hardware) {
              renderOled(d.hardware);
              const tag = document.getElementById("espConnTag");
              if (tag) tag.textContent = d.hardware.enabled ? (d.hardware.connected ? "ESP32: ● connected" : "ESP32: ○ mirror live") : "ESP32: disabled";
              const st = document.getElementById("hwNodeState");
              const n0 = (d.nodes || [])[0] || {};
              if (st) st.textContent = n0.status || "WAITING";
            }
          }
        } catch (e) {}
      }
      setTimeout(poll, 1200);
    }
    poll();
  })();

  // ==========================================================================
  // SECURITY ADMIN TAB, ACCOUNT MFA MODAL, STEP-UP REAUTH & DPDP WORKFLOWS
  // ==========================================================================
  document.getElementById("openAccountSecurityBtn")?.addEventListener("click", () => openModalById("accountSecurityModal"));
  document.getElementById("closeAccountSecurityModal")?.addEventListener("click", () => closeModalById("accountSecurityModal"));
  document.getElementById("secReauthOpenBtn")?.addEventListener("click", () => openModalById("reauthModal"));
  document.getElementById("closeReauthModal")?.addEventListener("click", () => closeModalById("reauthModal"));

  document.getElementById("reauthForm")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    const msg = document.getElementById("reauthMsg");
    const res = await secFetch("/api/auth/reauth", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        password: document.getElementById("reauthPassInput").value,
        mfa_code: document.getElementById("reauthOtpInput").value.trim() || null,
      }),
    });
    const d = await res.json().catch(() => ({}));
    if (res.ok && d.ok) {
      msg.textContent = "Step-up verification succeeded for 5 minutes.";
      msg.className = "msg";
      e.target.reset();
      setTimeout(() => closeModalById("reauthModal"), 500);
    } else {
      msg.textContent = d.detail || "Re-authentication failed.";
      msg.className = "msg error";
    }
  });

  document.getElementById("mfaStartEnrollForm")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    const msg = document.getElementById("accountSecMsg");
    const res = await secFetch("/api/auth/mfa/enroll", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ current_password: document.getElementById("mfaEnrollPass").value }),
    });
    const d = await res.json().catch(() => ({}));
    if (res.ok && d.ok) {
      document.getElementById("mfaQrBox")?.classList.remove("hidden");
      const wrap = document.getElementById("mfaQrSvgWrap");
      if (wrap) {
        wrap.textContent = "";
        try {
          const doc = new DOMParser().parseFromString(String(d.qr_svg || ""), "image/svg+xml");
          const svgEl = doc.documentElement;
          if (svgEl && svgEl.nodeName.toLowerCase() === "svg") {
            wrap.appendChild(document.importNode(svgEl, true));
          }
        } catch (e) {}
      }
      document.getElementById("mfaSecretText").textContent = d.secret || "";
      msg.textContent = "Scan QR with your authenticator app and enter a 6-digit code to activate MFA.";
      msg.className = "msg";
    } else {
      msg.textContent = d.detail || "Unable to start MFA enrollment.";
      msg.className = "msg error";
    }
  });

  document.getElementById("mfaConfirmEnrollForm")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    const msg = document.getElementById("accountSecMsg");
    const res = await secFetch("/api/auth/mfa/confirm", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ code: document.getElementById("mfaConfirmCode").value.trim() }),
    });
    const d = await res.json().catch(() => ({}));
    if (res.ok && d.ok) {
      document.getElementById("mfaRecoveryBox")?.classList.remove("hidden");
      document.getElementById("mfaRecoveryPre").textContent = (d.recovery_codes || []).join("\n");
      msg.textContent = "MFA enabled cleanly! Save recovery codes offline immediately.";
      msg.className = "msg";
    } else {
      msg.textContent = d.detail || "Invalid TOTP code.";
      msg.className = "msg error";
    }
  });

  document.getElementById("changePasswordForm")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    const msg = document.getElementById("accountSecMsg");
    const res = await secFetch("/api/auth/change-password", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        current_password: document.getElementById("cpCurrent").value,
        new_password: document.getElementById("cpNew").value,
      }),
    });
    const d = await res.json().catch(() => ({}));
    if (d.csrf_token) setCsrfToken(d.csrf_token);
    if (res.ok && d.ok) {
      e.target.reset();
      msg.textContent = `Password rotated. ${d.revoked_sessions || 0} other session(s) revoked.`;
      msg.className = "msg";
    } else {
      msg.textContent = d.detail || "Unable to change password.";
      msg.className = "msg error";
    }
  });

  async function loadSecurityAdminOverview() {
    const res = await secFetch("/api/security/overview");
    if (!res.ok) return;
    const d = await res.json();
    const cfg = d.config || {};
    const iso = d.lab_isolation || {};
    const dep = d.dependency_scan || {};

    const envTag = document.getElementById("secEnvModeTag");
    if (envTag) envTag.textContent = String(cfg.env_mode || "dev").toUpperCase();

    const cfgEl = document.getElementById("secConfigSummary");
    if (cfgEl) {
      cfgEl.textContent = "";
      const dbh = d.db_health || {};
      const ach = d.audit_chain || {};
      const st = d.statuses || {};
      const mon = d.monitoring || {};
      const sast = d.sast_scan || {};
      [
        `Database Engine State: ${st.database || (dbh.ok ? "Pending verification" : "Unavailable")} (${dbh.engine || "unknown"})`,
        `Secrets Configuration: ${st.secrets || (cfg.secret_configured ? "Verified" : "Not configured")}`,
        `SQLite Prod Fallback Blocked: ${!cfg.sqlite_fallback_allowed ? "Verified" : "Pending verification (non-prod mode)"}`,
        `Audit Log Integrity (${ach.mode || "HMAC-SHA256"}): ${st.audit_chain || (ach.ok ? "Verified" : "Failed")} (${ach.checked || 0} entries, broken=${(ach.broken_ids || []).length})`,
        `Dependency SCA Scan: ${dep.state || "Pending verification"} — ${dep.status_text || ""}`,
        `Static Analysis (SAST): ${sast.state || "Pending verification"} — ${sast.status_text || ""}`,
        `Honeypot Lab Isolation: ${st.honeypot_isolation || (iso.lab_enabled ? "Pending verification" : "Disabled")}`,
        `Live Monitoring (24h): AuthFailures=${mon.auth_failures_24h || 0} | Lockouts=${mon.lockouts_24h || 0} | RateBlocks=${mon.rate_limit_blocks_24h || 0} | HwRejects=${mon.hardware_rejections_24h || 0} | ActiveWS=${mon.active_ws_streams || 0}`,
      ].forEach((line) => {
        const p = document.createElement("div");
        p.textContent = line;
        cfgEl.appendChild(p);
      });
    }

    const depEl = document.getElementById("secDepScanSummary");
    if (depEl) depEl.textContent = dep.status_text || "Pending verification: run pip-audit / bandit via CI.";

    const devBody = document.getElementById("secDevicesBody");
    const devs = d.hardware_devices || [];
    if (document.getElementById("secDevicesCount")) document.getElementById("secDevicesCount").textContent = String(devs.length);
    if (devBody) {
      devBody.textContent = "";
      devs.forEach((dv) => {
        const tr = document.createElement("tr");
        [dv.device_id, dv.device_name, (dv.token_prefix || "—") + "…", dv.allowed_ip || "Any", dv.status].forEach((v) => {
          const td = document.createElement("td");
          td.textContent = String(v || "—");
          tr.appendChild(td);
        });
        const tdAct = document.createElement("td");
        tdAct.style.textAlign = "right";
        if (dv.status === "ACTIVE") {
          const rotBtn = document.createElement("button");
          rotBtn.className = "btn btn-outline btn-sm";
          rotBtn.textContent = "Rotate";
          rotBtn.style.marginRight = "6px";
          rotBtn.addEventListener("click", async () => {
            const rr = await secFetch(`/api/hardware/devices/${encodeURIComponent(dv.device_id)}/rotate`, { method: "POST" });
            const rj = await rr.json().catch(() => ({}));
            if (rr.ok && rj.device) {
              const banner = document.getElementById("deviceSecretBanner");
              if (banner) {
                banner.textContent = `One-Time Device Token for ${dv.device_id} (save immediately — shown once): ${rj.device.device_token}`;
                banner.classList.remove("hidden");
              }
              showToast(`Rotated key (prefix ${rj.device.token_prefix}). Copy token from banner now.`);
              loadSecurityAdminOverview();
            } else { showToast(rj.detail || "Re-auth required."); if (rr.status === 403) openModalById("reauthModal"); }
          });
          const revBtn = document.createElement("button");
          revBtn.className = "btn btn-dark btn-sm";
          revBtn.textContent = "Revoke";
          revBtn.addEventListener("click", async () => {
            const rr = await secFetch(`/api/hardware/devices/${encodeURIComponent(dv.device_id)}/revoke`, { method: "POST" });
            const rj = await rr.json().catch(() => ({}));
            if (rr.ok) { showToast("Device credential revoked."); loadSecurityAdminOverview(); }
            else { showToast(rj.detail || "Re-auth required."); if (rr.status === 403) openModalById("reauthModal"); }
          });
          tdAct.append(rotBtn, revBtn);
        }
        tr.appendChild(tdAct);
        devBody.appendChild(tr);
      });
    }

    const settings = d.settings || {};
    if (document.getElementById("retLogDays")) document.getElementById("retLogDays").value = settings.retention_log_days || "180";
    if (document.getElementById("retOrderDays")) document.getElementById("retOrderDays").value = settings.retention_order_days || "365";
    document.querySelectorAll(".js-setting-toggle").forEach((chk) => {
      const k = chk.getAttribute("data-setting-key");
      if (k && settings[k] !== undefined) chk.checked = settings[k] === "true";
    });

    // Sessions table
    const sessBody = document.getElementById("secSessionsBody");
    const sessions = d.sessions || [];
    if (document.getElementById("secSessionsCount")) document.getElementById("secSessionsCount").textContent = String(sessions.length);
    if (sessBody) {
      sessBody.innerHTML = "";
      sessions.forEach((s) => {
        const tr = document.createElement("tr");
        [s.username, s.role, s.ip_address, s.mfa_verified ? "Verified" : "Pending/Off"].forEach((v) => {
          const td = document.createElement("td");
          td.textContent = String(v || "—");
          tr.appendChild(td);
        });
        const tdAct = document.createElement("td");
        tdAct.style.textAlign = "right";
        const btn = document.createElement("button");
        btn.className = "btn btn-dark btn-sm";
        btn.textContent = "Revoke";
        btn.addEventListener("click", async () => {
          const r = await secFetch(`/api/security/sessions/${encodeURIComponent(s.session_id_hash)}/revoke`, { method: "POST" });
          const j = await r.json().catch(() => ({}));
          if (r.ok) { showToast("Session revoked."); loadSecurityAdminOverview(); }
          else { showToast(j.detail || "Re-auth required."); if (r.status === 403) openModalById("reauthModal"); }
        });
        tdAct.appendChild(btn);
        tr.appendChild(tdAct);
        sessBody.appendChild(tr);
      });
    }

    // Canary tokens
    const canBody = document.getElementById("secCanaryBody");
    const canaries = d.canary_tokens || [];
    if (document.getElementById("secCanaryCount")) document.getElementById("secCanaryCount").textContent = String(canaries.length);
    if (canBody) {
      canBody.innerHTML = "";
      canaries.forEach((c) => {
        const tr = document.createElement("tr");
        [String(c.token || "").slice(0, 12) + "…", c.purpose, String(c.hit_count || 0), c.active ? "ACTIVE" : "REVOKED/EXP"].forEach((v) => {
          const td = document.createElement("td");
          td.textContent = String(v || "—");
          tr.appendChild(td);
        });
        const tdAct = document.createElement("td");
        tdAct.style.textAlign = "right";
        if (c.active) {
          const btn = document.createElement("button");
          btn.className = "btn btn-dark btn-sm";
          btn.textContent = "Revoke";
          btn.addEventListener("click", async () => {
            const r = await secFetch(`/api/canary-tokens/${encodeURIComponent(c.token)}`, { method: "DELETE" });
            if (r.ok) { showToast("Canary token revoked."); loadSecurityAdminOverview(); }
          });
          tdAct.appendChild(btn);
        }
        tr.appendChild(tdAct);
        canBody.appendChild(tr);
      });
    }

    // Audit logs
    const audBody = document.getElementById("secAuditBody");
    const audits = d.audit_logs || [];
    if (document.getElementById("secAuditCount")) document.getElementById("secAuditCount").textContent = String(audits.length);
    if (audBody) {
      audBody.innerHTML = "";
      audits.slice(0, 40).forEach((l) => {
        const tr = document.createElement("tr");
        [
          new Date((l.created_at || 0) * 1000).toLocaleTimeString(),
          l.actor_username || l.ip_address || "system",
          l.event_type,
          l.target || "—",
          l.outcome,
        ].forEach((v) => {
          const td = document.createElement("td");
          td.textContent = String(v || "");
          tr.appendChild(td);
        });
        audBody.appendChild(tr);
      });
    }

    // Rate limit events
    const rlBody = document.getElementById("secRateLimitBody");
    const rls = d.rate_limit_events || [];
    if (document.getElementById("secRateLimitCount")) document.getElementById("secRateLimitCount").textContent = String(rls.length);
    if (rlBody) {
      rlBody.innerHTML = "";
      rls.slice(0, 30).forEach((ev) => {
        const tr = document.createElement("tr");
        [new Date((ev.created_at || 0) * 1000).toLocaleTimeString(), ev.bucket, ev.endpoint, ev.ip_address].forEach((v) => {
          const td = document.createElement("td");
          td.textContent = String(v || "");
          tr.appendChild(td);
        });
        rlBody.appendChild(tr);
      });
    }
  }

  document.getElementById("secRefreshBtn")?.addEventListener("click", () => { loadSecurityAdminOverview(); loadPrivacyRequests(); });

  document.getElementById("secRetentionBtn")?.addEventListener("click", async () => {
    const res = await secFetch("/api/security/retention/run", { method: "POST" });
    const d = await res.json().catch(() => ({}));
    if (res.ok && d.ok) showToast(`Retention cleanup complete: ${JSON.stringify(d.pruned)}`);
    else { showToast(d.detail || "Re-authentication required."); if (res.status === 403) openModalById("reauthModal"); }
  });

  document.getElementById("retentionPolicyForm")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    const res = await secFetch("/api/security/settings", {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        retention_log_days: parseInt(document.getElementById("retLogDays").value, 10),
        retention_order_days: parseInt(document.getElementById("retOrderDays").value, 10),
      }),
    });
    const d = await res.json().catch(() => ({}));
    if (res.ok && d.ok) showToast("Retention policy saved.");
    else { showToast(d.detail || "Re-auth / Admin required."); if (res.status === 403) openModalById("reauthModal"); }
  });

  document.querySelectorAll(".js-setting-toggle").forEach((chk) => {
    chk.addEventListener("change", async () => {
      const k = chk.getAttribute("data-setting-key");
      const res = await secFetch("/api/security/settings", {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ [k]: chk.checked }),
      });
      if (!res.ok) {
        chk.checked = !chk.checked;
        showToast("Admin permission + recent re-auth required to update policies.");
        if (res.status === 403) openModalById("reauthModal");
      } else {
        showToast("Security policy persisted.");
      }
    });
  });

  document.getElementById("registerDeviceForm")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    const res = await secFetch("/api/hardware/devices", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        device_id: document.getElementById("devIdInput").value.trim(),
        device_name: document.getElementById("devNameInput").value.trim(),
        allowed_ip: document.getElementById("devIpInput").value.trim(),
      }),
    });
    const d = await res.json().catch(() => ({}));
    if (res.ok && d.ok) {
      e.target.reset();
      const banner = document.getElementById("deviceSecretBanner");
      if (banner && d.device?.device_token) {
        banner.textContent = `One-Time Device Token for ${d.device.device_id} (save immediately — shown once): ${d.device.device_token}`;
        banner.classList.remove("hidden");
      }
      showToast(`Device '${d.device.device_id}' registered (prefix ${d.device.token_prefix}).`);
      loadSecurityAdminOverview();
    } else {
      showToast(d.detail || "Re-authentication / hardware:manage required.");
      if (res.status === 403) openModalById("reauthModal");
    }
  });

  document.getElementById("createCanaryForm")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    const res = await secFetch("/api/canary-tokens", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        purpose: document.getElementById("canaryPurposeInput").value.trim(),
        ttl_hours: parseInt(document.getElementById("canaryTtlInput").value || "24", 10),
      }),
    });
    const d = await res.json().catch(() => ({}));
    if (res.ok && d.ok) {
      e.target.reset();
      showToast("CSPRNG canary token minted.");
      loadSecurityAdminOverview();
    } else {
      showToast(d.detail || "Unable to create canary token.");
      if (res.status === 403) openModalById("reauthModal");
    }
  });

  async function loadPrivacyRequests() {
    const tbody = document.getElementById("dpdpRequestsBody");
    if (!tbody) return;
    const res = await secFetch("/api/privacy/requests");
    if (!res.ok) return;
    const d = await res.json();
    tbody.innerHTML = "";
    (d.requests || []).forEach((r) => {
      const tr = document.createElement("tr");
      [r.request_id, r.request_type, r.subject_email || r.subject_order_id || "—", r.status, r.details || "—"].forEach((v) => {
        const td = document.createElement("td");
        td.textContent = String(v || "");
        tr.appendChild(td);
      });
      const tdAct = document.createElement("td");
      tdAct.style.textAlign = "right";
      if (r.status === "OPEN") {
        const appBtn = document.createElement("button");
        appBtn.className = "btn btn-primary btn-sm";
        appBtn.textContent = r.request_type === "erasure" ? "Erase PII & Approve" : "Approve";
        appBtn.addEventListener("click", async () => {
          const rr = await secFetch(`/api/privacy/requests/${encodeURIComponent(r.request_id)}/resolve`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ status: "APPROVED", execute_erasure: r.request_type === "erasure" }),
          });
          const rj = await rr.json().catch(() => ({}));
          if (rr.ok) { showToast(`Resolved (${rj.erased_orders || 0} orders anonymized).`); loadPrivacyRequests(); }
          else { showToast(rj.detail || "Approval requires DPO/Admin re-auth."); if (rr.status === 403) openModalById("reauthModal"); }
        });
        tdAct.appendChild(appBtn);
      }
      tr.appendChild(tdAct);
      tbody.appendChild(tr);
    });
  }

  document.getElementById("dpdpRequestForm")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    const res = await secFetch("/api/privacy/requests", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        request_type: document.getElementById("dpdpReqType").value,
        subject_email: document.getElementById("dpdpSubjectEmail").value.trim(),
        subject_order_id: document.getElementById("dpdpOrderId").value.trim(),
        details: document.getElementById("dpdpDetails").value.trim(),
      }),
    });
    const d = await res.json().catch(() => ({}));
    if (res.ok && d.ok) {
      e.target.reset();
      showToast(`Logged ${d.request.request_id}`);
      loadPrivacyRequests();
    } else showToast(d.detail || "Unable to create DPDP request.");
  });

  // Bootstrap initial SOC telemetry
  document.addEventListener("DOMContentLoaded", () => {
    init72HourClock();
    secFetch("/api/alerts")
      .then((r) => (r.ok ? r.json() : []))
      .then((list) => {
        if (Array.isArray(list)) {
          window.ALL_ALERTS = list.slice();
          const tc = document.getElementById("totalAlertsCount");
          if (tc) tc.textContent = String(window.ALL_ALERTS.length);
          renderAlertFeed();
          if (list.length > 0) {
            updateSocAttackerCard(list[0]);
            const firstCrit = list.find((x) => x.level === "critical");
            if (firstCrit?.timestamp) window._breachDetectedAt = firstCrit.timestamp;
          }
          initThreatChart(list.slice().reverse());
        }
      })
      .catch(() => drawThreatTimeline([]));

    renderSubmittedReports();
    setupAlertWebSocket();
  });
})();
