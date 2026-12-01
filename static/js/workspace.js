/* ==========================================================================
 * TRAPWIRE — Workspace JS (Projects, RBAC Team Admin, Knowledge Base, Support)
 * Hardened against DOM XSS, inline handlers, fake scores & missing CSRF.
 * ========================================================================== */

(function () {
  "use strict";

  const sec = window.twSecurity || {
    escHtml: (s) => String(s || ""),
    secFetch: (u, o) => fetch(u, o),
    showToast: (m) => console.log(m),
  };

  function openModal(id) { document.getElementById(id)?.classList.remove("hidden"); }
  function closeModal(id) { document.getElementById(id)?.classList.add("hidden"); }

  // ---------------------------------------------------------------
  // Native Canvas 2D Finance Chart (Zero CDN Dependency)
  // ---------------------------------------------------------------
  async function initFinanceChart() {
    const canvas = document.getElementById("financeChart");
    if (!canvas) return;
    let ordersTotal = 0;
    let projectsBudget = 0;
    try {
      const [ordRes, projRes] = await Promise.all([sec.secFetch("/api/orders"), sec.secFetch("/api/projects")]);
      if (ordRes.ok) {
        const ordJson = await ordRes.json();
        ordersTotal = (ordJson.orders || []).reduce((acc, o) => acc + (Number(o.order_value) || 0), 0);
      }
      if (projRes.ok) {
        const projJson = await projRes.json();
        projectsBudget = (projJson.projects || []).reduce((acc, p) => acc + (Number(p.budget) || 0), 0);
      }
    } catch (e) {}

    const ctx = canvas.getContext("2d");
    const w = canvas.width = canvas.parentElement?.clientWidth || 420;
    const h = canvas.height = 170;
    ctx.clearRect(0, 0, w, h);

    const vals = [
      { label: "Live Order Value", val: ordersTotal, color: "rgba(15,108,189,0.85)" },
      { label: "Project Budgets", val: projectsBudget, color: "rgba(217,119,6,0.85)" },
    ];
    const maxV = Math.max(1000, ...vals.map((v) => v.val));
    const baseH = h - 32;
    const barW = Math.min(90, Math.floor(w / 4));

    vals.forEach((b, idx) => {
      const x = Math.floor((idx + 0.5) * (w / 2) - barW / 2);
      const bh = Math.max(4, Math.round((b.val / maxV) * (baseH - 22)));
      const y = baseH - bh;
      ctx.fillStyle = b.color;
      ctx.fillRect(x, y, barW, bh);
      ctx.fillStyle = "#334155";
      ctx.font = "11px sans-serif";
      ctx.fillText(b.label, x - 6, h - 10);
      ctx.fillText("₹" + Math.round(b.val).toLocaleString("en-IN"), x, Math.max(12, y - 6));
    });
  }

  // ---------------------------------------------------------------
  // PROJECTS TAB (XSS-safe DOM builders + CSRF)
  // ---------------------------------------------------------------
  function createProjectRowEl(p) {
    const tr = document.createElement("tr");
    const pct = Math.max(0, Math.min(100, Number(p.progress || 0)));

    const tdName = document.createElement("td");
    const b = document.createElement("b");
    b.textContent = p.name || "";
    tdName.appendChild(b);

    const tdClient = document.createElement("td");
    tdClient.textContent = p.client || "Internal";

    const tdOwner = document.createElement("td");
    const custWrap = document.createElement("div");
    custWrap.className = "cust-cell";
    const av = document.createElement("span");
    av.className = "cust-avatar";
    av.textContent = (String(p.owner || "?").trim()[0] || "?").toUpperCase();
    custWrap.appendChild(av);
    custWrap.appendChild(document.createTextNode(" " + String(p.owner || "Admin")));
    tdOwner.appendChild(custWrap);

    const tdDead = document.createElement("td");
    tdDead.className = "mono";
    tdDead.textContent = p.deadline || "—";

    const tdBud = document.createElement("td");
    tdBud.className = "mono";
    tdBud.textContent = "₹" + Number(p.budget || 0).toLocaleString("en-IN");

    const tdProg = document.createElement("td");
    const track = document.createElement("div");
    track.className = "progress-track";
    const fill = document.createElement("div");
    fill.className = "progress-fill";
    fill.style.width = `${pct}%`;
    track.appendChild(fill);
    tdProg.appendChild(track);

    const tdStat = document.createElement("td");
    const pill = document.createElement("span");
    pill.className = "status-pill status-processing";
    pill.textContent = p.status || "Planning";
    tdStat.appendChild(pill);

    const tdAct = document.createElement("td");
    tdAct.style.textAlign = "right";
    const delBtn = document.createElement("button");
    delBtn.className = "btn btn-dark btn-sm";
    delBtn.style.cssText = "padding:3px 8px;font-size:0.75rem;";
    delBtn.textContent = "Delete";
    delBtn.addEventListener("click", async () => {
      const res = await sec.secFetch(`/api/projects/${encodeURIComponent(p.id)}`, { method: "DELETE" });
      if (res.ok) {
        await renderProjectsFromDb();
        await initFinanceChart();
        sec.showToast("Project deleted.");
      } else {
        const d = await res.json().catch(() => ({}));
        sec.showToast(d.detail || "Unable to delete project.");
      }
    });
    tdAct.appendChild(delBtn);

    tr.append(tdName, tdClient, tdOwner, tdDead, tdBud, tdProg, tdStat, tdAct);
    return tr;
  }

  async function renderProjectsFromDb() {
    const tbody = document.getElementById("projectsTableBody");
    if (!tbody) return;
    let projects = [];
    try {
      const res = await sec.secFetch("/api/projects");
      if (res.ok) projects = (await res.json()).projects || [];
    } catch (e) {}

    tbody.innerHTML = "";
    if (projects.length === 0) {
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 8;
      td.style.cssText = "text-align:center;padding:24px;color:var(--text-muted);";
      td.textContent = "No projects stored in the database yet. Click New Project to add one.";
      tr.appendChild(td);
      tbody.appendChild(tr);
    } else {
      projects.forEach((p) => tbody.appendChild(createProjectRowEl(p)));
    }

    const setT = (id, v) => { const el = document.getElementById(id); if (el) el.textContent = v; };
    setT("projTableCount", `${projects.length} project${projects.length === 1 ? "" : "s"}`);
    setT("statActiveProjects", String(projects.length));
    const totalBudget = projects.reduce((acc, p) => acc + (Number(p.budget) || 0), 0);
    setT("statProjectBudget", "₹" + totalBudget.toLocaleString("en-IN"));
    const avg = projects.length > 0 ? Math.round(projects.reduce((acc, p) => acc + (Number(p.progress) || 0), 0) / projects.length) : 0;
    setT("statCompletion", `${avg}%`);
  }

  function addProjectNotification(text) {
    const feed = document.getElementById("projectNotifFeed");
    if (!feed) return;
    if (feed.querySelector("p.muted")) feed.innerHTML = "";
    const row = document.createElement("div");
    row.className = "notif-row";
    const dot = document.createElement("span");
    dot.className = "notif-dot dot-indigo";
    const body = document.createElement("div");
    const b = document.createElement("b");
    b.textContent = "New project created";
    const p = document.createElement("p");
    p.textContent = text;
    const when = document.createElement("span");
    when.className = "notif-when";
    when.textContent = "Just now";
    body.append(b, p, when);
    row.append(dot, body);
    feed.prepend(row);
    const countEl = document.getElementById("projNotifCount");
    if (countEl) {
      const cur = parseInt(countEl.textContent, 10) || 0;
      countEl.textContent = `${cur + 1} update${cur + 1 === 1 ? "" : "s"}`;
    }
  }

  document.getElementById("newProjectBtn")?.addEventListener("click", () => openModal("newProjectModal"));
  document.getElementById("closeProjectModal")?.addEventListener("click", () => closeModal("newProjectModal"));
  document.getElementById("newProjectForm")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    const payload = {
      name: document.getElementById("npName").value.trim(),
      client: (document.getElementById("npClient")?.value || "Internal").trim(),
      owner: document.getElementById("npOwner").value.trim(),
      deadline: document.getElementById("npDeadline").value,
      budget: parseFloat(document.getElementById("npBudget").value || "0") || 0,
      status: "In Progress",
      progress: 10,
    };
    const res = await sec.secFetch("/api/projects", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    const d = await res.json().catch(() => ({}));
    if (res.ok && d.ok) {
      await renderProjectsFromDb();
      await initFinanceChart();
      addProjectNotification(`"${payload.name}" owned by ${payload.owner}.`);
      e.target.reset();
      closeModal("newProjectModal");
      sec.showToast(`Project "${payload.name}" saved.`);
    } else {
      sec.showToast(d.detail || "Unable to create project.");
    }
  });

  // ---------------------------------------------------------------
  // ADMINISTRATION TAB (Users, Lock/Unlock, Roles — XSS-safe)
  // ---------------------------------------------------------------
  function createUserRowEl(u) {
    const tr = document.createElement("tr");
    const tdName = document.createElement("td");
    const wrap = document.createElement("div");
    wrap.className = "cust-cell";
    const av = document.createElement("span");
    av.className = "cust-avatar";
    av.textContent = (String(u.name || "?").trim()[0] || "?").toUpperCase();
    wrap.appendChild(av);
    wrap.appendChild(document.createTextNode(" " + String(u.name || "")));
    tdName.appendChild(wrap);

    const tdEmail = document.createElement("td");
    tdEmail.className = "mono";
    tdEmail.textContent = u.email || "";

    const tdRole = document.createElement("td");
    tdRole.textContent = (u.role || "Viewer") + (u.mfa_enabled ? " [MFA]" : "");

    const tdStatus = document.createElement("td");
    const pill = document.createElement("span");
    const isLocked = Boolean(u.is_locked) || String(u.status || "").toLowerCase() === "locked";
    pill.className = "status-pill " + (isLocked ? "status-cancelled" : "status-delivered");
    pill.textContent = isLocked ? "Locked" : (u.status || "Active");
    tdStatus.appendChild(pill);

    const tdAct = document.createElement("td");
    tdAct.style.cssText = "text-align:right;display:flex;gap:6px;justify-content:flex-end;";

    const lockBtn = document.createElement("button");
    lockBtn.className = "btn btn-outline btn-sm";
    lockBtn.style.cssText = "padding:3px 8px;font-size:0.75rem;";
    lockBtn.textContent = isLocked ? "Unlock" : "Lock";
    lockBtn.addEventListener("click", async () => {
      const r = await sec.secFetch(`/api/users/${encodeURIComponent(u.email)}/lock`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ locked: !isLocked }),
      });
      const j = await r.json().catch(() => ({}));
      if (r.ok && j.ok) { await renderUsersFromDb(); sec.showToast(isLocked ? "User unlocked." : "User locked."); }
      else sec.showToast(j.detail || "Action unauthorized.");
    });

    const delBtn = document.createElement("button");
    delBtn.className = "btn btn-dark btn-sm";
    delBtn.style.cssText = "padding:3px 8px;font-size:0.75rem;";
    delBtn.textContent = "Remove";
    delBtn.addEventListener("click", async () => {
      const res = await sec.secFetch(`/api/users/${encodeURIComponent(u.email)}`, { method: "DELETE" });
      const d = await res.json().catch(() => ({}));
      if (res.ok && d.ok) { await renderUsersFromDb(); sec.showToast("User removed."); }
      else {
        sec.showToast(d.detail || "Admin + recent re-auth required.");
        if (res.status === 403) openModal("reauthModal");
      }
    });

    tdAct.append(lockBtn, delBtn);
    tr.append(tdName, tdEmail, tdRole, tdStatus, tdAct);
    return tr;
  }

  async function renderUsersFromDb() {
    const tbody = document.getElementById("adminUsersTableBody");
    if (!tbody) return;
    let users = [];
    try {
      const res = await sec.secFetch("/api/users");
      if (res.ok) users = (await res.json()).users || [];
    } catch (e) {}

    tbody.innerHTML = "";
    if (users.length === 0) {
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 5;
      td.style.cssText = "text-align:center;padding:24px;color:var(--text-muted);";
      td.textContent = "No team members registered in the database yet.";
      tr.appendChild(td);
      tbody.appendChild(tr);
    } else {
      users.forEach((u) => tbody.appendChild(createUserRowEl(u)));
    }

    const setT = (id, v) => { const el = document.getElementById(id); if (el) el.textContent = v; };
    setT("adminTableCount", `${users.length} user${users.length === 1 ? "" : "s"}`);
    setT("statTotalUsers", String(users.length));
    setT("statActiveUsers", String(users.filter((u) => !u.is_locked && (u.status || "Active") === "Active").length));
    setT("statDistinctRoles", String(new Set(users.map((u) => u.role).filter(Boolean)).size));

    document.querySelectorAll("[data-role-count]").forEach((el) => {
      const roleName = (el.getAttribute("data-role-count") || "").toLowerCase();
      const n = users.filter((u) => (u.role || "").toLowerCase() === roleName).length;
      el.textContent = `${n} member${n === 1 ? "" : "s"}`;
    });
  }

  document.getElementById("inviteUserBtn")?.addEventListener("click", () => openModal("inviteUserModal"));
  document.getElementById("closeInviteModal")?.addEventListener("click", () => closeModal("inviteUserModal"));
  document.getElementById("inviteUserForm")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    const pw = (document.getElementById("iuPassword")?.value || "");
    const payload = {
      name: document.getElementById("iuName").value.trim(),
      email: document.getElementById("iuEmail").value.trim(),
      dept: "Security Operations",
      role: document.getElementById("iuRole").value,
      status: "Active",
    };
    if (pw) payload.password = pw;
    const res = await sec.secFetch("/api/users", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    const d = await res.json().catch(() => ({}));
    if (res.ok && d.ok) {
      await renderUsersFromDb();
      e.target.reset();
      closeModal("inviteUserModal");
      sec.showToast(`Member "${payload.name}" saved.`);
    } else {
      sec.showToast(d.detail || "Unable to add member.");
    }
  });

  // ---------------------------------------------------------------
  // HONEST GOVERNANCE DOCUMENTATION LIBRARY (Zero False Compliance Claims)
  // ---------------------------------------------------------------
  const DOC_ARTICLES = {
    "Data Protection & Privacy Policy": {
      category: "Policy",
      badgeClass: "policy",
      subtitle: "DPDP Act, 2023 Technical Controls & Data Minimization Policy",
      content: `
        <div class="doc-callout">
          <b>Governance Scope:</b> Documents implemented technical safeguards aligned with the <b>Digital Personal Data Protection Act, 2023 (DPDP Act)</b>. Note: internal platform deployment requires formal independent organizational audit prior to asserting statutory certification.
        </div>
        <h3>1. Data Minimization &amp; Keyed Hashing</h3>
        <p>Customer order identifiers are masked during standard SOC review and transformed using salted one-way SHA-256 digests during protected export.</p>
        <h3>2. Data Principal Rights</h3>
        <p>Consent grant/withdrawal, access summaries, correction, and PII anonymization workflows are logged in the <b>Security Admin &amp; DPDP</b> tab.</p>
      `,
    },
    "Incident Response Playbook": {
      category: "Policy",
      badgeClass: "policy",
      subtitle: "SOC Triage, Session Revocation & Authorized Notification SOP",
      content: `
        <div class="doc-callout">
          <b>SOC SOP:</b> Defines containment steps (account lock, active session revocation, canary token revocation, and DPO-authorized breach reporting).
        </div>
        <p>Security drafts generated on confirmed alerts are held in <code>PENDING_REVIEW</code> until explicitly authorized by a Security Lead or Administrator.</p>
      `,
    },
    "DPDP Technical Readiness Assessment": {
      category: "Report",
      badgeClass: "report",
      subtitle: "Verified Control Coverage & Remaining Operational Gaps",
      content: `
        <div class="doc-callout">
          <b>Honest Assessment Scope:</b> Lists implemented application-level controls alongside organizational controls required beyond software (external DPO charter, cloud WAF, key management KMS rotation, and independent audit).
        </div>
        <ul>
          <li><b>Authentication &amp; RBAC:</b> DB-backed bcrypt accounts, PyOTP MFA, account lockout, and role permission matrix.</li>
          <li><b>Audit Logging &amp; Retention:</b> Append-only audit events with configurable retention (&ge;180 days baseline for CERT-In log preservation).</li>
          <li><b>Lab Separation:</b> Honeypot endpoints disabled by default in production (<code>TRAPWIRE_LAB_MODE=0</code>).</li>
        </ul>
      `,
    },
  };

  function openDocReader(docTitle) {
    const modal = document.getElementById("docReaderModal");
    const heading = document.getElementById("docReaderHeading");
    const meta = document.getElementById("docReaderMeta");
    const badge = document.getElementById("docReaderBadge");
    const body = document.getElementById("docReaderBody");
    if (!modal || !heading || !body) return;

    const doc = DOC_ARTICLES[docTitle];
    heading.textContent = docTitle;
    if (doc) {
      meta.textContent = doc.subtitle;
      if (badge) { badge.textContent = doc.category.toUpperCase(); badge.className = `doc-badge-pill ${doc.badgeClass}`; }
      body.innerHTML = doc.content;
    } else {
      meta.textContent = "TrapWire Knowledge Base";
      if (badge) { badge.textContent = "DOCUMENT"; badge.className = "doc-badge-pill policy"; }
      body.innerHTML = "";
      const p = document.createElement("p");
      p.textContent = `Reference template "${docTitle}" is stored offline in governance repositories.`;
      body.appendChild(p);
    }
    modal.classList.remove("hidden");
  }

  const LIBRARY_DOCS = [
    { title: "Data Protection & Privacy Policy", cat: "Policy", type: "pdf", size: "Internal SOP", updated: "2026" },
    { title: "Incident Response Playbook", cat: "Policy", type: "pdf", size: "SOC SOP", updated: "2026" },
    { title: "DPDP Technical Readiness Assessment", cat: "Report", type: "pdf", size: "Control Matrix", updated: "2026" },
    { title: "New Project Charter Template", cat: "Template", type: "docx", size: "Template", updated: "2026" },
  ];

  function renderLibrary() {
    const grid = document.getElementById("docGrid");
    if (!grid) return;
    grid.innerHTML = "";
    LIBRARY_DOCS.forEach((d) => {
      const card = document.createElement("div");
      card.className = "doc-card";
      card.dataset.cat = d.cat;
      card.dataset.search = d.title.toLowerCase();
      card.addEventListener("click", () => openDocReader(d.title));

      const ico = document.createElement("div");
      ico.className = `doc-icon ${d.type}`;
      ico.textContent = d.type.toUpperCase();
      const cat = document.createElement("div");
      cat.className = "doc-cat-tag";
      cat.textContent = d.cat;
      const title = document.createElement("div");
      title.className = "doc-title";
      title.textContent = d.title;
      const meta = document.createElement("div");
      meta.className = "doc-meta";
      meta.textContent = `${d.size} · ${d.updated}`;

      card.append(ico, cat, title, meta);
      grid.appendChild(card);
    });
  }
  renderLibrary();

  document.querySelectorAll("#libChips .filter-chip").forEach((chip) => {
    chip.addEventListener("click", () => {
      document.querySelectorAll("#libChips .filter-chip").forEach((c) => c.classList.remove("active"));
      chip.classList.add("active");
      applyLibraryFilter();
    });
  });
  document.getElementById("libSearch")?.addEventListener("input", applyLibraryFilter);

  function applyLibraryFilter() {
    const activeCat = document.querySelector("#libChips .filter-chip.active")?.dataset.cat || "all";
    const q = (document.getElementById("libSearch")?.value || "").trim().toLowerCase();
    document.querySelectorAll("#docGrid .doc-card").forEach((card) => {
      const matchesCat = activeCat === "all" || card.dataset.cat === activeCat;
      const matchesSearch = !q || (card.dataset.search || "").includes(q);
      card.style.display = matchesCat && matchesSearch ? "" : "none";
    });
  }

  // ---------------------------------------------------------------
  // SUPPORT TAB (Persisted in DB via /api/privacy/requests)
  // ---------------------------------------------------------------
  document.getElementById("supportForm")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    const msg = document.getElementById("supportMsg");
    const subj = document.getElementById("supSubject").value.trim();
    const cat = document.getElementById("supCategory").value;
    const bodyText = document.getElementById("supMessage").value.trim();
    const res = await sec.secFetch("/api/privacy/requests", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        request_type: "support_ticket",
        details: `[${cat}] ${subj}: ${bodyText}`,
      }),
    });
    const d = await res.json().catch(() => ({}));
    if (res.ok && d.ok) {
      msg.textContent = `Ticket ${d.request.request_id} persisted in governance database.`;
      msg.className = "msg";
      e.target.reset();
      sec.showToast(`Ticket ${d.request.request_id} saved.`);
    } else {
      msg.textContent = d.detail || "Unable to submit support ticket.";
      msg.className = "msg error";
    }
  });

  document.querySelectorAll(".faq-q").forEach((btn) => {
    btn.addEventListener("click", () => btn.parentElement.classList.toggle("open"));
  });

  document.querySelectorAll(".modal-overlay, .doc-reader-modal").forEach((overlay) => {
    overlay.addEventListener("click", (e) => {
      if (e.target === overlay) overlay.classList.add("hidden");
    });
  });

  initFinanceChart();
  renderProjectsFromDb();
  renderUsersFromDb();
})();
