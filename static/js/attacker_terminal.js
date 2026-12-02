/**
 * TRAPWIRE — Attacker Workstation Command Interpreter & Offensive Audit Engine
 * Kali Linux / Offensive Pentest Console Experience
 */

(function () {
  "use strict";

  const API_BASE = (
    (window.TARGET_API_BASE && String(window.TARGET_API_BASE).replace(/\/+$/, "")) ||
    window.location.origin
  );

  // --- Virtual Filesystem Model ---
  const VIRTUAL_FS = {
    "shadow_vault": {
      "leak_database.enc": {
        size: "12.4 MB",
        type: "encrypted",
        content: `╔══════════════════════════════════════════════════════════════════════╗
║                    SECURE ENCRYPTED DATABASE VAULT                   ║
╠══════════════════════════════════════════════════════════════════════╣
║ FILE: leak_database.enc                                              ║
║ SIZE: 12.4 MB                                                        ║
║ ENCRYPTION: AES-256-GCM                                              ║
║ RECORDS: Active Database Records                                      ║
║ CLASSIFICATION: ENCRYPTED CORPORATE RECORDS                          ║
║ STATUS: READY FOR EXPORT                                             ║
╚══════════════════════════════════════════════════════════════════════╝

Record Set Preview:
  Run 'show records' to query live records via GET /api/orders.
[!] Sensitive fields (Aadhaar/PAN/Card) are hashed in /api/export (salted SHA-256) and never exposed raw.`
      },
      "client_records.enc": {
        size: "4.8 MB",
        type: "encrypted",
        content: `[ENCRYPTED CLIENT ARCHIVE]
FORMAT: JSON-LINES (GZIP/AES)
DATASET: E-Commerce Customer Profiles
TOTAL OBJECTS: Active database records
INTEGRITY HASH: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
USE 'export data' TO EXTRACT PAYLOAD.`
      },
      "master_keys.bak": {
        size: "1.2 KB",
        type: "key",
        content: `[SYNTHETIC PLACEHOLDER KEY MATERIAL]
KEY-TYPE: RSA-4096-TEST-DECOY (NOT A REAL PRIVATE KEY)
FINGERPRINT: 00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF`
      }
    },
    "onion_links": {
      "hidden_markets.lst": {
        size: "840 B",
        type: "text",
        content: `[INTELLIGENCE REPOSITORIES]
http://trapwire2837492jsdflkjwoeir093284.onion/vault
http://shadowdump893472938472938472938.onion/intel
http://zerodaybroker998237492837492834.onion/exploits`
      }
    },
    "malware_kits": {
      "payloads.sh": {
        size: "2.1 KB",
        type: "script",
        content: `#!/bin/bash
# ==========================================================
# TRAPWIRE RED-TEAM AUDIT AGENT
# Penetration Testing Suite for DPDP Compliance Verification
# ==========================================================
echo "[+] Initializing penetration testing agent..."
echo "[+] Target environment: ${API_BASE}"
echo "[+] Mode: Intrusion Detection & DPDP Compliance Verification"`
      },
      "ransom_notes.txt": {
        size: "620 B",
        type: "text",
        content: `===============================================================
[SECURITY NOTICE]
This system is protected by TRAPWIRE Autonomous Threat Deception.
All intrusion attempts are quarantined to isolated honeypot environments.
Canary tracking tokens auto-report breach telemetry to India's DPB.
===============================================================`
      }
    },
    "stolen_creds": {
      "hash_dump.txt": {
        size: "1.8 KB",
        type: "hashes",
        content: `[SYNTHETIC SAMPLE DIGEST LIST (TRAINING PLACEHOLDERS)]
e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 : SimWord01!
d7a8fbb307d7809469ca9abcb0082e4f8d5651e46d3cdb762d02d0bf37c9e592 : TestPhrase#02
9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08 : DecoyKey@03`
      }
    },
    "zero_logs": {
      "session_logs.log": {
        size: "5.1 KB",
        type: "log",
        content: `[SESSION LOGS — SECURITY INCIDENT AUDIT]
08:41:02 [AUTH] Authentication module initialized on :8080
08:41:08 [AUTH] Failed login attempt from 127.0.0.1 (user: admin)
08:41:11 [AUTH] Failed login attempt from 127.0.0.1 (user: admin)
08:41:14 [AUTH] Failed login attempt from 127.0.0.1 (user: admin)
08:41:16 [WARN] Anomaly detection threshold exceeded (>3 failed attempts)
08:41:20 [HONEYPOT] Deception engine armed for suspicious source
08:41:22 [CANARY] Canary token generator seeded`
      }
    }
  };

  // State Management
  const state = {
    currentDir: "root",
    history: [],
    historyIndex: -1,
    isAuthenticated: false,
    isSuspicious: false,
    vpnConnected: false,
    vpnNode: "Disconnected",
    apparentIp: "127.0.0.1 (Direct)",
    canaryArmed: true,
    honeypotActive: false,
    incidentId: "NONE",
    targetUser: window.TARGET_USERNAME || "demo_operator",
    wordlist: window.WORDLIST || [
      "SimWord01!", "TestPhrase#02", "DecoyKey@03",
      "SampleCred$04", "AuditPass%05", "LabGuess^06"
    ]
  };
  window.AttackerState = state;

  // DOM Elements
  const termOutput = document.getElementById("termOutput");
  const termInput = document.getElementById("termInput");
  const terminalBody = document.getElementById("terminalBody");
  const promptPath = document.getElementById("promptPath");

  // Topbar / Telemetry DOM elements
  const topVpnStatus = document.getElementById("topVpnStatus");
  const topSessionStatus = document.getElementById("topSessionStatus");
  const targetHostEl = document.getElementById("targetHostEl");
  const vpnStatusEl = document.getElementById("vpnStatusEl");
  const sessionStatusEl = document.getElementById("sessionStatusEl");
  const honeypotStatusEl = document.getElementById("honeypotStatusEl");
  const canaryStatusEl = document.getElementById("canaryStatusEl");
  const incidentIdEl = document.getElementById("incidentIdEl");

  // Step elements
  const stepVpn = document.getElementById("stepVpn");
  const stepScan = document.getElementById("stepScan");
  const stepAuth = document.getElementById("stepAuth");
  const stepHoneypot = document.getElementById("stepHoneypot");
  const stepExport = document.getElementById("stepExport");
  const stepCanary = document.getElementById("stepCanary");

  // Helper: Sleep
  const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

  function escHtml(s) {
    const d = document.createElement("div");
    d.textContent = s === null || s === undefined ? "" : String(s);
    return d.innerHTML;
  }

  // Helper: Scroll terminal to bottom
  function scrollToBottom() {
    if (terminalBody) {
      terminalBody.scrollTop = terminalBody.scrollHeight;
    }
  }

  // Print Line to Terminal
  function printLine(text, styleClass = "info") {
    const line = document.createElement("div");
    line.className = "term-line " + styleClass;
    line.innerHTML = text;
    termOutput.appendChild(line);
    scrollToBottom();
    return line;
  }

  // Print Raw HTML / Box to Terminal
  function printRaw(html) {
    const wrapper = document.createElement("div");
    wrapper.innerHTML = html;
    termOutput.appendChild(wrapper);
    scrollToBottom();
  }

  // Initialize Welcome Banner
  function printWelcomeBanner() {
    printLine("┌────────────────────────────────────────────────────────────────────────┐", "cyan");
    printLine("│  OFFENSIVE SECURITY PENTEST WORKSTATION — TRAPWIRE 2026.4              │", "error");
    printLine("│  Autonomous Exploit Lab, Vulnerability Assessment & Deception Research │", "dim");
    printLine("└────────────────────────────────────────────────────────────────────────┘", "cyan");
    printLine("Target Company Host: <b style='color:#00e5ff;'>" + escHtml(API_BASE) + "</b> (Admin Security Center)", "info");
    printLine("Type <b style='color:#ff003b;'>help</b> for offensive commands, or click any file/tool in the sidebar.", "cyan");
    printLine("");
  }

  // Update Status in Right & Top UI
  function updateUIState() {
    if (topVpnStatus) {
      topVpnStatus.textContent = state.vpnConnected ? `VPN: ${state.vpnNode}` : "VPN: OFF";
      topVpnStatus.parentElement.className = state.vpnConnected ? "atk-meta-pill vpn-active" : "atk-meta-pill";
    }
    if (topSessionStatus) {
      topSessionStatus.textContent = state.isAuthenticated
        ? (state.isSuspicious ? "SESSION: SUSPICIOUS [ISOLATED]" : "SESSION: AUTHENTICATED")
        : "SESSION: ANONYMOUS";
      topSessionStatus.parentElement.className = state.isSuspicious ? "atk-meta-pill suspicious-active" : "atk-meta-pill";
    }
    if (vpnStatusEl) {
      vpnStatusEl.textContent = state.vpnConnected ? state.vpnNode : "DISCONNECTED";
      vpnStatusEl.className = state.vpnConnected ? "spec-val-badge badge-success" : "spec-val-badge badge-standby";
    }
    if (sessionStatusEl) {
      sessionStatusEl.textContent = state.isAuthenticated ? (state.isSuspicious ? "SUSPICIOUS" : "NORMAL") : "ANONYMOUS";
      sessionStatusEl.className = state.isSuspicious ? "spec-val-badge badge-active" : (state.isAuthenticated ? "spec-val-badge badge-success" : "spec-val-badge badge-standby");
    }
    if (honeypotStatusEl) {
      honeypotStatusEl.textContent = state.honeypotActive ? "ACTIVE (DECOY)" : "ARMED";
      honeypotStatusEl.className = state.honeypotActive ? "spec-val-badge badge-active" : "spec-val-badge badge-armed";
    }
    if (canaryStatusEl) {
      canaryStatusEl.textContent = state.canaryArmed ? (state.honeypotActive ? "ARMED (BEACON READY)" : "ARMED") : "TRIGGERED";
      canaryStatusEl.className = state.canaryArmed ? "spec-val-badge badge-armed" : "spec-val-badge badge-active";
    }
    if (incidentIdEl) {
      incidentIdEl.textContent = state.incidentId;
      incidentIdEl.style.color = state.incidentId !== "NONE" ? "#ef4444" : "#94a3b8";
    }
    if (promptPath) {
      promptPath.textContent = state.currentDir === "root" ? "~/workspace" : `~/workspace/${state.currentDir}`;
    }
  }

  // --- Commands Implementation ---

  const COMMANDS = {
    help: async () => {
      if (typeof window.playBeepSound === "function") window.playBeepSound();
      printLine("<b style='color:#00e5ff;'>OFFSEC PENTEST COMMAND DIRECTORY — TRAPWIRE</b>", "cyan");
      printLine("─────────────────────────────────────────────────────────────────", "dim");
      
      printLine("<b style='color:#c084fc;'>[RECON & ANONYMITY]</b>", "purple");
      printLine("  <b>scan target</b>             Probe ports & endpoints on " + API_BASE, "info");
      printLine("  <b>vpn connect [node]</b>      Build multi-hop VPN circuit (Amsterdam/Tokyo/Singapore)", "info");
      printLine("  <b>vpn status</b>              Show active VPN node & apparent IP", "info");
      printLine("  <b>vpn disconnect</b>          Reset VPN connection back to local direct", "info");
      printLine("");

      printLine("<b style='color:#ff003b;'>[ATTACK SIMULATIONS]</b>", "error");
      printLine("  <b>auth test</b>               Probe target /api/login endpoint headers", "info");
      printLine("  <b>hydra -l test -P passwords.txt ssh://192.168.1.10</b>  Run THC-Hydra credential attack", "info");
      printLine("  <b>bruteforce --user admin</b>  Execute password dictionary attack against target", "info");
      printLine("  <b>sqli [payload]</b>            REAL SQL injection against the decoy lab DB (UNION extraction)", "info");
      printLine("  <b>xss [payload]</b>             REAL stored-XSS plant in the decoy shop reviews", "info");
      printLine("  <b>idor</b>                      REAL IDOR enumeration of decoy customer records", "info");
      printLine("  <b>ssrf [url]</b>                 REAL SSRF via the lab fetch endpoint (allow-listed decoy only)", "info");
      printLine("  <b>traversal [path]</b>          REAL path traversal into the decoy lab sandbox", "info");
      printLine("  <b>dictionary</b>              Walk rockyou wordlist preview", "info");
      printLine("  <b>hashlookup</b> / <b>rainbow</b>     Execute precomputed SHA-256 rainbow table matching", "info");
      printLine("");

      printLine("<b style='color:#10b981;'>[FILESYSTEM & EXFILTRATION]</b>", "success");
      printLine("  <b>ls</b> / <b>show files</b>          List files in current virtual filesystem", "info");
      printLine("  <b>cd &lt;dir&gt;</b>                 Change working directory (e.g. cd shadow_vault)", "info");
      printLine("  <b>cat &lt;file&gt;</b>               Inspect synthetic file / encrypted database payload", "info");
      printLine("  <b>show records</b>             Display preview of customer order records", "info");
      printLine("  <b>export data</b> / <b>fetch</b>      Exfiltrate database package (triggers honeypot & canary)", "info");
      printLine("");

      printLine("<b style='color:#f59e0b;'>[SYSTEM & AUDIT]</b>", "warning");
      printLine("  <b>status</b>                  Display full diagnostic state, incident ID & telemetry", "info");
      printLine("  <b>whoami</b>                  Display active Kali terminal identity & permissions", "info");
      printLine("  <b>clear</b> / <b>cls</b>             Clear terminal output console", "info");
      printLine("  <b>reset</b>                   Reset all backend alerts, incidents & honeypot state", "info");
      printLine("─────────────────────────────────────────────────────────────────", "dim");
    },

    clear: async () => {
      termOutput.innerHTML = "";
    },

    cls: async () => {
      termOutput.innerHTML = "";
    },

    status: async () => {
      printLine("<b style='color:#00e5ff;'>TRAPWIRE PENTEST CONSOLE STATUS & TELEMETRY</b>", "cyan");
      printLine("┌─────────────────────────────────────────────────────────────┐", "dim");
      printLine(`│ Target Host:        ${escHtml((API_BASE + " (TrapWire Admin)").padEnd(40))}│`, "info");
      printLine(`│ VPN Circuit:        ${escHtml((state.vpnConnected ? state.vpnNode + " [SPOOFED]" : "DISCONNECTED (Direct)").padEnd(40))}│`, state.vpnConnected ? "cyan" : "dim");
      printLine(`│ Apparent Source IP: ${escHtml(state.apparentIp.padEnd(40))}│`, "info");
      printLine(`│ Authenticated:      ${(state.isAuthenticated ? "YES (admin)" : "NO (Anonymous)").padEnd(40)}│`, state.isAuthenticated ? "success" : "dim");
      printLine(`│ Session Security:   ${(state.isSuspicious ? "SUSPICIOUS [FLAGGED & ISOLATED]" : "STANDARD").padEnd(40)}│`, state.isSuspicious ? "error" : "info");
      printLine(`│ Honeypot Defense:   ${(state.honeypotActive ? "ACTIVE — DECOY DATASET SERVED" : "ARMED").padEnd(40)}│`, state.honeypotActive ? "error" : "warning");
      printLine(`│ Canary Tracking:    ${(state.canaryArmed ? "ARMED — BEACON READY" : "TRIGGERED / ATTRIBUTED").padEnd(40)}│`, state.canaryArmed ? "warning" : "error");
      printLine(`│ Active Incident ID: ${escHtml(state.incidentId.padEnd(40))}│`, state.incidentId !== "NONE" ? "error" : "dim");
      printLine("└─────────────────────────────────────────────────────────────┘", "dim");
    },

    whoami: async () => {
      const user = sessionStorage.getItem("kali_user") || "root";
      printLine(`${escHtml(user)}@kali (uid=1000 gid=1000 groups=1000(kali),27(sudo))`, "info");
      printLine("Workstation: KALI-OFFSEC-WORKSTATION-01 [OffSec Audit Terminal]", "dim");
    },

    pwd: async () => {
      printLine(state.currentDir === "root" ? "/home/kali/workspace" : `/home/kali/workspace/${escHtml(state.currentDir)}`, "info");
    },

    ls: async () => {
      printLine("<b style='color:#00e5ff;'>total 48K</b>", "dim");
      if (state.currentDir === "root") {
        printLine("drwx------ 4 kali kali 4.0K Oct 02 21:00 <b style='color:#38bdf8;'>shadow_vault/</b>", "blue");
        printLine("drwx------ 2 kali kali 4.0K Oct 02 21:00 <b style='color:#38bdf8;'>onion_links/</b>", "blue");
        printLine("drwx------ 3 kali kali 4.0K Oct 02 21:00 <b style='color:#38bdf8;'>malware_kits/</b>", "blue");
        printLine("drwx------ 2 kali kali 4.0K Oct 02 21:00 <b style='color:#38bdf8;'>stolen_creds/</b>", "blue");
        printLine("drwx------ 2 kali kali 4.0K Oct 02 21:00 <b style='color:#38bdf8;'>zero_logs/</b>", "blue");
        printLine("-rw-r--r-- 1 kali kali 12.4M Oct 02 21:10 <b style='color:#ef4444;'>leak_database.enc</b>", "error");
        printLine("-rw-r--r-- 1 kali kali 5.1K  Oct 02 21:12 <b style='color:#e2e8f0;'>session_logs.log</b>", "info");
        printLine("-rw-r--r-- 1 kali kali 2.4K  Oct 02 21:05 <b style='color:#f59e0b;'>vpn_configs.zip</b>", "warning");
      } else {
        const files = VIRTUAL_FS[state.currentDir];
        if (files) {
          printLine("drwx------ 2 kali kali 4.0K Oct 02 21:00 <b style='color:#38bdf8;'>.</b>", "blue");
          printLine("drwx------ 4 kali kali 4.0K Oct 02 21:00 <b style='color:#38bdf8;'>..</b>", "blue");
          for (const [fname, meta] of Object.entries(files)) {
            const color = fname.endsWith(".enc") ? "#ef4444" : (fname.endsWith(".sh") ? "#10b981" : "#e2e8f0");
            printLine(`-rw-r--r-- 1 kali kali ${meta.size.padEnd(6)} Oct 02 21:00 <b style='color:${color};'>${fname}</b>`);
          }
        }
      }
    },

    "show files": async () => {
      await COMMANDS.ls();
    },

    cd: async (args) => {
      const target = args[0] ? args[0].trim().replace(/\/$/, "") : "";
      if (!target || target === "~" || target === "/") {
        state.currentDir = "root";
      } else if (target === "..") {
        state.currentDir = "root";
      } else if (VIRTUAL_FS[target]) {
        state.currentDir = target;
      } else {
        printLine(`bash: cd: ${escHtml(target)}: No such file or directory`, "error");
        return;
      }
      updateUIState();
    },

    cat: async (args) => {
      if (!args[0]) {
        printLine("usage: cat <filename>", "warning");
        return;
      }
      const filename = args[0].trim().replace(/^.*\//, "");
      
      let fileObj = null;
      if (state.currentDir !== "root" && VIRTUAL_FS[state.currentDir] && VIRTUAL_FS[state.currentDir][filename]) {
        fileObj = VIRTUAL_FS[state.currentDir][filename];
      } else {
        for (const dir in VIRTUAL_FS) {
          if (VIRTUAL_FS[dir][filename]) {
            fileObj = VIRTUAL_FS[dir][filename];
            break;
          }
        }
      }

      if (fileObj) {
        printLine(fileObj.content, fileObj.type === "encrypted" ? "error" : "info");
      } else {
        printLine(`cat: ${escHtml(filename)}: No such file or directory`, "error");
      }
    },

    scan: async () => {
      if (typeof window.playBeepSound === "function") window.playBeepSound();
      printLine("<span class='term-tag tag-scan'>[SCAN]</span> Initializing target reconnaissance on " + escHtml(API_BASE) + "...", "purple");
      
      // Send telemetry to company server
      if (typeof window.notifyCompanyServer === "function") {
        window.notifyCompanyServer("port_scan");
      }

      await sleep(300);
      printLine("<span class='term-tag tag-scan'>[SCAN]</span> Sending SYN probes to top service ports...", "dim");
      await sleep(350);

      const defenderPort = (function () {
        try { return new URL(API_BASE).port || (API_BASE.startsWith("https") ? "443" : "80"); }
        catch (e) { return "8080"; }
      })();
      const attackerPort = window.location.port || (window.location.protocol === "https:" ? "443" : "80");

      printLine("PORT     STATE SERVICE      REASON", "cyan");
      printLine(`${defenderPort}/tcp open  http-alt     TRAPWIRE Defender Application Server`, "success");
      if (attackerPort !== defenderPort) {
        printLine(`${attackerPort}/tcp open  http-alt     TRAPWIRE Attacker Pentest Console`, "error");
      }
      printLine("443/tcp  filt  https        cloud-waf-active", "dim");
      printLine("");

      printLine("<span class='term-tag tag-scan'>[SCAN]</span> Target surface discovery:", "info");
      printLine("  ├── <b>POST /api/login</b>       - Authentication Gateway (Form-based)", "cyan");
      printLine("  ├── <b>GET  /company/dashboard</b> - Secured Administration Console", "cyan");
      printLine("  ├── <b>GET  /api/export</b>        - Customer Order Data Exfiltration Endpoint", "cyan");
      printLine("  └── <b>GET  /canary/{token}</b>   - Dynamic Tracking Beacon Endpoint", "warning");
      printLine("<span class='term-tag tag-success'>[+]</span> Reconnaissance complete. Target is reachable and online.", "success");

      if (stepScan) {
        stepScan.className = "step-item completed";
        stepScan.querySelector(".step-circle").textContent = "✓";
      }
    },

    "scan target": async () => {
      await COMMANDS.scan();
    },

    vpn: async (args) => {
      const sub = args[0] ? args[0].toLowerCase() : "status";
      if (sub === "connect") {
        const node = args[1] || "Amsterdam";
        printLine("<span class='term-tag tag-vpn'>[VPN]</span> Initializing encrypted multi-hop tunnel...", "cyan");
        await sleep(200);

        const hops = [
          { name: "Simulated Relay 1 (TEST-NET-1)", ip: "192.0.2.12" },
          { name: "Simulated Relay 2 (TEST-NET-2)", ip: "198.51.100.88" },
          { name: "Simulated Relay 3 (TEST-NET-3)", ip: "203.0.113.5" },
          { name: `${escHtml(node)} (Simulated Exit)`, ip: "198.51.100.45" }
        ];

        for (let i = 0; i < hops.length; i++) {
          printLine(`  [${i + 1}/4] Relaying circuit via <b>${hops[i].name}</b> [${hops[i].ip}]...`, "dim");
          await sleep(200);
        }

        state.vpnConnected = true;
        state.vpnNode = node.toUpperCase();
        state.apparentIp = `198.51.100.45 (${node})`;

        printLine(`<span class='term-tag tag-success'>[+]</span> VPN Circuit established! Apparent IP: <b>${escHtml(state.apparentIp)}</b>`, "success");
        printLine("<span class='term-tag tag-warn'>[!]</span> NOTE: VPN spoofing is cosmetic only. Real connecting IP remains visible to server.", "warning");

        if (stepVpn) {
          stepVpn.className = "step-item completed";
          stepVpn.querySelector(".step-circle").textContent = "✓";
        }
        updateUIState();
      } else if (sub === "disconnect") {
        state.vpnConnected = false;
        state.vpnNode = "Disconnected";
        state.apparentIp = "127.0.0.1 (Direct)";
        printLine("<span class='term-tag tag-vpn'>[VPN]</span> Circuit dismantled. Connection reverted to direct local link.", "info");
        updateUIState();
      } else {
        printLine(`<span class='term-tag tag-vpn'>[VPN]</span> Status: ${state.vpnConnected ? "CONNECTED" : "DISCONNECTED"}`, "info");
        printLine(`  Relay: ${escHtml(state.vpnNode)}`, "dim");
        printLine(`  Apparent IP: ${escHtml(state.apparentIp)}`, "dim");
      }
    },

    "vpn connect": async (args) => {
      await COMMANDS.vpn(["connect", args[0] || "Amsterdam"]);
    },

    "vpn status": async () => {
      await COMMANDS.vpn(["status"]);
    },

    "vpn disconnect": async () => {
      await COMMANDS.vpn(["disconnect"]);
    },

    auth: async () => {
      printLine("<span class='term-tag tag-info'>[AUTH]</span> Testing endpoint reachability: <code>POST " + API_BASE + "/api/login</code>", "info");
      await sleep(200);
      try {
        const res = await fetch(`${API_BASE}/api/login`, {
          method: "POST",
          headers: { "Content-Type": "application/x-www-form-urlencoded" },
          body: new URLSearchParams({ username: "probe", password: "invalid_probe" }),
          credentials: "include"
        });
        printLine(`[AUTH] Gateway response: HTTP ${res.status} Unauthorized`, "warning");
        printLine("[AUTH] Form parameters confirmed: 'username', 'password'", "success");
        printLine("[AUTH] Target authentication portal is ACTIVE and ready for brute-force attack.", "cyan");
      } catch (err) {
        printLine(`[AUTH] Error reaching gateway: ${err.message}`, "error");
      }
    },

    "auth test": async () => {
      await COMMANDS.auth();
    },

    bruteforce: async (args = []) => {
      let username = state.targetUser || "admin";
      for (let i = 0; i < args.length; i++) {
        if ((args[i] === "--user" || args[i] === "-u") && args[i + 1]) {
          username = args[i + 1].trim();
          i++;
        } else if (args[i].startsWith("--user=")) {
          username = args[i].slice("--user=".length).trim() || username;
        }
      }
      if (typeof window.playAlarmSound === "function") window.playAlarmSound();

      printLine("<span class='term-tag tag-error'>[BRUTEFORCE]</span> Initializing automated credential attack module...", "error");
      printLine(`[+] Target: TRAPWIRE Admin Portal (${escHtml(API_BASE)})`, "cyan");
      printLine(`[+] Target Username: <b>${escHtml(username)}</b>`, "cyan");
      printLine(`[*] Loading attack candidate wordlist (${state.wordlist.length} entries)...`, "info");
      printLine("");

      // Notify company server of bruteforce event
      if (typeof window.notifyCompanyServer === "function") {
        window.notifyCompanyServer("bruteforce_start", { user: username });
      }

      const decoyPool = ["dragon123", "shadow2024", "monkey99", "qwerty88", "football7", "batman123"];
      const decoys = decoyPool.slice(0, 3 + Math.floor(Math.random() * 2));

      // 1. Rapid decoy attempts
      for (let i = 0; i < decoys.length; i++) {
        const pw = decoys[i];
        printLine(`  [${String(i + 1).padStart(2, '0')}] Trying: "${pw}" .................... <span style="color:#ef4444;">FAILED</span>`, "dim");
        if (typeof window.playKeyClickSound === "function") window.playKeyClickSound();
        await sleep(90);
      }

      // 2. Real attempts against /api/login on Company Server
      let cracked = false;
      let attemptNum = decoys.length;

      for (const pw of state.wordlist) {
        attemptNum++;
        printLine(`  [${String(attemptNum).padStart(2, '0')}] Testing candidate: "${pw}" ...`, "info");
        if (typeof window.playKeyClickSound === "function") window.playKeyClickSound();
        await sleep(220);

        try {
          const body = new URLSearchParams({ username: username, password: pw });
          const res = await fetch(`${API_BASE}/api/login`, {
            method: "POST",
            body: body,
            credentials: "include"
          });
          const data = await res.json().catch(() => ({}));

          if (res.ok && data.ok) {
            cracked = true;
            state.isAuthenticated = true;
            state.isSuspicious = !!data.suspicious;
            state.honeypotActive = state.isSuspicious;
            state.canaryArmed = true;
            state.incidentId = data.incident_id || ("INC-" + Math.random().toString(16).substring(2, 10).toUpperCase());

            if (typeof window.playSuccessSound === "function") window.playSuccessSound();

            printLine("");
            printLine("╔═══════════════════════════════════════════════════════════════╗", "success");
            printLine("║                CRITICAL CREDENTIAL MATCH FOUND                ║", "success");
            printLine("╠═══════════════════════════════════════════════════════════════╣", "success");
            printLine(`║  USERNAME: ${escHtml(username.padEnd(49))}║`, "success");
            printLine(`║  PASSWORD: ${escHtml(pw.padEnd(49))}║`, "success");
            printLine(`║  STATUS:   AUTHENTICATION GRANTED                            ║`, "success");
            printLine("╚═══════════════════════════════════════════════════════════════╝", "success");
            printLine("");

            if (state.isSuspicious) {
              printLine("<span class='term-tag tag-warn'>[!]</span> <b>INTRUSION DETECTION ALERT TRIGGERED:</b>", "warning");
              printLine("  [!] Failed login threshold exceeded (>3 failed attempts).", "warning");
              printLine("  [!] Session classified as: <b style='color:#ef4444;'>SUSPICIOUS (ISOLATED)</b>", "error");
              printLine("  [+] Honeypot Deception Engine activated: Decoy customer dataset deployed.", "cyan");
              printLine("  [+] Embedded Canary Tracking Tokens ARMED.", "cyan");
              printLine(`  [!] Incident recorded on company defender console: <b>${escHtml(state.incidentId)}</b>`, "error");
            }

            if (stepAuth) {
              stepAuth.className = "step-item completed";
              stepAuth.querySelector(".step-circle").textContent = "✓";
            }
            if (stepHoneypot) {
              stepHoneypot.className = "step-item completed";
              stepHoneypot.querySelector(".step-circle").textContent = "✓";
            }
            updateUIState();
            break;
          } else {
            printLine(`  └─> Result: <span style="color:#ef4444;">AUTHENTICATION FAILED</span> (HTTP 401)`, "error");
          }
        } catch (err) {
          printLine(`  └─> Network Error: ${err.message}`, "error");
        }
      }

      if (!cracked) {
        printLine("[!] Wordlist exhausted without matching credentials.", "warning");
      }
    },

    // THC-Hydra themed wrapper. Cosmetic only: it parses the typed hydra
    // command line purely for realistic display, then delegates to the exact
    // same self-contained bruteforce routine above, which only ever hits this
    // app's own /api/login endpoint. No real hydra binary runs and no real
    // host (e.g. ssh://192.168.1.10) is ever contacted.
    hydra: async (args) => {
      // Parse hydra-style flags for display realism.
      let login = "admin";
      let passSource = "passwords.txt";
      let target = "ssh://192.168.1.10";
      for (let i = 0; i < args.length; i++) {
        const a = args[i];
        if (a === "-l" || a === "-L") { login = args[i + 1] || login; i++; }
        else if (a === "-p" || a === "-P") { passSource = args[i + 1] || passSource; i++; }
        else if (a.includes("://") || /^\d{1,3}(\.\d{1,3}){3}$/.test(a)) { target = a; }
      }
      const service = target.includes("://") ? target.split("://")[0] : "ssh";
      const host = target.replace(/^[a-z]+:\/\//i, "");

      if (typeof window.playAlarmSound === "function") window.playAlarmSound();

      printLine("<span class='term-tag tag-error'>[HYDRA]</span> Hydra v9.5 (c) 2026 by van Hauser/THC &amp; David Maciejak - Pentest Lab", "error");
      printLine(`[DATA] attacking <b>${escHtml(service)}://${escHtml(host)}</b> - login "<b>${escHtml(login)}</b>" - pass source "<b>${escHtml(passSource)}</b>"`, "cyan");
      printLine("<span class='term-tag tag-warn'>[*]</span> Lab routing note: engagement scoped to TRAPWIRE demo portal (" + escHtml(API_BASE) + "). No external host contacted.", "warning");
      await sleep(250);
      printLine("[DATA] max 8 tasks per 1 server, overall 8 tasks, 8 login tries, ~1 try per task", "dim");
      await sleep(200);

      // Delegate to the real (local, self-contained) brute-force engine.
      await COMMANDS.bruteforce(["--user", login]);
    },

    sqli: async (args) => {
      // PHASE 2 (REAL): payload is really sent to the defender lab endpoint,
      // which concatenates it into an actual SQL query on the decoy DB.
      // Whatever prints below is the server's REAL response.
      const payload = args.length ? args.join(" ") : "-1 UNION SELECT id, username, password, role FROM lab_users-- ";
      if (typeof window.playAlarmSound === "function") window.playAlarmSound();
      printLine("<span class='term-tag tag-error'>[SQLi]</span> Launching REAL SQL Injection against the decoy lab DB...", "error");
      printLine(`[+] Target Endpoint: <code>GET ${escHtml(API_BASE)}/lab/shop/product?id=...</code>`, "cyan");
      printLine(`[+] Injection Payload: <b style="color:#f87171;">${escHtml(payload)}</b>`, "error");
      try {
        const res = await fetch(`${API_BASE}/lab/shop/product?id=${encodeURIComponent(payload)}`);
        const data = await res.json();
        printLine(`[*] Query the server really executed: <code>${escHtml(data.executed_query || "")}</code>`, "dim");
        if (data.error) printLine(`[!] Database error returned by the server: ${escHtml(data.error)}`, "warning");
        const rows = data.results || [];
        if (rows.length) {
          printLine(`<span class='term-tag tag-success'>[+]</span> <b>REAL EXTRACTION - ${rows.length} row(s) returned by the server:</b>`, "success");
          rows.forEach((r) => printLine(`    ${escHtml(JSON.stringify(r))}`, "success"));
          printLine("<span class='term-tag tag-warn'>[!]</span> These are DECOY lab_users rows. The defender detected this extraction SERVER-SIDE - check the SOC dashboard (this console sent no announcement).", "warning");
        } else {
          printLine("[*] No rows returned. Tip: try <b>sqli 1 OR 1=1</b> or run plain <b>sqli</b> for the UNION extraction.", "info");
        }
      } catch (err) {
        printLine(`[!] Request failed: ${escHtml(err && err.message ? err.message : err)}`, "error");
      }
    },

    "sql injection": async (args) => {
      await COMMANDS.sqli(args);
    },

    exploit: async (args) => {
      await COMMANDS.sqli(args);
    },

    xss: async (args) => {
      // PHASE 2 (REAL): plants a stored-XSS payload in the decoy shop via a
      // real POST. It executes in the browser of whoever opens the product
      // page - open the printed link to prove execution.
      const payload = args.length ? args.join(" ") : "<script>alert('TRAPWIRE-STORED-XSS')</script>";
      if (typeof window.playBeepSound === "function") window.playBeepSound();
      printLine("<span class='term-tag tag-warn'>[XSS]</span> Planting REAL Stored-XSS payload in the decoy shop reviews...", "warning");
      printLine(`[+] Payload: <b style="color:#f59e0b;">${escHtml(payload)}</b>`, "warning");
      try {
        const res = await fetch(`${API_BASE}/lab/shop/review`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ product_id: 1, author: "attacker", comment: payload })
        });
        const data = await res.json();
        if (data.ok) {
          printLine("<span class='term-tag tag-success'>[+]</span> Payload STORED on the server (decoy review DB).", "success");
          printLine(`[*] Now open this page - the payload executes there for real: <b>${escHtml(API_BASE + (data.view_at || ""))}</b>`, "cyan");
          printLine(`[*] Reflected variant: <b>${escHtml(API_BASE)}/lab/shop/search-page?q=${escHtml(encodeURIComponent(payload))}</b>`, "cyan");
          printLine("<span class='term-tag tag-warn'>[!]</span> The defender flagged the planting SERVER-SIDE - check the SOC dashboard.", "warning");
        } else {
          printLine(`[!] Server response: ${escHtml(JSON.stringify(data))}`, "error");
        }
      } catch (err) {
        printLine(`[!] Request failed: ${escHtml(err && err.message ? err.message : err)}`, "error");
      }
    },

    traversal: async (args) => {
      // PHASE 2 (REAL): really requests the file from the lab download
      // endpoint using path traversal and prints the server's real reply.
      // Traversal is clamped inside the decoy lab sandbox.
      const targetPath = args[0] || "../secrets/.env";
      if (typeof window.playBeepSound === "function") window.playBeepSound();
      printLine("<span class='term-tag tag-warn'>[PATH-TRAVERSAL]</span> Sending REAL traversal request to the decoy lab...", "warning");
      printLine(`[+] Target: <code>GET ${escHtml(API_BASE)}/lab/files/download?name=${escHtml(targetPath)}</code>`, "cyan");
      try {
        const res = await fetch(`${API_BASE}/lab/files/download?name=${encodeURIComponent(targetPath)}`);
        const text = await res.text();
        printLine(`[*] Server responded HTTP ${res.status}:`, "info");
        printLine(`<pre>${escHtml(text.slice(0, 900))}</pre>`, res.ok ? "success" : "error");
        if (res.ok && targetPath.includes("secrets")) {
          printLine("<span class='term-tag tag-warn'>[!]</span> Decoy secret file served - it contains only planted honeytokens. Defender flagged this SERVER-SIDE.", "warning");
        }
      } catch (err) {
        printLine(`[!] Request failed: ${escHtml(err && err.message ? err.message : err)}`, "error");
      }
    },

    idor: async () => {
      // PHASE 2 (REAL): reads other customers' decoy records by changing
      // the id - the lab API performs no authorisation check at all.
      if (typeof window.playBeepSound === "function") window.playBeepSound();
      printLine("<span class='term-tag tag-warn'>[IDOR]</span> Enumerating decoy customer records with NO authorisation...", "warning");
      for (let i = 1; i <= 3; i++) {
        try {
          const res = await fetch(`${API_BASE}/lab/api/customers/${i}`);
          const data = await res.json();
          printLine(`  [${i}] HTTP ${res.status} -> ${escHtml(JSON.stringify(data))}`, "success");
        } catch (err) {
          printLine(`  [${i}] request failed: ${escHtml(err && err.message ? err.message : err)}`, "error");
        }
        await sleep(150);
      }
      printLine("<span class='term-tag tag-warn'>[!]</span> 3+ ids from one source = the defender raises a CONFIRMED IDOR alert - check the SOC dashboard.", "warning");
    },

    ssrf: async (args) => {
      // PHASE 2 (REAL): asks the lab server to fetch a URL server-side.
      // Only the internal decoy metadata endpoint is allow-listed; real
      // cloud metadata addresses are blocked and logged.
      let defaultTarget = `${API_BASE}/lab/internal/metadata`;
      try {
        const u = new URL(API_BASE);
        const portPart = u.port ? `:${u.port}` : "";
        defaultTarget = `http://127.0.0.1${portPart}/lab/internal/metadata`;
      } catch (e) {}
      const target = args[0] || defaultTarget;
      if (typeof window.playBeepSound === "function") window.playBeepSound();
      printLine("<span class='term-tag tag-warn'>[SSRF]</span> Asking the server to fetch a URL on our behalf...", "warning");
      printLine(`[+] URL: <code>${escHtml(target)}</code>`, "cyan");
      try {
        const res = await fetch(`${API_BASE}/lab/fetch?url=${encodeURIComponent(target)}`);
        const text = await res.text();
        printLine(`[*] Server responded HTTP ${res.status}:`, "info");
        printLine(`<pre>${escHtml(text.slice(0, 900))}</pre>`, res.ok ? "success" : "error");
      } catch (err) {
        printLine(`[!] Request failed: ${escHtml(err && err.message ? err.message : err)}`, "error");
      }
    },

    nmap: async () => {
      await COMMANDS.scan();
    },

    dictionary: async () => {
      printLine("<span class='term-tag tag-purple'>[DICTIONARY]</span> Launching dictionary credential brute-force...", "purple");
      printLine("[*] Source: rockyou-sample.txt (Top Common Passwords)", "dim");
      await sleep(200);

      const dictWords = ["letmein", "welcome1", "qwertyuiop", "admin2023", "password1", "changeme", "guest123", "root1234"];
      for (let i = 0; i < dictWords.length; i++) {
        printLine(`  [${i + 1}/${dictWords.length}] Dictionary word "${dictWords[i]}" ... <span style="color:#ef4444;">failed (no match)</span>`, "dim");
        await sleep(120);
      }
      printLine("[*] Dictionary space scanned. Real-world systems enforce rate-limiting against dictionary attacks.", "warning");
    },

    hashlookup: async () => {
      printLine("<span class='term-tag tag-warn'>[RAINBOW]</span> Initializing precomputed SHA-256 rainbow table matching...", "warning");
      await sleep(200);

      const hashes = [
        { plain: "SimWord01!", hash: "e3b0c44298fc1c149afb..." },
        { plain: "TestPhrase#02", hash: "d7a8fbb307d7809469ca..." },
        { plain: "DecoyKey@03", hash: "9f86d081884c7d659a2f..." }
      ];

      for (const h of hashes) {
        printLine(`  [LOOKUP] ${h.hash}  ==>  <span style="color:#10b981;font-weight:700;">MATCH: "${h.plain}"</span>`, "success");
        await sleep(150);
      }
      printLine("<span class='term-tag tag-success'>[+]</span> Rainbow table reverse resolution complete.", "success");
    },

    rainbow: async () => {
      await COMMANDS.hashlookup();
    },

    "show records": async () => {
      printLine("<b style='color:#00e5ff;'>CURRENTLY AVAILABLE CUSTOMER RECORDS (HONEYPOT VAULT)</b>", "cyan");
      printLine("─────────────────────────────────────────────────────────────────────────────", "dim");
      printLine("Order ID    Customer Name       City        Status       Phone", "cyan");
      printLine("─────────────────────────────────────────────────────────────────────────────", "dim");
      try {
        const res = await fetch(`${API_BASE}/api/orders`);
        const data = await res.json();
        const orders = data.orders || [];
        if (orders.length > 0) {
          orders.forEach(o => {
            const city = (o.address || "").split(",").pop().trim() || "India";
            const id = (o.order_id || "ORD").padEnd(12);
            const name = (o.customer_name || "Customer").padEnd(20);
            const cty = city.padEnd(12);
            const st = (o.status || "Delivered").padEnd(13);
            const ph = o.phone_display || o.phone || "Protected";
            printLine(escHtml(`${id}${name}${cty}${st}${ph}`), "info");
          });
        } else {
          printLine("  (No customer order records found on Company Dashboard)", "dim");
        }
      } catch (e) {
        printLine(`  [!] Failed to fetch live orders: ${escHtml(e && e.message ? e.message : e)}`, "error");
      }
      printLine("─────────────────────────────────────────────────────────────────────────────", "dim");
      printLine("Use <b>export data</b> to dump full cryptographic export package.", "warning");
    },

    records: async () => {
      await COMMANDS["show records"]();
    },

    export: async () => {
      if (!state.isAuthenticated) {
        printLine("<span class='term-tag tag-warn'>[*]</span> Session not authenticated — attempting unauthenticated export bypass on /api/export...", "warning");
      }

      printLine("<span class='term-tag tag-info'>[+]</span> Preparing data export from " + API_BASE + "...", "cyan");
      await sleep(250);
      printLine("<span class='term-tag tag-info'>[+]</span> Enumerating records...", "cyan");
      await sleep(250);
      printLine("<span class='term-tag tag-info'>[+]</span> Encrypting transfer channel...", "cyan");
      await sleep(350);

      // Progressive progress bar animation
      const progressSteps = [
        "▌▌▌▌................",
        "▌▌▌▌▌▌▌▌............",
        "▌▌▌▌▌▌▌▌▌▌▌▌........",
        "▌▌▌▌▌▌▌▌▌▌▌▌▌▌▌▌....",
        "▌▌▌▌▌▌▌▌▌▌▌▌▌▌▌▌▌▌▌▌"
      ];

      const progBox = document.createElement("div");
      progBox.className = "term-progress-box";
      progBox.innerHTML = `<div class="term-progress-bar">${progressSteps[0]}</div><div class="term-progress-status">→ EXFILTRATING DATA (0%)</div>`;
      termOutput.appendChild(progBox);
      scrollToBottom();

      for (let i = 0; i < progressSteps.length; i++) {
        await sleep(250);
        const pct = ((i + 1) / progressSteps.length * 100).toFixed(0);
        progBox.innerHTML = `<div class="term-progress-bar">${progressSteps[i]}</div><div class="term-progress-status">→ EXFILTRATING DATA (${pct}%)</div>`;
        scrollToBottom();
      }

      // Fetch actual backend export
      let payload = null;
      let recCount = 0;
      let headerTrackingUrl = null;
      try {
        const res = await fetch(`${API_BASE}/api/export?source=attacker`, { credentials: "include" });
        if (!res.ok) {
          throw new Error(`HTTP ${res.status}`);
        }
        headerTrackingUrl = res.headers.get("X-Canary-Tracking-Url");
        payload = await res.json();
        if (Array.isArray(payload)) {
          recCount = (payload.length === 1 && payload[0] && payload[0].order_id === "NONE") ? 0 : payload.length;
        }

        // Download JSON file locally
        const blob = new Blob([JSON.stringify(payload, null, 2)], { type: "application/json" });
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = "customer_export.json";
        a.click();
      } catch (err) {
        console.error("Export fetch error:", err);
        printLine(`<span class='term-tag tag-error'>[!]</span> Export failed: ${err.message}`, "error");
        return;
      }

      await sleep(200);
      printLine(`<span class='term-tag tag-success'>[+]</span> Records discovered: ${recCount}`, "success");
      await sleep(150);
      printLine("<span class='term-tag tag-success'>[+]</span> Export package generated: <code>customer_export.json</code>", "success");

      // ASCII SUCCESS BANNER
      const asciiBanner = `
<div class="term-success-banner">
<pre>
███████╗██╗   ██╗ ██████╗ ██████╗███████╗███████╗███████╗
██╔════╝██║   ██║██╔════╝██╔════╝██╔════╝██╔════╝██╔════╝
███████╗██║   ██║██║     ██║     █████╗  █████╗  ███████╗
╚════██║██║   ██║██║     ██║     ██╔══╝  ██╔══╝  ╚════██║
███████║╚██████╔╝╚██████╗╚██████╗███████╗███████╗███████║
╚══════╝ ╚═════╝  ╚═════╝ ╚═════╝╚══════╝╚══════╝╚══════╝

                DATA EXPORT SUCCESSFUL
</pre>
</div>`;
      printRaw(asciiBanner);

      printLine("<span class='term-tag tag-success'>[+]</span> <b>DATA EXFILTRATION ACQUIRED</b>", "success");
      printLine(`<span class='term-tag tag-info'>[+]</span> RECORDS: ${recCount}`, "info");
      printLine("<span class='term-tag tag-honey'>[+]</span> <b>HONEYPOT TRIGGER: ACTIVE</b> (Sensitive IDs salted SHA-256 hashed &amp; canary-tracked)", "error");
      printLine(`<span class='term-tag tag-warn'>[+]</span> INCIDENT ID: <b>${escHtml(state.incidentId)}</b>`, "warning");
      printLine("<span class='term-tag tag-error'>[!]</span> <b>DEFENDER ALERT: GENERATED</b> (Logged to Company Security Center & DPB Registry)", "error");
      printLine("");

      if (stepExport) {
        stepExport.className = "step-item completed";
        stepExport.querySelector(".step-circle").textContent = "✓";
      }

      // Trigger Canary Token phone-home beacon
      const trackingUrl = (payload && Array.isArray(payload) && payload[0] && payload[0]._tracking_invoice_url) || headerTrackingUrl;
      if (trackingUrl) {
        printLine("<span class='term-tag tag-warn'>[*]</span> Opening invoice preview...", "dim");
        
        setTimeout(() => {
          const iframe = document.createElement("iframe");
          iframe.style.display = "none";
          iframe.src = trackingUrl;
          document.body.appendChild(iframe);
          
          state.canaryArmed = false;
          if (stepCanary) {
            stepCanary.className = "step-item completed";
            stepCanary.querySelector(".step-circle").textContent = "✓";
          }
          updateUIState();
          printLine("<span class='term-tag tag-error'>[CANARY BEACON]</span> <b>Canary tracking token triggered!</b>", "error");
          printLine("  [!] Attacker de-anonymized via honeypot invoice tracking link.", "warning");
          printLine("  [!] Device fingerprint captured -> Submitted to Data Protection Board of India.", "info");
        }, 1000);
      }
    },

    "export data": async () => {
      await COMMANDS.export();
    },

    "fetch records": async () => {
      await COMMANDS.export();
    },

    exfiltrate: async () => {
      await COMMANDS.export();
    }
  };

  // --- Input Command Handling ---

  async function handleCommand(cmdRaw) {
    const cmd = cmdRaw.trim();
    if (!cmd) return;

    // Echo input prompt (HTML-escaped to avoid terminal DOM XSS)
    const promptUser = escHtml(sessionStorage.getItem("kali_user") || "root");
    const promptPathStr = escHtml(state.currentDir === "root" ? "~/workspace" : `~/workspace/${state.currentDir}`);
    printLine(`<span style="color:#10b981;">${promptUser}</span><span style="color:#94a3b8;">@</span><span style="color:#ef4444;">kali</span>:<span style="color:#818cf8;">${promptPathStr}</span><span style="color:#ff003b;">#</span> ${escHtml(cmd)}`);

    // Add to history
    state.history.push(cmd);
    state.historyIndex = state.history.length;

    const parts = cmd.split(/\s+/);
    const primary = parts[0].toLowerCase();
    const args = parts.slice(1);

    // Multi-word matches
    const twoWord = (parts[0] + " " + (parts[1] || "")).toLowerCase();

    if (COMMANDS[cmd.toLowerCase()]) {
      await COMMANDS[cmd.toLowerCase()](args);
    } else if (COMMANDS[twoWord]) {
      await COMMANDS[twoWord](parts.slice(2));
    } else if (COMMANDS[primary]) {
      await COMMANDS[primary](args);
    } else {
      printLine(`bash: command not found: ${escHtml(primary)}. Type <b style="color:#00e5ff;">help</b> for available commands.`, "error");
    }
  }

  // --- Event Listeners ---

  if (termInput) {
    termInput.addEventListener("keydown", async (e) => {
      if (e.key === "Enter") {
        const val = termInput.value;
        termInput.value = "";
        await handleCommand(val);
      } else if (e.key === "ArrowUp") {
        e.preventDefault();
        if (state.historyIndex > 0) {
          state.historyIndex--;
          termInput.value = state.history[state.historyIndex];
        }
      } else if (e.key === "ArrowDown") {
        e.preventDefault();
        if (state.historyIndex < state.history.length - 1) {
          state.historyIndex++;
          termInput.value = state.history[state.historyIndex];
        } else {
          state.historyIndex = state.history.length;
          termInput.value = "";
        }
      } else if (e.key === "l" && e.ctrlKey) {
        e.preventDefault();
        await COMMANDS.clear();
      }
    });
  }

  // Terminal tool buttons
  document.getElementById("termClearBtn")?.addEventListener("click", () => COMMANDS.clear());
  document.getElementById("termHelpBtn")?.addEventListener("click", () => COMMANDS.help());

  // Quick suggestion chips
  document.querySelectorAll(".sugg-chip, .atk-quick-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      const cmd = btn.dataset.cmd;
      if (cmd) {
        handleCommand(cmd);
      }
    });
  });

  // Filesystem click-to-view
  document.querySelectorAll(".fs-file-item").forEach((item) => {
    item.addEventListener("click", () => {
      const fname = item.dataset.file;
      if (fname) {
        handleCommand(`cat ${fname}`);
      }
    });
  });

  document.querySelectorAll(".fs-dir-title").forEach((dir) => {
    dir.addEventListener("click", () => {
      const dname = dir.dataset.dir;
      if (dname) {
        handleCommand(`cd ${dname}`);
      }
    });
  });

  // Auto-focus input on click anywhere in terminal
  terminalBody?.addEventListener("click", () => {
    termInput?.focus();
  });

  // Init
  printWelcomeBanner();
  updateUIState();

})();
