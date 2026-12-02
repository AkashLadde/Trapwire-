# TRAPWIRE — Continuous Security Operations & Monitoring Plan

---

## 1. Automated CI & Scheduled Monitoring (`.github/workflows/security.yml`)

- **Trigger Coverage:** Every push/PR to `main` or `security/*` PLUS scheduled **weekly Mondays at 03:00 UTC** (`cron: "0 3 * * 1"`), plus manual `workflow_dispatch`.
- **Six Continuous Controls Executed Automatically:**
  1. `Secret Detection (Gitleaks)`: Scans full commit tree against `.gitleaks.toml`.
  2. `SAST + SCA + SBOM`: Runs `node --check`, Bandit (`-lll -ii` & non-allowlisted Medium check), Semgrep (`258` rules across Python/JS/Secrets/OWASP), `pip-audit -r requirements.txt --strict`, and generates CycloneDX `1.6` SBOM.
  3. `Security, Concurrency, Migration & App Suites`: Executes 34 security/concurrency/migration tests + hardware, audit, system, and lab isolation suites.
  4. `Playwright Browser E2E & Controlled HTTP Security Probe`: Executes real Chromium DOM tests + HTTP security header checks + OWASP ZAP baseline against an isolated local instance.
  5. `Real MySQL 8.0 Integration Suite`: Tests live `mysql:8.0` transactions, concurrency locks, HMAC chains, FK constraints, and backup/restore under `TRAPWIRE_ENV=production`.
  6. `Container Runtime & Trivy Scan`: Builds `Dockerfile` & `Dockerfile.honeypot`, validates non-root UIDs, `503` degraded mode, live MySQL container-to-container `/healthz`, honeypot isolation, and `0 CRITICAL,HIGH` fixable Trivy findings.

---

## 2. Runtime Security Telemetry & In-App Signals

- **24-Hour Security Overview (`/api/security/overview`, `#tab-security-admin`):** Aggregates real DB counts (`audit_logs` & `rate_limit_events`) over the rolling 24-hour window (`login_failures_24h`, `lockouts_24h`, `rate_limit_hits_24h`, `authz_denials_24h`, `ssrf_blocks_24h`, `csrf_rejections_24h`, `hardware_rejections_24h`), plus live `audit_chain` HMAC verification (`db_verify_audit_chain()`).
- **WebSocket Real-Time Security Streams (`/ws/alerts`, `/ws/threat-stream`):** Protected by session permissions (`alerts:read`), Origin checks, per-user socket cap (`5`), frame rate limits (`30/10s`), and instant revocation (`_close_revoked_sockets` close code `4401`).
- **Automated Anomaly Thresholds Requiring Operator Action:**
  - `audit_chain.ok == false`: Immediate Sev-1 investigation for DB write tampering or key mismatch.
  - Spike in `login_failures_24h` / `lockouts_24h` / `rate_limit_hits_24h`: Check source IPs (via trusted proxy config `TRAPWIRE_TRUSTED_PROXIES`), verify lockout integrity, consider upstream WAF throttling.
  - Repeated `hardware_rejections_24h`: Audit device IDs in `/api/hardware/devices`; rotate or revoke compromised edge tokens immediately.
  - Recurring `/healthz` `503` alerts: Check Managed MySQL connectivity/pool saturation (note: app fails closed rather than dropping to SQLite).
