# TRAPWIRE — Security Audit Report

**Repository Branch:** `security/production-hardening`  
**Production Target Noted in Scope:** `https://trapwire-e573.onrender.com/` (read-only/static audit scope; no destructive testing executed against production)  
**Technology Stack:** Python 3.12+/3.13, FastAPI (`0.115.0`), Uvicorn (`0.30.6`), Starlette SessionMiddleware + Jinja2 (`3.1.4`), Vanilla JS/CSS frontend, MySQL (`pymysql==1.2.3`) with persistent SQLite fallback, ReportLab (`4.2.2`), Cryptography (`50.0.1`), bcrypt (`5.0.0`), PyOTP (`2.10.0`), Pydantic (`2.13.4`).

---

## 1. Executive Summary

Prior to this hardening engagement, TRAPWIRE exhibited multiple Critical and High-severity security gaps typical of capstone/prototype deployments exposed to the public internet: static hardcoded administrator credentials, unauthenticated administrative APIs and WebSockets, permissive CORS with credentials enabled, predictable cookie secrets/salts, external CDN script/font dependencies without Subresource Integrity, XSS-prone DOM insertion (`innerHTML`), unescaped ReportLab PDF XML paragraphs, unvalidated client IP headers (`X-Forwarded-For`), an unbounded SSRF-risk geolocation call, and always-on deliberately vulnerable honeypot/lab routes on the main web process.

Every identified application-level finding was remediated in code across `app/security.py`, `app/auth.py`, `app/provision_admin.py`, `app/main.py`, `app/database.py`, `app/dpb.py`, `app/reports.py`, `app/lab.py`, `app/attacker_server.py`, `app/state.py`, `app/data.py`, `templates/*`, `static/js/*`, `static/css/*`, `Dockerfile`, `docker-compose.yml`, `render.yaml`, `.env.example`, and `.github/workflows/security.yml`, and verified with automated regression tests against isolated temporary SQLite databases.

**Honest Residual Limitations (Updated Post-Phase 3–8 CI Verification):**  
- No external certification (ISO/IEC 27001, SOC 2, DPDP certification, or CERT-In audit sign-off) is claimed by this report; AI-assisted verification and automated scanners do not replace an independent human penetration test.
- Local Windows workstation lacks Docker/MySQL/Trivy/Gitleaks (`is_admin=False`), so live `mysql:8.0`, Docker builds, Trivy image/fs, Gitleaks, Playwright Chromium E2E, and OWASP ZAP baseline were verified in Ubuntu GitHub Actions ([Run `46852813272`](https://github.com/AkashLadde/Trapwire-/actions/runs/46852813272) — **6/6 jobs passed**).
- Historical commits prior to Phase 3 (`91d52c271b`–`36af008`) still retain legacy credential literals in git history; rotate any exposed historical credentials and evaluate history rewriting under **Checkpoint C** (`SECRET_ROTATION_PLAN.md`).
- Live staging/production Managed MySQL TLS provisioning (`MYSQL_SSL_CA`), Render `sync: false` secrets, and physical ESP32/Pi hardware connection remain pending operator approval (**Checkpoints A–E**).

---

## 2. Audit Methodology & Scope

1. **Full Static Repository Inspection:** Reviewed backend Python modules (`app/*.py`), schemas (`trapwire_mysql_schema.sql`), frontend templates (`templates/*.html`), client JavaScript (`static/js/*.js`), stylesheets (`static/css/*.css`), container/PaaS manifests (`Dockerfile`, `docker-compose.yml`, `render.yaml`, `Procfile`, `.env.example`), hardware scripts (`hardware/*`), and existing test suites.
2. **Dynamic Verification (Isolated Localhost Only):** Built `test_security_hardening.py` (20 tests) and updated `test_hardware_triggering.py`, `test_audit_fixes.py`, `test_full_system.py`, and `test_lab_attacks.py` to test authentication, MFA, lockout, RBAC, CSRF, Origin checks, CSP/headers, CORS, WebSocket auth, PDF XML escaping, CSV formula sanitization, CSPRNG canary tokens, SSRF validation, lab production disablement, and DPDP/CERT-In workflows against temporary per-test DBs.
3. **Static Secret & Frontend Hygiene Scan:** Executed JavaScript syntax validation (`node --check`) and pattern scanning for hardcoded passwords/keys, inline HTML event handlers (`onclick=`), and external CDN URLs.

---

## 3. Initial Findings Register

| ID | Severity | Category | Vulnerable Component / Pattern (Pre-Remediation) | Security Impact | Remediation Status |
|---|---|---|---|---|---|
| **TW-01** | Critical | Hardcoded Credentials / Secrets | `Admin@2026!`, `rootpass`, `strongpass`, static `TRAPWIRE_SECRET`/`HASH_SALT` fallbacks across `app/state.py`, `app/main.py`, `templates/company_login.html`, `docker-compose.yml`, `.env.example`, `README.md`, `attacker_portal.html` | Public admin account takeover on any deployment; forged session cookies and predictable PII hashes | **Fixed in HEAD** (Note: prior commits remain in git history) |
| **TW-02** | Critical | Missing Authentication & RBAC | `/company/dashboard`, `/dpb*`, `/api/orders`, `/api/export`, `/api/users`, `/api/projects`, `/api/alerts`, `/api/submitted-reports`, `/api/hardware/silence`, `/api/reset-demo` lacked fail-closed DB-backed auth & role enforcement | Unauthenticated read/write/export of order data, alert tampering, state wipe via `GET /api/reset-demo` | **Fixed** (`auth.require_auth` + deny-by-default RBAC + `POST`-only reset) |
| **TW-03** | Critical | Permissive CORS + Missing CSRF | `allow_origin_regex` / wildcard origins with `allow_credentials=True`; state-changing endpoints lacked CSRF tokens & Origin verification | Cross-site request forgery against authenticated operators and cross-origin API exfiltration | **Fixed** (`security.get_allowed_cors_origins`, `X-CSRF-Token`, Origin check) |
| **TW-04** | High | Always-On Honeypot in Production Process | `/lab/*` and `/attacker/*` routes active regardless of environment | Deliberately vulnerable SQLi/XSS/IDOR/LFI/SSRF surface unnecessarily exposed on production gateway | **Fixed** (`TRAPWIRE_LAB_MODE=0` default in production + Render/Docker configs; single-container limitation documented) |
| **TW-05** | High | Plaintext/Weak Auth Session Lifecycle | Cookie-only session without server-side revocation, idle timeout, account lockout, password policy, MFA, or session rotation | Session fixation, credential stuffing, inability to revoke compromised sessions | **Fixed** (`sessions` DB table, `bcrypt` 12 rounds, lockout, PyOTP TOTP + recovery codes, step-up reauth) |
| **TW-06** | High | DOM XSS & Inline Script Execution | `innerHTML` string interpolation of telemetry/order/user strings in `static/js/company.js`, `workspace.js`, `attacker_terminal.js`; inline `<script>` / `onclick=` in templates | Persistent/reflected XSS inside authenticated SOC dashboard and canary beacon page | **Fixed** (safe DOM element APIs, nonce CSP `script-src 'self' 'nonce-...'`, inline handlers removed) |
| **TW-07** | High | Unescaped ReportLab PDF XML & CSV Injection | Raw attacker/order fields interpolated directly into ReportLab `Paragraph()` and unguarded CSV exports | ReportLab XML parser crash/injection; spreadsheet formula injection (`=CMD|...`) on analyst exports | **Fixed** (`security.pdf_escape`, `security.sanitize_csv_cell`) |
| **TW-08** | High | Predictable Canary Tokens & Path Traversal Risk | Static/unregistered canary tokens and unvalidated report download filenames | Unregistered token spam/alert flooding; directory traversal outside storage folders | **Fixed** (CSPRNG 24-byte URL-safe tokens registered in DB with TTL/revocation + `safe_resolve_child`) |
| **TW-09** | Medium | Unauthenticated WebSockets & Spoofable Client IP | `/ws/alerts`, `/ws/threat-stream`, `/api/threat-stream` accepted unauthenticated upgrades; `X-Forwarded-For` trusted unconditionally | Unauthorized live alert interception; IP-based rate-limit bypass & fake geo attribution | **Fixed** (`auth.authenticate_websocket` + `TRAPWIRE_TRUSTED_PROXIES` CIDR validation) |
| **TW-10** | Medium | SSRF & External CDN Dependencies | Outbound HTTP geo lookup without public-IP verification (`ip-api`); Google Maps iframes, Google Fonts CSS, CDN Chart.js loaded without SRI | Server-side probing / data leakage to third-party domains & external script supply-chain exposure | **Fixed** (`security.validate_outbound_url` + opt-in lookup flag + local SVG/Canvas UI) |
| **TW-11** | Medium | Missing Database Identifier Validation & Unencrypted Remote MySQL | Raw `MYSQL_DATABASE` interpolated in `CREATE DATABASE`; MySQL client lacked SSL CA support; hardware telemetry endpoint lacked shared-secret ingest check | SQL identifier injection risk; plaintext DB transit on remote MySQL; spoofed Pi sensor telemetry | **Fixed** (`security.validate_sql_identifier`, `MYSQL_SSL_CA`/`MYSQL_SSL`, `TRAPWIRE_HW_INGEST_TOKEN`) |
| **TW-12** | Medium | Container & CI Posture | Dockerfile ran as root without `HEALTHCHECK` or `.dockerignore`; misleading static `ISO 27001`/`SOC 2` compliance UI badges | Elevated container blast radius; misleading compliance posture statements | **Fixed** (non-root `trapwire` user UID `10001`, `.dockerignore`, honest governance UI) |

---

## 4. Current Static Verification Summary

- **`audit_scan.py` (Post-Edit Run):**  
  - `53` tracked git files; `502` workspace files scanned (excluding `.git`, `__pycache__`, `.pytest_cache`).
  - Frontend external CDN / inline `onclick=` hits: **`0`**.
  - Production application code secret/password literal hits: **`0` unintended secrets** (the scanner matched intentional decoy constant `DECOY_API_KEY` at `app/lab.py:99`, denylist validation tuples in `app/security.py:42,49,50,62`, placeholder `"YOUR_WIFI_PASSWORD"` in `hardware/legacy/esp32_standalone_wifi_honeypot.ino:32`, and keys in the gitignored local `.env` file).
  - Historical git log hits: Old commits `89da7e0380`, `3ded7a2cbe`, `cf048f6e26`, `86c5c037d2`, `91d52c271b` still contain legacy credentials/decoy keys.

---

## 5. Outstanding Operational Checkpoints (Outside Code)

1. **Rotate Any Historically Committed Credentials & Secrets (Checkpoint C):** Because legacy values (`Admin@2026!`, `rootpass`, `strongpass`, `TRAPWIRE-DECOY...`) appear in older Git commits (`91d52c271b` through `36af008`), treat any reused password/salt from prior deployments as compromised, generate fresh secrets before deploying, and decide whether to run `git filter-repo` / BFG Repo-Cleaner on history before public release.
2. **Continuous CI Security Gates Verified:** All 6 jobs in [`.github/workflows/security.yml`](.github/workflows/security.yml) (Gitleaks, Bandit, Semgrep, `pip-audit`, CycloneDX SBOM, Playwright E2E, OWASP ZAP baseline, live `mysql:8.0`, Docker runtime, Trivy image/fs) passed on GitHub Actions ([Run `46852813272`](https://github.com/AkashLadde/Trapwire-/actions/runs/46852813272)).
3. **Provision Managed MySQL TLS & Render Secrets (Checkpoints A, B, D, E):** Configure Managed MySQL + `MYSQL_SSL_CA` (`MYSQL_SSL_VERIFY_IDENTITY=true`) and Render `sync: false` secrets before staging cutover and production merge.
