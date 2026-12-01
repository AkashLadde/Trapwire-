# TRAPWIRE — Security & Regression Test Results

**Verification Run Date:** 2026-12-01  
**Git Branch:** `security/production-hardening`  
**Execution Scope:** All Python/pytest runs executed on localhost against isolated temporary SQLite databases (`tempfile.TemporaryDirectory`) with `PyMySQL` unit checks and `TestClient` / local ephemeral `uvicorn` sockets. **Zero requests were sent to `https://trapwire-e573.onrender.com/`.**  
**Currency Note:** Every test suite and check reported below was executed **after the final code edit** (`app/lab.py` loopback proxy exemption in `lab_fetch` and `app/database.py` step-up `reauth_at=0.0` fix).

---

## 1. Automated Python Security & Functional Test Suites

| Suite / Command | Scope Covered | Latest Result | Exact Counts / Outcome |
|---|---|---|---|
| `python3.13 -m pytest -v test_security_hardening.py` | Fail-closed prod config, login hygiene, bcrypt & password policy, lockout & unlock, single-use password reset, PyOTP MFA + single-use recovery code bypass check, unauthenticated fail-closed endpoints, RBAC + CSRF + Origin + session rotation + logout revocation, headers/CSP/CORS, WebSocket auth, ReportLab XML escaping & CSV formula guard, CSPRNG canary TTL/revocation/DOM safety, SSRF guard, prod lab gating, DPDP erasure & >=180d CERT-In retention, idle timeout & session revoke, 429 rate limits, hardened dashboard & preserved audit logs, DPO re-auth authorization, SQL identifier check & attacker portal hardening | **PASSED** (Exit 0, `23.12s`) | **20 passed, 0 failed** |
| `python3.13 test_hardware_triggering.py` | Hardware silence on 10 login/session events, single frame per SQLi attack, 10 allowlisted attack vectors, mute/silence/BOOT ack, authenticated HTTP integration | **PASSED** (Exit 0) | **4/4 test sections passed, 0 failed** |
| `python3.13 test_audit_fixes.py` | Salted SHA-256 export hashing, empty export handling, `PyMySQL` `DictCursor` order mapping, unauthenticated fail-closed APIs, provisioned admin login, zero false alerts on polling, no fabricated hardware telemetry, 404/400 validation, traversal block, `/api/users` & `/api/projects` CRUD + re-auth delete, attacker portal hygiene | **PASSED** (Exit 0) | **16 passed, 0 failed** |
| `python3.13 test_full_system.py` | E2E landing page & fail-closed routes, lab password redaction, admin auth + order creation + salted SHA-256 export + registered DB canary hit + DPDP preliminary & final report flow | **PASSED** (Exit 0) | **3/3 E2E sections passed, 0 failed** |
| `python3.13 test_lab_attacks.py` | Live localhost ephemeral `uvicorn` HTTP suite: T1 product fetch, T2-T4 SQLi (`UNION`), T5-T7 stored & reflected XSS in isolated lab DB, T8 IDOR, T9a-T9c LFI/traversal sandbox clamping, T10a-T10b SSRF allowlist & metadata block, T11a-T11f authenticated SOC alerts & fail-closed `/api/alerts`, T12 stats, T13 `PENDING_REVIEW` DPDP draft | **PASSED** (Exit 0) | **22 passed, 0 failed** |

*(Total automated test checks executed after final edit: **20 pytest tests + 16 audit checks + 22 live-HTTP lab checks + 4 hardware sections + 3 full-system E2E sections**, all passing with 0 failures and 0 skipped tests.)*

---

## 2. Static Analysis & Runtime Hygiene Checks

| Check | Command / Tool | Result | Findings / Notes |
|---|---|---|---|
| Frontend JS syntax check | `node --check static/js/company.js`, `workspace.js`, `attacker_terminal.js` | **PASSED** (Exit 0) | Zero syntax errors across all 3 client scripts |
| CLI Admin Provisioning | `python3.13 -m app.provision_admin --help` | **PASSED** (Exit 0) | Clean CLI arguments, role choices, `--enable-mfa`, `--password-stdin` |
| `.gitignore` enforcement | `git check-ignore -v .env trapwire.db honeypot_lab.db` | **PASSED** (Exit 0) | Local `.env` (`.gitignore:10`) and `*.db` (`.gitignore:13`) properly ignored |
| Static secret & UI scan | Workspace & git-log regex scanner (`audit_scan.py`) | **Completed** (Exit 0) | **0** inline HTML `onclick=`, **0** external CDN script/font/map links; **0** unintended secrets in code/templates (`app/lab.py:99` decoy honeytoken string, `app/security.py` denylist constants, `hardware/legacy/*.ino:32` `"YOUR_WIFI_PASSWORD"`, local untracked `.env` keys, and historical git commits noted transparently) |

---

## 3. External Tools Not Executed Locally (Honest Verification Scope)

The following external tools were checked on the workstation and returned `False` (not installed locally):

| Tool | Local Status | Alternative / Planned Coverage |
|---|---|---|
| `pip-audit` (SCA) | **Not Installed** (`pip-audit=False`) | Defined in `.github/workflows/security.yml` (`sast-and-sca` job) against `requirements.txt` (`16` pinned dependencies) |
| `bandit` (SAST) | **Not Installed** (`bandit=False`) | Defined in `.github/workflows/security.yml` (`bandit -r app/ -x app/lab.py -ll -ii`) |
| `gitleaks` (Secret History Scan) | **Not Installed** (`gitleaks=False`) | Defined in `.github/workflows/security.yml` (`gitleaks/gitleaks-action@v2` with `fetch-depth: 0`) |
| `trivy` & `docker` (Container Build & Scan) | **Not Installed** (`docker=False`, `trivy=False`) | `Dockerfile` validated by inspection; image build & Trivy (`CRITICAL,HIGH`) scan defined in `.github/workflows/security.yml` |
| `semgrep` | **Not Installed** (`semgrep=False`) | Optional SAST addition in CI |
| Live MySQL Daemon (`localhost:3306`) | **Not Reachable Locally** | Runtime tests fell back to SQLite; `PyMySQL` row mapping verified in `test_audit_fixes.py` A4 and SQL identifier guard in `test_security_hardening.py` |
