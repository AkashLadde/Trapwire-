# TRAPWIRE — Automated Security & Regression Test Results

**Verification Branch:** `security/production-hardening`  
**Local Run Scope:** Isolated per-test SQLite DBs + ephemeral `127.0.0.1` ports + headless Microsoft Edge Chromium (Playwright `1.65.3`).  
**Cloud CI Verification:** [GitHub Actions Run `46852813272`](https://github.com/AkashLadde/Trapwire-/actions/runs/46852813272) (Commit `37c1b0c`, all 6 jobs `conclusion=success`).  
**Production Safety:** Zero requests executed against `https://trapwire-e573.onrender.com/`.

---

## 1. Automated Python & Browser Suites

| Suite / Command | Scope Verified | Local Result | CI Result (`46852813272`) |
|---|---|---|---|
| `pytest -v test_security_hardening.py` | Fail-closed prod config & degraded `503` lifespan DB outage, zero leaked default creds, bcrypt/policy, lockout/unlock, reset token single-use, MFA onboarding/bypass/replay/rotation, RBAC/CSRF/Origin, CSP/headers/CORS, WS auth & revocation, ReportLab XML/CSV escaping, CSPRNG canaries, SSRF IPv4/IPv6/obfuscated, host/body cap, prod lab `404`, DPDP erasure/retention, audit hash chain, checksummed backup/restore, hardware nonce/revocation (**30 tests**) | **30 passed, 0 failed** (`exit 0`) | **PASSED** (`exit 0`, Job `143361613340`) |
| `pytest -v test_concurrency_and_migrations.py` | Multi-thread race resistance (TOTP replay, recovery codes, lockout, DB rate limits, HW nonces), concurrent HMAC audit chain + retention anchor, legacy schema migration (`orders` + `users` columns) + session purge on restore, SSRF pre-connect DNS pinning (`safe_http_get`), instant mid-stream WS close `4401` (**4 tests**) | **4 passed, 0 failed** (`exit 0`) | **PASSED** (`exit 0`, Job `143361613340`) |
| `pytest -v test_browser_e2e.py` | Headless browser E2E (`127.0.0.1` ephemeral Uvicorn): landing redirect, inline MFA SVG QR enrollment, customer order creation, step-up re-auth `#reauthModal` trigger on export, Security Governance posture rendering (no fake badges), silent attacker login + console `help`, strict URL-level HTTP>=400 + JS error + `securitypolicyviolation` CSP gates (**1 comprehensive E2E test**) | **1 passed, 0 failed** (`exit 0`) | **PASSED** (`exit 0`, Job `143361613438` + OWASP ZAP baseline) |
| `pytest -v test_mysql_integration.py` | Live `mysql:8.0` persistence, InnoDB `FOR UPDATE` locking, FK rejection, rollback, hardware nonces, `GET_LOCK` audit HMAC chain, DPDP erasure & backup/restore (**2 integration suites**) | **SKIPPED locally** (`exit 5`, no local MySQL daemon) | **PASSED** (`exit 0` under `TRAPWIRE_REQUIRE_MYSQL_TEST=1`, Job `143361613336`) |
| `python test_hardware_triggering.py` | Zero hardware alarm on 10 login/session events, single frame per attack, 10 attack vectors, mute/silence/BOOT ack, authenticated HTTP integration | **4/4 sections passed** (`exit 0`) | **PASSED** (`exit 0`, Job `143361613340`) |
| `python test_audit_fixes.py` | Salted SHA-256 export, `DictCursor` order mapping, fail-closed endpoints, MFA login, zero polling false alerts, honest hardware status, path traversal blocks, CRUD + re-auth | **16 passed, 0 failed** (`exit 0`) | **PASSED** (`exit 0`, Job `143361613340`) |
| `python test_full_system.py` | Landing/fail-closed checks, lab password redaction, E2E admin MFA + order + hashed export + registered canary hit + DPDP reports | **3/3 workflows passed** (`exit 0`) | **PASSED** (`exit 0`, Job `143361613340`) |
| `python test_lab_attacks.py` | Ephemeral Uvicorn HTTP lab tests: SQLi boolean/UNION, stored/reflected XSS inside isolated decoys, IDOR, LFI sandbox boundary, SSRF decoy/metadata block, authenticated SOC alerts, DPDP draft | **22 passed, 0 failed** (`exit 0`) | **PASSED** (`exit 0`, Job `143361613340`) |

---

## 2. Combined Local `pytest` Totals

- **Local Isolated Pytest Total (`test_security_hardening.py` + `test_concurrency_and_migrations.py` + `test_browser_e2e.py`):** **`35 passed, 0 failed`** (`83.42s`, 2 benign third-party deprecation notices from `starlette.testclient`/`reportlab`).
- **Cloud CI Total (`Run 46852813272`):** **All 6 CI jobs passed (`100%`)** including live `mysql:8.0`, Playwright Chromium E2E, OWASP ZAP baseline, Gitleaks, Bandit, Semgrep, `pip-audit`, CycloneDX SBOM, Docker runtime checks, and Trivy image/fs gates.
