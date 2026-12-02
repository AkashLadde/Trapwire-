# TRAPWIRE — Security & Regression Test Results (Updated Phase 2)

**Verification Date:** 2026-12-02  
**Git Branch:** `security/production-hardening`  
**Execution Scope:** All Python/pytest suites ran on localhost against isolated temporary SQLite databases (`tempfile.TemporaryDirectory`) and ephemeral local sockets. **Zero requests were sent to `https://trapwire-e573.onrender.com/`.**  
**Currency:** Every test suite and scanner check below was executed **after the final code edit**.

---

## 1. Automated Python Security & Functional Suites

| Suite / Command | Scope Covered | Latest Result | Exact Outcome |
|---|---|---|---|
| `pytest -v test_security_hardening.py` | Phase 1 controls + Phase 2 fail-closed prod MySQL check, mandatory privileged MFA onboarding & disable block, TOTP replay block, concurrent recovery code single-use, MFA key rotation, per-device hardware nonce replay/revocation, WebSocket mid-stream session revocation (`4401`), hash-chained audit logs & tamper detection, checksummed backup/restore, IPv6-mapped/obfuscated SSRF, host & streamed body limits | **PASSED** (Exit `0`, `32.36s`) | **29 passed, 0 failed** (2 deprecation warnings) |
| `python test_hardware_triggering.py` | Silence on 10 login/session events, single frame per SQLi, 10 attack vectors, mute/silence/BOOT ack, authenticated HTTP integration | **PASSED** (Exit `0`) | **4/4 sections passed, 0 failed** |
| `python test_audit_fixes.py` | Salted SHA-256 export, empty export `[]`, `PyMySQL` `DictCursor` order mapping, fail-closed endpoints, admin MFA login, zero polling false alerts, no fabricated hardware nodes, CRUD & route hygiene | **PASSED** (Exit `0`) | **16 passed, 0 failed** |
| `python test_full_system.py` | E2E landing page, fail-closed auth, redacted lab telemetry, admin MFA workflow + hashed export + registered canary hit + DPDP reports | **PASSED** (Exit `0`) | **3/3 workflows passed, 0 failed** |
| `python test_lab_attacks.py` | Live localhost ephemeral `uvicorn` HTTP lab verification (SQLi, XSS, IDOR, LFI sandbox, SSRF allowlist & metadata block, authenticated SOC alerts, DPDP draft) | **PASSED** (Exit `0`) | **22 passed, 0 failed** |
| `pytest -v -rs test_mysql_integration.py` | Real `PyMySQL` / MySQL 8.0 concurrency, FK, rollback, hardware & backup verification | **SKIPPED** (Exit `5`, `5.02s`) | **1 skipped** (`Live MySQL server not reachable on workstation`) |

---

## 2. SAST, SCA, SBOM, JS Syntax & Secret Hygiene Summary

- **`pip-audit -r requirements.txt --strict`**: **PASSED** (`exit 0`, `No known vulnerabilities found`; upgraded from 12 initial CVEs).
- **`cyclonedx-py requirements requirements.txt`**: **PASSED** (`exit 0`, CycloneDX `1.6`, `17` pinned components).
- **`bandit -r app/ hardware/ -x app/lab.py -lll -ii`**: **PASSED** (`exit 0`, `6962` LOC: `0` High, `0` non-allowlisted Medium outside parameterized `app/database.py` `B608` [83], `33` Low).
- **`semgrep scan ... --exclude app/lab.py --error`** (isolated venv): **PASSED** (`exit 0`, `258` rules across `28` files, `0` findings; unfiltered scan flags only `app/lab.py:156` decoy shadow text).
- **`node --check` JS checks**: **PASSED** (`exit 0` on `company.js`, `workspace.js`, `attacker_terminal.js`).
- **Workspace & History Secret Scan**: `0` inline HTML handlers, `0` external CDNs, `0` unintended prod secrets in HEAD (`gitleaks`, `docker`, `trivy`, and live MySQL daemon require CI / non-workstation environment; see `SECURITY_SCAN_RESULTS.md` and `DEPLOYMENT_BLOCKERS.md`).
