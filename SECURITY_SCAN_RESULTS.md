# TRAPWIRE — Security Scan & Test Verification Results

**Verification Environment:** Local Windows workstation (non-admin user `is_admin=False`, Python `3.13.14`, Node `node --check`), isolated per-test SQLite DBs + ephemeral localhost sockets.  
**Live Production Policy:** Zero requests sent to `https://trapwire-e573.onrender.com/`.  
**Currency:** All commands below ran **after the final code edit**.

---

## 1. Automated Security & Regression Test Suites

| Suite / Command | Scope Verified | Outcome | Exact Counts & Notes |
|---|---|---|---|
| `pytest -v test_security_hardening.py` | Fail-closed secrets, login creds hygiene, bcrypt/password policy, atomic lockout & unlock, single-use reset, PyOTP MFA + concurrent recovery codes + replay block, MFA key rotation, mandatory privileged onboarding + disable block, fail-closed auth, RBAC + CSRF + Origin + rotation, headers/CSP/CORS, WebSocket auth & mid-stream revocation, ReportLab XML/HTML escaping & CSV formula guard, CSPRNG canaries, IPv4/IPv6/obfuscated SSRF, host & streamed body limits, prod lab gating, DPDP erasure & >=180d retention, hash-chained audit logs + tamper test, checksummed backup/restore, hardware device token/nonce replay/revocation | **PASSED** (Exit `0`, `32.36s`) | **29 passed, 0 failed** (2 deprecation notices from `starlette.testclient`/`reportlab`) |
| `python test_hardware_triggering.py` | Silence on 10 login/session events, single frame per SQLi, 10 attack vectors, mute/silence/BOOT ack, authenticated HTTP integration | **PASSED** (Exit `0`) | **4/4 sections passed, 0 failed** |
| `python test_audit_fixes.py` | Salted SHA-256 export, empty DB export, `PyMySQL` `DictCursor` mapping, fail-closed endpoints, admin MFA login, zero polling false alerts, no fake hardware nodes, 404/400 checks, path traversal block, `/api/users` & `/api/projects` CRUD + re-auth, attacker route hygiene | **PASSED** (Exit `0`) | **16 passed, 0 failed** |
| `python test_full_system.py` | Landing page & fail-closed routes, lab password redaction, E2E admin MFA login + order + hashed export + registered canary hit + DPDP reports | **PASSED** (Exit `0`) | **3/3 workflows passed, 0 failed** |
| `python test_lab_attacks.py` | Live ephemeral HTTP server (`127.0.0.1`): SQLi, stored/reflected XSS, IDOR, LFI traversal sandbox, SSRF decoy/metadata block, authenticated SOC alerts & fail-closed alerts, DPDP draft | **PASSED** (Exit `0`) | **22 passed, 0 failed** |
| `pytest -v -rs test_mysql_integration.py` | Live PyMySQL / MySQL 8.0 suite | **SKIPPED** (Exit `5`, `5.02s`) | **1 skipped** (`Live MySQL server not reachable on workstation`) |

---

## 2. Dependency Vulnerability Scan (`pip-audit`) & CycloneDX SBOM

| Check | Command | Before Fix | After Fix | Exit Code | Report Artifact |
|---|---|---|---|---|---|
| Software Composition Analysis | `pip-audit -r requirements.txt --strict` | 12 CVEs (`jinja2==3.1.4` [3], `requests==2.32.3` [2], `starlette==0.38.6` [7]) | **No known vulnerabilities found** | `0` | `reports/pip-audit.json` (gitignored) |
| SBOM Generation | `cyclonedx-py requirements requirements.txt --output-format json` | N/A | **17 components**, CycloneDX JSON `1.6` | `0` | `reports/sbom.cdx.json` (gitignored) |

Pinned runtime versions verified clean by `pip-audit`: `fastapi==0.165.0`, `starlette==1.10.0`, `uvicorn[standard]==0.55.0`, `jinja2==3.1.6`, `python-multipart==0.0.32`, `itsdangerous==2.2.0`, `reportlab==4.2.2`, `requests==2.34.2`, `pyserial==3.5`, `pymysql==1.2.3`, `cryptography==50.0.1`, `bcrypt==5.0.0`, `pyotp==2.10.0`, `qrcode==8.2`, `pydantic==2.13.4`, `email-validator==2.3.0`, `PyJWT==2.15.1`.

---

## 3. SAST Scanners (`Bandit`, `Semgrep`), Frontend JS & Secret Hygiene

| Tool | Command / Target | Outcome | Exact Findings Breakdown |
|---|---|---|---|
| **Bandit `1.8.3`** | `bandit -r app/ hardware/ -x app/lab.py -lll -ii` & JSON audit | **PASSED High Gate** (Exit `0`) | `6962` LOC scanned: **0 High**. **83 Medium** (100% `B608` in `app/database.py` using validated SQL identifiers + parameterized `%s`/`?` placeholders; **0** non-allowlisted Medium findings). **33 Low** (`30x B110`, `1x B105`, `1x B107`, `1x B112`; `B406` eliminated). *(Separate full scan incl. `app/lab.py` flags expected decoy SQLi/shadow/bind patterns inside `lab.py` only.)* |
| **Semgrep `1.145.0`** (isolated venv) | `semgrep scan --config p/python --config p/javascript --config p/secrets --config p/owasp-top-ten --exclude app/lab.py --error app/ hardware/ static/js/ run_servers.py` | **PASSED** (Exit `0`) | **258 rules across 28 files: 0 findings, 0 blocking** (`hardware/raspberry_pi_node.py` bind issue fixed via `TRAPWIRE_PI_BIND_HOST`; `app/main.py:1769` `csv.writer` already sanitized via `sanitize_csv_cell` + inline `nosemgrep`). *(Unfiltered run incl. `app/lab.py` flags 1 finding: `app/lab.py:156 detected-etc-shadow` decoy string.)* |
| **Node JS Syntax Check** | `node --check static/js/{attacker_terminal,company,workspace}.js` | **PASSED** (Exit `0`) | 0 syntax errors across all 3 scripts |
| **CLI Sanity Check** | `python -m app.provision_admin --help` & `hardware/raspberry_pi_node.py --help` | **PASSED** (Exit `0`) | Help/argument parsing intact |
| **Workspace/Git Secret Scanner** | Custom regex scan (`audit_scan.py`) across `68` tracked / `518` workspace files + git log | **Completed** (Exit `0`) | `0` inline HTML event handlers, `0` external CDNs; active workspace hits limited to gitignored local `.env` (`4`), `app/lab.py:99` decoy honeytoken (`1`), `app/security.py` weak-password denylist literals (`4`), and `hardware/legacy/*.ino:32` `"YOUR_WIFI_PASSWORD"` (`1`). Historical git commits (`91d52c271b`–`5022818`) still contain old credentials in git history. |

---

## 4. Scanners Unavailable Locally (Run in CI / Staging)

- **`Gitleaks` (`gitleaks=MISSING`):** Defined in `.github/workflows/security.yml` (`gitleaks/gitleaks-action@v2`, `fetch-depth: 0`). Not verified locally.
- **`Trivy` (`trivy=MISSING`, `docker=MISSING`):** Defined in `.github/workflows/security.yml` (`aquasecurity/trivy-action@0.28.0` on `trapwire:ci-scan`). Not verified locally.
