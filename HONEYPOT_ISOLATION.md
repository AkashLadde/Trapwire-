# TRAPWIRE — Honeypot & Attacker Lab Isolation Architecture

**Verification Status:** **VERIFIED IN PYTEST, PLAYWRIGHT E2E & CI CONTAINER ISOLATION CHECKS**  
**CI Evidence:** [Run `46852813272`](https://github.com/AkashLadde/Trapwire-/actions/runs/46852813272) (`container-scan`, `browser-and-dast-e2e`, `security-regression-tests` — `conclusion=success`)

---

## 1. Architectural Separation Summary

| Control Surface | Production Defender (`app/main.py`, port `8080`) | Isolated Honeypot Console (`app/attacker_server.py`, port `9000`) |
|---|---|---|
| **Production Activation (`TRAPWIRE_ENV=production`)** | Active (`TRAPWIRE_LAB_MODE=0` enforced in `Dockerfile` & `render.yaml`) | Disabled on main gateway (`/lab/*`, `/attacker/*`, `/api/attacker-session-event` return `404` when `TRAPWIRE_LAB_MODE=0`) |
| **Container Image** | `Dockerfile` (`python:3.13-slim`, UID `10001` `trapwire`, build tools stripped) | `Dockerfile.honeypot` (`python:3.13-slim`, UID `10002` `trapwire_lab`, build tools stripped) |
| **Database Access** | Production MySQL `8.0` on isolated `trapwire_db_net` (`internal: true` in Compose) | Ephemeral `/tmp/honeypot_lab.db` SQLite decoys ONLY; `app/database.py` & `app/auth.py` absent from image |
| **Secrets & Credentials** | `TRAPWIRE_SECRET`, `TRAPWIRE_HASH_SALT`, `TRAPWIRE_MFA_KEY`, `TRAPWIRE_AUDIT_HMAC_KEY`, `MYSQL_PASSWORD` | Zero MySQL creds, zero session signing keys, zero real operator credentials, zero `TRAPWIRE_HW_INGEST_TOKEN` in `docker-compose.honeypot.yml` |
| **Privilege, Headers & CSP** | Non-root, `cap_drop: [ALL]`, `no-new-privileges:true`, per-request CSP nonce | Non-root, `read_only: true`, `/tmp` `noexec,nosuid,nodev` (`32m`), `pids_limit: 128`, per-request CSP nonce, `Host` validation, `X-Frame-Options: DENY`, `Permissions-Policy`, COOP |
| **SSRF / Decoy Bounds** | Strict HTTPS DNS-pinned `safe_http_get()` | `lab_fetch` restricts simulator exclusively to `http://127.0.0.1:<own_port>/lab/internal/*` (`test_lab_attacks.py` T10a/T10b **PASSED**) |

---

## 2. Verified Isolation Checks

1. **`test_lab_disabled_in_production_by_default` (`test_security_hardening.py`):** Verified `/lab`, `/lab/shop/product`, `/attacker/login`, `/attacker/console`, and `/api/attacker-session-event` all return HTTP `404` when `TRAPWIRE_LAB_MODE=0` (`TRAPWIRE_ENV=production`).
2. **`container-scan` Live Container Checks (`46852813272`):** Verified live `trapwire:ci-scan` container serves `/healthz` `"lab_enabled":false` and `/lab` returns `404` both when DB-degraded (`503`) and DB-healthy (`200`); verified `trapwire-honeypot:ci-scan` lacks `app/database.py` and `app/auth.py`; confirmed `0` CRITICAL/HIGH Trivy CVEs on both images.
3. **`test_playwright_end_to_end_workflows_and_csp` (`test_browser_e2e.py`):** Exercised `/attacker/login` -> quick-chip -> `/attacker/console` -> `help` command in real Chromium/Edge with zero console/page errors and zero CSP violations (`securitypolicyviolation`).
4. **`test_hardware_triggering.py`:** Confirmed attacker login telemetry events remain silent (`0` buzzer/LED frames) while real simulated attack vectors trigger alerts.

---

## 3. Single-Process Dev Caveat

When `TRAPWIRE_LAB_MODE=1` is explicitly enabled in non-production development (`run_servers.py`), `/lab/*` runs inside the FastAPI process by design (`is_lab_enabled()`). Production deployments MUST keep `TRAPWIRE_LAB_MODE=0`.
