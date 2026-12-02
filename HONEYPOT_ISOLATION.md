# TRAPWIRE — Honeypot & Attacker Lab Isolation Architecture

**Status:** **CODE & MANIFEST ISOLATION IMPLEMENTED — RUNTIME DOCKER COMPOSE ISOLATION CI/STAGING PENDING**

---

## 1. Architectural Separation Summary

| Surface | Production Defender (`app/main.py`, port 8080) | Isolated Honeypot Console (`app/attacker_server.py`, port 9000) |
|---|---|---|
| **Production Activation (`TRAPWIRE_ENV=production`)** | Active (`TRAPWIRE_LAB_MODE=0` enforced in `Dockerfile` & `render.yaml`) | Disabled in main app (`/lab/*`, `/attacker/*`, `/api/attacker-session-event` return `404` when `TRAPWIRE_LAB_MODE=0`) |
| **Container Image** | `Dockerfile` (`UID 10001`, `trapwire`) | `Dockerfile.honeypot` (`UID 10002`, `trapwire_lab`) |
| **Database Access** | MySQL 8.0 (`orders`, `users`, `sessions`, `audit_logs`, `privacy_requests`, `hardware_devices`) | Local ephemeral `/tmp/honeypot_lab.db` ONLY (`lab.py` SQLite decoys); `app/database.py` not copied into `Dockerfile.honeypot` |
| **Secrets & Credentials** | `TRAPWIRE_SECRET`, `TRAPWIRE_HASH_SALT`, `TRAPWIRE_MFA_KEY`, `MYSQL_PASSWORD` | Zero MySQL creds, zero session signing keys, zero real operator hashes |
| **Privilege & Filesystem** | Non-root, dropped Linux caps (`docker-compose.yml`) | Non-root, `read_only: true`, `/tmp` `noexec,nosuid,nodev` (`32m`), `pids_limit: 128`, `cap_drop: [ALL]`, `no-new-privileges:true` |
| **Outbound Egress** | Restricted by `safe_http_get()` SSRF guard; geolocation disabled unless `TRAPWIRE_ENABLE_GEO_LOOKUP=1` | `honeypot_dmz` (`internal: true`); only optional hardware/lab telemetry token if explicitly routed to a DMZ collector |
| **Alert & SSRF Guard in Lab** | `test_lab_disabled_in_production_by_default` **PASSED** | `lab_fetch` hard-restricts SSRF simulator exclusively to `http://127.0.0.1:<own_port>/lab/internal/*` (`test_lab_attacks.py` T10a/T10b **PASSED**) |

---

## 2. Production Operational Guardrails

1. **Main Production Deployment (`render.yaml` / `Dockerfile`):** Must run with `TRAPWIRE_ENV=production` and `TRAPWIRE_LAB_MODE=0`. Verified by `test_lab_disabled_in_production_by_default` that `/lab`, `/lab/shop/product`, `/attacker/login`, `/attacker/console`, and `/api/attacker-session-event` all return HTTP `404` when `TRAPWIRE_LAB_MODE=0`.
2. **Dedicated Lab Hosting (Optional Demo Environment):** When interactive attacker demos are desired alongside production, deploy `Dockerfile.honeypot` (`docker-compose.honeypot.yml`) on a separate sandboxed host/origin or internal DMZ with zero shared database, network volume, or cookie domain (`SameSite` + origin boundary isolation).
3. **Honeypot Frontend Safety:** Fixed DOM XSS sinks in `static/js/attacker_terminal.js` so simulated attack results are rendered via `escHtml()` cleanly without injecting unescaped HTML into browser state outside the isolated `/lab/shop/*-page` HTML decoys.

---

## 3. Residual Limitations

- `docker-compose.honeypot.yml` build and network behavior remain unverified against a live Docker Engine locally due to missing Docker/WSL2 on this workstation (see `DOCKER_VERIFICATION.md`).
- When `TRAPWIRE_LAB_MODE=1` is intentionally toggled on in a single-process dev/demo instance (e.g., `run_servers.py`), `/lab/*` runs inside the same FastAPI process by design (`is_lab_enabled()`). Production deployments MUST keep `TRAPWIRE_LAB_MODE=0`.
