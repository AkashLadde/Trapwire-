# TRAPWIRE — Container & Docker Verification Report

**Verification Status:** **BLOCKED LOCALLY — STATIC MANIFEST AUDIT COMPLETE, RUNTIME BUILD & TRIVY CI-GATED**

---

## 1. Local Environment Blocker Evidence

- `docker`: **MISSING** (`C:\Program Files\Docker` and `C:\ProgramData\DockerDesktop` do not exist)
- `wsl.exe --status`: Exited with code `50` (`The Windows Subsystem for Linux is not installed`)
- `trivy`: **MISSING**
- `is_admin`: **`False`** (non-elevated workstation cannot install Hyper-V, WSL2, or Docker Desktop services)

Consequently, `docker build`, `docker compose up`, non-root container shell checks, and local `trivy image` vulnerability scans **were NOT executed locally** and remain required CI/staging gates prior to containerized deployment.

---

## 2. Static Audit of Container Definitions

### A. Production Container (`Dockerfile`)
- Base image: `python:3.12-slim` (matches `fastapi==0.165.0` `>=3.11` requirement).
- Non-root execution: Creates dedicated group/user `trapwire` (`UID 10001`, `GID 10001`, `--shell /usr/sbin/nologin`) before copying files with `--chown=trapwire:trapwire` and switching via `USER trapwire`.
- Production defaults baked safely into image `ENV`: `TRAPWIRE_ENV=production`, `TRAPWIRE_LAB_MODE=0`, `TRAPWIRE_HW=off`.
- Healthcheck: Queries `http://127.0.0.1:8080/healthz` (which returns `503` if MySQL fails).
- **Finding noted:** `Dockerfile` does not copy `hardware/` (intentional for main Defender app), and relies on `.dockerignore` cleanly excluding `.env`, `.git`, `*.db`, `reports/`.

### B. Production Compose Stack (`docker-compose.yml`)
- MySQL `8.0` credentials and app signing/hash secrets use mandatory `${VAR:?...}` fail-closed substitution (zero hardcoded passwords/secrets).
- App runs with `cap_drop: [ALL]`, `no-new-privileges:true`, `mem_limit: 512m`, `cpus: "1.0"`, and binds published port to loopback `127.0.0.1:8080:8080`.
- MySQL `db` port `3306` is **not** published to host interfaces (`healthcheck` uses internal bridge only).
- **Static Improvement Recommendation:** Separate `db` onto an `internal: true` backend network and inject `TRAPWIRE_ALLOWED_HOSTS` explicitly in `docker-compose.yml` service environment.

### C. Isolated Honeypot Container (`Dockerfile.honeypot` & `docker-compose.honeypot.yml`)
- Dedicated non-root user `trapwire_lab` (`UID/GID 10002`, `/usr/sbin/nologin`), read-only root filesystem (`read_only: true`), `noexec,nosuid,nodev` 32MB `/tmp` tmpfs, `cap_drop: [ALL]`, `no-new-privileges:true`, `pids_limit: 128`, `mem_limit: 256m`, `cpus: "0.5"`.
- Copies **only** `app/__init__.py`, `app/security.py`, `app/attacker_server.py`, `app/lab.py`, attacker templates, and `static/` — excludes `app/database.py`, `app/auth.py`, `app/provision_admin.py`, and production secrets.
- **Static Audit Caveat (Unverified against Docker Engine):** `docker-compose.honeypot.yml` defines `honeypot_dmz` with `internal: true` while also declaring `ports: - "127.0.0.1:9000:9000"`. Depending on Docker network/iptables versions, an `internal: true` bridge blocks outbound egress (preventing telemetry forwarding from container to host Defender unless intentionally air-gapped or attached to a restricted proxy/DMZ egress rule) and should be validated in CI/staging Docker Engine.

---

## 3. Automated CI Container Pipeline (`.github/workflows/security.yml`)

`container-scan` job executes on `ubuntu-latest`:
1. `docker build -t trapwire:ci-scan .`
2. `docker build -f Dockerfile.honeypot -t trapwire-honeypot:ci-scan .`
3. `aquasecurity/trivy-action@0.28.0` failing on `CRITICAL,HIGH` unfixed/fixable OS & Python image CVEs (`exit-code: "1"`, `ignore-unfixed: true`).
