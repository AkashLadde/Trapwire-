# TRAPWIRE — Container & Docker Verification Report

**Verification Status:** **VERIFIED IN CLOUD CI ON UBUNTU DOCKER ENGINE & TRIVY (BLOCKED LOCALLY ON WINDOWS WORKSTATION)**  
**GitHub Actions Run:** [Run `46852813272`](https://github.com/AkashLadde/Trapwire-/actions/runs/46852813272) (`Docker Build, Container Runtime Tests & Trivy Scan` — Job [`143361613033`](https://github.com/AkashLadde/Trapwire-/actions/runs/46852813272/job/143361613033), `conclusion=success`)  
**Branch / Verified Commit:** `security/production-hardening` (`37c1b0c`)

---

## 1. Hardened Container Architecture (`Dockerfile` & `Dockerfile.honeypot`)

### A. Production Container (`Dockerfile`)
- **Base Image & OS Patching:** `FROM python:3.13-slim`, running `apt-get update && apt-get dist-upgrade -y --no-install-recommends && rm -rf /var/lib/apt/lists/*`.
- **Minimal Runtime Toolchain (CIS Container Hardening):** Installs pinned `requirements.txt`, then removes build-time package managers and bundled bootstrap archives (`python -m pip uninstall -y pip setuptools wheel && rm -rf /usr/local/lib/python3.*/ensurepip /root/.cache /tmp/*`). Eliminates runtime `pip`/`setuptools` attack surface and removed the Trivy-flagged `setuptools==70.3.0` (`CVE-2025-47273`) metadata carried inside `pip/_vendor/bom.cdx.json`.
- **Non-Root Execution:** Dedicated UID/GID `10001` (`trapwire`, `--shell /usr/sbin/nologin`) with `chmod 750` on `/app/dpb_storage` & `/app/submitted_reports`.
- **Fail-Closed Defaults:** `TRAPWIRE_ENV=production`, `TRAPWIRE_LAB_MODE=0`, `TRAPWIRE_HW=off`.

### B. Isolated Honeypot Container (`Dockerfile.honeypot` & `docker-compose.honeypot.yml`)
- **Base Image & Minimal Stripping:** Same `python:3.13-slim` + Debian security updates + `pip`/`setuptools`/`wheel`/`ensurepip` removal.
- **Dedicated Non-Root User & Minimal Files:** `trapwire_lab` (`UID/GID 10002`); copies **only** `app/__init__.py`, `app/security.py`, `app/attacker_server.py`, `app/lab.py`, `templates/attacker_*.html`, and `static/` — zero `app/database.py`, `app/auth.py`, or `app/provision_admin.py`.
- **Compose Hardening (`docker-compose.yml` & `docker-compose.honeypot.yml`):** `docker-compose.yml` separates `db` (`mysql:8.0`) onto `trapwire_db_net` (`internal: true`) isolated from `trapwire_edge`, drops all Linux capabilities (`cap_drop: [ALL]`), enforces `no-new-privileges:true`, `mem_limit: 512m`, and binds only loopback `127.0.0.1:8080`. `docker-compose.honeypot.yml` removes `TRAPWIRE_HW_INGEST_TOKEN` propagation cleanly and isolates `honeypot_dmz` (`read_only: true`, `32m` `noexec,nosuid,nodev` `/tmp`, `pids_limit: 128`).

---

## 2. Live CI Container Runtime & Trivy Verification (`46852813272`)

Verified on `ubuntu-latest`:
1. Both `docker build -t trapwire:ci-scan .` and `docker build -f Dockerfile.honeypot -t trapwire-honeypot:ci-scan .` succeeded.
2. **Non-root UID assertions:** `trapwire:ci-scan` UID `10001`, `trapwire-honeypot:ci-scan` UID `10002`.
3. **Fail-Closed Unreachable MySQL (`tw-ci-prod`):** Confirmed `/healthz` returns HTTP `503` (not SQLite fallback or crash loop) and `/lab` returns `404`.
4. **Live MySQL Container-to-Container (`tw-ci-mysql` <-> `tw-ci-prod-live`):** Confirmed `/healthz` transitions to `200` with `"db_engine":"mysql"` and `"lab_enabled":false`, `/api/orders` rejects unauthenticated calls (`401`), `/lab` returns `404`, and `python -m app.provision_admin --help` executes cleanly.
5. **Honeypot Image Isolation:** Confirmed `app/database.py` and `app/auth.py` are absent inside `trapwire-honeypot:ci-scan`.
6. **Trivy Vulnerability & SBOM Gate (`aquasecurity/trivy-action@v0.36.0`):**
   - `trivy fs .` (`CRITICAL,HIGH`, `ignore-unfixed: true`): **0** findings.
   - `trivy image trapwire:ci-scan` (`CRITICAL,HIGH`, `ignore-unfixed: true`): **0** findings.
   - `trivy image trapwire-honeypot:ci-scan` (`CRITICAL,HIGH`, `ignore-unfixed: true`): **0** findings.
   - Generated container SBOM (`reports/container-sbom.cdx.json`) and uploaded `container-security-reports`.

---

## 3. Local Workstation Limitation

Docker Desktop, WSL2 (`wsl_status_exit=50`), and Trivy remain absent on the local Windows workstation (`is_admin=False`); all container runtime & Trivy evidence above comes from the pinned GitHub Actions Ubuntu CI runner. Full multi-service `docker compose up` with systemd/external ingress remains recommended during staging setup.
