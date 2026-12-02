# TRAPWIRE — Production Deployment & Secret Management Guide

**Target Branch:** `security/production-hardening`  
**Important Push Status Check:** See Section 6 regarding TLS/proxy status and historical git credential exposure remediation.

---

## 1. Mandatory Production Environment Variables

Configure secrets externally via Render Environment Groups / Secrets or orchestrator secrets — **never commit `.env` or plaintext secrets to Git** (`.gitignore` excludes `.env`, `.env.*`, `*.db`, `dpb_storage/`, `submitted_reports/`, and `lab_sandbox/`).

In `TRAPWIRE_ENV=production` (or automatically when `RENDER` env var is present), `app/main.py` calls `security.validate_runtime_security()` during startup lifespan and **refuses to boot** (`RuntimeError`) if any of the following fail:

| Variable | Requirement in Production | Purpose |
|---|---|---|
| `TRAPWIRE_ENV` | `production` | Activates fail-closed secret checks, hides `/docs` & `/openapi.json`, enforces `Secure` session cookies, enables HSTS |
| `TRAPWIRE_LAB_MODE` | `0` | Disables deliberately vulnerable `/lab/*` and `/attacker/*` surfaces (`404`) |
| `TRAPWIRE_SECRET` | `>= 32` random chars (no weak markers) | Signs Starlette session cookies and fallback MFA derivation; generate with `python -c "import secrets; print(secrets.token_urlsafe(48))"` |
| `TRAPWIRE_HASH_SALT` | `>= 24` random chars (no weak markers) | Unique per-deployment salt for salted SHA-256 exports (`app/data.py`) |
| `TRAPWIRE_MFA_KEY` | Optional recommended 32+ char key | Dedicated key for Fernet encryption of `mfa_secret_enc` in DB |
| `TRAPWIRE_CORS_ORIGINS` | Exact comma-separated origin(s), e.g. `https://trapwire-e573.onrender.com` | Credentialed CORS allowlist (never `*`) |
| `TRAPWIRE_COOKIE_SECURE` | `true` | Ensures `SessionMiddleware` sets `Secure` cookie attribute |
| `TRAPWIRE_TRUSTED_PROXIES` | Explicit reverse-proxy CIDRs (or empty locally) | Prevents arbitrary client spoofing of `X-Forwarded-For` |
| `TRAPWIRE_HW` | `off` (in cloud/Render) | Disables local serial USB bridge attempts |
| `TRAPWIRE_HW_INGEST_TOKEN` | Optional `>= 16` chars (`>= 32` recommended) | Shared `X-Hardware-Token` header for remote Pi/ESP32 edge nodes posting `/api/hardware/telemetry` |
| `TRAPWIRE_ENABLE_GEO_LOOKUP` | `0` (default safe) or `1` | Keeps outbound IP geolocation disabled unless explicitly opted in (when `1`, protected by `validate_outbound_url`) |
| `MYSQL_HOST`, `MYSQL_PORT`, `MYSQL_USER`, `MYSQL_PASSWORD`, `MYSQL_DATABASE` | Required for managed MySQL | Primary database credentials; database identifier validated against `^[A-Za-z0-9_]{1,64}$` |
| `MYSQL_SSL_CA` / `MYSQL_SSL` | CA bundle path / `true` | Enforces PyMySQL TLS encryption & CA verification for remote MySQL hosts |

---

## 2. Initial Administrator Provisioning (Zero Default Credentials)

There are **zero default usernames or passwords** in production. After database initialization, provision the first `Administrator` account via interactive/stdin CLI:

```bash
python -m app.provision_admin \
  --username socadmin \
  --email secops@yourcompany.example \
  --name "Lead Security Admin" \
  --role Administrator \
  --enable-mfa
```

- Password input uses `getpass` (or `--password-stdin`) and must pass `security.validate_password_policy()` (12+ chars, upper, lower, digit, special, not common/username/email-derived).
- Save the generated PyOTP provisioning URI / recovery codes securely offline.
- Do **not** leave `TRAPWIRE_BOOTSTRAP_TOKEN` populated after initial provisioning.

---

## 3. Render (`render.yaml`) & Proxy Deployment Steps

1. `render.yaml` deploys `uvicorn app.main:app --host 0.0.0.0 --port $PORT --proxy-headers` with `/healthz` health check, `TRAPWIRE_ENV=production`, `TRAPWIRE_LAB_MODE=0`, `TRAPWIRE_HW=off`, and `TRAPWIRE_COOKIE_SECURE=true`.
2. **Manual Render Dashboard Steps Required Before Go-Live:**
   - Set secret environment variables (`sync: false` keys in `render.yaml`): `TRAPWIRE_SECRET`, `TRAPWIRE_HASH_SALT`, `TRAPWIRE_MFA_KEY`, `TRAPWIRE_CORS_ORIGINS` (`https://trapwire-e573.onrender.com`), `MYSQL_*`, and `MYSQL_SSL_CA` (pointing to platform/managed DB CA cert).
   - Set `TRAPWIRE_TRUSTED_PROXIES` strictly to Render's documented ingress egress proxy CIDRs if accurate client IP attribution behind Render's TLS terminator is desired; verify logs do not trust unverified arbitrary headers.
   - Do **not** enable `TRAPWIRE_LAB_MODE=1` on the same Render single-container service serving live operational data. Deploy training/honeypot simulations on a separate isolated instance if needed.
   - Prefer managed MySQL over ephemeral container disk SQLite because free/ephemeral PaaS disks do not persist `sessions`, `audit_logs`, or `submitted_reports` across restarts/redeploys.

---

## 4. Docker / Docker Compose Hardening

- **`Dockerfile`:** Runs `python:3.12-slim` as non-root UID `10001` (`trapwire`), uses `.dockerignore` (excludes `.git`, `.env`, `*.db`, `dpb_storage/`, `submitted_reports/`, `lab_sandbox/`, `test_*.py`), sets `750` permissions on runtime dirs, and checks `http://127.0.0.1:8080/healthz`.
- **`docker-compose.yml`:** Isolates `db` (`mysql:8.0`) on internal bridge network without exposing port `3306` to public host interfaces, binds app only to `127.0.0.1:8080:8080`, applies `cap_drop: [ALL]`, `no-new-privileges:true`, and resource limits (`mem_limit: 512m`, `cpus: "1.0"`).

---

## 5. Key Rotation & Git History Secret Remediation

1. **Key Rotation:**
   - Rotating `TRAPWIRE_SECRET` immediately invalidates existing cookie signatures and forces re-login; clear stale DB sessions if rotating `TRAPWIRE_MFA_KEY` after re-encrypting or re-enrolling operator TOTP secrets.
   - Rotating `TRAPWIRE_HASH_SALT` alters future SHA-256 export hashes (`build_hashed_export`) and invalidates old HMAC/hash linkages intentionally.
2. **Urgent Historical Git Cleanup Action:**  
   Commits prior to `security/production-hardening` (`89da7e0380`, `3ded7a2cbe`, `cf048f6e26`, `86c5c037d2`, `91d52c271b`) retain old hardcoded passwords/secrets in git history. Before considering the repository safe:
   - **Immediately rotate/retire** any credential ever stored in those historical commits if used on any host or database.
   - Optionally rewrite repository history using `git filter-repo` or BFG Repo-Cleaner and force-push all branches under controlled team coordination.

---

## 6. Remote Git Push & CI Gate Status

- GitHub Actions security checks are defined in [`.github/workflows/security.yml`](.github/workflows/security.yml) (6 jobs: Gitleaks, Bandit+Semgrep+`pip-audit`+SBOM, Security/Concurrency Suites, Playwright E2E + OWASP ZAP baseline, Live `mysql:8.0` Integration, Docker Runtime + Trivy `CRITICAL,HIGH` + SBOM) — verified **6/6 green** in [Run `46852813272`](https://github.com/AkashLadde/Trapwire-/actions/runs/46852813272).
- Git TLS verification uses repo-local `http.sslBackend=openssl` with full certificate verification intact (`GITHUB_TLS_REMEDIATION.md`); never disable `http.sslVerify`.
