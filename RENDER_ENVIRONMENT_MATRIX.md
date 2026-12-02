# TRAPWIRE — Render & Production Environment Variable Matrix

Derived directly from [`render.yaml`](render.yaml) and [`.env.example`](.env.example). Variables marked `sync: false` MUST be populated securely in Render Dashboard / Environment Groups prior to deploy (**Checkpoint B**).

---

| Environment Variable | `render.yaml` Setting | Required in Prod | Purpose & Security Constraint |
|---|---|---|---|
| `PYTHON_VERSION` | `3.11.9` | Optional (`>=3.11`) | Satisfies `fastapi>=3.11`; bumping to `3.12`/`3.13` aligns with CI & Docker (`python:3.13-slim`). |
| `TRAPWIRE_ENV` | `production` | **YES** | Fail-closed secret checks, hides `/docs` & `/openapi.json`, enforces `Secure` session cookies, prohibits SQLite fallback, adds HSTS. |
| `TRAPWIRE_LAB_MODE` | `"0"` | **YES** | Disables `/lab/*`, `/attacker/*`, and `/api/attacker-session-event` (`404`). Never enable on main prod gateway. |
| `TRAPWIRE_HW` | `"off"` | **YES** | Prevents serial COM/USB bridge polling in cloud containers. |
| `TRAPWIRE_COOKIE_SECURE` | `"true"` | **YES** | Enforces `Secure` flag on Starlette session/cookie transport over HTTPS. |
| `STANDALONE_ATTACKER` | `"false"` | **YES** | Prevents launching standalone attacker console from production web service. |
| `TRAPWIRE_SECRET` | `sync: false` | **YES** | `>=32` random chars (generate via `secrets.token_urlsafe(48)`). Weak markers fail boot. |
| `TRAPWIRE_HASH_SALT` | `sync: false` | **YES** | `>=24` random chars (`secrets.token_hex(32)`). Unique per-deployment export PII hash salt. |
| `TRAPWIRE_MFA_KEY` | `sync: false` | **Recommended** | Dedicated Fernet encryption key for `users.mfa_secret_enc`. Strongly recommended over deriving from `TRAPWIRE_SECRET`. |
| `TRAPWIRE_MFA_KEY_PREVIOUS` | `sync: false` | Transient only | Retained solely during `python -m app.provision_admin --rotate-mfa-key` key rotation, then cleared. |
| `TRAPWIRE_AUDIT_HMAC_KEY` | `sync: false` | **Recommended** | Dedicated HMAC key signing `audit_logs` hash chain & retention checkpoint anchors outside database. |
| `TRAPWIRE_CORS_ORIGINS` | `sync: false` | **YES** | Exact origin allowlist (`https://trapwire-e573.onrender.com`), never `*`. |
| `TRAPWIRE_ALLOWED_HOSTS` | `sync: false` | **YES** | Exact allowed HTTP `Host` values (`trapwire-e573.onrender.com`). Blocks Host header poisoning. |
| `TRAPWIRE_TRUSTED_PROXIES` | `sync: false` | **Recommended** | Explicit ingress proxy CIDRs if forwarding client IPs via `X-Forwarded-For`. |
| `TRAPWIRE_HW_INGEST_TOKEN` | `sync: false` | Optional (`>=16` / `32+`) | Shared `X-Hardware-Token` legacy fallback for edge telemetry if per-device tokens are not yet deployed. |
| `TRAPWIRE_BOOTSTRAP_TOKEN` | `sync: false` | Transient only | Optional one-time initial admin bootstrap token when zero users exist; unset immediately after setup. |
| `MYSQL_HOST` | `sync: false` | **YES** | Managed MySQL 8.0 endpoint hostname. |
| `MYSQL_PORT` | `sync: false` | **YES** | Managed MySQL TCP port (typically `3306` or provider TLS port). |
| `MYSQL_USER` | `sync: false` | **YES** | Least-privilege application MySQL account (`trapwire_prod_svc`). |
| `MYSQL_PASSWORD` | `sync: false` | **YES** | Strong random DB password (must not contain weak markers like `"password"` or `"default"`). |
| `MYSQL_DATABASE` | `sync: false` | **YES** | Validated against `^[A-Za-z_][A-Za-z0-9_]{0,63}$`. |
| `MYSQL_SSL_CA` | `sync: false` | **YES** (Remote MySQL) | Path to verified CA cert (e.g. `/etc/secrets/mysql-ca.pem`). |
| `MYSQL_SSL_VERIFY_IDENTITY` | `"true"` | **YES** | Verifies MySQL server TLS hostname against CA cert (`true`). |
| `TRAPWIRE_ENABLE_GEO_LOOKUP` | Optional (default `0`) | Optional (`0`) | Disabled by default; when `1`, enforced via pre-connect DNS-pinned HTTPS `safe_http_get()`. |
| `TRAPWIRE_RELAY_TOTP_SECRET` | Edge node only | Optional | TOTP secret in `hardware/serial_bridge.py` if authenticating serial bridge with MFA-protected service account. |
