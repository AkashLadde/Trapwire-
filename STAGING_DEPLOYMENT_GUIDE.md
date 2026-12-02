# TRAPWIRE — Staging Deployment Guide

**Scope:** Isolated pre-production staging validation before merging `security/production-hardening` into `main`.  
**Precondition:** Obtain owner approval (**Checkpoint D**) and Managed Staging MySQL credentials (**Checkpoint A/B**).

---

## 1. Staging Provisioning Steps

1. **Create Isolated Staging Database (`mysql:8.0`):**
   - Enable TLS on MySQL and download the provider CA bundle (`ca.pem`).
   - Provision a dedicated least-privilege MySQL user (`trapwire_stg`) with schema/DML privileges scoped strictly to `trapwire_staging` (`SELECT, INSERT, UPDATE, DELETE, CREATE, ALTER, INDEX, REFERENCES`) — never `SUPER` or global `*.*` in runtime config.
2. **Generate Fresh Staging Cryptographic Keys (Unique From Production):**
   ```bash
   python -c "import secrets; print('TRAPWIRE_SECRET=' + secrets.token_urlsafe(48))"
   python -c "import secrets; print('TRAPWIRE_HASH_SALT=' + secrets.token_hex(32))"
   python -c "import secrets; print('TRAPWIRE_MFA_KEY=' + secrets.token_urlsafe(48))"
   python -c "import secrets; print('TRAPWIRE_AUDIT_HMAC_KEY=' + secrets.token_urlsafe(48))"
   ```
3. **Configure Staging Web Service (`security/production-hardening` branch on Render Preview / Staging):**
   - Set `TRAPWIRE_ENV=production`, `TRAPWIRE_LAB_MODE=0`, `TRAPWIRE_HW=off`, `TRAPWIRE_COOKIE_SECURE=true`.
   - Set `TRAPWIRE_ALLOWED_HOSTS` & `TRAPWIRE_CORS_ORIGINS` strictly to the staging hostname (e.g. `https://trapwire-staging.onrender.com`).
   - Set `MYSQL_HOST`, `MYSQL_PORT`, `MYSQL_USER`, `MYSQL_PASSWORD`, `MYSQL_DATABASE`, `MYSQL_SSL_CA=/etc/secrets/mysql-ca.pem` (or Render Secret File path), `MYSQL_SSL_VERIFY_IDENTITY=true`.
4. **Provision Initial MFA-Protected Staging Administrator:**
   ```bash
   python -m app.provision_admin --username stg_admin --email secops@example.com --role Administrator --enable-mfa
   ```
   *(Alternative: use one-time `TRAPWIRE_BOOTSTRAP_TOKEN` against `/api/auth/bootstrap`, then delete `TRAPWIRE_BOOTSTRAP_TOKEN` immediately after initial login + MFA enrollment.)*

---

## 2. Mandatory Staging Smoke Gate

1. `GET /healthz` returns `200 {"status": "ok", "db_ok": true, "db_engine": "mysql", "env": "production", "lab_enabled": false}`.
2. `GET /lab`, `GET /attacker/login`, `GET /docs`, `GET /openapi.json` all return HTTP `404`.
3. Unauthenticated `GET /api/orders`, `/api/users`, `/api/security/overview` return `401`.
4. Provisioned admin logs in via `/company/login`, completes PyOTP MFA, opens `#tab-security-admin`, confirms `Audit Log Integrity` = intact HMAC chain & `TLS CA` active, tests `/api/export` step-up `#reauthModal`, and runs `test_mysql_integration.py` ONLY if using a scratch staging DB (never against shared data because it truncates tables!).
