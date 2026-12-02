# TRAPWIRE — Production Deployment Guide (Render & Managed MySQL)

**Target Production Service:** `https://trapwire-e573.onrender.com/` (MUST NOT be updated without explicit **Checkpoint D/E** owner approval).  
**Deployment Branch Target:** `main` (ONLY via reviewed fast-forward/merge PR from `security/production-hardening` after green CI + green staging sign-off).

---

## 1. Pre-Cutover Checklist

1. **All CI Gates Green:** Confirm [`.github/workflows/security.yml`](.github/workflows/security.yml) is `success` across all 6 jobs on the merge candidate SHA.
2. **Managed MySQL 8.0 Ready (`Checkpoint A`):**
   - Separate production MySQL database (`trapwire_prod`) + dedicated non-root app user (`trapwire_prod_svc`).
   - Automated daily encrypted snapshots + PITR binary logging enabled.
   - Server TLS enabled with downloaded CA file uploaded to Render Secret Files (`/etc/secrets/mysql-ca.pem`), `MYSQL_SSL_VERIFY_IDENTITY=true`.
3. **Fresh Production Secrets Populated (`Checkpoint B`, see `RENDER_ENVIRONMENT_MATRIX.md`):**
   - Generate distinct, brand-new production values (never reused from staging, `.env`, or git history) for `TRAPWIRE_SECRET`, `TRAPWIRE_HASH_SALT`, `TRAPWIRE_MFA_KEY`, `TRAPWIRE_AUDIT_HMAC_KEY`, `MYSQL_PASSWORD`, and optional `TRAPWIRE_HW_INGEST_TOKEN`.
   - Ensure `TRAPWIRE_LAB_MODE=0`, `TRAPWIRE_ENV=production`, `TRAPWIRE_HW=off`, `TRAPWIRE_COOKIE_SECURE=true`, `STANDALONE_ATTACKER=false`.
   - Set `TRAPWIRE_CORS_ORIGINS=https://trapwire-e573.onrender.com` and `TRAPWIRE_ALLOWED_HOSTS=trapwire-e573.onrender.com`.
4. **Pre-Cutover Snapshot & Baseline SHA Recorded:**
   - Capture Managed MySQL pre-migration backup (`ROLLBACK_PLAN.md`).
   - Record active production `main` commit (`37c75c67b8030ca85ca9d6cecc301a6b94aa084f`) and current Render revision ID.

---

## 2. Controlled Production Cutover Sequence

1. Merge approved `security/production-hardening` PR into `main` (**Checkpoint D**).
2. Monitor Render build (`pip install -r requirements.txt`) and Uvicorn boot (`uvicorn app.main:app --host 0.0.0.0 --port $PORT --proxy-headers`).
3. Verify `/healthz` health check returns `200` with `"db_ok": true`, `"db_engine": "mysql"`, `"env": "production"`, `"lab_enabled": false`.
4. If migrating from an empty MySQL DB, provision initial MFA Administrator via CLI against production DB (`python -m app.provision_admin --username ... --enable-mfa`) or transient one-time `TRAPWIRE_BOOTSTRAP_TOKEN` (then immediately unset `TRAPWIRE_BOOTSTRAP_TOKEN`).
5. Complete every read-only check in `POST_DEPLOYMENT_VERIFICATION.md`. If any gate fails, immediately execute `ROLLBACK_PLAN.md`.
