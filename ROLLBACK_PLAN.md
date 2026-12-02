# TRAPWIRE — Production Cutover & Rollback Plan

**Goal:** Enable controlled rollout of `security/production-hardening` onto `https://trapwire-e573.onrender.com/` with an audited, zero-data-loss recovery path if deployment health or functional verification fails.

---

## 1. Pre-Cutover Backup & Readiness Checklist

1. Confirm all 6 `.github/workflows/security.yml` jobs pass on `security/production-hardening` (verified green on [Run `46852813272`](https://github.com/AkashLadde/Trapwire-/actions/runs/46852813272)).
2. Take an **immutable pre-migration snapshot** of Managed MySQL (provider backup + logical export via `database.db_export_logical_backup()`, which includes `users`, MFA ciphers, `hardware_devices`, `orders`, `audit_logs` while stripping ephemeral sessions).
3. Record exact previous production Git commit SHA on `main` (`37c75c67b8030ca85ca9d6cecc301a6b94aa084f`) and previous Render deployment revision ID.
4. Confirm all required `render.yaml` secrets (`TRAPWIRE_SECRET`, `TRAPWIRE_HASH_SALT`, `TRAPWIRE_MFA_KEY`, `TRAPWIRE_AUDIT_HMAC_KEY`, `MYSQL_*`, `MYSQL_SSL_CA`, `TRAPWIRE_ALLOWED_HOSTS`, `TRAPWIRE_CORS_ORIGINS`) are populated in Render.

---

## 2. Controlled Deployment Sequence

1. Merge approved `security/production-hardening` PR into `main`.
2. Deploy to staging first (if provisioned) -> inspect `/healthz` (`200`, `db_ok: true`, `db_engine: mysql`, `env: production`, `lab_enabled: false`).
3. Verify provisioned MFA admin login + step-up re-auth + `/lab` returns `404` + `/api/security/overview` shows `audit_chain.ok: true` and `db_health.ok: true`.
4. Promote to Render production.

---

## 3. Rollback Triggers & Execution Procedure

Initiate immediate rollback if any of the following occur within 30 minutes of cutover:
- `/healthz` returns `503` repeatedly after DB connectivity check.
- Authenticated operator logins / MFA challenges fail systemically (`500`/`401` loop).
- Schema migration mismatch breaks core order, alert, or DPDP report workflows.

### Rollback Steps (Zero Data Deletion Policy)
1. **Application Rollback (Render):** Trigger one-click rollback in Render Dashboard to the previously healthy deployment revision (or revert the merge commit on `main`). **Do NOT run destructive `DROP TABLE` / `TRUNCATE` commands.** Schema additions in Phase 2 (`users.last_totp_step`, `audit_logs.prev_hash`/`entry_hash`, `rate_limit_hits`, `hardware_devices`, `hardware_nonces`) are additive and backward-compatible with read queries.
2. **Session Clearing (If Secret Rotated):** If `TRAPWIRE_SECRET` changed and needs rollback compatibility, restore the prior value only if not rotated due to compromise; otherwise keep new secret and require fresh login.
3. **MFA Key Compatibility:** Keep `TRAPWIRE_MFA_KEY_PREVIOUS` set during any key transition window so existing TOTP enrollments continue authenticating without lockout.
4. **Database Restoration (Only If Data Corruption Confirmed):** Restore Managed MySQL snapshot into a fresh recovery database, inspect/verify integrity checksums (`BACKUP_RESTORE_VERIFICATION.md`), then repoint `MYSQL_HOST` / `MYSQL_DATABASE`.
5. **Post-Incident Review:** Capture failed Render logs, `audit_logs` records, and incident timeline before re-attempting cutover.
