# TRAPWIRE — Backup & Restore Integrity Verification

**Verification Status:** **VERIFIED ON BOTH ISOLATED SQLITE AND LIVE MYSQL 8.0 CI ENGINES**  
**CI Evidence:** [Run `46852813272`](https://github.com/AkashLadde/Trapwire-/actions/runs/46852813272) (`mysql-integration` & `security-regression-tests`, `conclusion=success`)

---

## 1. Hardened Backup & Restore Architecture (`app/database.py`)

### A. Logical Snapshot Export (`db_export_logical_backup()`)
- Queries durable persistent state inside a consistent read transaction:
  `users` (including `password_hash`, `mfa_enabled`, Fernet-encrypted `mfa_secret_enc`, recovery hashes), `hardware_devices`, `orders`, `projects`, `incidents`, `submitted_reports`, `privacy_requests`, `system_settings` (including audit retention anchor), `canary_tokens`, and `audit_logs`.
- Intentionally **excludes ephemeral/replay state** (`sessions`, `security_tokens`, `hardware_nonces`, `rate_limit_hits`, `rate_limit_events`) so restored backups never revive stolen sessions or allow nonce/reset-token replay.
- Computes canonical SHA-256 checksum over sorted JSON (`dump["sha256"]`).

### B. FK-Safe, Session-Purging Restore (`db_restore_logical_backup()`)
1. Validates snapshot schema and checks `hmac.compare_digest(actual_hash, snapshot["sha256"])` before mutating database tables.
2. Deletes child/ephemeral tables in foreign-key-safe order (`sessions`, `security_tokens`, `hardware_nonces`, `rate_limit_hits`, `rate_limit_events`, `hardware_devices`, `users`, `orders`, ...) ensuring **zero active pre-restore sessions survive restore**.
3. Inserts restored tables in parent-before-child order (`users`, `hardware_devices`, ...), validating every table and column name via `security.validate_sql_identifier()`.

### C. Keyed HMAC Audit Chain & Retention Anchor
- `audit_logs` uses `hmac.new(security.get_audit_hmac_key(), ...)` serialized across processes via MySQL `GET_LOCK('trapwire_audit_chain', 5)`.
- When `db_enforce_retention()` prunes logs older than `max(180, retention_log_days)`, it persists a signed checkpoint (`audit_chain_anchor_hash` + `audit_chain_anchor_sig`) in `system_settings` so `db_verify_audit_chain()` continues verifying continuity without false linkage breaks.

---

## 2. Observed Verification Results

| Test Case | Environment | Outcome | Verified Behaviors |
|---|---|---|---|
| `test_security_hardening.py::test_logical_backup_and_isolated_restore_verification` | SQLite (Local & CI) | **PASSED** | Rejected tampered checksum `0*64`, restored deleted `ORD-BKP-1`. |
| `test_concurrency_and_migrations.py::test_legacy_schema_migration_and_backup_restore_clears_sessions` | SQLite (Local & CI) | **PASSED** | Migrated legacy pre-Phase-1 schema (`orders`, `users`, `alerts`, `incidents`, `canary_hits`, `submitted_reports`, `audit_logs`), preserved `mfa_secret_enc`, purged `raw-session-secret-01`. |
| `test_concurrency_and_migrations.py::test_audit_log_hmac_chain_concurrency_tamper_and_retention_anchor` | SQLite (Local & CI) | **PASSED** | 12 concurrent audit logs verified (`HMAC-SHA256`), tamper detected (`UPDATE`), and post-retention chain continuity preserved via anchor. |
| `test_mysql_integration.py::test_mysql_constraints_rollback_concurrency_hardware_and_backup_restore` | Live `mysql:8.0` (CI) | **PASSED** | Live MySQL backup/restore of `users` + `hardware_devices` + `audit_logs`, FK constraints intact, 6-thread concurrent audit chain intact under `GET_LOCK`. |

---

## 3. Production Managed MySQL Backup Standard

In addition to application logical snapshots, live production requires:
- Automated managed MySQL provider daily encrypted snapshots + binary-log Point-in-Time Recovery (PITR) with `>=180` day retention for `audit_logs`.
- Quarterly restore-drill testing into an isolated staging DB followed by `db_verify_audit_chain()` and `db_health_check()`.
