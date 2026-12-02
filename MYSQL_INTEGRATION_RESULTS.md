# TRAPWIRE — MySQL Integration Verification Results

**Verification Status:** **FIXED IN CODE — UNVERIFIED AGAINST LIVE MYSQL DAEMON LOCALLY (`SKIPPED` EXIT 5)**

---

## 1. Local Workstation Verification Evidence

Checked workstation availability directly:
- `mysql` CLI: **MISSING**
- `mysqld` daemon: **MISSING**
- Standard directories (`C:\Program Files\MySQL`, `C:\Program Files (x86)\MySQL`, `C:\Program Files\MariaDB`, `C:\xampp\mysql\bin`, `C:\laragon\bin\mysql`, `C:\wamp64\bin\mysql`): **All `False` (absent)**
- OS Privilege Level: Standard non-admin user (`is_admin=False`, Service Control Manager access denied, WSL 2 not installed `wsl_status_exit=50`), preventing system service installation.
- TCP Port Check (`127.0.0.1:3306`): Connection did not succeed (`port_3306_connect_ex: 10035`, no listening MySQL server).

Actual command executed on final code:
```text
pytest -v -rs test_mysql_integration.py
-> SKIPPED [1] test_mysql_integration.py:35: Live MySQL server not reachable on workstation (set MYSQL_HOST/MYSQL_PASSWORD to run MySQL integration suite).
-> exit_mysql_integration=5
```

Per strict engineering policy, **no MySQL test pass is claimed on SQLite**. Full live MySQL verification requires GitHub Actions (`mysql-integration` job) or staging MySQL 8.0.

---

## 2. Implemented MySQL Hardening Controls Reviewed in Code & Unit Tests

Although the live daemon integration suite skipped locally, the MySQL layer (`app/database.py` + `trapwire_mysql_schema.sql`) was audited and tested structurally:
1. **No Production SQLite Fallback:** `is_sqlite_fallback_allowed()` returns `False` when `TRAPWIRE_ENV=production` or `TRAPWIRE_FORCE_MYSQL=1`. `init_db()`, `db_health_check()`, and `_db_cursor()` raise `DatabaseUnavailableError`, causing `/healthz` (`503`) and exception handlers (`503`) to fail closed (`test_production_forbids_sqlite_fallback_and_fails_closed` **PASSED**).
2. **Thread-Safe Connection Pool & Timeouts:** `_MYSQL_POOL = queue.Queue(maxsize=12)` guarded by `_POOL_LOCK`, configured with `connect_timeout=3`, `read_timeout=5`, `write_timeout=5`, explicit `autocommit=False`, rollback on exception, and `conn.ping(reconnect=True)`.
3. **TLS Verification Options:** `_effective_mysql_params()` reads `MYSQL_SSL_CA`, `MYSQL_SSL`, and `MYSQL_SSL_VERIFY_IDENTITY` (`true` by default) to pass `ssl={"ca": ...}` + `ssl_verify_cert`/`ssl_verify_identity` cleanly to `pymysql.connect()`.
4. **Schema, Constraints & Indexes (`trapwire_mysql_schema.sql`):**
   - `users` (`last_totp_step BIGINT`, `locked_until DOUBLE`, `failed_attempts INT`)
   - `sessions` (`idx_sessions_user`, `CONSTRAINT fk_sessions_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE`)
   - `security_tokens` (`idx_sec_tokens_user`, `CONSTRAINT fk_sec_tokens_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE`)
   - `audit_logs` (`prev_hash`, `entry_hash`, `idx_audit_created`, `idx_audit_event`)
   - `rate_limit_hits` (`idx_rl_hits_lookup` on `(bucket, client_key, created_at)`)
   - `hardware_devices` & `hardware_nonces` (`idx_hw_nonces_exp`, `CONSTRAINT fk_hw_nonces_dev FOREIGN KEY (device_id) REFERENCES hardware_devices(device_id) ON DELETE CASCADE`)
5. **Identifier Validation & PyMySQL DictCursor Mapping:** Covered in `test_security_hardening.py` (`test_sql_identifier_validation_and_attacker_portal_hardening`) and `test_audit_fixes.py` (`A4 db_get_orders maps PyMySQL DictCursor keys cleanly`).

---

## 3. Live MySQL CI Execution Plan (`.github/workflows/security.yml`)

The `mysql-integration` job spins up `mysql:8.0` with health checks and runs:
```bash
TRAPWIRE_ENV=production TRAPWIRE_REQUIRE_MYSQL_TEST=1 pytest -v test_mysql_integration.py
```
Because `TRAPWIRE_REQUIRE_MYSQL_TEST=1`, CI fails hard rather than skipping if `mysql:8.0` is unreachable, exercising concurrent lockouts, concurrent single-use recovery codes, TOTP replay blocking, FK constraint rejection, transaction rollback, hardware nonce replay, DPDP erasure, and backup/restore roundtrips against MySQL 8.0.
