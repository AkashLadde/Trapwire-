# TRAPWIRE — MySQL 8.0 Integration Verification Results

**Verification Status:** **VERIFIED IN CLOUD CI AGAINST LIVE `mysql:8.0` (LOCAL WORKSTATION SKIPPED DUE TO ABSENT DAEMON)**  
**GitHub Actions Run:** [Run `46852813272`](https://github.com/AkashLadde/Trapwire-/actions/runs/46852813272) (`Real MySQL 8.0 Integration Suite` — Job [`143361613336`](https://github.com/AkashLadde/Trapwire-/actions/runs/46852813272/job/143361613336), `conclusion=success`)  
**Branch / Verified Code SHA:** `security/production-hardening` (`37c1b0c`)

---

## 1. Live MySQL 8.0 CI Verification Evidence

Executed on `ubuntu-latest` against a genuine `mysql:8.0` service container (`MYSQL_PORT=3306`, `MYSQL_DATABASE=trapwire_ci_test`) with `TRAPWIRE_ENV=production`, `TRAPWIRE_FORCE_MYSQL=1`, and `TRAPWIRE_REQUIRE_MYSQL_TEST=1` (failing hard if MySQL is unreachable rather than falling back to SQLite):

```bash
pytest -v test_mysql_integration.py
```

Verified controls executed cleanly over HTTPS `TestClient(main.app, base_url="https://testserver")` (`Secure` cookies enforced in production):
1. **Health Probe & Fail-Closed SQLite Prohibition:** `db_health_check()` confirmed `engine == "mysql"`; `init_db()` created/migrated all 17 MySQL InnoDB tables; degraded `lifespan()` startup keeps `/healthz` returning HTTP `503` when MySQL is unreachable rather than crashing boot or falling back to SQLite (`test_production_lifespan_serves_503_when_mysql_unreachable`), and automatically runs `init_db()` once MySQL becomes reachable (`_MYSQL_SCHEMA_KEY` guarded by `_MYSQL_SCHEMA_LOCK`).
2. **Auth, Mandatory MFA, Replay & Concurrency:**
   - Provisioned MFA-enabled `Administrator` (`mysql_adm`) + `Viewer` (`mysql_view`).
   - Verified same-window TOTP replay returns `401` (`db_consume_totp_step` `SELECT ... FOR UPDATE`).
   - Verified 4 concurrent threads racing a single recovery code (`db_consume_recovery_code` InnoDB `FOR UPDATE`) succeed strictly **once** (`sum == 1`).
   - Verified 5 concurrent login failures reach exact lockout threshold `5` atomically (`db_record_login_failure`).
3. **Referential Integrity & Transaction Rollback:**
   - Confirmed InnoDB foreign key `fk_sec_tokens_user` rejects orphaned `security_tokens` insert.
   - Confirmed mid-transaction `RuntimeError` rolls back `orders` cleanly without partial commits.
4. **Hardware Device Auth & Nonce Replay Protection:**
   - Registered `PI-MYSQL-01`, accepted first nonce, and rejected identical nonce replay on primary-key `INSERT INTO hardware_nonces`.
5. **Keyed HMAC Audit Chain, Retention Anchor & Logical Backup/Restore:**
   - Verified 8 concurrent `db_log_audit()` threads serialized cleanly under MySQL advisory lock `GET_LOCK('trapwire_audit_chain', 5)` + `RELEASE_LOCK(...)`, maintaining an unbroken HMAC-SHA256 hash chain (`db_verify_audit_chain()["ok"] is True`).
   - Executed DPDP erasure (`orders` PII anonymized, ledger retained), retention pruning (`db_enforce_retention()`, audit logs `>=180d` retained), and full FK-safe logical snapshot backup/restore (`users`, `hardware_devices`, `orders`, `audit_logs`, etc. with ephemeral session clearing).

---

## 2. Local Workstation Environment Status

Local Windows workstation checks remained skipped cleanly because no local MySQL daemon is installed (`mysql=MISSING`, `mysqld=MISSING`, `port_3306_connect_ex: 10035`, `is_admin=False`). Managed production MySQL (`MYSQL_SSL_CA` + TLS identity verification on external host) still requires operator staging/production provisioning (Checkpoint A).
