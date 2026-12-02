# TRAPWIRE — Concurrency, Locking & Migration Security Test Report

**Suite File:** [`test_concurrency_and_migrations.py`](test_concurrency_and_migrations.py)  
**Verified Status:** **4 passed, 0 failed** locally (`pytest -v`) and on Ubuntu CI ([Run `46852813272`](https://github.com/AkashLadde/Trapwire-/actions/runs/46852813272), Job `143361613340`) + live `mysql:8.0` ([Job `143361613336`](https://github.com/AkashLadde/Trapwire-/actions/runs/46852813272/job/143361613336)).

---

## 1. Concurrency & Race-Condition Coverage

| Test Scenario | Race Vector Tested | Serialization / Atomicity Control Verified | Result |
|---|---|---|---|
| `test_concurrent_totp_recovery_lockout_ratelimit_and_hw_nonces` | Multi-thread parallel MFA TOTP replay (`6` workers), recovery-code double spend (`6` workers), failed-login lockout bump (`6` workers), DB sliding-window rate limit bursts (`10` workers), and hardware nonce reuse (`6` workers) | SQLite `BEGIN IMMEDIATE` + MySQL `SELECT ... FOR UPDATE` / primary-key `hardware_nonces` `INSERT` / MySQL `GET_LOCK` -> strictly **1** TOTP acceptance, strictly **1** recovery code consumption, exact failed-attempt count `==5`, exact allowed rate-limit count `==3`, and strictly **1** nonce acceptance (`5` rejected) | **PASSED** |
| `test_audit_log_hmac_chain_concurrency_tamper_and_retention_anchor` | `12` concurrent `db_log_audit()` threads (`6` workers), direct DB tampering (`UPDATE`), and retention pruning with anchor persistence | `_AUDIT_LOCK` + MySQL `GET_LOCK('trapwire_audit_chain', 5)` + keyed HMAC-SHA256 (`TRAPWIRE_AUDIT_HMAC_KEY`) + `system_settings` signed retention anchor (`audit_chain_anchor_hash`/`sig`) keeps `db_verify_audit_chain()["ok"]` intact after pruning while catching `UPDATE` tampering | **PASSED** |
| `test_ssrf_pre_connect_dns_pinning_and_ws_instant_revocation` | Simulated DNS rebinding (`getaddrinfo` returns public IP on call 1, `169.254.169.254` or loopback on HTTP connect) + WebSocket session revocation mid-stream | `safe_http_get()` resolves DNS once (`resolve_and_validate_outbound_url()`), enforces HTTPS, and pins the validated IP directly into `urllib3.HTTPSConnectionPool` with `assert_hostname`/`server_hostname`; `_close_revoked_sockets()` drops active `/ws/alerts` streams immediately with WebSocket code `4401` on admin revoke without waiting for polling | **PASSED** |

---

## 2. Backward-Compatible Schema Migration & Restore Safety

- `test_legacy_schema_migration_and_backup_restore_clears_sessions`: Constructed a minimal pre-Phase-1 schema (`orders`, `users`, `alerts`, `incidents`, `canary_hits`, `submitted_reports`, `audit_logs` lacking hardening columns), executed `database.init_db()` migration (`_SCHEMA_ADDITIONS` across `orders`, `users`, `incidents`, `canary_hits`, `submitted_reports`), verified MFA secrets (`mfa_secret_enc`) persist across checksummed snapshot restore (`db_export_logical_backup` / `db_restore_logical_backup`), and verified active `sessions` (`raw-session-secret-01`) are purged (`None`) rather than revived on restore.
