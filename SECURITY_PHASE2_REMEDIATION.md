# TRAPWIRE — Phase 2 Security Remediation Log

**Branch:** `security/production-hardening`  
**Base Commit:** `5022818`

---

## 1. Code, Infrastructure & Dependency Fixes Implemented

### A. Fail-Closed Database & MySQL Hardening (`app/database.py`, `app/security.py`, `trapwire_mysql_schema.sql`)
- Removed production SQLite fallback via `is_sqlite_fallback_allowed()` (`False` whenever `security.is_production()` or `TRAPWIRE_FORCE_MYSQL == "1"`). Added `DatabaseUnavailableError` exception mapped to HTTP `503` in `app/main.py` (`db_unavailable_handler`) and `/healthz` readiness checks.
- Implemented dynamic `_effective_mysql_params()` and a thread-safe bounded PyMySQL connection pool (`Queue(maxsize=12)`), explicit socket timeouts (`connect_timeout=3`, `read_timeout=5`, `write_timeout=5`), `ping(reconnect=True)`, TLS support (`MYSQL_SSL_CA`, `MYSQL_SSL`, `MYSQL_SSL_VERIFY_IDENTITY`), and `db_health_check()`.
- Added relational indexes and `ON DELETE CASCADE` foreign keys in `trapwire_mysql_schema.sql` (`fk_sessions_user`, `fk_sec_tokens_user`, `fk_hw_nonces_dev`).

### B. Authentication, MFA Enforcement, Replay Prevention & Account Recovery (`app/main.py`, `app/database.py`, `app/security.py`, `app/provision_admin.py`)
- **Mandatory Privileged MFA & Enrollment Wizard:** When `policy_mfa_required_for_admin` is enabled, `Administrator` and `Security Lead` accounts without enrolled MFA receive a partial pre-auth session (`mfa_enrollment_required: True`) scoped solely to `/api/auth/mfa/enroll`, `/api/auth/mfa/confirm`, and `/api/logout`. Added an inline QR + confirmation flow in `templates/company_login.html`.
- **MFA Disable Guard:** `/api/auth/mfa/disable` rejects privileged roles when policy mandates MFA (`403`).
- **TOTP Replay & Atomic Recovery Codes:** Stored `last_totp_step` per user (`db_consume_totp_step`) to reject same-window TOTP code reuse; added row locking / atomic transactional consumption (`db_consume_recovery_code`) for single-use recovery codes.
- **MFA Key Rotation:** Added `TRAPWIRE_MFA_KEY_PREVIOUS` decryption fallback, `rotate_secret_ciphertext()`, `db_rotate_all_mfa_ciphers()`, and `python -m app.provision_admin --rotate-mfa-key`.
- **Atomic Lockout & Break-Glass Unlock:** Added atomic `db_record_login_failure()`, uniform `401` timing-equalized failure response (preventing locked-account enumeration), and `python -m app.provision_admin --unlock <identifier>`.
- **Session Lifecycle & Step-Up Re-Auth:** Session ID rotated on `/api/login/mfa` (`rotate_session`) and `/api/auth/mfa/confirm`; added `require_reauth=True` to `/api/auth/change-password`, `/api/export`, `/api/users` (with password or privileged role), `/api/users/{email}` `DELETE`, `/api/users/{email}/role` `PATCH`, `/api/canary-tokens` `POST`/`DELETE`, `/api/hardware/devices*`, `/api/security/sessions/*/revoke`, `/api/security/settings`, `/api/security/retention/run`, `/api/privacy/requests/*/resolve`, `/api/submitted-reports/*/authorize`, and `/api/reset-demo`.

### C. Shared Rate Limiting, Middleware, Host Header & SSRF Hardening (`app/auth.py`, `app/main.py`, `app/security.py`)
- Moved `enforce_rate_limit` from in-memory buckets to database-backed sliding-window table `rate_limit_hits`; sensitive auth buckets (`login`, `mfa`, `reauth`, `pw_reset`, `register`, `bootstrap`) fail closed (`503`) if DB persistence fails in production.
- Fixed Host header validation (`get_allowed_hosts()`, `is_valid_host_header()`) to validate `HOST_HEADER_RE` syntax universally and enforce explicit `TRAPWIRE_ALLOWED_HOSTS` / `RENDER_EXTERNAL_HOSTNAME` / explicit `TRAPWIRE_CORS_ORIGINS` without blocking localhost/LAN/TestClient with dev defaults.
- Added streaming body limiter `_bounded_receive()` (`_PayloadTooLargeError` -> `413`), ensuring chunked uploads without `Content-Length` cannot exceed `MAX_BODY_BYTES`.
- Wrapped exception handlers (`db_unavailable_handler`, `unhandled_exception_handler`) with `_attach_security_headers()` and added security headers middleware to `app/attacker_server.py`.
- Upgraded outbound HTTP (`safe_http_get`) with IPv4-mapped IPv6/6to4/Teredo detection, decimal/hex/octal obfuscated IP blocking (`_is_obfuscated_ip_literal`), `trust_env=False`, max 2 validated redirects, connected socket `getpeername()[0]` public-IP check, `verify=True`, and 128 KB byte cap.

### D. WebSocket Revocation, Audit Hash-Chaining, Backup & Hardware Auth (`app/main.py`, `app/database.py`, `hardware/*`)
- Tracked active WebSocket sessions (`state.ADMIN_SOCKET_SESSIONS`) and closed sockets mid-stream (`4401`) on both `broadcast_alert()` and the 5-second idle loop (`is_websocket_session_still_valid()`).
- Added SHA-256 hash chaining (`prev_hash`, `entry_hash`) across `audit_logs` under `_AUDIT_LOCK` + `db_verify_audit_chain()`.
- Added integrity-checksummed logical backup & transactional restore (`db_export_logical_backup()`, `db_restore_logical_backup()`).
- Added `hardware_devices` & `hardware_nonces` with per-device token issuance/rotation/revocation (`/api/hardware/devices*`), 60-second timestamp skew check, single-use nonce replay rejection, optional `allowed_ip` enforcement, loop-safe default bind (`TRAPWIRE_PI_BIND_HOST=127.0.0.1`) in `hardware/raspberry_pi_node.py`, and authenticated login flow in `hardware/serial_bridge.py`.

### E. Dependency Upgrades, Framework Migration & SAST Cleanups (`requirements.txt`, `app/main.py`, `app/dpb.py`, `app/attacker_server.py`, `app/security.py`, `.github/workflows/security.yml`)
- Upgraded `fastapi==0.165.0`, `starlette==1.10.0`, `uvicorn[standard]==0.55.0`, `jinja2==3.1.6`, and `requests==2.34.2` to eliminate all 12 `pip-audit` CVEs (`PYSEC-2026-*`).
- Migrated all 9 `templates.TemplateResponse(...)` calls across `app/main.py`, `app/dpb.py`, and `app/attacker_server.py` from deprecated `(name, context)` to Starlette 1.x signature `(request, name, context)`.
- Replaced `xml.sax.saxutils.escape` with `html.escape` in `pdf_escape()` (eliminating Bandit `B406`), strengthened `sanitize_csv_cell()` against leading whitespace before formula characters (`=+-@`), and added scoped `# nosemgrep` on sanitized `csv.writer` call in `app/main.py:1769`.
- Isolated `semgrep==1.145.0` (with `"pydantic<2.13"`) outside runtime dependencies (`requirements-dev.txt` note + `/tmp/semgrep-venv` in `.github/workflows/security.yml`) to avoid `opentelemetry-api` and `pydantic` version conflicts with FastAPI.
- Replaced unsafe `.innerHTML` SVG insertion with `DOMParser(..., "image/svg+xml")` in `static/js/company.js` & `templates/company_login.html`, escaped dynamic terminal strings in `static/js/attacker_terminal.js`, wired `#reauthModal` cleanly for `/api/export`, and updated compliance UI posture badges in `templates/dashboard.html` + `static/js/company.js` to reflect real runtime checks (`VERIFIED`, `FAILED`, `PENDING_VERIFICATION`).
