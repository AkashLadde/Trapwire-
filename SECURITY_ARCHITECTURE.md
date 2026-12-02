# TRAPWIRE — Security Architecture

## 1. System Boundary & High-Level Topology

TRAPWIRE separates **Enterprise Operations / SOC Governance** from the **Isolated Educational Honeypot Lab**:

```
   +------------------------------+
   | Browser Clients / Analysts   |
   +--------------+---------------+
                  | HTTPS (Render / Reverse Proxy)
                  v
   +------------------------------+      (When TRAPWIRE_LAB_MODE=1 in dev/test only)
   | FastAPI Gateway (app/main.py)|--------------------------------+
   | - Middleware: Body cap (2MB) |                                |
   | - Middleware: Nonce CSP &    |                                v
   |   Security Headers           |                    +------------------------+
   | - Middleware: Strict CORS    |                    | Isolated Honeypot Lab  |
   | - SessionMiddleware (Signed) |                    | (app/lab.py)           |
   +--------------+---------------+                    | - Separate SQLite file |
                  |                                    |   honeypot_lab.db      |
       +----------+----------+                         | - Clamped lab_sandbox/ |
       |                     |                         +------------------------+
       v                     v
+--------------+     +-------------------+
| Auth & RBAC  |     | Storage Engine    |
| app/auth.py  |<--->| app/database.py   |
| app/security |     | MySQL 8 (PyMySQL  |
| - bcrypt     |     |  + optional TLS)  |
| - PyOTP TOTP |     | or SQLite fallback|
| - Re-auth    |     +-------------------+
+--------------+
```

> **Important Single-Container Production Constraint:** When `TRAPWIRE_LAB_MODE=0` (the default in `render.yaml`, `Dockerfile`, and `docker-compose.yml` whenever `TRAPWIRE_ENV=production`), `/lab/*` and `/attacker/*` routes are disabled (`app.include_router(lab.router)` is skipped and route handlers return HTTP `404`). If an operator ever enables `TRAPWIRE_LAB_MODE=1` on a single-container PaaS deployment (such as Render), the decoy lab shares the same OS process memory and network namespace as the SOC application despite using a separate `honeypot_lab.db` file. Production deployments MUST keep `TRAPWIRE_LAB_MODE=0` or host training labs on an isolated network segment/host.

---

## 2. Authentication, Password Security & Session Architecture

1. **Zero Default Passwords:** `app/provision_admin.py` is the sanctioned CLI mechanism for provisioning initial accounts (`python -m app.provision_admin --username ... --email ... --role Administrator --enable-mfa`). Login templates contain no pre-filled credentials or bypass hints.
2. **Password Policy & Hashing (`app/security.py`):**
   - `bcrypt.hashpw(..., bcrypt.gensalt(rounds=12))` (72-byte UTF-8 cap enforced explicitly).
   - Minimum length `12` characters; requires uppercase, lowercase, digit, and special character; rejects entries in `COMMON_WEAK_PASSWORDS` and rejects passwords containing the username or email local-part (`>=3` chars).
3. **Lockout & Rate Limiting (`app/database.py`, `app/auth.py`):**
   - 5 consecutive failed logins (`LOCKOUT_THRESHOLD=5`) lock the account for `900` seconds (`LOCKOUT_SECONDS=900`) and record an incident alert; only an `Administrator` or `Security Lead` (`users:lock`) or expiry unlocks it.
   - `auth.enforce_rate_limit()` enforces sliding-window caps on `login`, `mfa`, `reset`, `canary_hit`, `canary_details`, and `attacker_event`, logging throttled events to `rate_limit_events` and emitting `audit_logs` records with `429 Retry-After`.
4. **Session Lifecycle (`app/auth.py`, `app/database.py`):**
   - Cookie stores only an opaque random `sid` signed by Starlette `SessionMiddleware` (`SameSite=Lax`, `HttpOnly`, `Secure` in production or `TRAPWIRE_COOKIE_SECURE=true`).
   - Database `sessions` stores only `SHA-256(sid)` (`session_id_hash`), per-session random `csrf_token`, `mfa_verified`, `reauth_at`, `created_at`, `last_seen_at`, `expires_at`, and `revoked_at`/`revoked_reason`.
   - `issue_new_session()` revokes any prior `sid` (`session_rotated`) and regenerates both `sid` and `csrf_token` on login, MFA completion, and password reset.
   - `_validate_session_row()` verifies revocation status, `expires_at` (`SESSION_ABSOLUTE_SECONDS=28800`), `last_seen_at` (`SESSION_IDLE_SECONDS=1800`), live DB user status, lock state, and refreshes live RBAC role from `users`.
5. **PyOTP MFA & Step-Up Re-Authentication:**
   - Optional TOTP enrollment via `/api/mfa/enroll/*` generates a random base32 secret, renders QR SVGs strictly locally via `qrcode.image.svg.SvgPathImage`, encrypts the secret at rest with Fernet (`TRAPWIRE_MFA_KEY` or derived key from `TRAPWIRE_SECRET`), and hashes 8 single-use recovery codes with SHA-256.
   - Incomplete MFA logins create partial sessions (`mfa_verified=0`) blocked from all protected routes (`403 MFA verification required`) except `/api/login/mfa` and `/api/logout`.
   - `db_create_session()` initializes `reauth_at = 0.0`. Sensitive operations (user deletion, role changes, session revocation, security setting changes, retention pruning, DPO breach filing authorization, DPDP erasure execution, telemetry reset) require recent confirmation via `POST /api/auth/reauth` (`REAUTH_TTL_SECONDS=300`).

---

## 3. Deny-by-Default RBAC Matrix (`app/security.py`)

| Role | Scope Summary | Key Permissions |
|---|---|---|
| **Administrator** | Full platform governance, user/role & security configuration | All permissions (`users:*`, `orders:*`, `projects:*`, `reports:*`, `dpb:*`, `hardware:*`, `canary:manage`, `security:*`, `privacy:*`, `demo:reset`) |
| **Security Lead** | SOC supervision, incident & DPDP/DPO authorization | `dashboard:read`, `alerts:read/ack`, `orders:read`, `users:read/lock`, `projects:read`, `reports:read/create/authorize_submit`, `dpb:*`, `hardware:read/control`, `canary:manage`, `security:read/sessions/audit`, `privacy:read/write/approve_erasure` |
| **Manager** | Business order & project administration | `dashboard:read`, `alerts:read`, `orders:read/write/delete/export`, `users:read`, `projects:read/write/delete`, `reports:read/create`, `dpb:read/download`, `hardware:read`, `privacy:read/write` |
| **SOC Analyst** | Triage, alerts, hardware alarm control, canary management | `dashboard:read`, `alerts:read/ack`, `orders:read`, `projects:read`, `reports:read/create`, `dpb:read/download`, `hardware:read/control`, `canary:manage`, `security:read/audit`, `privacy:read` |
| **Viewer** | Read-only oversight / audit review | `dashboard:read`, `alerts:read`, `orders:read`, `projects:read`, `reports:read`, `dpb:read`, `hardware:read`, `privacy:read` |

Unrecognized role strings normalize safely to `"Viewer"` via `security.normalize_role()`.

---

## 4. Transport, CSRF, CSP & Header Controls (`app/main.py`)

- **CSRF Defense:** Every state-changing endpoint requires `csrf=True`, comparing the session-bound `csrf_token` (or signed `pre_csrf` prior to login) against `X-CSRF-Token` via `hmac.compare_digest` and validating `Origin` against allowed origins + request origin.
- **Content Security Policy (Non-Lab Routes):**  
  `default-src 'self'; script-src 'self' 'nonce-{nonce}'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self' ws: wss:; frame-ancestors 'none'; object-src 'none'; base-uri 'self'; form-action 'self'`
- **Security Headers:** `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: strict-origin-when-cross-origin`, `Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=()`, `Cross-Origin-Opener-Policy: same-origin`, `Strict-Transport-Security: max-age=31536000; includeSubDomains` (HTTPS/production), and `Cache-Control: no-store` on `/api/`, `/company/`, `/dpb`, and `/canary/`.
- **Body Size & Swagger/OpenAPI:** Middleware enforces `MAX_BODY_BYTES = 2MB` (`413`). `docs_url` and `openapi_url` are `None` in production.

---

## 5. Database, Data Protection & Outbound Safety

- **Parameterized SQL & Schema Isolation:** All production MySQL (`%s`) and SQLite (`?`) queries pass bound parameters. Schema creation validates `MYSQL_DATABASE` via `security.validate_sql_identifier()`. Remote MySQL supports TLS via `MYSQL_SSL_CA` and `MYSQL_SSL`.
- **PII Hashing & Export Hygiene:** `app/data.py` hashes sensitive customer/identity fields (`aadhaar`, `pan`, `phone`, `email`, `address`, `card_last4`) with `HMAC/SHA-256` style salted SHA-256 (`SHA-256(f"{TRAPWIRE_HASH_SALT}:{value}")`), requires `orders:export`, limits row volume (`<=500`), sanitizes CSV cells (`security.sanitize_csv_cell`), and binds a registered DB canary token (`expires_at`, revocable).
- **SSRF Protection (`security.safe_http_get` & `resolve_and_validate_outbound_url`):** Blocks private, loopback, link-local (`169.254.0.0/16`), IPv4-mapped IPv6, integer/hex/octal obfuscated IPs, multicast, reserved, and unspecified IPs; requires HTTPS (`urllib3.HTTPSConnectionPool`) pinned directly to the resolved validated public IP before connect (`assert_hostname`, `server_hostname`, `cert_reqs="CERT_REQUIRED"`), eliminating DNS rebinding TOCTOU (`TRAPWIRE_ENABLE_GEO_LOOKUP` defaults to `0`).
- **WebSocket Protection (`auth.authenticate_websocket` & `_close_revoked_sockets`):** Validates authenticated `sid` with `alerts:read` and verified `Origin` prior to `accept()` (`4401` on invalid), limits active sockets per user (`5`) & globally (`MAX_WS_CLIENTS`), rate-limits inbound frames (`30/10s`), closes malformed JSON (`1003`), and triggers immediate mid-stream closure (`_close_revoked_sockets`) upon logout, revocation, role change, lock, delete, password change, or reset.
- **Tamper-Evident Audit Chain (`app/database.py`):** Keys `audit_logs` chain digests with `HMAC-SHA256` (`TRAPWIRE_AUDIT_HMAC_KEY`), serializes multi-worker MySQL writes via `GET_LOCK('trapwire_audit_chain', 5)`, and preserves continuity across retention pruning via signed checkpoints in `system_settings`.
- **ESP32 Hardware Pipeline (`app/hardware.py`):** Physical alarms/buzzer fire strictly on `ALLOWED_ATTACK_TYPES`, never on `NON_TRIGGERING_EVENT_TYPES` or login/session events; edge HTTP ingest (`/api/hardware/telemetry`) authenticates per-device SHA-256 credentials + primary-key nonce replay guard (or fallback `TRAPWIRE_HW_INGEST_TOKEN`) with `trust_env=False` and optional `TRAPWIRE_RELAY_TOTP_SECRET` in `hardware/serial_bridge.py`.
