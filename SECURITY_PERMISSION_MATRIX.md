# TRAPWIRE — RBAC Role, Permission & Route Enforcement Matrix

**Policy Model:** Deny-by-default enforced centrally in `app/security.py` (`ROLE_PERMISSIONS`, `has_permission()`) and checked on every endpoint via `app/auth.py` (`require_auth()`) and FastAPI dependencies in `app/main.py` & `app/dpb.py`.  
**CSRF & Re-Authentication:** All cookie-authenticated state-changing endpoints require valid `X-CSRF-Token` + verified Origin/Referer; privileged destructive/key actions additionally require recent step-up re-authentication (`require_reauth=True`, `REAUTH_TTL_SECONDS=300` via `/api/auth/reauth`).

---

## 1. Canonical Roles & Granted Permissions (`app/security.py`)

| Role (`normalize_role` aliases) | Granted Permission Tokens | Mandatory MFA under Policy |
|---|---|---|
| **Administrator** (`admin`) | All `33` permissions (`dashboard:read`, `alerts:read/ack`, `orders:read/write/delete/export`, `users:read/write/delete/role/lock`, `projects:read/write/delete`, `reports:read/create/authorize_submit`, `dpb:read/download`, `hardware:read/control/ingest/manage`, `canary:manage`, `security:read/sessions/audit/config`, `privacy:read/write/approve_erasure`, `demo:reset`) | **Yes** (`policy_mfa_required_for_admin`; forced inline onboarding if unset; disable blocked) |
| **Security Lead** (`dpo`, `compliance officer`) | `dashboard:read`, `alerts:read/ack`, `orders:read`, `users:read/lock`, `projects:read`, `reports:read/create/authorize_submit`, `dpb:read/download`, `hardware:read/control/manage`, `canary:manage`, `security:read/sessions/audit`, `privacy:read/write/approve_erasure` | **Yes** (`policy_mfa_required_for_admin`; forced inline onboarding if unset; disable blocked) |
| **Manager** | `dashboard:read`, `alerts:read`, `orders:read/write/delete/export`, `users:read`, `projects:read/write/delete`, `reports:read/create`, `dpb:read/download`, `hardware:read`, `privacy:read/write` | Optional (user-configurable) |
| **SOC Analyst** (`analyst`) | `dashboard:read`, `alerts:read/ack`, `orders:read`, `projects:read`, `reports:read/create`, `dpb:read/download`, `hardware:read/control`, `canary:manage`, `security:read/audit`, `privacy:read` | Optional (user-configurable) |
| **Viewer** (`auditor`, fallback default) | Read-only: `dashboard:read`, `alerts:read`, `orders:read`, `projects:read`, `reports:read`, `dpb:read`, `hardware:read`, `privacy:read` | Optional (user-configurable) |

---

## 2. Endpoint Security Enforcement Table (`app/main.py`, `app/dpb.py`)

| Route Pattern | Auth Gate | Required Permission | CSRF | Step-Up Re-Auth |
|---|---|---|---|---|
| `GET /healthz`, `/api/health`, `/`, `/company/login`, `POST /api/login` | Public / pre-auth | None (`rate_limit_hits` enforced) | `/api/login` enforces CSRF + Origin | No |
| `POST /api/auth/bootstrap` | Disabled unless `0` users & valid `TRAPWIRE_BOOTSTRAP_TOKEN` | Bootstrap token | Origin / token | No |
| `POST /api/login/mfa`, `/api/auth/mfa/enroll`, `/api/auth/mfa/confirm` | Partial or full session (`allow_partial_mfa=True`) | None (`mfa/confirm` rotates session) | **Yes** | No |
| `POST /api/auth/change-password`, `/api/auth/mfa/disable` | Authenticated session | Self (`mfa/disable` blocked for `Admin`/`Security Lead` under policy) | **Yes** | **Yes** |
| `GET /company/dashboard` | Authenticated MFA-verified session | Redirect `302` to `/company/login` if unauth | No | No |
| `GET /api/orders`, `POST /api/orders`, `DELETE /api/orders/{id}` | Session | `orders:read` / `orders:write` / `orders:delete` | Mutating: **Yes** | No |
| `GET /api/export` | Session | `orders:export` (salted SHA-256 export) | No (GET) | **Yes** |
| `GET /api/users` | Session | `users:read` | No | No |
| `POST /api/users` | Session | `users:write` | **Yes** | **If setting password or `Administrator`/`Security Lead` role** |
| `PATCH /api/users/{email}/role`, `DELETE /api/users/{email}` | Session | `users:role` / `users:delete` | **Yes** | **Yes** |
| `POST /api/users/{email}/lock` | Session | `users:lock` | **Yes** | No |
| `GET /api/projects`, `POST /api/projects`, `DELETE /api/projects/{id}` | Session | `projects:read` / `projects:write` / `projects:delete` | Mutating: **Yes** | No |
| `GET /api/alerts*`, `/api/incidents`, `PATCH /api/incidents/{id}` | Session | `alerts:read` / `alerts:ack` | Mutating: **Yes** | No |
| `GET /ws/alerts`, `/ws/threat-stream`, `/api/threat-stream` | WebSocket Cookie + Origin + DB session check | `alerts:read` (closed with `4401` on revoke/expiry) | Origin verified | No |
| `GET /api/canary-tokens` | Session | `canary:manage` | No | No |
| `POST /api/canary-tokens`, `DELETE /api/canary-tokens/{token}` | Session | `canary:manage` | **Yes** | **Yes** |
| `GET /canary/{token}`, `POST /api/canary-details/{token}` | Token-validated honeytoken beacon | Valid non-expired, unrevoked DB token | Beacon | No |
| `GET /api/submitted-reports*`, `/dpb`, `/dpb/submission/{ack}`, `/dpb/download/{file}` | Session | `reports:read` / `dpb:read` / `dpb:download` | No | No |
| `POST /api/report` | Session | `reports:create` | **Yes** | No |
| `POST /api/submitted-reports/{ack}/authorize` | Session | `reports:authorize_submit` | **Yes** | **Yes** |
| `GET /api/hardware/status`, `GET /api/hardware/devices` | Session | `hardware:read` | No | No |
| `POST /api/hardware/trigger-test`, `/silence`, `/mute` | Session | `hardware:control` | **Yes** | No |
| `POST /api/hardware/devices`, `.../rotate`, `.../revoke` | Session | `hardware:manage` | **Yes** | **Yes** |
| `POST /api/hardware/telemetry`, `POST /api/hardware/heartbeat` | Registered Device (`X-Hardware-Device`+`Token`+`Timestamp`+`Nonce`) OR legacy ingest token OR session (`hardware:ingest`) | Device credential / `hardware:ingest` | Session fallback: **Yes** | No |
| `GET /api/security/overview` | Session | `security:read` | No | No |
| `POST /api/security/sessions/{hash}/revoke` | Session | `security:sessions` | **Yes** | **Yes** |
| `PATCH /api/security/settings`, `POST /api/security/retention/run` | Session | `security:config` | **Yes** | **Yes** |
| `GET /api/privacy/requests`, `POST /api/privacy/requests` | Session | `privacy:read` / `privacy:write` | Mutating: **Yes** | No |
| `POST /api/privacy/requests/{id}/resolve` | Session | `privacy:approve_erasure` | **Yes** | **Yes** |
| `POST /api/reset-demo` | Session (disabled/audited operational action) | `demo:reset` | **Yes** | **Yes** |
| `/lab/*`, `/attacker*`, `/api/attacker-session-event` | `TRAPWIRE_LAB_MODE=1` only (`404` in production) | Intentionally vulnerable simulation | Exempted lab surface | No |
