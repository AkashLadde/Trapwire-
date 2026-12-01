# TRAPWIRE — Security Incident Response Runbook

This runbook documents how operators use TRAPWIRE's built-in technical controls during a suspected or confirmed security incident. It is operational guidance and does **not** replace legal counsel or statutory regulatory filings.

---

## 1. Incident Classification & Severity Model

| Severity | Examples in TRAPWIRE Telemetry | Triggered Hardware / Workflow Response |
|---|---|---|
| **Critical (`C`)** | Account brute-force / lockout (`LOCKOUT_THRESHOLD=5`), SQLi UNION exfiltration, `/api/export` anomaly, active canary tripwire hit, honeytoken leak (`TRAPWIRE-DECOY-API-KEY-DO-NOT-USE`), blocked sandbox escape | Physical ESP32 buzzer + LED alert (`ALLOWED_ATTACK_TYPES`), `incidents` row creation (`OPEN`), preliminary/final **draft** PDF report (`PENDING_REVIEW`) |
| **Warning (`W`)** | Reconnaissance probes (`port_scan`), non-confirmed injection attempts, single RBAC denial, CSRF/Origin rejection, rate-limit `429` bursts | Logged to `alerts` / `audit_logs` / `rate_limit_events`; reviewable under `#tab-security-admin` and Security Overview |
| **Informational** | Normal operator logins (`terminal_login_success`, `session_start`), password/MFA changes, privacy queue entries | Recorded in `audit_logs` only; hardware node remains silent (`NON_TRIGGERING_EVENT_TYPES`) |

---

## 2. Detection & Triage Phase

1. **Authenticate via MFA-protected session** at `/company/login` -> open `/company/dashboard`.
2. Inspect live WebSocket alerts (`/ws/alerts`, requiring `alerts:read`), **Security Admin (`#tab-security-admin`)**, **Audit Logs**, **Rate Limit Events**, and **Incidents**.
3. Distinguish **Confirmed** server-side detections (`source="trapwire-lab"` when lab mode is active in non-prod, canary attribution captures, `LOCKED` accounts) from noisy single-probe scans.
4. Assign ownership and update incident status (`OPEN` -> `INVESTIGATING` -> `CONTAINED` -> `RESOLVED`) and notes via the Incident Workflow API (`incidents:update` / dashboard incident controls).

---

## 3. Containment, Eradication & Evidence Preservation

Use TRAPWIRE's authenticated containment controls immediately — high-risk actions require step-up password + TOTP verification (`POST /api/auth/reauth`):

1. **Revoke Compromised Sessions:**
   - View active sessions in `#tab-security-admin` (`GET /api/security/overview`).
   - Terminate rogue sessions individually via `POST /api/security/sessions/{session_id_hash}/revoke` (requires `security:sessions` + CSRF + step-up re-auth).
2. **Lock Suspect Operator Accounts:**
   - Call `POST /api/users/{email}/lock` (`locked: true`, requires `users:lock` + CSRF), which also revokes all active sessions for that user (`db_revoke_user_sessions(..., reason="account_locked")`).
3. **Revoke Exposed Canary Tokens:**
   - View active tokens in `#tab-security-admin` (`GET /api/canary-tokens`).
   - Deactivate burned links immediately via `DELETE /api/canary-tokens/{token}` (`canary:manage` + CSRF) to stop spurious attribution traffic and invalidate tracking URLs.
4. **Reset Volatile Telemetry Without Wiping Evidence:**
   - **Never delete forensic audit logs during triage.** `POST /api/reset-demo` (`demo:reset` + step-up re-auth) clears only volatile `alerts`, `incidents`, `canary_hits`, and `submitted_reports`, while explicitly preserving `audit_logs`, `sessions`, `orders`, `users`, `projects`, and `privacy_requests`.
5. **Rotate Cryptographic Keys (If Infrastructure Compromise Suspected):**
   - Generate new `TRAPWIRE_SECRET` (invalidates all signed session cookies server-wide), `TRAPWIRE_MFA_KEY`, `TRAPWIRE_HASH_SALT` (with documented export hash migration impact), `TRAPWIRE_HW_INGEST_TOKEN`, and MySQL credentials.

---

## 4. Statutory Reporting Alignment (CERT-In & DPDP Act, 2023)

> **Important Distinction:** TRAPWIRE's `/dpb` registry (`app/dpb.py`) and PDF generator (`app/reports.py`) are an **educational simulation** supporting breach workflow readiness. Statutory reporting obligations must still be completed by authorized organizational officers on official government portals.

1. **CERT-In Cybersecurity Directions (28 April 2022) Alignment:**
   - **6-Hour Reporting Target:** Use `detected_at` timestamps and audit/rate-limit exports to triage qualifying cybersecurity incidents (targeted scans, unauthorized access, data breaches, web app attacks) for external notification to CERT-In within 6 hours where legally applicable.
   - **180-Day Rolling Log Retention:** TRAPWIRE's `database.db_enforce_retention()` enforces `log_days = max(180, ...)` on `audit_logs`, preventing accidental pruning below the 180-day operational retention baseline (`NTP`-synchronized UTC/host server timestamps recommended in production).
2. **India DPDP Act, 2023 Breach Workflow & Human Authorization Gate:**
   - Detected exfiltration / confirmed compromise automatically generates an **un-authorized draft** report marked `PENDING_REVIEW` (`authorization_status = "PENDING_REVIEW"`).
   - **Mandatory Human DPO Review:** No draft is marked `AUTHORIZED_SIMULATED` until an authorized **Administrator** or **Security Lead** (`reports:authorize_submit`) explicitly completes **Step-Up Re-Authentication (`/api/auth/reauth`)** and authorizes the filing via `POST /api/submitted-reports/{ack_number}/authorize` with review notes recorded in `audit_logs`.
   - Maintain exported salted-SHA-256 verification evidence demonstrating whether exfiltrated customer tables contained hashed vs plaintext personal data.
