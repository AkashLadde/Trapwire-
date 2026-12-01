# TRAPWIRE — Privacy & DPDP Act (2023) Alignment Summary

**Disclaimer:** This document describes technical privacy controls implemented in the TRAPWIRE codebase. It does **not** constitute legal advice, a formal Data Protection Impact Assessment (DPIA), or regulatory certification under India's Digital Personal Data Protection (DPDP) Act, 2023. Organization-level legal, consent-notice, Grievance Officer, and regulatory filing obligations remain the responsibility of the deploying Data Fiduciary.

---

## 1. Technical Privacy Controls Implemented

### A. Data Minimization & PII Protection (`app/data.py`, `app/reports.py`, `app/security.py`)
- **Zero Hardcoded Sample PII:** Production/enterprise routes query real database tables (`orders`, `users`, `projects`); synthetic demo rows reside strictly in optional `seed_sample_data.py` (`--clear` supported).
- **Salted One-Way SHA-256 Exports (`/api/export`):** Exporting order records (`orders:export` permission + CSRF/rate check) hashes sensitive attributes (`customer_name`, `phone`, `email`, `aadhaar`, `pan`, `address`, `card_last4`) using per-deployment `TRAPWIRE_HASH_SALT` via `security.get_hash_salt()`. Plaintext PII is **never** included in `/api/export` JSON or CSV output.
- **CSV Formula Injection Neutralization:** `security.sanitize_csv_cell()` neutralizes leading `=`, `+`, `-`, `@`, `\t`, and `\r` characters on CSV exports.
- **Audit Log & Telemetry Redaction:** `security.redact_sensitive_dict()` replaces keys matching `password`, `secret`, `token`, `mfa`, `otp`, `recovery`, `aadhaar`, and `pan` with `[REDACTED]` before telemetry logging (`test_full_system.py` verifies attempted passwords are masked in SOC alerts).

### B. Data Principal Rights Workflow (`app/main.py`, `app/database.py`, `static/js/company.js`)
Authorized staff can submit and manage Data Principal requests aligned with DPDP Act Sections 11–13 (`privacy_requests` DB table):
- **Supported Request Types:** `access`, `correction`, `erasure`, `grievance` (`POST /api/privacy/requests`, requires `privacy:write` + CSRF).
- **Queue Visibility:** View requests and retention policy status (`GET /api/privacy/requests`, requires `privacy:read`).
- **Right to Erasure (`db_anonymize_order_pii`):** Resolving/approving an erasure request (`POST /api/privacy/requests/{request_id}/resolve`, requires `privacy:approve_erasure` + CSRF + **step-up re-authentication**) anonymizes `customer_name` (`ERASED-DPDP`), clears `phone`, `email`, `aadhaar`, `pan`, and `card_last4`, replaces `address` with `Erased per DPDP Sec. 12(3)`, and updates status while preserving accounting ledger ID/totals (`test_dpdp_erasure_and_certin_retention_minimum`).

### C. Security Safeguards & Breach Notification Readiness (DPDP Sec. 8(5)–8(6))
- **Access Control & MFA:** RBAC (`Administrator`, `Security Lead`, `Manager`, `SOC Analyst`, `Viewer`), `bcrypt` password hashing, lockout protection, server-side revocable sessions, optional PyOTP MFA, and step-up re-authentication for sensitive actions.
- **Draft-First Breach Notification Pipeline:** Security detections generate a **draft** Data Protection Board report (`PENDING_REVIEW`) in `submitted_reports` + `dpb_storage/`. Marking a filing as `AUTHORIZED_SIMULATED` requires an Administrator or Security Lead (`reports:authorize_submit`) plus fresh step-up re-authentication (`POST /api/submitted-reports/{ack_number}/authorize`).

### D. Storage Retention Enforcement (`database.db_enforce_retention`)
- `system_settings` persists `retention_log_days` (default `180`, programmatically floored at `max(180, ...)` per CERT-In operational log retention baseline) and `retention_order_days` (default `365`).
- Running `POST /api/security/retention/run` (`security:config` + step-up re-auth) prunes expired sessions (`>7d` post-expiry/revocation) and rate-limit events (`>30d`) while retaining `audit_logs` for at least `180` days.
- `POST /api/reset-demo` explicitly preserves `audit_logs`, `sessions`, `orders`, `users`, `projects`, and `privacy_requests`.

---

## 2. UI Transparency Improvements

Removed unverified static dashboard claims (`"IN FULL COMPLIANCE"` and `"ACT 2023 VERIFIED"`) from `templates/dashboard.html` and replaced them with live operational status indicators reflecting actual authentication state, step-up re-authentication status, pending DPO review queues, and DPDP request tracking.
