# TRAPWIRE — Backup & Restore Integrity Verification

**Status:** **VERIFIED ON ISOLATED SQLITE ENGINE — LIVE MYSQL ENGINE PENDING CI/STAGING RUN**

---

## 1. Implemented Mechanism (`app/database.py`)

### Logical Backup Export (`db_export_logical_backup()`)
1. Queries all business, governance, compliance, device, and audit tables inside a read transaction:
   `orders`, `projects`, `incidents`, `submitted_reports`, `privacy_requests`, `system_settings`, `canary_tokens`, `hardware_devices`, `audit_logs`.
2. Serializes `tables` deterministically (`json.dumps(dump["tables"], sort_keys=True, default=str)`).
3. Computes SHA-256 integrity checksum (`dump["sha256"]`).

### Integrity-Checked Restore (`db_restore_logical_backup()`)
1. Validates snapshot structure (`tables`, `sha256`).
2. Recomputes SHA-256 over `snapshot["tables"]` and raises `ValueError("Backup integrity checksum mismatch...")` if tampered or corrupted.
3. Validates every table and column identifier through `security.validate_sql_identifier()` before writing inside a transactional cursor (`_db_cursor(commit=True, immediate=True)`).

---

## 2. Observed Test Results

| Test Case | Outcome | Evidence |
|---|---|---|
| `test_security_hardening.py::test_logical_backup_and_isolated_restore_verification` | **PASSED** (`exit 0`) | Exported `ORD-BKP-1` cleanly (`sha256` non-empty); rejected tampered `sha256 = "0"*64` with `ValueError`; deleted order (`len == 0`); restored snapshot with full record count (`1`). |
| `test_security_hardening.py::test_audit_log_hash_chain_and_tamper_detection` | **PASSED** (`exit 0`) | Verified hash-chained audit logs (`db_verify_audit_chain()["ok"] is True`) and tamper detection (`broken_ids` populated after SQL `UPDATE`). |
| `test_mysql_integration.py::test_mysql_constraints_rollback_concurrency_hardware_and_backup_restore` | **SKIPPED locally** (`exit 5`) | Covers full MySQL 8.0 backup/restore roundtrip once run in CI `mysql:8.0` job or staging. |

---

## 3. Production Backup Standard for Managed MySQL

While application-level logical snapshots protect portability and integrity verification, production Render + Managed MySQL deployments MUST also enable:
- Automated provider point-in-time recovery (PITR) & encrypted daily snapshots with >=180-day audit retention (aligned with CERT-In log retention policy).
- Scheduled restore drills into an isolated staging DB followed by `db_verify_audit_chain()` verification.
