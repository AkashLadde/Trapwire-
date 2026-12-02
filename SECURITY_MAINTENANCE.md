# TRAPWIRE — Ongoing Security Maintenance & Governance SOP

---

## 1. Maintenance Cadence & Responsibilities

| Interval | Activity | Command / Mechanism |
|---|---|---|
| **Weekly (Automated Mon 03:00 UTC)** | CI Security & CVE Regression Suite | Review GitHub Actions `.github/workflows/security.yml` weekly scheduled run (`pip-audit`, Trivy, Semgrep, Bandit, Gitleaks, ZAP, MySQL 8.0). |
| **Monthly** | Dependency & Container Base Patching | Run `pip-audit --strict` against full virtualenv (`pip list`), refresh transitive pins if needed, rebuild Docker base (`python:3.13-slim` Debian `dist-upgrade`), verify `test_security_hardening.py` + `test_browser_e2e.py`. |
| **Monthly** | Access & Hardware Device Review | Inspect `/api/users` and `/api/hardware/devices` in `#tab-security-admin`; remove inactive accounts (`users:delete` + re-auth), verify mandatory MFA on all `Administrator` / `Security Lead` roles, revoke retired hardware sensors. |
| **Monthly** | Retention & Audit Chain Verification | Confirm `db_enforce_retention()` (`retention_log_days >= 180` floor) keeps `audit_logs` compliant cleanly and `db_verify_audit_chain()["ok"] == True` across retention anchor checkpoint. |
| **Quarterly** | Secret & Key Rotation Drill | Follow `SECRET_ROTATION_PLAN.md`: zero-downtime `TRAPWIRE_MFA_KEY` rotation (`TRAPWIRE_MFA_KEY_PREVIOUS` + `python -m app.provision_admin --rotate-mfa-key`), rotate hardware device tokens (`/api/hardware/devices/{id}/rotate`), rotate `MYSQL_PASSWORD` / `TRAPWIRE_AUDIT_HMAC_KEY` in maintenance windows. |
| **Quarterly** | Backup & Recovery Verification | Restore a Managed MySQL PITR snapshot into an isolated staging DB and verify `db_verify_audit_chain()` + core auth/order workflows succeed with zero stale active sessions. |

---

## 2. Safe Dependency & Patch Workflow

1. Never unpin runtime packages arbitrarily or ignore `pip-audit` / Trivy findings (`exit 1` CI gates).
2. Always run `node --check`, `bandit -lll -ii`, Semgrep (isolated venv matching `requirements-dev.txt`), `pytest -v`, and CI container/MySQL checks on a `security/*` branch before PR approval.
3. Never commit `.env`, database dumps (`*.db`, `*.sql` data), private keys, CA client keys, or temporary `reports/` artifacts.
