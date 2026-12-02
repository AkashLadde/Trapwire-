# TRAPWIRE — GitHub Actions CI & Infrastructure Verification Results

**Workflow Definition:** [`.github/workflows/security.yml`](.github/workflows/security.yml) (all third-party Actions pinned by full 40-char commit SHA)  
**Verified Green CI Run:** [Run `46852813272`](https://github.com/AkashLadde/Trapwire-/actions/runs/46852813272) (`37c1b0c`, branch `security/production-hardening`, `2026-12-02`)

---

## 1. Six-Job Cloud CI Verification Summary

| Job Name | Job ID / Link | Conclusion | Verified Checks |
|---|---|---|---|
| **Secret Detection (Gitleaks)** | [`143361613430`](https://github.com/AkashLadde/Trapwire-/actions/runs/46852813272/job/143361613430) | **SUCCESS** | Full-history `fetch-depth: 0` scan using `.gitleaks.toml` (narrowly allowlisting strictly 23 pre-Phase-3 historical commit SHAs + exact synthetic test fixture constants; zero whole-file ignores). |
| **SAST (Bandit + Semgrep), SCA (`pip-audit`) & CycloneDX SBOM** | [`143361613338`](https://github.com/AkashLadde/Trapwire-/actions/runs/46852813272/job/143361613338) | **SUCCESS** | `node --check` on 3 frontend JS files; Bandit (`-lll -ii` + non-allowlisted Medium check = 0); Semgrep `1.145.0` (`p/python`, `p/javascript`, `p/secrets`, `p/owasp-top-ten` = 0 findings); `pip-audit --strict` (`0` CVEs); CycloneDX `1.6` SBOM uploaded (`security-scan-reports`). |
| **Security, Concurrency, Migration & App Suites** | [`143361613340`](https://github.com/AkashLadde/Trapwire-/actions/runs/46852813272/job/143361613340) | **SUCCESS** | `pytest -v test_security_hardening.py test_concurrency_and_migrations.py` (`34/34`), `test_hardware_triggering.py`, `test_audit_fixes.py` (`16/16`), `test_full_system.py` (`3/3`), `test_lab_attacks.py` (`22/22`) under strict CI env (`TRAPWIRE_HW=off`). |
| **Playwright Browser E2E & Controlled HTTP Security Probe** | [`143361613438`](https://github.com/AkashLadde/Trapwire-/actions/runs/46852813272/job/143361613438) | **SUCCESS** | Headless Chromium E2E (`test_browser_e2e.py`) + local `127.0.0.1:18080` header probe (`/healthz`, `/lab=404`, `/api/orders=401`, CSP, `X-Frame-Options: DENY`) + OWASP ZAP baseline (`ghcr.io/zaproxy/zaproxy:stable`, `ZAP_RC in {0,2}`, `dast-zap-reports` uploaded). |
| **Real MySQL 8.0 Integration Suite** | [`143361613336`](https://github.com/AkashLadde/Trapwire-/actions/runs/46852813272/job/143361613336) | **SUCCESS** | Real `mysql:8.0` container service + `TRAPWIRE_ENV=production` + `TRAPWIRE_REQUIRE_MYSQL_TEST=1` executing `test_mysql_integration.py` over `https://testserver`. |
| **Docker Build, Container Runtime Tests & Trivy Scan** | [`143361613033`](https://github.com/AkashLadde/Trapwire-/actions/runs/46852813272/job/143361613033) | **SUCCESS** | Built production (`UID 10001`) & honeypot (`UID 10002`) images, verified unreachable-DB `503`, live MySQL `200`, honeypot file exclusion, Trivy `fs`, Trivy both images (`0` fixable `CRITICAL,HIGH`), and Trivy CycloneDX SBOM (`container-security-reports` uploaded). |

---

## 2. Iterative CI Remediation History (Traceability)

- `36af008` ([`46803906104`](https://github.com/AkashLadde/Trapwire-/actions/runs/46803906104)): Exposed `trivy-action@0.28.0` tag issue, Bandit `--exit-zero` JSON ordering, Gitleaks legacy commit history, CI MySQL password word `"password"`, `testserver` host, and static `HW_ENABLED` freeze.
- `dbf6d36` ([`46809071332`](https://github.com/AkashLadde/Trapwire-/actions/runs/46809071332)): Cleared Gitleaks, SAST/SCA/SBOM, Regression Suites, and Playwright+ZAP (`4/6` green); exposed prod `lifespan()` crash instead of degraded `503` and HTTP vs HTTPS `TestClient` `Secure` cookies in MySQL suite.
- `d9db941` ([`46841355850`](https://github.com/AkashLadde/Trapwire-/actions/runs/46841355850)): Cleared `Real MySQL 8.0 Integration Suite` (`5/6` green); exposed `curl -w` readiness loop bug in container test.
- `50287ae`..`3554301` ([`46842316456`](https://github.com/AkashLadde/Trapwire-/actions/runs/46842316456)..[`46851677934`](https://github.com/AkashLadde/Trapwire-/actions/runs/46851677934)): Container runtime probes passed cleanly and Trivy JSON annotation pinpointed `pip/_vendor/bom.cdx.json` referencing `setuptools==70.3.0` (`CVE-2025-47273`).
- `37c1b0c` ([`46852813272`](https://github.com/AkashLadde/Trapwire-/actions/runs/46852813272)): Stripped build-time `pip`/`setuptools`/`wheel`/`ensurepip` from both runtime images -> **6/6 jobs green**.
