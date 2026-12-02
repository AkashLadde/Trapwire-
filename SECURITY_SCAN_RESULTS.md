# TRAPWIRE — Security Scan & Static Analysis Results

**Scope:** Local Windows workstation (`is_admin=False`, Python `3.13.14`) AND Ubuntu Linux GitHub Actions CI ([Run `46852813272`](https://github.com/AkashLadde/Trapwire-/actions/runs/46852813272), commit `37c1b0c`).  
**Live Production Policy:** Zero active scans or probes executed against `https://trapwire-e573.onrender.com/`.

---

## 1. Consolidated Scanner Matrix

| Scanner / Tool | Scope & Command | Outcome | Observed Counts & Details |
|---|---|---|---|
| **Gitleaks `v3.0.0`** | Full git history (`fetch-depth: 0`) with narrow `.gitleaks.toml` (`Secret Detection (Gitleaks)`, CI [`143361613430`](https://github.com/AkashLadde/Trapwire-/actions/runs/46852813272/job/143361613430)) | **PASSED** (`exit 0`) | **0** credential leaks in Phase 3–8 commits; `.gitleaks.toml` allowlists strictly 23 pre-Phase-3 historical commit SHAs + exact synthetic test fixture literals (zero whole-file exclusions). |
| **Bandit `1.8.3`** | `bandit -r app/ hardware/ -x app/lab.py` (Local + CI [`143361613338`](https://github.com/AkashLadde/Trapwire-/actions/runs/46852813272/job/143361613338)) | **PASSED** (`exit 0`) | `7,335` LOC scanned (`0` `#nosec` lines skipped): **0** High, **84** Medium (100% parameterized `B608` SQL builder queries in `app/database.py`; **0** non-allowlisted Medium findings), **37** Low (`B110`, etc.). *(Intentional lab decoys live strictly in excluded `app/lab.py`.)* |
| **Semgrep `1.145.0`** | `semgrep scan --config p/python --config p/javascript --config p/secrets --config p/owasp-top-ten --exclude app/lab.py --error app/ hardware/ static/js/ run_servers.py` (Local + CI) | **PASSED** (`exit 0`) | **258** rules across **43** target files: **0** findings, **0** blocking. Plaintext `HTTPConnectionPool` branch eliminated cleanly from `app/security.py`. |
| **`pip-audit`** | `pip-audit -r requirements.txt --strict` (Local + CI) | **PASSED** (`exit 0`) | **0** known vulnerabilities across all 17 pinned dependencies (`fastapi==0.165.0`, `starlette==1.10.0`, `uvicorn==0.55.0`, `jinja2==3.1.6`, `requests==2.34.2`, etc.). |
| **CycloneDX SBOM** | `cyclonedx-py requirements requirements.txt --output-format json` + Trivy image CycloneDX SBOM (Local + CI) | **PASSED** (`exit 0`) | `CycloneDX 1.6`, **17** top-level manifest components + container SBOM artifact uploaded in CI (`container-security-reports`). |
| **Trivy `fs` (`v0.36.0`)** | Repository filesystem (`CRITICAL,HIGH`, `ignore-unfixed: true`, CI) | **PASSED** (`exit 0`) | **0** CRITICAL/HIGH vulnerabilities. |
| **Trivy `image` (`v0.36.0`)** | Both `trapwire:ci-scan` & `trapwire-honeypot:ci-scan` (`CRITICAL,HIGH`, `ignore-unfixed: true`, CI [`143361613033`](https://github.com/AkashLadde/Trapwire-/actions/runs/46852813272/job/143361613033)) | **PASSED** (`exit 0`) | **0** fixable CRITICAL/HIGH OS or Python vulnerabilities after moving to `python:3.13-slim`, running `apt-get dist-upgrade`, and uninstalling build-time `pip`/`setuptools`/`wheel`/`ensurepip` (which removed bundled `pip/_vendor/bom.cdx.json` `setuptools==70.3.0` `CVE-2025-47273`). |
| **OWASP ZAP Baseline** | `ghcr.io/zaproxy/zaproxy:stable zap-baseline.py -t http://127.0.0.1:18080` against isolated production-like server (`TRAPWIRE_LAB_MODE=0`, CI [`143361613438`](https://github.com/AkashLadde/Trapwire-/actions/runs/46852813272/job/143361613438)) | **PASSED** (`exit 0` or `2` gate, **0** FAIL alerts) | Verified `/healthz`, `/lab` (`404`), `/api/orders` (`401`), `Content-Security-Policy`, `X-Frame-Options: DENY`; uploaded `dast-zap-reports`. |
| **`node --check`** | `static/js/{company,workspace,attacker_terminal}.js` (Local + CI) | **PASSED** (`exit 0`) | **0** syntax errors. |

---

## 2. Honest Caveat on Transitive OSV Dependencies

While `pip-audit -r requirements.txt --strict` scans the 17 pinned packages cleanly (`0` CVEs) and Trivy image builds pull latest patched PyPI wheels (`pillow 13.0.0`, `urllib3 2.8.0`, `anyio 4.16.0`, `dnspython 2.9.2`, `idna 3.20`, `certifi 2026.11.20`, `python-dotenv 1.2.4`), stale non-Docker local workstation installs (which do not auto-upgrade unpinned transitive packages) showed `68` transitive advisories on an older local Python cache during OSV diagnostic probing (`task-2284`). Fresh virtualenvs / Docker builds pull latest patched versions cleanly, and running `pip install --upgrade -r requirements.txt` or pinning exact hashes via `pip-compile` in future maintenance keeps local dev environments aligned.
