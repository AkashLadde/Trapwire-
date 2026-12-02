# TRAPWIRE — Headless Browser E2E, CSP & DAST Verification Report

**Suite File:** [`test_browser_e2e.py`](test_browser_e2e.py)  
**Verified Environments:** Local Windows headless Microsoft Edge/Chromium (`Playwright 1.65.3`) AND Ubuntu GitHub Actions Chromium + OWASP ZAP baseline ([Run `46852813272`](https://github.com/AkashLadde/Trapwire-/actions/runs/46852813272), Job [`143361613438`](https://github.com/AkashLadde/Trapwire-/actions/runs/46852813272/job/143361613438), `conclusion=success`).

---

## 1. End-to-End Browser Workflows Verified (`test_playwright_end_to_end_workflows_and_csp`)

Executed against an isolated ephemeral local Uvicorn server (`127.0.0.1:<port>`) backed by a fresh temporary SQLite database:
1. **Landing & Unauthenticated Fail-Closed Redirect:** Verified `/` renders `"Admin Login"`, and unauthenticated `/company/dashboard` redirects to `/company/login` without leaking `"Admin@2026!"` in rendered HTML.
2. **Mandatory Privileged MFA Onboarding Wizard in Browser DOM:** Logged in as non-MFA `Administrator` (`pw_admin`), observed `#mfaEnrollPanel` unlock, requested QR setup via `#loginMfaStartForm`, verified local SVG rendering in `#loginMfaQrWrap svg` (parsed safely via `DOMParser`), computed real PyOTP 6-digit code, confirmed via `#loginMfaConfirmForm`, and landed on `/company/dashboard`.
3. **Authenticated Order Management:** Opened `#addOrderModal`, created `"Playwright Subject"`, and verified DOM insertion cleanly via safe element creation in `#ordersTable tbody`.
4. **Step-Up Re-Auth Gate on Sensitive Export:** Clicked `#exportBtn` prior to step-up re-auth, verified expected HTTP `403` `reauth_required` opens `#reauthModal`, and dismissed `#closeReauthModal` cleanly.
5. **Security Governance Tab UI Transparency:** Navigated to `[data-tab="security-admin"]`, waited for `#secConfigSummary` population (`"Audit Log Integrity"`), and verified fabricated marketing badges (e.g. `"ISO 27001 Certified"`) do not exist in rendered DOM.
6. **Silent Attacker Console Workflow:** Navigated to `/attacker/login`, clicked `.atk-quick-chip[data-user='root']`, submitted login to `/attacker/console`, ran `help` inside `#termInput` cleanly.
7. **Zero Unhandled Errors & Strict CSP Enforcement:** Verified **0** `pageerror` exceptions, **0** browser `securitypolicyviolation` CSP events, and **0** unexpected HTTP `>=400` or JS console errors (allowing strictly `/favicon.ico` `404` and intentional un-reauthed `/api/export` `403`).

---

## 2. Controlled HTTP Header & OWASP ZAP Baseline Probe (`46852813272`)

- **Isolated Local Probe (`127.0.0.1:18080`, `TRAPWIRE_LAB_MODE=0`):** Verified `/healthz` (`200`), `/lab` (`404`), `/api/orders` (`401`), `Content-Security-Policy`, and `X-Frame-Options: DENY`.
- **OWASP ZAP Baseline (`ghcr.io/zaproxy/zaproxy:stable`):** Executed `zap-baseline.py -t http://127.0.0.1:18080 -I -r zap-baseline.html -J zap-baseline.json`, passing the `ZAP_RC in {0,2}` gate with **zero HIGH/FAIL alerts** and uploading `dast-zap-reports`. *(Never run against live `https://trapwire-e573.onrender.com/`.)*
