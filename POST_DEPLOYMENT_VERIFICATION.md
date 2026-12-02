# TRAPWIRE — Post-Deployment Production Verification Checklist

Execute strictly read-only/authenticated operator checks immediately after Render production cutover (**never** run destructive load/fuzzing scripts or `test_mysql_integration.py` against live production data).

---

## 1. Public Boundary & Fail-Closed Header Checks

| Check | Expected Observation |
|---|---|
| `GET https://trapwire-e573.onrender.com/healthz` | HTTP `200`: `{"status":"ok","db_ok":true,"db_engine":"mysql","env":"production","lab_enabled":false}` |
| `GET https://trapwire-e573.onrender.com/lab`, `/attacker/login`, `/docs`, `/openapi.json` | HTTP **`404`** (honeypot/lab & Swagger disabled in prod) |
| `GET https://trapwire-e573.onrender.com/api/orders`, `/api/security/overview` | HTTP **`401`** (unauthenticated fail-closed) |
| `GET https://trapwire-e573.onrender.com/company/dashboard` | HTTP `302` redirect to `/company/login` |
| Response Headers on `/company/login` | Presence of `Strict-Transport-Security`, `Content-Security-Policy` (`nonce-...`, `frame-ancestors 'none'`, `object-src 'none'`), `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Cross-Origin-Opener-Policy: same-origin`, `Cache-Control: no-store` |
| Login HTML source (`/company/login`) | Zero default passwords (`Admin@2026!`), zero external CDN links, valid `meta[name="csrf-token"]` |

---

## 2. Authenticated Operator & Governance Smoke Checks

1. Authenticate provisioned MFA `Administrator` via `/company/login` + PyOTP code -> confirm `Secure; HttpOnly; SameSite=Lax` cookie flag in DevTools.
2. Open **Security Admin (`#tab-security-admin`)**:
   - Confirm `"MySQL TLS"` / `"Audit Log Integrity"` show active/verified status (`ok: true`, `"mode": "HMAC-SHA256"`).
   - Confirm active browser session shows in session list and `24h` counters increment on failed-login/rate-limit checks.
3. Confirm live WebSocket (`/ws/alerts`) connects cleanly over `wss://` without CSP errors.
4. Click `#exportBtn` (Export Orders) without step-up re-auth -> confirm `#reauthModal` prompts (`403 reauth_required`); enter password + TOTP -> verify hashed SHA-256 export downloads with zero plaintext PII and valid registered `X-Canary-Tracking-Url`.
5. Register/revoke a test canary token, then test invalid host header rejection (`400` or upstream proxy rejection).
