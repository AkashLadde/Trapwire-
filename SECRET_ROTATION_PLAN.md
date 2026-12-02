# TRAPWIRE — Secret Rotation & Key Management Plan

**Purpose:** Mitigate legacy credential/secret exposure in historical commits (`91d52c271b` through `5022818`) and standardize zero-downtime secret rotation across Render, MySQL, MFA encryption, and edge hardware devices.

---

## 1. Secrets Inventory & Legacy Exposure Assessment

Historical git commits prior to Phase 3 (`91d52c271b` through `36af008`) contained plaintext defaults/placeholders (`Admin@2026!`, `rootpass`, `strongpass`, `TRAPWIRE-DECOY...`), documented explicitly via exact commit SHAs in `.gitleaks.toml`. Full-history CI secret detection (`Gitleaks v3.0.0`, [Run `46852813272`](https://github.com/AkashLadde/Trapwire-/actions/runs/46852813272)) confirmed **0** leaked secrets in Phase 3–8 commits.

**Mandatory Rule:** Treat any credential, salt, signing secret, HMAC key, or API token reused from pre-hardening `.env` or prototype commits as compromised and rotate before cutover. Also rotate `TRAPWIRE_AUDIT_HMAC_KEY` alongside `MYSQL_PASSWORD` when promoting to staging/production (**Checkpoint A / B / C**).

---

## 2. Step-by-Step Secret Rotation Procedures

### A. MFA Encryption Key Rotation (`TRAPWIRE_MFA_KEY`) — Zero-Downtime
Implemented directly in `app/security.py` (`TRAPWIRE_MFA_KEY_PREVIOUS`), `app/database.py` (`db_rotate_all_mfa_ciphers`), and `app/provision_admin.py` (`--rotate-mfa-key`):
1. Copy the active `TRAPWIRE_MFA_KEY` value into `TRAPWIRE_MFA_KEY_PREVIOUS`.
2. Generate a new random key (`python -c "import secrets; print(secrets.token_urlsafe(48))"`) and set `TRAPWIRE_MFA_KEY`.
3. Restart app / deploy config (existing TOTP logins decrypt seamlessly using `TRAPWIRE_MFA_KEY_PREVIOUS` fallback).
4. Execute CLI batch re-encryption against production DB:
   ```bash
   python -m app.provision_admin --rotate-mfa-key
   ```
5. Remove `TRAPWIRE_MFA_KEY_PREVIOUS` from Render environment variables once confirmed (`rotated` count checked, `failed == 0`).

### B. Session Signing Secret (`TRAPWIRE_SECRET`)
- Generate: `python -c "import secrets; print(secrets.token_urlsafe(48))"`
- Rotating `TRAPWIRE_SECRET` immediately invalidates existing browser `SessionMiddleware` cookies and re-requires login/MFA cleanly. Note: If `TRAPWIRE_MFA_KEY` is unset, MFA encryption derives from `TRAPWIRE_SECRET`; **always configure dedicated `TRAPWIRE_MFA_KEY` independently** before rotating `TRAPWIRE_SECRET`.

### C. PII Export Hash Salt (`TRAPWIRE_HASH_SALT`)
- Generate: `python -c "import secrets; print(secrets.token_hex(32))"`
- Coordinate rotation during scheduled governance windows if cross-export pseudonym linkage across historical JSON/CSV files is required.

### D. Hardware Device Credentials (`/api/hardware/devices`) & Legacy Token
- Rotate individual Pi/ESP32 device credentials via dashboard or API (`POST /api/hardware/devices/{device_id}/rotate` — requires `hardware:manage`, CSRF, and step-up re-auth).
- Update `TRAPWIRE_HW_DEVICE_TOKEN` on the edge node. Revoked tokens are rejected immediately with `401`.
- Deprecate static `TRAPWIRE_HW_INGEST_TOKEN` once all physical nodes use per-device nonce-authenticated headers.

### E. MySQL & Operator Account Passwords
- Rotate `MYSQL_PASSWORD` in managed MySQL first (dual-user window or scheduled maintenance cutover) and update Render `MYSQL_PASSWORD`.
- Provision or rotate operator passwords offline via:
  ```bash
  python -m app.provision_admin --username <user> --email <email> --role Administrator --enable-mfa
  ```
- Emergency break-glass unlock for locked administrators:
  ```bash
  python -m app.provision_admin --unlock <username-or-email>
  ```
