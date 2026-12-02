# TRAPWIRE — Deployment & Release Blockers Register

All **code-level** and **cloud-CI verification** blockers (`BLK-01`, `BLK-03`, `BLK-04`) from Phase 2 have been **resolved and verified green** in GitHub Actions Run [`46852813272`](https://github.com/AkashLadde/Trapwire-/actions/runs/46852813272). Only **human-controlled infrastructure, credential, and deployment checkpoints** remain prior to public release.

---

| Item ID | Category | Previous Status | Current Status | Remaining Owner / Checkpoint Action |
|---|---|---|---|---|
| **BLK-01** | Live MySQL 8.0 Integration Suite | Blocked locally (`is_admin=False`) | **RESOLVED IN CI** (`46852813272`, `mysql:8.0`) | Verify managed cloud MySQL with `MYSQL_SSL_CA` + `MYSQL_SSL_VERIFY_IDENTITY=true` in staging (**Checkpoint A / D**). |
| **BLK-02** | Render Production Secrets & Managed DB | Open operational blocker | **OPEN (CHECKPOINT A / B)** | Provision Managed MySQL 8.0 + TLS CA bundle and populate all `sync: false` variables in `render.yaml` (`TRAPWIRE_SECRET`, `TRAPWIRE_HASH_SALT`, `TRAPWIRE_MFA_KEY`, `TRAPWIRE_AUDIT_HMAC_KEY`, `TRAPWIRE_ALLOWED_HOSTS`, `TRAPWIRE_CORS_ORIGINS`, `TRAPWIRE_TRUSTED_PROXIES`, `MYSQL_*`). |
| **BLK-03** | Container Build, Runtime & Trivy Scan | Blocked locally (`docker=MISSING`) | **RESOLVED IN CI** (`46852813272`, Trivy 0 CRITICAL/HIGH) | Optional: run `docker compose up --build` locally/staging on a Linux host with Docker Engine for full Compose network verification. |
| **BLK-04** | Full-History Gitleaks Secret Detection | Blocked locally (`gitleaks=MISSING`) | **RESOLVED IN CI** (`46852813272`, `.gitleaks.toml`) | Rotate any credentials ever exposed in pre-Phase-3 prototype history (`91d52c271b`–`5022818`); decide whether to rewrite git history (**Checkpoint C**) before making repository public. |
| **BLK-05** | Physical ESP32 / Raspberry Pi Hardware Nodes | Unit/HTTP verified only (`TRAPWIRE_HW=off`) | **OPEN HARDWARE FIELD CHECK** | Register edge devices via `/api/hardware/devices`, configure `TRAPWIRE_HW_DEVICE_ID` / `TRAPWIRE_HW_DEVICE_TOKEN` (and optional `TRAPWIRE_RELAY_TOTP_SECRET`), and test live LED/buzzer/OLED over physical UART/HTTPS. |
| **BLK-06** | Staging & Production Merge / Deploy Approval | Withheld by non-deploy guardrail | **OPEN (CHECKPOINT D / E)** | Explicit owner approval required to deploy staging, execute `POST_DEPLOYMENT_VERIFICATION.md`, merge `security/production-hardening` into `main`, and cut over `https://trapwire-e573.onrender.com/`. |
