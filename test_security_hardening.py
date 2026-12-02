"""
TRAPWIRE — Comprehensive Security Hardening & Regression Pytest Suite
=====================================================================
Runs isolated against a temporary SQLite database and temporary storage paths
without touching production deployments or real customer data.
"""

from __future__ import annotations

import os
import re
import time
from pathlib import Path

import pyotp
import pytest
from starlette.testclient import TestClient

from app import auth, data, database, dpb, hardware, lab, main, provision_admin, reports, security, state


@pytest.fixture(autouse=True)
def isolated_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("TRAPWIRE_ENV", "test")
    monkeypatch.setenv("TRAPWIRE_LAB_MODE", "1")
    monkeypatch.setenv("TRAPWIRE_HW", "off")
    monkeypatch.setenv("TRAPWIRE_SECRET", "TestSecretKey-0123456789ABCDEF-IsolatedTest!")
    monkeypatch.setenv("TRAPWIRE_HASH_SALT", "TestHashSalt-0123456789ABCDEF-Isolated!")
    monkeypatch.setenv("TRAPWIRE_CORS_ORIGINS", "http://127.0.0.1:8080,http://testserver")
    monkeypatch.setenv("TRAPWIRE_ENABLE_GEO_LOOKUP", "0")

    test_db = tmp_path / "test_trapwire.db"
    lab_db = tmp_path / "test_lab.db"
    dpb_dir = tmp_path / "dpb_storage"
    rep_dir = tmp_path / "submitted_reports"

    monkeypatch.setattr(database, "DB_PATH", str(test_db))
    monkeypatch.setattr(database, "DB_ENGINE", "sqlite")
    monkeypatch.setattr(database, "get_mysql_connection", lambda: None)
    monkeypatch.setattr(lab, "LAB_DB_PATH", lab_db)
    monkeypatch.setattr(dpb, "DPB_STORAGE", dpb_dir)
    monkeypatch.setattr(reports, "SUBMITTED_REPORTS_DIR", rep_dir)

    state.reset_all()
    dpb.reset()
    hardware.reset()
    lab.reset_detection_state()
    auth.reset_rate_limiter()
    auth._TEST_MAIL_OUTBOX.clear()
    database.init_db()
    lab.init_lab_db()
    yield


def _extract_csrf(html_text: str) -> str:
    m = re.search(r'<meta\s+name="csrf-token"\s+content="([^"]*)"', html_text)
    assert m, "Missing csrf-token meta tag"
    return m.group(1)


def _login_user(
    client: TestClient,
    username: str,
    password: str,
    totp_secret: str | None = None,
) -> str:
    login_page = client.get("/company/login")
    assert login_page.status_code == 200
    csrf = _extract_csrf(login_page.text)
    r = client.post(
        "/api/login",
        json={"username": username, "password": password},
        headers={"X-CSRF-Token": csrf},
    )
    assert r.status_code == 200, r.text
    body = r.json()
    csrf = body.get("csrf_token") or csrf
    if body.get("mfa_required"):
        assert totp_secret, "MFA required but no TOTP secret provided"
        code = pyotp.TOTP(totp_secret).now()
        r2 = client.post(
            "/api/login/mfa",
            json={"code": code},
            headers={"X-CSRF-Token": csrf},
        )
        assert r2.status_code == 200, r2.text
        csrf = r2.json()["csrf_token"]
    return csrf


def _reauth_user(client: TestClient, csrf: str, password: str, totp_secret: str | None = None):
    payload = {"password": password}
    if totp_secret:
        payload["mfa_code"] = pyotp.TOTP(totp_secret).now()
    r = client.post("/api/auth/reauth", json=payload, headers={"X-CSRF-Token": csrf})
    assert r.status_code == 200, r.text


# ---------------------------------------------------------------------------
# 1. Fail-Closed Secrets & Zero Hardcoded Defaults
# ---------------------------------------------------------------------------

def test_fail_closed_production_secrets(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("TRAPWIRE_ENV", "production")
    monkeypatch.setenv("TRAPWIRE_SECRET", "change-me")
    monkeypatch.setenv("TRAPWIRE_HASH_SALT", "short")
    with pytest.raises(RuntimeError):
        security.validate_runtime_security(strict=True)

    monkeypatch.setenv("TRAPWIRE_CORS_ORIGINS", "*")
    monkeypatch.setenv("TRAPWIRE_SECRET", "X" * 40)
    monkeypatch.setenv("TRAPWIRE_HASH_SALT", "Y" * 32)
    with pytest.raises(RuntimeError):
        security.validate_runtime_security(strict=True)

    # Even with strong secrets and CORS, missing or weak production MySQL creds MUST fail closed
    monkeypatch.setenv("TRAPWIRE_CORS_ORIGINS", "https://trapwire.example.com")
    monkeypatch.delenv("MYSQL_PASSWORD", raising=False)
    with pytest.raises(RuntimeError):
        security.validate_runtime_security(strict=True)

    monkeypatch.setenv("MYSQL_HOST", "db.internal")
    monkeypatch.setenv("MYSQL_USER", "trapwire_svc")
    monkeypatch.setenv("MYSQL_DATABASE", "trapwire_prod")
    monkeypatch.setenv("MYSQL_PASSWORD", "Strong!ProdDbPass#2026")
    cfg = security.validate_runtime_security(strict=True)
    assert cfg["sqlite_fallback_allowed"] is False
    assert cfg["mysql_configured"] is True


def test_no_exposed_default_creds_on_login_page():
    client = TestClient(main.app)
    r = client.get("/company/login")
    assert r.status_code == 200
    assert "Admin@2026!" not in r.text
    assert "Quick Admin Access" not in r.text
    assert "autofillAdmin" not in r.text
    assert "ISO/IEC 27001" not in r.text
    assert "SOC 2 TYPE II" not in r.text


# ---------------------------------------------------------------------------
# 2. Password Policy, Provisioning, Brute-Force Lockout & Password Reset
# ---------------------------------------------------------------------------

def test_password_policy_and_bcrypt_provisioning():
    with pytest.raises(ValueError):
        provision_admin.provision_user("socadmin", "soc@example.test", "weakpass")
    with pytest.raises(ValueError):
        provision_admin.provision_user("socadmin", "soc@example.test", "Socadmin#2026!")

    res = provision_admin.provision_user(
        "socadmin", "soc@example.test", "V@lidStr0ngPass#91", role="Administrator"
    )
    user = database.db_get_auth_user("socadmin")
    assert user is not None
    assert user["password_hash"].startswith("$2")
    assert user["role"] == "Administrator"
    assert res["user"]["email"] == "soc@example.test"


def test_account_lockout_after_failed_attempts_and_admin_unlock(monkeypatch: pytest.MonkeyPatch):
    provision_admin.provision_user("target_op", "op@example.test", "Str0ngPass!Key77", role="SOC Analyst")
    adm = provision_admin.provision_user("sec_admin", "secadmin@example.test", "Adm1n!Str0ng#88", role="Administrator", enable_mfa=True)
    client = TestClient(main.app)

    csrf = _extract_csrf(client.get("/company/login").text)
    # 5 failed logins -> account locked (uniform 401 on 6th even with right password -> prevents user enumeration)
    for _ in range(5):
        rf = client.post("/api/login", json={"username": "target_op", "password": "WrongPassword!99"}, headers={"X-CSRF-Token": csrf})
        assert rf.status_code == 401

    r_locked = client.post("/api/login", json={"username": "target_op", "password": "Str0ngPass!Key77"}, headers={"X-CSRF-Token": csrf})
    assert r_locked.status_code == 401

    # Admin unlocks account cleanly
    admin_client = TestClient(main.app)
    admin_csrf = _login_user(admin_client, "sec_admin", "Adm1n!Str0ng#88", totp_secret=adm["mfa_secret"])
    r_unlock = admin_client.post(
        "/api/users/op@example.test/lock",
        json={"locked": False},
        headers={"X-CSRF-Token": admin_csrf},
    )
    assert r_unlock.status_code == 200

    r_ok = client.post("/api/login", json={"username": "target_op", "password": "Str0ngPass!Key77"}, headers={"X-CSRF-Token": csrf})
    assert r_ok.status_code == 200


def test_single_use_password_reset_revokes_existing_sessions():
    provision_admin.provision_user("rst_user", "rst@example.test", "Init!Pass#1234", role="Manager")
    client_sess1 = TestClient(main.app)
    _login_user(client_sess1, "rst_user", "Init!Pass#1234")
    assert client_sess1.get("/api/orders").status_code == 200

    anon = TestClient(main.app)
    r_req = anon.post("/api/auth/password-reset/request", json={"email": "rst@example.test"})
    assert r_req.status_code == 200
    assert "token" not in r_req.text.lower() or "issued" in r_req.text.lower()
    assert len(auth._TEST_MAIL_OUTBOX) == 1
    raw_tok = auth._TEST_MAIL_OUTBOX[0]["token"]

    r_conf = anon.post(
        "/api/auth/password-reset/confirm",
        json={"token": raw_tok, "new_password": "R0tated!Pass#5678"},
    )
    assert r_conf.status_code == 200 and r_conf.json()["revoked_sessions"] >= 1

    # Single-use replay MUST fail
    r_replay = anon.post(
        "/api/auth/password-reset/confirm",
        json={"token": raw_tok, "new_password": "Another!Pass#9999"},
    )
    assert r_replay.status_code == 400

    # Prior session MUST be revoked
    assert client_sess1.get("/api/orders").status_code == 401


# ---------------------------------------------------------------------------
# 3. PyOTP MFA Enforcement & Single-Use Recovery Codes
# ---------------------------------------------------------------------------

def test_mfa_cannot_be_bypassed_and_recovery_code_is_single_use():
    prov = provision_admin.provision_user(
        "mfa_admin", "mfa@example.test", "K9#Quartz!Shield42", role="Administrator", enable_mfa=True
    )
    totp_secret = prov["mfa_secret"]
    rec_codes = prov["recovery_codes"]
    assert len(rec_codes) == 8

    client = TestClient(main.app)
    csrf = _extract_csrf(client.get("/company/login").text)
    r1 = client.post("/api/login", json={"username": "mfa_admin", "password": "K9#Quartz!Shield42"}, headers={"X-CSRF-Token": csrf})
    assert r1.status_code == 200
    d1 = r1.json()
    assert d1["mfa_required"] is True
    csrf2 = d1["csrf_token"]

    # Partial session MUST NOT access dashboard or APIs
    assert client.get("/api/orders").status_code == 403
    assert client.get("/company/dashboard", follow_redirects=False).status_code == 302

    # Wrong OTP fails
    r_bad = client.post("/api/login/mfa", json={"code": "000000"}, headers={"X-CSRF-Token": csrf2})
    assert r_bad.status_code == 401

    # Single-use recovery code works once, then fails if reused
    r_rec = client.post("/api/login/mfa", json={"code": rec_codes[0]}, headers={"X-CSRF-Token": csrf2})
    assert r_rec.status_code == 200 and r_rec.json()["used_recovery_code"] is True
    assert client.get("/api/orders").status_code == 200

    client2 = TestClient(main.app)
    csrf_c2 = _extract_csrf(client2.get("/company/login").text)
    r_c2 = client2.post("/api/login", json={"username": "mfa_admin", "password": "K9#Quartz!Shield42"}, headers={"X-CSRF-Token": csrf_c2})
    csrf_c2_mfa = r_c2.json()["csrf_token"]
    assert client2.post("/api/login/mfa", json={"code": rec_codes[0]}, headers={"X-CSRF-Token": csrf_c2_mfa}).status_code == 401

    # Valid TOTP succeeds
    r_totp = client2.post("/api/login/mfa", json={"code": pyotp.TOTP(totp_secret).now()}, headers={"X-CSRF-Token": csrf_c2_mfa})
    assert r_totp.status_code == 200


# ---------------------------------------------------------------------------
# 4. Deny-by-Default Auth, RBAC, CSRF, Session Fixation & Revocation
# ---------------------------------------------------------------------------

def test_unauthenticated_endpoints_fail_closed():
    client = TestClient(main.app)
    for path in (
        "/api/alerts",
        "/api/alerts/recent",
        "/api/orders",
        "/api/export",
        "/api/users",
        "/api/projects",
        "/api/submitted-reports",
        "/api/hardware/status",
        "/api/security/overview",
        "/api/privacy/requests",
        "/api/canary-tokens",
    ):
        assert client.get(path).status_code == 401, f"Unauthenticated GET allowed on {path}"

    assert client.get("/company/dashboard", follow_redirects=False).status_code == 302
    assert client.get("/dpb", follow_redirects=False).status_code == 302
    assert client.post("/api/hardware/silence").status_code == 401
    assert client.post("/api/hardware/mute").status_code == 401
    assert client.post("/api/reset-demo").status_code == 401
    assert client.get("/api/reset-demo").status_code == 405


def test_rbac_enforcement_and_csrf_and_session_rotation():
    provision_admin.provision_user("viewer1", "viewer@example.test", "Granite!Vault#123", role="Viewer")
    adm = provision_admin.provision_user("admin1", "admin@example.test", "Cobalt!Vault#1234", role="Administrator", enable_mfa=True)

    v_client = TestClient(main.app)
    v_csrf = _login_user(v_client, "viewer1", "Granite!Vault#123")
    assert v_client.get("/api/orders").status_code == 200
    assert v_client.post("/api/orders", json={"customer_name": "X"}, headers={"X-CSRF-Token": v_csrf}).status_code == 403
    assert v_client.get("/api/export").status_code == 403
    assert v_client.get("/api/security/overview").status_code == 403
    assert v_client.post("/api/hardware/silence", headers={"X-CSRF-Token": v_csrf}).status_code == 403

    a_client = TestClient(main.app)
    pre_cookie = a_client.get("/company/login").cookies.get("session")
    a_csrf = _login_user(a_client, "admin1", "Cobalt!Vault#1234", totp_secret=adm["mfa_secret"])
    post_cookie = a_client.cookies.get("session")
    assert pre_cookie != post_cookie

    # Missing or bad CSRF rejected even for Administrator
    assert a_client.post("/api/orders", json={"customer_name": "Cust A"}).status_code == 403
    assert a_client.post("/api/orders", json={"customer_name": "Cust A"}, headers={"X-CSRF-Token": "wrong"}).status_code == 403

    # Valid CSRF succeeds
    r_ord = a_client.post("/api/orders", json={"customer_name": "Cust A", "order_value": 1000}, headers={"X-CSRF-Token": a_csrf})
    assert r_ord.status_code == 200

    # Disallowed Origin blocked on mutation
    assert a_client.post(
        "/api/orders",
        json={"customer_name": "Cust B"},
        headers={"X-CSRF-Token": a_csrf, "Origin": "https://evil.attacker.invalid"},
    ).status_code == 403

    # Logout revokes session so cookie cannot be reused
    assert a_client.post("/api/logout", headers={"X-CSRF-Token": a_csrf}).status_code == 200
    assert a_client.get("/api/orders").status_code == 401


# ---------------------------------------------------------------------------
# 5. Security Headers, CSP Nonce, CORS, WebSocket Auth, ReportLab & Canary XSS
# ---------------------------------------------------------------------------

def test_security_headers_csp_and_strict_cors():
    client = TestClient(main.app)
    r = client.get("/company/login")
    assert r.headers.get("x-content-type-options") == "nosniff"
    assert r.headers.get("x-frame-options") == "DENY"
    csp = r.headers.get("content-security-policy", "")
    assert "script-src 'self' 'nonce-" in csp
    assert "frame-ancestors 'none'" in csp

    # CORS must NOT echo untrusted origin
    r_cors = client.options(
        "/api/login",
        headers={
            "Origin": "https://evil.attacker.invalid",
            "Access-Control-Request-Method": "POST",
        },
    )
    assert r_cors.headers.get("access-control-allow-origin") != "https://evil.attacker.invalid"


def test_websocket_rejects_unauthenticated_and_allows_authenticated():
    adm = provision_admin.provision_user("wsadmin", "ws@example.test", "Falcon!Socket#99", role="Administrator", enable_mfa=True)
    client = TestClient(main.app)
    with pytest.raises(Exception):
        with client.websocket_connect("/ws/alerts"):
            pass

    _login_user(client, "wsadmin", "Falcon!Socket#99", totp_secret=adm["mfa_secret"])
    with client.websocket_connect("/ws/alerts") as ws:
        assert ws is not None


def test_reportlab_xml_injection_escaping_and_csv_formula_guard():
    malicious = '<para fontSize="99"><script>alert(1)</script> & bad</para>'
    pdf_bytes = reports.build_breach_report_pdf(
        {"incident_id": "INC-SEC1", "detected_at": time.time(), "reason": malicious, "download_ip": "<b>1.2.3.4</b>"},
        [{"id": "1", "message": malicious, "level": "critical", "timestamp": time.time()}],
        [],
        stage="final",
    )
    assert pdf_bytes.startswith(b"%PDF-")
    assert security.sanitize_csv_cell("=cmd|' /C calc'!A0") == "'=cmd|' /C calc'!A0"


def test_canary_token_validation_revocation_and_no_script_reflection():
    provision_admin.provision_user("soc1", "soc1@example.test", "Amber!Beacon#1234", role="SOC Analyst")
    client = TestClient(main.app)
    csrf = _login_user(client, "soc1", "Amber!Beacon#1234")
    _reauth_user(client, csrf, "Amber!Beacon#1234")

    r_create = client.post("/api/canary-tokens", json={"purpose": "unit_test", "ttl_hours": 1}, headers={"X-CSRF-Token": csrf})
    assert r_create.status_code == 200
    tok = r_create.json()["token_record"]["token"]

    # Script payload token rejected with 400
    assert client.get("/canary/%3Cscript%3Ealert(1)%3C%2Fscript%3E").status_code in (400, 404)
    # Unknown token fails 404
    assert client.get("/canary/validformatunknown12345").status_code == 404

    # Active token succeeds without interpolating directly into JS literal
    r_hit = client.get(f"/canary/{tok}")
    assert r_hit.status_code == 200
    assert f'data-canary-token="{tok}"' in r_hit.text
    assert client.post(f"/api/canary-details/{tok}", json={"screen": "1920x1080", "platform": "Linux"}).status_code == 200

    # Revoke token -> future access fails 404
    r_rev = client.delete(f"/api/canary-tokens/{tok}", headers={"X-CSRF-Token": csrf})
    assert r_rev.status_code == 200
    assert client.get(f"/canary/{tok}").status_code == 404


# ---------------------------------------------------------------------------
# 6. SSRF Guard, Lab Isolation, DPDP Erasure & Retention Enforcement
# ---------------------------------------------------------------------------

def test_ssrf_guard_blocks_internal_and_metadata_targets():
    assert security.is_public_routable_ip("169.254.169.254") is False
    assert security.is_public_routable_ip("127.0.0.1") is False
    assert security.is_public_routable_ip("10.0.0.5") is False
    assert security.validate_outbound_url("http://169.254.169.254/latest/meta-data")[0] is False
    assert security.validate_outbound_url("file:///etc/passwd")[0] is False
    assert security.validate_outbound_url("http://localhost:8080/api/orders")[0] is False


def test_lab_disabled_in_production_by_default(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("TRAPWIRE_ENV", "production")
    monkeypatch.delenv("TRAPWIRE_LAB_MODE", raising=False)
    monkeypatch.setenv("TRAPWIRE_SECRET", "ProdSecretKey-0123456789ABCDEF-Secure!")
    monkeypatch.setenv("TRAPWIRE_HASH_SALT", "ProdHashSalt-0123456789ABCDEF!")
    client = TestClient(main.app)
    assert client.get("/lab/shop/product?id=1").status_code == 404
    assert client.get("/attacker/login").status_code == 404


def test_dpdp_erasure_and_certin_retention_minimum():
    adm = provision_admin.provision_user("dpo_admin", "dpo@example.test", "Emerald!Ledger#55", role="Administrator", enable_mfa=True)
    client = TestClient(main.app)
    csrf = _login_user(client, "dpo_admin", "Emerald!Ledger#55", totp_secret=adm["mfa_secret"])
    _reauth_user(client, csrf, "Emerald!Ledger#55", totp_secret=adm["mfa_secret"])

    r_ord = client.post(
        "/api/orders",
        json={"order_id": "ORD-ERAS-1", "customer_name": "Jane Doe", "email": "jane@example.test", "aadhaar": "123456789012"},
        headers={"X-CSRF-Token": csrf},
    )
    assert r_ord.status_code == 200

    r_pr = client.post(
        "/api/privacy/requests",
        json={"request_type": "erasure", "subject_order_id": "ORD-ERAS-1", "details": "DPDP Sec 12 erasure"},
        headers={"X-CSRF-Token": csrf},
    )
    assert r_pr.status_code == 200
    req_id = r_pr.json()["request"]["request_id"]

    r_res = client.post(
        f"/api/privacy/requests/{req_id}/resolve",
        json={"status": "APPROVED", "execute_erasure": True},
        headers={"X-CSRF-Token": csrf},
    )
    assert r_res.status_code == 200 and r_res.json()["erased_orders"] == 1

    orders = database.db_get_orders()
    assert orders[0]["customer_name"] == "ERASED-DPDP"
    assert orders[0]["aadhaar"] == ""

    # Retention <180 days must be rejected cleanly by Pydantic
    r_bad_ret = client.patch(
        "/api/security/settings",
        json={"retention_log_days": 30},
        headers={"X-CSRF-Token": csrf},
    )
    assert r_bad_ret.status_code == 422
    assert client.post("/api/security/retention/run", headers={"X-CSRF-Token": csrf}).status_code == 200


def test_session_idle_expiry_and_admin_revoke():
    provision_admin.provision_user("op_idle", "idle@example.test", "Quartz!Timer#901", role="SOC Analyst")
    adm = provision_admin.provision_user("adm_rev", "admrev@example.test", "Ruby!Revoke#902", role="Administrator", enable_mfa=True)

    op_client = TestClient(main.app)
    _login_user(op_client, "op_idle", "Quartz!Timer#901")
    assert op_client.get("/api/orders").status_code == 200

    # Admin revokes op_idle's active session via Security Management API
    adm_client = TestClient(main.app)
    adm_csrf = _login_user(adm_client, "adm_rev", "Ruby!Revoke#902", totp_secret=adm["mfa_secret"])
    _reauth_user(adm_client, adm_csrf, "Ruby!Revoke#902", totp_secret=adm["mfa_secret"])

    ov = adm_client.get("/api/security/overview").json()
    op_sess = [s for s in ov["sessions"] if s["username"] == "op_idle"]
    assert len(op_sess) == 1
    r_rev = adm_client.post(
        f"/api/security/sessions/{op_sess[0]['session_id_hash']}/revoke",
        headers={"X-CSRF-Token": adm_csrf},
    )
    assert r_rev.status_code == 200
    assert op_client.get("/api/orders").status_code == 401

    # Verify idle timeout enforcement
    op_client2 = TestClient(main.app)
    _login_user(op_client2, "op_idle", "Quartz!Timer#901")
    orig_idle = security.SESSION_IDLE_SECONDS
    try:
        security.SESSION_IDLE_SECONDS = -1
        assert op_client2.get("/api/orders").status_code == 401
    finally:
        security.SESSION_IDLE_SECONDS = orig_idle


def test_rate_limit_enforced_and_logged():
    client = TestClient(main.app)
    csrf = _extract_csrf(client.get("/company/login").text)
    statuses = []
    for _ in range(16):
        r = client.post(
            "/api/login",
            json={"username": "nonexistent_rate_probe", "password": "SomeRandom!Pass#1"},
            headers={"X-CSRF-Token": csrf},
        )
        statuses.append(r.status_code)
    assert 429 in statuses, f"Expected 429 rate limit, got {statuses}"
    events = database.db_get_rate_limit_events()
    assert len(events) >= 1


def test_dashboard_html_hardened_and_audit_logs_preserved_on_reset():
    adm = provision_admin.provision_user("dash_adm", "dash@example.test", "Sapphire!Panel#71", role="Administrator", enable_mfa=True)
    client = TestClient(main.app)
    csrf = _login_user(client, "dash_adm", "Sapphire!Panel#71", totp_secret=adm["mfa_secret"])
    _reauth_user(client, csrf, "Sapphire!Panel#71", totp_secret=adm["mfa_secret"])

    dash = client.get("/company/dashboard")
    assert dash.status_code == 200
    assert "cdn.jsdelivr.net" not in dash.text
    assert "maps.google" not in dash.text
    assert "www.google.com/maps" not in dash.text
    assert 'id="tab-security-admin"' in dash.text
    assert 'id="accountSecurityModal"' in dash.text
    assert "IN FULL COMPLIANCE" not in dash.text
    assert "ACT 2023 VERIFIED" not in dash.text

    aud_before = len(database.db_get_audit_logs(limit=200))
    assert aud_before >= 2
    r_rst = client.post("/api/reset-demo", headers={"X-CSRF-Token": csrf})
    assert r_rst.status_code == 200
    aud_after = len(database.db_get_audit_logs(limit=200))
    assert aud_after >= aud_before + 1


def test_dpb_authorization_requires_reauth():
    lead = provision_admin.provision_user("seclead", "lead@example.test", "Topaz!Auth#6123", role="Security Lead", enable_mfa=True)
    client = TestClient(main.app)
    csrf = _login_user(client, "seclead", "Topaz!Auth#6123", totp_secret=lead["mfa_secret"])

    # Trigger lab SQLi to generate pending draft report
    r_sqli = client.get("/lab/shop/product", params={"id": "-1 UNION SELECT id, username, password, role FROM lab_users-- "})
    assert r_sqli.status_code == 200
    reps = client.get("/api/submitted-reports").json()
    assert len(reps) >= 1
    ack = reps[0]["ack_number"]
    assert reps[0]["authorization_status"] == "PENDING_REVIEW"

    # Without step-up reauth -> 403
    r_no_reauth = client.post(f"/api/submitted-reports/{ack}/authorize", json={"filing_notes": "ok"}, headers={"X-CSRF-Token": csrf})
    assert r_no_reauth.status_code == 403

    # After reauth -> authorized
    _reauth_user(client, csrf, "Topaz!Auth#6123", totp_secret=lead["mfa_secret"])
    r_ok = client.post(f"/api/submitted-reports/{ack}/authorize", json={"filing_notes": "DPO reviewed"}, headers={"X-CSRF-Token": csrf})
    assert r_ok.status_code == 200
    reps2 = client.get("/api/submitted-reports").json()
    assert reps2[0]["authorization_status"] == "AUTHORIZED_SIMULATED"


def test_sql_identifier_validation_and_attacker_portal_hardening(monkeypatch: pytest.MonkeyPatch):
    with pytest.raises(ValueError):
        security.validate_sql_identifier("trapwire_db`; DROP TABLE users;--")
    assert security.validate_sql_identifier("trapwire_db") == "trapwire_db"

    from app import attacker_server
    ac = TestClient(attacker_server.app)
    r_atk = ac.get("/")
    assert r_atk.status_code == 200
    assert "Admin@2026!" not in r_atk.text

    monkeypatch.setenv("TRAPWIRE_ENV", "production")
    monkeypatch.delenv("TRAPWIRE_LAB_MODE", raising=False)
    monkeypatch.setenv("TRAPWIRE_SECRET", "ProdSecretKey-0123456789ABCDEF-Secure!")
    monkeypatch.setenv("TRAPWIRE_HASH_SALT", "ProdHashSalt-0123456789ABCDEF!")
    assert ac.get("/").status_code == 404
    assert ac.get("/console").status_code == 404


# ---------------------------------------------------------------------------
# 7. Phase 2 Hardening: DB Fail-Closed, Mandatory MFA, Replay, Hardware & Audit Chain
# ---------------------------------------------------------------------------

def test_production_forbids_sqlite_fallback_and_fails_closed(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    prod_db_file = tmp_path / "forbidden_prod.db"
    monkeypatch.setattr(database, "DB_PATH", str(prod_db_file))
    monkeypatch.setattr(database, "get_mysql_connection", lambda: None)
    monkeypatch.setenv("TRAPWIRE_ENV", "production")
    monkeypatch.setenv("TRAPWIRE_SECRET", "ProdSecretKey-0123456789ABCDEF-Secure!")
    monkeypatch.setenv("TRAPWIRE_HASH_SALT", "ProdHashSalt-0123456789ABCDEF!")

    assert database.is_sqlite_fallback_allowed() is False
    with pytest.raises(database.DatabaseUnavailableError):
        database.init_db()
    assert not prod_db_file.exists(), "Production must NEVER create a local SQLite fallback database"

    h = database.db_health_check()
    assert h["ok"] is False and h["sqlite_fallback_allowed"] is False


def test_mandatory_mfa_onboarding_for_privileged_accounts_and_disable_blocked():
    provision_admin.provision_user("no_mfa_adm", "nomfa@example.test", "Onyx!Mandatory#123", role="Administrator", enable_mfa=False)
    client = TestClient(main.app)
    csrf0 = _extract_csrf(client.get("/company/login").text)
    r1 = client.post("/api/login", json={"username": "no_mfa_adm", "password": "Onyx!Mandatory#123"}, headers={"X-CSRF-Token": csrf0})
    assert r1.status_code == 200
    d1 = r1.json()
    assert d1["mfa_required"] is True and d1["mfa_enrollment_required"] is True
    csrf1 = d1["csrf_token"]

    # Blocked from protected APIs until enrollment completed
    assert client.get("/api/orders").status_code == 403
    pre_sid = client.cookies.get("session")

    # Enroll + Confirm rotates session and unlocks console
    r_st = client.post("/api/auth/mfa/enroll", json={"current_password": "Onyx!Mandatory#123"}, headers={"X-CSRF-Token": csrf1})
    assert r_st.status_code == 200 and r_st.json()["secret"]
    totp_sec = r_st.json()["secret"]
    r_cf = client.post("/api/auth/mfa/confirm", json={"code": pyotp.TOTP(totp_sec).now()}, headers={"X-CSRF-Token": csrf1})
    assert r_cf.status_code == 200 and r_cf.json()["mfa_enabled"] is True
    assert client.cookies.get("session") != pre_sid
    csrf2 = r_cf.json()["csrf_token"]
    assert client.get("/api/orders").status_code == 200

    # Privileged Administrator cannot disable MFA while mandatory MFA policy is active
    _reauth_user(client, csrf2, "Onyx!Mandatory#123", totp_secret=totp_sec)
    r_dis = client.post(
        "/api/auth/mfa/disable",
        json={"current_password": "Onyx!Mandatory#123", "code": pyotp.TOTP(totp_sec).at(int(time.time()) + 30)},
        headers={"X-CSRF-Token": csrf2},
    )
    assert r_dis.status_code == 403


def test_totp_replay_blocked_and_concurrent_recovery_code_single_use():
    import concurrent.futures

    prov = provision_admin.provision_user("replay_adm", "replay@example.test", "Topaz!Guard#321", role="Administrator", enable_mfa=True)
    secret = prov["mfa_secret"]
    rec_codes = prov["recovery_codes"]
    otp = pyotp.TOTP(secret).now()

    c1 = TestClient(main.app)
    csrf1 = _extract_csrf(c1.get("/company/login").text)
    r1 = c1.post("/api/login", json={"username": "replay_adm", "password": "Topaz!Guard#321"}, headers={"X-CSRF-Token": csrf1})
    assert c1.post("/api/login/mfa", json={"code": otp}, headers={"X-CSRF-Token": r1.json()["csrf_token"]}).status_code == 200

    # Same TOTP code in the same 30s window MUST be blocked on second login
    c2 = TestClient(main.app)
    csrf2 = _extract_csrf(c2.get("/company/login").text)
    r2 = c2.post("/api/login", json={"username": "replay_adm", "password": "Topaz!Guard#321"}, headers={"X-CSRF-Token": csrf2})
    r_replay = c2.post("/api/login/mfa", json={"code": otp}, headers={"X-CSRF-Token": r2.json()["csrf_token"]})
    assert r_replay.status_code == 401

    # Concurrent recovery code race: only ONE of 4 workers succeeds
    user_row = database.db_get_auth_user("replay_adm")
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:
        res = list(ex.map(lambda _: database.db_consume_recovery_code(user_row["id"], rec_codes[1]), range(4)))
    assert sum(1 for x in res if x) == 1


def test_mfa_key_rotation_preserves_existing_enrollment(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("TRAPWIRE_MFA_KEY", "OldMfaKey-0123456789ABCDEF-Primary!")
    prov = provision_admin.provision_user("rot_adm", "rotmfa@example.test", "Beryl!Rotate#551", role="Administrator", enable_mfa=True)
    orig_secret = prov["mfa_secret"]

    # Rotate primary MFA key while retaining previous key during batch re-encryption
    monkeypatch.setenv("TRAPWIRE_MFA_KEY_PREVIOUS", "OldMfaKey-0123456789ABCDEF-Primary!")
    monkeypatch.setenv("TRAPWIRE_MFA_KEY", "NewMfaKey-0123456789ABCDEF-Rotated!")
    stats = provision_admin.rotate_mfa_encryption_keys()
    assert stats["rotated"] == 1 and stats["failed"] == 0

    # Drop previous key and confirm user MFA secret still decrypts under NEW primary key
    monkeypatch.delenv("TRAPWIRE_MFA_KEY_PREVIOUS", raising=False)
    u = database.db_get_auth_user("rot_adm")
    assert security.decrypt_secret(u["mfa_secret_enc"]) == orig_secret


def test_hardware_device_credentials_nonce_replay_and_revocation():
    adm = provision_admin.provision_user("hw_reg", "hwreg@example.test", "Amber!Device#888", role="Administrator", enable_mfa=True)
    client = TestClient(main.app)
    csrf = _login_user(client, "hw_reg", "Amber!Device#888", totp_secret=adm["mfa_secret"])
    _reauth_user(client, csrf, "Amber!Device#888", totp_secret=adm["mfa_secret"])

    r_dev = client.post(
        "/api/hardware/devices",
        json={"device_id": "PI-TEST-01", "device_name": "Raspberry Pi Edge Lab"},
        headers={"X-CSRF-Token": csrf},
    )
    assert r_dev.status_code == 200
    tok = r_dev.json()["device"]["device_token"]

    ts = str(int(time.time()))
    hdrs = {
        "X-Hardware-Device": "PI-TEST-01",
        "X-Hardware-Token": tok,
        "X-Hardware-Timestamp": ts,
        "X-Hardware-Nonce": "unique-nonce-abcdef123456",
    }
    anon = TestClient(main.app)
    assert anon.post("/api/hardware/telemetry", json={"node_id": "PI-TEST-01", "service": "SSH", "port": 2222}, headers=hdrs).status_code == 200
    # Replaying identical nonce MUST return 401
    assert anon.post("/api/hardware/telemetry", json={"node_id": "PI-TEST-01", "service": "SSH", "port": 2222}, headers=hdrs).status_code == 401
    # Stale timestamp MUST return 401
    stale_hdrs = dict(hdrs, **{"X-Hardware-Timestamp": str(int(time.time()) - 300), "X-Hardware-Nonce": "fresh-nonce-abcdef123456"})
    assert anon.post("/api/hardware/telemetry", json={"node_id": "PI-TEST-01", "service": "SSH", "port": 2222}, headers=stale_hdrs).status_code == 401

    # Revoking device blocks future telemetry
    assert client.post("/api/hardware/devices/PI-TEST-01/revoke", headers={"X-CSRF-Token": csrf}).status_code == 200
    hdrs2 = dict(hdrs, **{"X-Hardware-Nonce": "another-nonce-abcdef123456"})
    assert anon.post("/api/hardware/telemetry", json={"node_id": "PI-TEST-01", "service": "SSH", "port": 2222}, headers=hdrs2).status_code == 401


def test_websocket_drops_when_session_revoked_mid_stream():
    adm = provision_admin.provision_user("ws_rev_adm", "wsrev@example.test", "Sapphire!Socket#12", role="Administrator", enable_mfa=True)
    provision_admin.provision_user("ws_soc", "wssoc@example.test", "Peridot!Alert#12", role="SOC Analyst")

    soc_client = TestClient(main.app)
    _login_user(soc_client, "ws_soc", "Peridot!Alert#12")
    adm_client = TestClient(main.app)
    adm_csrf = _login_user(adm_client, "ws_rev_adm", "Sapphire!Socket#12", totp_secret=adm["mfa_secret"])
    _reauth_user(adm_client, adm_csrf, "Sapphire!Socket#12", totp_secret=adm["mfa_secret"])

    ov = adm_client.get("/api/security/overview").json()
    soc_sess = [s for s in ov["sessions"] if s["username"] == "ws_soc"][0]["session_id_hash"]

    with soc_client.websocket_connect("/ws/alerts") as ws:
        # Revoke ws_soc session while socket is connected -> broadcast must close socket (4401)
        assert adm_client.post(f"/api/security/sessions/{soc_sess}/revoke", headers={"X-CSRF-Token": adm_csrf}).status_code == 200
        # Trigger a real alert via broadcast pipeline on an active login failure so server loop executes broadcast_alert
        bad_c = TestClient(main.app)
        b_csrf = _extract_csrf(bad_c.get("/company/login").text)
        bad_c.post("/api/login", json={"username": "ws_soc", "password": "WrongPassword!111"}, headers={"X-CSRF-Token": b_csrf})
        with pytest.raises(Exception):
            ws.receive_json()


def test_audit_log_hash_chain_and_tamper_detection():
    provision_admin.provision_user("chain_op", "chain@example.test", "Crystal!Ledger#777", role="Viewer")
    c = TestClient(main.app)
    _login_user(c, "chain_op", "Crystal!Ledger#777")
    res_ok = database.db_verify_audit_chain()
    assert res_ok["ok"] is True and res_ok["checked"] >= 2

    # Tamper directly with an audit record -> chain check detects mismatch
    with database._db_cursor(commit=True) as (_eng, cur):
        cur.execute("UPDATE audit_logs SET outcome = 'tampered' WHERE id = (SELECT MIN(id) FROM audit_logs)")
    res_bad = database.db_verify_audit_chain()
    assert res_bad["ok"] is False and len(res_bad["broken_ids"]) >= 1


def test_logical_backup_and_isolated_restore_verification():
    adm = provision_admin.provision_user("bkp_adm", "bkpadm@example.test", "Obsidian!Bkp#991", role="Administrator", enable_mfa=True)
    client = TestClient(main.app)
    csrf = _login_user(client, "bkp_adm", "Obsidian!Bkp#991", totp_secret=adm["mfa_secret"])
    assert client.post("/api/orders", json={"order_id": "ORD-BKP-1", "customer_name": "Backup Subject", "order_value": 1200}, headers={"X-CSRF-Token": csrf}).status_code == 200

    snap = database.db_export_logical_backup()
    assert snap["sha256"] and len(snap["tables"]["orders"]) == 1

    # Tampered checksum rejected
    bad_snap = dict(snap)
    bad_snap["sha256"] = "0" * 64
    with pytest.raises(ValueError):
        database.db_restore_logical_backup(bad_snap)

    # Clear orders & verify full restoration
    database.db_delete_order("ORD-BKP-1")
    assert len(database.db_get_orders()) == 0
    restored = database.db_restore_logical_backup(snap)
    assert restored["orders"] == 1
    assert database.db_get_orders()[0]["order_id"] == "ORD-BKP-1"


def test_ssrf_ipv6_mapped_and_obfuscated_ip_and_host_and_body_cap(monkeypatch: pytest.MonkeyPatch):
    assert security.is_public_routable_ip("::ffff:127.0.0.1") is False
    assert security.is_public_routable_ip("::ffff:169.254.169.254") is False
    assert security.validate_outbound_url("http://2130706433/latest")[0] is False
    assert security.validate_outbound_url("http://0x7f000001/latest")[0] is False
    assert security.validate_outbound_url("http://0177.0.0.1/latest")[0] is False

    # Host header validation rejects malformed host
    client = TestClient(main.app)
    r_host = client.get("/healthz", headers={"Host": "evil.attacker@internal"})
    assert r_host.status_code == 400

    # Streamed body cap without Content-Length rejects oversized payload (413)
    orig_max = security.MAX_BODY_BYTES
    monkeypatch.setattr(security, "MAX_BODY_BYTES", 64)
    r_big = client.post("/api/login", content=b'{"username":"a","password":"' + b"x" * 200 + b'"}', headers={"Content-Type": "application/json"})
    assert r_big.status_code == 413
    monkeypatch.setattr(security, "MAX_BODY_BYTES", orig_max)


def test_production_lifespan_serves_503_when_mysql_unreachable(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    prod_db_file = tmp_path / "forbidden_lifespan_prod.db"
    monkeypatch.setattr(database, "DB_PATH", str(prod_db_file))
    monkeypatch.setattr(database, "get_mysql_connection", lambda: None)
    monkeypatch.setenv("TRAPWIRE_ENV", "production")
    monkeypatch.setenv("TRAPWIRE_LAB_MODE", "0")
    monkeypatch.setenv("TRAPWIRE_HW", "off")
    monkeypatch.setenv("TRAPWIRE_SECRET", "ProdSecretKey-0123456789ABCDEF-Secure!")
    monkeypatch.setenv("TRAPWIRE_HASH_SALT", "ProdHashSalt-0123456789ABCDEF!")
    monkeypatch.setenv("TRAPWIRE_ALLOWED_HOSTS", "testserver")
    monkeypatch.setenv("TRAPWIRE_CORS_ORIGINS", "https://testserver")
    monkeypatch.setenv("MYSQL_HOST", "127.0.0.1")
    monkeypatch.setenv("MYSQL_USER", "trapwire")
    monkeypatch.setenv("MYSQL_PASSWORD", "Strong!ProdDbPass#2026")
    monkeypatch.setenv("MYSQL_DATABASE", "trapwire_db")

    with TestClient(main.app, base_url="https://testserver") as client:
        hz = client.get("/healthz")
        assert hz.status_code == 503
        hz_data = hz.json()
        assert hz_data["db_ok"] is False and hz_data["db_engine"] == "mysql"
        assert client.get("/lab").status_code == 404
    assert not prod_db_file.exists(), "Production lifespan degraded mode must NEVER create a SQLite fallback DB"
