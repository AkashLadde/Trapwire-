"""
TRAPWIRE — End-to-End Integration Test Suite (Isolated Hardened Build)
"""

import os
import re
import tempfile
from pathlib import Path

from starlette.testclient import TestClient

from app import auth, database, dpb, hardware, lab, main, provision_admin, reports, state

SHA256_RE = re.compile(r"^[0-9a-f]{64}$")

os.environ["TRAPWIRE_ENV"] = "test"
os.environ["TRAPWIRE_LAB_MODE"] = "1"
os.environ["TRAPWIRE_HW"] = "off"
os.environ["TRAPWIRE_SECRET"] = "E2ETestSecretKey-0123456789ABCDEF!"
os.environ["TRAPWIRE_HASH_SALT"] = "E2ETestHashSalt-0123456789ABCDEF!"

with tempfile.TemporaryDirectory() as tmp:
    tp = Path(tmp)
    database.DB_PATH = str(tp / "e2e.db")
    database.DB_ENGINE = "sqlite"
    database.get_mysql_connection = lambda: None
    lab.LAB_DB_PATH = tp / "e2e_lab.db"
    dpb.DPB_STORAGE = tp / "dpb"
    reports.SUBMITTED_REPORTS_DIR = tp / "reps"
    state.reset_all()
    dpb.reset()
    hardware.reset()
    lab.reset_detection_state()
    auth.reset_rate_limiter()
    database.init_db()
    lab.init_lab_db()

    prov = provision_admin.provision_user("e2e_admin", "e2eadm@example.test", "Quartz!E2EPass#91", role="Administrator", enable_mfa=True)
    import pyotp
    client = TestClient(main.app)
    anon = TestClient(main.app)

    print("=== 1. Testing Landing Page & Fail-Closed Auth ===")
    res_landing = anon.get("/")
    assert res_landing.status_code == 200
    assert "Admin Login" in res_landing.text
    assert anon.get("/api/alerts").status_code == 401
    assert anon.get("/api/export").status_code == 401
    print("PASS: Landing page renders cleanly and sensitive routes fail closed.")

    print("=== 2. Testing Lab Telemetry Events (Password Attempt Redacted) ===")
    res_atk_fail = anon.post("/api/attacker-session-event", json={
        "event": "terminal_login_attempt",
        "user": "unknown_hacker",
        "password_attempt": "SecretWrongPass999",
        "tool": "Kali Workstation HUD",
    })
    assert res_atk_fail.status_code == 200
    assert "SecretWrongPass999" not in str(state.ALERTS)

    res_atk_ok = anon.post("/api/attacker-session-event", json={
        "event": "terminal_login_success",
        "user": "root",
        "tool": "Kali Workstation",
    })
    assert res_atk_ok.status_code == 200
    print("PASS: Lab login events captured cleanly with password redaction.")

    print("=== 3. Testing Admin Auth + Order Creation + Hashed Export & Registered Canary ===")
    lp = client.get("/company/login")
    csrf = re.search(r'<meta\s+name="csrf-token"\s+content="([^"]*)"', lp.text).group(1)
    r_login = client.post("/api/login", json={"username": "e2e_admin", "password": "Quartz!E2EPass#91"}, headers={"X-CSRF-Token": csrf})
    assert r_login.status_code == 200 and r_login.json().get("mfa_required") is True
    r_mfa = client.post("/api/login/mfa", json={"code": pyotp.TOTP(prov["mfa_secret"]).now()}, headers={"X-CSRF-Token": r_login.json()["csrf_token"]})
    assert r_mfa.status_code == 200
    csrf = r_mfa.json()["csrf_token"]

    r_create = client.post("/api/orders", json={
        "order_id": "ORD-E2E-TEST-01",
        "customer_name": "E2E Verification Customer",
        "phone": "+91 90000 11111",
        "email": "e2e.verify@example.test",
        "aadhaar": "1111-2222-3333",
        "pan": "TESTP1234Z",
        "card_last4": "4321",
        "address": "100 Test Block, Bengaluru",
        "item": "Hardware Token",
        "order_value": 4999,
        "status": "Delivered",
    }, headers={"X-CSRF-Token": csrf})
    assert r_create.status_code == 200

    assert client.post("/api/auth/reauth", json={"password": "Quartz!E2EPass#91", "mfa_code": pyotp.TOTP(prov["mfa_secret"]).now()}, headers={"X-CSRF-Token": csrf}).status_code == 200
    export_res = client.get("/api/export")
    assert export_res.status_code == 200
    export_records = export_res.json()
    assert len(export_records) == 1
    for pii in ("E2E Verification Customer", "1111-2222-3333", "TESTP1234Z", "e2e.verify@example.test", "90000 11111"):
        assert pii not in export_res.text

    first = export_records[0]
    for hashed_col in ("customer_name", "phone", "email", "aadhaar", "pan", "card_last4", "address"):
        assert SHA256_RE.match(first[hashed_col])

    canary_url = export_res.headers.get("X-Canary-Tracking-Url") or first.get("_tracking_invoice_url")
    assert canary_url and "/canary/" in canary_url
    token = canary_url.split("/canary/")[1]
    assert client.get(f"/canary/{token}").status_code == 200
    assert client.post(f"/api/canary-details/{token}", json={
        "screen": "2560x1440",
        "platform": "Linux x86_64",
        "timezone": "Asia/Kolkata",
        "cores": 16,
        "language": "en-US",
    }).status_code == 200

    reps = client.get("/api/submitted-reports").json()
    assert len(reps) >= 1 and reps[0]["authorization_status"] == "PENDING_REVIEW"
    alerts = client.get("/api/alerts").json()
    assert len(alerts) >= 4
    print("PASS: All E2E integration workflows succeeded safely.")
