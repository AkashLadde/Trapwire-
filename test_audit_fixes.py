"""
TRAPWIRE — Audit & Hardening Verification Suite (Isolated)
Tests Parts 1 & 2 fixes plus hardened auth/CSRF/RBAC/empty-DB contracts cleanly.
"""

import os
import re
import sys
import tempfile
from contextlib import contextmanager
from pathlib import Path

from starlette.testclient import TestClient

from app import auth, data, database, dpb, hardware, lab, main, provision_admin, reports, state

ok = 0
fail = 0


def check(name: str, cond: bool, extra: str = ""):
    global ok, fail
    if cond:
        ok += 1
        print(f"PASS: {name}" + (f" ({extra})" if extra else ""))
    else:
        fail += 1
        print(f"FAIL: {name}" + (f" ({extra})" if extra else ""))


# 1. Unit tests (salted SHA-256, MySQL DictCursor mapping)
print("=== 1. Unit Tests: Salted SHA-256 & MySQL DictCursor Mapping ===")
h1 = data.salted_sha256("Customer A", salt="salt-a")
h2 = data.salted_sha256("Customer A", salt="salt-b")
check("A1 salted_sha256 is 64-hex and salt-dependent", bool(re.match(r"^[0-9a-f]{64}$", h1)) and h1 != h2)
check(
    "A2 salted_sha256 empty value produces salted 64-hex digest",
    bool(re.match(r"^[0-9a-f]{64}$", data.salted_sha256("", salt="salt-a")))
    and data.salted_sha256("", salt="salt-a") != data.salted_sha256("", salt="salt-b"),
)
check("A3 build_hashed_export empty DB returns []", data.build_hashed_export("http://127.0.0.1:8080", "tok", source_records=[]) == [])


class _FakeDictCursor:
    def execute(self, sql, params=()):
        self.last_sql = sql

    def fetchall(self):
        return [{
            "order_id": "ORD-MYSQL-1",
            "customer_name": "Test Customer",
            "phone": "+91 00000 00001",
            "email": "test@example.test",
            "aadhaar": "1234-5678-9012",
            "pan": "ABCDE1234F",
            "card_last4": "9999",
            "address": "Test City",
            "item": "Token",
            "order_value": 1500.0,
            "status": "Delivered",
        }]


@contextmanager
def _fake_mysql_ctx(commit=False):
    yield "mysql", _FakeDictCursor()


orig_ctx = database._db_cursor
database._db_cursor = _fake_mysql_ctx
try:
    mysql_rows = database.db_get_orders()
finally:
    database._db_cursor = orig_ctx

check(
    "A4 db_get_orders maps PyMySQL DictCursor keys cleanly",
    len(mysql_rows) == 1 and mysql_rows[0]["order_id"] == "ORD-MYSQL-1" and mysql_rows[0]["order_value"] == 1500.0,
)

# 2. Isolated Hardened API Audit Checks
print("=== 2. Isolated Security & Functional API Checks ===")
os.environ["TRAPWIRE_ENV"] = "test"
os.environ["TRAPWIRE_LAB_MODE"] = "1"
os.environ["TRAPWIRE_HW"] = "off"
os.environ["TRAPWIRE_SECRET"] = "AuditTestSecretKey-0123456789ABCDEF!"
os.environ["TRAPWIRE_HASH_SALT"] = "AuditTestHashSalt-0123456789ABCDEF!"

with tempfile.TemporaryDirectory() as tmp:
    tp = Path(tmp)
    database.DB_PATH = str(tp / "audit.db")
    database.DB_ENGINE = "sqlite"
    database.get_mysql_connection = lambda: None
    lab.LAB_DB_PATH = tp / "audit_lab.db"
    dpb.DPB_STORAGE = tp / "dpb"
    reports.SUBMITTED_REPORTS_DIR = tp / "reps"
    state.reset_all()
    dpb.reset()
    hardware.reset()
    lab.reset_detection_state()
    auth.reset_rate_limiter()
    database.init_db()
    lab.init_lab_db()

    prov = provision_admin.provision_user("audit_adm", "auditadm@example.test", "Crystal!Audit#505", role="Administrator", enable_mfa=True)
    import pyotp
    anon = TestClient(main.app)
    check("A5 unauthenticated endpoints fail closed (401)", anon.get("/api/orders").status_code == 401 and anon.get("/api/alerts").status_code == 401)

    admin = TestClient(main.app)
    lp = admin.get("/company/login")
    csrf = re.search(r'<meta\s+name="csrf-token"\s+content="([^"]*)"', lp.text).group(1)
    r_login = admin.post("/api/login", json={"username": "audit_adm", "password": "Crystal!Audit#505"}, headers={"X-CSRF-Token": csrf})
    assert r_login.status_code == 200 and r_login.json().get("mfa_required") is True
    r_mfa = admin.post("/api/login/mfa", json={"code": pyotp.TOTP(prov["mfa_secret"]).now()}, headers={"X-CSRF-Token": r_login.json()["csrf_token"]})
    check("A6 provisioned admin login + MFA succeeds", r_mfa.status_code == 200 and r_mfa.json().get("ok") is True)
    csrf = r_mfa.json()["csrf_token"]

    before_warn = [a for a in admin.get("/api/alerts").json() if a.get("level") in ("warning", "critical")]
    for _ in range(3):
        assert admin.get("/company/dashboard").status_code == 200
        assert admin.get("/api/hardware/status").status_code == 200
        assert admin.get("/api/orders").status_code == 200
        assert admin.get("/api/submitted-reports").status_code == 200
    after_warn = [a for a in admin.get("/api/alerts").json() if a.get("level") in ("warning", "critical")]
    check("A7 authenticated dashboard polling produces ZERO false alerts", len(after_warn) == len(before_warn))

    hw_status = admin.get("/api/hardware/status").json()
    node_ids = [n.get("id") for n in hw_status.get("nodes", [])]
    check("A8 /api/hardware/status excludes fabricated nodes", node_ids == ["NODE-ESP32"])

    assert admin.post("/api/auth/reauth", json={"password": "Crystal!Audit#505", "mfa_code": pyotp.TOTP(prov["mfa_secret"]).now()}, headers={"X-CSRF-Token": csrf}).status_code == 200
    r_empty_exp = admin.get("/api/export")
    check("A9 empty orders /api/export returns [] with CSPRNG X-Canary-Tracking-Url", r_empty_exp.status_code == 200 and r_empty_exp.json() == [] and bool(r_empty_exp.headers.get("X-Canary-Tracking-Url")))

    r_del_missing = admin.delete("/api/orders/DOES-NOT-EXIST-999", headers={"X-CSRF-Token": csrf})
    check("A10 DELETE nonexistent order returns 404", r_del_missing.status_code == 404)

    r_bad_review = anon.post("/lab/shop/review", json={"product_id": "invalid", "comment": "ok"})
    check("A11 POST /lab/shop/review invalid product_id returns 400", r_bad_review.status_code == 400)

    r_bad_canary = anon.post("/api/canary-details/tok-test", data="not-json", headers={"Content-Type": "application/json"})
    check("A12 POST /api/canary-details invalid token/body rejected", r_bad_canary.status_code in (400, 422))

    r_trav_rep = admin.get("/api/submitted-reports/..%2Fmain.py")
    check("A13 path traversal on /api/submitted-reports blocked (404)", r_trav_rep.status_code == 404)

    u_email = "audit.user@example.test"
    r_u_add = admin.post("/api/users", json={"name": "Audit Tester", "email": u_email, "role": "Viewer", "dept": "SOC"}, headers={"X-CSRF-Token": csrf})
    r_u_list = admin.get("/api/users").json().get("users", [])
    assert admin.post("/api/auth/reauth", json={"password": "Crystal!Audit#505", "mfa_code": pyotp.TOTP(prov["mfa_secret"]).now()}, headers={"X-CSRF-Token": csrf}).status_code == 200
    r_u_del = admin.delete(f"/api/users/{u_email}", headers={"X-CSRF-Token": csrf})
    r_u_del2 = admin.delete(f"/api/users/{u_email}", headers={"X-CSRF-Token": csrf})
    check("A14 /api/users CRUD + re-auth delete + 404", r_u_add.status_code == 200 and any(u["email"] == u_email for u in r_u_list) and r_u_del.status_code == 200 and r_u_del2.status_code == 404)

    r_p_add = admin.post("/api/projects", json={"name": "Audit Project", "owner": "Tester", "budget": 5000, "progress": 25}, headers={"X-CSRF-Token": csrf})
    pid = r_p_add.json().get("project", {}).get("id", "")
    r_p_del = admin.delete(f"/api/projects/{pid}", headers={"X-CSRF-Token": csrf})
    check("A15 /api/projects CRUD", r_p_add.status_code == 200 and bool(pid) and r_p_del.status_code == 200)

    r_atk_login = anon.get("/attacker/login", headers={"Host": "192.168.1.50:8080"})
    r_atk_console = anon.get("/attacker/console", headers={"Host": "192.168.1.50:8080"})
    check("A16 single-server attacker routes load cleanly without Admin@2026!", r_atk_login.status_code == 200 and "Admin@2026!" not in r_atk_login.text and r_atk_console.status_code == 200)

print(f"\n==== AUDIT RESULT: {ok} passed, {fail} failed ====")
sys.exit(1 if fail else 0)
