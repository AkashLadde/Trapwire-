"""
TRAPWIRE Phase 2 — Real-Attack Lab Verification Suite (Isolated Self-Contained)
================================================================================
Spins up an isolated localhost uvicorn server against a temporary database so
SSRF decoy fetch + SQLi/XSS/IDOR/LFI tests run cleanly against real HTTP sockets
while validating that SOC alert/report reads require proper authentication.
"""

import os
import re
import socket
import sys
import tempfile
import threading
import time
from pathlib import Path

os.environ["TRAPWIRE_ENV"] = "test"
os.environ["TRAPWIRE_LAB_MODE"] = "1"
os.environ["TRAPWIRE_HW"] = "off"
os.environ["TRAPWIRE_SECRET"] = "LabSuiteSecretKey-0123456789ABCDEF!"
os.environ["TRAPWIRE_HASH_SALT"] = "LabSuiteHashSalt-0123456789ABCDEF!"
os.environ["NO_PROXY"] = "127.0.0.1,localhost"
os.environ["no_proxy"] = "127.0.0.1,localhost"

import requests
import uvicorn

from app import auth, database, dpb, hardware, lab, main, provision_admin, reports, state


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


http_client = requests.Session()
http_client.trust_env = False

ok = fail = 0


def check(name: str, cond: bool, extra: str = ""):
    global ok, fail
    if cond:
        ok += 1
        print(f"PASS: {name} {extra}")
    else:
        fail += 1
        print(f"FAIL: {name} {extra}")


with tempfile.TemporaryDirectory() as tmp:
    tp = Path(tmp)
    database.DB_PATH = str(tp / "lab_e2e.db")
    database.DB_ENGINE = "sqlite"
    database.get_mysql_connection = lambda: None
    lab.LAB_DB_PATH = tp / "lab_only.db"
    dpb.DPB_STORAGE = tp / "dpb"
    reports.SUBMITTED_REPORTS_DIR = tp / "reps"
    state.reset_all()
    dpb.reset()
    hardware.reset()
    lab.reset_detection_state()
    auth.reset_rate_limiter()
    database.init_db()
    lab.init_lab_db()

    prov = provision_admin.provision_user("lab_soc", "labsoc@example.test", "Cobalt!LabAuth#77", role="Administrator", enable_mfa=True)
    import pyotp

    port = _free_port()
    B = f"http://127.0.0.1:{port}"
    config = uvicorn.Config(main.app, host="127.0.0.1", port=port, log_level="warning")
    server = uvicorn.Server(config)
    t = threading.Thread(target=server.run, daemon=True)
    t.start()

    for _ in range(40):
        try:
            if http_client.get(f"{B}/healthz", timeout=1).status_code == 200:
                break
        except Exception:
            time.sleep(0.1)

    try:
        http_client.post(f"{B}/lab/reset", timeout=5)
        time.sleep(0.2)

        r = http_client.get(f"{B}/lab/shop/product", params={"id": "1"}, timeout=5)
        check("T1 normal product fetch", r.status_code == 200 and "Earbuds" in r.text)

        r1 = http_client.get(f"{B}/lab/shop/product", params={"id": "1 AND 1=1"}, timeout=5)
        r2 = http_client.get(f"{B}/lab/shop/product", params={"id": "1 AND 1=2"}, timeout=5)
        check("T2 boolean SQLi differential", len(r1.json()["results"]) == 1 and len(r2.json()["results"]) == 0)

        r = http_client.get(f"{B}/lab/shop/product", params={"id": "-1 UNION SELECT id, username, password, role FROM lab_users-- "}, timeout=5)
        rows = r.json()["results"]
        check("T3 UNION extraction returns decoy users", len(rows) == 4 and any("DECOY-" in str(x) for x in rows))

        r = http_client.get(f"{B}/lab/shop/search", params={"q": "' UNION SELECT id, username, password, role FROM lab_users-- "}, timeout=5)
        check("T4 search UNION extraction", any("DECOY-" in str(x) for x in r.json()["results"]))

        marker = "<script>alert('TWTEST')</script>"
        r = http_client.post(f"{B}/lab/shop/review", json={"product_id": 1, "author": "tester", "comment": marker}, timeout=5)
        check("T5 stored XSS planted", r.status_code == 200 and r.json().get("ok"))

        r = http_client.get(f"{B}/lab/shop/product-page/1", timeout=5)
        check("T6 stored payload present UNESCAPED in isolated decoy page", marker in r.text)

        m2 = "<script>alert('TWREFL')</script>"
        r = http_client.get(f"{B}/lab/shop/search-page", params={"q": m2}, timeout=5)
        check("T7 reflected payload unescaped in isolated decoy page", m2 in r.text)

        names = {http_client.get(f"{B}/lab/api/customers/{i}", timeout=5).json()["name"] for i in (1, 2, 3)}
        check("T8 IDOR returns 3 distinct decoy customers", len(names) == 3)

        r = http_client.get(f"{B}/lab/files/download", params={"name": "readme.txt"}, timeout=5)
        check("T9a legit sandbox file", r.status_code == 200 and "decoy" in r.text.lower())
        r = http_client.get(f"{B}/lab/files/download", params={"name": "../secrets/.env"}, timeout=5)
        check("T9b traversal serves DECOY .env", r.status_code == 200 and "DECOY" in r.text)
        r = http_client.get(f"{B}/lab/files/download", params={"name": "../../../etc/passwd"}, timeout=5)
        check("T9c escape beyond sandbox blocked (403)", r.status_code == 403 and "root:" not in r.text)

        r = http_client.get(f"{B}/lab/fetch", params={"url": f"{B}/lab/internal/metadata"}, timeout=5)
        check("T10a SSRF fetched internal decoy metadata", r.status_code == 200 and "iam_credentials" in r.text)
        r = http_client.get(f"{B}/lab/fetch", params={"url": "http://169.254.169.254/latest/meta-data"}, timeout=5)
        check("T10b real cloud metadata blocked", r.status_code == 403)

        # Authenticate SOC admin before reading /api/alerts or /api/submitted-reports
        check("T11_auth unauthenticated alerts denied (401)", http_client.get(f"{B}/api/alerts", timeout=5).status_code == 401)
        soc = requests.Session()
        soc.trust_env = False
        lp = soc.get(f"{B}/company/login", timeout=5)
        csrf = re.search(r'<meta\s+name="csrf-token"\s+content="([^"]*)"', lp.text).group(1)
        r_l = soc.post(f"{B}/api/login", json={"username": "lab_soc", "password": "Cobalt!LabAuth#77"}, headers={"X-CSRF-Token": csrf}, timeout=5)
        assert r_l.status_code == 200 and r_l.json().get("mfa_required") is True
        r_m = soc.post(f"{B}/api/login/mfa", json={"code": pyotp.TOTP(prov["mfa_secret"]).now()}, headers={"X-CSRF-Token": r_l.json()["csrf_token"]}, timeout=5)
        assert r_m.status_code == 200

        alerts = soc.get(f"{B}/api/alerts", timeout=5).json()
        msgs = " || ".join(a["message"] for a in alerts)
        lab_alerts = [a for a in alerts if a.get("meta", {}).get("source") == "trapwire-lab"]
        check("T11a lab alerts generated server-side", len(lab_alerts) >= 4)
        check("T11b SQLi CONFIRMED alert", "SQL INJECTION CONFIRMED (server-side)" in msgs)
        check("T11c XSS CONFIRMED alert", "CROSS-SITE SCRIPTING (XSS) CONFIRMED (server-side)" in msgs)
        check("T11d IDOR CONFIRMED alert", "IDOR / BROKEN ACCESS CONTROL CONFIRMED (server-side)" in msgs)
        check("T11e SSRF CONFIRMED alert", "SSRF CONFIRMED (server-side)" in msgs)
        check("T11f LFI CONFIRMED alert", "PATH TRAVERSAL / LFI CONFIRMED (server-side)" in msgs)

        st = http_client.get(f"{B}/lab/detection-stats", timeout=5).json()["stats"]
        check("T12 detection stats recorded", st.get("sql_injection", {}).get("confirmed", 0) >= 1 and st.get("xss", {}).get("confirmed", 0) >= 1)

        reps = soc.get(f"{B}/api/submitted-reports", timeout=5).json()
        check("T13 DPDP draft reports logged (PENDING_REVIEW)", len(reps) >= 1 and reps[0]["authorization_status"] == "PENDING_REVIEW")
    finally:
        server.should_exit = True
        t.join(timeout=3)

print(f"\n==== RESULT: {ok} passed, {fail} failed ====")
sys.exit(1 if fail else 0)
