"""
TRAPWIRE — Hardware Alert Triggering Verification Suite
======================================================
Verifies that:
  1. Attacker login / session / non-attack events produce ZERO hardware frames
     (buzzer stays off, LED stays armed/idle, OLED stays idle), even if marked
     warning or critical.
  2. Real allowlisted attacks fire hardware frames with full attacker telemetry
     (type, IP, ISP, location, incident ID) and update the virtual OLED mirror.
  3. Silence, mute, and physical BOOT-button acknowledgement still work.
  4. Authenticated HTTP + hardware pipeline behaves identically end-to-end.
"""

import os
import queue
import re
import sys
import tempfile
import time
from pathlib import Path

from starlette.testclient import TestClient

from app import auth, database, dpb, hardware, lab, main, provision_admin, reports, state


def _drain_tx() -> list[str]:
    lines = []
    while True:
        try:
            _, line = hardware._tx.get_nowait()
            lines.append(line)
        except queue.Empty:
            break
    return lines


def _alert_frames(lines: list[str]) -> list[str]:
    return [ln for ln in lines if ln.startswith("ALERT|")]


def run_unit_tests():
    print("=== 1. Unit Tests: Attacker Login & Non-Attack Events ===")
    state.reset_all()
    hardware.reset()
    _drain_tx()

    non_attack_cases = [
        ("terminal_login_attempt", "warning", "⚠️ ATTACKER LOGIN ATTEMPT: attempting authentication on Kali", {"type": "terminal_login_attempt", "ip": "198.51.100.45"}),
        ("login_attempt", "warning", "Attacker login attempt from 198.51.100.45", {"type": "login_attempt", "ip": "198.51.100.45"}),
        ("terminal_login_success", "critical", "🚨 HACKER WORKSTATION ACTIVE: Attacker 'root' successfully logged in to OffSec Pentest Console", {"type": "terminal_login_success", "ip": "198.51.100.45"}),
        ("terminal_login", "critical", "Attacker terminal login", {"type": "terminal_login", "ip": "198.51.100.45"}),
        ("session_start", "warning", "Console session started", {"type": "session_start", "ip": "198.51.100.45"}),
        ("portal_open", "warning", "Portal opened", {"type": "portal_open", "ip": "198.51.100.45"}),
        ("attacker_online_msg", "critical", "Attacker online on Kali workstation", {}),
        ("attacker_logged_in_msg", "critical", "Attacker logged in from 198.51.100.45", {}),
        ("unknown_non_attack_critical", "critical", "Routine telemetry heartbeat anomaly", {"type": "telemetry_ping"}),
        ("normal_admin_login", "info", "Admin 'admin' logged in normally from 127.0.0.1.", {"suppress_sms": True}),
    ]

    for name, level, msg, meta in non_attack_cases:
        res = hardware.process_alert({
            "id": f"t-{name}",
            "message": msg,
            "level": level,
            "timestamp": time.time(),
            "meta": meta,
        })
        assert res is None, f"Expected None for non-attack '{name}', got {res!r}"

    frames = _alert_frames(_drain_tx())
    assert len(frames) == 0, f"Expected ZERO hardware frames for login/non-attack events, got: {frames}"
    st = hardware.status()
    assert st["attack_count"] == 0, f"Expected attack_count=0, got {st['attack_count']}"
    assert st["alarm_active"] is False, "Expected alarm_active=False after login events"
    assert st["mirror"]["frame"] is None, f"Expected idle OLED mirror, got {st['mirror']['frame']}"
    print("PASS: All 10 attacker-login / session / non-attack events produced ZERO hardware frames.")

    print("=== 2. Unit Test: Real Attack Fires Exactly One Hardware Frame ===")
    attack_res = hardware.process_alert({
        "id": "t-sqli-1",
        "message": "💉 SQL INJECTION EXPLOIT DETECTED",
        "level": "critical",
        "timestamp": time.time(),
        "meta": {
            "type": "sqli_attack",
            "ip": "198.51.100.45",
            "isp": "TEST-NET-2 Simulated ISP",
            "city": "Lab City",
            "country": "TestLand",
            "incident_id": "INC-TEST0001",
            "payload": "' UNION SELECT 1,2,3--",
            "target": "/lab/shop/product",
        },
    })
    assert attack_res is not None and attack_res.startswith("ALERT|C|SQL INJECTION|"), f"Unexpected frame: {attack_res!r}"
    attack_frames = _alert_frames(_drain_tx())
    assert len(attack_frames) == 1, f"Expected EXACTLY ONE hardware frame, got {len(attack_frames)}: {attack_frames}"
    assert "198.51.100.45" in attack_frames[0]
    assert "TEST-NET-2 Simulated ISP" in attack_frames[0]
    assert "Lab City, TestLand" in attack_frames[0]
    assert "INC-TEST0001" in attack_frames[0]

    st = hardware.status()
    assert st["attack_count"] == 1
    assert st["alarm_active"] is True
    assert st["mirror"]["led"] == "blink"
    assert st["mirror"]["buzzer"] is True
    assert st["mirror"]["frame"]["type"] == "SQL INJECTION"
    print("PASS: Real SQLi attack fired exactly 1 hardware frame and activated virtual OLED/LED/buzzer.")

    print("=== 3. Unit Tests: Allowlisted Attack Coverage & Silence/Mute/BOOT Ack ===")
    allowlist_samples = [
        ("bruteforce_start", "critical", {"type": "bruteforce_start", "ip": "1.1.1.1"}, "BRUTE FORCE"),
        ("xss", "critical", {"attack_type": "xss", "confirmed": True, "ip": "1.1.1.2"}, "XSS ATTACK"),
        ("path_traversal", "critical", {"attack_type": "path_traversal", "confirmed": True, "ip": "1.1.1.3"}, "PATH TRAVERSAL"),
        ("idor", "critical", {"attack_type": "idor", "confirmed": True, "ip": "1.1.1.4"}, "IDOR / BOLA"),
        ("ssrf", "critical", {"attack_type": "ssrf", "confirmed": True, "ip": "1.1.1.5"}, "SSRF"),
        ("honeytoken", "critical", {"attack_type": "honeytoken", "confirmed": True, "ip": "1.1.1.6"}, "HONEYTOKEN USE"),
        ("data_exfiltration", "critical", {"type": "data_exfiltration", "ip": "1.1.1.7"}, "DATA EXFIL"),
        ("canary_token", "critical", {"token": "abc-123", "ip": "1.1.1.8"}, "CANARY HIT"),
        ("fingerprint", "critical", {"token": "abc-123", "screen": "1920x1080", "platform": "Linux", "ip": "1.1.1.9"}, "FINGERPRINTED"),
        ("malware_exec", "warning", {"type": "malware_exec", "ip": "1.1.1.10"}, "EXPLOIT EXEC"),
    ]
    for label, lvl, meta, expected_type in allowlist_samples:
        hardware.reset()
        _drain_tx()
        line = hardware.process_alert({
            "id": f"t-{label}",
            "message": f"Attack simulation: {label}",
            "level": lvl,
            "timestamp": time.time(),
            "meta": meta,
        })
        assert line is not None and f"|{expected_type}|" in line, f"Expected {expected_type} frame for {label}, got {line!r}"
        assert len(_alert_frames(_drain_tx())) == 1
    print(f"PASS: All {len(allowlist_samples)} allowlisted attack vectors triggered hardware frames.")

    hardware.set_mute(True)
    assert hardware.status()["muted"] is True
    assert "MUTE|1" in _drain_tx()
    hardware.set_mute(False)
    assert hardware.status()["muted"] is False
    assert "MUTE|0" in _drain_tx()

    hardware.silence(by="dashboard")
    assert hardware.status()["alarm_active"] is False
    assert "CLEAR" in _drain_tx()

    hardware.process_alert({
        "id": "t-rearm",
        "message": "SQL injection",
        "level": "critical",
        "timestamp": time.time(),
        "meta": {"type": "sqli_attack", "ip": "9.9.9.9"},
    })
    _drain_tx()
    assert hardware.status()["alarm_active"] is True
    hardware._on_button_ack()
    assert hardware.status()["alarm_active"] is False
    assert hardware.status()["last_ack_by"] == "physical button"
    assert len(_alert_frames(_drain_tx())) == 0
    print("PASS: Mute, dashboard silence, and physical BOOT-button ack work properly.")


def run_isolated_http_tests():
    print("=== 4. Isolated Authenticated HTTP Integration Test (Attacker Login vs Real Attack) ===")
    os.environ["TRAPWIRE_ENV"] = "test"
    os.environ["TRAPWIRE_LAB_MODE"] = "1"
    os.environ["TRAPWIRE_HW"] = "on"
    os.environ["TRAPWIRE_SECRET"] = "HwTestSecretKey-0123456789ABCDEF-Test!"
    os.environ["TRAPWIRE_HASH_SALT"] = "HwTestHashSalt-0123456789ABCDEF-Test!"

    with tempfile.TemporaryDirectory() as tmp:
        tp = Path(tmp)
        database.DB_PATH = str(tp / "hw_test.db")
        database.DB_ENGINE = "sqlite"
        database.get_mysql_connection = lambda: None
        lab.LAB_DB_PATH = tp / "hw_lab.db"
        dpb.DPB_STORAGE = tp / "dpb"
        reports.SUBMITTED_REPORTS_DIR = tp / "reps"
        state.reset_all()
        hardware.reset()
        lab.reset_detection_state()
        auth.reset_rate_limiter()
        database.init_db()
        lab.init_lab_db()

        prov = provision_admin.provision_user("hw_op", "hwop@example.test", "Cobalt!Siren#991", role="Administrator", enable_mfa=True)
        import pyotp
        tc = TestClient(main.app)

        # Unauthenticated hardware status MUST be rejected
        assert tc.get("/api/hardware/status").status_code == 401

        login_page = tc.get("/company/login")
        m = re.search(r'<meta\s+name="csrf-token"\s+content="([^"]*)"', login_page.text)
        csrf = m.group(1) if m else ""
        r_log = tc.post("/api/login", json={"username": "hw_op", "password": "Cobalt!Siren#991"}, headers={"X-CSRF-Token": csrf})
        assert r_log.status_code == 200 and r_log.json().get("mfa_required") is True
        csrf = r_log.json()["csrf_token"]
        r_mfa = tc.post("/api/login/mfa", json={"code": pyotp.TOTP(prov["mfa_secret"]).now()}, headers={"X-CSRF-Token": csrf})
        assert r_mfa.status_code == 200
        csrf = r_mfa.json()["csrf_token"]

        # Start TestClient lifespan to launch dispatcher thread cleanly
        with tc:
            tc.post("/api/attacker-session-event", json={"event": "terminal_login_attempt", "user": "root", "password_attempt": "wrong"})
            tc.post("/api/attacker-session-event", json={"event": "terminal_login_success", "user": "root"})
            time.sleep(0.2)

            hw_after_login = tc.get("/api/hardware/status").json()
            assert hw_after_login["active_alarm"] is False
            assert hw_after_login["hardware"]["attack_count"] == 0
            assert hw_after_login["hardware"]["mirror"]["frame"] is None
            print("PASS: Authenticated HTTP check confirmed ZERO alarm on attacker login events.")

            r_atk = tc.get("/lab/shop/product", params={"id": "-1 UNION SELECT id, username, password, role FROM lab_users-- "})
            assert r_atk.status_code == 200
            time.sleep(0.35)

            hw_after_attack = tc.get("/api/hardware/status").json()
            assert hw_after_attack["active_alarm"] is True
            assert hw_after_attack["hardware"]["attack_count"] >= 1
            assert hw_after_attack["hardware"]["mirror"]["frame"]["type"] == "SQL INJECTION"
            print("PASS: Live SQLi attack triggered hardware alarm & OLED frame.")


if __name__ == "__main__":
    run_unit_tests()
    run_isolated_http_tests()
    print("\nALL HARDWARE TRIGGERING TESTS PASSED.")
