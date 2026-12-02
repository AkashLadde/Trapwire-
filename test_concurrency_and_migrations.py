"""
TRAPWIRE Phase 3/4 — Concurrency, Schema Migration, SSRF Pinning, Audit HMAC & Backup/Restore Tests
==================================================================================================
Verifies thread-safe atomic DB transitions, keyed HMAC audit chaining with retention anchors,
legacy schema upgrade compatibility, pre-connect DNS pinning, WebSocket immediate revocation,
and zero-session-resurrection backup restoration in complete isolation.
"""

from __future__ import annotations

import concurrent.futures
import socket
import sqlite3
import time
import urllib.request
from pathlib import Path
from unittest.mock import patch

import pyotp
import pytest
from starlette.testclient import TestClient

from app import auth, database, dpb, hardware, lab, main, provision_admin, reports, security, state


@pytest.fixture(autouse=True)
def isolated_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("TRAPWIRE_ENV", "test")
    monkeypatch.setenv("TRAPWIRE_LAB_MODE", "1")
    monkeypatch.setenv("TRAPWIRE_HW", "off")
    monkeypatch.setenv("TRAPWIRE_SECRET", "ConcTestSecretKey-0123456789ABCDEF-Isolated!")
    monkeypatch.setenv("TRAPWIRE_HASH_SALT", "ConcTestHashSalt-0123456789ABCDEF-Isolated!")
    monkeypatch.setenv("TRAPWIRE_AUDIT_HMAC_KEY", "ConcTestAuditHmacKey-0123456789ABCDEF-Isolated!")
    monkeypatch.setenv("TRAPWIRE_CORS_ORIGINS", "http://127.0.0.1:8080,http://testserver")
    monkeypatch.setenv("TRAPWIRE_ENABLE_GEO_LOOKUP", "0")

    monkeypatch.setattr(database, "DB_PATH", str(tmp_path / "conc_test.db"))
    monkeypatch.setattr(database, "DB_ENGINE", "sqlite")
    monkeypatch.setattr(database, "get_mysql_connection", lambda: None)
    monkeypatch.setattr(lab, "LAB_DB_PATH", tmp_path / "conc_lab.db")
    monkeypatch.setattr(dpb, "DPB_STORAGE", tmp_path / "dpb")
    monkeypatch.setattr(reports, "SUBMITTED_REPORTS_DIR", tmp_path / "reps")

    state.reset_all()
    dpb.reset()
    hardware.reset()
    lab.reset_detection_state()
    auth.reset_rate_limiter()
    database.init_db()
    lab.init_lab_db()
    yield


def test_concurrent_totp_recovery_lockout_ratelimit_and_hw_nonces():
    res = provision_admin.provision_user(
        "race_adm", "raceadm@example.test", "Jade!ConcPass#991", role="Administrator", enable_mfa=True
    )
    user = database.db_get_auth_user("race_adm")
    uid = user["id"]

    # 1. Concurrent TOTP step replay: 6 threads race with same step -> ONLY 1 succeeds
    step = int(time.time() // 30)
    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as ex:
        totp_wins = list(ex.map(lambda _: database.db_consume_totp_step(uid, step), range(6)))
    assert sum(1 for ok in totp_wins if ok) == 1

    # 2. Concurrent single-use recovery code race: 6 threads -> ONLY 1 succeeds
    code = res["recovery_codes"][0]
    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as ex:
        rec_wins = list(ex.map(lambda _: database.db_consume_recovery_code(uid, code), range(6)))
    assert sum(1 for ok in rec_wins if ok) == 1

    # 3. Concurrent login failure counter increments atomically to threshold and sets lock
    provision_admin.provision_user("lock_race", "lockrace@example.test", "Amber!LockPass#77", role="Viewer")
    u2_id = database.db_get_auth_user("lock_race")["id"]
    with concurrent.futures.ThreadPoolExecutor(max_workers=5) as ex:
        list(ex.map(lambda _: database.db_record_login_failure(u2_id), range(security.LOCKOUT_THRESHOLD)))
    u2_after = database.db_get_auth_user("lock_race")
    assert u2_after["failed_attempts"] == security.LOCKOUT_THRESHOLD
    assert u2_after["locked_until"] > time.time()

    # 4. Concurrent DB rate-limiter enforces exact limit under load
    def _hit_rl(_):
        return database.db_check_and_record_rate_limit("conc_bucket", "client_x", limit=4, window_sec=60)[0]

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
        rl_res = list(ex.map(_hit_rl, range(8)))
    assert sum(1 for x in rl_res if x) == 4

    # 5. Concurrent hardware nonce replay protection: 6 threads with same nonce -> 1 passes, 5 fail
    dev = database.db_register_hardware_device("PI-CONC-01", "Concurrency Node", created_by="test")
    ts = time.time()
    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as ex:
        hw_res = list(
            ex.map(
                lambda _: database.db_authenticate_hardware_device("PI-CONC-01", dev["device_token"], ts, "nonce-conc-abcdef123")[0],
                range(6),
            )
        )
    assert sum(1 for ok in hw_res if ok) == 1


def test_audit_log_hmac_chain_concurrency_tamper_and_retention_anchor():
    # 12 parallel audit events produce unbroken keyed HMAC chain
    def _emit(i: int):
        database.db_log_audit(event_type=f"conc_evt_{i}", actor_username="conc_op", outcome="success")

    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as ex:
        list(ex.map(_emit, range(12)))

    res_ok = database.db_verify_audit_chain()
    assert res_ok["ok"] is True and res_ok["checked"] >= 12 and res_ok.get("mode") == "HMAC-SHA256"

    # Re-create an old (>200d) audit entry cleanly and verify legitimate retention anchor continuity
    with database._db_cursor(commit=True) as (_eng, cur):
        cur.execute("SELECT id, created_at FROM audit_logs ORDER BY id ASC LIMIT 2")
        oldest_rows = cur.fetchall()
        first_id = oldest_rows[0]["id"]
        old_ts = time.time() - (200 * 86400)
        cur.execute("UPDATE audit_logs SET created_at = ? WHERE id = ?", (old_ts, first_id))

    pruned = database.db_enforce_retention()
    assert pruned["old_audit_logs"] == 1
    res_anchored = database.db_verify_audit_chain()
    assert res_anchored["ok"] is True, f"Anchored chain failed after retention: {res_anchored}"

    # Unauthorized direct deletion without touching anchor MUST break chain verification
    with database._db_cursor(commit=True) as (_eng, cur):
        cur.execute("DELETE FROM audit_logs WHERE id = (SELECT MIN(id) FROM audit_logs)")
    res_deleted = database.db_verify_audit_chain()
    assert res_deleted["ok"] is False and len(res_deleted["broken_ids"]) >= 1


def test_legacy_schema_migration_and_backup_restore_clears_sessions(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    legacy_db = tmp_path / "legacy_pre_phase2.db"
    conn = sqlite3.connect(str(legacy_db))
    # Minimal pre-Phase-2 tables missing new columns (e.g. last_totp_step, prev_hash, entry_hash)
    conn.executescript(
        """
        CREATE TABLE orders (id INTEGER PRIMARY KEY AUTOINCREMENT, order_id TEXT UNIQUE, customer_name TEXT);
        CREATE TABLE users (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT, email TEXT UNIQUE);
        CREATE TABLE alerts (id TEXT PRIMARY KEY, message TEXT, level TEXT, timestamp REAL);
        CREATE TABLE incidents (incident_id TEXT PRIMARY KEY, attacker_ip TEXT, detected_at REAL);
        CREATE TABLE canary_hits (id INTEGER PRIMARY KEY AUTOINCREMENT, token TEXT, ip TEXT, isp TEXT, user_agent TEXT, triggered_at REAL);
        CREATE TABLE submitted_reports (id INTEGER PRIMARY KEY AUTOINCREMENT, incident_id TEXT, stage TEXT, filename TEXT, ack_number TEXT UNIQUE, ack_status TEXT, submitted_at REAL);
        CREATE TABLE audit_logs (id INTEGER PRIMARY KEY AUTOINCREMENT, correlation_id TEXT, actor_username TEXT, actor_role TEXT, event_type TEXT NOT NULL, severity TEXT, target TEXT, outcome TEXT NOT NULL, ip_address TEXT, details_json TEXT, created_at REAL NOT NULL);
        INSERT INTO orders (order_id, customer_name) VALUES ('LEG-1', 'Legacy Subject');
        """
    )
    conn.commit()
    conn.close()

    monkeypatch.setattr(database, "DB_PATH", str(legacy_db))
    database.init_db()
    orders = database.db_get_orders()
    assert len(orders) == 1 and orders[0]["order_id"] == "LEG-1"

    # Provision MFA admin, revoked device, active session, then test backup/restore
    adm = provision_admin.provision_user("bkp_mfa", "bkpmfa@example.test", "Quartz!Restore#991", role="Administrator", enable_mfa=True)
    dev = database.db_register_hardware_device("PI-REV-1", "Revoked Device", created_by="test")
    database.db_revoke_hardware_device("PI-REV-1")
    u = database.db_get_auth_user("bkp_mfa")
    sess = database.db_create_session("raw-session-secret-01", u["id"], u["username"], u["email"], u["role"], "csrf1", "127.0.0.1", "ua", mfa_verified=True)

    snap = database.db_export_logical_backup()
    assert "users" in snap["tables"] and "sessions" not in snap["tables"]

    # Wipe DB and restore from verified snapshot
    with database._db_cursor(commit=True) as (_eng, cur):
        for t in ("sessions", "hardware_nonces", "hardware_devices", "users", "orders", "audit_logs"):
            cur.execute(f"DELETE FROM {t}")

    restored = database.db_restore_logical_backup(snap)
    assert restored["users"] >= 1 and restored["orders"] == 1 and restored["hardware_devices"] == 1

    # Restored DB MUST keep MFA secret & revoked device status while old session stays purged/invalid
    restored_u = database.db_get_auth_user("bkp_mfa")
    assert restored_u and restored_u["mfa_enabled"] is True and security.decrypt_secret(restored_u["mfa_secret_enc"]) == adm["mfa_secret"]
    assert database.db_get_session_by_id("raw-session-secret-01") is None
    devs = database.db_list_hardware_devices()
    assert devs[0]["status"] == "REVOKED"
    assert database.db_verify_audit_chain()["ok"] is True


def test_ssrf_pre_connect_dns_pinning_and_ws_instant_revocation():
    # Pre-connect DNS resolution rejects private DNS answer cleanly BEFORE any HTTP pool is created
    with patch("socket.getaddrinfo", return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", 443))]):
        with pytest.raises(ValueError, match="non-public"):
            security.safe_http_get("https://rebind.example.test/latest", allowed_hosts={"rebind.example.test"})

    # Instant WebSocket close on session revocation / user lock
    adm = provision_admin.provision_user("ws_inst_adm", "wsinst@example.test", "Sapphire!Inst#12", role="Administrator", enable_mfa=True)
    provision_admin.provision_user("ws_inst_soc", "wssoc2@example.test", "Peridot!Inst#12", role="SOC Analyst")

    soc_c = TestClient(main.app)
    lp = soc_c.get("/company/login")
    import re
    s_csrf = re.search(r'<meta\s+name="csrf-token"\s+content="([^"]*)"', lp.text).group(1)
    assert soc_c.post("/api/login", json={"username": "ws_inst_soc", "password": "Peridot!Inst#12"}, headers={"X-CSRF-Token": s_csrf}).status_code == 200

    adm_c = TestClient(main.app)
    a_csrf = re.search(r'<meta\s+name="csrf-token"\s+content="([^"]*)"', adm_c.get("/company/login").text).group(1)
    r_a1 = adm_c.post("/api/login", json={"username": "ws_inst_adm", "password": "Sapphire!Inst#12"}, headers={"X-CSRF-Token": a_csrf})
    r_a2 = adm_c.post("/api/login/mfa", json={"code": pyotp.TOTP(adm["mfa_secret"]).now()}, headers={"X-CSRF-Token": r_a1.json()["csrf_token"]})
    adm_csrf = r_a2.json()["csrf_token"]
    assert adm_c.post("/api/auth/reauth", json={"password": "Sapphire!Inst#12", "mfa_code": pyotp.TOTP(adm["mfa_secret"]).now()}, headers={"X-CSRF-Token": adm_csrf}).status_code == 200

    with soc_c.websocket_connect("/ws/alerts") as ws:
        # Locking user revokes WS immediately without waiting for broadcast_alert or 5s timeout
        assert adm_c.post("/api/users/wssoc2@example.test/lock", json={"locked": True}, headers={"X-CSRF-Token": adm_csrf}).status_code == 200
        with pytest.raises(Exception):
            ws.receive_text()
