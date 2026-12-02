"""
TRAPWIRE Phase 2 — Real MySQL 8.0 Integration Verification Suite
=================================================================
Exercises genuine PyMySQL / MySQL 8.0 persistence, constraints, transactions,
concurrent lockouts/recovery codes, schema migrations, hash-chained audit logs,
hardware replay protection, DPDP erasure, retention, and backup/restore.

Skipped locally ONLY if no MySQL daemon is reachable and TRAPWIRE_REQUIRE_MYSQL_TEST != "1".
Never fabricates MySQL passes on SQLite.
"""

from __future__ import annotations

import concurrent.futures
import os
import re
import time

import pyotp
import pytest
from fastapi.testclient import TestClient

from app import auth, database, main, provision_admin, reports, security, state


def _mysql_is_reachable() -> bool:
    conn = database.get_mysql_connection()
    if conn is not None:
        conn.close()
        return True
    return False


if os.getenv("TRAPWIRE_REQUIRE_MYSQL_TEST") != "1" and not _mysql_is_reachable():
    pytest.skip(
        "Live MySQL server not reachable on workstation (set MYSQL_HOST/MYSQL_PASSWORD to run MySQL integration suite).",
        allow_module_level=True,
    )


def _reset_mysql_tables():
    database.init_db()
    assert database.DB_ENGINE == "mysql", f"Expected DB_ENGINE='mysql', got {database.DB_ENGINE!r}"
    tables = (
        "hardware_nonces",
        "hardware_devices",
        "rate_limit_hits",
        "rate_limit_events",
        "security_tokens",
        "sessions",
        "privacy_requests",
        "submitted_reports",
        "incidents",
        "canary_hits",
        "canary_tokens",
        "alerts",
        "audit_logs",
        "orders",
        "projects",
        "system_settings",
        "users",
    )
    with database._db_cursor(commit=True) as (_eng, cur):
        cur.execute("SET FOREIGN_KEY_CHECKS = 0")
        for t in tables:
            cur.execute(f"TRUNCATE TABLE `{t}`")
        cur.execute("SET FOREIGN_KEY_CHECKS = 1")
    auth.reset_rate_limiter()
    state.reset_all()


@pytest.fixture(autouse=True)
def clean_mysql():
    _reset_mysql_tables()
    yield


def test_mysql_health_auth_mfa_replay_recovery_and_rbac():
    health = database.db_health_check()
    assert health["ok"] is True and health["engine"] == "mysql"

    res = provision_admin.provision_user(
        "mysql_adm", "mysqladm@example.test", "Jade!MySQLAuth#88", role="Administrator", enable_mfa=True
    )
    secret = res["mfa_secret"]
    rec_codes = res["recovery_codes"]
    provision_admin.provision_user("mysql_view", "mysqlview@example.test", "Amber!Viewer#77", role="Viewer")

    client = TestClient(main.app, base_url="https://testserver")
    csrf0 = re.search(r'<meta\s+name="csrf-token"\s+content="([^"]*)"', client.get("/company/login").text).group(1)

    r1 = client.post("/api/login", json={"username": "mysql_adm", "password": "Jade!MySQLAuth#88"}, headers={"X-CSRF-Token": csrf0})
    assert r1.status_code == 200 and r1.json()["mfa_required"] is True
    csrf1 = r1.json()["csrf_token"]

    totp = pyotp.TOTP(secret).now()
    r2 = client.post("/api/login/mfa", json={"code": totp}, headers={"X-CSRF-Token": csrf1})
    assert r2.status_code == 200
    csrf2 = r2.json()["csrf_token"]

    # TOTP replay in same window MUST fail on MySQL
    c2 = TestClient(main.app, base_url="https://testserver")
    c2_csrf0 = re.search(r'<meta\s+name="csrf-token"\s+content="([^"]*)"', c2.get("/company/login").text).group(1)
    c2_r1 = c2.post("/api/login", json={"username": "mysql_adm", "password": "Jade!MySQLAuth#88"}, headers={"X-CSRF-Token": c2_csrf0})
    c2_r2 = c2.post("/api/login/mfa", json={"code": totp}, headers={"X-CSRF-Token": c2_r1.json()["csrf_token"]})
    assert c2_r2.status_code == 401

    # Concurrent recovery code race: only ONE thread may consume rec_codes[0]
    u_rec = database.db_get_auth_user("mysql_adm")
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:
        results = list(ex.map(lambda _: database.db_consume_recovery_code(u_rec["id"], rec_codes[0]), range(4)))
    assert sum(1 for x in results if x) == 1

    # Step-up reauth + order + DPDP erasure + report + audit chain
    next_otp = pyotp.TOTP(secret).at(int(time.time()) + 30)
    r_re = client.post("/api/auth/reauth", json={"password": "Jade!MySQLAuth#88", "mfa_code": next_otp}, headers={"X-CSRF-Token": csrf2})
    assert r_re.status_code == 200

    assert client.post("/api/orders", json={"order_id": "MY-ORD-1", "customer_name": "MySQL Subject", "email": "subj@example.test"}, headers={"X-CSRF-Token": csrf2}).status_code == 200
    pr = client.post("/api/privacy/requests", json={"request_type": "erasure", "subject_order_id": "MY-ORD-1"}, headers={"X-CSRF-Token": csrf2}).json()
    res_pr = client.post(f"/api/privacy/requests/{pr['request']['request_id']}/resolve", json={"status": "APPROVED", "execute_erasure": True}, headers={"X-CSRF-Token": csrf2})
    assert res_pr.status_code == 200 and res_pr.json()["erased_orders"] == 1

    # Audit log chain check & >=180d retention
    chain = database.db_verify_audit_chain()
    assert chain["ok"] is True and chain["checked"] >= 3
    database.db_enforce_retention()
    assert len(database.db_get_audit_logs()) >= 3

    # RBAC check on Viewer
    vc = TestClient(main.app, base_url="https://testserver")
    vc_csrf = re.search(r'<meta\s+name="csrf-token"\s+content="([^"]*)"', vc.get("/company/login").text).group(1)
    assert vc.post("/api/login", json={"username": "mysql_view", "password": "Amber!Viewer#77"}, headers={"X-CSRF-Token": vc_csrf}).status_code == 200
    assert vc.post("/api/orders", json={"customer_name": "Forbidden"}, headers={"X-CSRF-Token": vc_csrf}).status_code == 403


def test_mysql_constraints_rollback_concurrency_hardware_and_backup_restore():
    provision_admin.provision_user("lock_adm", "lockadm@example.test", "Garnet!LockTest#55", role="Administrator")
    u = database.db_get_auth_user("lock_adm")

    # Concurrent login failures hit exact lockout count atomically
    with concurrent.futures.ThreadPoolExecutor(max_workers=5) as ex:
        list(ex.map(lambda _: database.db_record_login_failure(u["id"]), range(security.LOCKOUT_THRESHOLD)))
    u_after = database.db_get_auth_user("lock_adm")
    assert u_after["failed_attempts"] == security.LOCKOUT_THRESHOLD and u_after["locked_until"] > time.time()

    # Foreign key constraint rejects orphaned security_token referencing non-existent user_id
    with pytest.raises(Exception):
        with database._db_cursor(commit=True) as (_eng, cur):
            cur.execute(
                "INSERT INTO security_tokens (token_hash, user_id, purpose, created_at, expires_at) VALUES (%s, %s, %s, %s, %s)",
                ("orphan_hash", 9999999, "reset_password", time.time(), time.time() + 60),
            )

    # Transaction rollback on exception does not leave partial order
    with pytest.raises(RuntimeError):
        with database._db_cursor(commit=True) as (_eng, cur):
            cur.execute("INSERT INTO orders (order_id, customer_name, order_value) VALUES (%s, %s, %s)", ("ROLLBACK-1", "Temp", 10.0))
            raise RuntimeError("abort txn")
    assert all(o["order_id"] != "ROLLBACK-1" for o in database.db_get_orders())

    # Hardware device registration + nonce replay rejection + backup/restore roundtrip
    dev = database.db_register_hardware_device("PI-MYSQL-01", "MySQL Edge Sensor", created_by="test")
    ts = time.time()
    ok1, _, _ = database.db_authenticate_hardware_device("PI-MYSQL-01", dev["device_token"], ts, "nonce-unique-123456")
    ok2, reason2, _ = database.db_authenticate_hardware_device("PI-MYSQL-01", dev["device_token"], ts, "nonce-unique-123456")
    assert ok1 is True and ok2 is False and "Replayed" in reason2

    snap = database.db_export_logical_backup()
    assert len(snap["tables"]["hardware_devices"]) == 1
    # Wipe non-audit tables + clear active sessions & restore from checksummed snapshot
    with database._db_cursor(commit=True) as (_eng, cur):
        cur.execute("SET FOREIGN_KEY_CHECKS = 0")
        for t in ("sessions", "security_tokens", "hardware_nonces", "hardware_devices", "users", "orders", "audit_logs"):
            cur.execute(f"DELETE FROM `{t}`")
        cur.execute("SET FOREIGN_KEY_CHECKS = 1")
    restored = database.db_restore_logical_backup(snap)
    assert restored["hardware_devices"] == 1 and restored["users"] >= 1
    assert database.db_verify_audit_chain()["ok"] is True

    # Verify concurrent audit writes maintain an unbroken HMAC chain under MySQL advisory locks
    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as ex:
        list(ex.map(lambda i: database.db_log_audit(event_type=f"mysql_conc_{i}", actor_username="lock_adm", outcome="success"), range(8)))
    assert database.db_verify_audit_chain()["ok"] is True
