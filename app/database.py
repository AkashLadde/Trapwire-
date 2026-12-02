"""
TRAPWIRE — Database Persistence Engine (MySQL Primary, Non-Prod SQLite Fallback Only)
====================================================================================
Production environments MUST connect to an explicitly configured MySQL instance
and fail closed (DatabaseUnavailableError) rather than falling back to local SQLite.
SQLite is strictly limited to explicit development and test modes.
"""

import hashlib
import hmac
import json
import os
import queue
import sqlite3
import threading
import time
import uuid
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Dict, List, Optional

from app import security

try:
    import pymysql
    import pymysql.cursors
    HAVE_PYMYSQL = True
except ImportError:
    HAVE_PYMYSQL = False


class DatabaseUnavailableError(RuntimeError):
    """Raised when the required database engine is misconfigured or unreachable."""


def _load_dotenv() -> None:
    """Load key=value pairs from .env if present without overriding existing env vars."""
    env_path = Path(__file__).resolve().parent.parent / ".env"
    if not env_path.is_file():
        return
    try:
        for raw in env_path.read_text(encoding="utf-8").splitlines():
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, val = line.split("=", 1)
            key = key.strip()
            val = val.strip().strip('"').strip("'")
            if key:
                os.environ.setdefault(key, val)
    except OSError:
        pass


_load_dotenv()

MYSQL_HOST = os.getenv("MYSQL_HOST", "localhost")
MYSQL_PORT = int(os.getenv("MYSQL_PORT", "3306"))
MYSQL_USER = os.getenv("MYSQL_USER", "root")
MYSQL_PASSWORD = os.getenv("MYSQL_PASSWORD", "")
MYSQL_DATABASE = os.getenv("MYSQL_DATABASE", "trapwire_db")

DB_PATH = str(Path(__file__).resolve().parent.parent / "trapwire.db")
DB_ENGINE = "uninitialized"  # "mysql" | "sqlite"

_MYSQL_POOL: queue.Queue = queue.Queue(maxsize=12)
_POOL_LOCK = threading.Lock()
_POOL_KEY: Optional[tuple] = None
_MYSQL_SCHEMA_LOCK = threading.Lock()
_MYSQL_SCHEMA_KEY: Optional[tuple] = None
_AUDIT_LOCK = threading.Lock()


def is_sqlite_fallback_allowed() -> bool:
    """Forbid local SQLite fallback in production unless running explicit dev/test."""
    if security.is_production():
        return False
    return os.getenv("TRAPWIRE_FORCE_MYSQL", "0") != "1"


def _effective_mysql_params() -> dict[str, Any]:
    host = (os.getenv("MYSQL_HOST") or MYSQL_HOST or "").strip()
    port_raw = (os.getenv("MYSQL_PORT") or str(MYSQL_PORT or 3306)).strip()
    user = (os.getenv("MYSQL_USER") or MYSQL_USER or "").strip()
    password = os.getenv("MYSQL_PASSWORD") if "MYSQL_PASSWORD" in os.environ else MYSQL_PASSWORD
    database = (os.getenv("MYSQL_DATABASE") or MYSQL_DATABASE or "").strip()
    return {
        "host": host,
        "port": int(port_raw),
        "user": user,
        "password": password,
        "database": database,
        "ssl_ca": os.getenv("MYSQL_SSL_CA", "").strip(),
        "ssl_flag": os.getenv("MYSQL_SSL", "").strip().lower(),
        "verify_identity": os.getenv("MYSQL_SSL_VERIFY_IDENTITY", "true").strip().lower() not in ("0", "false", "no"),
    }


def _drain_mysql_pool() -> None:
    while True:
        try:
            conn, _ts = _MYSQL_POOL.get_nowait()
            try:
                conn.close()
            except Exception:
                pass
        except queue.Empty:
            break


def get_mysql_connection():
    """Return a PyMySQL DictCursor connection with timeouts & optional TLS verification, or None if unreachable."""
    if not HAVE_PYMYSQL:
        return None
    cfg = _effective_mysql_params()
    if not cfg["host"] or not cfg["user"] or not cfg["database"]:
        return None
    if security.is_production() and not cfg["password"]:
        return None
    conn = None
    try:
        safe_db = security.validate_sql_identifier(cfg["database"])
        connect_kwargs: Dict[str, Any] = {
            "host": cfg["host"],
            "port": cfg["port"],
            "user": cfg["user"],
            "password": cfg["password"],
            "charset": "utf8mb4",
            "cursorclass": pymysql.cursors.DictCursor,
            "connect_timeout": 3,
            "read_timeout": 5,
            "write_timeout": 5,
            "autocommit": False,
        }
        if cfg["ssl_ca"]:
            if not os.path.isfile(cfg["ssl_ca"]):
                raise DatabaseUnavailableError("Configured MYSQL_SSL_CA certificate file does not exist.")
            connect_kwargs["ssl_ca"] = cfg["ssl_ca"]
            connect_kwargs["ssl_verify_cert"] = True
            connect_kwargs["ssl_verify_identity"] = cfg["verify_identity"]
        elif cfg["ssl_flag"] in ("1", "true", "yes", "required"):
            connect_kwargs["ssl_verify_cert"] = True
            connect_kwargs["ssl_verify_identity"] = cfg["verify_identity"]

        conn = pymysql.connect(**connect_kwargs)
        with conn.cursor() as cursor:
            cursor.execute(
                f"CREATE DATABASE IF NOT EXISTS `{safe_db}` "
                "CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci"
            )
        conn.select_db(safe_db)
        return conn
    except DatabaseUnavailableError:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass
        raise
    except Exception:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass
        return None


_DEFAULT_GET_MYSQL = get_mysql_connection


def _checkout_mysql_connection():
    global _POOL_KEY
    if get_mysql_connection is not _DEFAULT_GET_MYSQL:
        return get_mysql_connection(), False
    cfg = _effective_mysql_params()
    key = (cfg["host"], cfg["port"], cfg["user"], cfg["database"], cfg["ssl_ca"], cfg["ssl_flag"])
    with _POOL_LOCK:
        if _POOL_KEY != key:
            _drain_mysql_pool()
            _POOL_KEY = key
    now = time.time()
    while True:
        try:
            conn, created_at = _MYSQL_POOL.get_nowait()
        except queue.Empty:
            break
        if now - created_at > 300:
            try:
                conn.close()
            except Exception:
                pass
            continue
        try:
            conn.ping(reconnect=False)
            return conn, True
        except Exception:
            try:
                conn.close()
            except Exception:
                pass
    return get_mysql_connection(), True


def _return_mysql_connection(conn, poolable: bool, broken: bool = False) -> None:
    if conn is None:
        return
    if not poolable or broken:
        try:
            conn.close()
        except Exception:
            pass
        return
    try:
        conn.rollback()
        _MYSQL_POOL.put_nowait((conn, time.time()))
    except Exception:
        try:
            conn.close()
        except Exception:
            pass


def get_sqlite_connection() -> sqlite3.Connection:
    """Return a short-lived SQLite connection ONLY in non-production dev/test mode."""
    if not is_sqlite_fallback_allowed():
        raise DatabaseUnavailableError(
            "SQLite fallback is disabled in production; MySQL connectivity is required."
        )
    conn = sqlite3.connect(DB_PATH, check_same_thread=False, timeout=5.0)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("PRAGMA busy_timeout = 5000")
    except Exception:
        pass
    return conn


@contextmanager
def _db_cursor(commit: bool = False, immediate: bool = False):
    """Yield (engine, cursor) cleanly. Production fails closed rather than falling back to SQLite."""
    global DB_ENGINE
    if DB_ENGINE == "mysql" or not is_sqlite_fallback_allowed():
        if not is_sqlite_fallback_allowed() and get_mysql_connection is _DEFAULT_GET_MYSQL:
            cfg = _effective_mysql_params()
            skey = (cfg["host"], cfg["port"], cfg["database"])
            if _MYSQL_SCHEMA_KEY != skey:
                with _MYSQL_SCHEMA_LOCK:
                    if _MYSQL_SCHEMA_KEY != skey:
                        init_db()
        conn, poolable = _checkout_mysql_connection()
        if conn is not None:
            broken = False
            try:
                with conn.cursor() as cur:
                    yield "mysql", cur
                if commit:
                    conn.commit()
                else:
                    conn.rollback()
                return
            except Exception:
                broken = True
                try:
                    conn.rollback()
                except Exception:
                    pass
                raise
            finally:
                _return_mysql_connection(conn, poolable, broken=broken)
        if not is_sqlite_fallback_allowed():
            raise DatabaseUnavailableError(
                "Primary MySQL database unavailable; failing closed in production mode."
            )

    conn = get_sqlite_connection()
    try:
        if immediate and commit:
            conn.execute("BEGIN IMMEDIATE")
        cur = conn.cursor()
        yield "sqlite", cur
        if commit:
            conn.commit()
    except Exception:
        try:
            conn.rollback()
        except Exception:
            pass
        raise
    finally:
        conn.close()


def db_health_check() -> Dict[str, Any]:
    """Actively probe DB connectivity without leaking credentials or stack traces."""
    global DB_ENGINE
    try:
        if not is_sqlite_fallback_allowed() and get_mysql_connection is _DEFAULT_GET_MYSQL:
            cfg = _effective_mysql_params()
            skey = (cfg["host"], cfg["port"], cfg["database"])
            if _MYSQL_SCHEMA_KEY != skey:
                with _MYSQL_SCHEMA_LOCK:
                    if _MYSQL_SCHEMA_KEY != skey:
                        init_db()
        with _db_cursor(commit=False) as (eng, cur):
            cur.execute("SELECT 1 AS ok")
            row = cur.fetchone()
            ok = bool(row and row["ok"] == 1)
            return {
                "ok": ok,
                "engine": eng,
                "sqlite_fallback_allowed": is_sqlite_fallback_allowed(),
            }
    except Exception:
        eng_name = "mysql" if not is_sqlite_fallback_allowed() else DB_ENGINE
        return {
            "ok": False,
            "engine": eng_name,
            "sqlite_fallback_allowed": is_sqlite_fallback_allowed(),
        }


def init_db() -> None:
    """Initialize schema in MySQL (mandatory in prod) or SQLite (explicit dev/test only)."""
    global DB_ENGINE, _MYSQL_SCHEMA_KEY
    cfg = _effective_mysql_params()
    if not is_sqlite_fallback_allowed():
        DB_ENGINE = "mysql"
    mysql_conn = get_mysql_connection()
    if mysql_conn is not None:
        DB_ENGINE = "mysql"
        print(f"[DATABASE] Connected cleanly to MySQL engine (database={cfg['database']}).")
        try:
            with mysql_conn.cursor() as cursor:
                cursor.execute("""
                CREATE TABLE IF NOT EXISTS `orders` (
                    `id` INT AUTO_INCREMENT PRIMARY KEY,
                    `order_id` VARCHAR(32) NOT NULL UNIQUE,
                    `customer_name` VARCHAR(128) NOT NULL,
                    `phone` VARCHAR(32),
                    `email` VARCHAR(128),
                    `aadhaar` VARCHAR(32),
                    `pan` VARCHAR(32),
                    `address` TEXT,
                    `card_last4` VARCHAR(16),
                    `item` VARCHAR(128),
                    `order_value` DECIMAL(10, 2),
                    `status` VARCHAR(32) DEFAULT 'Pending',
                    `created_at` TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
                """)
                cursor.execute("""
                CREATE TABLE IF NOT EXISTS `alerts` (
                    `id` VARCHAR(32) PRIMARY KEY,
                    `message` TEXT NOT NULL,
                    `level` VARCHAR(16) NOT NULL,
                    `timestamp` DOUBLE NOT NULL,
                    `meta_json` TEXT
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
                """)
                cursor.execute("""
                CREATE TABLE IF NOT EXISTS `incidents` (
                    `incident_id` VARCHAR(32) PRIMARY KEY,
                    `attacker_ip` VARCHAR(64),
                    `attacker_isp` VARCHAR(128),
                    `attacker_location` VARCHAR(128),
                    `detected_at` DOUBLE,
                    `status` VARCHAR(32),
                    `stage` VARCHAR(32),
                    `ack_number` VARCHAR(64),
                    `severity` VARCHAR(16) DEFAULT 'high',
                    `incident_status` VARCHAR(32) DEFAULT 'OPEN',
                    `assigned_to` VARCHAR(128),
                    `notes` TEXT,
                    `authorized_by` VARCHAR(128),
                    `authorized_at` DOUBLE
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
                """)
                cursor.execute("""
                CREATE TABLE IF NOT EXISTS `canary_hits` (
                    `id` INT AUTO_INCREMENT PRIMARY KEY,
                    `token` VARCHAR(96) NOT NULL,
                    `ip` VARCHAR(64),
                    `isp` VARCHAR(128),
                    `city` VARCHAR(64),
                    `country` VARCHAR(64),
                    `user_agent` TEXT,
                    `screen` VARCHAR(32),
                    `timezone` VARCHAR(64),
                    `language` VARCHAR(32),
                    `platform` VARCHAR(64),
                    `cores` VARCHAR(32),
                    `triggered_at` DOUBLE
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
                """)
                cursor.execute("""
                CREATE TABLE IF NOT EXISTS `submitted_reports` (
                    `id` INT AUTO_INCREMENT PRIMARY KEY,
                    `incident_id` VARCHAR(32) NOT NULL,
                    `stage` VARCHAR(32) NOT NULL,
                    `filename` VARCHAR(255) NOT NULL,
                    `ack_number` VARCHAR(64) NOT NULL UNIQUE,
                    `ack_status` VARCHAR(32) NOT NULL,
                    `attacker_ip` VARCHAR(64),
                    `attacker_isp` VARCHAR(128),
                    `detected_at` DOUBLE,
                    `submitted_at` DOUBLE NOT NULL,
                    `authorized_by` VARCHAR(128),
                    `authorization_status` VARCHAR(32) DEFAULT 'PENDING_REVIEW',
                    `filing_notes` TEXT
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
                """)
                cursor.execute("""
                CREATE TABLE IF NOT EXISTS `users` (
                    `id` INT AUTO_INCREMENT PRIMARY KEY,
                    `username` VARCHAR(64) UNIQUE,
                    `name` VARCHAR(128) NOT NULL,
                    `email` VARCHAR(128) NOT NULL UNIQUE,
                    `role` VARCHAR(64) DEFAULT 'Viewer',
                    `dept` VARCHAR(64) DEFAULT 'Operations',
                    `status` VARCHAR(32) DEFAULT 'Active',
                    `password_hash` VARCHAR(255),
                    `mfa_enabled` TINYINT(1) DEFAULT 0,
                    `mfa_secret_enc` TEXT,
                    `recovery_hashes_json` TEXT,
                    `email_verified` TINYINT(1) DEFAULT 0,
                    `failed_attempts` INT DEFAULT 0,
                    `locked_until` DOUBLE DEFAULT 0,
                    `last_login_at` DOUBLE,
                    `password_changed_at` DOUBLE,
                    `must_rotate_password` TINYINT(1) DEFAULT 0,
                    `last_totp_step` BIGINT DEFAULT 0,
                    `created_by` VARCHAR(128),
                    `created_at` TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
                """)
                cursor.execute("""
                CREATE TABLE IF NOT EXISTS `projects` (
                    `id` INT AUTO_INCREMENT PRIMARY KEY,
                    `name` VARCHAR(128) NOT NULL,
                    `client` VARCHAR(128) NOT NULL,
                    `owner` VARCHAR(128) NOT NULL,
                    `deadline` VARCHAR(32),
                    `budget` DECIMAL(12, 2) DEFAULT 0,
                    `progress` INT DEFAULT 0,
                    `status` VARCHAR(32) DEFAULT 'Planning',
                    `created_at` TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
                """)
                cursor.execute("""
                CREATE TABLE IF NOT EXISTS `sms_audit` (
                    `id` INT AUTO_INCREMENT PRIMARY KEY,
                    `recipient` VARCHAR(32) NOT NULL,
                    `message` TEXT NOT NULL,
                    `status` VARCHAR(32) DEFAULT 'DISPATCHED',
                    `sent_at` DOUBLE NOT NULL
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
                """)
                cursor.execute("""
                CREATE TABLE IF NOT EXISTS `sessions` (
                    `session_id_hash` VARCHAR(64) PRIMARY KEY,
                    `user_id` INT,
                    `username` VARCHAR(64),
                    `email` VARCHAR(128),
                    `role` VARCHAR(64),
                    `csrf_token` VARCHAR(128) NOT NULL,
                    `ip_address` VARCHAR(64),
                    `user_agent` VARCHAR(255),
                    `mfa_verified` TINYINT(1) DEFAULT 0,
                    `reauth_at` DOUBLE DEFAULT 0,
                    `created_at` DOUBLE NOT NULL,
                    `last_seen_at` DOUBLE NOT NULL,
                    `expires_at` DOUBLE NOT NULL,
                    `revoked_at` DOUBLE DEFAULT NULL,
                    `revoked_reason` VARCHAR(128),
                    INDEX `idx_sessions_user` (`user_id`, `revoked_at`, `expires_at`),
                    CONSTRAINT `fk_sessions_user` FOREIGN KEY (`user_id`) REFERENCES `users`(`id`) ON DELETE CASCADE
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
                """)
                cursor.execute("""
                CREATE TABLE IF NOT EXISTS `security_tokens` (
                    `token_hash` VARCHAR(64) PRIMARY KEY,
                    `user_id` INT NOT NULL,
                    `purpose` VARCHAR(32) NOT NULL,
                    `created_at` DOUBLE NOT NULL,
                    `expires_at` DOUBLE NOT NULL,
                    `used_at` DOUBLE DEFAULT NULL,
                    `requested_ip` VARCHAR(64),
                    INDEX `idx_sec_tokens_user` (`user_id`, `purpose`),
                    CONSTRAINT `fk_sec_tokens_user` FOREIGN KEY (`user_id`) REFERENCES `users`(`id`) ON DELETE CASCADE
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
                """)
                cursor.execute("""
                CREATE TABLE IF NOT EXISTS `audit_logs` (
                    `id` INT AUTO_INCREMENT PRIMARY KEY,
                    `correlation_id` VARCHAR(64),
                    `actor_username` VARCHAR(64),
                    `actor_role` VARCHAR(64),
                    `event_type` VARCHAR(64) NOT NULL,
                    `severity` VARCHAR(16) DEFAULT 'info',
                    `target` VARCHAR(128),
                    `outcome` VARCHAR(32) NOT NULL,
                    `ip_address` VARCHAR(64),
                    `details_json` TEXT,
                    `prev_hash` VARCHAR(64),
                    `entry_hash` VARCHAR(64),
                    `created_at` DOUBLE NOT NULL,
                    INDEX `idx_audit_created` (`created_at`),
                    INDEX `idx_audit_event` (`event_type`)
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
                """)
                cursor.execute("""
                CREATE TABLE IF NOT EXISTS `canary_tokens` (
                    `token` VARCHAR(96) PRIMARY KEY,
                    `created_by` VARCHAR(128),
                    `purpose` VARCHAR(128),
                    `created_at` DOUBLE NOT NULL,
                    `expires_at` DOUBLE NOT NULL,
                    `revoked_at` DOUBLE DEFAULT NULL,
                    `hit_count` INT DEFAULT 0,
                    `last_hit_at` DOUBLE DEFAULT NULL
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
                """)
                cursor.execute("""
                CREATE TABLE IF NOT EXISTS `rate_limit_events` (
                    `id` INT AUTO_INCREMENT PRIMARY KEY,
                    `bucket` VARCHAR(64) NOT NULL,
                    `client_key` VARCHAR(128) NOT NULL,
                    `ip_address` VARCHAR(64),
                    `endpoint` VARCHAR(128),
                    `created_at` DOUBLE NOT NULL,
                    INDEX `idx_rl_events_created` (`created_at`)
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
                """)
                cursor.execute("""
                CREATE TABLE IF NOT EXISTS `rate_limit_hits` (
                    `id` INT AUTO_INCREMENT PRIMARY KEY,
                    `bucket` VARCHAR(64) NOT NULL,
                    `client_key` VARCHAR(128) NOT NULL,
                    `created_at` DOUBLE NOT NULL,
                    INDEX `idx_rl_hits_lookup` (`bucket`, `client_key`, `created_at`)
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
                """)
                cursor.execute("""
                CREATE TABLE IF NOT EXISTS `hardware_devices` (
                    `device_id` VARCHAR(64) PRIMARY KEY,
                    `device_name` VARCHAR(128) NOT NULL,
                    `org_id` VARCHAR(64) DEFAULT 'default',
                    `token_hash` VARCHAR(64) NOT NULL,
                    `token_prefix` VARCHAR(16),
                    `status` VARCHAR(24) DEFAULT 'ACTIVE',
                    `allowed_ip` VARCHAR(64) DEFAULT '',
                    `last_seen_at` DOUBLE DEFAULT NULL,
                    `created_by` VARCHAR(128),
                    `created_at` DOUBLE NOT NULL,
                    `rotated_at` DOUBLE DEFAULT NULL,
                    `revoked_at` DOUBLE DEFAULT NULL
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
                """)
                cursor.execute("""
                CREATE TABLE IF NOT EXISTS `hardware_nonces` (
                    `nonce_hash` VARCHAR(64) PRIMARY KEY,
                    `device_id` VARCHAR(64) NOT NULL,
                    `created_at` DOUBLE NOT NULL,
                    `expires_at` DOUBLE NOT NULL,
                    INDEX `idx_hw_nonces_exp` (`device_id`, `expires_at`),
                    CONSTRAINT `fk_hw_nonces_dev` FOREIGN KEY (`device_id`) REFERENCES `hardware_devices`(`device_id`) ON DELETE CASCADE
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
                """)
                cursor.execute("""
                CREATE TABLE IF NOT EXISTS `privacy_requests` (
                    `id` INT AUTO_INCREMENT PRIMARY KEY,
                    `request_id` VARCHAR(32) UNIQUE,
                    `request_type` VARCHAR(32) NOT NULL,
                    `subject_email` VARCHAR(128),
                    `subject_order_id` VARCHAR(32),
                    `status` VARCHAR(32) DEFAULT 'OPEN',
                    `details` TEXT,
                    `submitted_by` VARCHAR(128),
                    `reviewed_by` VARCHAR(128),
                    `created_at` DOUBLE NOT NULL,
                    `updated_at` DOUBLE
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
                """)
                cursor.execute("""
                CREATE TABLE IF NOT EXISTS `system_settings` (
                    `setting_key` VARCHAR(64) PRIMARY KEY,
                    `setting_value` TEXT NOT NULL,
                    `updated_by` VARCHAR(128),
                    `updated_at` DOUBLE NOT NULL
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
                """)
                _migrate_schema(cursor, "mysql")
            mysql_conn.commit()
            _MYSQL_SCHEMA_KEY = (cfg["host"], cfg["port"], cfg["database"])
            return
        except Exception as e:
            print("[DATABASE ERROR] MySQL schema initialization failed.")
            if not is_sqlite_fallback_allowed():
                raise DatabaseUnavailableError("MySQL schema initialization failed in production mode.") from e
        finally:
            mysql_conn.close()

    if not is_sqlite_fallback_allowed():
        raise DatabaseUnavailableError(
            "MySQL server unreachable or unconfigured; SQLite fallback is prohibited in production."
        )

    DB_ENGINE = "sqlite"
    print("[DATABASE] MySQL unreachable in non-prod mode; using local SQLite Engine.")
    conn = get_sqlite_connection()
    try:
        c = conn.cursor()
        c.execute("""
        CREATE TABLE IF NOT EXISTS orders (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            order_id TEXT NOT NULL UNIQUE,
            customer_name TEXT NOT NULL,
            phone TEXT,
            email TEXT,
            aadhaar TEXT,
            pan TEXT,
            address TEXT,
            card_last4 TEXT,
            item TEXT,
            order_value REAL,
            status TEXT DEFAULT 'Pending',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
        """)
        c.execute("""
        CREATE TABLE IF NOT EXISTS alerts (
            id TEXT PRIMARY KEY,
            message TEXT NOT NULL,
            level TEXT NOT NULL,
            timestamp REAL NOT NULL,
            meta_json TEXT
        );
        """)
        c.execute("""
        CREATE TABLE IF NOT EXISTS incidents (
            incident_id TEXT PRIMARY KEY,
            attacker_ip TEXT,
            attacker_isp TEXT,
            attacker_location TEXT,
            detected_at REAL,
            status TEXT,
            stage TEXT,
            ack_number TEXT,
            severity TEXT DEFAULT 'high',
            incident_status TEXT DEFAULT 'OPEN',
            assigned_to TEXT,
            notes TEXT,
            authorized_by TEXT,
            authorized_at REAL
        );
        """)
        c.execute("""
        CREATE TABLE IF NOT EXISTS canary_hits (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            token TEXT NOT NULL,
            ip TEXT,
            isp TEXT,
            city TEXT,
            country TEXT,
            user_agent TEXT,
            screen TEXT,
            timezone TEXT,
            language TEXT,
            platform TEXT,
            cores TEXT,
            triggered_at REAL
        );
        """)
        c.execute("""
        CREATE TABLE IF NOT EXISTS submitted_reports (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            incident_id TEXT NOT NULL,
            stage TEXT NOT NULL,
            filename TEXT NOT NULL,
            ack_number TEXT NOT NULL UNIQUE,
            ack_status TEXT NOT NULL,
            attacker_ip TEXT,
            attacker_isp TEXT,
            detected_at REAL,
            submitted_at REAL NOT NULL,
            authorized_by TEXT,
            authorization_status TEXT DEFAULT 'PENDING_REVIEW',
            filing_notes TEXT
        );
        """)
        c.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT,
            name TEXT NOT NULL,
            email TEXT NOT NULL UNIQUE,
            role TEXT DEFAULT 'Viewer',
            dept TEXT DEFAULT 'Operations',
            status TEXT DEFAULT 'Active',
            password_hash TEXT,
            mfa_enabled INTEGER DEFAULT 0,
            mfa_secret_enc TEXT,
            recovery_hashes_json TEXT,
            email_verified INTEGER DEFAULT 0,
            failed_attempts INTEGER DEFAULT 0,
            locked_until REAL DEFAULT 0,
            last_login_at REAL,
            password_changed_at REAL,
            must_rotate_password INTEGER DEFAULT 0,
            last_totp_step INTEGER DEFAULT 0,
            created_by TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
        """)
        c.execute("""
        CREATE TABLE IF NOT EXISTS projects (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            client TEXT NOT NULL,
            owner TEXT NOT NULL,
            deadline TEXT,
            budget REAL DEFAULT 0,
            progress INTEGER DEFAULT 0,
            status TEXT DEFAULT 'Planning',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
        """)
        c.execute("""
        CREATE TABLE IF NOT EXISTS sms_audit (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            recipient TEXT NOT NULL,
            message TEXT NOT NULL,
            status TEXT DEFAULT 'DISPATCHED',
            sent_at REAL NOT NULL
        );
        """)
        c.execute("""
        CREATE TABLE IF NOT EXISTS sessions (
            session_id_hash TEXT PRIMARY KEY,
            user_id INTEGER,
            username TEXT,
            email TEXT,
            role TEXT,
            csrf_token TEXT NOT NULL,
            ip_address TEXT,
            user_agent TEXT,
            mfa_verified INTEGER DEFAULT 0,
            reauth_at REAL DEFAULT 0,
            created_at REAL NOT NULL,
            last_seen_at REAL NOT NULL,
            expires_at REAL NOT NULL,
            revoked_at REAL DEFAULT NULL,
            revoked_reason TEXT,
            FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
        );
        """)
        c.execute("""
        CREATE TABLE IF NOT EXISTS security_tokens (
            token_hash TEXT PRIMARY KEY,
            user_id INTEGER NOT NULL,
            purpose TEXT NOT NULL,
            created_at REAL NOT NULL,
            expires_at REAL NOT NULL,
            used_at REAL DEFAULT NULL,
            requested_ip TEXT,
            FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
        );
        """)
        c.execute("""
        CREATE TABLE IF NOT EXISTS audit_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            correlation_id TEXT,
            actor_username TEXT,
            actor_role TEXT,
            event_type TEXT NOT NULL,
            severity TEXT DEFAULT 'info',
            target TEXT,
            outcome TEXT NOT NULL,
            ip_address TEXT,
            details_json TEXT,
            prev_hash TEXT,
            entry_hash TEXT,
            created_at REAL NOT NULL
        );
        """)
        c.execute("""
        CREATE TABLE IF NOT EXISTS canary_tokens (
            token TEXT PRIMARY KEY,
            created_by TEXT,
            purpose TEXT,
            created_at REAL NOT NULL,
            expires_at REAL NOT NULL,
            revoked_at REAL DEFAULT NULL,
            hit_count INTEGER DEFAULT 0,
            last_hit_at REAL DEFAULT NULL
        );
        """)
        c.execute("""
        CREATE TABLE IF NOT EXISTS rate_limit_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            bucket TEXT NOT NULL,
            client_key TEXT NOT NULL,
            ip_address TEXT,
            endpoint TEXT,
            created_at REAL NOT NULL
        );
        """)
        c.execute("""
        CREATE TABLE IF NOT EXISTS rate_limit_hits (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            bucket TEXT NOT NULL,
            client_key TEXT NOT NULL,
            created_at REAL NOT NULL
        );
        """)
        c.execute("""
        CREATE TABLE IF NOT EXISTS hardware_devices (
            device_id TEXT PRIMARY KEY,
            device_name TEXT NOT NULL,
            org_id TEXT DEFAULT 'default',
            token_hash TEXT NOT NULL,
            token_prefix TEXT,
            status TEXT DEFAULT 'ACTIVE',
            allowed_ip TEXT DEFAULT '',
            last_seen_at REAL DEFAULT NULL,
            created_by TEXT,
            created_at REAL NOT NULL,
            rotated_at REAL DEFAULT NULL,
            revoked_at REAL DEFAULT NULL
        );
        """)
        c.execute("""
        CREATE TABLE IF NOT EXISTS hardware_nonces (
            nonce_hash TEXT PRIMARY KEY,
            device_id TEXT NOT NULL,
            created_at REAL NOT NULL,
            expires_at REAL NOT NULL,
            FOREIGN KEY (device_id) REFERENCES hardware_devices(device_id) ON DELETE CASCADE
        );
        """)
        c.execute("""
        CREATE TABLE IF NOT EXISTS privacy_requests (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            request_id TEXT UNIQUE,
            request_type TEXT NOT NULL,
            subject_email TEXT,
            subject_order_id TEXT,
            status TEXT DEFAULT 'OPEN',
            details TEXT,
            submitted_by TEXT,
            reviewed_by TEXT,
            created_at REAL NOT NULL,
            updated_at REAL
        );
        """)
        c.execute("""
        CREATE TABLE IF NOT EXISTS system_settings (
            setting_key TEXT PRIMARY KEY,
            setting_value TEXT NOT NULL,
            updated_by TEXT,
            updated_at REAL NOT NULL
        );
        """)
        _migrate_schema(c, "sqlite")
        for idx_sql in (
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_users_username ON users(username)",
            "CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id, revoked_at, expires_at)",
            "CREATE INDEX IF NOT EXISTS idx_sec_tokens_user ON security_tokens(user_id, purpose)",
            "CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_logs(created_at)",
            "CREATE INDEX IF NOT EXISTS idx_rl_hits_lookup ON rate_limit_hits(bucket, client_key, created_at)",
            "CREATE INDEX IF NOT EXISTS idx_hw_nonces_exp ON hardware_nonces(device_id, expires_at)",
        ):
            try:
                c.execute(idx_sql)
            except Exception:
                pass
        conn.commit()
    finally:
        conn.close()


_SCHEMA_ADDITIONS = {
    "orders": [
        ("phone", "VARCHAR(32)", "TEXT"),
        ("email", "VARCHAR(128)", "TEXT"),
        ("aadhaar", "VARCHAR(32)", "TEXT"),
        ("pan", "VARCHAR(32)", "TEXT"),
        ("address", "TEXT", "TEXT"),
        ("card_last4", "VARCHAR(16)", "TEXT"),
        ("item", "VARCHAR(128)", "TEXT"),
        ("order_value", "DECIMAL(10, 2) DEFAULT 0", "REAL DEFAULT 0"),
        ("status", "VARCHAR(32) DEFAULT 'Pending'", "TEXT DEFAULT 'Pending'"),
    ],
    "users": [
        ("username", "VARCHAR(64) UNIQUE", "TEXT"),
        ("role", "VARCHAR(64) DEFAULT 'Viewer'", "TEXT DEFAULT 'Viewer'"),
        ("dept", "VARCHAR(64) DEFAULT 'Operations'", "TEXT DEFAULT 'Operations'"),
        ("status", "VARCHAR(32) DEFAULT 'Active'", "TEXT DEFAULT 'Active'"),
        ("password_hash", "VARCHAR(255)", "TEXT"),
        ("mfa_enabled", "TINYINT(1) DEFAULT 0", "INTEGER DEFAULT 0"),
        ("mfa_secret_enc", "TEXT", "TEXT"),
        ("recovery_hashes_json", "TEXT", "TEXT"),
        ("email_verified", "TINYINT(1) DEFAULT 0", "INTEGER DEFAULT 0"),
        ("failed_attempts", "INT DEFAULT 0", "INTEGER DEFAULT 0"),
        ("locked_until", "DOUBLE DEFAULT 0", "REAL DEFAULT 0"),
        ("last_login_at", "DOUBLE", "REAL"),
        ("password_changed_at", "DOUBLE", "REAL"),
        ("must_rotate_password", "TINYINT(1) DEFAULT 0", "INTEGER DEFAULT 0"),
        ("last_totp_step", "BIGINT DEFAULT 0", "INTEGER DEFAULT 0"),
        ("created_by", "VARCHAR(128)", "TEXT"),
    ],
    "audit_logs": [
        ("prev_hash", "VARCHAR(64)", "TEXT"),
        ("entry_hash", "VARCHAR(64)", "TEXT"),
    ],
    "alerts": [
        ("meta_json", "TEXT", "TEXT"),
    ],
    "incidents": [
        ("attacker_isp", "VARCHAR(128)", "TEXT"),
        ("attacker_location", "VARCHAR(128)", "TEXT"),
        ("status", "VARCHAR(32)", "TEXT"),
        ("stage", "VARCHAR(32)", "TEXT"),
        ("ack_number", "VARCHAR(64)", "TEXT"),
        ("severity", "VARCHAR(16) DEFAULT 'high'", "TEXT DEFAULT 'high'"),
        ("incident_status", "VARCHAR(32) DEFAULT 'OPEN'", "TEXT DEFAULT 'OPEN'"),
        ("assigned_to", "VARCHAR(128)", "TEXT"),
        ("notes", "TEXT", "TEXT"),
        ("authorized_by", "VARCHAR(128)", "TEXT"),
        ("authorized_at", "DOUBLE", "REAL"),
    ],
    "canary_hits": [
        ("city", "VARCHAR(64)", "TEXT"),
        ("country", "VARCHAR(64)", "TEXT"),
        ("screen", "VARCHAR(32)", "TEXT"),
        ("timezone", "VARCHAR(64)", "TEXT"),
        ("language", "VARCHAR(32)", "TEXT"),
        ("platform", "VARCHAR(64)", "TEXT"),
        ("cores", "VARCHAR(32)", "TEXT"),
    ],
    "submitted_reports": [
        ("attacker_ip", "VARCHAR(64)", "TEXT"),
        ("attacker_isp", "VARCHAR(128)", "TEXT"),
        ("detected_at", "DOUBLE", "REAL"),
        ("authorized_by", "VARCHAR(128)", "TEXT"),
        ("authorization_status", "VARCHAR(32) DEFAULT 'PENDING_REVIEW'", "TEXT DEFAULT 'PENDING_REVIEW'"),
        ("filing_notes", "TEXT", "TEXT"),
    ],
}


def _migrate_schema(cur, engine: str) -> None:
    """Safely add newly introduced columns to pre-existing tables."""
    for table, cols in _SCHEMA_ADDITIONS.items():
        if engine == "mysql":
            cur.execute(f"SHOW COLUMNS FROM `{table}`")
            existing = {r["Field"] for r in cur.fetchall()}
            for col, mysql_def, _sqlite_def in cols:
                if col not in existing:
                    cur.execute(f"ALTER TABLE `{table}` ADD COLUMN `{col}` {mysql_def}")
        else:
            cur.execute(f"PRAGMA table_info({table})")
            existing = {r["name"] for r in cur.fetchall()}
            for col, _mysql_def, sqlite_def in cols:
                if col not in existing:
                    cur.execute(f"ALTER TABLE {table} ADD COLUMN {col} {sqlite_def}")


# ------------------------------------------------------------------ alerts --
def db_save_alert(alert: Dict[str, Any]) -> None:
    meta_json = json.dumps(alert.get("meta", {}))
    with _db_cursor(commit=True) as (eng, cur):
        if eng == "mysql":
            cur.execute(
                "INSERT INTO alerts (id, message, level, timestamp, meta_json) "
                "VALUES (%s, %s, %s, %s, %s) "
                "ON DUPLICATE KEY UPDATE message=%s, level=%s, meta_json=%s",
                (
                    alert["id"], alert["message"], alert["level"],
                    alert["timestamp"], meta_json,
                    alert["message"], alert["level"], meta_json,
                ),
            )
        else:
            cur.execute(
                "INSERT OR REPLACE INTO alerts (id, message, level, timestamp, meta_json) "
                "VALUES (?, ?, ?, ?, ?)",
                (alert["id"], alert["message"], alert["level"], alert["timestamp"], meta_json),
            )


def db_get_alerts(limit: int = 100) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    try:
        with _db_cursor(commit=False) as (eng, cur):
            ph = "%s" if eng == "mysql" else "?"
            cur.execute(
                f"SELECT id, message, level, timestamp, meta_json FROM alerts "
                f"ORDER BY timestamp ASC LIMIT {ph}",
                (limit,),
            )
            for r in cur.fetchall():
                try:
                    meta = json.loads(r["meta_json"] or "{}")
                except Exception:
                    meta = {}
                rows.append({
                    "id": r["id"],
                    "message": r["message"],
                    "level": r["level"],
                    "timestamp": float(r["timestamp"]),
                    "meta": meta,
                })
    except Exception as e:
        print(f"[DB] Error loading alerts: {e}")
    return rows


# --------------------------------------------------------------- incidents --
def db_save_incident(breach: Dict[str, Any], stage: str = "preliminary", ack_number: str = "") -> None:
    inc_id = breach.get("incident_id")
    if not inc_id:
        return
    ip = breach.get("download_ip") or breach.get("attacker_ip") or ""
    isp = breach.get("download_isp") or breach.get("attacker_isp") or ""
    loc = breach.get("attacker_location") or ""
    detected_at = float(breach.get("detected_at") or time.time())
    with _db_cursor(commit=True) as (eng, cur):
        if eng == "mysql":
            cur.execute(
                "INSERT INTO incidents (incident_id, attacker_ip, attacker_isp, attacker_location, "
                "detected_at, status, stage, ack_number) VALUES (%s, %s, %s, %s, %s, %s, %s, %s) "
                "ON DUPLICATE KEY UPDATE attacker_ip=%s, attacker_isp=%s, attacker_location=%s, "
                "status=%s, stage=%s, ack_number=%s",
                (
                    inc_id, ip, isp, loc, detected_at, "OPEN", stage, ack_number,
                    ip, isp, loc, "OPEN", stage, ack_number,
                ),
            )
        else:
            cur.execute(
                "INSERT OR REPLACE INTO incidents (incident_id, attacker_ip, attacker_isp, "
                "attacker_location, detected_at, status, stage, ack_number) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (inc_id, ip, isp, loc, detected_at, "OPEN", stage, ack_number),
            )


def db_get_latest_incident() -> Dict[str, Any]:
    try:
        with _db_cursor(commit=False) as (_eng, cur):
            cur.execute(
                "SELECT incident_id, attacker_ip, attacker_isp, attacker_location, "
                "detected_at, status, stage, ack_number FROM incidents "
                "ORDER BY detected_at DESC LIMIT 1"
            )
            r = cur.fetchone()
            if r:
                return dict(r)
    except Exception as e:
        print(f"[DB] Error loading latest incident: {e}")
    return {}


# ------------------------------------------------------------- canary_hits --
def db_save_canary_hit(hit: Dict[str, Any]) -> None:
    with _db_cursor(commit=True) as (eng, cur):
        ph = ", ".join(["%s"] * 12) if eng == "mysql" else ", ".join(["?"] * 12)
        cur.execute(
            f"INSERT INTO canary_hits (token, ip, isp, city, country, user_agent, "
            f"screen, timezone, language, platform, cores, triggered_at) VALUES ({ph})",
            (
                hit.get("token", ""),
                hit.get("ip", ""),
                hit.get("isp", ""),
                hit.get("city", ""),
                hit.get("country", ""),
                hit.get("user_agent", ""),
                str(hit.get("screen") or ""),
                str(hit.get("timezone") or ""),
                str(hit.get("language") or ""),
                str(hit.get("platform") or ""),
                str(hit.get("cores") or ""),
                float(hit.get("timestamp") or time.time()),
            ),
        )


def db_update_canary_hit(hit: Dict[str, Any]) -> None:
    with _db_cursor(commit=True) as (eng, cur):
        ph = "%s" if eng == "mysql" else "?"
        cur.execute(
            f"UPDATE canary_hits SET screen={ph}, timezone={ph}, language={ph}, "
            f"platform={ph}, cores={ph} WHERE token={ph}",
            (
                str(hit.get("screen") or ""),
                str(hit.get("timezone") or ""),
                str(hit.get("language") or ""),
                str(hit.get("platform") or ""),
                str(hit.get("cores") or ""),
                hit.get("token", ""),
            ),
        )


def db_get_canary_hits(limit: int = 50) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    try:
        with _db_cursor(commit=False) as (eng, cur):
            ph = "%s" if eng == "mysql" else "?"
            cur.execute(
                f"SELECT token, ip, isp, city, country, user_agent, screen, timezone, "
                f"language, platform, cores, triggered_at FROM canary_hits "
                f"ORDER BY triggered_at ASC LIMIT {ph}",
                (limit,),
            )
            for r in cur.fetchall():
                rows.append({
                    "token": r["token"],
                    "ip": r["ip"],
                    "isp": r["isp"],
                    "city": r["city"],
                    "country": r["country"],
                    "user_agent": r["user_agent"],
                    "screen": r["screen"] or None,
                    "timezone": r["timezone"] or None,
                    "language": r["language"] or None,
                    "platform": r["platform"] or None,
                    "cores": r["cores"] or None,
                    "timestamp": float(r["triggered_at"] or 0),
                })
    except Exception as e:
        print(f"[DB] Error loading canary hits: {e}")
    return rows


# ------------------------------------------------------- submitted_reports --
def db_save_submitted_report(record: Dict[str, Any]) -> None:
    with _db_cursor(commit=True) as (eng, cur):
        auth_by = record.get("authorized_by") or ""
        auth_status = record.get("authorization_status", "PENDING_REVIEW")
        notes = record.get("filing_notes", "")
        if eng == "mysql":
            cur.execute(
                "INSERT INTO submitted_reports (incident_id, stage, filename, ack_number, "
                "ack_status, attacker_ip, attacker_isp, detected_at, submitted_at, "
                "authorized_by, authorization_status, filing_notes) "
                "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s) "
                "ON DUPLICATE KEY UPDATE ack_status=%s, authorized_by=%s, authorization_status=%s",
                (
                    record["incident_id"], record["stage"], record["filename"],
                    record["ack_number"], record.get("ack_status", "ACKNOWLEDGED"),
                    record.get("attacker_ip", ""), record.get("attacker_isp", ""),
                    record.get("detected_at"), record["submitted_at"],
                    auth_by, auth_status, notes,
                    record.get("ack_status", "ACKNOWLEDGED"), auth_by, auth_status,
                ),
            )
        else:
            cur.execute(
                "INSERT INTO submitted_reports (incident_id, stage, filename, "
                "ack_number, ack_status, attacker_ip, attacker_isp, detected_at, submitted_at, "
                "authorized_by, authorization_status, filing_notes) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
                "ON CONFLICT(ack_number) DO UPDATE SET "
                "ack_status=excluded.ack_status, authorized_by=excluded.authorized_by, "
                "authorization_status=excluded.authorization_status",
                (
                    record["incident_id"], record["stage"], record["filename"],
                    record["ack_number"], record.get("ack_status", "ACKNOWLEDGED"),
                    record.get("attacker_ip", ""), record.get("attacker_isp", ""),
                    record.get("detected_at"), record["submitted_at"],
                    auth_by, auth_status, notes,
                ),
            )


def db_get_submitted_reports(limit: int = 50) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    try:
        with _db_cursor(commit=False) as (eng, cur):
            ph = "%s" if eng == "mysql" else "?"
            cur.execute(
                f"SELECT incident_id, stage, filename, ack_number, ack_status, "
                f"attacker_ip, attacker_isp, detected_at, submitted_at, "
                f"authorized_by, authorization_status, filing_notes "
                f"FROM submitted_reports ORDER BY submitted_at ASC LIMIT {ph}",
                (limit,),
            )
            for r in cur.fetchall():
                ack = r["ack_number"]
                fn = r["filename"]
                rows.append({
                    "incident_id": r["incident_id"],
                    "stage": r["stage"],
                    "filename": fn,
                    "ack_number": ack,
                    "ack_status": r["ack_status"],
                    "status": r["ack_status"],
                    "company_name": "TrapWire Pvt Ltd",
                    "attacker_ip": r["attacker_ip"] or None,
                    "attacker_isp": r["attacker_isp"] or None,
                    "detected_at": r["detected_at"],
                    "submitted_at": float(r["submitted_at"]),
                    "received_at": float(r["submitted_at"]),
                    "authorized_by": r["authorized_by"] or None,
                    "authorization_status": r["authorization_status"] or "PENDING_REVIEW",
                    "filing_notes": r["filing_notes"] or "",
                    "download_url": f"/api/submitted-reports/{fn}",
                    "dpb_url": f"/dpb/submission/{ack}",
                })
    except Exception as e:
        print(f"[DB] Error loading submitted reports: {e}")
    return rows


# ------------------------------------------------------------------ orders --
def db_save_order(order: Dict[str, Any]) -> None:
    order_val = float(order.get("order_value") or 0.0)
    with _db_cursor(commit=True) as (eng, cur):
        if eng == "mysql":
            cur.execute(
                """INSERT INTO orders
                (order_id, customer_name, phone, email, aadhaar, pan, address, card_last4, item, order_value, status)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                ON DUPLICATE KEY UPDATE
                customer_name=%s, phone=%s, email=%s, aadhaar=%s, pan=%s, address=%s,
                card_last4=%s, item=%s, order_value=%s, status=%s""",
                (
                    order["order_id"], order.get("customer_name", ""), order.get("phone", ""),
                    order.get("email", ""), order.get("aadhaar", ""), order.get("pan", ""),
                    order.get("address", ""), order.get("card_last4", ""), order.get("item", ""),
                    order_val, order.get("status", "Pending"),
                    order.get("customer_name", ""), order.get("phone", ""),
                    order.get("email", ""), order.get("aadhaar", ""), order.get("pan", ""),
                    order.get("address", ""), order.get("card_last4", ""), order.get("item", ""),
                    order_val, order.get("status", "Pending"),
                ),
            )
        else:
            cur.execute(
                """INSERT INTO orders
                (order_id, customer_name, phone, email, aadhaar, pan, address, card_last4, item, order_value, status)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(order_id) DO UPDATE SET
                customer_name=excluded.customer_name, phone=excluded.phone, email=excluded.email,
                aadhaar=excluded.aadhaar, pan=excluded.pan, address=excluded.address,
                card_last4=excluded.card_last4, item=excluded.item, order_value=excluded.order_value,
                status=excluded.status""",
                (
                    order["order_id"], order.get("customer_name", ""), order.get("phone", ""),
                    order.get("email", ""), order.get("aadhaar", ""), order.get("pan", ""),
                    order.get("address", ""), order.get("card_last4", ""), order.get("item", ""),
                    order_val, order.get("status", "Pending"),
                ),
            )


def db_delete_order(order_id: str) -> bool:
    with _db_cursor(commit=True) as (eng, cur):
        ph = "%s" if eng == "mysql" else "?"
        cur.execute(f"DELETE FROM orders WHERE order_id = {ph}", (order_id,))
        return (cur.rowcount or 0) > 0


def db_get_orders() -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    try:
        with _db_cursor(commit=False) as (_eng, cur):
            cur.execute(
                "SELECT order_id, customer_name, phone, email, aadhaar, pan, "
                "address, card_last4, item, order_value, status "
                "FROM orders ORDER BY id DESC"
            )
            for r in cur.fetchall():
                rows.append({
                    "order_id": r["order_id"],
                    "customer_name": r["customer_name"],
                    "phone": r["phone"] or "",
                    "email": r["email"] or "",
                    "aadhaar": r["aadhaar"] or "",
                    "pan": r["pan"] or "",
                    "address": r["address"] or "",
                    "card_last4": r["card_last4"] or "",
                    "item": r["item"] or "",
                    "order_value": float(r["order_value"] or 0),
                    "status": r["status"] or "Processing",
                })
    except Exception as e:
        print(f"[DB] Error loading orders: {e}")
    return rows


# ------------------------------------------------------------------- users --
def db_get_users() -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    try:
        with _db_cursor(commit=False) as (_eng, cur):
            cur.execute(
                "SELECT id, username, name, email, role, dept, status, mfa_enabled, "
                "email_verified, failed_attempts, locked_until, last_login_at, "
                "password_hash, created_at "
                "FROM users ORDER BY id DESC"
            )
            now = time.time()
            for r in cur.fetchall():
                locked_until = float(r["locked_until"] or 0)
                rows.append({
                    "id": r["id"],
                    "username": r["username"] or "",
                    "name": r["name"],
                    "email": r["email"],
                    "role": security.normalize_role(r["role"]),
                    "dept": r["dept"] or "Operations",
                    "status": r["status"] or "Active",
                    "mfa_enabled": bool(r["mfa_enabled"]),
                    "email_verified": bool(r["email_verified"]),
                    "failed_attempts": int(r["failed_attempts"] or 0),
                    "locked_until": locked_until,
                    "is_locked": locked_until > now,
                    "last_login_at": r["last_login_at"],
                    "has_credentials": bool(r["password_hash"]),
                })
    except Exception as e:
        print(f"[DB] Error loading users: {e}")
    return rows


def db_save_user(user: Dict[str, Any]) -> Dict[str, Any]:
    canonical_role = security.normalize_role(user.get("role", "Viewer"))
    dept = (user.get("dept") or "Operations").strip()
    status = (user.get("status") or "Invited").strip()
    with _db_cursor(commit=True) as (eng, cur):
        if eng == "mysql":
            cur.execute(
                "INSERT INTO users (name, email, role, dept, status, created_by) "
                "VALUES (%s, %s, %s, %s, %s, %s) "
                "ON DUPLICATE KEY UPDATE name=%s, role=%s, dept=%s, status=%s",
                (
                    user["name"], user["email"].lower(), canonical_role, dept, status,
                    user.get("created_by", ""),
                    user["name"], canonical_role, dept, status,
                ),
            )
        else:
            cur.execute(
                "INSERT INTO users (name, email, role, dept, status, created_by) "
                "VALUES (?, ?, ?, ?, ?, ?) "
                "ON CONFLICT(email) DO UPDATE SET "
                "name=excluded.name, role=excluded.role, dept=excluded.dept, status=excluded.status",
                (
                    user["name"], user["email"].lower(), canonical_role, dept, status,
                    user.get("created_by", ""),
                ),
            )
    return {
        "name": user["name"],
        "email": user["email"].lower(),
        "role": canonical_role,
        "dept": dept,
        "status": status,
    }


def db_delete_user(email: str) -> bool:
    with _db_cursor(commit=True) as (eng, cur):
        ph = "%s" if eng == "mysql" else "?"
        cur.execute(f"DELETE FROM users WHERE email = {ph}", (email.lower(),))
        return (cur.rowcount or 0) > 0


def db_count_auth_users() -> int:
    try:
        with _db_cursor(commit=False) as (_eng, cur):
            cur.execute("SELECT COUNT(*) AS c FROM users WHERE password_hash IS NOT NULL AND password_hash != ''")
            row = cur.fetchone()
            return int(row["c"]) if row else 0
    except Exception:
        return 0


def db_get_auth_user(identifier: str) -> Optional[Dict[str, Any]]:
    """Lookup user by username or email (case-insensitive) for auth verification."""
    ident = (identifier or "").strip()
    if not ident:
        return None
    with _db_cursor(commit=False) as (eng, cur):
        ph = "%s" if eng == "mysql" else "?"
        cur.execute(
            f"SELECT id, username, name, email, role, dept, status, password_hash, "
            f"mfa_enabled, mfa_secret_enc, recovery_hashes_json, email_verified, "
            f"failed_attempts, locked_until, last_login_at, password_changed_at, "
            f"must_rotate_password, COALESCE(last_totp_step, 0) AS last_totp_step, created_by "
            f"FROM users WHERE LOWER(username) = LOWER({ph}) OR LOWER(email) = LOWER({ph}) LIMIT 1",
            (ident, ident),
        )
        r = cur.fetchone()
        if not r:
            return None
        rec_json = r["recovery_hashes_json"] or "[]"
        try:
            rec_hashes = json.loads(rec_json)
        except Exception:
            rec_hashes = []
        return {
            "id": r["id"],
            "username": r["username"] or "",
            "name": r["name"],
            "email": r["email"],
            "role": security.normalize_role(r["role"]),
            "dept": r["dept"] or "Operations",
            "status": r["status"] or "Active",
            "password_hash": r["password_hash"] or "",
            "mfa_enabled": bool(r["mfa_enabled"]),
            "mfa_secret_enc": r["mfa_secret_enc"] or "",
            "recovery_hashes": rec_hashes,
            "email_verified": bool(r["email_verified"]),
            "failed_attempts": int(r["failed_attempts"] or 0),
            "locked_until": float(r["locked_until"] or 0),
            "last_login_at": r["last_login_at"],
            "password_changed_at": r["password_changed_at"],
            "must_rotate_password": bool(r["must_rotate_password"]),
            "last_totp_step": int(r["last_totp_step"] or 0),
            "created_by": r["created_by"] or "",
        }


def db_upsert_auth_user(
    username: str,
    email: str,
    name: str,
    role: str,
    password_hash: str,
    dept: str = "Security Operations",
    email_verified: bool = True,
    mfa_enabled: bool = False,
    mfa_secret_enc: str = "",
    recovery_hashes: Optional[List[str]] = None,
    created_by: str = "",
) -> Dict[str, Any]:
    now = time.time()
    rec_json = json.dumps(recovery_hashes or [])
    canonical_role = security.normalize_role(role)
    email_norm = email.strip().lower()
    uname_norm = username.strip()
    with _db_cursor(commit=True) as (eng, cur):
        ph = "%s" if eng == "mysql" else "?"
        cur.execute(f"SELECT id FROM users WHERE LOWER(email) = LOWER({ph}) OR LOWER(username) = LOWER({ph}) LIMIT 1", (email_norm, uname_norm))
        existing = cur.fetchone()
        if existing:
            cur.execute(
                f"UPDATE users SET username={ph}, name={ph}, email={ph}, role={ph}, dept={ph}, "
                f"status='Active', password_hash={ph}, mfa_enabled={ph}, mfa_secret_enc={ph}, "
                f"recovery_hashes_json={ph}, email_verified={ph}, failed_attempts=0, locked_until=0, "
                f"password_changed_at={ph}, must_rotate_password=0 WHERE id={ph}",
                (
                    uname_norm, name, email_norm, canonical_role, dept,
                    password_hash, int(mfa_enabled), mfa_secret_enc,
                    rec_json, int(email_verified), now, existing["id"],
                ),
            )
            uid = existing["id"]
        else:
            phs = ", ".join([ph] * 13)
            cur.execute(
                f"INSERT INTO users (username, name, email, role, dept, status, password_hash, "
                f"mfa_enabled, mfa_secret_enc, recovery_hashes_json, email_verified, "
                f"password_changed_at, created_by) VALUES ({phs})",
                (
                    uname_norm, name, email_norm, canonical_role, dept, "Active", password_hash,
                    int(mfa_enabled), mfa_secret_enc, rec_json, int(email_verified), now, created_by,
                ),
            )
            uid = cur.lastrowid
    return {
        "id": uid,
        "username": uname_norm,
        "name": name,
        "email": email_norm,
        "role": canonical_role,
        "dept": dept,
        "mfa_enabled": mfa_enabled,
        "email_verified": email_verified,
    }


def db_record_login_failure(user_id: int) -> tuple[int, float]:
    """Atomically increment failed_attempts and set lockout expiry under DB transaction lock."""
    now = time.time()
    with _db_cursor(commit=True, immediate=True) as (eng, cur):
        ph = "%s" if eng == "mysql" else "?"
        if eng == "mysql":
            cur.execute(f"SELECT failed_attempts FROM users WHERE id = {ph} FOR UPDATE", (user_id,))
        else:
            cur.execute(f"SELECT failed_attempts FROM users WHERE id = {ph}", (user_id,))
        row = cur.fetchone()
        attempts = (int(row["failed_attempts"] or 0) if row else 0) + 1
        locked_until = 0.0
        if attempts >= security.LOCKOUT_THRESHOLD:
            locked_until = now + security.LOCKOUT_SECONDS
        cur.execute(
            f"UPDATE users SET failed_attempts = {ph}, locked_until = {ph} WHERE id = {ph}",
            (attempts, locked_until, user_id),
        )
        return attempts, locked_until


def db_consume_totp_step(user_id: int, totp_step: int) -> bool:
    """Atomically record TOTP time-step so an OTP cannot be replayed within valid_window."""
    with _db_cursor(commit=True, immediate=True) as (eng, cur):
        ph = "%s" if eng == "mysql" else "?"
        if eng == "mysql":
            cur.execute(f"SELECT COALESCE(last_totp_step, 0) AS s FROM users WHERE id = {ph} FOR UPDATE", (user_id,))
        else:
            cur.execute(f"SELECT COALESCE(last_totp_step, 0) AS s FROM users WHERE id = {ph}", (user_id,))
        row = cur.fetchone()
        if not row or int(row["s"] or 0) >= int(totp_step):
            return False
        cur.execute(
            f"UPDATE users SET last_totp_step = {ph} WHERE id = {ph} AND COALESCE(last_totp_step, 0) < {ph}",
            (int(totp_step), user_id, int(totp_step)),
        )
        return (cur.rowcount or 0) > 0


def db_consume_recovery_code(user_id: int, candidate_code: str) -> bool:
    """Atomically validate and remove one single-use recovery code inside a transaction."""
    with _db_cursor(commit=True, immediate=True) as (eng, cur):
        ph = "%s" if eng == "mysql" else "?"
        if eng == "mysql":
            cur.execute(f"SELECT recovery_hashes_json FROM users WHERE id = {ph} FOR UPDATE", (user_id,))
        else:
            cur.execute(f"SELECT recovery_hashes_json FROM users WHERE id = {ph}", (user_id,))
        row = cur.fetchone()
        if not row:
            return False
        try:
            stored = json.loads(row["recovery_hashes_json"] or "[]")
        except Exception:
            stored = []
        ok, remaining = security.verify_and_consume_recovery_code(candidate_code, stored)
        if not ok:
            return False
        cur.execute(
            f"UPDATE users SET recovery_hashes_json = {ph} WHERE id = {ph}",
            (json.dumps(remaining), user_id),
        )
        return True


def db_rotate_all_mfa_ciphers() -> Dict[str, int]:
    """Re-encrypt all enrolled users' mfa_secret_enc from TRAPWIRE_MFA_KEY_PREVIOUS to active key."""
    stats = {"scanned": 0, "rotated": 0, "failed": 0}
    with _db_cursor(commit=True, immediate=True) as (eng, cur):
        ph = "%s" if eng == "mysql" else "?"
        cur.execute("SELECT id, mfa_secret_enc FROM users WHERE mfa_enabled = 1 AND mfa_secret_enc IS NOT NULL")
        for r in cur.fetchall():
            stats["scanned"] += 1
            enc = r["mfa_secret_enc"] or ""
            if not enc:
                continue
            new_enc = security.rotate_secret_ciphertext(enc)
            if not new_enc:
                stats["failed"] += 1
                continue
            cur.execute(f"UPDATE users SET mfa_secret_enc = {ph} WHERE id = {ph}", (new_enc, r["id"]))
            stats["rotated"] += 1
    return stats


def db_record_login_success(user_id: int) -> None:
    now = time.time()
    with _db_cursor(commit=True) as (eng, cur):
        ph = "%s" if eng == "mysql" else "?"
        cur.execute(
            f"UPDATE users SET failed_attempts = 0, locked_until = 0, last_login_at = {ph}, status = 'Active' WHERE id = {ph}",
            (now, user_id),
        )


def db_update_user_password(user_id: int, password_hash: str) -> None:
    now = time.time()
    with _db_cursor(commit=True) as (eng, cur):
        ph = "%s" if eng == "mysql" else "?"
        cur.execute(
            f"UPDATE users SET password_hash = {ph}, password_changed_at = {ph}, "
            f"failed_attempts = 0, locked_until = 0, must_rotate_password = 0 WHERE id = {ph}",
            (password_hash, now, user_id),
        )


def db_set_user_mfa(user_id: int, enabled: bool, mfa_secret_enc: str, recovery_hashes: List[str]) -> None:
    with _db_cursor(commit=True) as (eng, cur):
        ph = "%s" if eng == "mysql" else "?"
        cur.execute(
            f"UPDATE users SET mfa_enabled = {ph}, mfa_secret_enc = {ph}, recovery_hashes_json = {ph} WHERE id = {ph}",
            (int(enabled), mfa_secret_enc, json.dumps(recovery_hashes), user_id),
        )


def db_update_user_recovery_hashes(user_id: int, recovery_hashes: List[str]) -> None:
    with _db_cursor(commit=True) as (eng, cur):
        ph = "%s" if eng == "mysql" else "?"
        cur.execute(
            f"UPDATE users SET recovery_hashes_json = {ph} WHERE id = {ph}",
            (json.dumps(recovery_hashes), user_id),
        )


def db_verify_user_email(user_id: int) -> None:
    with _db_cursor(commit=True) as (eng, cur):
        ph = "%s" if eng == "mysql" else "?"
        cur.execute(f"UPDATE users SET email_verified = 1, status = 'Active' WHERE id = {ph}", (user_id,))


def db_update_user_role(email: str, role: str) -> bool:
    canonical = security.normalize_role(role)
    with _db_cursor(commit=True) as (eng, cur):
        ph = "%s" if eng == "mysql" else "?"
        cur.execute(f"UPDATE users SET role = {ph} WHERE LOWER(email) = LOWER({ph})", (canonical, email.strip()))
        return (cur.rowcount or 0) > 0


def db_set_user_lock(email: str, locked: bool, seconds: int = security.LOCKOUT_SECONDS) -> bool:
    now = time.time()
    locked_until = (now + seconds) if locked else 0.0
    status = "Locked" if locked else "Active"
    with _db_cursor(commit=True) as (eng, cur):
        ph = "%s" if eng == "mysql" else "?"
        cur.execute(
            f"UPDATE users SET locked_until = {ph}, failed_attempts = {ph}, status = {ph} "
            f"WHERE LOWER(email) = LOWER({ph})",
            (locked_until, security.LOCKOUT_THRESHOLD if locked else 0, status, email.strip()),
        )
        return (cur.rowcount or 0) > 0


# ---------------------------------------------------------------- sessions --
def db_create_session(
    raw_session_id: str,
    user_id: int,
    username: str,
    email: str,
    role: str,
    csrf_token: str,
    ip_address: str,
    user_agent: str,
    mfa_verified: bool = False,
) -> Dict[str, Any]:
    now = time.time()
    expires_at = now + security.SESSION_ABSOLUTE_SECONDS
    sid_hash = security.hash_token(raw_session_id)
    ua = (user_agent or "")[:250]
    with _db_cursor(commit=True) as (eng, cur):
        ph = "%s" if eng == "mysql" else "?"
        phs = ", ".join([ph] * 13)
        cur.execute(
            f"INSERT INTO sessions (session_id_hash, user_id, username, email, role, "
            f"csrf_token, ip_address, user_agent, mfa_verified, reauth_at, created_at, "
            f"last_seen_at, expires_at) VALUES ({phs})",
            (
                sid_hash, user_id, username, email, security.normalize_role(role),
                csrf_token, ip_address[:60], ua, int(mfa_verified),
                0.0, now, now, expires_at,
            ),
        )
    return {"session_id_hash": sid_hash, "expires_at": expires_at, "csrf_token": csrf_token}


def db_get_session_by_id(raw_session_id: str) -> Optional[Dict[str, Any]]:
    if not raw_session_id:
        return None
    sid_hash = security.hash_token(raw_session_id)
    with _db_cursor(commit=False) as (eng, cur):
        ph = "%s" if eng == "mysql" else "?"
        cur.execute(
            f"SELECT session_id_hash, user_id, username, email, role, csrf_token, "
            f"ip_address, user_agent, mfa_verified, reauth_at, created_at, last_seen_at, "
            f"expires_at, revoked_at, revoked_reason "
            f"FROM sessions WHERE session_id_hash = {ph} LIMIT 1",
            (sid_hash,),
        )
        r = cur.fetchone()
        if not r:
            return None
        return {
            "session_id_hash": r["session_id_hash"],
            "user_id": r["user_id"],
            "username": r["username"] or "",
            "email": r["email"] or "",
            "role": security.normalize_role(r["role"]),
            "csrf_token": r["csrf_token"],
            "ip_address": r["ip_address"] or "",
            "user_agent": r["user_agent"] or "",
            "mfa_verified": bool(r["mfa_verified"]),
            "reauth_at": float(r["reauth_at"] or 0),
            "created_at": float(r["created_at"]),
            "last_seen_at": float(r["last_seen_at"]),
            "expires_at": float(r["expires_at"]),
            "revoked_at": r["revoked_at"],
            "revoked_reason": r["revoked_reason"] or "",
        }


def db_touch_session(session_id_hash: str) -> None:
    with _db_cursor(commit=True) as (eng, cur):
        ph = "%s" if eng == "mysql" else "?"
        cur.execute(
            f"UPDATE sessions SET last_seen_at = {ph} WHERE session_id_hash = {ph}",
            (time.time(), session_id_hash),
        )


def db_mark_session_mfa(session_id_hash: str, mfa_verified: bool = True) -> None:
    with _db_cursor(commit=True) as (eng, cur):
        ph = "%s" if eng == "mysql" else "?"
        cur.execute(
            f"UPDATE sessions SET mfa_verified = {ph} WHERE session_id_hash = {ph}",
            (int(mfa_verified), session_id_hash),
        )


def db_mark_session_reauth(session_id_hash: str) -> None:
    with _db_cursor(commit=True) as (eng, cur):
        ph = "%s" if eng == "mysql" else "?"
        cur.execute(
            f"UPDATE sessions SET reauth_at = {ph} WHERE session_id_hash = {ph}",
            (time.time(), session_id_hash),
        )


def db_revoke_session(session_id_hash: str, reason: str = "revoked") -> bool:
    with _db_cursor(commit=True) as (eng, cur):
        ph = "%s" if eng == "mysql" else "?"
        cur.execute(
            f"UPDATE sessions SET revoked_at = {ph}, revoked_reason = {ph} "
            f"WHERE session_id_hash = {ph} AND revoked_at IS NULL",
            (time.time(), reason[:120], session_id_hash),
        )
        return (cur.rowcount or 0) > 0


def db_revoke_user_sessions(user_id: int, reason: str = "credentials_changed", except_hash: str = "") -> int:
    with _db_cursor(commit=True) as (eng, cur):
        ph = "%s" if eng == "mysql" else "?"
        if except_hash:
            cur.execute(
                f"UPDATE sessions SET revoked_at = {ph}, revoked_reason = {ph} "
                f"WHERE user_id = {ph} AND revoked_at IS NULL AND session_id_hash != {ph}",
                (time.time(), reason[:120], user_id, except_hash),
            )
        else:
            cur.execute(
                f"UPDATE sessions SET revoked_at = {ph}, revoked_reason = {ph} "
                f"WHERE user_id = {ph} AND revoked_at IS NULL",
                (time.time(), reason[:120], user_id),
            )
        return cur.rowcount or 0


def db_list_active_sessions(limit: int = 100) -> List[Dict[str, Any]]:
    now = time.time()
    idle_cutoff = now - security.SESSION_IDLE_SECONDS
    rows: List[Dict[str, Any]] = []
    with _db_cursor(commit=False) as (eng, cur):
        ph = "%s" if eng == "mysql" else "?"
        cur.execute(
            f"SELECT session_id_hash, user_id, username, email, role, ip_address, user_agent, "
            f"mfa_verified, created_at, last_seen_at, expires_at "
            f"FROM sessions WHERE revoked_at IS NULL AND expires_at > {ph} AND last_seen_at > {ph} "
            f"ORDER BY last_seen_at DESC LIMIT {ph}",
            (now, idle_cutoff, limit),
        )
        for r in cur.fetchall():
            sid_hash = r["session_id_hash"]
            rows.append({
                "session_id_prefix": sid_hash[:12],
                "session_id_hash": sid_hash,
                "user_id": r["user_id"],
                "username": r["username"] or "",
                "email": r["email"] or "",
                "role": security.normalize_role(r["role"]),
                "ip_address": r["ip_address"] or "",
                "user_agent": r["user_agent"] or "",
                "mfa_verified": bool(r["mfa_verified"]),
                "created_at": float(r["created_at"]),
                "last_seen_at": float(r["last_seen_at"]),
                "expires_at": float(r["expires_at"]),
            })
    return rows


# ---------------------------------------------------------- security tokens --
def db_create_security_token(user_id: int, purpose: str, ttl_seconds: int = 900, requested_ip: str = "") -> str:
    raw = security.generate_token(32)
    t_hash = security.hash_token(raw)
    now = time.time()
    with _db_cursor(commit=True) as (eng, cur):
        ph = "%s" if eng == "mysql" else "?"
        cur.execute(
            f"UPDATE security_tokens SET used_at = {ph} WHERE user_id = {ph} AND purpose = {ph} AND used_at IS NULL",
            (now, user_id, purpose),
        )
        phs = ", ".join([ph] * 6)
        cur.execute(
            f"INSERT INTO security_tokens (token_hash, user_id, purpose, created_at, expires_at, requested_ip) "
            f"VALUES ({phs})",
            (t_hash, user_id, purpose, now, now + ttl_seconds, requested_ip[:60]),
        )
    return raw


def db_consume_security_token(raw_token: str, purpose: str) -> Optional[int]:
    if not raw_token:
        return None
    t_hash = security.hash_token(raw_token.strip())
    now = time.time()
    with _db_cursor(commit=True) as (eng, cur):
        ph = "%s" if eng == "mysql" else "?"
        cur.execute(
            f"SELECT user_id, expires_at, used_at FROM security_tokens "
            f"WHERE token_hash = {ph} AND purpose = {ph} LIMIT 1",
            (t_hash, purpose),
        )
        row = cur.fetchone()
        if not row:
            return None
        if row["used_at"] is not None or float(row["expires_at"]) <= now:
            return None
        cur.execute(
            f"UPDATE security_tokens SET used_at = {ph} WHERE token_hash = {ph} AND used_at IS NULL",
            (now, t_hash),
        )
        if (cur.rowcount or 0) == 0:
            return None
        return int(row["user_id"])


# --------------------------------------------------------------- audit logs --
def _compute_audit_entry_hash(
    prev_hash: str,
    corr: str,
    actor: str,
    role: str,
    event_type: str,
    severity: str,
    target: str,
    outcome: str,
    ip_address: str,
    details_json: str,
    created_at: float,
) -> str:
    payload = "|".join([
        prev_hash,
        corr,
        actor,
        role,
        event_type,
        severity,
        target,
        outcome,
        ip_address,
        details_json,
        f"{created_at:.6f}",
    ])
    return hmac.new(security.get_audit_hmac_key(), payload.encode("utf-8"), hashlib.sha256).hexdigest()


def _sign_audit_retention_anchor(anchor_hash: str) -> str:
    return hmac.new(
        security.get_audit_hmac_key(),
        f"retention-anchor:{anchor_hash}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def db_log_audit(
    event_type: str,
    outcome: str = "success",
    actor_username: str = "",
    actor_role: str = "",
    severity: str = "info",
    target: str = "",
    ip_address: str = "",
    details: Optional[Dict[str, Any]] = None,
    correlation_id: str = "",
) -> None:
    try:
        safe_details = security.redact_sensitive_dict(details or {})
        now = time.time()
        corr = (correlation_id or uuid.uuid4().hex[:12])[:60]
        actor_u = (actor_username or "")[:60]
        actor_r = (actor_role or "")[:60]
        ev = (event_type or "")[:60]
        sev = (severity or "info")[:16]
        tgt = (target or "")[:120]
        outc = (outcome or "")[:30]
        ip_s = (ip_address or "")[:60]
        det_json = json.dumps(safe_details, sort_keys=True)
        with _AUDIT_LOCK:
            with _db_cursor(commit=True, immediate=True) as (eng, cur):
                mysql_locked = False
                if eng == "mysql":
                    cur.execute("SELECT GET_LOCK('trapwire_audit_chain', 5) AS got")
                    lrow = cur.fetchone()
                    mysql_locked = bool(lrow and int(lrow.get("got") or 0) == 1)
                try:
                    cur.execute("SELECT entry_hash FROM audit_logs ORDER BY id DESC LIMIT 1")
                    last = cur.fetchone()
                    if last and last["entry_hash"]:
                        prev_hash = last["entry_hash"]
                    else:
                        cur.execute(
                            "SELECT setting_value FROM system_settings WHERE setting_key = "
                            + ("%s" if eng == "mysql" else "?"),
                            ("audit_chain_anchor_hash",),
                        )
                        arow = cur.fetchone()
                        prev_hash = (arow["setting_value"] or "GENESIS") if arow else "GENESIS"
                    entry_hash = _compute_audit_entry_hash(
                        prev_hash, corr, actor_u, actor_r, ev, sev, tgt, outc, ip_s, det_json, now
                    )
                    ph = "%s" if eng == "mysql" else "?"
                    phs = ", ".join([ph] * 12)
                    cur.execute(
                        f"INSERT INTO audit_logs (correlation_id, actor_username, actor_role, event_type, "
                        f"severity, target, outcome, ip_address, details_json, prev_hash, entry_hash, created_at) "
                        f"VALUES ({phs})",
                        (corr, actor_u, actor_r, ev, sev, tgt, outc, ip_s, det_json, prev_hash, entry_hash, now),
                    )
                finally:
                    if mysql_locked:
                        try:
                            cur.execute("SELECT RELEASE_LOCK('trapwire_audit_chain')")
                        except Exception:
                            pass
    except Exception:
        print("[AUDIT DB ERROR] Failed to persist security audit record.")


def db_verify_audit_chain(limit: int = 1000) -> Dict[str, Any]:
    """Verify keyed HMAC hash-chain integrity over stored audit_logs rows (including retention anchor)."""
    checked = 0
    broken_ids: List[int] = []
    try:
        with _db_cursor(commit=False) as (eng, cur):
            ph = "%s" if eng == "mysql" else "?"
            cur.execute(
                "SELECT setting_key, setting_value FROM system_settings "
                "WHERE setting_key IN ('audit_chain_anchor_hash', 'audit_chain_anchor_sig')"
            )
            anchor_map = {r["setting_key"]: r["setting_value"] for r in cur.fetchall()}
            expected_prev = "GENESIS"
            anchor_hash = anchor_map.get("audit_chain_anchor_hash", "")
            anchor_sig = anchor_map.get("audit_chain_anchor_sig", "")
            if anchor_hash and anchor_sig and hmac.compare_digest(
                _sign_audit_retention_anchor(anchor_hash), anchor_sig
            ):
                expected_prev = anchor_hash

            cur.execute(
                f"SELECT id, correlation_id, actor_username, actor_role, event_type, severity, "
                f"target, outcome, ip_address, details_json, prev_hash, entry_hash, created_at "
                f"FROM audit_logs ORDER BY id ASC LIMIT {ph}",
                (limit,),
            )
            first_row = True
            for r in cur.fetchall():
                checked += 1
                prev_h = r["prev_hash"] or ""
                entry_h = r["entry_hash"] or ""
                if not prev_h or not entry_h:
                    broken_ids.append(int(r["id"]))
                    expected_prev = entry_h or expected_prev
                    first_row = False
                    continue
                if first_row and expected_prev != "GENESIS" and prev_h == "GENESIS":
                    expected_prev = "GENESIS"
                first_row = False
                if not hmac.compare_digest(prev_h, expected_prev):
                    broken_ids.append(int(r["id"]))
                recomputed = _compute_audit_entry_hash(
                    prev_h,
                    r["correlation_id"] or "",
                    r["actor_username"] or "",
                    r["actor_role"] or "",
                    r["event_type"] or "",
                    r["severity"] or "info",
                    r["target"] or "",
                    r["outcome"] or "",
                    r["ip_address"] or "",
                    r["details_json"] or "{}",
                    float(r["created_at"]),
                )
                if not hmac.compare_digest(recomputed, entry_h):
                    broken_ids.append(int(r["id"]))
                expected_prev = entry_h
        return {"ok": len(broken_ids) == 0, "checked": checked, "broken_ids": sorted(set(broken_ids)), "mode": "HMAC-SHA256"}
    except Exception:
        return {"ok": False, "checked": checked, "broken_ids": broken_ids, "mode": "HMAC-SHA256"}


def db_get_audit_logs(limit: int = 100, event_type: str = "") -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    try:
        with _db_cursor(commit=False) as (eng, cur):
            ph = "%s" if eng == "mysql" else "?"
            if event_type:
                cur.execute(
                    f"SELECT id, correlation_id, actor_username, actor_role, event_type, severity, "
                    f"target, outcome, ip_address, details_json, created_at "
                    f"FROM audit_logs WHERE event_type = {ph} ORDER BY created_at DESC LIMIT {ph}",
                    (event_type, limit),
                )
            else:
                cur.execute(
                    f"SELECT id, correlation_id, actor_username, actor_role, event_type, severity, "
                    f"target, outcome, ip_address, details_json, created_at "
                    f"FROM audit_logs ORDER BY created_at DESC LIMIT {ph}",
                    (limit,),
                )
            for r in cur.fetchall():
                try:
                    det = json.loads(r["details_json"] or "{}")
                except Exception:
                    det = {}
                rows.append({
                    "id": r["id"],
                    "correlation_id": r["correlation_id"] or "",
                    "actor_username": r["actor_username"] or "",
                    "actor_role": r["actor_role"] or "",
                    "event_type": r["event_type"],
                    "severity": r["severity"] or "info",
                    "target": r["target"] or "",
                    "outcome": r["outcome"],
                    "ip_address": r["ip_address"] or "",
                    "details": det,
                    "created_at": float(r["created_at"]),
                })
    except Exception as e:
        print(f"[DB] Error loading audit logs: {e}")
    return rows


# ------------------------------------------------------------ canary tokens --
def db_create_canary_token(token: str, created_by: str, purpose: str = "exfil_beacon", ttl_seconds: int = 86400) -> Dict[str, Any]:
    now = time.time()
    expires_at = now + ttl_seconds
    with _db_cursor(commit=True) as (eng, cur):
        ph = "%s" if eng == "mysql" else "?"
        phs = ", ".join([ph] * 5)
        cur.execute(
            f"INSERT INTO canary_tokens (token, created_by, purpose, created_at, expires_at) VALUES ({phs})",
            (token[:96], created_by[:120], purpose[:120], now, expires_at),
        )
    return {
        "token": token,
        "created_by": created_by,
        "purpose": purpose,
        "created_at": now,
        "expires_at": expires_at,
        "revoked_at": None,
        "hit_count": 0,
    }


def db_get_canary_token(token: str) -> Optional[Dict[str, Any]]:
    with _db_cursor(commit=False) as (eng, cur):
        ph = "%s" if eng == "mysql" else "?"
        cur.execute(
            f"SELECT token, created_by, purpose, created_at, expires_at, revoked_at, hit_count, last_hit_at "
            f"FROM canary_tokens WHERE token = {ph} LIMIT 1",
            (token,),
        )
        r = cur.fetchone()
        if not r:
            return None
        return {
            "token": r["token"],
            "created_by": r["created_by"] or "",
            "purpose": r["purpose"] or "",
            "created_at": float(r["created_at"]),
            "expires_at": float(r["expires_at"]),
            "revoked_at": r["revoked_at"],
            "hit_count": int(r["hit_count"] or 0),
            "last_hit_at": r["last_hit_at"],
        }


def db_list_canary_tokens(limit: int = 100) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    with _db_cursor(commit=False) as (eng, cur):
        ph = "%s" if eng == "mysql" else "?"
        cur.execute(
            f"SELECT token, created_by, purpose, created_at, expires_at, revoked_at, hit_count, last_hit_at "
            f"FROM canary_tokens ORDER BY created_at DESC LIMIT {ph}",
            (limit,),
        )
        now = time.time()
        for r in cur.fetchall():
            rows.append({
                "token": r["token"],
                "created_by": r["created_by"] or "",
                "purpose": r["purpose"] or "",
                "created_at": float(r["created_at"]),
                "expires_at": float(r["expires_at"]),
                "revoked_at": r["revoked_at"],
                "active": r["revoked_at"] is None and float(r["expires_at"]) > now,
                "hit_count": int(r["hit_count"] or 0),
                "last_hit_at": r["last_hit_at"],
            })
    return rows


def db_record_canary_token_hit(token: str) -> None:
    with _db_cursor(commit=True) as (eng, cur):
        ph = "%s" if eng == "mysql" else "?"
        cur.execute(
            f"UPDATE canary_tokens SET hit_count = COALESCE(hit_count, 0) + 1, last_hit_at = {ph} WHERE token = {ph}",
            (time.time(), token),
        )


def db_revoke_canary_token(token: str) -> bool:
    with _db_cursor(commit=True) as (eng, cur):
        ph = "%s" if eng == "mysql" else "?"
        cur.execute(
            f"UPDATE canary_tokens SET revoked_at = {ph} WHERE token = {ph} AND revoked_at IS NULL",
            (time.time(), token),
        )
        return (cur.rowcount or 0) > 0


# -------------------------------------------------------------- rate limits --
def db_check_and_record_rate_limit(bucket: str, client_key: str, limit: int, window_sec: int) -> tuple[bool, int]:
    """Shared DB sliding-window rate limiter atomic across threads and worker processes."""
    now = time.time()
    cutoff = now - window_sec
    lock_name = "tw_rl_" + hashlib.sha256(f"{bucket}:{client_key}".encode("utf-8")).hexdigest()[:24]
    with _db_cursor(commit=True, immediate=True) as (eng, cur):
        ph = "%s" if eng == "mysql" else "?"
        mysql_locked = False
        if eng == "mysql":
            cur.execute("SELECT GET_LOCK(%s, 5) AS got", (lock_name,))
            lrow = cur.fetchone()
            mysql_locked = bool(lrow and int(lrow.get("got") or 0) == 1)
        try:
            cur.execute(
                f"DELETE FROM rate_limit_hits WHERE bucket = {ph} AND client_key = {ph} AND created_at <= {ph}",
                (bucket[:60], client_key[:120], cutoff),
            )
            cur.execute(
                f"SELECT created_at FROM rate_limit_hits WHERE bucket = {ph} AND client_key = {ph} AND created_at > {ph} ORDER BY created_at ASC",
                (bucket[:60], client_key[:120], cutoff),
            )
            rows = cur.fetchall()
            if len(rows) >= limit:
                oldest = float(rows[0]["created_at"])
                retry_after = max(1, int(oldest + window_sec - now) + 1)
                return False, retry_after
            cur.execute(
                f"INSERT INTO rate_limit_hits (bucket, client_key, created_at) VALUES ({ph}, {ph}, {ph})",
                (bucket[:60], client_key[:120], now),
            )
            return True, 0
        finally:
            if mysql_locked:
                try:
                    cur.execute("SELECT RELEASE_LOCK(%s)", (lock_name,))
                except Exception:
                    pass


def db_clear_rate_limit_hits() -> None:
    try:
        with _db_cursor(commit=True) as (_eng, cur):
            cur.execute("DELETE FROM rate_limit_hits")
    except Exception:
        pass


def db_record_rate_limit(bucket: str, client_key: str, ip_address: str, endpoint: str) -> None:
    try:
        with _db_cursor(commit=True) as (eng, cur):
            ph = "%s" if eng == "mysql" else "?"
            phs = ", ".join([ph] * 5)
            cur.execute(
                f"INSERT INTO rate_limit_events (bucket, client_key, ip_address, endpoint, created_at) VALUES ({phs})",
                (bucket[:60], client_key[:120], ip_address[:60], endpoint[:120], time.time()),
            )
    except Exception:
        pass


# --------------------------------------------------------- hardware devices --
def db_register_hardware_device(
    device_id: str,
    device_name: str,
    created_by: str,
    org_id: str = "default",
    allowed_ip: str = "",
) -> Dict[str, Any]:
    raw_token = security.generate_token(32)
    t_hash = security.hash_token(raw_token)
    now = time.time()
    clean_id = device_id.strip()[:64]
    with _db_cursor(commit=True) as (eng, cur):
        if eng == "mysql":
            cur.execute(
                "INSERT INTO hardware_devices (device_id, device_name, org_id, token_hash, token_prefix, status, allowed_ip, created_by, created_at) "
                "VALUES (%s, %s, %s, %s, %s, 'ACTIVE', %s, %s, %s) "
                "ON DUPLICATE KEY UPDATE device_name=%s, org_id=%s, token_hash=%s, token_prefix=%s, status='ACTIVE', allowed_ip=%s, rotated_at=%s, revoked_at=NULL",
                (
                    clean_id, device_name[:120], org_id[:64], t_hash, raw_token[:8], allowed_ip[:64], created_by[:120], now,
                    device_name[:120], org_id[:64], t_hash, raw_token[:8], allowed_ip[:64], now,
                ),
            )
        else:
            cur.execute(
                "INSERT INTO hardware_devices (device_id, device_name, org_id, token_hash, token_prefix, status, allowed_ip, created_by, created_at) "
                "VALUES (?, ?, ?, ?, ?, 'ACTIVE', ?, ?, ?) "
                "ON CONFLICT(device_id) DO UPDATE SET device_name=excluded.device_name, org_id=excluded.org_id, "
                "token_hash=excluded.token_hash, token_prefix=excluded.token_prefix, status='ACTIVE', allowed_ip=excluded.allowed_ip, rotated_at=?, revoked_at=NULL",
                (clean_id, device_name[:120], org_id[:64], t_hash, raw_token[:8], allowed_ip[:64], created_by[:120], now, now),
            )
    return {
        "device_id": clean_id,
        "device_name": device_name[:120],
        "org_id": org_id[:64],
        "status": "ACTIVE",
        "token_prefix": raw_token[:8],
        "device_token": raw_token,
    }


def db_rotate_hardware_device(device_id: str) -> Optional[Dict[str, Any]]:
    raw_token = security.generate_token(32)
    t_hash = security.hash_token(raw_token)
    now = time.time()
    with _db_cursor(commit=True) as (eng, cur):
        ph = "%s" if eng == "mysql" else "?"
        cur.execute(
            f"UPDATE hardware_devices SET token_hash={ph}, token_prefix={ph}, status='ACTIVE', rotated_at={ph}, revoked_at=NULL WHERE device_id={ph}",
            (t_hash, raw_token[:8], now, device_id),
        )
        if (cur.rowcount or 0) == 0:
            return None
    return {"device_id": device_id, "token_prefix": raw_token[:8], "device_token": raw_token, "rotated_at": now}


def db_revoke_hardware_device(device_id: str) -> bool:
    with _db_cursor(commit=True) as (eng, cur):
        ph = "%s" if eng == "mysql" else "?"
        cur.execute(
            f"UPDATE hardware_devices SET status='REVOKED', revoked_at={ph} WHERE device_id={ph} AND status != 'REVOKED'",
            (time.time(), device_id),
        )
        return (cur.rowcount or 0) > 0


def db_list_hardware_devices(limit: int = 100) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    try:
        with _db_cursor(commit=False) as (eng, cur):
            ph = "%s" if eng == "mysql" else "?"
            cur.execute(
                f"SELECT device_id, device_name, org_id, token_prefix, status, allowed_ip, last_seen_at, created_by, created_at, rotated_at, revoked_at "
                f"FROM hardware_devices ORDER BY created_at DESC LIMIT {ph}",
                (limit,),
            )
            for r in cur.fetchall():
                rows.append({
                    "device_id": r["device_id"],
                    "device_name": r["device_name"],
                    "org_id": r["org_id"] or "default",
                    "token_prefix": r["token_prefix"] or "",
                    "status": r["status"] or "ACTIVE",
                    "allowed_ip": r["allowed_ip"] or "",
                    "last_seen_at": r["last_seen_at"],
                    "created_by": r["created_by"] or "",
                    "created_at": float(r["created_at"]),
                    "rotated_at": r["rotated_at"],
                    "revoked_at": r["revoked_at"],
                })
    except Exception:
        pass
    return rows


def db_authenticate_hardware_device(
    device_id: str,
    raw_token: str,
    ts_val: float,
    nonce: str,
    client_ip: str = "",
    max_skew_sec: int = 60,
) -> tuple[bool, str, Optional[dict]]:
    """Verify per-device credential, allowed IP, timestamp window, and one-time replay nonce."""
    now = time.time()
    if abs(now - float(ts_val)) > max_skew_sec:
        return False, "Timestamp outside acceptable replay window.", None
    clean_nonce = (nonce or "").strip()
    if len(clean_nonce) < 12 or len(clean_nonce) > 128:
        return False, "Invalid or missing X-Hardware-Nonce.", None
    provided_hash = security.hash_token(raw_token)
    nonce_hash = security.hash_token(f"{device_id}:{clean_nonce}")

    with _db_cursor(commit=True, immediate=True) as (eng, cur):
        ph = "%s" if eng == "mysql" else "?"
        cur.execute(
            f"SELECT device_id, device_name, org_id, token_hash, status, allowed_ip FROM hardware_devices WHERE device_id = {ph} LIMIT 1",
            (device_id,),
        )
        dev = cur.fetchone()
        if not dev or dev["status"] != "ACTIVE":
            return False, "Unknown or revoked hardware device.", None
        import hmac as _hmac
        if not _hmac.compare_digest(dev["token_hash"], provided_hash):
            return False, "Invalid device credential.", None
        if dev["allowed_ip"] and client_ip and dev["allowed_ip"] != client_ip:
            return False, "Client IP does not match device binding.", None

        cur.execute(f"DELETE FROM hardware_nonces WHERE expires_at <= {ph}", (now,))
        try:
            cur.execute(
                f"INSERT INTO hardware_nonces (nonce_hash, device_id, created_at, expires_at) VALUES ({ph}, {ph}, {ph}, {ph})",
                (nonce_hash, device_id, now, now + max_skew_sec * 2),
            )
        except Exception:
            return False, "Replayed hardware nonce detected.", None
        cur.execute(f"UPDATE hardware_devices SET last_seen_at = {ph} WHERE device_id = {ph}", (now, device_id))
        return True, "ok", {
            "device_id": dev["device_id"],
            "device_name": dev["device_name"],
            "org_id": dev["org_id"] or "default",
        }


def db_get_rate_limit_events(limit: int = 100) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    try:
        with _db_cursor(commit=False) as (eng, cur):
            ph = "%s" if eng == "mysql" else "?"
            cur.execute(
                f"SELECT id, bucket, client_key, ip_address, endpoint, created_at "
                f"FROM rate_limit_events ORDER BY created_at DESC LIMIT {ph}",
                (limit,),
            )
            for r in cur.fetchall():
                rows.append({
                    "id": r["id"],
                    "bucket": r["bucket"],
                    "client_key": r["client_key"],
                    "ip_address": r["ip_address"] or "",
                    "endpoint": r["endpoint"] or "",
                    "created_at": float(r["created_at"]),
                })
    except Exception:
        pass
    return rows


# ------------------------------------------- incidents & report workflow --
def db_list_incidents(limit: int = 50) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    try:
        with _db_cursor(commit=False) as (eng, cur):
            ph = "%s" if eng == "mysql" else "?"
            cur.execute(
                f"SELECT incident_id, attacker_ip, attacker_isp, attacker_location, detected_at, "
                f"status, stage, ack_number, severity, incident_status, assigned_to, notes, "
                f"authorized_by, authorized_at FROM incidents ORDER BY detected_at DESC LIMIT {ph}",
                (limit,),
            )
            for r in cur.fetchall():
                rows.append({
                    "incident_id": r["incident_id"],
                    "attacker_ip": r["attacker_ip"] or "",
                    "attacker_isp": r["attacker_isp"] or "",
                    "attacker_location": r["attacker_location"] or "",
                    "detected_at": r["detected_at"],
                    "status": r["status"] or "Active",
                    "stage": r["stage"] or "preliminary",
                    "ack_number": r["ack_number"] or "",
                    "severity": r["severity"] or "high",
                    "incident_status": r["incident_status"] or "OPEN",
                    "assigned_to": r["assigned_to"] or "",
                    "notes": r["notes"] or "",
                    "authorized_by": r["authorized_by"] or "",
                    "authorized_at": r["authorized_at"],
                })
    except Exception as e:
        print(f"[DB] Error listing incidents: {e}")
    return rows


def db_update_incident(incident_id: str, incident_status: str, assigned_to: str = "", notes: str = "") -> bool:
    with _db_cursor(commit=True) as (eng, cur):
        ph = "%s" if eng == "mysql" else "?"
        cur.execute(
            f"UPDATE incidents SET incident_status = {ph}, assigned_to = {ph}, notes = {ph} WHERE incident_id = {ph}",
            (incident_status[:30], assigned_to[:120], notes[:1000], incident_id),
        )
        return (cur.rowcount or 0) > 0


def db_authorize_submitted_report(ack_number: str, authorized_by: str, notes: str = "") -> bool:
    with _db_cursor(commit=True) as (eng, cur):
        ph = "%s" if eng == "mysql" else "?"
        cur.execute(
            f"UPDATE submitted_reports SET authorized_by = {ph}, authorization_status = 'AUTHORIZED_SIMULATED', "
            f"filing_notes = {ph} WHERE ack_number = {ph}",
            (authorized_by[:120], notes[:500], ack_number),
        )
        return (cur.rowcount or 0) > 0


# ----------------------------------------- DPDP privacy & system settings --
def db_create_privacy_request(
    request_type: str,
    subject_email: str = "",
    subject_order_id: str = "",
    details: str = "",
    submitted_by: str = "",
) -> Dict[str, Any]:
    req_id = "DPDP-" + uuid.uuid4().hex[:8].upper()
    now = time.time()
    with _db_cursor(commit=True) as (eng, cur):
        ph = "%s" if eng == "mysql" else "?"
        phs = ", ".join([ph] * 9)
        cur.execute(
            f"INSERT INTO privacy_requests (request_id, request_type, subject_email, subject_order_id, "
            f"status, details, submitted_by, created_at, updated_at) VALUES ({phs})",
            (req_id, request_type[:32], subject_email[:120], subject_order_id[:32], "OPEN", details[:1000], submitted_by[:120], now, now),
        )
    return {
        "request_id": req_id,
        "request_type": request_type,
        "subject_email": subject_email,
        "subject_order_id": subject_order_id,
        "status": "OPEN",
        "details": details,
        "submitted_by": submitted_by,
        "created_at": now,
    }


def db_list_privacy_requests(limit: int = 100) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    try:
        with _db_cursor(commit=False) as (eng, cur):
            ph = "%s" if eng == "mysql" else "?"
            cur.execute(
                f"SELECT request_id, request_type, subject_email, subject_order_id, status, "
                f"details, submitted_by, reviewed_by, created_at, updated_at "
                f"FROM privacy_requests ORDER BY created_at DESC LIMIT {ph}",
                (limit,),
            )
            for r in cur.fetchall():
                rows.append({
                    "request_id": r["request_id"],
                    "request_type": r["request_type"],
                    "subject_email": r["subject_email"] or "",
                    "subject_order_id": r["subject_order_id"] or "",
                    "status": r["status"] or "OPEN",
                    "details": r["details"] or "",
                    "submitted_by": r["submitted_by"] or "",
                    "reviewed_by": r["reviewed_by"] or "",
                    "created_at": float(r["created_at"]),
                    "updated_at": float(r["updated_at"] or r["created_at"]),
                })
    except Exception:
        pass
    return rows


def db_update_privacy_request(request_id: str, status: str, reviewed_by: str) -> bool:
    with _db_cursor(commit=True) as (eng, cur):
        ph = "%s" if eng == "mysql" else "?"
        cur.execute(
            f"UPDATE privacy_requests SET status = {ph}, reviewed_by = {ph}, updated_at = {ph} WHERE request_id = {ph}",
            (status[:32], reviewed_by[:120], time.time(), request_id),
        )
        return (cur.rowcount or 0) > 0


def db_anonymize_order_pii(order_id: Optional[str] = None, email: Optional[str] = None) -> int:
    """Apply DPDP Act 2023 Right to Erasure on customer order PII while retaining ledger total/ID."""
    if not order_id and not email:
        return 0
    with _db_cursor(commit=True) as (eng, cur):
        ph = "%s" if eng == "mysql" else "?"
        anon_tag = "ERASED-DPDP"
        if order_id:
            cur.execute(
                f"UPDATE orders SET customer_name={ph}, phone='', email='', aadhaar='', pan='', "
                f"address={ph}, card_last4='', status='Erased (DPDP)' WHERE order_id={ph}",
                (anon_tag, "Erased per DPDP Sec. 12(3)", order_id),
            )
        else:
            cur.execute(
                f"UPDATE orders SET customer_name={ph}, phone='', email='', aadhaar='', pan='', "
                f"address={ph}, card_last4='', status='Erased (DPDP)' WHERE LOWER(email)=LOWER({ph})",
                (anon_tag, "Erased per DPDP Sec. 12(3)", email),
            )
        return cur.rowcount or 0


DEFAULT_SETTINGS = {
    "policy_auto_dpb_draft": "true",
    "policy_salted_export": "true",
    "policy_mfa_required_for_admin": "true",
    "policy_block_public_registration": "true",
    "retention_log_days": "180",     # CERT-In Direction mandates >=180 days security log retention
    "retention_order_days": "365",
}


def db_get_settings() -> Dict[str, str]:
    merged = dict(DEFAULT_SETTINGS)
    try:
        with _db_cursor(commit=False) as (_eng, cur):
            cur.execute("SELECT setting_key, setting_value FROM system_settings")
            for r in cur.fetchall():
                merged[r["setting_key"]] = r["setting_value"]
    except Exception:
        pass
    return merged


def db_set_setting(key: str, value: str, updated_by: str) -> None:
    now = time.time()
    with _db_cursor(commit=True) as (eng, cur):
        if eng == "mysql":
            cur.execute(
                "INSERT INTO system_settings (setting_key, setting_value, updated_by, updated_at) "
                "VALUES (%s, %s, %s, %s) ON DUPLICATE KEY UPDATE "
                "setting_value=%s, updated_by=%s, updated_at=%s",
                (key[:60], str(value)[:250], updated_by[:120], now, str(value)[:250], updated_by[:120], now),
            )
        else:
            cur.execute(
                "INSERT INTO system_settings (setting_key, setting_value, updated_by, updated_at) "
                "VALUES (?, ?, ?, ?) ON CONFLICT(setting_key) DO UPDATE SET "
                "setting_value=excluded.setting_value, updated_by=excluded.updated_by, updated_at=excluded.updated_at",
                (key[:60], str(value)[:250], updated_by[:120], now),
            )


def db_enforce_retention() -> Dict[str, int]:
    """Prune expired sessions & transient rate-limit/nonce telemetry while preserving signed audit chain anchor."""
    now = time.time()
    settings = db_get_settings()
    log_days = max(180, int(settings.get("retention_log_days", "180") or 180))
    log_cutoff = now - (log_days * 86400)
    session_cutoff = now - (7 * 86400)
    rl_cutoff = now - (30 * 86400)
    pruned = {"expired_sessions": 0, "old_rate_limits": 0, "old_audit_logs": 0, "expired_nonces": 0}
    with _db_cursor(commit=True, immediate=True) as (eng, cur):
        ph = "%s" if eng == "mysql" else "?"
        cur.execute(f"DELETE FROM sessions WHERE expires_at < {ph} OR (revoked_at IS NOT NULL AND revoked_at < {ph})", (session_cutoff, session_cutoff))
        pruned["expired_sessions"] = cur.rowcount or 0
        cur.execute(f"DELETE FROM rate_limit_events WHERE created_at < {ph}", (rl_cutoff,))
        pruned["old_rate_limits"] = cur.rowcount or 0
        cur.execute(f"DELETE FROM rate_limit_hits WHERE created_at < {ph}", (now - 86400,))
        cur.execute(f"DELETE FROM hardware_nonces WHERE expires_at < {ph}", (now,))
        pruned["expired_nonces"] = cur.rowcount or 0
        cur.execute(
            f"SELECT entry_hash FROM audit_logs WHERE created_at < {ph} ORDER BY id DESC LIMIT 1",
            (log_cutoff,),
        )
        pruned_head = cur.fetchone()
        if pruned_head and pruned_head["entry_hash"]:
            anchor_h = pruned_head["entry_hash"]
            anchor_sig = _sign_audit_retention_anchor(anchor_h)
            for skey, sval in (("audit_chain_anchor_hash", anchor_h), ("audit_chain_anchor_sig", anchor_sig)):
                if eng == "mysql":
                    cur.execute(
                        "INSERT INTO system_settings (setting_key, setting_value, updated_by, updated_at) "
                        "VALUES (%s, %s, 'system:retention', %s) ON DUPLICATE KEY UPDATE setting_value=%s, updated_by='system:retention', updated_at=%s",
                        (skey, sval, now, sval, now),
                    )
                else:
                    cur.execute(
                        "INSERT INTO system_settings (setting_key, setting_value, updated_by, updated_at) "
                        "VALUES (?, ?, 'system:retention', ?) ON CONFLICT(setting_key) DO UPDATE SET "
                        "setting_value=excluded.setting_value, updated_by=excluded.updated_by, updated_at=excluded.updated_at",
                        (skey, sval, now),
                    )
        cur.execute(f"DELETE FROM audit_logs WHERE created_at < {ph}", (log_cutoff,))
        pruned["old_audit_logs"] = cur.rowcount or 0
    return pruned


def db_export_logical_backup() -> Dict[str, Any]:
    """Create integrity-checksummed logical JSON snapshot (with users+MFA+audit chain; zero ephemeral sessions)."""
    tables = (
        "users",
        "hardware_devices",
        "orders",
        "projects",
        "incidents",
        "submitted_reports",
        "privacy_requests",
        "system_settings",
        "canary_tokens",
        "audit_logs",
    )
    dump: Dict[str, Any] = {"created_at": time.time(), "engine": DB_ENGINE, "tables": {}}
    with _db_cursor(commit=False) as (_eng, cur):
        for t in tables:
            safe_t = security.validate_sql_identifier(t)
            cur.execute(f"SELECT * FROM {safe_t}")
            dump["tables"][safe_t] = [dict(r) for r in cur.fetchall()]
    canonical = json.dumps(dump["tables"], sort_keys=True, default=str).encode("utf-8")
    dump["sha256"] = hashlib.sha256(canonical).hexdigest()
    return dump


def db_restore_logical_backup(snapshot: Dict[str, Any]) -> Dict[str, int]:
    """Verify snapshot checksum and transactionally restore tables in FK-safe order without restoring old sessions."""
    if not isinstance(snapshot, dict) or "tables" not in snapshot or "sha256" not in snapshot:
        raise ValueError("Invalid backup snapshot structure.")
    canonical = json.dumps(snapshot["tables"], sort_keys=True, default=str).encode("utf-8")
    actual_hash = hashlib.sha256(canonical).hexdigest()
    if not hmac.compare_digest(actual_hash, snapshot["sha256"]):
        raise ValueError("Backup integrity checksum mismatch — possible tampering or corruption.")

    delete_order = (
        "sessions",
        "security_tokens",
        "hardware_nonces",
        "rate_limit_hits",
        "rate_limit_events",
        "hardware_devices",
        "users",
        "orders",
        "projects",
        "incidents",
        "submitted_reports",
        "privacy_requests",
        "system_settings",
        "canary_tokens",
        "audit_logs",
    )
    insert_order = (
        "users",
        "hardware_devices",
        "orders",
        "projects",
        "incidents",
        "submitted_reports",
        "privacy_requests",
        "system_settings",
        "canary_tokens",
        "audit_logs",
    )
    restored: Dict[str, int] = {}
    with _db_cursor(commit=True, immediate=True) as (eng, cur):
        ph = "%s" if eng == "mysql" else "?"
        # Clear child/ephemeral tables before parent deletes (preserves FK safety without reviving old sessions)
        for tbl_name in delete_order:
            if tbl_name in ("sessions", "security_tokens", "hardware_nonces", "rate_limit_hits", "rate_limit_events") or tbl_name in snapshot["tables"]:
                safe_t = security.validate_sql_identifier(tbl_name)
                cur.execute(f"DELETE FROM {safe_t}")
        for tbl_name in list(insert_order) + [k for k in snapshot["tables"] if k not in insert_order]:
            if tbl_name not in snapshot["tables"]:
                continue
            rows = snapshot["tables"][tbl_name]
            safe_t = security.validate_sql_identifier(tbl_name)
            count = 0
            for row in rows:
                if not row:
                    continue
                cols = [security.validate_sql_identifier(k) for k in row.keys()]
                col_list = ", ".join(cols)
                phs = ", ".join([ph] * len(cols))
                cur.execute(f"INSERT INTO {safe_t} ({col_list}) VALUES ({phs})", tuple(row[c] for c in cols))
                count += 1
            restored[safe_t] = count
    return restored


# ---------------------------------------------------------------- projects --
def db_get_projects() -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    try:
        with _db_cursor(commit=False) as (_eng, cur):
            cur.execute(
                "SELECT id, name, client, owner, deadline, budget, progress, status "
                "FROM projects ORDER BY id DESC"
            )
            for r in cur.fetchall():
                rows.append({
                    "id": r["id"],
                    "name": r["name"],
                    "client": r["client"],
                    "owner": r["owner"],
                    "deadline": r["deadline"] or "",
                    "budget": float(r["budget"] or 0),
                    "progress": int(r["progress"] or 0),
                    "status": r["status"] or "Planning",
                })
    except Exception as e:
        print(f"[DB] Error loading projects: {e}")
    return rows


def db_save_project(proj: Dict[str, Any]) -> Dict[str, Any]:
    with _db_cursor(commit=True) as (eng, cur):
        ph = ", ".join(["%s"] * 7) if eng == "mysql" else ", ".join(["?"] * 7)
        cur.execute(
            f"INSERT INTO projects (name, client, owner, deadline, budget, progress, status) "
            f"VALUES ({ph})",
            (
                proj["name"],
                proj["client"],
                proj["owner"],
                proj.get("deadline", ""),
                float(proj.get("budget") or 0),
                int(proj.get("progress") or 0),
                proj.get("status", "Planning"),
            ),
        )
        proj["id"] = cur.lastrowid
    return proj


def db_delete_project(project_id: int) -> bool:
    with _db_cursor(commit=True) as (eng, cur):
        ph = "%s" if eng == "mysql" else "?"
        cur.execute(f"DELETE FROM projects WHERE id = {ph}", (project_id,))
        return (cur.rowcount or 0) > 0


# --------------------------------------------------------------- audit/sms --
def db_save_sms(recipient: str, message: str, status: str = "DISPATCHED") -> None:
    sent_at = time.time()
    with _db_cursor(commit=True) as (eng, cur):
        ph = ", ".join(["%s"] * 4) if eng == "mysql" else ", ".join(["?"] * 4)
        cur.execute(
            f"INSERT INTO sms_audit (recipient, message, status, sent_at) VALUES ({ph})",
            (recipient, message, status, sent_at),
        )


def db_reset_runtime_telemetry() -> None:
    """Clear volatile demo telemetry while strictly preserving audit logs, sessions, orders, users, projects & privacy records."""
    with _db_cursor(commit=True) as (_eng, cur):
        for tbl in ("alerts", "incidents", "canary_hits", "submitted_reports"):
            cur.execute(f"DELETE FROM {tbl}")
