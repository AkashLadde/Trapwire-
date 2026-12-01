"""
TRAPWIRE — Core Security Primitives, Cryptographic Helpers, RBAC, Sessions, CSRF & Validation
============================================================================================
Centralizes production-grade security controls:
  - Environment mode & fail-closed secret validation (TRAPWIRE_ENV)
  - bcrypt password hashing (12 rounds) & password complexity verification
  - Encrypted PyOTP (TOTP) MFA secrets + hashed single-use recovery codes + local SVG QR generation
  - Server-side session & CSRF token generation, validation, expiration & revocation
  - Role-Based Access Control (RBAC) policy matrix (deny-by-default)
  - Single-use SHA-256-hashed verification/reset tokens
  - Strict outbound URL/IP SSRF guard & trusted-proxy client IP extraction
  - ReportLab XML escaping, CSV formula sanitization & SQL identifier validation
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import os
import re
import secrets
import socket
import time
from typing import Any, Iterable, Optional
from urllib.parse import urlparse
from xml.sax.saxutils import escape as xml_escape

import bcrypt
import pyotp
import qrcode
import qrcode.image.svg
from cryptography.fernet import Fernet, InvalidToken


# ---------------------------------------------------------------------------
# Environment & Fail-Closed Configuration Validation
# ---------------------------------------------------------------------------

WEAK_SECRET_SUBSTRINGS = (
    "change-me",
    "capstone-demo",
    "trapwire-export-salt",
    "default",
    "changeme",
    "secret123",
    "admin@2026",
    "strongpass",
    "rootpass",
    "password",
)

COMMON_WEAK_PASSWORDS = frozenset({
    "password",
    "password123",
    "123456",
    "12345678",
    "1234567890",
    "admin123",
    "admin@123",
    "admin@2026!",
    "welcome@123",
    "qwerty123",
    "letmein123",
    "iloveyou",
    "trapwire123",
    "p@ssw0rd",
    "Passw0rd!",
    "Changeme123!",
})

SAFE_SQL_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")
TOKEN_FORMAT_RE = re.compile(r"^[A-Za-z0-9_-]{16,96}$")
SAFE_FILENAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")

SESSION_IDLE_SECONDS = int(os.getenv("TRAPWIRE_SESSION_IDLE_SECONDS", "1800"))      # 30 minutes
SESSION_ABSOLUTE_SECONDS = int(os.getenv("TRAPWIRE_SESSION_MAX_SECONDS", "28800"))  # 8 hours
REAUTH_TTL_SECONDS = int(os.getenv("TRAPWIRE_REAUTH_TTL_SECONDS", "300"))           # 5 minutes
LOCKOUT_THRESHOLD = int(os.getenv("TRAPWIRE_LOCKOUT_THRESHOLD", "5"))
LOCKOUT_SECONDS = int(os.getenv("TRAPWIRE_LOCKOUT_SECONDS", "900"))                 # 15 minutes
MAX_BODY_BYTES = int(os.getenv("TRAPWIRE_MAX_BODY_BYTES", str(2 * 1024 * 1024)))    # 2 MB


def get_env_mode() -> str:
    raw = (os.getenv("TRAPWIRE_ENV") or "").strip().lower()
    if raw in ("production", "prod"):
        return "production"
    if raw in ("test", "testing"):
        return "test"
    if raw in ("development", "dev"):
        return "development"
    if os.getenv("RENDER"):
        return "production"
    return "development"


def is_production() -> bool:
    return get_env_mode() == "production"


def is_lab_enabled() -> bool:
    raw = os.getenv("TRAPWIRE_LAB_MODE")
    if raw is not None:
        return raw.strip().lower() not in ("0", "false", "no", "off")
    # Safe default: disabled in production unless explicitly opted in.
    return not is_production()


def _looks_weak_secret(val: str) -> bool:
    lower = (val or "").strip().lower()
    if not lower:
        return True
    return any(marker in lower for marker in WEAK_SECRET_SUBSTRINGS)


def validate_runtime_security(strict: Optional[bool] = None) -> dict[str, Any]:
    """
    Verify runtime secrets & security configuration.
    Raises RuntimeError in strict/production mode when mandatory secrets are missing or weak.
    """
    enforce = is_production() if strict is None else bool(strict)
    issues: list[str] = []
    warnings: list[str] = []

    secret = os.getenv("TRAPWIRE_SECRET", "").strip()
    if not secret or len(secret) < 32 or _looks_weak_secret(secret):
        issues.append("TRAPWIRE_SECRET must be set to a random value >= 32 characters (not default/placeholder).")

    hash_salt = os.getenv("TRAPWIRE_HASH_SALT", "").strip()
    if not hash_salt or len(hash_salt) < 24 or _looks_weak_secret(hash_salt):
        issues.append("TRAPWIRE_HASH_SALT must be set to a unique random value >= 24 characters.")

    cors_raw = os.getenv("TRAPWIRE_CORS_ORIGINS", "").strip()
    if "*" in cors_raw:
        issues.append("TRAPWIRE_CORS_ORIGINS cannot contain wildcard '*' when credentials are enabled.")

    if is_production() and is_lab_enabled():
        warnings.append(
            "TRAPWIRE_LAB_MODE is enabled in production environment; honeypot/lab shares runtime unless separately deployed."
        )

    mysql_host = os.getenv("MYSQL_HOST", "").strip().lower()
    mysql_ssl = os.getenv("MYSQL_SSL_CA", "").strip() or os.getenv("MYSQL_SSL", "").strip()
    if is_production() and mysql_host not in ("", "localhost", "127.0.0.1") and not mysql_ssl:
        warnings.append("Remote MySQL host configured without MYSQL_SSL_CA/MYSQL_SSL TLS verification.")

    if enforce and issues:
        raise RuntimeError("TRAPWIRE fail-closed security configuration check failed: " + " ".join(issues))

    return {
        "env_mode": get_env_mode(),
        "production": is_production(),
        "lab_enabled": is_lab_enabled(),
        "secret_configured": bool(secret and len(secret) >= 32 and not _looks_weak_secret(secret)),
        "hash_salt_configured": bool(hash_salt and len(hash_salt) >= 24 and not _looks_weak_secret(hash_salt)),
        "mfa_key_dedicated": bool(os.getenv("TRAPWIRE_MFA_KEY", "").strip()),
        "cookie_secure": is_production() or os.getenv("TRAPWIRE_COOKIE_SECURE", "").lower() in ("1", "true", "yes"),
        "cors_origins_configured": bool(cors_raw),
        "issues": issues,
        "warnings": warnings,
    }


def get_session_signing_secret() -> str:
    secret = os.getenv("TRAPWIRE_SECRET", "").strip()
    if secret and len(secret) >= 32 and not _looks_weak_secret(secret):
        return secret
    if is_production():
        raise RuntimeError("TRAPWIRE_SECRET missing or weak in production.")
    # Ephemeral per-process random fallback for non-production local/test runs ONLY
    # (never a predictable static string).
    global _EPHEMERAL_DEV_SECRET
    if _EPHEMERAL_DEV_SECRET is None:
        _EPHEMERAL_DEV_SECRET = secrets.token_urlsafe(48)
    return _EPHEMERAL_DEV_SECRET


_EPHEMERAL_DEV_SECRET: Optional[str] = None
_EPHEMERAL_DEV_SALT: Optional[str] = None


def get_hash_salt() -> str:
    salt = os.getenv("TRAPWIRE_HASH_SALT", "").strip()
    if salt and len(salt) >= 24 and not _looks_weak_secret(salt):
        return salt
    if is_production():
        raise RuntimeError("TRAPWIRE_HASH_SALT missing or weak in production.")
    global _EPHEMERAL_DEV_SALT
    if _EPHEMERAL_DEV_SALT is None:
        _EPHEMERAL_DEV_SALT = secrets.token_hex(32)
    return _EPHEMERAL_DEV_SALT


def get_allowed_cors_origins() -> list[str]:
    raw = os.getenv("TRAPWIRE_CORS_ORIGINS", "").strip()
    origins = [o.strip().rstrip("/") for o in raw.split(",") if o.strip() and o.strip() != "*"]
    if origins:
        return origins
    if is_production():
        return []
    # Local development defaults for single-server (8080) & dual-server lab (9000)
    return [
        "http://127.0.0.1:8080",
        "http://localhost:8080",
        "http://127.0.0.1:9000",
        "http://localhost:9000",
    ]


# ---------------------------------------------------------------------------
# Password Hashing & Policy (bcrypt)
# ---------------------------------------------------------------------------

def validate_password_policy(password: str, username: str = "", email: str = "") -> list[str]:
    errors: list[str] = []
    if not isinstance(password, str):
        return ["Password must be a string."]
    if len(password) < 12:
        errors.append("Password must be at least 12 characters long.")
    if len(password.encode("utf-8")) > 72:
        errors.append("Password exceeds maximum bcrypt byte length (72 bytes).")
    if not re.search(r"[A-Z]", password):
        errors.append("Password must contain at least one uppercase letter.")
    if not re.search(r"[a-z]", password):
        errors.append("Password must contain at least one lowercase letter.")
    if not re.search(r"\d", password):
        errors.append("Password must contain at least one digit.")
    if not re.search(r"[^A-Za-z0-9\s]", password):
        errors.append("Password must contain at least one special character.")

    pw_lower = password.lower()
    if pw_lower in COMMON_WEAK_PASSWORDS:
        errors.append("Password is too common or known compromised.")
    if username and len(username.strip()) >= 3 and username.strip().lower() in pw_lower:
        errors.append("Password must not contain the username.")
    if email and "@" in email:
        local = email.split("@", 1)[0].strip().lower()
        if len(local) >= 3 and local in pw_lower:
            errors.append("Password must not contain the email identifier.")
    return errors


def hash_password(password: str) -> str:
    pw_bytes = password.encode("utf-8")
    if len(pw_bytes) > 72:
        raise ValueError("Password exceeds 72 UTF-8 bytes.")
    return bcrypt.hashpw(pw_bytes, bcrypt.gensalt(rounds=12)).decode("utf-8")


def verify_password(password: str, password_hash: Optional[str]) -> bool:
    if not password or not password_hash:
        return False
    try:
        pw_bytes = password.encode("utf-8")
        if len(pw_bytes) > 72:
            return False
        return bool(bcrypt.checkpw(pw_bytes, password_hash.encode("utf-8")))
    except Exception:
        return False


# ---------------------------------------------------------------------------
# Encryption at Rest & PyOTP MFA + Recovery Codes
# ---------------------------------------------------------------------------

def _get_fernet() -> Fernet:
    explicit = os.getenv("TRAPWIRE_MFA_KEY", "").strip()
    if explicit:
        digest = hashlib.sha256(explicit.encode("utf-8")).digest()
        return Fernet(base64.urlsafe_b64encode(digest))
    base_secret = get_session_signing_secret()
    digest = hashlib.sha256(f"trapwire-mfa-at-rest:{base_secret}".encode("utf-8")).digest()
    return Fernet(base64.urlsafe_b64encode(digest))


def encrypt_secret(plaintext: str) -> str:
    return _get_fernet().encrypt(plaintext.encode("utf-8")).decode("utf-8")


def decrypt_secret(ciphertext: str) -> Optional[str]:
    if not ciphertext:
        return None
    try:
        return _get_fernet().decrypt(ciphertext.encode("utf-8")).decode("utf-8")
    except (InvalidToken, Exception):
        return None


def generate_totp_secret() -> str:
    return pyotp.random_base32()


def get_totp_provisioning_uri(secret: str, account_name: str, issuer: str = "TRAPWIRE SOC") -> str:
    totp = pyotp.TOTP(secret)
    return totp.provisioning_uri(name=account_name, issuer_name=issuer)


def verify_totp(secret: str, code: str, valid_window: int = 1) -> bool:
    clean = re.sub(r"\s+", "", str(code or ""))
    if not re.fullmatch(r"\d{6}", clean):
        return False
    try:
        return bool(pyotp.TOTP(secret).verify(clean, valid_window=valid_window))
    except Exception:
        return False


def generate_totp_qr_svg(uri: str) -> str:
    img = qrcode.make(uri, image_factory=qrcode.image.svg.SvgPathImage, box_size=8, border=2)
    return img.to_string(encoding="unicode")


def generate_recovery_codes(count: int = 8) -> tuple[list[str], list[str]]:
    """Return (plaintext_codes_for_one_time_display, sha256_hashed_codes_for_db)."""
    plain: list[str] = []
    hashed: list[str] = []
    for _ in range(count):
        raw = f"{secrets.token_hex(3).upper()}-{secrets.token_hex(3).upper()}"
        plain.append(raw)
        hashed.append(hash_token(raw.replace("-", "")))
    return plain, hashed


def verify_and_consume_recovery_code(candidate: str, stored_hashes: list[str]) -> tuple[bool, list[str]]:
    norm = re.sub(r"[^A-Za-z0-9]", "", str(candidate or "")).upper()
    if not norm or not stored_hashes:
        return False, stored_hashes
    cand_hash = hash_token(norm)
    remaining: list[str] = []
    matched = False
    for h in stored_hashes:
        if not matched and hmac.compare_digest(h, cand_hash):
            matched = True
            continue
        remaining.append(h)
    return matched, remaining


# ---------------------------------------------------------------------------
# Tokens & RBAC Matrix
# ---------------------------------------------------------------------------

def generate_token(nbytes: int = 32) -> str:
    return secrets.token_urlsafe(nbytes)


def hash_token(raw_token: str) -> str:
    return hashlib.sha256((raw_token or "").encode("utf-8")).hexdigest()


CANONICAL_ROLES = frozenset({
    "Administrator",
    "Security Lead",
    "Manager",
    "SOC Analyst",
    "Viewer",
})

ROLE_ALIASES = {
    "administrator": "Administrator",
    "admin": "Administrator",
    "security lead": "Security Lead",
    "security_lead": "Security Lead",
    "dpo": "Security Lead",
    "compliance officer": "Security Lead",
    "manager": "Manager",
    "soc analyst": "SOC Analyst",
    "soc_analyst": "SOC Analyst",
    "analyst": "SOC Analyst",
    "viewer": "Viewer",
    "auditor": "Viewer",
}


def normalize_role(role: Optional[str]) -> str:
    r = (role or "").strip()
    if r in CANONICAL_ROLES:
        return r
    return ROLE_ALIASES.get(r.lower(), "Viewer")


# Permission matrix (deny-by-default)
ROLE_PERMISSIONS: dict[str, frozenset[str]] = {
    "Administrator": frozenset({
        "dashboard:read",
        "alerts:read", "alerts:ack",
        "orders:read", "orders:write", "orders:delete", "orders:export",
        "users:read", "users:write", "users:delete", "users:role", "users:lock",
        "projects:read", "projects:write", "projects:delete",
        "reports:read", "reports:create", "reports:authorize_submit",
        "dpb:read", "dpb:download",
        "hardware:read", "hardware:control", "hardware:ingest",
        "canary:manage",
        "security:read", "security:sessions", "security:audit", "security:config",
        "privacy:read", "privacy:write", "privacy:approve_erasure",
        "demo:reset",
    }),
    "Security Lead": frozenset({
        "dashboard:read",
        "alerts:read", "alerts:ack",
        "orders:read",
        "users:read", "users:lock",
        "projects:read",
        "reports:read", "reports:create", "reports:authorize_submit",
        "dpb:read", "dpb:download",
        "hardware:read", "hardware:control",
        "canary:manage",
        "security:read", "security:sessions", "security:audit",
        "privacy:read", "privacy:write", "privacy:approve_erasure",
    }),
    "Manager": frozenset({
        "dashboard:read",
        "alerts:read",
        "orders:read", "orders:write", "orders:delete", "orders:export",
        "users:read",
        "projects:read", "projects:write", "projects:delete",
        "reports:read", "reports:create",
        "dpb:read", "dpb:download",
        "hardware:read",
        "privacy:read", "privacy:write",
    }),
    "SOC Analyst": frozenset({
        "dashboard:read",
        "alerts:read", "alerts:ack",
        "orders:read",
        "projects:read",
        "reports:read", "reports:create",
        "dpb:read", "dpb:download",
        "hardware:read", "hardware:control",
        "canary:manage",
        "security:read", "security:audit",
        "privacy:read",
    }),
    "Viewer": frozenset({
        "dashboard:read",
        "alerts:read",
        "orders:read",
        "projects:read",
        "reports:read",
        "dpb:read",
        "hardware:read",
        "privacy:read",
    }),
}


def has_permission(role: Optional[str], permission: str) -> bool:
    canonical = normalize_role(role)
    return permission in ROLE_PERMISSIONS.get(canonical, frozenset())


# ---------------------------------------------------------------------------
# Trusted Proxy IP Extraction & Outbound SSRF Guard
# ---------------------------------------------------------------------------

def _parse_trusted_proxies() -> list[ipaddress._BaseNetwork]:
    raw = os.getenv("TRAPWIRE_TRUSTED_PROXIES", "").strip()
    nets = []
    for item in raw.split(","):
        item = item.strip()
        if not item:
            continue
        try:
            if "/" in item:
                nets.append(ipaddress.ip_network(item, strict=False))
            else:
                addr = ipaddress.ip_address(item)
                prefix = 32 if addr.version == 4 else 128
                nets.append(ipaddress.ip_network(f"{addr}/{prefix}", strict=False))
        except ValueError:
            continue
    return nets


def get_client_ip(request: Any) -> str:
    peer_ip = request.client.host if getattr(request, "client", None) and request.client.host else "127.0.0.1"
    trusted = _parse_trusted_proxies()
    if not trusted:
        return peer_ip
    try:
        peer_addr = ipaddress.ip_address(peer_ip)
    except ValueError:
        return peer_ip
    if not any(peer_addr in net for net in trusted):
        return peer_ip

    xff = (request.headers.get("x-forwarded-for") or "").strip()
    if xff:
        for part in reversed([p.strip() for p in xff.split(",") if p.strip()]):
            try:
                cand = ipaddress.ip_address(part)
                if not any(cand in net for net in trusted):
                    return str(cand)
            except ValueError:
                continue
        first = xff.split(",")[0].strip()
        try:
            return str(ipaddress.ip_address(first))
        except ValueError:
            pass
    return peer_ip


def is_public_routable_ip(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address((ip_str or "").strip())
    except ValueError:
        return False
    return bool(
        addr.is_global
        and not addr.is_private
        and not addr.is_loopback
        and not addr.is_link_local
        and not addr.is_multicast
        and not addr.is_reserved
        and not addr.is_unspecified
    )


def validate_outbound_url(url: str, allowed_hosts: Optional[Iterable[str]] = None) -> tuple[bool, str]:
    parsed = urlparse((url or "").strip())
    if parsed.scheme not in ("https", "http"):
        return False, "Unsupported URL scheme."
    if parsed.username or parsed.password:
        return False, "Embedded credentials are forbidden in URLs."
    host = (parsed.hostname or "").strip().lower()
    if not host:
        return False, "Missing hostname."
    if host in ("localhost", "ip6-localhost", "metadata.google.internal"):
        return False, "Internal/metadata hostname forbidden."

    if allowed_hosts is not None:
        allowed_set = {h.lower() for h in allowed_hosts}
        if host not in allowed_set:
            return False, "Host not in explicit allowlist."

    try:
        ip_obj = ipaddress.ip_address(host)
        if not is_public_routable_ip(str(ip_obj)):
            return False, "Non-public IP address forbidden."
    except ValueError:
        # Resolve DNS and check every returned IP
        try:
            infos = socket.getaddrinfo(host, parsed.port or (443 if parsed.scheme == "https" else 80), type=socket.SOCK_STREAM)
        except socket.gaierror:
            return False, "DNS resolution failed."
        if not infos:
            return False, "No resolved IP addresses."
        for info in infos:
            ip_val = info[4][0]
            if not is_public_routable_ip(ip_val):
                return False, "Hostname resolved to non-public IP."
    return True, "ok"


# ---------------------------------------------------------------------------
# Output Escaping, Filename Validation, SQL Identifiers & CSV Protection
# ---------------------------------------------------------------------------

def pdf_escape(value: Any, max_len: int = 500) -> str:
    """Escape XML/HTML entities & strip control chars before passing into ReportLab Paragraph."""
    text = str(value if value is not None else "")
    text = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", " ", text)
    return xml_escape(text[:max_len], {'"': "&quot;", "'": "&#x27;"})


def sanitize_csv_cell(value: Any) -> str:
    s = str(value if value is not None else "")
    if s and s[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + s
    return s


def validate_sql_identifier(name: str) -> str:
    clean = (name or "").strip()
    if not SAFE_SQL_IDENT_RE.fullmatch(clean):
        raise ValueError(f"Unsafe SQL identifier rejected: {clean!r}")
    return clean


def validate_token_format(token: str) -> bool:
    return bool(TOKEN_FORMAT_RE.fullmatch(str(token or "")))


def safe_resolve_child(base_dir: str, filename: str, allowed_exts: tuple[str, ...] = (".pdf",)) -> Optional[str]:
    clean_name = os.path.basename((filename or "").strip())
    if clean_name != (filename or "").strip():
        return None
    if not SAFE_FILENAME_RE.fullmatch(clean_name):
        return None
    if allowed_exts and not clean_name.lower().endswith(allowed_exts):
        return None
    base_real = os.path.realpath(base_dir)
    target_real = os.path.realpath(os.path.join(base_real, clean_name))
    try:
        if os.path.commonpath([base_real, target_real]) != base_real:
            return None
    except ValueError:
        return None
    return target_real


def redact_sensitive_dict(data: dict[str, Any]) -> dict[str, Any]:
    sensitive_keys = ("password", "password_attempt", "secret", "token", "mfa", "otp", "recovery", "aadhaar", "pan")
    out: dict[str, Any] = {}
    for k, v in data.items():
        if any(sk in k.lower() for sk in sensitive_keys):
            out[k] = "[REDACTED]"
        else:
            out[k] = v
    return out
