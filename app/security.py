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
from html import escape as html_escape
import ipaddress
import os
import re
import secrets
import socket
import time
from typing import Any, Iterable, Optional
from urllib.parse import urljoin, urlparse

import bcrypt
import certifi
import pyotp
import qrcode
import qrcode.image.svg
import requests
import urllib3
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

    mysql_host = os.getenv("MYSQL_HOST", "").strip()
    mysql_user = os.getenv("MYSQL_USER", "").strip()
    mysql_pass = os.getenv("MYSQL_PASSWORD", "")
    mysql_db = os.getenv("MYSQL_DATABASE", "").strip()
    mysql_ssl = os.getenv("MYSQL_SSL_CA", "").strip() or os.getenv("MYSQL_SSL", "").strip()

    if enforce:
        if not mysql_host or not mysql_user or not mysql_pass or not mysql_db:
            issues.append(
                "MYSQL_HOST, MYSQL_USER, MYSQL_PASSWORD, and MYSQL_DATABASE are required in production (SQLite fallback is forbidden)."
            )
        else:
            try:
                validate_sql_identifier(mysql_db)
            except ValueError:
                issues.append("MYSQL_DATABASE contains invalid characters.")
            if mysql_pass.lower() in COMMON_WEAK_PASSWORDS or _looks_weak_secret(mysql_pass):
                issues.append("MYSQL_PASSWORD uses a prohibited weak/default credential.")

    if is_production() and mysql_host.lower() not in ("", "localhost", "127.0.0.1") and not mysql_ssl:
        warnings.append("Remote MySQL host configured without MYSQL_SSL_CA/MYSQL_SSL TLS verification.")

    if enforce and issues:
        raise RuntimeError("TRAPWIRE fail-closed security configuration check failed: " + " ".join(issues))

    return {
        "env_mode": get_env_mode(),
        "production": is_production(),
        "sqlite_fallback_allowed": not is_production(),
        "lab_enabled": is_lab_enabled(),
        "secret_configured": bool(secret and len(secret) >= 32 and not _looks_weak_secret(secret)),
        "hash_salt_configured": bool(hash_salt and len(hash_salt) >= 24 and not _looks_weak_secret(hash_salt)),
        "mfa_key_dedicated": bool(os.getenv("TRAPWIRE_MFA_KEY", "").strip()),
        "audit_hmac_key_dedicated": bool(os.getenv("TRAPWIRE_AUDIT_HMAC_KEY", "").strip()),
        "mysql_configured": bool(mysql_host and mysql_user and mysql_pass and mysql_db),
        "mysql_tls_configured": bool(mysql_ssl),
        "cookie_secure": is_production() or os.getenv("TRAPWIRE_COOKIE_SECURE", "").lower() in ("1", "true", "yes"),
        "cors_origins_configured": bool(cors_raw),
        "allowed_hosts_configured": bool(os.getenv("TRAPWIRE_ALLOWED_HOSTS", "").strip()),
        "issues": issues,
        "warnings": warnings,
    }


HOST_HEADER_RE = re.compile(r"^[A-Za-z0-9.\-:\[\]]{1,253}$")


def get_allowed_hosts() -> list[str]:
    """Return configured Host header allowlist (explicit env config or Render hostname; never dev CORS defaults)."""
    hosts: list[str] = []
    raw = os.getenv("TRAPWIRE_ALLOWED_HOSTS", "").strip()
    if raw:
        hosts.extend(h.strip().lower() for h in raw.split(",") if h.strip() and h.strip() != "*")
    render_host = os.getenv("RENDER_EXTERNAL_HOSTNAME", "").strip().lower()
    if render_host and render_host not in hosts:
        hosts.append(render_host)
    explicit_cors = os.getenv("TRAPWIRE_CORS_ORIGINS", "").strip()
    if explicit_cors:
        for origin in explicit_cors.split(","):
            origin = origin.strip()
            if not origin or origin == "*":
                continue
            netloc = urlparse(origin).netloc.strip().lower()
            if netloc and netloc not in hosts:
                hosts.append(netloc)
    return hosts


def is_valid_host_header(host_header: str) -> bool:
    """Prevent Host header injection / password-reset poisoning."""
    clean = (host_header or "").strip().lower()
    if not clean or not HOST_HEADER_RE.fullmatch(clean):
        return False
    allowed = get_allowed_hosts()
    if allowed:
        hostname_only = clean.split(":", 1)[0] if not clean.startswith("[") else clean
        allowed_names = {h.split(":", 1)[0] if not h.startswith("[") else h for h in allowed}
        return clean in allowed or hostname_only in allowed_names
    return True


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

def _derive_fernet(raw_key: str) -> Fernet:
    digest = hashlib.sha256(raw_key.encode("utf-8")).digest()
    return Fernet(base64.urlsafe_b64encode(digest))


def _get_fernet() -> Fernet:
    explicit = os.getenv("TRAPWIRE_MFA_KEY", "").strip()
    if explicit:
        return _derive_fernet(explicit)
    base_secret = get_session_signing_secret()
    return _derive_fernet(f"trapwire-mfa-at-rest:{base_secret}")


def get_audit_hmac_key() -> bytes:
    """Return secret HMAC key (outside database) for tamper-evident audit chain signatures."""
    explicit = os.getenv("TRAPWIRE_AUDIT_HMAC_KEY", "").strip()
    if explicit:
        return hashlib.sha256(f"trapwire-audit-explicit:{explicit}".encode("utf-8")).digest()
    base_secret = get_session_signing_secret()
    return hashlib.sha256(f"trapwire-audit-hmac-v1:{base_secret}".encode("utf-8")).digest()


def _get_fernet_candidates() -> list[Fernet]:
    keys: list[Fernet] = [_get_fernet()]
    prev_raw = os.getenv("TRAPWIRE_MFA_KEY_PREVIOUS", "").strip()
    if prev_raw:
        for k in prev_raw.split(","):
            ks = k.strip()
            if ks:
                keys.append(_derive_fernet(ks))
    base_secret = os.getenv("TRAPWIRE_SECRET", "").strip()
    if base_secret and os.getenv("TRAPWIRE_MFA_KEY", "").strip():
        keys.append(_derive_fernet(f"trapwire-mfa-at-rest:{base_secret}"))
    return keys


def encrypt_secret(plaintext: str) -> str:
    return _get_fernet().encrypt(plaintext.encode("utf-8")).decode("utf-8")


def decrypt_secret(ciphertext: str) -> Optional[str]:
    if not ciphertext:
        return None
    token_bytes = ciphertext.encode("utf-8")
    for f in _get_fernet_candidates():
        try:
            return f.decrypt(token_bytes).decode("utf-8")
        except (InvalidToken, Exception):
            continue
    return None


def rotate_secret_ciphertext(ciphertext: str) -> Optional[str]:
    """Decrypt with active or previous MFA key and re-encrypt under current primary key."""
    plain = decrypt_secret(ciphertext)
    if not plain:
        return None
    return encrypt_secret(plain)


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
        "hardware:read", "hardware:control", "hardware:ingest", "hardware:manage",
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
        "hardware:read", "hardware:control", "hardware:manage",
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
    # Unwrap IPv6-mapped IPv4 (::ffff:127.0.0.1) and 6to4/Teredo transition addresses
    if isinstance(addr, ipaddress.IPv6Address):
        if addr.ipv4_mapped is not None:
            return is_public_routable_ip(str(addr.ipv4_mapped))
        if addr.sixtofour is not None and not is_public_routable_ip(str(addr.sixtofour)):
            return False
        if addr.teredo is not None:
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


def _is_obfuscated_ip_literal(host: str) -> bool:
    """Reject decimal integers, hex (0x7f000001), or octal dotted quads (0177.0.0.1)."""
    if re.fullmatch(r"\d+", host) or host.startswith("0x") or re.fullmatch(r"0x[0-9a-f.]+", host):
        return True
    parts = host.split(".")
    if len(parts) in (2, 3, 4) and all(re.fullmatch(r"(?:0[0-7]+|0x[0-9a-f]+|\d+)", p) for p in parts):
        if any(len(p) > 1 and p.startswith("0") for p in parts):
            return True
        if len(parts) < 4:
            return True
    return False


def resolve_and_validate_outbound_url(
    url: str,
    allowed_hosts: Optional[Iterable[str]] = None,
) -> tuple[bool, str, str, Any]:
    """Resolve hostname once, reject non-public/obfuscated targets, and return a pinned connect IP."""
    parsed = urlparse((url or "").strip())
    if parsed.scheme not in ("https", "http"):
        return False, "Unsupported URL scheme.", "", parsed
    if parsed.username or parsed.password:
        return False, "Embedded credentials are forbidden in URLs.", "", parsed
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        return False, "Missing hostname.", "", parsed
    if host in ("localhost", "ip6-localhost", "metadata.google.internal") or host.endswith(".internal") or host.endswith(".local"):
        return False, "Internal/metadata hostname forbidden.", "", parsed
    if _is_obfuscated_ip_literal(host):
        return False, "Alternative integer/octal/hex IP representation forbidden.", "", parsed

    if allowed_hosts is not None:
        allowed_set = {h.lower() for h in allowed_hosts}
        if host not in allowed_set:
            return False, "Host not in explicit allowlist.", "", parsed

    try:
        ip_obj = ipaddress.ip_address(host)
        if not is_public_routable_ip(str(ip_obj)):
            return False, "Non-public IP address forbidden.", "", parsed
        return True, "ok", str(ip_obj), parsed
    except ValueError:
        try:
            infos = socket.getaddrinfo(host, parsed.port or (443 if parsed.scheme == "https" else 80), type=socket.SOCK_STREAM)
        except socket.gaierror:
            return False, "DNS resolution failed.", "", parsed
        if not infos:
            return False, "No resolved IP addresses.", "", parsed
        validated_ips: list[str] = []
        for info in infos:
            ip_val = info[4][0]
            if not is_public_routable_ip(ip_val):
                return False, "Hostname resolved to non-public IP.", "", parsed
            validated_ips.append(ip_val)
        return True, "ok", validated_ips[0], parsed


def validate_outbound_url(url: str, allowed_hosts: Optional[Iterable[str]] = None) -> tuple[bool, str]:
    ok, reason, _ip, _parsed = resolve_and_validate_outbound_url(url, allowed_hosts=allowed_hosts)
    return ok, reason


def safe_http_get(
    url: str,
    allowed_hosts: Optional[Iterable[str]] = None,
    timeout: tuple[float, float] = (2.0, 3.0),
    max_bytes: int = 131072,
    max_redirects: int = 2,
) -> requests.Response:
    """Execute outbound HTTP GET pinning validated resolved IP directly before connect (zero TOCTOU DNS rebinding)."""
    current = (url or "").strip()
    u_timeout = urllib3.Timeout(connect=timeout[0], read=timeout[1])
    for hop in range(max_redirects + 1):
        ok, reason, pinned_ip, parsed = resolve_and_validate_outbound_url(current, allowed_hosts=allowed_hosts)
        if not ok or not pinned_ip:
            raise ValueError(f"Blocked outbound URL ({reason})")
        if (parsed.scheme or "").lower() != "https":
            raise ValueError("Blocked outbound URL (HTTPS is required)")

        hostname = (parsed.hostname or "").strip().lower()
        port = parsed.port or 443
        path_qs = parsed.path or "/"
        if parsed.query:
            path_qs += "?" + parsed.query

        pool = None
        resp_raw = None
        try:
            pool = urllib3.HTTPSConnectionPool(
                pinned_ip,
                port=port,
                timeout=u_timeout,
                cert_reqs="CERT_REQUIRED",
                ca_certs=certifi.where(),
                assert_hostname=hostname,
                server_hostname=hostname,
                retries=False,
            )

            req_headers = {"Host": parsed.netloc, "User-Agent": "TRAPWIRE-SecurityCheck/1.0"}
            resp_raw = pool.urlopen("GET", path_qs, headers=req_headers, redirect=False, preload_content=False)

            if resp_raw.status in (301, 302, 303, 307, 308):
                loc = resp_raw.headers.get("location")
                if not loc or hop >= max_redirects:
                    raise ValueError("Redirect disallowed or limit exceeded.")
                current = urljoin(current, loc)
                continue

            chunks: list[bytes] = []
            total = 0
            while True:
                chunk = resp_raw.read(8192)
                if not chunk:
                    break
                total += len(chunk)
                if total > max_bytes:
                    raise ValueError("Outbound response exceeded maximum allowed size.")
                chunks.append(chunk)

            out = requests.Response()
            out.status_code = int(resp_raw.status)
            out.url = current
            out.headers.update(dict(resp_raw.headers.items()))
            out._content = b"".join(chunks)
            return out
        finally:
            try:
                if resp_raw is not None:
                    resp_raw.release_conn()
            except Exception:
                pass
            try:
                if pool is not None:
                    pool.close()
            except Exception:
                pass
    raise ValueError("Maximum redirects exceeded.")


# ---------------------------------------------------------------------------
# Output Escaping, Filename Validation, SQL Identifiers & CSV Protection
# ---------------------------------------------------------------------------

def pdf_escape(value: Any, max_len: int = 500) -> str:
    """Escape XML/HTML entities & strip control chars before passing into ReportLab Paragraph."""
    text = str(value if value is not None else "")
    text = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", " ", text)
    return html_escape(text[:max_len], quote=True)


def sanitize_csv_cell(value: Any) -> str:
    s = str(value if value is not None else "")
    stripped = s.lstrip(" \t\r\n")
    if s and (s[0] in ("=", "+", "-", "@", "\t", "\r", "\n") or stripped.startswith(("=", "+", "-", "@"))):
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
