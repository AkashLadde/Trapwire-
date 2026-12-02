"""
TRAPWIRE — Server-Side Session Auth, MFA Enforcement, CSRF, RBAC & Rate Limiting
==============================================================================
Single source of truth for request authentication, RBAC authorization, CSRF
verification, WebSocket authentication, rate limiting, and audit logging.
"""

from __future__ import annotations

import hmac
import threading
import time
from collections import defaultdict
from typing import Any, Optional

from fastapi import HTTPException, Request, WebSocket

from app import database, security


# ---------------------------------------------------------------------------
# Sliding-Window Rate Limiter
# ---------------------------------------------------------------------------

_RL_LOCK = threading.Lock()
_RL_BUCKETS: dict[tuple[str, str], list[float]] = defaultdict(list)

# In-memory test-only token capture when running in explicit test mode.
# Never exposed over any HTTP endpoint.
_TEST_MAIL_OUTBOX: list[dict[str, Any]] = []


def record_outbound_token_email(email: str, purpose: str, raw_token: str, expires_in: int) -> None:
    """Dispatch stub for email verification / password reset notifications.

    Never writes raw tokens to logs or HTTP responses. Captures in process memory
    only when TRAPWIRE_ENV=test so automated integration tests can verify single-use flows.
    """
    if security.get_env_mode() == "test":
        _TEST_MAIL_OUTBOX.append({
            "email": email,
            "purpose": purpose,
            "token": raw_token,
            "expires_in": expires_in,
            "sent_at": time.time(),
        })
        if len(_TEST_MAIL_OUTBOX) > 100:
            del _TEST_MAIL_OUTBOX[:-50]


def reset_rate_limiter() -> None:
    with _RL_LOCK:
        _RL_BUCKETS.clear()
    database.db_clear_rate_limit_hits()


_CRITICAL_FAIL_CLOSED_BUCKETS = (
    "login_ip",
    "login_user",
    "mfa_verify",
    "pwd_reset_ip",
    "pwd_reset_confirm",
    "bootstrap_ip",
    "hw_telemetry",
)


def enforce_rate_limit(
    bucket: str,
    key: str,
    ip: str,
    endpoint: str,
    limit: int,
    window_sec: int,
) -> None:
    """Shared DB-backed sliding-window rate limiter with fail-closed behavior on sensitive auth buckets."""
    allowed = False
    retry_after = 1
    try:
        allowed, retry_after = database.db_check_and_record_rate_limit(bucket, key, limit, window_sec)
    except Exception:
        if any(bucket.startswith(p) for p in _CRITICAL_FAIL_CLOSED_BUCKETS) and security.is_production():
            raise HTTPException(
                status_code=503,
                detail="Authentication protection store temporarily unavailable.",
            )
        # Non-production / non-critical fallback uses local thread-safe sliding window
        now = time.time()
        cutoff = now - window_sec
        bkey = (bucket, key)
        with _RL_LOCK:
            hits = [t for t in _RL_BUCKETS[bkey] if t > cutoff]
            if len(hits) >= limit:
                allowed = False
                retry_after = max(1, int(hits[0] + window_sec - now) + 1)
            else:
                hits.append(now)
                allowed = True
            _RL_BUCKETS[bkey] = hits

    if not allowed:
        database.db_record_rate_limit(bucket=bucket, client_key=key, ip_address=ip, endpoint=endpoint)
        database.db_log_audit(
            event_type="rate_limit_exceeded",
            severity="warning",
            target=endpoint,
            outcome="blocked",
            ip_address=ip,
            details={"bucket": bucket, "limit": limit, "window_sec": window_sec},
        )
        raise HTTPException(
            status_code=429,
            detail=f"Rate limit exceeded on {bucket}. Retry in {retry_after}s.",
            headers={"Retry-After": str(retry_after)},
        )


# ---------------------------------------------------------------------------
# Session Retrieval, Lifecycle & Revocation
# ---------------------------------------------------------------------------

def _validate_session_row(sess_row: Optional[dict]) -> Optional[dict]:
    if not sess_row:
        return None
    now = time.time()
    if sess_row.get("revoked_at") is not None:
        return None
    if float(sess_row.get("expires_at") or 0) <= now:
        return None
    if now - float(sess_row.get("last_seen_at") or 0) > security.SESSION_IDLE_SECONDS:
        database.db_revoke_session(sess_row["session_id_hash"], reason="idle_timeout")
        return None

    # Verify backing user is still active and unlocked
    user = database.db_get_auth_user(sess_row.get("email") or sess_row.get("username") or "")
    if not user:
        return None
    if user["status"].lower() in ("locked", "disabled", "suspended"):
        return None
    if float(user.get("locked_until") or 0) > now:
        return None

    # Always reflect latest DB role/email
    sess_row["role"] = user["role"]
    sess_row["user"] = user

    if now - float(sess_row.get("last_seen_at") or 0) > 30:
        database.db_touch_session(sess_row["session_id_hash"])
    return sess_row


def get_session_record(request: Request, allow_unverified_mfa: bool = False) -> Optional[dict]:
    try:
        raw_sid = request.session.get("sid")
    except Exception:
        raw_sid = None
    if not raw_sid:
        return None
    row = _validate_session_row(database.db_get_session_by_id(raw_sid))
    if not row:
        return None
    if not allow_unverified_mfa and not row.get("mfa_verified"):
        return None
    return row


def is_authenticated_request(request: Request) -> bool:
    return get_session_record(request, allow_unverified_mfa=False) is not None


def get_csrf_token_for_request(request: Request) -> str:
    row = get_session_record(request, allow_unverified_mfa=True)
    if row and row.get("csrf_token"):
        return str(row["csrf_token"])
    # Pre-auth CSRF token stored inside signed cookie for login / reset forms
    try:
        tok = request.session.get("pre_csrf")
        if not tok:
            tok = security.generate_token(24)
            request.session["pre_csrf"] = tok
        return str(tok)
    except Exception:
        return ""


def issue_new_session(
    request: Request,
    user: dict,
    mfa_verified: bool,
) -> dict:
    """Regenerate session identifier (prevents session fixation) and return session metadata."""
    try:
        old_sid = request.session.get("sid")
        if old_sid:
            old_row = database.db_get_session_by_id(old_sid)
            if old_row:
                database.db_revoke_session(old_row["session_id_hash"], reason="session_rotated")
        request.session.clear()
    except Exception:
        pass

    raw_sid = security.generate_token(32)
    csrf_tok = security.generate_token(32)
    ip = security.get_client_ip(request)
    ua = request.headers.get("user-agent", "")

    created = database.db_create_session(
        raw_session_id=raw_sid,
        user_id=user["id"],
        username=user["username"],
        email=user["email"],
        role=user["role"],
        csrf_token=csrf_tok,
        ip_address=ip,
        user_agent=ua,
        mfa_verified=mfa_verified,
    )
    request.session["sid"] = raw_sid
    return {
        "session_id_hash": created["session_id_hash"],
        "csrf_token": csrf_tok,
        "user": user,
        "role": user["role"],
        "mfa_verified": mfa_verified,
    }


def verify_csrf(request: Request, sess: Optional[dict] = None) -> None:
    expected = ""
    if sess and sess.get("csrf_token"):
        expected = sess["csrf_token"]
    else:
        try:
            expected = request.session.get("pre_csrf", "")
        except Exception:
            expected = ""

    provided = (
        request.headers.get("x-csrf-token")
        or request.headers.get("X-CSRF-Token")
        or ""
    ).strip()

    if not expected or not provided or not hmac.compare_digest(expected, provided):
        database.db_log_audit(
            event_type="csrf_rejected",
            severity="warning",
            actor_username=(sess or {}).get("username", ""),
            actor_role=(sess or {}).get("role", ""),
            target=request.url.path,
            outcome="blocked",
            ip_address=security.get_client_ip(request),
            details={"reason": "csrf_token_mismatch_or_missing"},
        )
        raise HTTPException(status_code=403, detail="CSRF token validation failed.")

    # Origin defense-in-depth when Origin header is present
    origin = (request.headers.get("origin") or "").strip().rstrip("/")
    if origin:
        expected_origin = f"{request.url.scheme}://{request.url.netloc}".rstrip("/")
        allowed = set(security.get_allowed_cors_origins()) | {expected_origin}
        if origin not in allowed:
            database.db_log_audit(
                event_type="csrf_origin_rejected",
                severity="warning",
                actor_username=(sess or {}).get("username", ""),
                target=request.url.path,
                outcome="blocked",
                ip_address=security.get_client_ip(request),
                details={"origin": origin},
            )
            raise HTTPException(status_code=403, detail="Origin not allowed for state-changing request.")


def require_auth(
    request: Request,
    permission: Optional[str] = None,
    csrf: bool = False,
    require_reauth: bool = False,
    allow_partial_mfa: bool = False,
) -> dict:
    # Detect whether session exists before MFA check so we return informative 403 vs 401
    try:
        raw_sid = request.session.get("sid")
    except Exception:
        raw_sid = None

    if not raw_sid:
        raise HTTPException(status_code=401, detail="Authentication required.")

    row = _validate_session_row(database.db_get_session_by_id(raw_sid))
    if not row:
        try:
            request.session.clear()
        except Exception:
            pass
        raise HTTPException(status_code=401, detail="Session expired or revoked. Please log in again.")

    if not row.get("mfa_verified") and not allow_partial_mfa:
        raise HTTPException(status_code=403, detail="MFA verification required.")

    if csrf:
        verify_csrf(request, row)

    if permission and not security.has_permission(row["role"], permission):
        database.db_log_audit(
            event_type="rbac_denied",
            severity="warning",
            actor_username=row["username"],
            actor_role=row["role"],
            target=request.url.path,
            outcome="denied",
            ip_address=security.get_client_ip(request),
            details={"required_permission": permission},
        )
        raise HTTPException(status_code=403, detail=f"Insufficient permissions ({permission}).")

    if require_reauth:
        now = time.time()
        if now - float(row.get("reauth_at") or 0) > security.REAUTH_TTL_SECONDS:
            raise HTTPException(status_code=403, detail="Recent password re-authentication required for this operation.")

    return row


def authenticate_websocket(websocket: WebSocket, permission: str = "alerts:read") -> Optional[dict]:
    """Validate session & origin on WebSocket upgrade before accept()."""
    origin = (websocket.headers.get("origin") or "").strip().rstrip("/")
    if origin:
        ws_scheme = "https" if websocket.url.scheme in ("wss", "https") else "http"
        self_origin = f"{ws_scheme}://{websocket.headers.get('host', '')}".rstrip("/")
        allowed = set(security.get_allowed_cors_origins()) | {self_origin}
        if origin not in allowed:
            return None

    try:
        raw_sid = websocket.session.get("sid")
    except Exception:
        raw_sid = None
    if not raw_sid:
        return None
    row = _validate_session_row(database.db_get_session_by_id(raw_sid))
    if not row or not row.get("mfa_verified"):
        return None
    if not security.has_permission(row["role"], permission):
        return None
    return row


def is_websocket_session_still_valid(raw_sid: Optional[str], permission: str = "alerts:read") -> bool:
    """Re-verify live DB session, lock status, and RBAC permission mid-stream."""
    if not raw_sid:
        return False
    row = _validate_session_row(database.db_get_session_by_id(raw_sid))
    if not row or not row.get("mfa_verified"):
        return False
    return security.has_permission(row["role"], permission)


def verify_origin_header(request: Request) -> None:
    origin = (request.headers.get("origin") or "").strip().rstrip("/")
    if not origin:
        return
    expected_origin = f"{request.url.scheme}://{request.url.netloc}".rstrip("/")
    allowed = set(security.get_allowed_cors_origins()) | {expected_origin}
    if origin not in allowed:
        database.db_log_audit(
            event_type="origin_rejected",
            severity="warning",
            target=request.url.path,
            outcome="blocked",
            ip_address=security.get_client_ip(request),
            details={"origin": origin},
        )
        raise HTTPException(status_code=403, detail="Origin not allowed.")
