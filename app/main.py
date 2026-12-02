"""
TRAPWIRE — Main Enterprise Defender Server & DPDP Governance Engine
====================================================================
Hardened production architecture:
  - Server-side database sessions + CSRF protection + RBAC (deny-by-default)
  - bcrypt password hashing + PyOTP MFA + single-use time-limited reset tokens
  - Strict CORS origin allowlist, CSP nonces & security HTTP headers
  - Authenticated/origin-checked WebSockets, SSRF-safe external lookups & ReportLab escaping
  - Gated honeypot/lab isolation (disabled by default in production)
"""

from __future__ import annotations

import asyncio
import csv
import io
import os
import secrets
import threading
import time
import uuid
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Literal, Optional

import re
import requests
from typing import Annotated
from fastapi import Body, Depends, FastAPI, HTTPException, Request, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pydantic import AfterValidator, BaseModel, ConfigDict, Field, field_validator
from starlette.middleware.sessions import SessionMiddleware

from app import auth, data, database, dpb, hardware, lab, reports, security, state


# ---------------------------------------------------------------------------
# Strict Request Schemas (Pydantic)
# ---------------------------------------------------------------------------

_EMAIL_SYNTAX_RE = re.compile(r"^[^\s@<>\"';]{1,64}@[^\s@<>\"';]{1,128}\.[^\s@<>\"';]{2,32}$")


def _validate_safe_email(v: str) -> str:
    clean = (v or "").strip().lower()
    if not _EMAIL_SYNTAX_RE.fullmatch(clean):
        raise ValueError("Invalid email address format.")
    return clean


SafeEmail = Annotated[str, AfterValidator(_validate_safe_email)]


def _require_dep(permission: Optional[str] = None, csrf: bool = False, reauth: bool = False, partial_mfa: bool = False):
    def _dep(request: Request) -> dict:
        return auth.require_auth(
            request,
            permission=permission,
            csrf=csrf,
            require_reauth=reauth,
            allow_partial_mfa=partial_mfa,
        )
    return Depends(_dep)


class _StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class LoginRequest(_StrictModel):
    username: str = Field(..., min_length=1, max_length=128)
    password: str = Field(..., min_length=1, max_length=128)


class MfaVerifyRequest(_StrictModel):
    code: str = Field(..., min_length=4, max_length=32)


class BootstrapAdminRequest(_StrictModel):
    username: str = Field(..., min_length=3, max_length=64)
    email: SafeEmail
    name: str = Field(..., min_length=2, max_length=120)
    password: str = Field(..., min_length=12, max_length=72)


class ReauthRequest(_StrictModel):
    password: str = Field(..., min_length=1, max_length=128)
    mfa_code: Optional[str] = Field(default=None, max_length=32)


class ChangePasswordRequest(_StrictModel):
    current_password: str = Field(..., min_length=1, max_length=128)
    new_password: str = Field(..., min_length=12, max_length=72)


class MfaEnrollStartRequest(_StrictModel):
    current_password: str = Field(..., min_length=1, max_length=128)


class MfaEnrollConfirmRequest(_StrictModel):
    code: str = Field(..., min_length=6, max_length=12)


class MfaDisableRequest(_StrictModel):
    current_password: str = Field(..., min_length=1, max_length=128)
    code: str = Field(..., min_length=4, max_length=32)


class PasswordResetRequestModel(_StrictModel):
    email: SafeEmail


class PasswordResetConfirmModel(_StrictModel):
    token: str = Field(..., min_length=16, max_length=128)
    new_password: str = Field(..., min_length=12, max_length=72)


class EmailVerifyConfirmModel(_StrictModel):
    token: str = Field(..., min_length=16, max_length=128)


class OrderCreateModel(_StrictModel):
    order_id: Optional[str] = Field(default=None, max_length=32)
    customer_name: str = Field(..., min_length=1, max_length=120)
    phone: str = Field(default="", max_length=32)
    email: str = Field(default="", max_length=120)
    aadhaar: str = Field(default="", max_length=32)
    pan: str = Field(default="", max_length=32)
    card_last4: str = Field(default="", max_length=16)
    address: str = Field(default="", max_length=400)
    item: str = Field(default="General Merchandise", max_length=120)
    order_value: float = Field(default=0.0, ge=0.0, le=100_000_000.0)
    status: str = Field(default="Processing", max_length=32)


class UserCreateModel(_StrictModel):
    name: str = Field(..., min_length=2, max_length=120)
    email: SafeEmail
    username: Optional[str] = Field(default=None, min_length=3, max_length=64)
    role: str = Field(default="Viewer", max_length=64)
    dept: str = Field(default="Operations", max_length=64)
    status: str = Field(default="Invited", max_length=32)
    password: Optional[str] = Field(default=None, min_length=12, max_length=72)


class UserRoleUpdateModel(_StrictModel):
    role: str = Field(..., min_length=2, max_length=64)


class UserLockModel(_StrictModel):
    locked: bool = True
    seconds: int = Field(default=security.LOCKOUT_SECONDS, ge=60, le=86400 * 30)


class ProjectCreateModel(_StrictModel):
    name: str = Field(..., min_length=2, max_length=120)
    client: str = Field(default="Internal", max_length=120)
    owner: str = Field(default="", max_length=120)
    deadline: str = Field(default="", max_length=32)
    status: str = Field(default="Planning", max_length=32)
    budget: float = Field(default=0.0, ge=0.0, le=1_000_000_000.0)
    progress: int = Field(default=0, ge=0, le=100)


class IncidentUpdateModel(_StrictModel):
    incident_status: Literal["OPEN", "TRIAGED", "CONTAINED", "AUTHORIZED_FILING", "CLOSED"]
    assigned_to: str = Field(default="", max_length=120)
    notes: str = Field(default="", max_length=1000)


class ReportAuthorizeModel(_StrictModel):
    filing_notes: str = Field(default="Reviewed and authorized by DPO / Security Lead.", max_length=500)


class CanaryCreateModel(_StrictModel):
    purpose: str = Field(default="manual_soc_canary", max_length=120)
    ttl_hours: int = Field(default=24, ge=1, le=720)


class CanaryDetailsModel(_StrictModel):
    screen: Optional[str] = Field(default="unknown", max_length=32)
    color_depth: Optional[Any] = None
    timezone: Optional[str] = Field(default="unknown", max_length=64)
    language: Optional[str] = Field(default="unknown", max_length=32)
    platform: Optional[str] = Field(default="unknown", max_length=64)
    cores: Optional[Any] = None


class HardwareMuteModel(_StrictModel):
    muted: Optional[bool] = None


class HardwareTelemetryModel(_StrictModel):
    node_id: str = Field(..., min_length=1, max_length=64)
    location: str = Field(default="", max_length=120)
    service: str = Field(..., min_length=1, max_length=64)
    port: int = Field(..., ge=1, le=65535)
    attacker_ip: str = Field(default="", max_length=64)
    raw_payload: str = Field(default="", max_length=200)
    level: Literal["info", "warning", "critical"] = "warning"


class HardwareHeartbeatModel(_StrictModel):
    node_id: str = Field(..., min_length=1, max_length=64)
    hostname: str = Field(default="", max_length=128)
    status: str = Field(default="ONLINE", max_length=32)
    uptime_seconds: int = Field(default=0, ge=0)
    services: list[str] = Field(default_factory=list, max_length=20)


class HardwareDeviceRegisterModel(_StrictModel):
    device_id: str = Field(..., min_length=3, max_length=64, pattern=r"^[A-Za-z0-9._-]+$")
    device_name: str = Field(..., min_length=2, max_length=120)
    org_id: str = Field(default="default", min_length=1, max_length=64)
    allowed_ip: str = Field(default="", max_length=64)


class PrivacyRequestModel(_StrictModel):
    request_type: Literal[
        "consent_grant", "consent_withdraw", "access", "correction", "erasure", "support_ticket"
    ]
    subject_email: str = Field(default="", max_length=120)
    subject_order_id: str = Field(default="", max_length=32)
    details: str = Field(default="", max_length=1000)


class PrivacyResolveModel(_StrictModel):
    status: Literal["APPROVED", "REJECTED", "COMPLETED"]
    execute_erasure: bool = False


class SecuritySettingsUpdateModel(_StrictModel):
    policy_auto_dpb_draft: Optional[bool] = None
    policy_salted_export: Optional[bool] = None
    policy_mfa_required_for_admin: Optional[bool] = None
    policy_block_public_registration: Optional[bool] = None
    retention_log_days: Optional[int] = Field(default=None, ge=180, le=3650)
    retention_order_days: Optional[int] = Field(default=None, ge=30, le=3650)


class AttackerSessionEventModel(_StrictModel):
    event: str = Field(default="session_start", max_length=64)
    ip: Optional[str] = Field(default="", max_length=64)
    user: Optional[str] = Field(default="operator", max_length=64)
    tool: Optional[str] = Field(default="Kali Pentest Console", max_length=80)
    payload: Optional[str] = Field(default="", max_length=400)
    target: Optional[str] = Field(default="/api/orders", max_length=128)
    files: Optional[str] = Field(default="", max_length=200)
    node: Optional[str] = Field(default="", max_length=80)
    script: Optional[str] = Field(default="", max_length=80)
    password_attempt: Optional[str] = Field(default="", max_length=128)

    @field_validator("event")
    @classmethod
    def _clean_event(cls, v: str) -> str:
        cleaned = "".join(c for c in v if c.isalnum() or c in ("_", "-"))
        return cleaned or "session_start"


# ---------------------------------------------------------------------------
# App Initialization & Lifespan (Fail-Closed in Production)
# ---------------------------------------------------------------------------

def _is_trusted_hardware_ingest(request: Request) -> bool:
    tok = (os.getenv("TRAPWIRE_HW_INGEST_TOKEN") or "").strip()
    hdr = (request.headers.get("x-hardware-token") or "").strip()
    if tok and hdr and len(tok) >= 16:
        import hmac as _hmac
        return _hmac.compare_digest(tok, hdr)
    return False


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Validate secrets/config (fail-closed in prod), hydrate DB state & start hardware bridge."""
    security.validate_runtime_security()
    db_ready = True
    try:
        database.init_db()
    except database.DatabaseUnavailableError:
        db_ready = False
        print("[STARTUP DEGRADED] MySQL unreachable at startup; serving fail-closed 503 mode (SQLite fallback disabled).")
    if db_ready and security.is_lab_enabled():
        lab.init_lab_db()

    if db_ready:
        try:
            alerts = database.db_get_alerts(limit=100)
            if alerts:
                state.ALERTS.clear()
                state.ALERTS.extend(alerts)
            hits = database.db_get_canary_hits(limit=50)
            if hits:
                state.CANARY_HITS.clear()
                state.CANARY_HITS.extend(hits)
            saved_reports = database.db_get_submitted_reports(limit=50)
            if saved_reports:
                state.SUBMITTED_REPORTS.clear()
                state.SUBMITTED_REPORTS.extend(saved_reports)
            latest_inc = database.db_get_latest_incident()
            if latest_inc:
                state.BREACH.clear()
                state.BREACH.update(latest_inc)
            dpb.load_from_db()
        except Exception as e:
            print(f"[STARTUP HYDRATION WARNING] {e}")

    hardware.start(
        asyncio.get_running_loop(),
        alert_sink=broadcast_alert,
        geo_resolver=resolve_ip_geolocation,
    )
    if os.getenv("TRAPWIRE_ENABLE_GEO_LOOKUP", "0") == "1":
        _start_network_intel_warmup()
    yield


app = FastAPI(
    title="TRAPWIRE Defender & DPDP Governance Engine",
    lifespan=lifespan,
    docs_url=None if security.is_production() else "/docs",
    redoc_url=None,
    openapi_url=None if security.is_production() else "/openapi.json",
)


class _PayloadTooLargeError(Exception):
    pass


def _attach_security_headers(response, request: Request, nonce: str) -> None:
    path = request.url.path
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=()")
    response.headers.setdefault("Cross-Origin-Opener-Policy", "same-origin")
    if request.url.scheme == "https" or security.is_production():
        response.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
    if not path.startswith("/lab/shop/"):
        csp = (
            f"default-src 'self'; "
            f"script-src 'self' 'nonce-{nonce}'; "
            f"style-src 'self' 'unsafe-inline'; "
            f"img-src 'self' data:; "
            f"font-src 'self'; "
            f"connect-src 'self' ws: wss:; "
            f"frame-ancestors 'none'; "
            f"object-src 'none'; "
            f"base-uri 'self'; "
            f"form-action 'self'"
        )
        response.headers.setdefault("Content-Security-Policy", csp)
    if path.startswith(("/api/", "/company/", "/dpb", "/canary/")):
        response.headers.setdefault("Cache-Control", "no-store, no-cache, must-revalidate, max-age=0")
        response.headers.setdefault("Pragma", "no-cache")


@app.exception_handler(database.DatabaseUnavailableError)
async def db_unavailable_handler(request: Request, _exc: database.DatabaseUnavailableError):
    resp = JSONResponse({"ok": False, "error": "Service database unavailable."}, status_code=503)
    _attach_security_headers(resp, request, getattr(request.state, "csp_nonce", secrets.token_urlsafe(12)))
    return resp


@app.exception_handler(Exception)
async def unhandled_exception_handler(request: Request, _exc: Exception):
    resp = JSONResponse({"ok": False, "error": "Internal application error."}, status_code=500)
    _attach_security_headers(resp, request, getattr(request.state, "csp_nonce", secrets.token_urlsafe(12)))
    return resp


@app.middleware("http")
async def security_and_lab_middleware(request: Request, call_next):
    """Enforce Host check, Content-Length & streamed body cap, CSP nonces & security headers."""
    nonce = secrets.token_urlsafe(16)
    request.state.csp_nonce = nonce

    host_hdr = request.headers.get("host", "")
    if host_hdr and not security.is_valid_host_header(host_hdr):
        resp = JSONResponse({"ok": False, "error": "Invalid Host header."}, status_code=400)
        _attach_security_headers(resp, request, nonce)
        return resp

    content_length = request.headers.get("content-length")
    if content_length:
        try:
            if int(content_length) > security.MAX_BODY_BYTES:
                resp = JSONResponse({"ok": False, "error": "Payload too large."}, status_code=413)
                _attach_security_headers(resp, request, nonce)
                return resp
        except ValueError:
            resp = JSONResponse({"ok": False, "error": "Invalid Content-Length header."}, status_code=400)
            _attach_security_headers(resp, request, nonce)
            return resp

    orig_receive = getattr(request, "_receive", None)
    if orig_receive is not None:
        received_bytes = 0

        async def _bounded_receive():
            nonlocal received_bytes
            msg = await orig_receive()
            if msg.get("type") == "http.request":
                received_bytes += len(msg.get("body", b""))
                if received_bytes > security.MAX_BODY_BYTES:
                    raise _PayloadTooLargeError()
            return msg

        request._receive = _bounded_receive

    if security.is_lab_enabled():
        await lab.inspect_http_request(request)

    try:
        response = await call_next(request)
    except _PayloadTooLargeError:
        response = JSONResponse({"ok": False, "error": "Payload too large."}, status_code=413)

    _attach_security_headers(response, request, nonce)
    return response


app.add_middleware(
    SessionMiddleware,
    secret_key=security.get_session_signing_secret(),
    https_only=security.is_production() or os.getenv("TRAPWIRE_COOKIE_SECURE", "").lower() in ("1", "true", "yes"),
    same_site="lax",
    max_age=security.SESSION_ABSOLUTE_SECONDS,
)

_cors_origins = security.get_allowed_cors_origins()
app.add_middleware(
    CORSMiddleware,
    allow_origins=_cors_origins,
    allow_credentials=bool(_cors_origins),
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Content-Type", "X-CSRF-Token", "Authorization", "X-Hardware-Token"],
    expose_headers=["X-Canary-Tracking-Url"],
)

BASE_DIR = Path(__file__).resolve().parent.parent
app.mount("/static", StaticFiles(directory=str(BASE_DIR / "static")), name="static")
templates = Jinja2Templates(directory=str(BASE_DIR / "templates"))
app.include_router(dpb.router)
if security.is_lab_enabled():
    app.include_router(lab.router)


def _tpl_ctx(request: Request, **extra: Any) -> dict[str, Any]:
    return {
        "request": request,
        "csrf_token": auth.get_csrf_token_for_request(request),
        "csp_nonce": getattr(request.state, "csp_nonce", ""),
        "lab_enabled": security.is_lab_enabled(),
        "env_mode": security.get_env_mode(),
        **extra,
    }


# ---------------------------------------------------------------------------
# SSRF-Safe IP Intelligence & Alert Pipeline
# ---------------------------------------------------------------------------

REAL_PUBLIC_IP_CACHE: Optional[str] = None
REAL_PUBLIC_GEO_CACHE: Optional[dict] = None
_SIMULATED_PREFIXES = ("192.0.2.", "198.51.100.", "203.0.113.")

_OFFLINE_GEO = {
    "isp": "Localhost / Offline Network",
    "city": "Local",
    "country": "Internal",
    "region": "",
    "org": "Local Loopback",
    "as": "",
    "timezone": "UTC",
}
_GEO_CACHE: dict[str, dict] = {}
_INTEL_WARM_STARTED = False
MAX_WS_CLIENTS = 50


def _warm_network_intel_worker() -> None:
    """Resolve host public IP via HTTPS with SSRF validation only when explicitly opted in."""
    global REAL_PUBLIC_IP_CACHE, REAL_PUBLIC_GEO_CACHE
    url = "https://ipwho.is/"
    try:
        resp = security.safe_http_get(url, allowed_hosts={"ipwho.is"}, timeout=(1.5, 2.0), max_bytes=65536)
        if resp.ok:
            geo_data = resp.json()
            if geo_data.get("success"):
                REAL_PUBLIC_IP_CACHE = str(geo_data.get("ip") or "127.0.0.1")[:45]
                conn = geo_data.get("connection") or {}
                tz = geo_data.get("timezone") or {}
                REAL_PUBLIC_GEO_CACHE = {
                    "isp": str(conn.get("isp") or "Unknown ISP")[:80],
                    "city": str(geo_data.get("city") or "Unknown")[:60],
                    "country": str(geo_data.get("country") or "Unknown")[:60],
                    "region": str(geo_data.get("region") or "")[:60],
                    "org": str(conn.get("org") or conn.get("isp") or "Unknown Org")[:80],
                    "as": str(conn.get("asn") or "")[:32],
                    "timezone": str(tz.get("id") or "UTC")[:60],
                }
                return
    except Exception:
        pass
    REAL_PUBLIC_IP_CACHE = REAL_PUBLIC_IP_CACHE or "127.0.0.1"
    REAL_PUBLIC_GEO_CACHE = REAL_PUBLIC_GEO_CACHE or dict(_OFFLINE_GEO)


def _start_network_intel_warmup() -> None:
    global _INTEL_WARM_STARTED
    if _INTEL_WARM_STARTED:
        return
    _INTEL_WARM_STARTED = True
    threading.Thread(target=_warm_network_intel_worker, daemon=True).start()


def get_real_network_intel() -> tuple[str, dict]:
    if REAL_PUBLIC_IP_CACHE and REAL_PUBLIC_GEO_CACHE:
        return REAL_PUBLIC_IP_CACHE, REAL_PUBLIC_GEO_CACHE
    return "127.0.0.1", dict(_OFFLINE_GEO)


def resolve_ip_geolocation(ip: str) -> dict:
    """SSRF-safe geolocation lookup over HTTPS with explicit public-IP validation."""
    clean = (ip or "").strip()
    if clean.startswith(_SIMULATED_PREFIXES):
        return {
            "isp": "Simulated Lab Network (RFC 5737)",
            "city": "Lab Subnet",
            "country": "Simulated",
            "org": "RFC 5737 TEST-NET",
            "region": "",
            "as": "",
        }
    if not security.is_public_routable_ip(clean):
        return {
            "isp": "Private / Local Network",
            "city": "Local",
            "country": "Internal",
            "org": "Local Network",
            "region": "",
            "as": "",
        }
    if clean in _GEO_CACHE:
        return _GEO_CACHE[clean]

    if os.getenv("TRAPWIRE_ENABLE_GEO_LOOKUP", "0") == "1":
        lookup_url = f"https://ipwho.is/{clean}"
        try:
            resp = security.safe_http_get(lookup_url, allowed_hosts={"ipwho.is"}, timeout=(1.5, 2.0), max_bytes=65536)
            if resp.ok:
                j = resp.json()
                if j.get("success"):
                    conn = j.get("connection") or {}
                    result = {
                        "isp": str(conn.get("isp") or "Unknown ISP")[:80],
                        "city": str(j.get("city") or "Unknown")[:60],
                        "country": str(j.get("country") or "Unknown")[:60],
                        "org": str(conn.get("org") or conn.get("isp") or "Unknown")[:80],
                        "region": str(j.get("region") or "")[:60],
                        "as": str(conn.get("asn") or "")[:32],
                    }
                    if len(_GEO_CACHE) > 500:
                        _GEO_CACHE.clear()
                    _GEO_CACHE[clean] = result
                    return result
        except Exception:
            pass

    fallback = {
        "isp": "External IP (Lookup Disabled/Offline)",
        "city": "Unknown",
        "country": "Unknown",
        "org": "Unresolved",
        "region": "",
        "as": "",
    }
    if len(_GEO_CACHE) > 500:
        _GEO_CACHE.clear()
    _GEO_CACHE[clean] = fallback
    return fallback


async def auto_submit_report(
    stage: str = "preliminary",
    reason: str = "Intrusion detected",
    authorized_by: Optional[str] = None,
):
    """Build breach PDF draft & record in simulated DPB registry requiring explicit DPO authorization."""
    settings = database.db_get_settings()
    if settings.get("policy_auto_dpb_draft", "true").lower() != "true" and not authorized_by:
        return None

    if not state.BREACH.get("incident_id"):
        state.BREACH["incident_id"] = "INC-" + uuid.uuid4().hex[:8].upper()
    if not state.BREACH.get("detected_at"):
        state.BREACH["detected_at"] = time.time()

    breach_copy = dict(state.BREACH)
    breach_copy["reason"] = reason
    pdf_bytes = reports.build_breach_report_pdf(breach_copy, state.ALERTS, state.CANARY_HITS, stage=stage)
    filename = reports.save_submitted_report(pdf_bytes, state.BREACH["incident_id"], stage)

    auth_status = "AUTHORIZED_SIMULATED" if authorized_by else "PENDING_REVIEW"
    ack_status = "ACKNOWLEDGED (AUTHORIZED)" if authorized_by else "PENDING_DPO_AUTH"

    ack = dpb.receive_submission(pdf_bytes, {
        "incident_id": state.BREACH["incident_id"],
        "stage": stage,
        "company_name": "TrapWire Pvt Ltd",
        "attacker_ip": state.BREACH.get("download_ip") or state.BREACH.get("attacker_ip"),
        "attacker_isp": state.BREACH.get("download_isp") or state.BREACH.get("attacker_isp"),
        "detected_at": state.BREACH.get("detected_at"),
        "reason": reason,
        "ack_status": ack_status,
        "authorization_status": auth_status,
        "authorized_by": authorized_by or "",
    })

    record = {
        "incident_id": state.BREACH["incident_id"],
        "stage": stage,
        "filename": filename,
        "submitted_at": time.time(),
        "ack_number": ack["ack_number"],
        "ack_status": ack_status,
        "authorization_status": auth_status,
        "authorized_by": authorized_by or "",
        "download_url": f"/api/submitted-reports/{filename}",
        "dpb_url": f"/dpb/submission/{ack['ack_number']}",
        "attacker_ip": state.BREACH.get("attacker_ip"),
        "attacker_isp": state.BREACH.get("attacker_isp"),
    }
    state.SUBMITTED_REPORTS.append(record)
    if len(state.SUBMITTED_REPORTS) > 200:
        del state.SUBMITTED_REPORTS[:-100]
    database.db_save_submitted_report(record)
    database.db_save_incident(state.BREACH, stage=stage, ack_number=ack["ack_number"])
    label = "Preliminary Draft" if stage == "preliminary" else "Final Draft"

    alert = state.new_alert(
        f"📄 DPDP BREACH REPORT DRAFT GENERATED ({label}). "
        f"Registry Ref: {ack['ack_number']} ({auth_status}).",
        level="critical",
        meta=record,
    )
    await broadcast_alert(alert)
    return record


async def broadcast_alert(alert: dict):
    """Persist alert, notify hardware bridge cleanly, and push over authenticated WebSockets."""
    if len(state.ALERTS) > 500:
        del state.ALERTS[:-250]
    try:
        database.db_save_alert(alert)
    except Exception as e:
        print(f"[DB LOG ERROR] {e}")

    try:
        hardware.notify(alert)
    except Exception as e:
        print(f"[HARDWARE NOTIFY ERROR] {e}")

    dead = []
    for ws in list(state.ADMIN_SOCKETS):
        raw_sid = state.ADMIN_SOCKET_SESSIONS.get(ws)
        if not auth.is_websocket_session_still_valid(raw_sid, permission="alerts:read"):
            dead.append(ws)
            try:
                await ws.close(code=4401)
            except Exception:
                pass
            continue
        try:
            await ws.send_json(alert)
        except Exception:
            dead.append(ws)
    for ws in dead:
        if ws in state.ADMIN_SOCKETS:
            state.ADMIN_SOCKETS.remove(ws)
        state.ADMIN_SOCKET_SESSIONS.pop(ws, None)
        state.ADMIN_SOCKET_USERS.pop(ws, None)


async def _close_revoked_sockets(
    session_id_hash: Optional[str] = None,
    user_id: Optional[int] = None,
) -> int:
    """Immediately close active WebSocket streams whose session or user was revoked/locked/changed."""
    target_sid_hashed = session_id_hash
    closed = 0
    for ws in list(state.ADMIN_SOCKETS):
        raw_sid = state.ADMIN_SOCKET_SESSIONS.get(ws)
        ws_uid = state.ADMIN_SOCKET_USERS.get(ws)
        sid_match = bool(target_sid_hashed and raw_sid and security.hash_token(raw_sid) == target_sid_hashed)
        uid_match = bool(user_id is not None and ws_uid == user_id)
        if sid_match or uid_match or not auth.is_websocket_session_still_valid(raw_sid, permission="alerts:read"):
            try:
                await ws.close(code=4401)
            except Exception:
                pass
            if ws in state.ADMIN_SOCKETS:
                state.ADMIN_SOCKETS.remove(ws)
            state.ADMIN_SOCKET_SESSIONS.pop(ws, None)
            state.ADMIN_SOCKET_USERS.pop(ws, None)
            closed += 1
    return closed


lab.configure(alert_sink=broadcast_alert, report_sink=auto_submit_report)


# ---------------------------------------------------------------------------
# Health, Landing & Public Views
# ---------------------------------------------------------------------------

@app.get("/healthz")
@app.get("/api/health")
def healthz():
    db_status = database.db_health_check()
    if not db_status["ok"]:
        return JSONResponse(
            {
                "status": "degraded",
                "db_ok": False,
                "db_engine": db_status["engine"],
                "env": security.get_env_mode(),
                "lab_enabled": security.is_lab_enabled(),
            },
            status_code=503,
        )
    return JSONResponse({
        "status": "ok",
        "db_ok": True,
        "db_engine": db_status["engine"],
        "env": security.get_env_mode(),
        "lab_enabled": security.is_lab_enabled(),
    })


@app.get("/", response_class=HTMLResponse)
def landing(request: Request):
    base = str(request.base_url).rstrip("/")
    return templates.TemplateResponse(request, "index.html", _tpl_ctx(
        request,
        company_url=f"{base}/company/login",
        attacker_url=f"{base}/attacker/login" if security.is_lab_enabled() else "",
    ))


@app.get("/company/login", response_class=HTMLResponse)
def company_login_page(request: Request):
    sess = auth.get_session_record(request, allow_unverified_mfa=False)
    if sess:
        return RedirectResponse("/company/dashboard", status_code=302)
    return templates.TemplateResponse(request, "company_login.html", _tpl_ctx(
        request,
        bootstrap_allowed=(
            database.db_count_auth_users() == 0 and bool(os.getenv("TRAPWIRE_BOOTSTRAP_TOKEN", "").strip())
        ),
    ))


# ---------------------------------------------------------------------------
# Gated Attacker Console Routes (Disabled by default in production)
# ---------------------------------------------------------------------------

def _require_lab_route():
    if not security.is_lab_enabled():
        raise HTTPException(status_code=404, detail="Attacker lab simulation is disabled.")


@app.get("/attacker/login", response_class=HTMLResponse)
def attacker_login_page(request: Request):
    _require_lab_route()
    base = str(request.base_url).rstrip("/")
    return templates.TemplateResponse(request, "attacker_login.html", _tpl_ctx(
        request,
        target_api_base=base,
        console_url="/attacker/console",
        target_username="demo_operator",
    ))


@app.get("/attacker", response_class=HTMLResponse)
@app.get("/attacker/console", response_class=HTMLResponse)
def attacker_console_page(request: Request):
    _require_lab_route()
    base = str(request.base_url).rstrip("/")
    return templates.TemplateResponse(request, "attacker_portal.html", _tpl_ctx(
        request,
        target_username="demo_operator",
        wordlist=["SimWord01!", "TestPhrase#02", "DecoyKey@03", "SampleCred$04", "AuditPass%05"],
        target_api_base=base,
        login_url="/attacker/login",
    ))


# ---------------------------------------------------------------------------
# Authentication, MFA, Re-Auth, Password Reset & Email Verification
# ---------------------------------------------------------------------------

async def _parse_login_body(request: Request) -> tuple[str, str]:
    ctype = (request.headers.get("content-type") or "").lower()
    if "application/json" in ctype:
        try:
            body = await request.json()
        except Exception:
            raise HTTPException(status_code=400, detail="Invalid JSON payload.")
        parsed = LoginRequest.model_validate(body)
        return parsed.username, parsed.password
    form = await request.form()
    parsed = LoginRequest(
        username=str(form.get("username") or ""),
        password=str(form.get("password") or ""),
    )
    return parsed.username, parsed.password


# Pre-computed dummy bcrypt hash for timing-equalized unknown-user rejection
_DUMMY_BCRYPT_HASH = security.hash_password("Trapwire!TimingGuard#9941")


@app.post("/api/auth/bootstrap")
async def api_auth_bootstrap(request: Request, body: BootstrapAdminRequest):
    """One-time initial admin bootstrap when ZERO provisioned auth users exist."""
    expected_tok = os.getenv("TRAPWIRE_BOOTSTRAP_TOKEN", "").strip()
    provided_tok = (request.headers.get("x-bootstrap-token") or "").strip()
    import hmac as _hmac
    if not expected_tok or not _hmac.compare_digest(expected_tok, provided_tok):
        raise HTTPException(status_code=403, detail="Bootstrap disabled or invalid bootstrap token.")
    if database.db_count_auth_users() > 0:
        raise HTTPException(status_code=409, detail="Bootstrap already completed.")

    pw_errs = security.validate_password_policy(body.password, body.username, body.email)
    if pw_errs:
        raise HTTPException(status_code=400, detail=" ".join(pw_errs))

    created = database.db_upsert_auth_user(
        username=body.username,
        email=body.email,
        name=body.name,
        role="Administrator",
        password_hash=security.hash_password(body.password),
        email_verified=True,
        created_by="api:bootstrap",
    )
    database.db_log_audit(
        event_type="admin_bootstrapped",
        actor_username=created["username"],
        actor_role="Administrator",
        target=created["email"],
        outcome="success",
        ip_address=security.get_client_ip(request),
    )
    return JSONResponse({"ok": True, "username": created["username"], "role": created["role"]})


@app.post("/api/auth/register")
async def api_auth_register(request: Request):
    """Public self-registration is disabled by policy (admin invite/provisioning required)."""
    ip = security.get_client_ip(request)
    database.db_log_audit(
        event_type="public_registration_blocked",
        severity="warning",
        target="/api/auth/register",
        outcome="blocked",
        ip_address=ip,
    )
    raise HTTPException(
        status_code=403,
        detail="Public registration is disabled. Request provisioning from an Administrator.",
    )


def _find_valid_totp_step(secret: str, code: str, valid_window: int = 1) -> Optional[int]:
    """Return matching 30s TOTP time-step counter if valid (supports replay blocking)."""
    clean = re.sub(r"\s+", "", str(code or ""))
    if not re.fullmatch(r"\d{6}", clean):
        return None
    import hmac as _hmac
    import pyotp as _pyotp
    totp = _pyotp.TOTP(secret)
    now_step = int(time.time()) // 30
    for offset in range(-valid_window, valid_window + 1):
        step = now_step + offset
        if step >= 0 and _hmac.compare_digest(totp.at(step * 30), clean):
            return step
    return None


@app.post("/api/login")
async def api_login(request: Request):
    ip = security.get_client_ip(request)
    auth.verify_origin_header(request)
    auth.enforce_rate_limit("login_ip", ip, ip, "/api/login", limit=15, window_sec=60)

    # Verify CSRF if pre-auth CSRF token cookie exists (browser flow)
    if request.session.get("pre_csrf"):
        auth.verify_csrf(request)

    try:
        username, password = await _parse_login_body(request)
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid login payload.")

    auth.enforce_rate_limit("login_user", username.lower(), ip, "/api/login", limit=10, window_sec=60)

    user = database.db_get_auth_user(username)
    now = time.time()

    if not user or not user.get("password_hash"):
        security.verify_password(password, _DUMMY_BCRYPT_HASH)
        await asyncio.sleep(0.25)
        database.db_log_audit(
            event_type="login_failed",
            severity="warning",
            actor_username=username,
            target="/api/login",
            outcome="failed",
            ip_address=ip,
            details={"reason": "invalid_credentials"},
        )
        alert = state.new_alert(
            f"⚠️ FAILED LOGIN ATTEMPT for '{username}' from {ip}.",
            level="warning",
            meta={"ip": ip, "target_user": username, "type": "failed_login", "timestamp": now},
        )
        await broadcast_alert(alert)
        return JSONResponse({"ok": False, "error": "Invalid credentials or account unavailable."}, status_code=401)

    if user["status"].lower() in ("locked", "disabled", "suspended") or float(user.get("locked_until") or 0) > now:
        # Equalize timing & status code (401) to prevent user/lockout enumeration
        security.verify_password(password, _DUMMY_BCRYPT_HASH)
        await asyncio.sleep(0.25)
        database.db_log_audit(
            event_type="login_blocked_locked",
            severity="warning",
            actor_username=user["username"],
            target="/api/login",
            outcome="blocked",
            ip_address=ip,
        )
        return JSONResponse(
            {"ok": False, "error": "Invalid credentials or account unavailable."},
            status_code=401,
        )

    if not security.verify_password(password, user["password_hash"]):
        attempts, locked_until = database.db_record_login_failure(user["id"])
        delay = min(1.5, 0.25 * attempts)
        await asyncio.sleep(delay)
        sev = "critical" if attempts >= 3 else "warning"
        database.db_log_audit(
            event_type="login_failed",
            severity=sev,
            actor_username=user["username"],
            actor_role=user["role"],
            target="/api/login",
            outcome="locked" if locked_until else "failed",
            ip_address=ip,
            details={"attempts": attempts, "locked": bool(locked_until)},
        )
        alert = state.new_alert(
            f"⚠️ INTRUSION ATTEMPT: Failed authentication #{attempts} for '{user['username']}' from {ip}."
            + (" Account temporarily locked." if locked_until else ""),
            level=sev,
            meta={"ip": ip, "target_user": user["username"], "attempt": attempts, "type": "failed_login", "timestamp": now},
        )
        await broadcast_alert(alert)
        return JSONResponse({"ok": False, "error": "Invalid credentials or account unavailable."}, status_code=401)

    database.db_record_login_success(user["id"])

    if user["mfa_enabled"]:
        sess = auth.issue_new_session(request, user, mfa_verified=False)
        database.db_log_audit(
            event_type="login_mfa_challenge",
            actor_username=user["username"],
            actor_role=user["role"],
            target="/api/login",
            outcome="pending_mfa",
            ip_address=ip,
        )
        return JSONResponse({
            "ok": True,
            "mfa_required": True,
            "mfa_enrollment_required": False,
            "csrf_token": sess["csrf_token"],
        })

    # Mandatory MFA policy enforcement for privileged roles
    settings = database.db_get_settings()
    priv_roles = ("Administrator", "Security Lead")
    mfa_required_policy = settings.get("policy_mfa_required_for_admin", "true").lower() == "true"
    if user["role"] in priv_roles and (mfa_required_policy or security.is_production()):
        sess = auth.issue_new_session(request, user, mfa_verified=False)
        database.db_log_audit(
            event_type="login_mfa_enrollment_required",
            actor_username=user["username"],
            actor_role=user["role"],
            target="/api/login",
            outcome="pending_mfa_enrollment",
            ip_address=ip,
        )
        return JSONResponse({
            "ok": True,
            "mfa_required": True,
            "mfa_enrollment_required": True,
            "csrf_token": sess["csrf_token"],
        })

    sess = auth.issue_new_session(request, user, mfa_verified=True)
    database.db_log_audit(
        event_type="login_success",
        actor_username=user["username"],
        actor_role=user["role"],
        target="/api/login",
        outcome="success",
        ip_address=ip,
    )
    alert = state.new_alert(
        f"Operator '{user['username']}' ({user['role']}) logged in from {ip}.",
        level="info",
        meta={"suppress_sms": True, "type": "normal_login", "ip": ip},
    )
    await broadcast_alert(alert)
    return JSONResponse({
        "ok": True,
        "mfa_required": False,
        "role": user["role"],
        "username": user["username"],
        "csrf_token": sess["csrf_token"],
        "suspicious": False,
    })


@app.post("/api/login/mfa")
async def api_login_mfa(request: Request, body: MfaVerifyRequest):
    ip = security.get_client_ip(request)
    sess = auth.require_auth(request, csrf=True, allow_partial_mfa=True)
    user = sess["user"]
    auth.enforce_rate_limit("mfa_verify", f"{user['id']}:{ip}", ip, "/api/login/mfa", limit=6, window_sec=120)

    secret = security.decrypt_secret(user.get("mfa_secret_enc") or "")
    totp_ok = False
    used_recovery = False

    if secret:
        matched_step = _find_valid_totp_step(secret, body.code, valid_window=1)
        if matched_step is not None:
            if not database.db_consume_totp_step(user["id"], matched_step):
                database.db_log_audit(
                    event_type="mfa_replay_blocked",
                    severity="warning",
                    actor_username=user["username"],
                    actor_role=user["role"],
                    target="/api/login/mfa",
                    outcome="blocked",
                    ip_address=ip,
                )
                raise HTTPException(status_code=401, detail="TOTP verification code already consumed; wait for next code.")
            totp_ok = True

    if not totp_ok:
        if database.db_consume_recovery_code(user["id"], body.code):
            used_recovery = True
            totp_ok = True

    if not totp_ok:
        database.db_record_login_failure(user["id"])
        database.db_log_audit(
            event_type="mfa_failed",
            severity="warning",
            actor_username=user["username"],
            actor_role=user["role"],
            target="/api/login/mfa",
            outcome="failed",
            ip_address=ip,
        )
        raise HTTPException(status_code=401, detail="Invalid MFA verification or recovery code.")

    new_sess = auth.issue_new_session(request, user, mfa_verified=True)
    database.db_log_audit(
        event_type="mfa_verified",
        actor_username=user["username"],
        actor_role=user["role"],
        target="/api/login/mfa",
        outcome="success",
        ip_address=ip,
        details={"used_recovery_code": used_recovery},
    )
    return JSONResponse({
        "ok": True,
        "role": user["role"],
        "username": user["username"],
        "csrf_token": new_sess["csrf_token"],
        "used_recovery_code": used_recovery,
    })


@app.post("/api/logout")
async def api_logout_post(request: Request):
    sess = auth.get_session_record(request, allow_unverified_mfa=True)
    if sess:
        auth.verify_csrf(request, sess)
        database.db_revoke_session(sess["session_id_hash"], reason="user_logout")
        await _close_revoked_sockets(session_id_hash=sess["session_id_hash"])
        database.db_log_audit(
            event_type="logout",
            actor_username=sess["username"],
            actor_role=sess["role"],
            target="/api/logout",
            outcome="success",
            ip_address=security.get_client_ip(request),
        )
    try:
        request.session.clear()
    except Exception:
        pass
    return JSONResponse({"ok": True})


@app.get("/api/logout")
def api_logout_get():
    """GET no longer revokes state without CSRF — redirect safely."""
    return RedirectResponse("/company/login", status_code=302)


@app.get("/api/auth/me")
def api_auth_me(request: Request):
    sess = auth.require_auth(request)
    user = sess["user"]
    now = time.time()
    return JSONResponse({
        "ok": True,
        "username": user["username"],
        "name": user["name"],
        "email": user["email"],
        "role": user["role"],
        "mfa_enabled": user["mfa_enabled"],
        "email_verified": user["email_verified"],
        "csrf_token": sess["csrf_token"],
        "recent_reauth": (now - float(sess.get("reauth_at") or 0)) <= security.REAUTH_TTL_SECONDS,
        "permissions": sorted(security.ROLE_PERMISSIONS.get(user["role"], frozenset())),
    })


@app.post("/api/auth/reauth")
def api_auth_reauth(request: Request, body: ReauthRequest):
    sess = auth.require_auth(request, csrf=True)
    user = sess["user"]
    if not security.verify_password(body.password, user["password_hash"]):
        database.db_log_audit(
            event_type="reauth_failed",
            severity="warning",
            actor_username=user["username"],
            target="/api/auth/reauth",
            outcome="failed",
            ip_address=security.get_client_ip(request),
        )
        raise HTTPException(status_code=401, detail="Password verification failed.")
    if user["mfa_enabled"]:
        secret = security.decrypt_secret(user.get("mfa_secret_enc") or "")
        if not body.mfa_code or not secret or not security.verify_totp(secret, body.mfa_code):
            raise HTTPException(status_code=401, detail="Valid TOTP code required for step-up re-authentication.")
    database.db_mark_session_reauth(sess["session_id_hash"])
    database.db_log_audit(
        event_type="step_up_reauth",
        actor_username=user["username"],
        actor_role=user["role"],
        target="/api/auth/reauth",
        outcome="success",
        ip_address=security.get_client_ip(request),
    )
    return JSONResponse({"ok": True, "reauth_ttl_seconds": security.REAUTH_TTL_SECONDS})


@app.post("/api/auth/change-password")
async def api_auth_change_password(request: Request, body: ChangePasswordRequest):
    sess = auth.require_auth(request, csrf=True, require_reauth=True)
    user = sess["user"]
    if not security.verify_password(body.current_password, user["password_hash"]):
        raise HTTPException(status_code=401, detail="Current password is incorrect.")
    if body.current_password == body.new_password:
        raise HTTPException(status_code=400, detail="New password must differ from current password.")
    errs = security.validate_password_policy(body.new_password, user["username"], user["email"])
    if errs:
        raise HTTPException(status_code=400, detail=" ".join(errs))

    new_hash = security.hash_password(body.new_password)
    database.db_update_user_password(user["id"], new_hash)
    revoked = database.db_revoke_user_sessions(user["id"], reason="password_changed")
    await _close_revoked_sockets(user_id=user["id"])
    new_sess = auth.issue_new_session(request, user, mfa_verified=True)
    database.db_log_audit(
        event_type="password_changed",
        actor_username=user["username"],
        actor_role=user["role"],
        target=user["email"],
        outcome="success",
        ip_address=security.get_client_ip(request),
        details={"revoked_sessions": revoked},
    )
    return JSONResponse({"ok": True, "csrf_token": new_sess["csrf_token"], "revoked_sessions": revoked})


@app.post("/api/auth/mfa/enroll")
def api_mfa_enroll_start(request: Request, body: MfaEnrollStartRequest):
    sess = auth.require_auth(request, csrf=True, allow_partial_mfa=True)
    user = sess["user"]
    if user["mfa_enabled"] and not sess.get("mfa_verified"):
        raise HTTPException(status_code=403, detail="Complete existing MFA challenge before re-enrolling MFA.")
    if not security.verify_password(body.current_password, user["password_hash"]):
        raise HTTPException(status_code=401, detail="Current password required before enrolling MFA.")
    secret = security.generate_totp_secret()
    request.session["mfa_pending_enc"] = security.encrypt_secret(secret)
    uri = security.get_totp_provisioning_uri(secret, user["email"])
    qr_svg = security.generate_totp_qr_svg(uri)
    return JSONResponse({
        "ok": True,
        "secret": secret,
        "provisioning_uri": uri,
        "qr_svg": qr_svg,
    })


@app.post("/api/auth/mfa/confirm")
def api_mfa_enroll_confirm(request: Request, body: MfaEnrollConfirmRequest):
    sess = auth.require_auth(request, csrf=True, allow_partial_mfa=True)
    user = sess["user"]
    if user["mfa_enabled"] and not sess.get("mfa_verified"):
        raise HTTPException(status_code=403, detail="Complete existing MFA challenge before confirming MFA.")
    pending_enc = request.session.get("mfa_pending_enc") or ""
    secret = security.decrypt_secret(pending_enc)
    if not secret:
        raise HTTPException(status_code=400, detail="No pending MFA enrollment in current session.")
    matched_step = _find_valid_totp_step(secret, body.code, valid_window=1)
    if matched_step is None:
        raise HTTPException(status_code=400, detail="Invalid 6-digit TOTP code.")

    plain_codes, hashed_codes = security.generate_recovery_codes()
    database.db_set_user_mfa(user["id"], True, pending_enc, hashed_codes)
    database.db_consume_totp_step(user["id"], matched_step)
    request.session.pop("mfa_pending_enc", None)
    database.db_revoke_user_sessions(user["id"], reason="mfa_enrolled", except_hash=sess["session_id_hash"])
    new_sess = auth.issue_new_session(request, user, mfa_verified=True)
    database.db_log_audit(
        event_type="mfa_enabled",
        actor_username=user["username"],
        actor_role=user["role"],
        target=user["email"],
        outcome="success",
        ip_address=security.get_client_ip(request),
    )
    return JSONResponse({
        "ok": True,
        "mfa_enabled": True,
        "csrf_token": new_sess["csrf_token"],
        "recovery_codes": plain_codes,
    })


@app.post("/api/auth/mfa/disable")
def api_mfa_disable(request: Request, body: MfaDisableRequest):
    sess = auth.require_auth(request, csrf=True, require_reauth=True)
    user = sess["user"]
    settings = database.db_get_settings()
    if user["role"] in ("Administrator", "Security Lead") and (
        settings.get("policy_mfa_required_for_admin", "true").lower() == "true" or security.is_production()
    ):
        raise HTTPException(status_code=403, detail="MFA is mandatory for privileged roles and cannot be disabled.")
    if not security.verify_password(body.current_password, user["password_hash"]):
        raise HTTPException(status_code=401, detail="Password verification failed.")
    secret = security.decrypt_secret(user.get("mfa_secret_enc") or "")
    if not secret or not security.verify_totp(secret, body.code):
        raise HTTPException(status_code=401, detail="Current TOTP code required to disable MFA.")
    database.db_set_user_mfa(user["id"], False, "", [])
    database.db_revoke_user_sessions(user["id"], reason="mfa_disabled", except_hash=sess["session_id_hash"])
    database.db_log_audit(
        event_type="mfa_disabled",
        severity="warning",
        actor_username=user["username"],
        actor_role=user["role"],
        target=user["email"],
        outcome="success",
        ip_address=security.get_client_ip(request),
    )
    return JSONResponse({"ok": True, "mfa_enabled": False})


@app.post("/api/auth/password-reset/request")
def api_password_reset_request(request: Request, body: PasswordResetRequestModel):
    ip = security.get_client_ip(request)
    auth.enforce_rate_limit("pwd_reset_ip", ip, ip, "/api/auth/password-reset/request", limit=5, window_sec=300)
    if request.session.get("pre_csrf"):
        auth.verify_csrf(request)

    user = database.db_get_auth_user(body.email)
    if user and user.get("password_hash"):
        raw_tok = database.db_create_security_token(user["id"], "reset_password", ttl_seconds=900, requested_ip=ip)
        auth.record_outbound_token_email(user["email"], "reset_password", raw_tok, expires_in=900)
        database.db_log_audit(
            event_type="password_reset_requested",
            actor_username=user["username"],
            target=user["email"],
            outcome="issued",
            ip_address=ip,
        )
    # Generic message strictly prevents user enumeration and never exposes tokens
    return JSONResponse({"ok": True, "message": "If an account matches that email, a time-limited reset token has been issued."})


@app.post("/api/auth/password-reset/confirm")
async def api_password_reset_confirm(request: Request, body: PasswordResetConfirmModel):
    ip = security.get_client_ip(request)
    auth.enforce_rate_limit("pwd_reset_confirm", ip, ip, "/api/auth/password-reset/confirm", limit=10, window_sec=300)
    user_id = database.db_consume_security_token(body.token, "reset_password")
    if not user_id:
        raise HTTPException(status_code=400, detail="Invalid or expired password reset token.")

    # Resolve email/username for policy exclusion check
    users = database.db_get_users()
    target_u = next((u for u in users if u["id"] == user_id), {})
    errs = security.validate_password_policy(
        body.new_password, target_u.get("username", ""), target_u.get("email", "")
    )
    if errs:
        raise HTTPException(status_code=400, detail=" ".join(errs))

    database.db_update_user_password(user_id, security.hash_password(body.new_password))
    revoked = database.db_revoke_user_sessions(user_id, reason="password_reset")
    await _close_revoked_sockets(user_id=user_id)
    database.db_log_audit(
        event_type="password_reset_completed",
        actor_username=target_u.get("username", ""),
        target=target_u.get("email", ""),
        outcome="success",
        ip_address=ip,
        details={"revoked_sessions": revoked},
    )
    return JSONResponse({"ok": True, "revoked_sessions": revoked})


@app.post("/api/auth/verify-email/request")
def api_verify_email_request(request: Request):
    sess = auth.require_auth(request, csrf=True)
    user = sess["user"]
    ip = security.get_client_ip(request)
    raw_tok = database.db_create_security_token(user["id"], "verify_email", ttl_seconds=86400, requested_ip=ip)
    auth.record_outbound_token_email(user["email"], "verify_email", raw_tok, expires_in=86400)
    return JSONResponse({"ok": True, "message": "Verification token issued."})


@app.post("/api/auth/verify-email/confirm")
def api_verify_email_confirm(request: Request, body: EmailVerifyConfirmModel):
    user_id = database.db_consume_security_token(body.token, "verify_email")
    if not user_id:
        raise HTTPException(status_code=400, detail="Invalid or expired email verification token.")
    database.db_verify_user_email(user_id)
    database.db_log_audit(
        event_type="email_verified",
        target=f"user_id:{user_id}",
        outcome="success",
        ip_address=security.get_client_ip(request),
    )
    return JSONResponse({"ok": True, "email_verified": True})


# ---------------------------------------------------------------------------
# Protected Dashboard & Business Operations (Orders, Users, Projects)
# ---------------------------------------------------------------------------

def _format_order_display(r: dict) -> dict:
    """Apply DPDP Act 2023 data minimization — mask sensitive PII identifiers."""
    rr = dict(r)
    rr["aadhaar_display"] = data.mask_aadhaar(rr.get("aadhaar", ""))
    rr["pan_display"] = data.mask_pan(rr.get("pan", ""))
    rr["card_display"] = data.mask_card(rr.get("card_last4", ""))
    rr["phone_display"] = rr.get("phone") or "—"
    rr["email_display"] = rr.get("email") or "—"
    # Never expose raw unmasked fields in JSON listings
    rr.pop("aadhaar", None)
    rr.pop("pan", None)
    rr.pop("card_last4", None)
    return rr


@app.get("/company/dashboard", response_class=HTMLResponse)
def company_dashboard(request: Request):
    sess = auth.get_session_record(request, allow_unverified_mfa=False)
    if not sess:
        return RedirectResponse("/company/login", status_code=302)

    orders = database.db_get_orders()
    records = [_format_order_display(r) for r in orders]
    user = sess["user"]

    return templates.TemplateResponse(request, "dashboard.html", _tpl_ctx(
        request,
        records=records,
        suspicious=False,
        username=user["username"],
        user_email=user["email"],
        user_role=user["role"],
        mfa_enabled=user["mfa_enabled"],
    ))


@app.get("/api/orders")
def api_get_orders(request: Request):
    auth.require_auth(request, permission="orders:read")
    orders = database.db_get_orders()
    return JSONResponse({"ok": True, "orders": [_format_order_display(r) for r in orders]})


@app.post("/api/orders")
async def api_add_order(
    request: Request,
    body: OrderCreateModel,
    sess: dict = _require_dep("orders:write", csrf=True),
):
    order_id = body.order_id or ("ORD-" + secrets.token_hex(3).upper())
    record = {
        "order_id": order_id,
        "customer_name": body.customer_name,
        "phone": body.phone,
        "email": body.email,
        "aadhaar": body.aadhaar,
        "pan": body.pan,
        "card_last4": body.card_last4,
        "address": body.address,
        "item": body.item,
        "order_value": body.order_value,
        "status": body.status,
    }
    database.db_save_order(record)
    database.db_log_audit(
        event_type="order_created",
        actor_username=sess["username"],
        actor_role=sess["role"],
        target=order_id,
        outcome="success",
        ip_address=security.get_client_ip(request),
    )
    return JSONResponse({"ok": True, "record": _format_order_display(record)})


@app.delete("/api/orders/{order_id}")
async def api_delete_order(order_id: str, request: Request):
    sess = auth.require_auth(request, permission="orders:delete", csrf=True)
    deleted = database.db_delete_order(order_id)
    if not deleted:
        return JSONResponse({"ok": False, "error": f"Order '{order_id}' not found"}, status_code=404)
    database.db_log_audit(
        event_type="order_deleted",
        actor_username=sess["username"],
        actor_role=sess["role"],
        target=order_id,
        outcome="success",
        ip_address=security.get_client_ip(request),
    )
    return JSONResponse({"ok": True, "order_id": order_id})


@app.get("/api/users")
def api_get_users(request: Request):
    auth.require_auth(request, permission="users:read")
    return JSONResponse({"ok": True, "users": database.db_get_users()})


@app.post("/api/users")
async def api_save_user(request: Request, body: UserCreateModel, sess: dict = _require_dep("users:write", csrf=True)):
    canonical_role = security.normalize_role(body.role)
    if canonical_role != "Viewer" and not security.has_permission(sess["role"], "users:role"):
        raise HTTPException(status_code=403, detail="Only Administrator can assign privileged roles.")
    if canonical_role == "Administrator" and sess["role"] != "Administrator":
        raise HTTPException(status_code=403, detail="Privilege escalation blocked.")
    if canonical_role in ("Administrator", "Security Lead") or body.password:
        auth.require_auth(request, permission="users:write", csrf=True, require_reauth=True)

    if body.password:
        uname = body.username or body.email.split("@", 1)[0]
        errs = security.validate_password_policy(body.password, uname, body.email)
        if errs:
            raise HTTPException(status_code=400, detail=" ".join(errs))
        saved = database.db_upsert_auth_user(
            username=uname,
            email=body.email,
            name=body.name,
            role=canonical_role,
            password_hash=security.hash_password(body.password),
            dept=body.dept,
            email_verified=False,
            created_by=sess["username"],
        )
    else:
        saved = database.db_save_user({
            "name": body.name,
            "email": body.email,
            "role": canonical_role,
            "dept": body.dept,
            "status": body.status,
            "created_by": sess["username"],
        })

    database.db_log_audit(
        event_type="user_created_or_updated",
        actor_username=sess["username"],
        actor_role=sess["role"],
        target=body.email,
        outcome="success",
        ip_address=security.get_client_ip(request),
        details={"role": canonical_role},
    )
    return JSONResponse({"ok": True, "user": saved})


@app.patch("/api/users/{email}/role")
async def api_update_user_role(email: str, request: Request, body: UserRoleUpdateModel, sess: dict = _require_dep("users:role", csrf=True, reauth=True)):
    canonical = security.normalize_role(body.role)
    if not database.db_update_user_role(email, canonical):
        raise HTTPException(status_code=404, detail="User not found.")
    target = database.db_get_auth_user(email)
    if target:
        database.db_revoke_user_sessions(target["id"], reason="role_changed")
        await _close_revoked_sockets(user_id=target["id"])
    database.db_log_audit(
        event_type="user_role_updated",
        severity="warning",
        actor_username=sess["username"],
        actor_role=sess["role"],
        target=email,
        outcome="success",
        ip_address=security.get_client_ip(request),
        details={"new_role": canonical},
    )
    return JSONResponse({"ok": True, "email": email, "role": canonical})


@app.post("/api/users/{email}/lock")
async def api_lock_user(email: str, request: Request, body: UserLockModel, sess: dict = _require_dep("users:lock", csrf=True)):
    if email.lower() == sess["email"].lower():
        raise HTTPException(status_code=400, detail="Cannot lock your own active account.")
    if not database.db_set_user_lock(email, body.locked, seconds=body.seconds):
        raise HTTPException(status_code=404, detail="User not found.")
    target = database.db_get_auth_user(email)
    if body.locked and target:
        database.db_revoke_user_sessions(target["id"], reason="account_locked")
        await _close_revoked_sockets(user_id=target["id"])
    database.db_log_audit(
        event_type="user_locked" if body.locked else "user_unlocked",
        severity="warning",
        actor_username=sess["username"],
        actor_role=sess["role"],
        target=email,
        outcome="success",
        ip_address=security.get_client_ip(request),
    )
    return JSONResponse({"ok": True, "email": email, "locked": body.locked})


@app.delete("/api/users/{email}")
async def api_delete_user(email: str, request: Request):
    sess = auth.require_auth(request, permission="users:delete", csrf=True, require_reauth=True)
    if email.lower() == sess["email"].lower():
        raise HTTPException(status_code=400, detail="Cannot delete your own account.")
    target = database.db_get_auth_user(email)
    deleted = database.db_delete_user(email)
    if not deleted:
        return JSONResponse({"ok": False, "error": "User not found"}, status_code=404)
    if target:
        database.db_revoke_user_sessions(target["id"], reason="user_deleted")
        await _close_revoked_sockets(user_id=target["id"])
    database.db_log_audit(
        event_type="user_deleted",
        severity="warning",
        actor_username=sess["username"],
        actor_role=sess["role"],
        target=email,
        outcome="success",
        ip_address=security.get_client_ip(request),
    )
    return JSONResponse({"ok": True, "email": email})


@app.get("/api/projects")
def api_get_projects(request: Request):
    auth.require_auth(request, permission="projects:read")
    return JSONResponse({"ok": True, "projects": database.db_get_projects()})


@app.post("/api/projects")
async def api_save_project(request: Request, body: ProjectCreateModel, sess: dict = _require_dep("projects:write", csrf=True)):
    saved = database.db_save_project({
        "name": body.name,
        "client": body.client,
        "owner": body.owner or sess["username"],
        "deadline": body.deadline,
        "status": body.status,
        "budget": body.budget,
        "progress": body.progress,
    })
    database.db_log_audit(
        event_type="project_created",
        actor_username=sess["username"],
        actor_role=sess["role"],
        target=body.name,
        outcome="success",
        ip_address=security.get_client_ip(request),
    )
    return JSONResponse({"ok": True, "project": saved})


@app.delete("/api/projects/{project_id}")
async def api_delete_project(project_id: int, request: Request):
    sess = auth.require_auth(request, permission="projects:delete", csrf=True)
    deleted = database.db_delete_project(project_id)
    if not deleted:
        return JSONResponse({"ok": False, "error": "Project not found"}, status_code=404)
    database.db_log_audit(
        event_type="project_deleted",
        actor_username=sess["username"],
        actor_role=sess["role"],
        target=str(project_id),
        outcome="success",
        ip_address=security.get_client_ip(request),
    )
    return JSONResponse({"ok": True, "project_id": project_id})


# ---------------------------------------------------------------------------
# SOC Alerts, Attacker Lab Telemetry, Exports, Canary & Reports
# ---------------------------------------------------------------------------

@app.get("/api/alerts")
@app.get("/api/alerts/recent")
def api_alerts(request: Request):
    auth.require_auth(request, permission="alerts:read")
    alerts_list = list(reversed(state.ALERTS[-100:]))
    if request.url.path.endswith("/recent"):
        return JSONResponse({"alerts": alerts_list})
    return JSONResponse(alerts_list)


@app.get("/api/incidents")
def api_list_incidents(request: Request):
    auth.require_auth(request, permission="alerts:read")
    return JSONResponse({"ok": True, "incidents": database.db_list_incidents(limit=50)})


@app.patch("/api/incidents/{incident_id}")
def api_update_incident(incident_id: str, request: Request, body: IncidentUpdateModel, sess: dict = _require_dep("alerts:ack", csrf=True)):
    if not database.db_update_incident(incident_id, body.incident_status, body.assigned_to, body.notes):
        raise HTTPException(status_code=404, detail="Incident not found.")
    database.db_log_audit(
        event_type="incident_updated",
        actor_username=sess["username"],
        actor_role=sess["role"],
        target=incident_id,
        outcome="success",
        ip_address=security.get_client_ip(request),
        details={"incident_status": body.incident_status},
    )
    return JSONResponse({"ok": True, "incident_id": incident_id, "incident_status": body.incident_status})


@app.post("/api/attacker-session-event")
async def attacker_session_event(request: Request, body: AttackerSessionEventModel):
    """Lab-mode-only attacker telemetry ingestion. Never accepts arbitrary spoofed network origin as trusted."""
    _require_lab_route()
    true_ip = security.get_client_ip(request)
    auth.enforce_rate_limit("lab_telemetry", true_ip, true_ip, "/api/attacker-session-event", limit=30, window_sec=60)

    claimed_raw = (body.ip or "").split(" ")[0].strip()
    display_ip = claimed_raw if claimed_raw.startswith(_SIMULATED_PREFIXES) else true_ip
    geo = resolve_ip_geolocation(display_ip)

    event_type = body.event
    user = body.user or "operator"
    tool = body.tool or "Kali Pentest Console"
    payload = body.payload or ""
    target = body.target or "/api/orders"

    state.BREACH.update({
        "attacker_ip": display_ip,
        "attacker_isp": geo["isp"],
        "attacker_location": f"{geo.get('city', 'Unknown')}, {geo.get('country', 'Unknown')}",
        "user_agent": (request.headers.get("user-agent") or "LabClient")[:160],
        "last_activity": time.time(),
        "attack_type": event_type,
        "payload": payload,
        "target": target,
    })

    ack_info = None
    if event_type in ("terminal_login_attempt", "login_attempt"):
        pw_len = len(body.password_attempt or "")
        msg = (
            f"⚠️ LAB LOGIN ATTEMPT: Operator '{user}' authentication failed "
            f"([REDACTED {pw_len} chars]) from {display_ip} [{geo['isp']}]."
        )
        level = "warning"
    elif event_type in ("terminal_login_success", "terminal_login"):
        msg = (
            f"⚠️ LAB CONSOLE OPENED: Operator '{user}' started sandbox console session "
            f"from {display_ip} [{geo['isp']}]."
        )
        level = "info"
    elif event_type in ("bruteforce_start", "brute_force"):
        msg = f"💥 BRUTE-FORCE INTRUSION DETECTED: Dictionary attack launched from {display_ip} [{geo['isp']}]."
        level = "critical"
        ack_info = await auto_submit_report(stage="preliminary", reason=f"Lab brute-force test from {display_ip}")
    elif event_type in ("sqli_attack", "sql_injection"):
        msg = f"💉 SQL INJECTION EXPLOIT DETECTED: `{payload[:120]}` against `{target}` from {display_ip} [{geo['isp']}]."
        level = "critical"
        ack_info = await auto_submit_report(stage="preliminary", reason=f"Lab SQLi probe from {display_ip}")
    elif event_type in ("data_exfiltration", "export"):
        files = body.files or "customer_export.json"
        msg = f"🚨 LAB DATA EXFILTRATION TELEMETRY: `{files}` requested from {display_ip} [{geo['isp']}]."
        level = "critical"
        ack_info = await auto_submit_report(stage="preliminary", reason=f"Lab exfiltration telemetry from {display_ip}")
    elif event_type in ("xss_attack", "xss_exploit"):
        msg = f"⚡ XSS PROBE DETECTED: Payload blocked from {display_ip} [{geo['isp']}]."
        level = "warning"
    elif event_type in ("traversal_attack", "path_traversal"):
        msg = f"📂 PATH TRAVERSAL PROBE: `{payload[:120]}` from {display_ip} [{geo['isp']}]."
        level = "warning"
    elif event_type in ("vpn_hop", "vpn_switch"):
        msg = f"🌐 LAB EXIT TUNNEL SWITCHED: `{body.node or 'Simulated Exit'}` ({display_ip})."
        level = "info"
    elif event_type in ("port_scan", "recon"):
        msg = f"🔍 PORT RECONNAISSANCE PROBE: Activity observed from {display_ip} [{geo['isp']}]."
        level = "warning"
    else:
        msg = f"🛡️ LAB TELEMETRY EVENT: '{tool}' event '{event_type}' from {display_ip} [{geo['isp']}]."
        level = "warning"

    alert_meta = {
        "ip": display_ip,
        "true_ip": true_ip,
        "isp": geo["isp"],
        "city": geo.get("city", ""),
        "country": geo.get("country", ""),
        "type": event_type,
        "user": user,
        "tool": tool,
        "payload": payload,
        "target": target,
        "timestamp": time.time(),
    }
    if ack_info:
        alert_meta["ack_number"] = ack_info["ack_number"]
        alert_meta["download_url"] = ack_info["download_url"]
        alert_meta["dpb_url"] = ack_info["dpb_url"]

    alert = state.new_alert(msg, level=level, meta=alert_meta)
    await broadcast_alert(alert)
    return JSONResponse({
        "ok": True,
        "alert_id": alert["id"],
        "resolved_ip": display_ip,
        "resolved_isp": geo["isp"],
        "resolved_location": f"{geo.get('city', '')}, {geo.get('country', '')}",
        "dpb_ack": ack_info["ack_number"] if ack_info else None,
        "dpb_compliance": "DRAFT_LOGGED_FOR_DPO" if ack_info else "STANDBY",
    })


@app.get("/api/export")
async def api_export(request: Request):
    """Authorized DPDP-protected export (requires orders:export + step-up re-auth + salted SHA-256 PII protection)."""
    sess = auth.require_auth(request, permission="orders:export", require_reauth=True)
    ip = security.get_client_ip(request)
    orders = database.db_get_orders()
    fmt = (request.query_params.get("format") or "json").lower()

    token = secrets.token_urlsafe(24)
    database.db_create_canary_token(token, created_by=sess["username"], purpose="order_export_tracking", ttl_seconds=86400)
    base = str(request.base_url).rstrip("/")
    hashed_payload = data.build_hashed_export(base, token, source_records=orders)
    canary_url = f"{base}/canary/{token}"

    database.db_log_audit(
        event_type="orders_exported",
        actor_username=sess["username"],
        actor_role=sess["role"],
        target="/api/export",
        outcome="success",
        ip_address=ip,
        details={"record_count": len(orders), "format": fmt},
    )

    if fmt == "csv":
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(["order_id", "customer_name_sha256", "item", "order_value", "status", "canary_url"])
        for row in hashed_payload:
            # nosemgrep: python.django.security.injection.csv-writer-injection.csv-writer-injection
            writer.writerow([
                security.sanitize_csv_cell(row.get("order_id", "")),
                security.sanitize_csv_cell(row.get("customer_name", "")),
                security.sanitize_csv_cell(row.get("item", "")),
                security.sanitize_csv_cell(row.get("order_value", "")),
                security.sanitize_csv_cell(row.get("status", "")),
                security.sanitize_csv_cell(row.get("_tracking_invoice_url", "")),
            ])
        return StreamingResponse(
            iter([buf.getvalue().encode("utf-8")]),
            media_type="text/csv",
            headers={
                "Content-Disposition": 'attachment; filename="customer_export_hashed.csv"',
                "X-Canary-Tracking-Url": canary_url,
            },
        )

    return JSONResponse(
        hashed_payload,
        headers={
            "Content-Disposition": 'attachment; filename="customer_export.json"',
            "X-Canary-Tracking-Url": canary_url,
        },
    )


@app.get("/api/canary-tokens")
def api_list_canary_tokens(request: Request):
    auth.require_auth(request, permission="canary:manage")
    return JSONResponse({"ok": True, "tokens": database.db_list_canary_tokens()})


@app.post("/api/canary-tokens")
def api_create_canary_token(request: Request, body: CanaryCreateModel, sess: dict = _require_dep("canary:manage", csrf=True, reauth=True)):
    token = secrets.token_urlsafe(24)
    rec = database.db_create_canary_token(
        token=token,
        created_by=sess["username"],
        purpose=body.purpose,
        ttl_seconds=body.ttl_hours * 3600,
    )
    database.db_log_audit(
        event_type="canary_token_created",
        actor_username=sess["username"],
        actor_role=sess["role"],
        target=token[:12] + "...",
        outcome="success",
        ip_address=security.get_client_ip(request),
    )
    base = str(request.base_url).rstrip("/")
    rec["tracking_url"] = f"{base}/canary/{token}"
    return JSONResponse({"ok": True, "token_record": rec})


@app.delete("/api/canary-tokens/{token}")
def api_revoke_canary_token(token: str, request: Request):
    sess = auth.require_auth(request, permission="canary:manage", csrf=True, require_reauth=True)
    if not security.validate_token_format(token):
        raise HTTPException(status_code=400, detail="Invalid canary token format.")
    if not database.db_revoke_canary_token(token):
        raise HTTPException(status_code=404, detail="Canary token not found or already revoked.")
    database.db_log_audit(
        event_type="canary_token_revoked",
        actor_username=sess["username"],
        actor_role=sess["role"],
        target=token[:12] + "...",
        outcome="success",
        ip_address=security.get_client_ip(request),
    )
    return JSONResponse({"ok": True})


@app.get("/canary/{token}")
async def canary_hit(token: str, request: Request):
    """Registered-only Canary tracking beacon (validated format, active TTL, non-revoked, CSP safe)."""
    if not security.validate_token_format(token):
        raise HTTPException(status_code=400, detail="Invalid tracking reference.")
    ip = security.get_client_ip(request)
    auth.enforce_rate_limit("canary_hit", ip, ip, "/canary", limit=20, window_sec=60)

    tok_rec = database.db_get_canary_token(token)
    now = time.time()
    if not tok_rec or tok_rec.get("revoked_at") is not None or float(tok_rec.get("expires_at") or 0) <= now:
        raise HTTPException(status_code=404, detail="Tracking token invalid, expired, or revoked.")

    database.db_record_canary_token_hit(token)
    geo = resolve_ip_geolocation(ip)
    hit = {
        "token": token,
        "ip": ip,
        "isp": geo["isp"],
        "city": geo["city"],
        "country": geo["country"],
        "user_agent": (request.headers.get("user-agent") or "unknown")[:200],
        "timestamp": now,
        "screen": None, "timezone": None, "language": None,
        "platform": None, "cores": None,
    }
    state.CANARY_HITS.append(hit)
    if len(state.CANARY_HITS) > 200:
        del state.CANARY_HITS[:-100]
    database.db_save_canary_hit(hit)

    alert = state.new_alert(
        f"🎯 CANARY TOKEN TRIGGERED: Source IP: {ip}, ISP: {geo['isp']}, Location: {geo['city']}, {geo['country']}.",
        level="critical",
        meta=hit,
    )
    await broadcast_alert(alert)

    nonce = getattr(request.state, "csp_nonce", "")
    # Pass token strictly via data attribute & safe encodeURIComponent (no raw string interpolation into JS)
    import html as _html
    safe_tok_attr = _html.escape(token, quote=True)
    html_doc = f"""<!DOCTYPE html><html><head><meta charset="utf-8">
<title>TRAPWIRE Canary Verification</title></head>
<body data-canary-token="{safe_tok_attr}" style="font-family:sans-serif;color:#94a3b8;background:#0f172a;
display:flex;align-items:center;justify-content:center;height:100vh;margin:0;">
<p>Verifying access reference…</p>
<script nonce="{nonce}">
(function () {{
  const tok = document.body.getAttribute("data-canary-token");
  if (!tok) return;
  const info = {{
    screen: String(screen.width + "x" + screen.height),
    color_depth: Number(screen.colorDepth || 0),
    timezone: String(Intl.DateTimeFormat().resolvedOptions().timeZone || "unknown"),
    language: String(navigator.language || "unknown"),
    platform: String(navigator.platform || "unknown"),
    cores: navigator.hardwareConcurrency || "unknown"
  }};
  fetch("/api/canary-details/" + encodeURIComponent(tok), {{
    method: "POST",
    headers: {{"Content-Type": "application/json"}},
    body: JSON.stringify(info)
  }}).catch(() => {{}});
}})();
</script>
</body></html>"""
    return HTMLResponse(content=html_doc)


@app.post("/api/canary-details/{token}")
async def canary_details(token: str, request: Request, body: CanaryDetailsModel):
    if not security.validate_token_format(token):
        raise HTTPException(status_code=400, detail="Invalid token format.")
    ip = security.get_client_ip(request)
    auth.enforce_rate_limit("canary_details", ip, ip, "/api/canary-details", limit=20, window_sec=60)

    tok_rec = database.db_get_canary_token(token)
    now = time.time()
    if not tok_rec or tok_rec.get("revoked_at") is not None or float(tok_rec.get("expires_at") or 0) <= now:
        raise HTTPException(status_code=404, detail="Tracking token invalid, expired, or revoked.")

    hit = next((h for h in reversed(state.CANARY_HITS) if h["token"] == token), None)
    if hit:
        hit.update({
            "screen": (body.screen or "unknown")[:32],
            "color_depth": str(body.color_depth or "")[:16],
            "timezone": (body.timezone or "unknown")[:64],
            "language": (body.language or "unknown")[:32],
            "platform": (body.platform or "unknown")[:64],
            "cores": str(body.cores or "unknown")[:16],
        })
        database.db_update_canary_hit(hit)
        alert = state.new_alert(
            f"📱 CANARY ATTRIBUTION CAPTURED: {hit['screen']} | {hit['timezone']} | {hit['platform']}.",
            level="critical",
            meta=hit,
        )
        await broadcast_alert(alert)

    await auto_submit_report(stage="final", reason=f"Canary token triggered from {ip}")
    return JSONResponse({"ok": True})


@app.post("/api/report")
def api_report(request: Request):
    sess = auth.require_auth(request, permission="reports:create", csrf=True)
    breach_snapshot = state.BREACH if state.BREACH else {
        "incident_id": "ADHOC-" + uuid.uuid4().hex[:6].upper(),
        "detected_at": time.time(),
        "attacker_ip": None,
        "download_ip": None,
        "download_isp": None,
        "download_user_agent": None,
        "download_time": None,
    }
    pdf_bytes = reports.build_breach_report_pdf(breach_snapshot, state.ALERTS, state.CANARY_HITS)
    database.db_log_audit(
        event_type="adhoc_report_generated",
        actor_username=sess["username"],
        actor_role=sess["role"],
        target=breach_snapshot.get("incident_id", ""),
        outcome="success",
        ip_address=security.get_client_ip(request),
    )
    return StreamingResponse(
        iter([pdf_bytes]),
        media_type="application/pdf",
        headers={"Content-Disposition": 'attachment; filename="DPDP_Breach_Report.pdf"'},
    )


@app.get("/api/submitted-reports")
def api_submitted_reports(request: Request):
    auth.require_auth(request, permission="reports:read")
    return JSONResponse(database.db_get_submitted_reports(limit=50))


@app.post("/api/submitted-reports/{ack_number}/authorize")
def api_authorize_submitted_report(ack_number: str, request: Request, body: ReportAuthorizeModel, sess: dict = _require_dep("reports:authorize_submit", csrf=True, reauth=True)):
    ok = database.db_authorize_submitted_report(ack_number, sess["username"], body.filing_notes)
    if not ok:
        raise HTTPException(status_code=404, detail="Report acknowledgement reference not found.")
    database.db_log_audit(
        event_type="dpb_report_authorized",
        actor_username=sess["username"],
        actor_role=sess["role"],
        target=ack_number,
        outcome="success",
        ip_address=security.get_client_ip(request),
        details={"notes": body.filing_notes},
    )
    return JSONResponse({"ok": True, "ack_number": ack_number, "authorized_by": sess["username"]})


@app.get("/api/submitted-reports/{filename}")
def download_submitted_report(filename: str, request: Request):
    auth.require_auth(request, permission="reports:read")
    resolved = security.safe_resolve_child(str(reports.SUBMITTED_REPORTS_DIR), filename, allowed_exts=(".pdf",))
    if not resolved or not Path(resolved).is_file():
        return JSONResponse({"error": "not found"}, status_code=404)
    safe_name = Path(resolved).name
    return StreamingResponse(
        iter([Path(resolved).read_bytes()]),
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{safe_name}"'},
    )


# ---------------------------------------------------------------------------
# Hardware Alert Node Endpoints (Authenticated & Token-Protected Ingest)
# ---------------------------------------------------------------------------

@app.get("/api/hardware/status")
def hardware_status(request: Request):
    auth.require_auth(request, permission="hardware:read")
    hw = hardware.status()
    esp_connected = bool(hw.get("connected"))
    esp_fw_ok = bool(hw.get("firmware_ok"))
    if not hw.get("enabled"):
        esp_state = "DISABLED"
    elif esp_connected and esp_fw_ok:
        esp_state = "CONNECTED"
    elif esp_connected:
        esp_state = "LINK_OPEN"
    else:
        esp_state = "WAITING"
    mirror_frame = (hw.get("mirror") or {}).get("frame") or {}
    return JSONResponse({
        "status": "ONLINE",
        "hardware": hw,
        "ws_clients": len(state.ADMIN_SOCKETS),
        "nodes": [
            {
                "id": "NODE-ESP32",
                "name": "ESP32 Threat Strobe, Buzzer & OLED Controller",
                "type": "Physical LED + Buzzer + OLED Attacker Display",
                "port": (hw.get("url") or hw.get("port")
                         or f"auto-detect {('Wi-Fi' if hw.get('transport') == 'wifi' else 'USB 115200')}"),
                "transport": hw.get("transport"),
                "firmware": hw.get("firmware"),
                "frames_sent": hw.get("frames_sent"),
                "attack_count": hw.get("attack_count"),
                "alarm_active": hw.get("alarm_active"),
                "muted": hw.get("muted"),
                "status": esp_state,
                "last_error": hw.get("last_error"),
                "last_trigger": mirror_frame.get("type", "Standing by"),
            },
        ],
        "active_alarm": bool(hw.get("alarm_active")),
    })


@app.post("/api/hardware/trigger-test")
async def hardware_trigger_test(request: Request):
    sess = auth.require_auth(request, permission="hardware:control", csrf=True)
    alert = state.new_alert(
        "⚡ HARDWARE INTEGRATION TEST: Physical ESP32 strobe, buzzer and OLED display activated.",
        level="warning",
        meta={"suppress_sms": True, "type": "hardware_test"},
    )
    await broadcast_alert(alert)
    database.db_log_audit(
        event_type="hardware_test_triggered",
        actor_username=sess["username"],
        actor_role=sess["role"],
        outcome="success",
        ip_address=security.get_client_ip(request),
    )
    return JSONResponse({"ok": True, "message": "Hardware test triggered successfully.", "hardware": hardware.status()})


@app.post("/api/hardware/silence")
async def hardware_silence(request: Request):
    sess = auth.require_auth(request, permission="hardware:control", csrf=True)
    hardware.silence(by="dashboard")
    alert = state.new_alert(
        f"🔕 ALARM SILENCED by {sess['username']}. Physical siren stopped; incident stays open.",
        level="info",
        meta={"source": "hardware", "suppress_sms": True},
    )
    await broadcast_alert(alert)
    database.db_log_audit(
        event_type="hardware_silenced",
        actor_username=sess["username"],
        actor_role=sess["role"],
        outcome="success",
        ip_address=security.get_client_ip(request),
    )
    return JSONResponse({"ok": True, "hardware": hardware.status()})


@app.post("/api/hardware/mute")
async def hardware_mute(
    request: Request,
    sess: dict = _require_dep("hardware:control", csrf=True),
    body: HardwareMuteModel = Body(default_factory=HardwareMuteModel),
):
    cur = hardware.status().get("muted", False)
    muted = (not cur) if body.muted is None else bool(body.muted)
    hardware.set_mute(muted)
    database.db_log_audit(
        event_type="hardware_mute_toggled",
        actor_username=sess["username"],
        actor_role=sess["role"],
        outcome="success",
        ip_address=security.get_client_ip(request),
        details={"muted": muted},
    )
    return JSONResponse({"ok": True, "muted": muted, "hardware": hardware.status()})


def _authenticate_edge_hardware(request: Request, fallback_node_id: str) -> str:
    """Authenticate hardware edge request via registered per-device credential+nonce OR admin session."""
    ip = security.get_client_ip(request)
    dev_id = (request.headers.get("x-hardware-device") or "").strip()
    dev_tok = (request.headers.get("x-hardware-token") or "").strip()
    ts_hdr = (request.headers.get("x-hardware-timestamp") or "").strip()
    nonce_hdr = (request.headers.get("x-hardware-nonce") or "").strip()

    if dev_id and dev_tok and ts_hdr and nonce_hdr:
        auth.enforce_rate_limit("hw_telemetry", f"{dev_id}:{ip}", ip, request.url.path, limit=60, window_sec=60)
        try:
            ts_val = float(ts_hdr)
        except ValueError:
            raise HTTPException(status_code=401, detail="Invalid X-Hardware-Timestamp header.")
        ok, reason, dev = database.db_authenticate_hardware_device(dev_id, dev_tok, ts_val, nonce_hdr, client_ip=ip)
        if not ok or not dev:
            database.db_log_audit(
                event_type="hardware_auth_rejected",
                severity="warning",
                actor_username=dev_id,
                target=request.url.path,
                outcome="blocked",
                ip_address=ip,
                details={"reason": reason},
            )
            raise HTTPException(status_code=401, detail=reason)
        return dev["device_id"]

    if dev_id:
        raise HTTPException(
            status_code=401,
            detail="Registered hardware requests must include X-Hardware-Token, X-Hardware-Timestamp, and X-Hardware-Nonce.",
        )

    if _is_trusted_hardware_ingest(request):
        auth.enforce_rate_limit("hw_telemetry", f"shared:{ip}", ip, request.url.path, limit=60, window_sec=60)
        return fallback_node_id

    sess = auth.require_auth(request, permission="hardware:ingest", csrf=True)
    return sess["username"]


@app.get("/api/hardware/devices")
def hardware_list_devices(request: Request):
    auth.require_auth(request, permission="hardware:read")
    return JSONResponse({"ok": True, "devices": database.db_list_hardware_devices()})


@app.post("/api/hardware/devices")
def hardware_register_device(
    request: Request,
    body: HardwareDeviceRegisterModel,
    sess: dict = _require_dep("hardware:manage", csrf=True, reauth=True),
):
    rec = database.db_register_hardware_device(
        device_id=body.device_id,
        device_name=body.device_name,
        created_by=sess["username"],
        org_id=body.org_id,
        allowed_ip=body.allowed_ip,
    )
    database.db_log_audit(
        event_type="hardware_device_registered",
        actor_username=sess["username"],
        actor_role=sess["role"],
        target=body.device_id,
        outcome="success",
        ip_address=security.get_client_ip(request),
    )
    return JSONResponse({"ok": True, "device": rec})


@app.post("/api/hardware/devices/{device_id}/rotate")
def hardware_rotate_device(device_id: str, request: Request):
    sess = auth.require_auth(request, permission="hardware:manage", csrf=True, require_reauth=True)
    res = database.db_rotate_hardware_device(device_id)
    if not res:
        raise HTTPException(status_code=404, detail="Hardware device not found.")
    database.db_log_audit(
        event_type="hardware_device_rotated",
        severity="warning",
        actor_username=sess["username"],
        actor_role=sess["role"],
        target=device_id,
        outcome="success",
        ip_address=security.get_client_ip(request),
    )
    return JSONResponse({"ok": True, "device": res})


@app.post("/api/hardware/devices/{device_id}/revoke")
def hardware_revoke_device(device_id: str, request: Request):
    sess = auth.require_auth(request, permission="hardware:manage", csrf=True, require_reauth=True)
    if not database.db_revoke_hardware_device(device_id):
        raise HTTPException(status_code=404, detail="Hardware device not found or already revoked.")
    database.db_log_audit(
        event_type="hardware_device_revoked",
        severity="warning",
        actor_username=sess["username"],
        actor_role=sess["role"],
        target=device_id,
        outcome="success",
        ip_address=security.get_client_ip(request),
    )
    return JSONResponse({"ok": True, "device_id": device_id})


@app.post("/api/hardware/telemetry")
async def hardware_ingest_telemetry(request: Request, body: HardwareTelemetryModel):
    auth_actor = _authenticate_edge_hardware(request, body.node_id)
    ip = body.attacker_ip or security.get_client_ip(request)
    alert = state.new_alert(
        f"📡 EDGE SENSOR ({body.node_id}): Activity on {body.service} port {body.port} from {ip}.",
        level=body.level,
        meta={"type": "port_scan", "ip": ip, "target": f"{body.service}:{body.port}", "payload": body.raw_payload, "device": auth_actor},
    )
    await broadcast_alert(alert)
    return JSONResponse({"ok": True, "alert_id": alert["id"]})


@app.post("/api/hardware/heartbeat")
def hardware_ingest_heartbeat(request: Request, body: HardwareHeartbeatModel):
    _authenticate_edge_hardware(request, body.node_id)
    return JSONResponse({"ok": True, "node_id": body.node_id, "received_at": time.time()})


# ---------------------------------------------------------------------------
# Phase 5: Security Administration, Audit Monitoring & DPDP Privacy Workflows
# ---------------------------------------------------------------------------

def _evaluate_scanner_posture() -> tuple[dict[str, Any], dict[str, Any]]:
    """Inspect real scanner JSON outputs without fabrication or optimistic defaults."""
    pip_file = BASE_DIR / "reports" / "pip-audit.json"
    bandit_candidates = [BASE_DIR / "reports" / "bandit.json", BASE_DIR / "reports" / "bandit-app-hw.json", BASE_DIR / "reports" / "bandit-app.json"]
    semgrep_candidates = [BASE_DIR / "reports" / "semgrep-prod.json", BASE_DIR / "reports" / "semgrep.json"]
    bandit_file = next((p for p in bandit_candidates if p.is_file()), None)
    semgrep_file = next((p for p in semgrep_candidates if p.is_file()), None)

    dep_status: dict[str, Any] = {
        "available": False,
        "state": "Pending verification",
        "status_text": "Pending verification: run `pip-audit` and inspect reports/pip-audit.json.",
        "vuln_count": None,
        "last_checked": None,
    }
    if pip_file.is_file():
        try:
            pdata = json.loads(pip_file.read_text(encoding="utf-8"))
            vuln_count = sum(len(dep.get("vulns") or []) for dep in pdata.get("dependencies", []))
            dep_status = {
                "available": True,
                "state": "Verified" if vuln_count == 0 else "Failed",
                "status_text": (
                    f"Verified clean ({len(pdata.get('dependencies', []))} dependencies, 0 known CVEs)"
                    if vuln_count == 0
                    else f"Failed: {vuln_count} vulnerable dependencies detected in pip-audit.json"
                ),
                "vuln_count": vuln_count,
                "last_checked": pip_file.stat().st_mtime,
            }
        except Exception:
            dep_status["state"] = "Failed"
            dep_status["status_text"] = "Failed: unable to parse reports/pip-audit.json."

    sast_status: dict[str, Any] = {
        "available": False,
        "state": "Pending verification",
        "status_text": "Pending verification: run Bandit & Semgrep scans.",
        "last_checked": None,
    }
    if bandit_file or semgrep_file:
        b_high = 0
        b_bad_med = 0
        sg_count = 0
        if bandit_file:
            try:
                bdata = json.loads(bandit_file.read_text(encoding="utf-8"))
                for r in bdata.get("results", []):
                    sev = (r.get("issue_severity") or "").upper()
                    fname = (r.get("filename") or "").replace("\\", "/")
                    if sev == "HIGH":
                        b_high += 1
                    elif sev == "MEDIUM" and not (r.get("test_id") == "B608" and fname.endswith("app/database.py")):
                        b_bad_med += 1
            except Exception:
                b_high += 1
        if semgrep_file:
            try:
                sdata = json.loads(semgrep_file.read_text(encoding="utf-8"))
                sg_count = sum(1 for r in sdata.get("results", []) if not str(r.get("path") or "").replace("\\", "/").endswith("app/lab.py"))
            except Exception:
                sg_count += 1
        sast_ok = (b_high == 0 and b_bad_med == 0 and sg_count == 0)
        sast_status = {
            "available": True,
            "state": "Verified" if sast_ok else "Failed",
            "status_text": (
                f"Verified: 0 High/non-allowlisted Bandit, 0 Semgrep prod findings"
                if sast_ok
                else f"Failed: Bandit High={b_high}, non-allowlisted Med={b_bad_med}, Semgrep={sg_count}"
            ),
            "last_checked": max(
                [p.stat().st_mtime for p in (bandit_file, semgrep_file) if p is not None]
            ),
        }
    return dep_status, sast_status


@app.get("/api/security/overview")
def api_security_overview(request: Request):
    auth.require_auth(request, permission="security:read")
    cfg = security.validate_runtime_security(strict=False)
    settings = database.db_get_settings()
    sessions = database.db_list_active_sessions(limit=50)
    audits = database.db_get_audit_logs(limit=100)
    audit_chain = database.db_verify_audit_chain(limit=500)
    rl_events = database.db_get_rate_limit_events(limit=50)
    canaries = database.db_list_canary_tokens(limit=50)
    incidents = database.db_list_incidents(limit=30)
    devices = database.db_list_hardware_devices(limit=50)
    db_health = database.db_health_check()
    dep_status, sast_status = _evaluate_scanner_posture()

    now = time.time()
    cutoff_24h = now - 86400
    recent_audits = [a for a in audits if float(a.get("created_at") or 0) >= cutoff_24h]
    monitoring = {
        "auth_failures_24h": sum(1 for a in recent_audits if a.get("event_type") in ("login_failed", "mfa_failed", "reauth_failed")),
        "lockouts_24h": sum(1 for a in recent_audits if a.get("event_type") == "account_locked"),
        "hardware_rejections_24h": sum(1 for a in recent_audits if a.get("event_type") == "hardware_auth_rejected"),
        "rate_limit_blocks_24h": sum(1 for r in rl_events if float(r.get("created_at") or 0) >= cutoff_24h),
        "active_sessions": len(sessions),
        "active_ws_streams": len(state.ADMIN_SOCKETS),
    }

    statuses = {
        "database": "Verified" if (db_health.get("ok") and db_health.get("engine") == "mysql") else ("Pending verification" if db_health.get("ok") else "Unavailable"),
        "secrets": "Verified" if (cfg.get("secret_configured") and cfg.get("hash_salt_configured")) else "Not configured",
        "audit_chain": "Verified" if audit_chain.get("ok") else "Failed",
        "dependency_scan": dep_status["state"],
        "sast_scan": sast_status["state"],
        "honeypot_isolation": "Disabled" if not security.is_lab_enabled() else "Pending verification",
        "hardware_devices": "Verified" if any(d.get("status") == "ACTIVE" for d in devices) else "Not configured",
    }

    return JSONResponse({
        "ok": True,
        "config": cfg,
        "db_health": db_health,
        "settings": settings,
        "sessions": sessions,
        "audit_logs": audits,
        "audit_chain": audit_chain,
        "rate_limit_events": rl_events,
        "canary_tokens": canaries,
        "hardware_devices": devices,
        "incidents": incidents,
        "monitoring": monitoring,
        "statuses": statuses,
        "dependency_scan": dep_status,
        "sast_scan": sast_status,
        "lab_isolation": {
            "lab_enabled": security.is_lab_enabled(),
            "separate_lab_db": True,
            "lab_db_path": str(lab.LAB_DB_PATH.name),
            "render_isolation_note": (
                "TRAPWIRE uses a separate SQLite decoy file (honeypot_lab.db) and sandbox folder. "
                "On single-service PaaS hosts (e.g. Render), keep TRAPWIRE_LAB_MODE=0 in production "
                "and deploy the isolated container stack (docker-compose.honeypot.yml) for lab demos."
            ),
        },
    })


@app.post("/api/security/sessions/{session_id_hash}/revoke")
async def api_revoke_session(session_id_hash: str, request: Request):
    sess = auth.require_auth(request, permission="security:sessions", csrf=True, require_reauth=True)
    if session_id_hash == sess["session_id_hash"]:
        raise HTTPException(status_code=400, detail="Use /api/logout to terminate your own session.")
    if not database.db_revoke_session(session_id_hash, reason=f"revoked_by:{sess['username']}"):
        raise HTTPException(status_code=404, detail="Session not found or already revoked.")
    await _close_revoked_sockets(session_id_hash=session_id_hash)
    database.db_log_audit(
        event_type="session_revoked",
        severity="warning",
        actor_username=sess["username"],
        actor_role=sess["role"],
        target=session_id_hash[:12] + "...",
        outcome="success",
        ip_address=security.get_client_ip(request),
    )
    return JSONResponse({"ok": True})


@app.patch("/api/security/settings")
def api_update_security_settings(request: Request, body: SecuritySettingsUpdateModel, sess: dict = _require_dep("security:config", csrf=True, reauth=True)):
    updates = body.model_dump(exclude_none=True)
    for k, v in updates.items():
        database.db_set_setting(k, str(v).lower() if isinstance(v, bool) else str(v), sess["username"])
    database.db_log_audit(
        event_type="security_settings_updated",
        severity="warning",
        actor_username=sess["username"],
        actor_role=sess["role"],
        target="system_settings",
        outcome="success",
        ip_address=security.get_client_ip(request),
        details=updates,
    )
    return JSONResponse({"ok": True, "settings": database.db_get_settings()})


@app.post("/api/security/retention/run")
def api_run_retention_cleanup(request: Request):
    sess = auth.require_auth(request, permission="security:config", csrf=True, require_reauth=True)
    pruned = database.db_enforce_retention()
    database.db_log_audit(
        event_type="retention_cleanup_executed",
        actor_username=sess["username"],
        actor_role=sess["role"],
        target="database",
        outcome="success",
        ip_address=security.get_client_ip(request),
        details=pruned,
    )
    return JSONResponse({"ok": True, "pruned": pruned})


@app.get("/api/privacy/requests")
def api_list_privacy_requests(request: Request):
    auth.require_auth(request, permission="privacy:read")
    return JSONResponse({
        "ok": True,
        "requests": database.db_list_privacy_requests(limit=100),
        "settings": database.db_get_settings(),
    })


@app.post("/api/privacy/requests")
def api_create_privacy_request(request: Request, body: PrivacyRequestModel, sess: dict = _require_dep("privacy:write", csrf=True)):
    rec = database.db_create_privacy_request(
        request_type=body.request_type,
        subject_email=body.subject_email,
        subject_order_id=body.subject_order_id,
        details=body.details,
        submitted_by=sess["username"],
    )
    database.db_log_audit(
        event_type="dpdp_privacy_request_created",
        actor_username=sess["username"],
        actor_role=sess["role"],
        target=rec["request_id"],
        outcome="success",
        ip_address=security.get_client_ip(request),
        details={"type": body.request_type},
    )
    return JSONResponse({"ok": True, "request": rec})


@app.post("/api/privacy/requests/{request_id}/resolve")
def api_resolve_privacy_request(request_id: str, request: Request, body: PrivacyResolveModel, sess: dict = _require_dep("privacy:approve_erasure", csrf=True, reauth=True)):
    reqs = database.db_list_privacy_requests(limit=200)
    target = next((r for r in reqs if r["request_id"] == request_id), None)
    if not target:
        raise HTTPException(status_code=404, detail="Privacy request not found.")
    erased_count = 0
    if body.execute_erasure or (target["request_type"] == "erasure" and body.status == "APPROVED"):
        erased_count = database.db_anonymize_order_pii(
            order_id=target["subject_order_id"] or None,
            email=target["subject_email"] or None,
        )
    database.db_update_privacy_request(request_id, body.status, sess["username"])
    database.db_log_audit(
        event_type="dpdp_privacy_request_resolved",
        actor_username=sess["username"],
        actor_role=sess["role"],
        target=request_id,
        outcome="success",
        ip_address=security.get_client_ip(request),
        details={"status": body.status, "erased_orders": erased_count},
    )
    return JSONResponse({"ok": True, "request_id": request_id, "erased_orders": erased_count})


# ---------------------------------------------------------------------------
# Authenticated WebSocket Stream (Origin Checked + Bounded)
# ---------------------------------------------------------------------------

@app.websocket("/ws/alerts")
@app.websocket("/api/threat-stream")
@app.websocket("/ws/threat-stream")
async def ws_alerts(websocket: WebSocket):
    sess = auth.authenticate_websocket(websocket, permission="alerts:read")
    if not sess:
        await websocket.close(code=4401)
        return
    user_id = sess.get("user", {}).get("id")
    user_sockets = sum(1 for uid in state.ADMIN_SOCKET_USERS.values() if uid == user_id)
    if len(state.ADMIN_SOCKETS) >= MAX_WS_CLIENTS or (user_id is not None and user_sockets >= 5):
        await websocket.close(code=4429)
        return

    raw_sid = None
    try:
        raw_sid = websocket.session.get("sid")
    except Exception:
        raw_sid = None

    await websocket.accept()
    state.ADMIN_SOCKETS.append(websocket)
    state.ADMIN_SOCKET_SESSIONS[websocket] = raw_sid
    state.ADMIN_SOCKET_USERS[websocket] = user_id
    idle_ticks = 0
    msg_timestamps: list[float] = []
    bad_frames = 0
    try:
        while True:
            try:
                msg = await asyncio.wait_for(websocket.receive_text(), timeout=5.0)
                idle_ticks = 0
                if len(msg) > 2048:
                    await websocket.close(code=1009)
                    break
                now_ws = time.time()
                msg_timestamps = [t for t in msg_timestamps if now_ws - t <= 10.0]
                if len(msg_timestamps) >= 30:
                    await websocket.close(code=4429)
                    break
                msg_timestamps.append(now_ws)
                try:
                    parsed = json.loads(msg)
                    if not isinstance(parsed, dict):
                        raise ValueError("WS payload must be JSON object")
                except Exception:
                    bad_frames += 1
                    if bad_frames >= 5:
                        await websocket.close(code=1003)
                        break
            except asyncio.TimeoutError:
                idle_ticks += 1
                if idle_ticks >= 24:  # 120s idle timeout without client ping/activity
                    break
            if not auth.is_websocket_session_still_valid(raw_sid, permission="alerts:read"):
                await websocket.close(code=4401)
                break
    except WebSocketDisconnect:
        pass
    except Exception:
        pass
    finally:
        if websocket in state.ADMIN_SOCKETS:
            state.ADMIN_SOCKETS.remove(websocket)
        state.ADMIN_SOCKET_SESSIONS.pop(websocket, None)
        state.ADMIN_SOCKET_USERS.pop(websocket, None)


# ---------------------------------------------------------------------------
# Authorized Runtime Demo Reset (POST + Admin + CSRF + Re-auth)
# ---------------------------------------------------------------------------

@app.post("/api/reset-demo")
def reset_demo(request: Request):
    sess = auth.require_auth(request, permission="demo:reset", csrf=True, require_reauth=True)
    state.reset_all()
    dpb.reset()
    hardware.reset()
    lab.reset_detection_state()
    database.db_reset_runtime_telemetry()
    database.db_log_audit(
        event_type="runtime_telemetry_reset",
        severity="warning",
        actor_username=sess["username"],
        actor_role=sess["role"],
        target="telemetry",
        outcome="success",
        ip_address=security.get_client_ip(request),
    )
    return JSONResponse({"ok": True})


if __name__ == "__main__":
    import uvicorn
    print("[COMPANY SERVER] Starting Defender Portal on http://127.0.0.1:8080 ...")
    uvicorn.run("app.main:app", host="127.0.0.1", port=8080, reload=True)
