"""
TRAPWIRE — Independent Attacker Portal Server (Server 2)
Dedicated Kali Linux Offensive Pentest Console running on Port 9000.
Targets the Company Defender Server at http://127.0.0.1:8080.
"""

import os
import secrets
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from fastapi.middleware.cors import CORSMiddleware

from app import security

app = FastAPI(
    title="TRAPWIRE Offensive Pentest Console",
    docs_url=None if security.is_production() else "/docs",
    redoc_url=None,
    openapi_url=None if security.is_production() else "/openapi.json",
)


@app.middleware("http")
async def attacker_security_headers(request: Request, call_next):
    nonce = secrets.token_urlsafe(16)
    request.state.csp_nonce = nonce

    host_hdr = request.headers.get("host", "")
    if host_hdr and not security.is_valid_host_header(host_hdr):
        return JSONResponse({"ok": False, "error": "Invalid Host header."}, status_code=400)

    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=()")
    response.headers.setdefault("Cross-Origin-Opener-Policy", "same-origin")
    response.headers.setdefault("Cache-Control", "no-store")
    csp = (
        f"default-src 'self'; "
        f"script-src 'self' 'nonce-{nonce}'; "
        f"style-src 'self' 'unsafe-inline'; "
        f"img-src 'self' data:; "
        f"frame-ancestors 'none'; "
        f"object-src 'none'; "
        f"base-uri 'self'"
    )
    response.headers.setdefault("Content-Security-Policy", csp)
    return response

_allowed_origins = security.get_allowed_cors_origins()
app.add_middleware(
    CORSMiddleware,
    allow_origins=_allowed_origins,
    allow_credentials=bool(_allowed_origins),
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Content-Type", "X-CSRF-Token"],
)

# Mount static and templates
static_dir = os.path.join(os.path.dirname(os.path.dirname(__file__)), "static")
templates_dir = os.path.join(os.path.dirname(os.path.dirname(__file__)), "templates")

app.mount("/static", StaticFiles(directory=static_dir), name="static")
templates = Jinja2Templates(directory=templates_dir)

DEFENDER_PORT = os.getenv("DEFENDER_PORT", "8080")


def _ensure_lab_active():
    if not security.is_lab_enabled():
        raise HTTPException(status_code=404, detail="Attacker console disabled in production mode.")


def _resolve_target_api_base(request: Request) -> str:
    """Resolve defender backend URL from COMPANY_URL or derive dynamically from request host."""
    explicit = os.getenv("COMPANY_URL", "").strip().rstrip("/")
    if explicit:
        return explicit
    scheme = request.url.scheme or "http"
    host = (request.url.hostname or "127.0.0.1").strip()
    return f"{scheme}://{host}:{DEFENDER_PORT}"


# [SYNTHETIC LAB SIMULATOR] RFC 5737 TEST-NET addresses for simulated exit nodes
VPN_NODES = [
    {"label": "Simulated Exit — Zone A", "fake_ip": "198.51.100.10"},
    {"label": "Simulated Exit — Zone B", "fake_ip": "203.0.113.20"},
    {"label": "Simulated Exit — Zone C", "fake_ip": "192.0.2.30"},
    {"label": "Simulated Exit — Zone D", "fake_ip": "198.51.100.40"},
]

# Strictly synthetic placeholder wordlist (never any real/default credential)
ATTACK_WORDLIST = [
    "SimWord01!",
    "TestPhrase#02",
    "DecoyKey@03",
    "SampleCred$04",
    "AuditPass%05",
    "LabGuess^06",
]


@app.get("/", response_class=HTMLResponse)
@app.get("/login", response_class=HTMLResponse)
@app.get("/attacker/login", response_class=HTMLResponse)
def attacker_login_page(request: Request):
    _ensure_lab_active()
    return templates.TemplateResponse(request, "attacker_login.html", {
        "request": request,
        "csp_nonce": getattr(request.state, "csp_nonce", ""),
        "target_api_base": _resolve_target_api_base(request),
        "console_url": "/console",
        "target_username": "demo_operator"
    })


@app.get("/console", response_class=HTMLResponse)
@app.get("/attacker", response_class=HTMLResponse)
@app.get("/attacker/console", response_class=HTMLResponse)
def attacker_console(request: Request):
    _ensure_lab_active()
    return templates.TemplateResponse(request, "attacker_portal.html", {
        "request": request,
        "csp_nonce": getattr(request.state, "csp_nonce", ""),
        "target_username": "demo_operator",
        "wordlist": ATTACK_WORDLIST,
        "vpn_nodes": VPN_NODES,
        "target_api_base": _resolve_target_api_base(request),
        "login_url": "/login",
    })


if __name__ == "__main__":
    import uvicorn
    print("[ATTACKER SERVER] Starting TRAPWIRE Pentest Console on http://127.0.0.1:9000 ...")
    uvicorn.run("app.attacker_server:app", host="127.0.0.1", port=9000, reload=True)
