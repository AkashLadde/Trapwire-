"""
Simulated 'Data Protection Board of India' portal.

Educational simulation for the DPDP Act, 2023 breach notification workflow:
persists filings via `app/database.py` (`submitted_reports` table) and stores
generated PDF copies under `dpb_storage/`.
"""

import time
import uuid
from pathlib import Path

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from fastapi.templating import Jinja2Templates

from app import auth, database, security

DPB_BASE = Path(__file__).resolve().parent.parent
router = APIRouter()
templates = Jinja2Templates(directory=str(DPB_BASE / "templates"))

DPB_STORAGE = DPB_BASE / "dpb_storage"

# In-memory cache synced with database.submitted_reports
SUBMISSIONS: list[dict] = []


def load_from_db() -> None:
    SUBMISSIONS.clear()
    SUBMISSIONS.extend(database.db_get_submitted_reports(limit=100))


def receive_submission(pdf_bytes: bytes, meta: dict) -> dict:
    """Persist the breach PDF, issue an acknowledgement number, and record it in DB."""
    DPB_STORAGE.mkdir(exist_ok=True)
    ack_number = f"DPB-{time.strftime('%Y%m%d')}-{uuid.uuid4().hex[:6].upper()}"
    filename = f"{ack_number}.pdf"
    resolved = security.safe_resolve_child(str(DPB_STORAGE), filename, allowed_exts=(".pdf",))
    if not resolved:
        raise ValueError("Invalid DPB output path.")
    Path(resolved).write_bytes(pdf_bytes)

    now = time.time()
    record = {
        "ack_number": ack_number,
        "filename": filename,
        "received_at": now,
        "submitted_at": now,
        "incident_id": meta.get("incident_id"),
        "stage": meta.get("stage", "preliminary"),
        "company_name": meta.get("company_name", "TrapWire Pvt Ltd"),
        "attacker_ip": meta.get("attacker_ip"),
        "attacker_isp": meta.get("attacker_isp"),
        "detected_at": meta.get("detected_at"),
        "ack_status": meta.get("ack_status", "PENDING_DPO_AUTH"),
        "status": meta.get("ack_status", "PENDING_DPO_AUTH"),
        "authorization_status": meta.get("authorization_status", "PENDING_REVIEW"),
        "authorized_by": meta.get("authorized_by"),
    }
    SUBMISSIONS.append(record)
    return record


def reset() -> None:
    SUBMISSIONS.clear()


@router.get("/dpb", response_class=HTMLResponse)
def dpb_registry(request: Request):
    try:
        auth.require_auth(request, permission="dpb:read")
    except HTTPException:
        return RedirectResponse("/company/login", status_code=302)
    load_from_db()
    return templates.TemplateResponse(request, "dpb_index.html", {
        "request": request,
        "submissions": list(reversed(SUBMISSIONS)),
    })


@router.get("/dpb/submission/{ack_number}", response_class=HTMLResponse)
def dpb_detail(ack_number: str, request: Request):
    try:
        auth.require_auth(request, permission="dpb:read")
    except HTTPException:
        return RedirectResponse("/company/login", status_code=302)
    load_from_db()
    record = next((s for s in SUBMISSIONS if s["ack_number"] == ack_number), None)
    if not record:
        return HTMLResponse("<h1>No such acknowledgement number on record.</h1>", status_code=404)
    deadline = (record["detected_at"] + 72 * 3600) if record.get("detected_at") else None
    return templates.TemplateResponse(request, "dpb_detail.html", {
        "request": request,
        "r": record,
        "deadline": deadline,
    })


@router.get("/dpb/download/{filename}")
def dpb_download(filename: str, request: Request):
    auth.require_auth(request, permission="dpb:download")
    resolved = security.safe_resolve_child(str(DPB_STORAGE), filename, allowed_exts=(".pdf",))
    if not resolved or not Path(resolved).is_file():
        return JSONResponse({"error": "not found"}, status_code=404)
    safe_name = Path(resolved).name
    return Response(
        content=Path(resolved).read_bytes(),
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="{safe_name}"',
            "X-Content-Type-Options": "nosniff",
        },
    )
