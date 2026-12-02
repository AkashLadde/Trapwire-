"""
Central runtime state for the TRAPWIRE server, backed by MySQL/SQLite persistence
(`app/database.py`). Zero default credentials or dummy breach defaults live here.
"""

import time
import uuid
from typing import Optional

# Ephemeral failed-login counter keyed by client IP (supplemented by DB lockout tracking)
LOGIN_ATTEMPTS: dict[str, int] = {}

# Alerts mirrored from DB and streamed over WebSockets
ALERTS: list[dict] = []

# Canary-token phone-home triggers
CANARY_HITS: list[dict] = []

# Active / most-recent incident metadata (empty until a real incident occurs)
BREACH: dict = {}

# WebSocket connections belonging to authenticated non-suspicious admin sessions
ADMIN_SOCKETS: list = []
ADMIN_SOCKET_SESSIONS: dict = {}
ADMIN_SOCKET_USERS: dict = {}

# Submitted DPB breach notifications
SUBMITTED_REPORTS: list[dict] = []


def new_alert(message: str, level: str = "warning", meta: Optional[dict] = None) -> dict:
    alert = {
        "id": str(uuid.uuid4())[:8],
        "message": message,
        "level": level,  # "info" | "warning" | "critical"
        "timestamp": time.time(),
        "meta": meta or {},
    }
    ALERTS.append(alert)
    return alert


def reset_all() -> None:
    LOGIN_ATTEMPTS.clear()
    ALERTS.clear()
    CANARY_HITS.clear()
    BREACH.clear()
    SUBMITTED_REPORTS.clear()
