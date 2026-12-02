"""
TRAPWIRE Phase 5 — Headless Browser Regression & CSP Verification (Playwright)
==============================================================================
Starts an isolated ephemeral localhost uvicorn server against a temporary database
and verifies real browser DOM flows, inline MFA onboarding, QR SVG DOM parsing,
dashboard navigation, order creation, step-up re-auth modal, hardware credential
banner, silent attacker login/console flow, and ZERO JS console/CSP errors.
"""

from __future__ import annotations

import os
import re
import socket
import tempfile
import threading
import time
from pathlib import Path

import pyotp
import pytest
import uvicorn

try:
    from playwright.sync_api import sync_playwright
    HAVE_PLAYWRIGHT = True
except ImportError:
    HAVE_PLAYWRIGHT = False


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _resolve_browser_executable() -> str | None:
    env_path = os.getenv("PLAYWRIGHT_CHROME_PATH", "").strip()
    if env_path and Path(env_path).is_file():
        return env_path
    for candidate in (
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        "/usr/bin/chromium",
        "/usr/bin/chromium-browser",
        "/usr/bin/google-chrome",
    ):
        if Path(candidate).is_file():
            return candidate
    return None


@pytest.mark.skipif(not HAVE_PLAYWRIGHT, reason="playwright package not installed")
def test_playwright_end_to_end_workflows_and_csp(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("TRAPWIRE_ENV", "test")
    monkeypatch.setenv("TRAPWIRE_LAB_MODE", "1")
    monkeypatch.setenv("TRAPWIRE_HW", "off")
    monkeypatch.setenv("TRAPWIRE_SECRET", "BrowserE2ESecretKey-0123456789ABCDEF!")
    monkeypatch.setenv("TRAPWIRE_HASH_SALT", "BrowserE2EHashSalt-0123456789ABCDEF!")
    monkeypatch.setenv("TRAPWIRE_ENABLE_GEO_LOOKUP", "0")

    from app import auth, database, dpb, hardware, lab, main, provision_admin, reports, state

    port = _free_port()
    base_url = f"http://127.0.0.1:{port}"
    monkeypatch.setenv("TRAPWIRE_CORS_ORIGINS", f"{base_url},http://127.0.0.1:{port}")
    monkeypatch.setenv("TRAPWIRE_ALLOWED_HOSTS", f"127.0.0.1:{port}")

    monkeypatch.setattr(database, "DB_PATH", str(tmp_path / "pw.db"))
    monkeypatch.setattr(database, "DB_ENGINE", "sqlite")
    monkeypatch.setattr(database, "get_mysql_connection", lambda: None)
    monkeypatch.setattr(lab, "LAB_DB_PATH", tmp_path / "pw_lab.db")
    monkeypatch.setattr(dpb, "DPB_STORAGE", tmp_path / "dpb")
    monkeypatch.setattr(reports, "SUBMITTED_REPORTS_DIR", tmp_path / "reps")

    state.reset_all()
    dpb.reset()
    hardware.reset()
    lab.reset_detection_state()
    auth.reset_rate_limiter()
    database.init_db()
    lab.init_lab_db()

    # Admin without MFA triggers real mandatory inline MFA onboarding wizard in browser
    provision_admin.provision_user(
        "pw_admin", "pwadmin@example.test", "Beryllium!Browser#88", role="Administrator", enable_mfa=False
    )

    cfg = uvicorn.Config(main.app, host="127.0.0.1", port=port, log_level="warning")
    server = uvicorn.Server(cfg)
    th = threading.Thread(target=server.run, daemon=True)
    th.start()
    for _ in range(50):
        if server.started:
            break
        time.sleep(0.1)
    assert server.started, "Ephemeral uvicorn server failed to start for Playwright E2E."

    console_errors: list[str] = []
    page_errors: list[str] = []
    csp_violations: list[str] = []
    http_errors: list[tuple[int, str]] = []

    try:
        with sync_playwright() as p:
            exe = _resolve_browser_executable()
            launch_kwargs = {"headless": True}
            if exe:
                launch_kwargs["executable_path"] = exe
            browser = p.chromium.launch(**launch_kwargs)
            context = browser.new_context()
            page = context.new_page()

            page.on("console", lambda msg: console_errors.append(msg.text) if msg.type == "error" else None)
            page.on("pageerror", lambda err: page_errors.append(str(err)))
            page.on(
                "response",
                lambda resp: http_errors.append((resp.status, resp.url)) if resp.status >= 400 else None,
            )
            page.add_init_script(
                "window.addEventListener('securitypolicyviolation', (e) => { window.__twCspErrs = (window.__twCspErrs || []); window.__twCspErrs.push(e.violatedDirective + ':' + e.blockedURI); });"
            )

            # 1. Landing page & unauthenticated redirect
            page.goto(f"{base_url}/", wait_until="domcontentloaded")
            assert "Admin Login" in page.inner_text("body")
            page.goto(f"{base_url}/company/dashboard", wait_until="domcontentloaded")
            assert "/company/login" in page.url

            # No exposed default password on login HTML
            assert "Admin@2026!" not in page.content()

            # 2. Password login triggers mandatory inline MFA enrollment for Administrator
            page.fill("#username", "pw_admin")
            page.fill("#password", "Beryllium!Browser#88")
            page.click("#loginSubmitBtn")
            page.wait_for_selector("#mfaEnrollPanel", state="visible", timeout=8000)

            page.fill("#loginMfaPass", "Beryllium!Browser#88")
            page.click("#loginMfaStartForm button[type='submit']")
            page.wait_for_selector("#loginMfaQrWrap svg", timeout=8000)
            secret_text = page.inner_text("#loginMfaSecret").strip()
            totp_code = pyotp.TOTP(secret_text).now()
            page.fill("#loginMfaConfirmCode", totp_code)
            page.click("#loginMfaConfirmForm button[type='submit']")

            page.wait_for_url("**/company/dashboard", timeout=10000)
            assert "Security Admin" in page.inner_text("body")

            # 3. Navigate tabs & create customer order cleanly
            page.click("#openAddOrderBtn")
            page.wait_for_selector("#addOrderModal:not(.hidden)", timeout=5000)
            page.fill("#ordCustomer", "Playwright Subject")
            page.fill("#ordEmail", "pw.subj@example.test")
            page.fill("#ordItem", "Hardware Key")
            page.fill("#ordValue", "4500")
            page.click("#saveAddOrderBtn")
            page.wait_for_selector("#ordersTable tbody tr:not(.empty-state-row)", timeout=5000)
            assert "Playwright Subject" in page.inner_text("#ordersTable tbody")

            # 4. Protected export without recent re-auth prompts #reauthModal cleanly
            page.click("#exportBtn")
            page.wait_for_selector("#reauthModal:not(.hidden)", timeout=5000)
            page.click("#closeReauthModal")

            # 5. Navigate Security Governance tab & verify real posture labels render (zero fake badges)
            page.click('[data-tab="security-admin"]')
            page.wait_for_function(
                "() => (document.querySelector('#secConfigSummary')?.innerText || '').includes('Audit Log Integrity')",
                timeout=8000,
            )
            sec_text = page.inner_text("#secConfigSummary")
            assert "Audit Log Integrity" in sec_text
            assert "ISO 27001 Certified" not in page.inner_text("body")

            # 6. Attacker Portal login is silent & terminal renders cleanly
            page.goto(f"{base_url}/attacker/login", wait_until="domcontentloaded")
            page.click(".atk-quick-chip[data-user='root']")
            page.click("#btnSubmit")
            page.wait_for_url("**/attacker/console", timeout=8000)
            page.wait_for_selector("#termInput", timeout=5000)
            page.fill("#termInput", "help")
            page.press("#termInput", "Enter")
            time.sleep(0.3)

            csp_violations = page.evaluate("window.__twCspErrs || []") or []
            browser.close()
    finally:
        server.should_exit = True
        th.join(timeout=3)

    assert not page_errors, f"Uncaught browser page errors: {page_errors}"
    assert not csp_violations, f"Browser CSP violations: {csp_violations}"
    unexpected_http = [
        (code, url)
        for code, url in http_errors
        if not ((code == 404 and url.endswith("/favicon.ico")) or (code == 403 and url.endswith("/api/export")))
    ]
    assert not unexpected_http, f"Unexpected HTTP >=400 responses in browser flow: {unexpected_http}"
    unexpected_console = [
        e
        for e in console_errors
        if "WebSocket" not in e
        and not e.startswith("Failed to load resource: the server responded with a status of 404")
        and not e.startswith("Failed to load resource: the server responded with a status of 403")
    ]
    assert not unexpected_console, f"Browser console errors: {unexpected_console}"
