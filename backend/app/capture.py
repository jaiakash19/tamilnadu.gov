"""Passive website evidence capture: load, read and screenshot. Never click, type or submit."""

from __future__ import annotations

import hashlib
import os
import re
import uuid
from datetime import datetime, timezone
from pathlib import Path

from .safeproxy import proxy

EVIDENCE_DIR = Path(__file__).resolve().parents[2] / "evidence"
UPI_ON_PAGE = re.compile(r"[a-z0-9._-]{2,}@(?:ybl|paytm|okaxis|oksbi|okicici|okhdfcbank|upi|ibl|axl|apl)\b", re.I)
FIELDS_JS = """() => [...document.querySelectorAll('input')].map(i => [i.type, i.name, i.id, i.placeholder, i.autocomplete].join(' ').toLowerCase())"""


def _outcome(message: str) -> str:
    for needle, label in (("non-public", "blocked_non_public_address"), ("Name or service", "dns_failure"),
                          ("Name does not resolve", "dns_failure"), ("No address associated", "dns_failure"),
                          ("timed out", "timeout"), ("Timeout", "timeout")):
        if needle in message:
            return label
    return "unavailable"


def capture(url: str) -> dict:
    """Visit one URL and return an evidence record. Failures are recorded, not raised."""
    from playwright.sync_api import sync_playwright

    allow_private = os.getenv("CYBERPATROL_ALLOW_PRIVATE") == "1"  # tests only
    record = {"url": url, "final_url": url, "accessed_at": datetime.now(timezone.utc).isoformat(), "http_status": None,
              "outcome": "unavailable", "error": "", "redirects": [], "title": "", "text": "", "screenshot": "",
              "sha256": "", "sensitive_fields": [], "upi_ids": []}
    with proxy(allow_private) as guard, sync_playwright() as playwright:
        browser = None
        try:
            browser = playwright.chromium.launch(
                executable_path=os.getenv("CYBERPATROL_CHROMIUM") or None,
                proxy={"server": f"http://127.0.0.1:{guard.server_address[1]}", "bypass": "<-loopback>"},
                args=["--force-webrtc-ip-handling-policy=disable_non_proxied_udp", "--disable-quic"],
            )
            context = browser.new_context(accept_downloads=False, service_workers="block")
            context.route("**/*", lambda route: route.continue_() if route.request.method in ("GET", "HEAD") else route.abort())
            context.route_web_socket("**/*", lambda socket: socket.close())
            page = context.new_page()
            response = page.goto(url, wait_until="load", timeout=20000)
            page.wait_for_timeout(1000)
            hop = response.request if response else None
            while hop and hop.redirected_from:
                hop = hop.redirected_from
                record["redirects"].insert(0, hop.url)
            status = response.status if response else None
            record.update(final_url=page.url, http_status=status, title=page.title(),
                          text=page.inner_text("body", timeout=5000)[:20000])
            if status == 403 and guard.errors:
                record.update(outcome=_outcome(guard.errors[-1]), error=guard.errors[-1])
            else:
                record["outcome"] = {401: "login_required", 403: "access_denied", 451: "geo_blocked"}.get(status, "ok" if status and status < 400 else "unavailable")
                if re.search(r"captcha|verify you are (a )?human", record["text"], re.I):
                    record["outcome"] = "captcha_or_bot_protection"
            kinds = {"password": r"password", "OTP": r"\botp\b|one-time", "card": r"card.?n|cvv|cc-number", "PIN": r"\bu?pin\b"}
            fields = page.evaluate(FIELDS_JS)
            record["sensitive_fields"] = [name for name, pattern in kinds.items() if any(re.search(pattern, f) for f in fields)]
            record["upi_ids"] = sorted({m.lower() for m in UPI_ON_PAGE.findall(record["text"])})
            shot = page.screenshot(timeout=10000)
            EVIDENCE_DIR.mkdir(exist_ok=True)
            name = f"{uuid.uuid4().hex}.png"
            (EVIDENCE_DIR / name).write_bytes(shot)
            record.update(screenshot=name, sha256=hashlib.sha256(shot).hexdigest())
        except Exception as error:  # every failure is itself a finding
            message = guard.errors[-1] if guard.errors else str(error).splitlines()[0]
            record.update(outcome=_outcome(message), error=message)
        finally:
            if browser:
                browser.close()
    return record
