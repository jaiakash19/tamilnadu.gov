"""Deterministic, offline indicator extraction for complaint narratives."""

from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import urlparse


@dataclass(frozen=True)
class Indicator:
    kind: str
    value: str
    normalized: str
    confidence: float


URL_RE = re.compile(r"(?:https?://|www\.)[^\s<>'\"]+", re.I)
DOMAIN_RE = re.compile(r"(?<![@/\w-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}(?![\w-])", re.I)
EMAIL_RE = re.compile(r"(?<![\w.+-])[\w.+-]+@[\w-]+(?:\.[\w-]+)+", re.I)
PHONE_RE = re.compile(r"(?<!\d)(?:\+91[\s-]?)?[6-9]\d{4}[\s-]?\d{5}(?!\d)")
UPI_RE = re.compile(r"(?<![\w.-])[a-z0-9._-]{2,256}@[a-z][a-z0-9.-]{1,63}(?![\w.-])", re.I)
TELEGRAM_RE = re.compile(r"(?:https?://)?(?:t\.me|telegram\.me)/([a-z0-9_+-]{3,})", re.I)
WHATSAPP_RE = re.compile(r"(?:https?://)?(?:wa\.me|chat\.whatsapp\.com)/[^\s<>'\"]+", re.I)
HANDLE_RE = re.compile(r"(?<![\w.])@([a-z0-9._]{3,30})(?![\w.])", re.I)

TRAILING_PUNCTUATION = ".,;:!?)]}>\"'"


def _clean(value: str) -> str:
    return value.strip().rstrip(TRAILING_PUNCTUATION)


def _domain_from(value: str) -> str:
    parsed = urlparse(value if "://" in value else f"//{value}")
    return (parsed.hostname or value).lower().removeprefix("www.")


def extract_indicators(*parts: str | None) -> list[Indicator]:
    """Extract indicators without transmitting complaint content off the device."""
    text = "\n".join(part for part in parts if part)
    found: dict[tuple[str, str], Indicator] = {}

    def add(kind: str, value: str, normalized: str | None = None, confidence: float = 0.9) -> None:
        value = _clean(value)
        normalized = (normalized or value).lower()
        found[(kind, normalized)] = Indicator(kind, value, normalized, confidence)

    for value in URL_RE.findall(text):
        add("url", value, value.lower(), 0.98)
        add("domain", _domain_from(value), _domain_from(value), 0.98)
    for value in DOMAIN_RE.findall(text):
        domain = _domain_from(value)
        add("domain", domain, domain, 0.88)
    for value in EMAIL_RE.findall(text):
        add("email", value, value.lower(), 0.98)
    for value in WHATSAPP_RE.findall(text):
        add("whatsapp_link", value, value.lower(), 0.98)
    for username in TELEGRAM_RE.findall(text):
        add("telegram", username, username.lower(), 0.95)
    for value in PHONE_RE.findall(text):
        normalized = re.sub(r"\D", "", value)
        if len(normalized) == 10:
            normalized = "+91" + normalized
        add("phone", value, normalized, 0.9)
    for value in UPI_RE.findall(text):
        if not EMAIL_RE.fullmatch(value):
            add("upi_id", value, value.lower(), 0.92)
    for username in HANDLE_RE.findall(text):
        add("social_handle", "@" + username, username.lower(), 0.62)

    return sorted(found.values(), key=lambda item: (item.kind, item.normalized))
