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


URL_RE = re.compile(r"(?:https?://|www\.)[^\s<>'\",]+", re.I)
BARE_LINK_RE = re.compile(
    r"(?<![\w./@-])(?:t\.me|telegram\.me|wa\.me|chat\.whatsapp\.com|instagram\.com|facebook\.com|fb\.com)/[^\s<>'\",]+", re.I
)
DOMAIN_RE = re.compile(r"(?<![@\w.-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}(?![\w@-])", re.I)
EMAIL_RE = re.compile(r"(?<![\w.+-])[\w.+-]+@[\w-]+(?:\.[\w-]+)+", re.I)
UPI_RE = re.compile(r"(?<![\w.-])[a-z0-9._-]{2,256}@[a-z][a-z0-9]{1,63}(?![\w-]|\.[a-z0-9])", re.I)
PHONE_RE = re.compile(r"(?<![\w@])(?:(?:\+?91|0)[\s-]?)?[6-9]\d{4}[\s-]?\d{5}(?![\w@])")
HANDLE_RE = re.compile(r"(?<![\w.@-])@([a-z0-9_][a-z0-9._]{1,28}[a-z0-9_])(?![\w@])", re.I)

TRAILING_PUNCTUATION = ".,;:!?)]}>\"'"
# Endings that are almost always a file name in a complaint, not a website.
FILE_EXTENSIONS = {"apk", "pdf", "jpg", "jpeg", "png", "gif", "doc", "docx", "xls", "xlsx", "csv", "txt", "html", "htm", "php", "exe", "mp4"}
SOCIAL_HOSTS = {
    "t.me": "telegram", "telegram.me": "telegram",
    "wa.me": "whatsapp_link", "chat.whatsapp.com": "whatsapp_link", "api.whatsapp.com": "whatsapp_link",
    "instagram.com": "instagram", "facebook.com": "facebook", "fb.com": "facebook", "m.facebook.com": "facebook",
}


def _clean(value: str) -> str:
    return value.strip().rstrip(TRAILING_PUNCTUATION)


def host_of(value: str) -> str:
    try:
        parsed = urlparse(value if "://" in value else f"//{value}")
        return (parsed.hostname or "").lower().removeprefix("www.").rstrip(".")
    except ValueError:
        return ""


def _indian_mobile(value: str) -> str | None:
    digits = re.sub(r"\D", "", value)
    if len(digits) >= 10 and digits[:-10] in ("", "0", "91"):
        return "+91" + digits[-10:]
    return None


def extract_indicators(*parts: str | None) -> list[Indicator]:
    """Extract indicators without transmitting complaint content off the device."""
    text = "\n".join(part for part in parts if part)
    found: dict[tuple[str, str], Indicator] = {}

    def add(kind: str, value: str, normalized: str, confidence: float) -> None:
        current = found.get((kind, normalized))
        if current is None or confidence > current.confidence:
            found[(kind, normalized)] = Indicator(kind, value, normalized, confidence)

    def add_link(raw: str) -> None:
        value = _clean(raw)
        host = host_of(value)
        if "." not in host:
            return
        full = value if "://" in value else f"https://{value}"
        parsed = urlparse(full)
        # Scheme and host are case-insensitive; path and query are not.
        normalized = parsed._replace(scheme=parsed.scheme.lower(), netloc=parsed.netloc.lower()).geturl()
        kind = SOCIAL_HOSTS.get(host)
        if kind is None:
            add("url", value, normalized, 0.98)
            add("domain", host, host, 0.98)
            return
        path = parsed.path.strip("/")
        if not path:
            return
        if kind == "whatsapp_link":
            add(kind, value, normalized, 0.98)
            number = _indian_mobile(path) if host == "wa.me" else None
            if number:
                add("phone", path, number, 0.95)
        elif kind == "facebook":
            add(kind, value, normalized, 0.95)
        else:
            username = path if path.startswith("+") else path.split("/")[0]
            add(kind, value, username.lower(), 0.95)

    for pattern in (URL_RE, BARE_LINK_RE):
        for match in pattern.findall(text):
            add_link(match)
    remainder = BARE_LINK_RE.sub(" ", URL_RE.sub(" ", text))

    for value in EMAIL_RE.findall(remainder):
        add("email", _clean(value), _clean(value).lower(), 0.98)
    remainder = EMAIL_RE.sub(" ", remainder)
    for value in UPI_RE.findall(remainder):
        add("upi_id", value, value.lower(), 0.92)
    remainder = UPI_RE.sub(" ", remainder)
    for username in HANDLE_RE.findall(remainder):
        add("social_handle", "@" + username, username.lower(), 0.62)
    remainder = HANDLE_RE.sub(" ", remainder)
    for value in DOMAIN_RE.findall(remainder):
        host = host_of(value)
        if host and host.rsplit(".", 1)[-1] not in FILE_EXTENSIONS and host not in SOCIAL_HOSTS:
            add("domain", host, host, 0.88)
    for value in PHONE_RE.findall(remainder):
        number = _indian_mobile(value)
        if number:
            add("phone", value.strip(), number, 0.9)

    return sorted(found.values(), key=lambda item: (item.kind, item.normalized))
