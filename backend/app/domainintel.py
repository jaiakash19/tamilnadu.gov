"""Domain intelligence: WHOIS, DNS, IP/ASN, hosting, CDN and TLS certificate.

These lookups send the domain name to public DNS and WHOIS servers, so they run
only when an analyst asks. Each part fails on its own and records why.
"""

from __future__ import annotations

import re
import socket
import ssl
from datetime import datetime, timezone

from .safeproxy import public_address

CDN_HINTS = ("cloudflare", "akamai", "fastly", "cloudfront", "incapsula", "sucuri")
SECOND_LEVEL = {"co", "com", "net", "org", "gov", "ac", "nic", "res", "edu"}


def registrable(domain: str) -> str:
    """'a.b.co.in' -> 'b.co.in' (heuristic, not the public suffix list)."""
    labels = domain.split(".")
    size = 3 if len(labels) > 2 and len(labels[-1]) == 2 and labels[-2] in SECOND_LEVEL else 2
    return ".".join(labels[-size:])


def _whois_query(server: str, query: str) -> str:
    with socket.create_connection((public_address(server, 43), 43), timeout=10) as conn:
        conn.sendall(query.encode("idna") + b"\r\n")
        chunks, size = [], 0
        while size < 100_000 and (chunk := conn.recv(4096)):
            chunks.append(chunk)
            size += len(chunk)
    return b"".join(chunks).decode("utf-8", "replace")


WHOIS_FIELDS = {
    "registrar": r"^\s*registrar:\s*(.+)$",
    "created": r"^\s*(?:creation date|created on|created|registration date):\s*(.+)$",
    "expires": r"^\s*(?:registry expiry date|registrar registration expiration date|expiry date|expiration date):\s*(.+)$",
    "status": r"^\s*(?:domain )?status:\s*(\S+)",
    "abuse_email": r"^\s*registrar abuse contact email:\s*(\S+)",
    "contact_email": r"^\s*(?:registrant|admin|tech) e-?mail:\s*(\S+@\S+)",
    "nameservers": r"^\s*(?:name server|nserver):\s*(\S+)",
}


def parse_whois(text: str) -> dict:
    record: dict = {}
    for key, pattern in WHOIS_FIELDS.items():
        values = list(dict.fromkeys(v.strip() for v in re.findall(pattern, text, re.I | re.M) if v.strip()))
        record[key] = [v.lower() for v in values] if key == "nameservers" else ", ".join(values[:3]) if key == "status" else (values[0] if values else None)
    record["privacy_protected"] = bool(re.search(r"redacted for privacy|privacy protect|whoisguard|domains by proxy", text, re.I))
    return record


def whois(domain: str) -> dict:
    name = registrable(domain)
    referral = re.search(r"^refer:\s*(\S+)", _whois_query("whois.iana.org", name), re.M)
    if not referral:
        raise LookupError("No WHOIS server is published for this domain ending")
    text = _whois_query(referral.group(1), name)
    record = parse_whois(text)
    if not record["registrar"] and not record["created"]:
        if re.search(r"no match|not found|no data found|no entries", text, re.I):
            raise LookupError("Domain is not registered or has expired")
        raise LookupError("WHOIS server returned no registration details")
    return record


def age_days(created: str | None) -> int | None:
    match = re.search(r"\d{4}-\d{2}-\d{2}", created or "")
    if not match:
        return None
    return (datetime.now(timezone.utc).date() - datetime.strptime(match.group(0), "%Y-%m-%d").date()).days


def _resolve(name: str, kind: str) -> list[str]:
    import dns.resolver

    try:
        return sorted(r.to_text().strip('"').rstrip(".").lower() for r in dns.resolver.resolve(name, kind, lifetime=6))
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return []


def dns_records(domain: str) -> dict:
    return {
        "A": _resolve(domain, "A"), "AAAA": _resolve(domain, "AAAA"), "CNAME": _resolve(domain, "CNAME"),
        "NS": _resolve(registrable(domain), "NS"), "MX": _resolve(registrable(domain), "MX"),
    }


def network_owner(ip: str) -> dict:
    """ASN and owner from Team Cymru's public DNS service."""
    origin = _resolve(".".join(reversed(ip.split("."))) + ".origin.asn.cymru.com", "TXT")
    if not origin:
        return {"asn": None, "organisation": None, "country": None}
    fields = [f.strip() for f in origin[0].split("|")]
    asn = fields[0].split()[0]
    name = _resolve(f"as{asn}.asn.cymru.com", "TXT")
    return {"asn": "AS" + asn, "organisation": name[0].split("|")[-1].strip() if name else None, "country": fields[2].upper()}


def certificate(domain: str) -> dict:
    address = public_address(domain, 443)
    context = ssl.create_default_context()
    try:
        with socket.create_connection((address, 443), timeout=10) as raw, context.wrap_socket(raw, server_hostname=domain) as tls:
            cert = tls.getpeercert()
            der = tls.getpeercert(binary_form=True)
    except ssl.SSLCertVerificationError as error:
        return {"valid": False, "problem": error.verify_message}
    import hashlib

    return {
        "valid": True, "issuer": dict(p[0] for p in cert["issuer"]).get("organizationName"),
        "valid_from": cert["notBefore"], "valid_to": cert["notAfter"],
        "names": [v for _, v in cert.get("subjectAltName", ())][:20], "sha256": hashlib.sha256(der).hexdigest(),
    }


def collect(domain: str) -> dict:
    record: dict = {"domain": domain, "checked_at": datetime.now(timezone.utc).isoformat(), "errors": {}}

    def attempt(name, function, *args):
        try:
            return function(*args)
        except Exception as error:  # a failed lookup is recorded, not raised
            record["errors"][name] = str(error) or type(error).__name__
            return None

    record["whois"] = attempt("whois", whois, domain)
    record["age_days"] = age_days((record["whois"] or {}).get("created"))
    record["dns"] = attempt("dns", dns_records, domain)
    ips = (record["dns"] or {}).get("A") or []
    record["ip"] = ips[0] if ips else None
    record["network"] = attempt("network", network_owner, ips[0]) if ips else None
    hints = " ".join([(record["network"] or {}).get("organisation") or "", *((record["dns"] or {}).get("CNAME") or []), *((record["dns"] or {}).get("NS") or [])]).lower()
    record["cdn"] = next((c for c in CDN_HINTS if c in hints), None)
    record["certificate"] = attempt("certificate", certificate, domain) if ips else None
    return record
