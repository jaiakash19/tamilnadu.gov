"""Rule-based risk scoring and category suggestion, driven by config/rules.json."""

from __future__ import annotations

import json
import re
from pathlib import Path

from .extractor import host_of

RULES_PATH = Path(__file__).resolve().parents[2] / "config" / "rules.json"


def load_rules() -> dict:
    """Read on every call so edits to the rules apply without a restart."""
    return json.loads(RULES_PATH.read_text(encoding="utf-8"))


def assess(domain: str, narrative: str, correlations: list[dict], evidence: dict | None, intel: dict | None = None) -> dict:
    rules = load_rules()
    page = evidence if evidence and evidence.get("outcome") == "ok" else None
    text = page["text"] if page else ""
    reasons: dict[str, str] = {}

    for match in correlations:
        if match["kind"] != "domain" or match["normalized"] != domain:
            continue
        detail = f"{match['source']}: {match['reason']}"
        if match["status"] == "Whitelisted or Benign":
            continue
        if match["match_type"] in ("look_alike", "tld_variation"):
            reasons["look_alike"] = detail
        elif match["status"] == "Blacklisted":
            reasons["blacklisted"] = detail
        else:
            reasons["reported"] = detail
    if domain.rsplit(".", 1)[-1] in rules["risky_tlds"]:
        reasons["risky_tld"] = domain

    if intel:
        age = intel.get("age_days")
        if age is not None and age <= rules["recent_domain_days"]:
            reasons["recently_registered"] = f"Registered {age} days ago"
        if (intel.get("whois") or {}).get("privacy_protected"):
            reasons["privacy_registration"] = "Registrant details are hidden in WHOIS"
        cert = intel.get("certificate") or {}
        if cert.get("valid") is False:
            reasons["bad_certificate"] = cert.get("problem", "Certificate failed verification")

    if page:
        if page["final_url"].startswith("http://"):
            reasons["no_https"] = page["final_url"]
        final = host_of(page["final_url"])
        if final != domain:
            reasons["cross_domain_redirect"] = f"{domain} -> {final}"
        if page["sensitive_fields"]:
            reasons["credential_form"] = ", ".join(page["sensitive_fields"])
        for key in ("unrealistic_offer", "urgency", "crypto_or_giftcard"):
            found = re.search(rules["patterns"][key], text, re.I)
            if found:
                reasons[key] = f"Page text: '{found.group(0)}'"
        if page["upi_ids"]:
            reasons["upi_on_page"] = ", ".join(page["upi_ids"])
        if len(page["upi_ids"]) > 1:
            reasons["multiple_upi"] = f"{len(page['upi_ids'])} UPI IDs"

    # Content and payment rules only count as "applicable" if the page was read.
    applicable = {k: v for k, v in rules["flags"].items() if (v["group"] in ("intelligence", "domain") and k != "no_https" or page and v["group"] in ("content", "payment") or k == "no_https" and page)
                  and (intel or v["group"] != "infrastructure") or k in reasons}

    def percent(keys) -> int:
        total = sum(applicable[k]["weight"] for k in keys)
        return round(100 * sum(applicable[k]["weight"] for k in keys if k in reasons) / total) if total else 0

    score = percent(applicable)
    level = next(name for name, floor in sorted(rules["levels"].items(), key=lambda i: -i[1]) if score >= floor)
    haystack = f"{domain}\n{narrative}\n{text}"
    hits = {name: len(set(m.group(0).lower() for m in re.finditer(pattern, haystack, re.I))) for name, pattern in rules["categories"].items()}
    best = max(hits, key=hits.get)
    return {
        "flags": [{"id": k, "label": rules["flags"][k]["label"], "weight": rules["flags"][k]["weight"],
                   "group": rules["flags"][k]["group"], "reason": v} for k, v in reasons.items()],
        "flag_count": len(reasons),
        "applicable_criteria": len(applicable),
        "weighted_score": sum(applicable[k]["weight"] for k in reasons),
        "risk_percent": score,
        "risk_level": level,
        "payment_risk_percent": percent([k for k, v in applicable.items() if v["group"] == "payment"]) if page else None,
        "payment_modes": [n for n, p in rules["payment_modes"].items() if re.search(p, text, re.I)],
        "category": best if hits[best] else "Suspicious website - category undetermined",
        "category_basis": "keyword rules (no AI model used)",
        "content_checked": bool(page),
    }
