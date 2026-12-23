from backend.app import domainintel, risk

SAMPLE = """Domain Name: DEMO.TOP
Registrar: Example Registrar Ltd
Creation Date: 2026-12-01T10:00:00Z
Registry Expiry Date: 2027-12-01T10:00:00Z
Registrar Abuse Contact Email: abuse@registrar.example
Registrant Email: REDACTED FOR PRIVACY
Name Server: NS1.HOST.EXAMPLE
Name Server: NS2.HOST.EXAMPLE
"""


def test_parse_whois():
    record = domainintel.parse_whois(SAMPLE)
    assert record["registrar"] == "Example Registrar Ltd" and record["abuse_email"] == "abuse@registrar.example"
    assert record["privacy_protected"] and record["nameservers"] == ["ns1.host.example", "ns2.host.example"]
    assert domainintel.registrable("a.b.sbi.co.in") == "sbi.co.in"


def test_failures_are_recorded(monkeypatch):
    def boom(*_):
        raise OSError("offline")

    for name in ("whois", "dns_records"):
        monkeypatch.setattr(domainintel, name, boom)
    record = domainintel.collect("demo.top")
    assert record["errors"] == {"whois": "offline", "dns": "offline"} and record["certificate"] is None


def test_new_domain_raises_flags():
    intel = {"age_days": 10, "whois": {"privacy_protected": True}, "certificate": {"valid": False, "problem": "self-signed"}}
    ids = {f["id"] for f in risk.assess("demo.top", "", [], None, intel)["flags"]}
    assert {"recently_registered", "privacy_registration", "bad_certificate"} <= ids
