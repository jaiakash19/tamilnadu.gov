import functools
import http.server
import threading

import pytest
from fastapi.testclient import TestClient

from backend.app import capture, database, main
from backend.app.correlation import match_type
from backend.app.extractor import extract_indicators


def found(text):
    return {(i.kind, i.normalized) for i in extract_indicators(text)}


def test_extraction_regressions():
    assert found("mail john.doe@gmail.com now") == {("email", "john.doe@gmail.com")}
    assert found("pay abc@ybl.") == {("upi_id", "abc@ybl")}
    assert found("see index.html and report.pdf") == set()
    assert found("call 919812345678") == {("phone", "+919812345678")}
    assert ("domain", "t.me") not in found("https://t.me/abc_help")
    assert ("telegram", "abc_help") in found("join t.me/abc_help")
    assert ("instagram", "shop_x") in found("https://instagram.com/shop_x")


def test_matching():
    assert match_type("domain", "bank-kyc-update.online", "bank-kyc-update.online") == "exact"
    assert match_type("domain", "bank-kyc-updale.online", "bank-kyc-update.online") == "look_alike"
    assert match_type("domain", "fastprofit-invest.com", "fastprofit-invest.top") == "tld_variation"
    assert match_type("domain", "example.com", "fastprofit-invest.top") is None


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(database, "DATA_DIR", tmp_path)
    monkeypatch.setattr(database, "DB_PATH", tmp_path / "t.db")
    monkeypatch.setattr(capture, "EVIDENCE_DIR", tmp_path / "evidence")
    with TestClient(main.app, base_url="http://localhost") as c:
        yield c


def ingest(client, body):
    return client.post("/api/ingest", files={"file": ("a.csv", body)}).json()


def test_reupload_review_gate_and_exports(client):
    body = b"Complaint ID,Crime Additional Information\nC1,=cmd paid at https://fastprofit-invest.top/x to invest\n"
    assert ingest(client, body)["accepted"] == 1
    assert ingest(client, body)["duplicates"] == 1
    row = client.get("/api/websites").json()[0]
    assert row["blacklist_status"] == "Confirmed Blacklisted" and row["human_verification"] == "Pending"
    query = {"complaint_id": row["row_id"], "domain": row["domain"]}
    assert client.get("/api/notice", params=query).status_code == 409
    client.post("/api/reviews", json={**query, "decision": "Confirmed", "category": row["category"], "officer": "Test"})
    assert client.get("/api/notice", params=query).content[:2] == b"PK"
    assert client.get("/api/export.csv").status_code == 200
    assert client.get("/api/export.xlsx").content[:2] == b"PK"


def test_cross_origin_write_refused(client):
    r = client.post("/api/ingest", files={"file": ("a.csv", b"x\n")}, headers={"origin": "https://evil.example"})
    assert r.status_code == 403


def test_private_addresses_blocked(monkeypatch, tmp_path):
    monkeypatch.delenv("CYBERPATROL_ALLOW_PRIVATE", raising=False)
    monkeypatch.setattr(capture, "EVIDENCE_DIR", tmp_path)
    assert capture.capture("http://127.0.0.1/")["outcome"] == "blocked_non_public_address"


def test_capture_local_page(monkeypatch, tmp_path):
    (tmp_path / "index.html").write_text("<title>Demo</title>Guaranteed returns! Pay abc@ybl<form><input type=password></form>")

    class Handler(http.server.SimpleHTTPRequestHandler):
        def log_message(self, *args):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), functools.partial(Handler, directory=str(tmp_path)))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    monkeypatch.setenv("CYBERPATROL_ALLOW_PRIVATE", "1")
    monkeypatch.setattr(capture, "EVIDENCE_DIR", tmp_path / "evidence")
    record = capture.capture(f"http://127.0.0.1:{server.server_address[1]}/")
    server.shutdown()
    assert record["outcome"] == "ok", record["error"]
    assert record["sensitive_fields"] == ["password"] and record["upi_ids"] == ["abc@ybl"] and len(record["sha256"]) == 64
