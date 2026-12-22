# CyberPatrol AI

Local-first analyst decision-support platform for cyber patrolling and digital intelligence.

## Status

Active hackathon MVP development. The application uses synthetic data by default and is not approved for live NCRP data or enforcement use.

## Safety boundaries

- Passive public-web inspection only: never submit credentials, OTPs, forms, or payments.
- AI recommendations are decision support, not findings. Officer verification is required before an action or notice.
- Evidence files are timestamped and SHA-256 hashed.
- Intelligence sources and scoring rules are configurable locally.

## Run it

```bash
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r backend/requirements.txt
playwright install chromium
uvicorn backend.app.main:app --host 127.0.0.1 --port 8000
```

Open http://127.0.0.1:8000 and upload `sample-data/complaints-demo.csv`. The demo domains are invented, so capture records a DNS failure.
Scoring weights, levels and category keywords are in `config/rules.json`.

Tests: `pip install pytest httpx && python -m pytest tests`

## Status against the hackathon requirement

| Item | State |
| --- | --- |
| (a) CSV/XLSX ingestion | Done |
| (b) Indicator extraction | Rules only; local LLM/NLP not started |
| (c) Correlation | Exact, subdomain, TLD, look-alike, repeats. No screen for managing the intelligence list |
| (d), (n) Evidence capture | Screenshot, hash, redirects, status, text, sensitive fields, UPI IDs. HTML and QR images not saved |
| (e) Domain intelligence (WHOIS, DNS, TLS, ASN) | Not started |
| (f) Blacklist | Local table only |
| (g), (h) Payment analysis and score | Basic keyword rules; few of the 16 red flags |
| (i), (j) Risk profile and score | Configurable rules; subset of parameters |
| (k) Classification | Keyword rules, no AI confidence score |
| (l) Human verification | Accept, reject, modify, remarks. No login; officer name is typed |
| (m) Infrastructure correlation | Not started |
| (o) Draft notice | DOCX only, generic wording; PDF not done |
| (p) Monitoring and alerts | Not started |
| CSV/XLSX export | Done; some section C columns missing |

## Limits

- No authentication: run only on the analyst's own machine.
- Capture contacts the suspect site from your network address. Use an isolated, approved connection.
- Cross-site scripts load during capture. Only GET/HEAD are allowed for plain HTTP and page requests, and non-public addresses are refused.
