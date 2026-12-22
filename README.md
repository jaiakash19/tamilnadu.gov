# Agentic AI for Cyber Patrolling & Digital Intelligence

Fully local, human-in-the-loop platform that turns daily NCRP complaint data into enriched, evidence-backed website intelligence.

## Setup
```bash
pip install -r requirements.txt
playwright install chromium
# optional local LLM:  ollama pull llama3.1:8b   (set llm.model in config.json; works without it)
streamlit run ui.py            # analyst console (first run creates the admin account)
python main.py run sample/ncrp_sample.csv --no-llm     # CLI batch run
python main.py export out.xlsx
python main.py monitor          # schedule via cron / Task Scheduler
python -m unittest tests.test_core
```
Optional env: `EVIDENCE_HMAC_KEY` (tamper-evident evidence manifest), `ST_API_KEY` (authorised historical-DNS source).

## Requirement coverage (PDF section -> module)
| PDF | Module |
|---|---|
| (a) ingest XLSX/CSV, Crime Additional Info + suspect fields | `app/pipeline.py` (`ingest`) |
| (b) indicator extraction: regex + NLP context + local LLM | `app/extract.py`, `app/llm.py` |
| (c) correlation, look-alike/TLD/typo, status New/Reported/Blacklisted/Monitoring/Actioned/Whitelisted | `app/correlate.py` |
| (d) controlled browser, screenshot, final URL, status, redirects, SHA-256, text, page elements, failure reasons; GET-only, no submissions | `app/webcheck.py` |
| (e) WHOIS, DNS, NS, MX, IP, ASN, hosting, CDN, SSL, history (authorised source) | `app/domainintel.py` |
| (f) Confirmed Blacklisted / Reported / Suspected / Not Found / Unknown, source, reliability | `app/blacklist.py` |
| (g)(h) payment modes, 16 red flags, weighted Payment Risk %, output table | `app/payment.py` |
| (i)(j) website risk profile, weighted score, flag counts, level | `app/risk.py` |
| (k) website/fraud type recommendation with confidence | `app/classify.py` |
| (l) accept/reject/modify/further-exam/false-positive + remarks | `ui.py` tab 3 |
| (m) infrastructure correlation | `app/infra.py` |
| (n) evidence preservation + integrity | `app/webcheck.py` (`_save`, `verify_evidence`, manifest, HMAC) |
| (o) Section 79(3)(b) draft notices DOCX/PDF, blocked until human-confirmed | `app/notice.py` |
| (p) periodic monitoring, change alerts, CSV/XLSX export | `app/monitor.py`, `app/export.py` |
| Section C output record | `app/export.py` |
| Section D conditions: local, configurable, extensible, access control, audit | `config.json`, `app/auth.py`, `audit` table |

## Extending without code changes (`config.json`)
Edit weights/thresholds/risk levels, add fraud categories & keywords, brands, gateways, authorised/unauthorised gateway lists, blacklist sources, notice templates, and add regex `custom_flags`.

## Notes
* AI output is decision-support only; notices require `Confirmed` human status.
* Notice template wording is a draft; have Cyber Crime Wing legal staff vet it.
* Load the RBI-authorised payment aggregator list into `authorised_gateways` to make the illegal-gateway indicator meaningful.
