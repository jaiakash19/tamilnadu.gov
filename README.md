# CyberPatrol AI

Local-first analyst decision-support platform for cyber patrolling and digital intelligence.

## Status

Active hackathon MVP development. The application uses synthetic data by default and is not approved for live NCRP data or enforcement use.

## Safety boundaries

- Passive public-web inspection only: never submit credentials, OTPs, forms, or payments.
- AI recommendations are decision support, not findings. Officer verification is required before an action or notice.
- Evidence files are timestamped and SHA-256 hashed.
- Intelligence sources and scoring rules are configurable locally.

## Planned structure

- `backend/` - FastAPI service, SQLite database, extraction and risk engine.
- `frontend/` - local analyst dashboard.
- `sample-data/` - synthetic complaint and intelligence records for the demo.
- `docs/` - architecture, setup, and deployment notes.

## Development milestones

1. Complaint ingestion, indicator extraction, local correlation.
2. Passive website evidence capture and enrichment.
3. Risk assessment, officer verification, reports, and demo packaging.
