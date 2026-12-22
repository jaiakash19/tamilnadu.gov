# MVP architecture

CyberPatrol AI runs locally on an analyst workstation.

```text
CSV/XLSX complaints -> extraction -> local intelligence correlation -> passive URL scan
                                                              -> risk engine -> officer review -> export
```

The backend will use FastAPI and SQLite. The frontend will call only the local backend. A local LLM is optional: regex/rule extraction and deterministic scoring remain available if the model is offline.

## Government-use guardrails

- Use synthetic data until a data owner authorises handling of operational complaints.
- Keep evidence and the database on approved storage.
- Restrict access with an authenticated deployment before operational use.
- Review legal authority and authorised intelligence sources before enabling external lookups.
