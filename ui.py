"""Streamlit analyst console.  Run:  streamlit run ui.py"""
import json
import os
import tempfile
import pandas as pd
import streamlit as st

from app import pipeline, export, monitor, auth, blacklist, notice, webcheck
from app.db import connect, audit
from app.util import load_cfg, abspath, now_iso

st.set_page_config(page_title="Cyber Patrolling - Agentic AI", layout="wide")
cfg = load_cfg()
db = connect(cfg)

# ---------- access control ----------
if "role" not in st.session_state:
    st.title("Cyber Patrolling & Digital Intelligence")
    if not auth.load(cfg):
        st.info("First run: create the administrator account.")
        u, p = st.text_input("Admin username"), st.text_input("Password", type="password")
        if st.button("Create admin") and u and len(p) >= 8:
            auth.add_user(cfg, u, p, "admin"); st.rerun()
    else:
        u, p = st.text_input("Username"), st.text_input("Password", type="password")
        if st.button("Login"):
            r = auth.verify(cfg, u, p)
            if r:
                st.session_state.update(role=r, user=u); audit(db, u, "login"); st.rerun()
            else:
                st.error("Invalid credentials")
    st.stop()
role, user = st.session_state["role"], st.session_state["user"]
can_edit = role in ("admin", "analyst")
st.sidebar.write(f"**{user}** ({role})")
st.sidebar.caption("AI output is decision-support only. Human verification is mandatory before any takedown/blocking action.")
if st.sidebar.button("Logout"):
    st.session_state.clear(); st.rerun()

tabs = st.tabs(["1 Ingest & Run", "2 Websites", "3 Review / Verify", "4 Intel DB", "5 Notices", "6 Monitoring", "7 Settings", "Audit"])

# ---------- ingest ----------
with tabs[0]:
    st.subheader("Daily NCRP complaint data (XLSX/CSV)")
    up = st.file_uploader("Upload file", type=["xlsx", "csv"])
    c1, c2 = st.columns(2)
    use_llm = c1.checkbox("Use local LLM (Ollama) for contextual extraction/classification", cfg["llm"]["enabled"])
    do_web = c2.checkbox("Access websites & capture screenshots (passive, GET-only, no form submission)", cfg["web"]["enabled"])
    if up and can_edit and st.button("Run analysis"):
        cfg["llm"]["enabled"] = use_llm
        suffix = os.path.splitext(up.name)[1]
        with tempfile.NamedTemporaryFile(delete=False, suffix=suffix) as f:
            f.write(up.getbuffer()); path = f.name
        bar = st.progress(0.0, "Starting...")
        try:
            res = pipeline.run(path, cfg, progress=lambda i, n, u: bar.progress(i / max(n, 1), f"{i}/{n} {u[:80]}"), use_llm=use_llm, do_web=do_web, user=user)
            st.success(res)
        except Exception as e:
            st.error(str(e))
    st.subheader("Extracted indicators")
    ind = pd.read_sql("SELECT complaint_id, type, value, method, context FROM indicators ORDER BY id DESC LIMIT 2000", db)
    if len(ind):
        f = st.multiselect("Filter type", sorted(ind["type"].unique()))
        st.dataframe(ind[ind["type"].isin(f)] if f else ind, use_container_width=True)

# ---------- websites ----------
with tabs[1]:
    df = export.to_df(db)
    if df.empty:
        st.info("No websites processed yet.")
    else:
        c = st.columns(3)
        lv = c[0].multiselect("Risk level", ["Low", "Medium", "High", "Critical"])
        hv = c[1].multiselect("Human verification", ["Pending", "Confirmed", "Rejected"])
        q = c[2].text_input("Search domain/complaint")
        v = df
        if lv: v = v[v["Risk Level"].isin(lv)]
        if hv: v = v[v["Human Verification"].isin(hv)]
        if q: v = v[v["Domain"].str.contains(q, case=False) | v["Complaint ID"].astype(str).str.contains(q)]
        st.dataframe(v, use_container_width=True)
        b = st.columns(2)
        b[0].download_button("Export CSV", v.to_csv(index=False).encode("utf-8-sig"), "websites.csv")
        out = tempfile.NamedTemporaryFile(delete=False, suffix=".xlsx").name
        v.to_excel(out, index=False)
        b[1].download_button("Export XLSX", open(out, "rb").read(), "websites.xlsx")

# ---------- review ----------
with tabs[2]:
    rows = db.execute("SELECT id, domain, url, risk_level, human_status FROM websites ORDER BY id DESC").fetchall()
    if not rows:
        st.info("Nothing to review.")
    else:
        sel = st.selectbox("Website", rows, format_func=lambda r: f'#{r["id"]} {r["domain"]} [{r["risk_level"]}] - {r["human_status"]}')
        w = db.execute("SELECT * FROM websites WHERE id=?", (sel["id"],)).fetchone()
        d = json.loads(w["data"])
        l, r_ = st.columns([3, 2])
        with l:
            st.markdown(f"**URL:** {d['url']}  \n**Final URL:** {d['final_url']}  \n**Domain status:** {d['domain_status']}  \n**Blacklist:** {d['blacklist']['state']}")
            wb = d.get("web") or {}
            st.markdown(f"**HTTP:** {wb.get('http_status')} | **Reachable:** {wb.get('reachable')} | **Failure:** {wb.get('failure_reason')} | **Accessed:** {wb.get('accessed_at')} | **Redirects:** {len(wb.get('redirects', []))}")
            if wb.get("screenshot") and os.path.exists(wb["screenshot"]):
                st.image(wb["screenshot"], caption=f"SHA-256 {wb['screenshot_sha256']}")
                st.caption("Integrity: " + ("OK" if webcheck.verify_evidence(wb["screenshot"], wb["screenshot_sha256"]) else "MISMATCH"))
            st.markdown("**Red flags (with reasons)**")
            fl = pd.DataFrame([{"Category": f["category"], "Flag": f["label"], "Weight": f["weight"], "Triggered": {True: "YES", False: "no", None: "n/a"}[f["state"]], "Reason": f["reason"]} for f in d["risk"]["flags"]])
            st.dataframe(fl, use_container_width=True)
        with r_:
            k = d["risk"]
            st.metric("Red-flag %", f'{k["red_flag_pct"]}%', k["risk_level"])
            st.write(f'Flags {k["red_flags"]} / applicable {k["applicable_criteria"]} | weighted {k["weighted_score"]}/{k["weight_total"]}')
            p = d["payment"]
            st.markdown("**Payment intelligence**")
            st.table(pd.DataFrame({"Parameter": ["Payment Mode", "Payment Gateway", "Gateway Domain", "Beneficiary", "Anonymous", "Suspicious", "Illegal/Unauthorised Gateway", "# Red Flags", "Payment Risk %"],
                                   "Output": [", ".join(p["modes"]) or "None", p["gateway_identified"], p["gateway_domain"] or "-", p["beneficiary_info"], p["anonymous_indicator"], p["suspicious_indicator"], p["illegal_gateway_indicator"], p["flag_count"], f'{p["risk_pct"]}%']}))
            c = d["classification"]
            st.markdown(f"**AI recommendation:** {c['type']} ({int(c['confidence'] * 100)}%, {c['method']})  \n_{'; '.join(c['reasons'][:3])}_")
        st.divider()
        if can_edit:
            with st.form("verify"):
                opts = ["Accept AI classification", "Reject AI classification", "Modify classification", "Requires Further Examination", "Benign/False Positive"]
                dec = st.radio("Decision", opts, horizontal=True)
                newt = st.selectbox("Category (if modifying)", cfg["website_types"], index=cfg["website_types"].index(d["website_type"]) if d["website_type"] in cfg["website_types"] else 0)
                confirm_flags = st.multiselect("Confirmed red flags", [f["label"] for f in d["risk"]["flags"] if f["state"]], default=[f["label"] for f in d["risk"]["flags"] if f["state"]])
                rem = st.text_area("Remarks / supporting evidence", w["remarks"] or "")
                if st.form_submit_button("Save decision"):
                    status = {"Accept AI classification": "Confirmed", "Modify classification": "Confirmed", "Reject AI classification": "Rejected", "Benign/False Positive": "Rejected", "Requires Further Examination": "Pending"}[dec]
                    final = newt if dec == "Modify classification" else ("Benign/legitimate website" if dec == "Benign/False Positive" else (d["website_type"] if dec == "Accept AI classification" else None))
                    db.execute("UPDATE websites SET human_status=?, final_type=?, remarks=?, reviewer=?, updated_at=? WHERE id=?", (status, final, f"[{dec}] {rem} | confirmed flags: {len(confirm_flags)}", user, now_iso(), w["id"]))
                    db.commit(); audit(db, user, "verification", f'#{w["id"]} {dec} -> {status}'); st.success("Saved")
            if st.button("Add domain to monitoring watchlist"):
                monitor.add_watch(db, d["domain"]); st.success("Added")
        with st.expander("Domain, DNS, SSL & infrastructure intelligence"):
            st.json({"whois": d["domain_intel"]["whois"], "dns": d["domain_intel"]["dns"], "hosting": d["domain_intel"]["hosting"], "cdn": d["domain_intel"]["cdn"], "ssl": d["domain_intel"]["ssl"], "history": d["domain_intel"]["history"], "infrastructure": d["infra"], "correlation": d["correlation"]})

# ---------- intel ----------
with tabs[3]:
    st.dataframe(pd.read_sql("SELECT * FROM intel ORDER BY listed_at DESC LIMIT 5000", db), use_container_width=True)
    if role == "admin":
        f = st.file_uploader("Import blacklist/intel list (CSV: domain,date,reason,category,reliability  or one domain per line)", key="bl")
        c = st.columns(3)
        src, rel = c[0].text_input("Source name", "Imported list"), c[1].selectbox("Reliability", ["High", "Medium", "Low"])
        stt = c[2].selectbox("Status", ["Blacklisted", "Reported", "Under Monitoring", "Actioned", "Whitelisted", "Suspected"])
        if f and st.button("Import"):
            p = tempfile.NamedTemporaryFile(delete=False, suffix=".csv").name
            open(p, "wb").write(f.getbuffer()); st.success(f"{blacklist.import_file(db, p, src, stt, rel)} records"); audit(db, user, "intel_import", src)
        d1, s1 = st.text_input("Add single domain"), st.selectbox("Status ", ["Blacklisted", "Reported", "Under Monitoring", "Actioned", "Whitelisted", "Suspected"])
        if d1 and st.button("Add"):
            blacklist.add_manual(db, d1, s1, f"Manual ({user})"); audit(db, user, "intel_add", f"{d1} {s1}"); st.success("Added")

# ---------- notices ----------
with tabs[4]:
    st.caption("Draft Section 79(3)(b) notices use the HUMAN-VERIFIED category. Unverified items are blocked.")
    ok = db.execute("SELECT id, domain, final_type FROM websites WHERE human_status='Confirmed'").fetchall()
    if not ok:
        st.info("No confirmed websites yet.")
    else:
        s = st.selectbox("Confirmed website", ok, format_func=lambda r: f'#{r["id"]} {r["domain"]} - {r["final_type"]}')
        inter = st.text_input("Intermediary / platform addressed", "The Nodal / Grievance Officer")
        if st.button("Generate DOCX + PDF"):
            od = abspath("data/notices")
            a, b = notice.make_docx(db, s["id"], cfg, od, inter), notice.make_pdf(db, s["id"], cfg, od, inter)
            audit(db, user, "notice_generated", f'#{s["id"]}')
            st.download_button("Download DOCX", open(a, "rb").read(), os.path.basename(a)); st.download_button("Download PDF", open(b, "rb").read(), os.path.basename(b))

# ---------- monitoring ----------
with tabs[5]:
    if can_edit and st.button("Run monitoring now"):
        st.success(monitor.run_once(db, cfg))
    al = pd.read_sql("SELECT * FROM alerts ORDER BY id DESC LIMIT 1000", db)
    st.dataframe(al, use_container_width=True)
    if len(al):
        st.download_button("Export alerts CSV", al.to_csv(index=False).encode(), "alerts.csv")
    st.caption("Schedule unattended runs with cron / Task Scheduler:  python main.py monitor")

# ---------- settings ----------
with tabs[6]:
    if role != "admin":
        st.info("Only administrators can change scoring criteria, thresholds, categories, gateways and sources.")
    else:
        st.caption("Edit weights, thresholds, fraud categories, red-flag labels, custom regex flags, blacklist sources and payment-risk indicators.")
        txt = st.text_area("config.json", json.dumps(cfg, indent=2, ensure_ascii=False), height=500)
        if st.button("Save configuration"):
            try:
                json.loads(txt)
                open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "config.json"), "w", encoding="utf-8").write(txt)
                audit(db, user, "config_changed"); st.success("Saved - reload page")
            except Exception as e:
                st.error(f"Invalid JSON: {e}")
        with st.form("nu"):
            n, p, r = st.text_input("New user"), st.text_input("Password", type="password"), st.selectbox("Role", auth.ROLES)
            if st.form_submit_button("Create user") and n and len(p) >= 8:
                auth.add_user(cfg, n, p, r); audit(db, user, "user_created", n); st.success("Created")

with tabs[7]:
    st.dataframe(pd.read_sql("SELECT * FROM audit ORDER BY id DESC LIMIT 1000", db), use_container_width=True)
