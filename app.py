import json
import streamlit as st
from aegis.database.db import init_db
from aegis.database.repo import authenticate, create_user, get_dashboard_stats, list_scans, save_scan
from aegis.core.scanner import scan_website
from aegis.core.reporting import build_pdf_report
from aegis.ml.pipeline import load_model, predict_request, train_from_csv, train_from_csic_folder
from aegis.core.scope import validate_target

st.set_page_config(page_title="AegisAI | Web Security Intelligence", page_icon="🛡️", layout="wide")
init_db()

st.markdown("""
<style>
.stApp { background:#0b1020; color:#e8edf7; }
[data-testid="stSidebar"] { background:#111a2e; }
.hero { padding:1.4rem 1.6rem; border:1px solid #263652; border-radius:16px;
background:linear-gradient(120deg,#14233e,#101729); margin-bottom:1rem; }
.muted { color:#9aabc5; }
div[data-testid="stMetric"] { background:#111a2e; padding:14px; border:1px solid #263652; border-radius:12px; }
</style>
""", unsafe_allow_html=True)

if "user" not in st.session_state:
    st.session_state.user = None

def login_screen():
    st.markdown('<div class="hero"><h1>🛡️ AegisAI</h1><p class="muted">AI-assisted Web Application Security Assessment & Intelligence</p></div>', unsafe_allow_html=True)
    tab1, tab2 = st.tabs(["Sign in", "Create account"])
    with tab1:
        with st.form("login"):
            email = st.text_input("Email")
            password = st.text_input("Password", type="password")
            ok = st.form_submit_button("Sign in", use_container_width=True)
        if ok:
            user = authenticate(email, password)
            if user:
                st.session_state.user = user
                st.rerun()
            st.error("Invalid email or password.")
    with tab2:
        with st.form("register"):
            name = st.text_input("Full name")
            email = st.text_input("Email address", key="reg_email")
            password = st.text_input("Password (minimum 10 characters)", type="password", key="reg_password")
            confirm = st.text_input("Confirm password", type="password")
            submitted = st.form_submit_button("Create account", use_container_width=True)
        if submitted:
            if not name.strip() or "@" not in email or len(password) < 10 or password != confirm:
                st.error("Enter a name, valid email, matching passwords and a password of at least 10 characters.")
            else:
                try:
                    create_user(name.strip(), email.lower().strip(), password)
                    st.success("Account created. Sign in using your credentials.")
                except ValueError as exc:
                    st.error(str(exc))

if not st.session_state.user:
    login_screen()
    st.stop()

user = st.session_state.user
with st.sidebar:
    st.title("🛡️ AegisAI")
    st.caption("Web Security Intelligence")
    st.write(f"Signed in as **{user['name']}**")
    page = st.radio("Navigation", ["Dashboard", "New Assessment", "Request Analyzer", "ML Model", "Scan History", "About"])
    st.divider()
    if st.button("Sign out", use_container_width=True):
        st.session_state.user = None
        st.rerun()

if page == "Dashboard":
    st.markdown('<div class="hero"><h1>Security Overview</h1><p class="muted">A unified view of your authorized web assessments.</p></div>', unsafe_allow_html=True)
    stats = get_dashboard_stats(user["id"])
    c1,c2,c3,c4 = st.columns(4)
    c1.metric("Assessments", stats["scans"])
    c2.metric("Pages checked", stats["pages"])
    c3.metric("Findings", stats["findings"])
    c4.metric("High / Critical", stats["high"])
    st.subheader("Recent assessments")
    recent = list_scans(user["id"], limit=8)
    if recent:
        st.dataframe(recent, use_container_width=True, hide_index=True)
    else:
        st.info("No assessments yet. Start with an authorized website or your local VulnLab instance.")
    st.caption("A finding is an observation or test lead; independently validate exploitability.")

elif page == "New Assessment":
    st.title("Website Security Assessment")
    st.warning("Only assess systems you own or have explicit written authorization to test. Public targets receive passive checks only. Active canary checks are restricted to isolated local/private labs.")
    with st.form("scan_form"):
        target = st.text_input("Target URL", placeholder="http://127.0.0.1:8000")
        max_pages = st.slider("Maximum same-origin pages", 1, 30, 10)
        timeout = st.slider("Request timeout (seconds)", 3, 20, 8)
        local_lab = st.checkbox("This is my local / isolated lab (localhost or private network)")
        authorized = st.checkbox("I own this target or have explicit permission to assess it.")
        active_lab = st.checkbox("Run safe active canary checks (local/private lab only)", help="Sends a harmless inert HTML marker and a single quote to existing query parameters using GET only. No form submission or exploitation.")
        start = st.form_submit_button("Start security assessment", use_container_width=True)
    if start:
        if not authorized:
            st.error("Confirm authorization before scanning.")
        elif active_lab and not local_lab:
            st.error("Active canary checks are only available for an isolated local/private lab.")
        else:
            try:
                checked = validate_target(target, allow_private=local_lab)
                with st.spinner("Running bounded assessment..."):
                    result = scan_website(checked, max_pages=max_pages, timeout=timeout,
                                          allow_private=local_lab, active_lab_checks=active_lab)
                st.session_state.last_result = result
                save_scan(user["id"], result)
                st.success(f"Assessment completed: {len(result['pages'])} page(s), {len(result['findings'])} finding(s).")
            except Exception as exc:
                st.error(f"Assessment could not be completed: {exc}")
    result = st.session_state.get("last_result")
    if result:
        st.subheader("Latest assessment results")
        a,b,c,d = st.columns(4)
        a.metric("Pages checked", len(result["pages"]))
        b.metric("Endpoints observed", len(result["endpoints"]))
        c.metric("Forms discovered", len(result.get("forms", [])))
        d.metric("Findings", len(result["findings"]))
        st.caption("Assessment mode: " + result.get("assessment_mode", "Passive"))
        if result["findings"]:
            st.subheader("Vulnerability findings")
            st.caption("Each item explains what was observed, which OWASP category it maps to, and what to do next. Potential findings are not proof of exploitability.")
            for idx, finding in enumerate(result["findings"], 1):
                severity = finding.get("severity", "Info")
                with st.expander(f"{idx}. {finding.get('vulnerability_type', finding.get('title'))}  ·  {severity}  ·  {finding.get('status', 'Potential')}", expanded=(idx == 1)):
                    st.markdown(f"**OWASP mapping:** {finding.get('owasp', finding.get('category', 'Unmapped'))}")
                    st.markdown(f"**Finding:** {finding.get('title', '')}")
                    st.markdown(f"**Affected URL:** `{finding.get('url', '')}`")
                    st.markdown(f"**What this means:** {finding.get('what_it_means', 'Review this observation in context.')}")
                    st.markdown(f"**Evidence:** {finding.get('evidence', '')}")
                    st.markdown(f"**Potential impact:** {finding.get('impact', 'Validate in context.')}")
                    st.markdown(f"**Recommended fix:** {finding.get('recommendation', '')}")
                    st.caption(f"Confidence: {finding.get('confidence', 'Unrated')} · Status: {finding.get('status', 'Potential')}")
        else:
            st.info("No findings were observed by the enabled checks. This does not mean the website is vulnerability-free.")
        if result.get("coverage"):
            st.subheader("OWASP test coverage")
            st.dataframe(result["coverage"], use_container_width=True, hide_index=True)
            st.caption("Coverage status tells you what AegisAI actually checked. Manual-test items are not automatically confirmed.")
        if result.get("forms"):
            with st.expander("Discovered forms"):
                st.json(result["forms"])
        with st.expander("Pages and endpoints"):
            st.json({"pages": result["pages"], "endpoints": result["endpoints"]})
        with st.expander("Assessment limitations"):
            for note in result.get("limitations", []):
                st.write("• " + note)
        st.download_button("Download PDF report", build_pdf_report(result), file_name="aegisai_assessment.pdf", mime="application/pdf")
        st.download_button("Download JSON evidence", json.dumps(result, indent=2), file_name="aegisai_assessment.json", mime="application/json")

elif page == "Request Analyzer":
    st.title("HTTP Request Analyzer")
    st.write("Classifies a supplied HTTP request using the optional trained CSIC model and transparent indicators.")
    request_text = st.text_area("Paste an HTTP request", height=180, placeholder="GET /search?q=example HTTP/1.1\nHost: localhost")
    if st.button("Analyze request"):
        if not request_text.strip():
            st.error("Enter an HTTP request.")
        else:
            prediction = predict_request(request_text, load_model())
            st.metric("Classification", prediction["label"])
            st.write(f"**Model status:** {prediction['model_status']}")
            st.write(f"**Model confidence:** {prediction.get('confidence', 'Unavailable')}")
            st.write("**Indicators:**", ", ".join(prediction["indicators"]) if prediction["indicators"] else "No simple pattern indicators matched.")
            st.caption("Request classification is triage, not proof that a target endpoint is exploitable.")

elif page == "ML Model":
    st.title("CSIC 2010 ML Pipeline")
    st.write("Train an HTTP request classifier using the CSIC 2010 dataset.")
    st.info("Extract supported CSIC text records into data/csic_2010/ or upload a CSV with request and label columns. Dataset training is optional; the passive scanner does not depend on ML.")
    uploaded = st.file_uploader("Optional CSV (columns: request, label)", type=["csv"])
    if st.button("Train model from uploaded CSV", disabled=uploaded is None):
        try:
            os_path = "data/csic_2010/uploaded_training.csv"
            with open(os_path, "wb") as f:
                f.write(uploaded.getvalue())
            metrics = train_from_csv(os_path)
            st.success("Model training completed.")
            st.json(metrics)
        except Exception as exc:
            st.error(f"Training failed: {exc}")
    st.divider()
    if st.button("Train from data/csic_2010 folder"):
        try:
            metrics = train_from_csic_folder("data/csic_2010")
            st.success("CSIC training completed.")
            st.json(metrics)
        except Exception as exc:
            st.error(f"CSIC training failed: {exc}")
    st.write("Model available:", bool(load_model()))
    st.caption("CSIC 2010 is an older simulated dataset. Its scores do not establish detection performance on modern applications.")

elif page == "Scan History":
    st.title("Assessment History")
    history = list_scans(user["id"], limit=100)
    if history:
        st.dataframe(history, use_container_width=True, hide_index=True)
    else:
        st.info("No saved assessments yet.")

else:
    st.title("About AegisAI")
    st.markdown("""
AegisAI is a research prototype for authorized web application security assessment.

**Implemented in this build**
- Bounded same-origin crawler and page inventory.
- Form and input discovery without submitting forms.
- HTTP security-header, CORS, cookie and verbose-error observations.
- Optional isolated-lab GET canaries for reflected HTML and database error indicators.
- OWASP-labelled finding explanations, evidence, severity, confidence, status and remediation guidance.
- Heuristic CSRF form review, file/object parameter inventory, and limited authentication indicators.
- Explicit per-vulnerability coverage status to distinguish tested, heuristic and manual-only checks.
- CSIC 2010 request classification pipeline.
- Evidence tables and PDF/JSON reports.
- Local scan history.

**Not automatically verified**
- Stored XSS, authenticated access-control flaws, IDOR, business logic, authenticated APIs, and exploitability.
- The canary checks are low-impact indicators requiring manual validation, not exploit confirmation.

Use only systems you own or have explicit written authorization to assess. Active checks are restricted to local/private lab targets.
""")
