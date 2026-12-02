# AegisAI
**AI-assisted Web Application Security Assessment & Intelligence Platform**

A Streamlit-based research prototype for authorized, non-destructive website assessment.

## Features
- Streamlit dashboard with local account registration and sign-in.
- Bounded same-origin crawler (GET-only; no form submission).
- HTTP security-header, CORS, cookie and verbose-error observations.
- Cookie attribute observations.
- HTML title, form, input and endpoint inventory.
- Basic HTTP request triage using transparent indicators.
- Optional ML request classifier trained from a CSIC-compatible CSV.
- SQLite by default; optional PostgreSQL through `DATABASE_URL`.
- PDF and JSON evidence export.
- Scan history and dashboard metrics.

## Important safety limitations
Only assess systems you own or have explicit written authorization to assess.
The scanner is passive and bounded. It does not exploit SQL injection or XSS, submit forms, brute-force, authenticate into targets, test business logic, or establish exploitability. Missing headers and suspicious request patterns are observations, not proof of vulnerabilities.

The private-network option is intended for isolated labs such as your own VulnLab. Do not use it to scan networks you do not control. Public domain ownership/authorization must be obtained separately; this prototype cannot independently verify legal authorization.

## Windows setup
```powershell
py -m venv .venv
.venv\Scripts\activate
python -m pip install --upgrade pip
pip install -r requirements.txt
streamlit run app.py
```
Open the local URL printed by Streamlit (normally http://localhost:8501).

Create an account from the sign-up tab on first launch.

## Database
Default: SQLite database `aegisai.db` in the project directory.

Optional PostgreSQL:
```powershell
$env:DATABASE_URL="postgresql+psycopg://user:password@localhost:5432/aegisai"
pip install psycopg[binary]
streamlit run app.py
```

## CSIC 2010 ML workflow
The CSIC 2010 dataset is not redistributed with this project. Obtain it from a legitimate research source and check its license/terms. This project supports CSIC-style text files and a prepared CSV with columns:
- `request`: complete or normalized HTTP request text
- `label`: class label such as `Valid` or `Anomalous`

For the CSIC-style text format containing `Start-Id`, `class: Valid/Attack` and `End-Id` markers, extract the text files into `data/csic_2010/` and use **ML Model → Train from local CSIC 2010 text files**. Alternatively, upload a prepared CSV to train a TF-IDF + Logistic Regression baseline.

For serious evaluation:
- Deduplicate records before splitting.
- Group near-duplicate requests to prevent train/test leakage.
- Prefer the official split where available.
- Report per-class precision, recall and F1, confusion matrix and false-positive rate.
- Do not interpret dataset performance as proof of modern live-site detection.

## Docker
```powershell
docker compose up --build
```
The app is bound to localhost on port 8501. The default Docker database is a persistent SQLite volume.

## Run tests
```powershell
python -m pytest -q
```

## Project structure
```text
AegisAI/
├── app.py
├── aegis/
│   ├── core/
│   ├── database/
│   └── ml/
├── data/csic_2010/
├── models/
├── reports/
└── tests/
```


## Assessment modes
- Passive mode: bounded same-origin GET crawling and configuration observations.
- Isolated-lab canary mode: only enabled when the operator selects the local/private lab option and confirms authorization. It sends an inert custom HTML marker and a single-quote syntax probe to existing query parameters only. It does not submit forms, execute scripts, extract data or exploit the target.
- Stored XSS, authenticated access-control, IDOR, business logic and full API authorization testing are not automatically proven by this release and require dedicated controlled workflows and manual validation.

## VulnLab integration
When your separately developed VulnLab is running locally, set its local URL as the target, select the isolated-lab and authorization confirmations, and optionally enable safe active canary checks. Keep VulnLab isolated and use synthetic data.


## OWASP-oriented finding explanations (upgrade)

The Streamlit results view now groups each observation into a readable finding with:
- Vulnerability type and OWASP Top 10:2025 mapping
- Severity, confidence and finding status
- Affected URL, observed evidence, plain-language meaning and potential impact
- Remediation guidance
- A separate coverage table showing what was checked, what was only heuristically reviewed, and what requires manual testing

The seven requested areas are SQL Injection, Cross-Site Scripting (XSS), Broken Access Control / IDOR, Security Misconfiguration, Authentication Failures, CSRF and Path Traversal. Coverage is deliberately honest:
- SQLi and XSS: optional inert/low-impact GET canaries in an explicitly authorized local/private lab only. These indicators do not prove exploitability.
- IDOR: identifier parameters are listed for review; confirmation requires two authorized test accounts and object-level access comparisons.
- Security misconfiguration: passive response-header, CORS, cookie and verbose-error observations.
- Authentication: passive indicators such as password forms over HTTP and cookie attributes; no login attempts, brute force or reset-flow testing.
- CSRF: POST forms are reviewed for obvious token-like field names. This can miss framework/header protections and is not a definitive test.
- Path traversal: file/path-like parameters are inventoried; no traversal payloads or file reads are sent.

AegisAI does not claim full OWASP coverage from a URL-only scan. Use only systems you own or have explicit authorization to assess. The scanner does not submit forms, execute scripts, read files, brute-force credentials or extract data.
