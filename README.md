# Sarmat Cybersecurity Platform

Cloud-first enterprise cybersecurity SaaS foundation.

## Current foundation

- Django REST Framework control-plane API
- Modular Django applications
- React and TypeScript dashboard shell
- Celery and Redis configuration
- PostgreSQL configuration
- OpenAPI/Swagger documentation
- Multi-tenant architecture planned with tenant IDs and PostgreSQL RLS

## Backend

From the workspace root:

```powershell
cd backend
.\.venv\Scripts\python.exe manage.py check
.\.venv\Scripts\python.exe manage.py runserver
```

API locations:

- Health: http://127.0.0.1:8000/api/health/
- Swagger: http://127.0.0.1:8000/api/docs/
- Schema: http://127.0.0.1:8000/api/schema/

### Background web assessments

Web assessments run through Celery and Redis so the API request returns promptly and the dashboard can show queued/running progress. Start Redis and run this worker in a separate PowerShell terminal from `backend` (using the same `.env` and database configuration as Django):

```powershell
cd backend
.\.venv\Scripts\celery.exe -A core worker --pool=solo --without-gossip --without-mingle --loglevel=INFO
```

Keep the worker running while using Web & API Security. If no worker claims a queued assessment, it will be marked failed with an actionable status message rather than remaining queued indefinitely.
After changing scanner code, restart both Django and the Celery worker; the worker process loads task code at startup.

## Frontend

```powershell
cd frontend
npm install
npm run dev
```

## Initial modules

Accounts, tenants, organizations, assets, agents, audits, findings, risks, AI engine and reports.

## Environment

Copy `backend/.env.example` to `backend/.env` and replace the development values before running migrations or a database-backed application.

## Security workflows

- **Network scans:** In Network Security, use Recent scans to start a scan against assets included in an in-progress audit. Nmap uses the selected profile's port range. Trivy is available only when an administrator configures `TRIVY_SCAN_ROOT`; its target must be a relative directory inside that root.
- **Subdomain inventory:** In Assets, use the globe action to view registered subdomains or fetch passive suggestions from public certificate-transparency records. No DNS changes are required and discovered hosts are not contacted. Suggestions are incomplete and require manual selection before import. Imported website targets are inactive by default; discovery does not start scans.
- **API route inventory:** In Web & API Security → API endpoints, discover candidates from route links/code examples, up to 8 same-origin scripts, up to 4 linked OpenAPI/Swagger documents, and same-origin fetch/XHR calls triggered by one isolated, unauthenticated page load (up to 100 browser requests; cross-origin requests are blocked). Discovery requires an authorization confirmation and an in-progress audit scope containing the target asset. It does not click or log in; POST/PUT/PATCH/DELETE calls are recorded as candidates and blocked before sending. Discovered routes are never probed. Results can be incomplete because only the initial page load is observed. On Windows, an installed Chrome or Edge is used automatically; otherwise install the bundled browser with `python -m playwright install chromium`.
- **Safe website review:** The play action runs a non-invasive 47-rule review based on one unauthenticated GET to the registered website URL (including its configured path) and limited HTML/response-header inspection. It also shows passive indicators for ten requested historical ZAP alert types and a contact-form abuse-resistance markup review on that selected URL. These are not confirmed vulnerabilities; per-IP rate limiting and repeated-submission behavior remain **Not tested** because the review never submits forms or sends repeated requests. User-Agent variation also remains **Not tested**. It does not fan out across discovered URLs. Every rule appears in assessment details with evidence and status. Rules requiring authentication, route crawling, exploit payloads, source access, or deployment configuration remain **Not tested**; this review does not claim that all 47 behaviors were exercised.
- **API endpoint checks:** The endpoint action checks the registered route and reports HTTP status and security-header observations. It sends only GET, HEAD, or OPTIONS requests; configured state-changing methods and endpoints requiring authentication are checked with unauthenticated OPTIONS instead.
- **Public target information:** The separate Info action on active website and API rows displays TLS certificate details, public DNS address answers, selected response headers, cookie-attribute summaries, page language/metadata, low-confidence framework/runtime hints, and visible license/legal links. It follows at most five redirects within the registered domain (including `www`/apex transitions), refuses external-domain redirects, HTTPS downgrades, and unregistered ports, and revalidates that each destination resolves only to public IP addresses. Subdomain counts distinguish registered tenant inventory from passive Certificate Transparency suggestions; the latter use the existing `crt.sh` source, may be incomplete, and do not contact discovered hosts. The displayed indicator percentage is only the proportion of a small set of applicable headers/TLS indicators observed; it is not a security rating. Requests send no target credentials and never fetch detected legal links. Header gaps are passive hardening observations, not proof of exploitability or safety; detected links do not establish license terms.
- **Subdomain detail:** In the website Info panel, click a registered or CT-listed subdomain to view its passive details. The backend only allows hostnames already registered in the current tenant or present in cached CT results for the same domain; it sends one unauthenticated homepage GET for the selected hostname, checks public DNS/TLS/HTTP metadata, and does not run vulnerability or exploit tests. Labels such as “CT-listed · unverified” mean a certificate record exists, not that the host is active, vulnerable, or easy to attack.
- **Vulnerability rule coverage:** The 47-rule catalog labels each rule's expected detection method as Automated, Partial, or Manual (including combinations). Each assessment reports only outcomes supported by its evidence; missing evidence is shown as **Not tested**, not as a pass. Assessment status and result metadata are generated by scan/import workflows, not client requests.
- **AI Security:** Chat and finding analysis use the configured local Ollama model. Run `backend/.venv/Scripts/python.exe manage.py seed_ai_catalog` after configuring the model to populate the local model and prompt catalog. AI recommendations are drafts: approval records human review and does not execute changes.
