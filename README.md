<p align="center">
  <img src="frontend/public/favicon.svg" width="88" height="88" alt="AttackTrace Logo" />
</p>

<h1 align="center">AttackTrace</h1>

<p align="center">
  <strong>From Raw Telemetry to Decisive Response: End-to-End SOC Investigation, Live Host Monitoring, AlienVault OTX Threat Intelligence &amp; Jira Cloud Automation</strong>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Backend-FastAPI%20%7C%20Python%203.12-009688?style=for-the-badge" alt="FastAPI" />
  <img src="https://img.shields.io/badge/Frontend-React%2019%20%7C%20Tailwind%20CSS-38BDF8?style=for-the-badge" alt="React 19" />
  <img src="https://img.shields.io/badge/Threat%20Intel-AlienVault%20OTX%20v1-6F42C1?style=for-the-badge" alt="AlienVault OTX" />
  <img src="https://img.shields.io/badge/Ticketing-Jira%20Cloud%20REST%20v3-0052CC?style=for-the-badge" alt="Jira Cloud" />
  <img src="https://img.shields.io/badge/MITRE%20ATT%26CK-12%20Enterprise%20Tactics-8A2BE2?style=for-the-badge" alt="MITRE ATT&CK" />
  <img src="https://img.shields.io/badge/Tests-58%2F58%20Passing-10B981?style=for-the-badge" alt="58/58 Passing" />
</p>

<p align="center">
  <strong>Live Demo:</strong> Pending Deployment &bull;
  <strong>API Docs:</strong> <code>http://127.0.0.1:8000/docs</code> &bull;
  <strong>Web Workbench:</strong> <code>http://127.0.0.1:5173</code>
</p>

---

## Why I Built AttackTrace

Security operations teams rarely suffer from a lack of logs—they suffer from fragmented context. An authentication anomaly sits in one window, an indicator lookup lives in a separate browser tab, and incident notes end up buried across disconnected chat threads and ticket queues.

**AttackTrace** brings the entire investigation lifecycle into a single workspace. It ingests live Windows host activity alongside uploaded logs, enriches public indicators through **AlienVault OTX**, connects related alerts by user, host, and IP pivots, surfaces **where telemetry is complete and where blindspots exist**, synchronizes real remediation tickets in **Atlassian Jira Cloud**, and produces executive-ready **PDF and Markdown reports** in one click.

---

## Investigation Workflow

```mermaid
flowchart LR
    A["Telemetry Collection\nLive Windows Logs & TCP Sockets\n+ JSON / CSV & Replay Ingestion"] --> B["Normalization Engine\nUTC Timestamps & Entity Mapping\nImmutable Raw JSON Preserved"]
    B --> C["Threat Intelligence\nAlienVault OTX API v1 Pulses & IOCs\nAbuseIPDB • URLhaus • CISA KEV"]
    C --> D["Detection Engine\n8 Deterministic Rules\nMITRE ATT&CK Mapped"]
    D --> E["Pivot Correlation\nUser / Host / IP Clustering\nRisk Scoring & Gap Analysis"]
    E --> F["SOC Investigation UI\nDecision Assistant • OTX Relevance\nAuto-Refreshing Workbench"]
    F --> G["Jira Cloud & Response\nTwo-Way Kanban & SLA Sync\nContainment • PDF / MD Reports"]
```

### Inside the Pipeline

1. **Non-Destructive Telemetry Collection:** AttackTrace gathers real-time events directly from Windows (`Get-WinEvent` across `System`, `Application`, and `Microsoft-Windows-PowerShell/Operational`, joined with active `Get-NetTCPConnection` process mappings) alongside JSON/CSV log uploads. Live workstation activity (`LIVE WINDOWS HOST`) stays clearly separated from replay exercises (`LAB SIMULATED`), while raw log payloads remain untouched.
2. **Privacy-Aware Threat Enrichment:** Public IPv4/IPv6 addresses, domains, URLs, file hashes, and CVEs are enriched against **AlienVault OTX API v1** (subscribed pulses and indicator endpoints), **AbuseIPDB**, **URLhaus**, and **CISA KEV**. Private, loopback, link-local, and reserved addresses are stripped before any external API request is sent, and passive feed hits never fabricate alerts on their own.
3. **Deterministic Detection & Attack Story Reconstruction:** Eight sliding-window rules detect brute-force bursts, external interactive logons, hidden PowerShell cradles, Office child-process anomalies, LSASS memory access, sensitive group additions, non-standard egress ports, and data staging—clustering alerts into risk-scored incidents and flagging chronological visibility gaps.
4. **Human Decisions, Real Tickets & Clean Reporting:** Analysts review plain-English assessments, classify matched OTX indicators as **Relevant** or **Not Relevant**, run reversible containment actions through `ResponseEngine`, manage live two-way **Atlassian Jira Cloud** tickets, and download formatted **PDF** or **Markdown** case reports.

---

## Engineering Highlights

| Focus Area | Implementation | Operational Value |
| :--- | :--- | :--- |
| **External API Craft** | Live **AlienVault OTX API v1** (`X-OTX-API-KEY`, paginated & incremental `modified_since` pulse sync) + Live **Jira Cloud REST API v3** (HTTP Basic Auth, dynamic workflow transition discovery, SLA tracking). | Eliminates brittle hardcoded workflow IDs while handling `429` rate limits, timeouts, and transient `5xx` outages gracefully. |
| **Security Architecture** | Backend-only `.env` secret isolation, outbound HTTPS SSRF validation, Bcrypt + JWT auth, Role-Based Access Control (`Admin` & `SOC Analyst`), private IP exclusion before external lookups. | Prevents browser secret exposure, internal network reconnaissance, and SSRF risks by design. |
| **Signal Fidelity** | Strict boundary between `LIVE WINDOWS HOST` telemetry and `LAB SIMULATED` scenarios; Threat Intel provides context without inflating severity or generating noise. | Reflects practical MDR/SOC triage standards: high-confidence evidence over alert volume. |
| **Full-Stack Experience** | **FastAPI + SQLAlchemy** API paired with a **React 19 + Tailwind CSS + Recharts** workbench featuring live auto-polling, Local + UTC header clock, and light/dark themes. | Delivers responsive triage across 14 purpose-built views with zero manual refresh friction. |
| **Test Coverage** | **58 / 58 automated Pytest tests** (`httpx.MockTransport` + full E2E pipeline tests) alongside live OTX/Jira verification and production Vite builds. | Guarantees consistent behavior across auth, normalization, enrichment, detection, correlation, reporting, and Jira sync. |

---

## Technology Stack

| Layer | Technologies |
| :--- | :--- |
| **Backend** | Python 3.12, FastAPI, Uvicorn, SQLAlchemy, Pydantic Settings, HTTPX |
| **Security** | Passlib (`bcrypt`), PyJWT (`python-jose`), Role-Based Access Control, SSRF URL Guards |
| **Reporting & Data** | ReportLab PDF Engine, Markdown Generator, SQLite (PostgreSQL-compatible) |
| **Frontend** | React 19, Vite 8, Tailwind CSS, React Router 7, Recharts 3, Axios, Lucide Icons |
| **Quality & Containers** | Pytest (`58 / 58` passing), Docker, Docker Compose, Nginx Alpine |

---

## Platform Modules

- **SOC Overview (`/`):** Live event, alert, and incident KPIs, 24h/72h temporal charts, AlienVault OTX & host health cards, and one-click rule evaluation.
- **Telemetry Stream (`/events`):** Auto-refreshing (`10s`) log stream, live Windows host collection trigger, JSON/CSV uploader, and indicator-enriched event drawer.
- **Alerts & Rules (`/alerts`):** Deterministic rule triggers, threshold tuning modal, and evidence payload breakdown.
- **Incidents & Timeline (`/incidents`, `/incidents/:id`, `/timeline`):** Auto-refreshing (`10s`) incident queue, Analyst Decision Assistant, attack stage reconstruction, telemetry gap callouts, and one-click Jira escalation.
- **Threat Intelligence (`/threat-intel`):** Indicator lookup (`IPv4`, `IPv6`, `Domain`, `URL`, `Hash`, `CVE`), subscribed **OTX Threat Pulses** inspector (TLP badges, tags, references), **Event Matches** relevance triage, and **CISA KEV** catalog search.
- **Jira Cloud Board (`/jira`):** Five-column interactive Kanban board, SLA compliance & breach tracker, Created vs. Resolved analytics, assignee workload, live transitions, and comments.
- **MITRE ATT&CK & KQL (`/mitre`, `/kql`):** 12-tactic Enterprise matrix paired with production-ready Microsoft Sentinel KQL queries.
- **Response, Replay & Reports (`/response`, `/replay`, `/reports`, `/settings`):** Reversible containment playbooks, 5 multi-stage attack simulations, downloadable PDF/Markdown reports, and integration health settings.

---

## Local Quickstart

### Prerequisites
- Python **3.12+**
- Node.js **20+** and `npm`

### 1. Configure Backend Environment (`backend/.env`)
Create `backend/.env` locally *(excluded from version control)*:

```env
PROJECT_NAME="AttackTrace"
PROJECT_VERSION="1.0.0"
ENVIRONMENT="development"
DEBUG=True

SECRET_KEY="<random-secret-key>"
ALGORITHM="HS256"
ACCESS_TOKEN_EXPIRE_MINUTES=480
DATABASE_URL="sqlite:///./attacktrace.db"
CORS_ORIGINS="http://localhost:5173,http://127.0.0.1:5173"

# Live Windows Host Telemetry
LIVE_TELEMETRY_ENABLED=true
LIVE_TELEMETRY_INTERVAL_SECONDS=30

# AlienVault OTX API v1
OTX_ENABLED=true
OTX_API_KEY=<your-otx-api-key>
OTX_BASE_URL=https://otx.alienvault.com

# Atlassian Jira Cloud REST API v3
JIRA_BASE_URL=https://<your-workspace>.atlassian.net
JIRA_USER_EMAIL=<your-atlassian-email>
JIRA_API_TOKEN=<your-atlassian-api-token>
JIRA_PROJECT_KEY=<your-project-key>
JIRA_ENABLE_BACKGROUND_SYNC=false
JIRA_SYNC_INTERVAL_SECONDS=300
```

### 2. Run Backend & Frontend

```powershell
# Terminal 1 — Backend
cd backend
python -m venv venv
.\venv\Scripts\activate
pip install -r requirements.txt
uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
```

```powershell
# Terminal 2 — Frontend
cd frontend
npm install
npm run dev -- --host 127.0.0.1 --port 5173
```

Open **`http://127.0.0.1:5173`** (`http://127.0.0.1:8000/docs` for Swagger API docs).

### 3. Default Credentials

| Role | Display Name | Username | Password |
| :--- | :--- | :--- | :--- |
| **Administrator** | `Admin` | `admin` | `AdminTrace2026!` |
| **SOC Analyst** | `SOC Analyst` | `analyst` | `AttackTrace2026!` |

---

## Container Deployment & Verification

```bash
docker compose up --build -d
```

Run the backend test suite and production frontend build:

```powershell
cd backend
.\venv\Scripts\pytest -v

cd ..\frontend
npm run build
```

---

## Deployment & Documentation Links

- **Live Web App:** `Pending Deployment`
- **Live API Docs:** `Pending Deployment`
- **Technical Guides:** [`API-GUIDE.md`](API-GUIDE.md) &bull; [`ARCHITECTURE.md`](ARCHITECTURE.md) &bull; [`DETECTION-RULES.md`](DETECTION-RULES.md) &bull; [`MITRE-MAPPINGS.md`](MITRE-MAPPINGS.md) &bull; [`LAB-SCENARIOS.md`](LAB-SCENARIOS.md) &bull; [`SECURITY.md`](SECURITY.md)
- **Author:** [somrajcode](https://github.com/somrajcode)
