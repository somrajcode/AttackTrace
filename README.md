<!-- =========================================================================
     DEPLOYMENT & PROFILE PLACEHOLDERS (Quick-Edit Once Deployed)
     Update LIVE_DEMO_URL, SCREENSHOT_URL, and LINKEDIN/EMAIL below anytime.
     ========================================================================= -->

<p align="center">
  <img src="frontend/public/favicon.svg" width="88" height="88" alt="AttackTrace Logo" />
</p>

<h1 align="center">AttackTrace</h1>

<p align="center">
  <strong>Seeing the Story Behind the Alerts: An End-to-End SOC Investigation, Live Host Telemetry, AlienVault OTX Threat Intelligence &amp; Jira Cloud Response Platform</strong>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Backend-FastAPI%20%7C%20Python%203.12-009688?style=for-the-badge" alt="FastAPI" />
  <img src="https://img.shields.io/badge/Frontend-React%2019%20%7C%20Tailwind%20CSS-38BDF8?style=for-the-badge" alt="React 19" />
  <img src="https://img.shields.io/badge/Threat%20Intel-AlienVault%20OTX%20v1-6F42C1?style=for-the-badge" alt="AlienVault OTX" />
  <img src="https://img.shields.io/badge/Ticketing-Jira%20Cloud%20REST%20v3-0052CC?style=for-the-badge" alt="Jira Cloud" />
  <img src="https://img.shields.io/badge/MITRE%20ATT%26CK-12%20Enterprise%20Tactics-8A2BE2?style=for-the-badge" alt="MITRE ATT&CK" />
  <img src="https://img.shields.io/badge/Automated%20Tests-58%2F58%20Passing-10B981?style=for-the-badge" alt="58/58 Passing" />
</p>

> [!NOTE]
> <!-- EDIT AFTER DEPLOYMENT: Replace the line below with your live hosted URL once deployed -->
> **Live Deployment Status:** `Pending Cloud Deployment` — **[Live App Demo URL Coming Soon]** *(Runs locally via Docker Compose or Uvicorn + Vite today; ready for one-line URL updates below after hosting.)*

---

## Why AttackTrace Exists

Most security tools are noisy mirrors: they flash isolated red warnings without ever answering the human question every tired SOC analyst asks at 2:00 AM — *"What actually happened here, how confident should I be, and what do I do next?"*

**AttackTrace** was engineered to turn raw, fragmented noise into a coherent investigation narrative. Instead of dropping disconnected rows into another flat table, it listens to real host activity and ingested logs, enriches public indicators through **AlienVault OTX** and corroborating threat feeds, links related detections across shared users, hosts, and IPs, explains **what evidence is present and what telemetry is missing**, tracks real remediation tickets inside **Atlassian Jira Cloud**, and produces clean, executive-ready **PDF and Markdown incident reports**.

---

## End-to-End Investigation Workflow

Every event inside AttackTrace travels through a transparent, auditable pipeline from raw observation to human decision:

```mermaid
flowchart LR
    A["Telemetry Sources\n(Live Windows Logs & TCP Sockets\n+ JSON/CSV Ingestion & Replay)"] --> B["Normalization & Storage\n(UTC Timestamps,\nImmutable Raw JSON,\nEntity Extraction)"]
    B --> C["Threat Intel Enrichment\n(AlienVault OTX API v1,\nAbuseIPDB, URLhaus, CISA KEV\n• Private IPs Excluded)"]
    C --> D["Deterministic Rules\n(8 Sliding-Window Rules\nMapped to MITRE ATT&CK)"]
    D --> E["Entity-Pivot Correlation\n(User / Host / IP Clustering,\nRisk Score 1–100,\nTelemetry Gap Notices)"]
    E --> F["Analyst Workbench\n(Decision Assistant,\nOTX Relevance Review,\nLive Streaming Views)"]
    F --> G["Jira Cloud & Response\n(Two-Way Kanban & SLA,\nContainment & Rollback,\nPDF & Markdown Reports)"]
```

### How an Incident Unfolds in Practice

1. **Collect & Normalize Without Destroying Evidence:** AttackTrace captures live telemetry directly from a Windows workstation (`Get-WinEvent` across `System`, `Application`, and `Microsoft-Windows-PowerShell/Operational`, paired with active `Get-NetTCPConnection` process-to-socket mappings) alongside uploaded JSON/CSV logs. Live host traffic (`LIVE WINDOWS HOST`) stays visibly separated from replay exercises (`LAB SIMULATED`), and raw payloads remain immutable.
2. **Enrich Public Indicators Responsibly:** Public IPs, domains, URLs, file hashes, and CVEs are checked against **AlienVault OTX API v1** (subscribed threat pulses + indicator intelligence), **AbuseIPDB**, **URLhaus**, and **CISA KEV**. RFC1918, loopback, link-local, and reserved addresses are filtered out before any external request leaves the server. Passive feed hits add context without fabricating standalone compromises.
3. **Detect Deterministically & Correlate by Pivot:** Eight rule engines evaluate brute-force bursts, external interactive logons, hidden PowerShell cradles, Office child-process anomalies, LSASS credential access, privilege escalation, suspicious outbound ports, and data staging—clustering related alerts into scored incidents and surfacing chronological **telemetry blindspots** (for instance, unmonitored temporal gaps).
4. **Decide, Escalate & Document:** Analysts review plain-English assessments, mark OTX indicator matches as **Relevant** or **Not Relevant**, execute reversible containment simulations inside `ResponseEngine`, sync two-way cases with **Atlassian Jira Cloud**, and export clean **PDF (`ReportLab`)** or **Markdown** reports.

---

## Engineering Highlights for Recruiters & Hiring Managers

| Pillar | What Was Engineered | Why It Matters in Production |
| :--- | :--- | :--- |
| **Real-World Integrations** | Live **AlienVault OTX API v1** (`X-OTX-API-KEY`, paginated/incremental pulse sync, detail lookups) + Live **Jira Cloud REST API v3** (HTTP Basic Auth, dynamic workflow transition discovery, SLA tracking, two-way sync). | Demonstrates clean HTTP client design (`httpx`), retry/rate-limit handling (`429`/`5xx`), and zero hardcoding of external workflow IDs. |
| **Security-First Backend** | Server-side `.env` isolation (API keys never touch the browser), HTTPS SSRF validation on outbound URLs, Bcrypt + JWT auth, Role-Based Access Control (`Admin` & `SOC Analyst`), private IP leakage prevention. | Proves security hygiene by design—preventing credential exposure, SSRF pivots, and internal topology leaks. |
| **Signal Integrity** | Strict separation between `LIVE WINDOWS HOST` telemetry and `LAB SIMULATED` scenarios; Threat Intel matches never fabricate alerts alone; raw payloads stay unmodified. | Mirrors senior MDR/SOC engineering judgment: high-fidelity evidence over vanity alert volume. |
| **Full-Stack Craft** | **FastAPI + SQLAlchemy** backend paired with a responsive **React 19 + Tailwind CSS + Recharts** workbench featuring live auto-polling streams, Local + UTC top-bar clock, and light/dark themes. | Delivers both backend reliability and intuitive analyst ergonomics across 14 dedicated views. |
| **Verified Reliability** | **58 / 58 automated Pytest tests** using `httpx.MockTransport` alongside live API verification and production Vite builds. | Confirms deterministic behavior across auth, detection, correlation, reporting, OTX, live collection, and Jira sync. |

---

## Technology Stack

| Layer | Technologies |
| :--- | :--- |
| **Backend API & Engines** | Python 3.12, FastAPI, Uvicorn, SQLAlchemy ORM, Pydantic Settings, HTTPX |
| **Security & Auth** | Passlib (`bcrypt`), PyJWT (`python-jose`), Strict RBAC (`admin`, `analyst_l1`), SSRF URL Guards |
| **Reporting & Persistence** | ReportLab PDF Engine, Markdown Exporter, SQLite (PostgreSQL-compatible schema) |
| **Frontend Workbench** | React 19, Vite 8, Tailwind CSS, React Router 7, Recharts 3, Axios, Lucide Icons |
| **Testing & Containers** | Pytest (`58 / 58` passing), Docker, Docker Compose, Nginx Alpine |

---

## Workbench Views at a Glance

- **SOC Overview Dashboard (`/`):** Real-time event/alert/incident KPIs, 24h/72h temporal trendlines, OTX & live host health status, and one-click detection runs.
- **Live Telemetry Stream (`/events`):** Auto-refreshing (`10s`) event inspector with manual **Collect Live Telemetry** controls, JSON/CSV upload modal, and `EventDetailDrawer` with OTX pulse context & relevance controls.
- **Alerts & Detection Rules (`/alerts`):** Deterministic rule evaluation, threshold tuning modal, and evidence inspection.
- **Security Incidents & Attack Story (`/incidents`, `/incidents/:id`, `/timeline`):** Auto-polling (`10s`) incident queue, Analyst Decision Assistant (`What happened?` vs. `Missing evidence`), attack timeline reconstruction, and one-click Jira escalation.
- **Threat Intelligence Workbench (`/threat-intel`):** Indicator lookup (`IPv4`, `IPv6`, `Domain`, `URL`, `Hash`, `CVE`), subscribed **OTX Threat Pulses** inspector (TLP, tags, external references), **Event Matches** relevance review, and **CISA KEV** search.
- **Jira Cloud SOC Board (`/jira`):** Interactive 5-column Kanban board, SLA compliance & breach tracker, Created vs. Resolved chart, assignee workload, comments, and live status transitions.
- **MITRE ATT&CK & KQL (`/mitre`, `/kql`):** 12-tactic Enterprise matrix paired with production-ready Microsoft Sentinel KQL hunting queries.
- **Response Center, Replay Lab & Reports (`/response`, `/replay`, `/reports`, `/settings`):** Simulated containment with full rollback auditing, 5 multi-stage attack playbooks, downloadable PDF/Markdown reports, and integration health controls.

---

## Quickstart (Local Development)

### 1. Prerequisites
- Python **3.12+**
- Node.js **20+** and `npm`

### 2. Backend Setup & Environment (`backend/.env`)
Create `backend/.env` with your environment settings *(credentials stay strictly on the server and are ignored by Git)*:

```env
PROJECT_NAME="AttackTrace"
PROJECT_VERSION="1.0.0"
ENVIRONMENT="development"
DEBUG=True

SECRET_KEY="<replace-with-random-secret-key>"
ALGORITHM="HS256"
ACCESS_TOKEN_EXPIRE_MINUTES=480
DATABASE_URL="sqlite:///./attacktrace.db"
CORS_ORIGINS="http://localhost:5173,http://127.0.0.1:5173"

# Live Windows Host Telemetry Collector
LIVE_TELEMETRY_ENABLED=true
LIVE_TELEMETRY_INTERVAL_SECONDS=30

# AlienVault OTX API v1
OTX_ENABLED=true
OTX_API_KEY=<your-alienvault-otx-api-key>
OTX_BASE_URL=https://otx.alienvault.com

# Atlassian Jira Cloud REST API v3
JIRA_BASE_URL=https://<your-workspace>.atlassian.net
JIRA_USER_EMAIL=<your-atlassian-email>
JIRA_API_TOKEN=<your-atlassian-api-token>
JIRA_PROJECT_KEY=<your-project-key>
JIRA_ENABLE_BACKGROUND_SYNC=false
JIRA_SYNC_INTERVAL_SECONDS=300
```

Start the FastAPI backend:
```powershell
cd backend
python -m venv venv
.\venv\Scripts\activate
pip install -r requirements.txt
uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
```

### 3. Frontend Setup
```powershell
cd frontend
npm install
npm run dev -- --host 127.0.0.1 --port 5173
```

Open **`http://127.0.0.1:5173`** (Swagger API Docs: **`http://127.0.0.1:8000/docs`**).

### 4. Default Workbench Logins
| Role | Display Name | Username | Password |
| :--- | :--- | :--- | :--- |
| **Administrator** | `Admin` | `admin` | `AdminTrace2026!` |
| **SOC Analyst** | `SOC Analyst` | `analyst` | `AttackTrace2026!` |

---

## Docker & Automated Verification

Run the full containerized stack:
```bash
docker compose up --build -d
```

Run all **58 backend tests** and verify the frontend build:
```powershell
cd backend
.\venv\Scripts\pytest -v

cd ..\frontend
npm run build
```

---

## Deployment & Portfolio Checklist *(Editable Post-Hosting)*

<!-- EDIT AFTER DEPLOYMENT: Update these placeholders once AttackTrace is deployed -->
- **Live Application URL:** `TBD (Pending Deployment)`
- **API Documentation URL:** `TBD (Pending Deployment)`
- **Architecture & Technical Docs:** [`API-GUIDE.md`](API-GUIDE.md) • [`ARCHITECTURE.md`](ARCHITECTURE.md) • [`DETECTION-RULES.md`](DETECTION-RULES.md) • [`MITRE-MAPPINGS.md`](MITRE-MAPPINGS.md) • [`LAB-SCENARIOS.md`](LAB-SCENARIOS.md) • [`SECURITY.md`](SECURITY.md)
- **Maintainer:** [somrajcode](https://github.com/somrajcode)
