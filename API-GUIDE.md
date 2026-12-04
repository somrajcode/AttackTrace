# AttackTrace — REST API Reference Guide

All AttackTrace API endpoints are prefixed with `/api`. Interactive OpenAPI / Swagger documentation is available at:
`http://localhost:8000/docs`

---

## 1. Authentication (`/api/auth`)

### `POST /api/auth/login`
Authenticates an analyst using OAuth2 password flow and returns a JWT access token.
```bash
curl -X POST http://localhost:8000/api/auth/login \
  -d "username=analyst&password=AttackTrace2026!"
```
**Response:**
```json
{
  "access_token": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...",
  "token_type": "bearer",
  "user": {
    "id": 1,
    "username": "analyst",
    "email": "analyst@attacktrace.internal",
    "role": "analyst_l1",
    "full_name": "SOC Analyst"
  }
}
```

### `GET /api/auth/me`
Retrieves currently authenticated user profile and roles. Requires `Authorization: Bearer <TOKEN>`.

---

## 2. Security Events (`/api/events`)

### `GET /api/events`
Returns paginated, searchable, normalized security events.
- Query parameters: `limit`, `offset`, `search`, `source_type`, `category`, `username`, `hostname`, `ip`.

### `POST /api/events/seed-sample-data`
Seeds pre-packaged baseline security events for immediate lab investigation.

### `DELETE /api/events/clear`
Clears stored security events (lab reset convenience).

---

## 3. Detection Engine & Alerts (`/api/alerts`, `/api/rules`)

### `POST /api/alerts/run-detections`
Evaluates all active detection rules across stored events and generates deduplicated alerts.
**Response:**
```json
{
  "rules_evaluated": 8,
  "events_scanned": 124,
  "alerts_generated": 5
}
```

### `GET /api/rules`
Returns all 8 detection rules with thresholds and configuration parameters.

### `PATCH /api/rules/{rule_code}`
Tunes rule thresholds (e.g. failure count, window seconds) or enables/disables the rule.

---

## 4. Correlation & Incidents (`/api/incidents`)

### `POST /api/incidents/correlate`
Runs graph-based correlation on alerts sharing primary entity pivots (`user`, `host`, `ip`).
**Response:**
```json
{
  "incidents_created": 1,
  "alerts_correlated": 5,
  "events_linked": 12
}
```

### `GET /api/incidents/{id}/assessment`
Returns deterministic Analyst Decision Assistant output:
- `what_happened` (Narrative)
- `why_generated` (Rules triggered)
- `supporting_evidence` (Verified telemetry)
- `missing_evidence` (Telemetry gap notices)
- `recommended_steps` (Actionable response checklist)
- `disposition_recommendation` (`ESCALATE_TO_TIER_2`, `IMMEDIATE_CONTAINMENT`, etc.)

---

## 5. Incident Response Center (`/api/response`)

### `POST /api/response/actions`
Executes simulated containment commands (`ISOLATE_HOST`, `DISABLE_ACCOUNT`, `REVOKE_SESSIONS`, `BLOCK_IP`, `COLLECT_FORENSICS`).
```bash
curl -X POST http://localhost:8000/api/response/actions \
  -H "Authorization: Bearer <TOKEN>" \
  -H "Content-Type: application/json" \
  -d '{"action_type": "ISOLATE_HOST", "target_identifier": "WKSTN-FIN-04", "incident_id": 1}'
```

### `POST /api/response/actions/{id}/rollback`
Reverses a containment action (e.g. un-isolates host, re-enables account) and logs justification.

---

## 6. Reports & PDF Generation (`/api/reports`)

### `GET /api/reports/incidents/{id}/pdf`
Generates and downloads publication-grade ReportLab PDF incident documentation.
`Content-Type: application/pdf; filename="AttackTrace-Report-{CODE}.pdf"`

### `GET /api/reports/incidents/{id}/markdown`
Returns clean GitHub-flavored Markdown incident report suitable for Confluence/Jira export.

---

## 7. SOC Replay Lab (`/api/simulation`)

### `GET /api/simulation/scenarios`
Returns metadata and learning objectives for all 5 guided attack replay scenarios.

### `POST /api/simulation/scenarios/{scenario_id}/play-all`
Simulates full scenario in 1-click (injects events, evaluates rules, correlates incidents).

### `POST /api/simulation/scenarios/{scenario_id}/step/{stage}`
Advances playback by injecting only the events of stage N.

### `POST /api/simulation/reset`
Resets the lab environment back to a clean zero-state.

---

## 8. Live Jira Cloud Integration (`/api/jira`)

### `GET /api/jira/config-status`
Returns non-sensitive Jira configuration readiness (`configured`, `base_url`, `project_key`, `missing_fields`, `status_mapping`). Never exposes `JIRA_API_TOKEN`.

### `POST /api/jira/test-connection` *(Admin Only)*
Verifies HTTP Basic Auth (`/rest/api/3/myself`), target project existence (`/rest/api/3/project/{key}`), and workflow statuses against the configured Atlassian Jira Cloud site.

### `PUT /api/jira/status-mapping` *(Admin Only)*
Updates configurable mappings from Jira workflow status names to AttackTrace incident statuses (`NEW`, `INVESTIGATING`, `ESCALATED`, `RESOLVED`, `CLOSED`).

### `GET /api/jira/dashboard`
Aggregates SLA compliance, 7-day Created vs. Resolved trend, priority breakdown, assignee workload, and Kanban column counts exclusively from synchronized live Jira records.

### `GET /api/jira/tickets`
Lists synchronized Jira tickets with `search`, `board_column`, `priority`, `assignee`, `limit`, and `offset` pagination.

### `POST /api/jira/escalate`
Creates an actual Jira Cloud issue from an AttackTrace `incident_id` using REST API v3 ADF formatting and prevents duplicate tickets for already-linked incidents.

### `POST /api/jira/sync`
Pulls live issues from Jira Cloud via `/rest/api/3/search/jql`, updates linked incident statuses without sync loops, and retries any `PENDING_RETRY` comments.

### `GET /api/jira/tickets/{ticket_key}/transitions` & `POST /api/jira/tickets/{ticket_key}/transition`
Retrieves available workflow transitions directly from Jira Cloud and executes a transition by `transition_id`, synchronizing the linked AttackTrace incident status.

### `POST /api/jira/tickets/{ticket_key}/comments` & `POST /api/jira/tickets/{ticket_key}/assign`
Posts live comments or assigns a project user via Atlassian Jira Cloud REST API v3.

### `POST /api/jira/webhook`
Receives inbound Jira Cloud webhooks authenticated via `X-AttackTrace-Webhook-Secret` matching `JIRA_WEBHOOK_SECRET`.

---

## 9. AlienVault OTX & Threat Intelligence Integration (`/api/threat-intel`)

### `GET /api/threat-intel/otx/status` & `PATCH /api/threat-intel/otx/config`
Returns AlienVault OTX connection state, base URL, API key presence (`api_key_present` boolean only — never returns the key), last sync timestamp, total synced pulses, and indicator counts. Admins can enable/disable OTX via `PATCH /api/threat-intel/otx/config` (`{"enabled": true|false}`).

### `GET /api/threat-intel/pulses` & `GET /api/threat-intel/pulses/{pulse_id}`
Lists locally normalized OTX threat pulses (`GET /api/v1/pulses/subscribed`) and inspects pulse descriptions, tags, TLP classification, external references, and associated indicators (`GET /api/v1/pulses/{pulse_id}`).

### `GET /api/threat-intel/matches` & `PATCH /api/threat-intel/event-matches/{link_id}`
Lists recent security event indicator matches and lets analysts mark whether each match is `RELEVANT`, `NOT_RELEVANT`, or `UNREVIEWED` without altering incident severity or detection rules.

### `GET /api/threat-intel/overview` & `GET /api/threat-intel/providers`
Returns provider statuses (`CONNECTED`, `DEGRADED`, `DISCONNECTED`, `DISABLED`, `UNCONFIGURED`), last sync timestamps, and recent indicator matches.

### `POST /api/threat-intel/providers/{provider_name}/test` *(Admin Only)*
Tests live connectivity for `otx`, `abuseipdb`, `urlhaus`, or `cisa_kev`.

### `POST /api/threat-intel/lookup`
Validates and classifies (`ipv4`, `ipv6`, `domain`, `url`, `hash`, `cve`), rejects private/loopback/reserved IPs (`400`), respects local cache TTL (`force_refresh=false`), and returns provider-attributed verdicts and raw scores.

### `POST /api/threat-intel/sync/otx-pulses`, `POST /api/threat-intel/sync/cisa-kev`, `GET /api/threat-intel/cisa-kev`
Synchronizes subscribed AlienVault OTX pulses (paginated + incremental `modified_since`), conditionally downloads the CISA KEV catalog (ETag / `catalogVersion`), and searches locally indexed KEV CVEs.

### `POST /api/threat-intel/enrich-events` & `GET /api/incidents/{id}/enrichments`
Enriches pending `SecurityEvent` indicators and exposes provider-attributed enrichments linked to an incident.
