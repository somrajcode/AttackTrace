# AttackTrace — Technical System Architecture

## 1. Architectural Philosophy

AttackTrace is designed as a **modular monolithic application**. It avoids microservice over-engineering, message-broker dependencies, or distributed tracing overhead. Instead, it leverages clean boundaries between API routes, business logic, normalization services, detection engines, and persistence layers.

```
┌────────────────────────────────────────────────────────────────────────┐
│                          FastAPI Web Layer                             │
│  /api/auth   /api/events   /api/alerts   /api/rules   /api/incidents   │
│  /api/dashboard   /api/mitre   /api/kql   /api/response   /api/reports │
└────────────────────────────────────┬───────────────────────────────────┘
                                     │
┌────────────────────────────────────▼───────────────────────────────────┐
│                          Domain Services Layer                         │
│  • Ingestion & Normalizer        • Decision Assistant Engine           │
│  • Rule-Based Detection Engine   • Sentinel KQL Catalog                │
│  • Graph-Pivot Correlation       • Simulated Response Engine           │
│  • Attack Story Builder          • ReportLab PDF Generator             │
└────────────────────────────────────┬───────────────────────────────────┘
                                     │
┌────────────────────────────────────▼───────────────────────────────────┐
│                         Persistence Layer                              │
│  • SQLAlchemy ORM (SessionLocal) • SQLite Default (PostgreSQL Ready)   │
│  • Relational Schema: Users, Events, Rules, Alerts, Incidents, Actions │
└────────────────────────────────────────────────────────────────────────┘
```

---

## 2. Telemetry Ingestion & Normalization Pipeline

Security events originate from disparate formats (Windows Event Logs, Sysmon XML/JSON, Linux auth logs, NetFlow CSVs). The ingestion pipeline processes them through a deterministic normalizer:

1. **Validation:** Checks required metadata fields (`source_type`, `event_id_code`, `timestamp`). Rejects malformed records with descriptive validation errors.
2. **Timestamp Normalization:** Converts non-UTC and localized timestamps to Python `datetime.timezone.utc` internally to ensure sliding-window calculations across distributed endpoints align accurately.
3. **Entity Pivot Extraction:** Normalizes divergent field names into standard indexed columns:
   - `TargetUserName` / `user` / `AccountName` $\to$ `username`
   - `Computer` / `DeviceName` / `host` $\to$ `hostname`
   - `IpAddress` / `src_ip` / `RemoteIP` $\to$ `source_ip`
   - `dest_ip` / `DestinationIP` $\to$ `destination_ip`
   - `dest_port` / `DestinationPort` $\to$ `destination_port`
   - `ProcessCommandLine` / `command` $\to$ `process_command_line`
4. **Preserved Raw Telemetry:** The untouched raw log is preserved in the `raw_payload` JSON column, ensuring full evidentiary integrity for deep forensic inspection.

---

## 3. Deterministic Detection Engine

The detection engine evaluates rules deterministically against stored events without reliance on opaque LLM predictions.

- **Windowed Aggregation:** Sliding windows evaluate temporal clusters (e.g. 5 failed logons within 15 minutes followed by Event 4624 from the same IP).
- **Deduplication:** Prevents alert flooding by enforcing a unique composite key:
  $$\text{Key} = \text{Hash}(rule\_code + primary\_user + primary\_host + primary\_ip)$$
  Repeated runs skip existing alert records.
- **Configurable Thresholds:** Detection rules are stored in the database (`detection_rules` table), enabling analysts to tune thresholds (e.g. failure count, window seconds) live via the UI.

---

## 4. Correlation & Attack Story Reconstruction

Individual alerts are clustered into high-context **Incidents** using graph-based entity pivots:

1. **Clustering Pivots:** Alerts sharing a primary entity pivot (`user:<name>`, `host:<name>`, or `ip:<address>`) within a 2-hour window are clustered into a unified incident.
2. **Dynamic Risk Scoring:**
   $$\text{Risk Score} = \text{Max Severity Weight} + \text{Volume Boost} + \text{Multi-Stage Tactic Boost}$$
   - Base weight: Critical = 45, High = 30, Medium = 15, Low = 5.
   - Volume boost: $+5$ per alert (up to $+25$).
   - Progression boost: $+20$ if $\ge 3$ distinct MITRE tactics are present.
   - Range: $10 - 100$.
3. **Attack Story Sequencing:** Links correlated alerts and raw events chronologically.
4. **Explicit Telemetry Gap Detection:** If the time delta between two consecutive attack stages exceeds 3.5 minutes, the story builder inserts a `GAP-NOTICE` node alerting the analyst to unmonitored staging or lateral movement.

---

## 5. Database Schema & Entity Relationships

```
  ┌──────────────┐          ┌────────────────────┐
  │    Users     │          │   SecurityEvents   │
  │  (Analysts)  │          │ (Raw & Normalized) │
  └──────┬───────┘          └─────────┬──────────┘
         │ 1:N                        │ 1:N
         ▼                            ▼
  ┌──────────────┐          ┌────────────────────┐
  │ ResponseActs │          │   IncidentEvents   │
  │ (Remediation)│          │   (Association)    │
  └──────────────┘          └─────────┬──────────┘
                                      │ N:1
  ┌──────────────┐                    ▼
  │DetectionRules│          ┌────────────────────┐
  └──────┬───────┘          │     Incidents      │
         │ 1:N              │  (Attack Clusters) │
         ▼                  └─────────┬──────────┘
  ┌──────────────┐                    │ 1:N
  │    Alerts    ├────────────────────┤
  │ (Violations) │                    ▼
  └──────────────┘          ┌────────────────────┐
                            │ InvestigationNotes │
                            └────────────────────┘
```
