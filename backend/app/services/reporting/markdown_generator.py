from datetime import datetime, timezone
from typing import List, Dict, Any
from sqlalchemy.orm import Session

from app.models.incident import Incident, IncidentEvent, InvestigationNote
from app.models.response import ResponseAction
from app.models.jira_ticket import JiraTicket
from app.services.investigation.decision_engine import IncidentDecisionEngine
from app.services.correlation.timeline import AttackStoryBuilder
from app.services.jira.engine import compute_sla_metrics
from app.services.threat_intel.enricher import EventEnrichmentService


class IncidentMarkdownReportGenerator:
    """
    Produces publication-grade Markdown Incident Investigation Reports.
    Ideal for Confluence, Jira, ServiceNow, or analyst portfolio documentation.
    """

    def __init__(self, db: Session):
        self.db = db

    def generate(self, incident: Incident) -> str:
        decision_engine = IncidentDecisionEngine(self.db)
        assessment = decision_engine.assess_incident(incident)

        story_builder = AttackStoryBuilder(self.db)
        timeline_nodes = story_builder.build_timeline(incident.id)

        actions = (
            self.db.query(ResponseAction)
            .filter(ResponseAction.incident_id == incident.id)
            .all()
        )
        ti_findings = EventEnrichmentService(self.db).get_incident_enrichments(incident.id)

        md = []
        md.append(f"# AttackTrace SOC Incident Investigation Report: {incident.incident_code}")
        md.append(f"**Title:** {incident.title}")
        md.append(f"**Classification:** SIMULATED THREAT INVESTIGATION | **Date Generated:** {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}")
        md.append("")
        md.append("> [!NOTE]")
        md.append("> **Simulation Lab Notice:** All telemetries, entity names, and containment logs in this report are simulated within the AttackTrace threat platform.")
        md.append("")
        md.append("---")
        md.append("")
        md.append("## 1. Incident Overview")
        md.append(f"- **Incident Code:** `{incident.incident_code}`")
        md.append(f"- **Severity Tier:** `{incident.severity}`")
        md.append(f"- **Calculated Risk Score:** `{incident.risk_score} / 100`")
        md.append(f"- **Incident Status:** `{incident.status}`")
        md.append(f"- **Target Identity:** `{incident.primary_user or 'N/A'}`")
        md.append(f"- **Affected Host:** `{incident.primary_host or 'N/A'}`")
        md.append(f"- **Attacker Source IP:** `{incident.primary_ip or 'N/A'}`")
        md.append(f"- **Detection Window:** {incident.first_seen_at.strftime('%Y-%m-%d %H:%M:%S UTC')} to {incident.last_seen_at.strftime('%Y-%m-%d %H:%M:%S UTC')}")
        jira_ticket = self.db.query(JiraTicket).filter(JiraTicket.incident_id == incident.id).first()
        if jira_ticket:
            _, sla_state = compute_sla_metrics(jira_ticket)
            md.append(f"- **Jira Ticket:** `{jira_ticket.jira_issue_key}` ({jira_ticket.status_name}) | **SLA:** `{sla_state}`")
        md.append("")
        md.append("## 2. Executive Attack Narrative (What Happened?)")
        md.append(assessment.what_happened)
        md.append("")
        md.append("## 3. MITRE ATT&CK Framework Mapping")
        md.append(f"- **Observed Tactics:** {', '.join(incident.mitre_tactics or ['N/A'])}")
        md.append(f"- **Mapped Techniques:** {', '.join(incident.mitre_techniques or ['N/A'])}")
        md.append("")
        md.append("## 4. Chronological Attack Timeline")
        md.append("| Stage | Timestamp (UTC) | Source / EID | Description & Rationale |")
        md.append("| :--- | :--- | :--- | :--- |")
        for node in timeline_nodes:
            gap_prefix = "[GAP NOTICE] " if node.is_telemetry_gap else ""
            desc = f"{gap_prefix}**{node.title}:** {node.description.replace('|', '/')}"
            md.append(f"| #{node.stage_number} {node.stage_name} | {node.timestamp.strftime('%H:%M:%S')} | {node.source_type or '-'} ({node.event_code or '-'}) | {desc} |")
        md.append("")
        md.append("## 5. External Threat Intelligence Matches (AlienVault OTX & Corroborating Feeds)")
        if ti_findings:
            md.append("| Indicator | Type | Provider | Verdict | Pulse / Reference | Analyst Relevance |")
            md.append("| :--- | :--- | :--- | :--- | :--- | :--- |")
            for f in ti_findings:
                meta = f.get("metadata") or {}
                pulse_str = f.get("reference_title") or meta.get("pulse_name") or "-"
                if f.get("reference_url"):
                    pulse_str = f"[{pulse_str}]({f['reference_url']})"
                rel = f.get("analyst_relevance") or "UNREVIEWED"
                md.append(
                    f"| `{f['indicator_value']}` | `{f['indicator_type']}` | `{f['provider_name']}` | **{f['provider_verdict']}** | {pulse_str.replace('|', '/')} | `{rel}` |"
                )
        else:
            md.append("*No external threat intelligence indicator matches recorded for correlated events.*")
        md.append("")
        md.append("## 6. Containment & Remediation Actions")
        if actions:
            md.append("| Action Type | Target | Status | Simulated Impact |")
            md.append("| :--- | :--- | :--- | :--- |")
            for a in actions:
                md.append(f"| `{a.action_type}` | `{a.target_identifier}` | **{a.status}** | {a.result_message.replace('|', '/')} |")
        else:
            md.append("*No automated containment actions logged yet for this incident.*")
        md.append("")
        md.append("## 7. Preventative Hardening Recommendations")
        md.append("1. **Credential Guard:** Enable Windows Defender Credential Guard to prevent un-sandboxed memory reads against LSASS.")
        md.append("2. **Attack Surface Reduction:** Configure Microsoft Defender ASR rule to block Office applications from creating child processes.")
        md.append("3. **Script Block Logging:** Enable GPO for PowerShell Operational Event 4104 for enterprise in-memory script capture.")
        md.append("4. **Phishing-Resistant MFA:** Require FIDO2 / Authenticator number matching for all external remote interactive logons.")
        md.append("5. **Egress Firewall Filtering:** Restrict corporate workstations from establishing direct outbound connections on non-standard ports (4444, 1337).")
        md.append("")
        md.append("---")
        md.append(f"*Generated by AttackTrace Threat Investigation Platform • Disposition: {assessment.disposition_title}*")

        return "\n".join(md)
