from datetime import datetime, timezone
from typing import Dict, Any, List
from sqlalchemy.orm import Session

from app.models.incident import Incident, IncidentEvent
from app.models.alert import Alert
from app.models.event import SecurityEvent
from app.schemas.investigation import (
    IncidentAssessmentResponse,
    EvidenceItem,
    TelemetryGapNotice,
    ActionStep
)


class IncidentDecisionEngine:
    """
    Deterministic SOC Analyst Decision Assistant.
    Analyzes correlated events, triggered alert rules, entity pivots, and time deltas
    to provide structured answers to key investigation questions.
    """

    def __init__(self, db: Session):
        self.db = db

    def assess_incident(self, incident: Incident) -> IncidentAssessmentResponse:
        # 1. Fetch all linked events
        inc_events = (
            self.db.query(IncidentEvent)
            .filter(IncidentEvent.incident_id == incident.id)
            .all()
        )
        event_ids = [ie.event_id for ie in inc_events]
        events: List[SecurityEvent] = (
            self.db.query(SecurityEvent)
            .filter(SecurityEvent.id.in_(event_ids))
            .order_by(SecurityEvent.timestamp.asc())
            .all()
            if event_ids
            else []
        )

        # 2. Fetch all linked alerts
        alerts: List[Alert] = (
            self.db.query(Alert)
            .filter(Alert.incident_id == incident.id)
            .order_by(Alert.timestamp.asc())
            .all()
        )

        # Telemetry flags
        has_brute_force = any("AUTH-001" in a.rule_code for a in alerts)
        has_external_logon = any("AUTH-002" in a.rule_code for a in alerts)
        has_powershell = any("PROC-001" in a.rule_code for a in alerts)
        has_office_shell = any("PROC-002" in a.rule_code for a in alerts)
        has_lsass = any("CRED-001" in a.rule_code for a in alerts)
        has_priv_esc = any("PRIV-001" in a.rule_code for a in alerts)
        has_c2_traffic = any("NET-001" in a.rule_code for a in alerts)
        has_exfiltration = any("EXFIL-001" in a.rule_code for a in alerts)

        # 1. What Happened? (Detailed narrative)
        what_happened_parts = []
        if has_brute_force or has_external_logon:
            what_happened_parts.append(
                f"External authentication activity detected targeting account '{incident.primary_user or 'unknown'}' "
                f"originating from source IP {incident.primary_ip or 'unknown'}."
            )
        if has_office_shell:
            what_happened_parts.append(
                f"Initial execution detected via Microsoft Office application spawning an interactive command interpreter on host {incident.primary_host}."
            )
        elif has_powershell:
            what_happened_parts.append(
                f"Suspicious PowerShell execution observed on host {incident.primary_host} utilizing download cradle and hidden parameters."
            )
        if has_lsass:
            what_happened_parts.append(
                f"Credential access activity identified: unauthorized memory read targeting Local Security Authority Subsystem Service (LSASS)."
            )
        if has_priv_esc:
            what_happened_parts.append(
                f"Privilege escalation occurred: account was appended to a high-privilege administrative directory group."
            )
        if has_c2_traffic or has_exfiltration:
            what_happened_parts.append(
                f"Outbound network communications established to suspicious remote infrastructure, showing indicators of C2 beacons or data staging."
            )

        if not what_happened_parts:
            what_happened = (
                f"Security incident {incident.incident_code} correlated {len(alerts)} alerts across "
                f"user '{incident.primary_user}' and host '{incident.primary_host}', showing multi-stage attack indicators."
            )
        else:
            what_happened = " ".join(what_happened_parts)

        # 2. Why Generated?
        why_generated = []
        triggered_rules = []
        for alert in alerts:
            why_generated.append(
                f"[{alert.rule_code}] {alert.title}: {alert.description}"
            )
            triggered_rules.append({
                "rule_code": alert.rule_code,
                "rule_name": alert.title,
                "severity": alert.severity,
                "confidence": alert.confidence,
                "count": len(alert.triggering_event_ids or []),
                "mitre_tactic": alert.mitre_tactic,
                "mitre_technique_id": alert.mitre_technique_id
            })

        # 3. Supporting Evidence
        supporting_evidence: List[EvidenceItem] = []
        for evt in events[:15]:  # Primary key evidence events
            details = {}
            if evt.process_command_line:
                details["command_line"] = evt.process_command_line
            if evt.process_name:
                details["process_name"] = evt.process_name
            if evt.parent_process_name:
                details["parent_process"] = evt.parent_process_name
            if evt.source_ip:
                details["source_ip"] = evt.source_ip
            if evt.destination_ip:
                details["destination_ip"] = evt.destination_ip
            if evt.destination_port:
                details["port"] = evt.destination_port

            supporting_evidence.append(
                EvidenceItem(
                    category=evt.event_category,
                    event_code=evt.event_id_code,
                    timestamp=evt.timestamp,
                    description=evt.event_description or f"{evt.event_category} event on {evt.hostname}",
                    details=details
                )
            )

        # 4. Missing Evidence / Telemetry Gaps
        missing_evidence: List[TelemetryGapNotice] = []

        # Check for gap between initial access and execution
        if len(events) >= 2:
            for i in range(len(events) - 1):
                delta_sec = (events[i + 1].timestamp - events[i].timestamp).total_seconds()
                if delta_sec > 240:
                    missing_evidence.append(
                        TelemetryGapNotice(
                            gap_type="TEMPORAL_TELEMETRY_GAP",
                            severity="HIGH",
                            description=f"Unmonitored interval of {int(delta_sec // 60)}m {int(delta_sec % 60)}s between event #{events[i].id} and event #{events[i + 1].id}.",
                            impact="Attacker reconnaissance, local script staging, or lateral discovery may have occurred without log coverage.",
                            recommended_logging="Enable Sysmon Event ID 1 (Process Create), ID 11 (File Create), and PowerShell Script Block Logging (EID 4104)."
                        )
                    )
                    break

        if has_powershell:
            # Check if we have script block logs
            has_script_block = any(e.event_id_code == "4104" for e in events)
            if not has_script_block:
                missing_evidence.append(
                    TelemetryGapNotice(
                        gap_type="MISSING_SCRIPT_BLOCK_LOGGING",
                        severity="MEDIUM",
                        description="PowerShell process execution was observed via Sysmon/Event 4688, but Microsoft-Windows-PowerShell/Operational Event 4104 (Script Block Logging) is missing.",
                        impact="De-obfuscated payload executed in memory cannot be fully reconstructed from CLI arguments alone.",
                        recommended_logging="Deploy GPO: Administrative Templates -> Windows Components -> Windows PowerShell -> Turn on PowerShell Script Block Logging."
                    )
                )

        if has_lsass:
            # Check if mini-dump file creation was logged
            has_file_drop = any(e.event_id_code in ["11", "2"] for e in events)
            if not has_file_drop:
                missing_evidence.append(
                    TelemetryGapNotice(
                        gap_type="MISSING_DUMP_FILE_TELEMETRY",
                        severity="HIGH",
                        description="LSASS memory access handle was identified, but corresponding memory dump artifact (.dmp / .tmp) was not captured in file-creation logs.",
                        impact="Cannot confirm whether credentials were successfully extracted to disk or held exclusively in memory.",
                        recommended_logging="Audit Sysmon Event ID 11 for file creations in %TEMP%, C:\\ProgramData, and C:\\Windows\\Tasks."
                    )
                )

        if has_c2_traffic or has_exfiltration:
            has_dns = any(e.event_id_code == "22" for e in events)
            if not has_dns:
                missing_evidence.append(
                    TelemetryGapNotice(
                        gap_type="MISSING_DNS_TELEMETRY",
                        severity="LOW",
                        description="Direct IP outbound connections logged without corresponding Sysmon Event 22 (DNS Query) resolution records.",
                        impact="Potential direct-to-IP connection or DNS requests bypassed local resolver cache.",
                        recommended_logging="Enable Sysmon Event ID 22 or ingest perimeter DNS resolver recursive query logs."
                    )
                )

        if not missing_evidence:
            missing_evidence.append(
                TelemetryGapNotice(
                    gap_type="ENDPOINT_TELEMETRY_COMPLETE",
                    severity="LOW",
                    description="Standard endpoint and identity telemetry sources are present for all observed stages.",
                    impact="Baseline coverage is sufficient for immediate response decisions.",
                    recommended_logging="Maintain existing Sysmon and Windows Advanced Audit policy."
                )
            )

        # 5. Recommended Steps (Actionable Playbook)
        recommended_steps: List[ActionStep] = []

        # Phase A: Immediate Containment
        if incident.primary_host:
            recommended_steps.append(
                ActionStep(
                    phase="IMMEDIATE_CONTAINMENT",
                    title=f"Isolate Host {incident.primary_host}",
                    description=f"Initiate network isolation on endpoint {incident.primary_host} via EDR console. Preserve security agent telemetry link.",
                    priority="P1_CRITICAL",
                    is_automated_candidate=True
                )
            )

        if incident.primary_user:
            recommended_steps.append(
                ActionStep(
                    phase="IMMEDIATE_CONTAINMENT",
                    title=f"Revoke Active Sessions & Reset Password for {incident.primary_user}",
                    description=f"Revoke all active Azure AD / Kerberos TGT tokens for user '{incident.primary_user}' and reset credentials immediately.",
                    priority="P1_CRITICAL",
                    is_automated_candidate=True
                )
            )

        if incident.primary_ip and not incident.primary_ip.startswith("10.") and not incident.primary_ip.startswith("192.168."):
            recommended_steps.append(
                ActionStep(
                    phase="IMMEDIATE_CONTAINMENT",
                    title=f"Block Ingress/Egress for Attacker IP {incident.primary_ip}",
                    description=f"Apply border gateway / firewall rule dropping all bidirectional traffic to {incident.primary_ip}.",
                    priority="P1_CRITICAL",
                    is_automated_candidate=True
                )
            )

        # Phase B: Eradication & Forensics
        recommended_steps.append(
            ActionStep(
                phase="ERADICATION_FORENSICS",
                title="Triage Endpoint Volatile Memory & Disk",
                description=f"Collect memory dump and run CyLR / KAPE triage collection on {incident.primary_host or 'affected endpoints'}.",
                priority="P2_HIGH",
                is_automated_candidate=False
            )
        )

        if has_powershell or has_office_shell:
            recommended_steps.append(
                ActionStep(
                    phase="ERADICATION_FORENSICS",
                    title="Audit Persistence Mechanisms & Scheduled Tasks",
                    description="Inspect registry run keys (HKCU/HKLM Run, RunOnce) and schtasks for persistent backdoors.",
                    priority="P2_HIGH",
                    is_automated_candidate=False
                )
            )

        # Phase C: Scoping & Threat Hunting
        if incident.primary_ip:
            recommended_steps.append(
                ActionStep(
                    phase="HUNTING_SCOPING",
                    title="Fleet-Wide Scope via Sentinel KQL",
                    description=f"Execute KQL hunt across Microsoft Sentinel for any other endpoints communicating with {incident.primary_ip} over the last 30 days.",
                    priority="P2_HIGH",
                    is_automated_candidate=False
                )
            )

        recommended_steps.append(
            ActionStep(
                phase="HUNTING_SCOPING",
                title=f"Audit Compromised User Footprint for {incident.primary_user}",
                description=f"Review file share access logs, VPN connections, and mailbox forwarding rules for {incident.primary_user}.",
                priority="P3_MEDIUM",
                is_automated_candidate=False
            )
        )

        # 6. Disposition & Escalation Recommendation
        if incident.risk_score >= 70 or has_lsass or has_exfiltration:
            disposition_recommendation = "ESCALATE_TO_TIER_2"
            disposition_title = "Escalate to Tier 2 / Incident Response Team"
            disposition_rationale = (
                f"Incident risk score ({incident.risk_score}/100) indicates multi-stage progression with high-confidence "
                f"threat behaviors ({', '.join(a.title for a in alerts)}). "
                f"High likelihood of active adversary lateral movement or credential harvesting."
            )
        elif incident.risk_score >= 40:
            disposition_recommendation = "IMMEDIATE_CONTAINMENT"
            disposition_title = "Initiate Host & Account Containment"
            disposition_rationale = (
                f"Incident risk score ({incident.risk_score}/100) reflects suspicious execution or authentication anomalies. "
                f"Contain host and verify legitimacy with user before closure."
            )
        else:
            disposition_recommendation = "CONTINUE_INVESTIGATION"
            disposition_title = "Continue Triage / Monitor Entity"
            disposition_rationale = "Low aggregate risk score; single isolated detection without lateral indicators."

        risk_score_justification = (
            f"Calculated from base alert severities + correlation pivot bonus (+20 for multi-source correlation) "
            f"+ credential/execution multipliers ({incident.risk_score}/100). Confidence: {incident.confidence_level}."
        )

        # 7. Formatted Analyst Handoff Markdown
        markdown_lines = [
            f"# SOC INCIDENT HANDOFF BRIEFING: {incident.incident_code}",
            f"**Title:** {incident.title}",
            f"**Severity:** {incident.severity} | **Risk Score:** {incident.risk_score}/100 | **Status:** {incident.status}",
            f"**Primary Identity:** `{incident.primary_user or 'N/A'}` | **Endpoint:** `{incident.primary_host or 'N/A'}` | **Attacker IP:** `{incident.primary_ip or 'N/A'}`",
            f"**Time Window:** {incident.first_seen_at.strftime('%Y-%m-%d %H:%M:%S UTC')} to {incident.last_seen_at.strftime('%Y-%m-%d %H:%M:%S UTC')}",
            "",
            "## 1. Executive Summary",
            what_happened,
            "",
            "## 2. Triggered Detections",
        ]
        for a in alerts:
            markdown_lines.append(f"- **[{a.rule_code}] {a.title}** ({a.severity}) — MITRE: {a.mitre_technique_id or 'N/A'}")

        markdown_lines.extend([
            "",
            "## 3. Recommended Containment Actions",
        ])
        for step in recommended_steps:
            if step.phase == "IMMEDIATE_CONTAINMENT":
                markdown_lines.append(f"- [ ] **[{step.priority}]** {step.title}: {step.description}")

        markdown_lines.extend([
            "",
            "## 4. Telemetry Gap Analysis",
        ])
        for gap in missing_evidence:
            markdown_lines.append(f"- **{gap.gap_type}** ({gap.severity}): {gap.description}")

        markdown_lines.extend([
            "",
            "## 5. SOC Analyst Disposition",
            f"**Recommendation:** {disposition_title}",
            f"**Rationale:** {disposition_rationale}",
            "",
            "---",
            "*Generated by AttackTrace Decision Assistant Engine (Deterministic SOC Reasoning)*"
        ])

        handoff_markdown = "\n".join(markdown_lines)

        return IncidentAssessmentResponse(
            incident_id=incident.id,
            incident_code=incident.incident_code,
            generated_at=datetime.now(timezone.utc),
            what_happened=what_happened,
            incident_overview={
                "title": incident.title,
                "severity": incident.severity,
                "status": incident.status,
                "risk_score": incident.risk_score,
                "confidence_level": incident.confidence_level,
                "primary_user": incident.primary_user,
                "primary_host": incident.primary_host,
                "primary_ip": incident.primary_ip,
                "mitre_tactics": incident.mitre_tactics or [],
                "mitre_techniques": incident.mitre_techniques or [],
                "total_alerts": len(alerts),
                "total_events": len(events)
            },
            why_generated=why_generated,
            triggered_rules=triggered_rules,
            supporting_evidence=supporting_evidence,
            missing_evidence=missing_evidence,
            recommended_steps=recommended_steps,
            disposition_recommendation=disposition_recommendation,
            disposition_title=disposition_title,
            disposition_rationale=disposition_rationale,
            risk_score_justification=risk_score_justification,
            handoff_markdown=handoff_markdown
        )
