import io
from datetime import datetime, timezone
from typing import List, Dict, Any, Optional
from sqlalchemy.orm import Session

from reportlab.lib.pagesizes import letter
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
    KeepTogether
)

from app.models.incident import Incident, IncidentEvent, InvestigationNote
from app.models.alert import Alert
from app.models.event import SecurityEvent
from app.models.response import ResponseAction
from app.models.jira_ticket import JiraTicket
from app.services.investigation.decision_engine import IncidentDecisionEngine
from app.services.correlation.timeline import AttackStoryBuilder
from app.services.jira.engine import compute_sla_metrics
from app.services.threat_intel.enricher import EventEnrichmentService


class IncidentPdfReportGenerator:
    """
    Produces executive and technical SOC Incident Investigation Reports in PDF format.
    Includes incident overview, attack story timeline, MITRE techniques,
    supporting evidence, containment actions, and preventative recommendations.
    Clearly marks all data as simulated.
    """

    def __init__(self, db: Session):
        self.db = db

    def generate(self, incident: Incident) -> bytes:
        buffer = io.BytesIO()
        doc = SimpleDocTemplate(
            buffer,
            pagesize=letter,
            rightMargin=36,
            leftMargin=36,
            topMargin=36,
            bottomMargin=36
        )

        styles = getSampleStyleSheet()
        
        # Custom Typography Styles
        title_style = ParagraphStyle(
            'ReportTitle',
            parent=styles['Heading1'],
            fontSize=18,
            leading=22,
            textColor=colors.HexColor('#0f172a'),
            fontName='Helvetica-Bold'
        )
        
        h2_style = ParagraphStyle(
            'SectionH2',
            parent=styles['Heading2'],
            fontSize=12,
            leading=16,
            textColor=colors.HexColor('#0284c7'),
            fontName='Helvetica-Bold',
            spaceBefore=10,
            spaceAfter=4
        )

        body_style = ParagraphStyle(
            'ReportBody',
            parent=styles['Normal'],
            fontSize=9,
            leading=13,
            textColor=colors.HexColor('#334155'),
            fontName='Helvetica'
        )

        mono_style = ParagraphStyle(
            'ReportMono',
            parent=styles['Normal'],
            fontSize=8,
            leading=11,
            textColor=colors.HexColor('#0f172a'),
            fontName='Courier'
        )

        disclaimer_style = ParagraphStyle(
            'Disclaimer',
            parent=styles['Normal'],
            fontSize=8,
            leading=11,
            textColor=colors.HexColor('#b45309'),
            fontName='Helvetica-Bold',
            alignment=1
        )

        elements = []

        # 1. Header Banner & Disclaimer
        banner_data = [
            [
                Paragraph("<b>ATTACKTRACE</b> | Threat Investigation & Response Platform", ParagraphStyle('H1', parent=body_style, textColor=colors.white, fontName='Helvetica-Bold')),
                Paragraph("SOC INCIDENT REPORT", ParagraphStyle('H2', parent=body_style, textColor=colors.HexColor('#38bdf8'), fontName='Helvetica-Bold', alignment=2))
            ]
        ]
        banner_table = Table(banner_data, colWidths=[360, 180])
        banner_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, -1), colors.HexColor('#0f172a')),
            ('PADDING', (0, 0), (-1, -1), 8),
            ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
        ]))
        elements.append(banner_table)
        elements.append(Spacer(1, 6))

        # Simulation Disclaimer Callout
        disc_text = "[SIMULATION LAB NOTICE] All data, telemetries, and containment actions in this report are simulated for cybersecurity investigation and analyst portfolio demonstration."
        disc_data = [[Paragraph(disc_text, disclaimer_style)]]
        disc_table = Table(disc_data, colWidths=[540])
        disc_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, -1), colors.HexColor('#fef3c7')),
            ('BOX', (0, 0), (-1, -1), 1, colors.HexColor('#f59e0b')),
            ('PADDING', (0, 0), (-1, -1), 5),
        ]))
        elements.append(disc_table)
        elements.append(Spacer(1, 12))

        # 2. Incident Summary & Metadata Box
        elements.append(Paragraph(f"Incident Investigation: {incident.incident_code} — {incident.title}", title_style))
        elements.append(Spacer(1, 6))

        # Decision Engine Assessment
        decision_engine = IncidentDecisionEngine(self.db)
        assessment = decision_engine.assess_incident(incident)

        meta_data = [
            [
                Paragraph("<b>Incident Code:</b>", body_style), Paragraph(incident.incident_code, mono_style),
                Paragraph("<b>Severity:</b>", body_style), Paragraph(f"<b>{incident.severity}</b>", body_style),
            ],
            [
                Paragraph("<b>Status:</b>", body_style), Paragraph(incident.status, body_style),
                Paragraph("<b>Risk Score:</b>", body_style), Paragraph(f"<b>{incident.risk_score} / 100</b>", body_style),
            ],
            [
                Paragraph("<b>Target Identity:</b>", body_style), Paragraph(incident.primary_user or "N/A", mono_style),
                Paragraph("<b>Affected Host:</b>", body_style), Paragraph(incident.primary_host or "N/A", mono_style),
            ],
            [
                Paragraph("<b>Attacker IP:</b>", body_style), Paragraph(incident.primary_ip or "N/A", mono_style),
                Paragraph("<b>Confidence Level:</b>", body_style), Paragraph(incident.confidence_level, body_style),
            ],
            [
                Paragraph("<b>First Seen:</b>", body_style), Paragraph(incident.first_seen_at.strftime('%Y-%m-%d %H:%M:%S UTC'), mono_style),
                Paragraph("<b>Last Seen:</b>", body_style), Paragraph(incident.last_seen_at.strftime('%Y-%m-%d %H:%M:%S UTC'), mono_style),
            ]
        ]
        jira_ticket = self.db.query(JiraTicket).filter(JiraTicket.incident_id == incident.id).first()
        if jira_ticket:
            _, sla_state = compute_sla_metrics(jira_ticket)
            meta_data.append([
                Paragraph("<b>Jira Ticket:</b>", body_style), Paragraph(f"{jira_ticket.jira_issue_key} ({jira_ticket.status_name})", mono_style),
                Paragraph("<b>Jira SLA Status:</b>", body_style), Paragraph(sla_state, body_style),
            ])
        meta_table = Table(meta_data, colWidths=[100, 170, 100, 170])
        meta_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, -1), colors.HexColor('#f8fafc')),
            ('BOX', (0, 0), (-1, -1), 0.5, colors.HexColor('#cbd5e1')),
            ('INNERGRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#e2e8f0')),
            ('PADDING', (0, 0), (-1, -1), 4),
        ]))
        elements.append(meta_table)
        elements.append(Spacer(1, 10))

        # 3. Executive Attack Narrative (What Happened?)
        elements.append(Paragraph("1. Executive Summary & Attack Sequence", h2_style))
        elements.append(Paragraph(assessment.what_happened, body_style))
        elements.append(Spacer(1, 8))

        # 4. MITRE ATT&CK Mapping Table
        elements.append(Paragraph("2. MITRE ATT&CK Framework Alignment", h2_style))
        tactics_str = ", ".join(incident.mitre_tactics or ["N/A"])
        techniques_str = ", ".join(incident.mitre_techniques or ["N/A"])
        mitre_data = [
            [Paragraph("<b>Observed Tactics:</b>", body_style), Paragraph(tactics_str, body_style)],
            [Paragraph("<b>Techniques Identified:</b>", body_style), Paragraph(techniques_str, mono_style)],
        ]
        mitre_table = Table(mitre_data, colWidths=[140, 400])
        mitre_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, -1), colors.HexColor('#f1f5f9')),
            ('BOX', (0, 0), (-1, -1), 0.5, colors.HexColor('#cbd5e1')),
            ('INNERGRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#e2e8f0')),
            ('PADDING', (0, 0), (-1, -1), 4),
        ]))
        elements.append(mitre_table)
        elements.append(Spacer(1, 8))

        # 5. Chronological Attack Timeline Table
        story_builder = AttackStoryBuilder(self.db)
        timeline_nodes = story_builder.build_timeline(incident.id)

        elements.append(Paragraph(f"3. Chronological Attack Timeline ({len(timeline_nodes)} Key Stages)", h2_style))
        
        timeline_table_data = [
            [
                Paragraph("<b>Stage</b>", body_style),
                Paragraph("<b>Timestamp (UTC)</b>", body_style),
                Paragraph("<b>Source / EID</b>", body_style),
                Paragraph("<b>Description & Rationale</b>", body_style)
            ]
        ]
        for node in timeline_nodes[:8]:  # Limit to 8 in summary PDF
            stage_label = f"#{node.stage_number} {node.stage_name}"
            if node.is_telemetry_gap:
                stage_label = "[GAP] " + stage_label
                desc_p = Paragraph(f"<font color='#b45309'><b>{node.title}:</b> {node.description}</font>", body_style)
            else:
                desc_p = Paragraph(f"<b>{node.title}:</b> {node.description}", body_style)

            timeline_table_data.append([
                Paragraph(stage_label, mono_style),
                Paragraph(node.timestamp.strftime('%H:%M:%S'), mono_style),
                Paragraph(f"{node.source_type or '-'}<br/>EID: {node.event_code or '-'}", mono_style),
                desc_p
            ])

        timeline_table = Table(timeline_table_data, colWidths=[120, 80, 80, 260])
        timeline_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#e2e8f0')),
            ('BOX', (0, 0), (-1, -1), 0.5, colors.HexColor('#cbd5e1')),
            ('INNERGRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#e2e8f0')),
            ('PADDING', (0, 0), (-1, -1), 4),
            ('VALIGN', (0, 0), (-1, -1), 'TOP'),
        ]))
        elements.append(timeline_table)
        elements.append(Spacer(1, 10))

        # 5b. External Threat Intelligence Matches (OTX & Corroborating Feeds)
        ti_findings = EventEnrichmentService(self.db).get_incident_enrichments(incident.id)
        elements.append(Paragraph("4. External Threat Intelligence Matches (AlienVault OTX & Feeds)", h2_style))
        if ti_findings:
            ti_rows = [
                [
                    Paragraph("<b>Indicator</b>", body_style),
                    Paragraph("<b>Provider / Verdict</b>", body_style),
                    Paragraph("<b>Pulse / Source Reference</b>", body_style),
                    Paragraph("<b>Relevance</b>", body_style),
                ]
            ]
            for f in ti_findings[:12]:
                ref = f.get("reference_title") or "-"
                if f.get("reference_url"):
                    ref = f"{ref}<br/>{f['reference_url']}"
                ti_rows.append([
                    Paragraph(f"{f['indicator_value']}<br/>({f['indicator_type']})", mono_style),
                    Paragraph(f"{f['provider_name']}<br/><b>{f['provider_verdict']}</b>", body_style),
                    Paragraph(ref, body_style),
                    Paragraph(f.get("analyst_relevance") or "UNREVIEWED", body_style),
                ])
            ti_table = Table(ti_rows, colWidths=[125, 95, 235, 85])
            ti_table.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#e2e8f0')),
                ('BOX', (0, 0), (-1, -1), 0.5, colors.HexColor('#cbd5e1')),
                ('INNERGRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#e2e8f0')),
                ('PADDING', (0, 0), (-1, -1), 4),
                ('VALIGN', (0, 0), (-1, -1), 'TOP'),
            ]))
            elements.append(ti_table)
        else:
            elements.append(Paragraph("<i>No external threat intelligence indicator matches attached to this incident.</i>", body_style))
        elements.append(Spacer(1, 8))

        # 6. Response & Containment Actions Taken
        actions = (
            self.db.query(ResponseAction)
            .filter(ResponseAction.incident_id == incident.id)
            .all()
        )
        elements.append(Paragraph("5. Response & Remediation Actions Executed", h2_style))
        if actions:
            action_rows = [
                [
                    Paragraph("<b>Action Type</b>", body_style),
                    Paragraph("<b>Target</b>", body_style),
                    Paragraph("<b>Status</b>", body_style),
                    Paragraph("<b>Simulated Impact Message</b>", body_style)
                ]
            ]
            for act in actions:
                action_rows.append([
                    Paragraph(act.action_type, mono_style),
                    Paragraph(act.target_identifier, mono_style),
                    Paragraph(act.status, body_style),
                    Paragraph(act.result_message, body_style)
                ])
            action_table = Table(action_rows, colWidths=[100, 90, 80, 270])
            action_table.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#e2e8f0')),
                ('BOX', (0, 0), (-1, -1), 0.5, colors.HexColor('#cbd5e1')),
                ('INNERGRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#e2e8f0')),
                ('PADDING', (0, 0), (-1, -1), 4),
                ('VALIGN', (0, 0), (-1, -1), 'TOP'),
            ]))
            elements.append(action_table)
        else:
            elements.append(Paragraph("<i>No automated containment actions logged for this incident yet. Immediate isolation recommended below.</i>", body_style))
        elements.append(Spacer(1, 8))

        # 7. Analyst Recommendations to Prevent Recurrence
        elements.append(Paragraph("6. Preventative Hardening & Root-Cause Recommendations", h2_style))
        recs = [
            "1. <b>Enforce Credential Guard (LSA Protection):</b> Enable Virtualization-based security via GPO to block un-sandboxed LSASS process memory handles.",
            "2. <b>Attack Surface Reduction (ASR):</b> Deploy Microsoft Defender rule 'Block Office applications from creating child processes' (GUID: D4F940AB-401B-4EFC-AADC-AD5F3C50688A).",
            "3. <b>PowerShell Script Block Logging:</b> Enable Microsoft-Windows-PowerShell/Operational Event 4104 via GPO for enterprise-wide script de-obfuscation.",
            "4. <b>MFA & Conditional Access:</b> Require phishing-resistant FIDO2 / Authenticator number matching on all external RDP and VPN authentications.",
            "5. <b>Egress Port Filtering:</b> Restrict outbound workstation traffic to standard proxy ports (80/443), dropping direct non-standard high ports (4444, 1337, 8888)."
        ]
        for rec in recs:
            elements.append(Paragraph(rec, body_style))
            elements.append(Spacer(1, 2))

        # 8. Sign-off Footer
        elements.append(Spacer(1, 10))
        sign_data = [
            [
                Paragraph(f"<b>Report Generated:</b> {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}", body_style),
                Paragraph("<b>Disposition:</b> " + assessment.disposition_title, body_style),
                Paragraph("<b>Platform:</b> AttackTrace v1.0", body_style)
            ]
        ]
        sign_table = Table(sign_data, colWidths=[180, 240, 120])
        sign_table.setStyle(TableStyle([
            ('LINEABOVE', (0, 0), (-1, -1), 1, colors.HexColor('#cbd5e1')),
            ('PADDING', (0, 0), (-1, -1), 4),
        ]))
        elements.append(sign_table)

        # Build Document
        doc.build(elements)
        buffer.seek(0)
        return buffer.getvalue()
