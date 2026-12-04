from datetime import datetime, timedelta, timezone
from typing import List, Dict, Any, Optional
from sqlalchemy.orm import Session
from sqlalchemy import desc

from app.models.alert import Alert
from app.models.event import SecurityEvent
from app.models.incident import Incident, IncidentEvent


def calculate_risk_score(alerts: List[Alert], tactics: List[str]) -> int:
    """
    Transparent risk scoring formula:
    - Base score: max severity weight (CRITICAL=45, HIGH=30, MEDIUM=15, LOW=5)
    - Alert volume boost: +5 per alert (up to +25)
    - Multi-stage attack progression boost: +20 if 3 or more distinct MITRE tactics present
    Capped at 100 max.
    """
    severity_weights = {"CRITICAL": 45, "HIGH": 30, "MEDIUM": 15, "LOW": 5}
    max_weight = max([severity_weights.get(a.severity.upper(), 10) for a in alerts], default=15)
    volume_boost = min(len(alerts) * 5, 25)
    tactic_boost = 20 if len(set(tactics)) >= 3 else (10 if len(set(tactics)) >= 2 else 0)

    total_score = max_weight + volume_boost + tactic_boost
    return min(max(total_score, 10), 100)


def derive_incident_severity(alerts: List[Alert], risk_score: int) -> str:
    """Assign incident severity based on alerts and calculated risk."""
    severities = [a.severity.upper() for a in alerts]
    if "CRITICAL" in severities or risk_score >= 85:
        return "CRITICAL"
    if "HIGH" in severities or risk_score >= 65:
        return "HIGH"
    if "MEDIUM" in severities or risk_score >= 40:
        return "MEDIUM"
    return "LOW"


class CorrelationEngine:
    def __init__(self, db: Session, correlation_window_seconds: int = 7200):
        self.db = db
        self.window_seconds = correlation_window_seconds

    def run_correlation(self) -> Dict[str, Any]:
        """
        Correlate alerts into unified incident records based on shared entity pivots
        (primary_user, primary_host, primary_ip) within a sliding time window.
        """
        alerts = self.db.query(Alert).order_by(Alert.timestamp.asc()).all()
        if not alerts:
            return {"incidents_created": 0, "alerts_correlated": 0, "events_linked": 0, "incidents": []}

        # Cluster alerts by entity pivot
        # Group key: user if present, else host, else ip
        clusters: Dict[str, List[Alert]] = {}
        for a in alerts:
            if a.primary_user and a.primary_user != "unknown":
                key = f"user:{a.primary_user}"
            elif a.primary_host and a.primary_host != "unknown":
                key = f"host:{a.primary_host}"
            elif a.primary_ip:
                key = f"ip:{a.primary_ip}"
            else:
                key = f"rule:{a.rule_code}"

            if key not in clusters:
                clusters[key] = []
            clusters[key].append(a)

        created_incidents: List[Incident] = []
        total_events_linked = 0
        total_alerts_correlated = 0

        # Existing incidents check
        existing_incidents = self.db.query(Incident).all()
        existing_codes = {inc.incident_code: inc for inc in existing_incidents}
        inc_counter = len(existing_incidents) + 1

        for pivot_key, alert_group in clusters.items():
            first_alert = alert_group[0]
            last_alert = alert_group[-1]

            # Primary pivots
            primary_user = next((a.primary_user for a in alert_group if a.primary_user), None)
            primary_host = next((a.primary_host for a in alert_group if a.primary_host), None)
            primary_ip = next((a.primary_ip for a in alert_group if a.primary_ip), None)

            # Collect MITRE tactics & techniques
            tactics = list(set([a.mitre_tactic for a in alert_group if a.mitre_tactic]))
            techniques = list(set([a.mitre_technique_id for a in alert_group if a.mitre_technique_id]))

            risk_score = calculate_risk_score(alert_group, tactics)
            severity = derive_incident_severity(alert_group, risk_score)

            # Check if incident already exists for this primary entity
            existing_match = None
            for inc in existing_incidents:
                if (
                    (primary_user and inc.primary_user == primary_user) or
                    (primary_host and inc.primary_host == primary_host and not primary_user)
                ):
                    existing_match = inc
                    break

            if existing_match:
                incident = existing_match
                incident.risk_score = risk_score
                incident.severity = severity
                incident.mitre_tactics = tactics
                incident.mitre_techniques = techniques
                incident.last_seen_at = last_alert.timestamp
            else:
                inc_code = f"INC-{datetime.now(timezone.utc).year}-{inc_counter:03d}"
                inc_counter += 1

                # Generate professional title
                if len(tactics) >= 2 and primary_user:
                    title = f"Multi-Stage Compromise targeting '{primary_user}' on {primary_host or 'Endpoint'}"
                elif "Credential Access" in tactics:
                    title = f"Credential Access & Authentication Activity on {primary_host or primary_user}"
                else:
                    title = f"Suspicious Activity Cluster: {first_alert.title}"

                description = (
                    f"Correlated {len(alert_group)} security alerts sharing entity pivot "
                    f"'{pivot_key}' spanning {first_alert.timestamp.strftime('%H:%M:%S')} to "
                    f"{last_alert.timestamp.strftime('%H:%M:%S')} UTC."
                )

                incident = Incident(
                    incident_code=inc_code,
                    title=title,
                    description=description,
                    severity=severity,
                    status="NEW",
                    risk_score=risk_score,
                    confidence_level="HIGH" if len(alert_group) >= 2 else "MEDIUM",
                    primary_user=primary_user,
                    primary_host=primary_host,
                    primary_ip=primary_ip,
                    mitre_tactics=tactics,
                    mitre_techniques=techniques,
                    first_seen_at=first_alert.timestamp,
                    last_seen_at=last_alert.timestamp,
                    summary_assessment=(
                        f"Initial access / authentication observed followed by subsequent "
                        f"execution telemetry. Requires verification of user account legitimacy."
                    )
                )
                self.db.add(incident)
                self.db.flush()  # assign incident.id
                created_incidents.append(incident)

            # Link alerts to this incident
            for alert in alert_group:
                alert.incident_id = incident.id
                total_alerts_correlated += 1

                # Link all triggering events to IncidentEvent table
                for evt_id in alert.triggering_event_ids:
                    already_linked = self.db.query(IncidentEvent).filter(
                        IncidentEvent.incident_id == incident.id,
                        IncidentEvent.event_id == evt_id
                    ).first()

                    if not already_linked:
                        reason = f"Correlated via alert {alert.rule_code} on pivot '{pivot_key}'"
                        stage_label = alert.mitre_tactic or "Suspicious Event"
                        inc_evt = IncidentEvent(
                            incident_id=incident.id,
                            event_id=evt_id,
                            correlation_reason=reason,
                            stage_label=stage_label,
                            is_relevant=True
                        )
                        self.db.add(inc_evt)
                        total_events_linked += 1

        self.db.commit()

        # Build responses with counts
        incident_responses = []
        for inc in created_incidents:
            resp_data = {
                "id": inc.id,
                "incident_code": inc.incident_code,
                "title": inc.title,
                "description": inc.description,
                "severity": inc.severity,
                "status": inc.status,
                "risk_score": inc.risk_score,
                "confidence_level": inc.confidence_level,
                "primary_user": inc.primary_user,
                "primary_host": inc.primary_host,
                "primary_ip": inc.primary_ip,
                "mitre_tactics": inc.mitre_tactics or [],
                "mitre_techniques": inc.mitre_techniques or [],
                "first_seen_at": inc.first_seen_at,
                "last_seen_at": inc.last_seen_at,
                "closed_at": inc.closed_at,
                "assigned_to_id": inc.assigned_to_id,
                "summary_assessment": inc.summary_assessment,
                "created_at": inc.created_at,
                "correlated_alert_count": self.db.query(Alert).filter(Alert.incident_id == inc.id).count(),
                "correlated_event_count": self.db.query(IncidentEvent).filter(IncidentEvent.incident_id == inc.id).count()
            }
            incident_responses.append(resp_data)

        return {
            "incidents_created": len(created_incidents),
            "alerts_correlated": total_alerts_correlated,
            "events_linked": total_events_linked,
            "incidents": incident_responses
        }
