from datetime import datetime, timedelta, timezone
from typing import List, Dict, Any, Optional
from sqlalchemy.orm import Session

from app.models.incident import Incident, IncidentEvent
from app.models.event import SecurityEvent
from app.models.alert import Alert
from app.schemas.incident import TimelineNode


class AttackStoryBuilder:
    def __init__(self, db: Session):
        self.db = db

    def build_timeline(self, incident_id: int) -> List[TimelineNode]:
        """
        Reconstruct the chronological Attack Story for an incident.
        Arranges correlated events into chronological stages, maps MITRE tactics,
        and explicitly highlights identified missing telemetry gaps.
        """
        incident = self.db.query(Incident).filter(Incident.id == incident_id).first()
        if not incident:
            return []

        # Fetch all linked events ordered chronologically
        inc_events = self.db.query(IncidentEvent).filter(
            IncidentEvent.incident_id == incident_id,
            IncidentEvent.is_relevant == True
        ).all()

        if not inc_events:
            return []

        event_ids = [ie.event_id for ie in inc_events]
        events_map = {
            e.id: e for e in self.db.query(SecurityEvent).filter(SecurityEvent.id.in_(event_ids)).all()
        }

        # Also fetch related alerts to extract MITRE technique mappings
        alerts = self.db.query(Alert).filter(Alert.incident_id == incident_id).all()
        alert_event_map: Dict[int, Alert] = {}
        for a in alerts:
            for eid in (a.triggering_event_ids or []):
                alert_event_map[eid] = a

        # Sort chronological records
        sorted_items = []
        for ie in inc_events:
            evt = events_map.get(ie.event_id)
            if evt:
                sorted_items.append((evt.timestamp, ie, evt))

        sorted_items.sort(key=lambda x: x[0])

        nodes: List[TimelineNode] = []
        stage_counter = 1
        previous_time: Optional[datetime] = None

        for ts, inc_evt, evt in sorted_items:
            # Check for significant time gaps between key attack steps (> 3 minutes between execution & access)
            if previous_time and (ts - previous_time) > timedelta(minutes=3, seconds=30):
                gap_start = previous_time.strftime("%H:%M:%S")
                gap_end = ts.strftime("%H:%M:%S")
                gap_node = TimelineNode(
                    id=f"gap-{stage_counter}",
                    timestamp=previous_time + timedelta(seconds=30),
                    stage_number=stage_counter,
                    stage_name="Telemetry Gap Identified",
                    mitre_tactic="Telemetry Coverage Gap",
                    mitre_technique_id="GAP-NOTICE",
                    mitre_technique_name="Perimeter / Egress Visibility Gap",
                    title="Telemetry Gap Notice: No Intermediate Logs Recorded",
                    description=(
                        f"Noticeable gap between {gap_start} and {gap_end} UTC. "
                        f"No egress network flow or file-drop events recorded during this window. "
                        f"AttackTrace explicitly highlights this gap rather than fabricating missing steps."
                    ),
                    correlation_reason="Chronological jump between observed stages",
                    is_telemetry_gap=True,
                    gap_notice=f"Missing telemetry between {gap_start} and {gap_end} UTC",
                    entities={"host": evt.hostname, "user": evt.username},
                    severity="INFORMATIONAL"
                )
                nodes.append(gap_node)
                stage_counter += 1

            matched_alert = alert_event_map.get(evt.id)
            mitre_tactic = matched_alert.mitre_tactic if matched_alert else (inc_evt.stage_label or "Security Event")
            mitre_id = matched_alert.mitre_technique_id if matched_alert else None
            mitre_name = matched_alert.mitre_technique_name if matched_alert else None

            node = TimelineNode(
                id=f"stage-{stage_counter}-{evt.id}",
                timestamp=evt.timestamp,
                stage_number=stage_counter,
                stage_name=f"Stage {stage_counter}: {mitre_tactic.upper()}",
                mitre_tactic=mitre_tactic,
                mitre_technique_id=mitre_id,
                mitre_technique_name=mitre_name,
                event_id=evt.id,
                event_code=evt.event_id_code,
                source_type=evt.source_type,
                title=evt.event_description or f"Security Telemetry {evt.event_id_code}",
                description=(
                    f"Observed on host '{evt.hostname or 'unknown'}' targeting account '{evt.username or 'unknown'}'. "
                    f"Source: {evt.source_type} (Event Code {evt.event_id_code})."
                ),
                correlation_reason=inc_evt.correlation_reason,
                is_telemetry_gap=False,
                entities={
                    "user": evt.username,
                    "host": evt.hostname,
                    "source_ip": evt.source_ip,
                    "destination_ip": evt.destination_ip,
                    "process": evt.process_name,
                    "command_line": evt.process_command_line
                },
                severity=evt.severity or "MEDIUM"
            )
            nodes.append(node)
            stage_counter += 1
            previous_time = ts

        return nodes
