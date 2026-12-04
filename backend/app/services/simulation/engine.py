from datetime import datetime, timezone, timedelta
from typing import List, Dict, Any, Optional
from sqlalchemy.orm import Session

from app.models.event import SecurityEvent
from app.models.alert import Alert
from app.models.incident import Incident, IncidentEvent, InvestigationNote
from app.models.response import ResponseAction
from app.services.detection.engine import DetectionEngine
from app.services.correlation.engine import CorrelationEngine
from app.services.simulation.scenarios import ScenarioService


class SimulationPlaybackEngine:
    """
    Orchestrates the replay of multi-stage attack scenarios into the SOC pipeline.
    Emits events, triggers detection rules, and correlates incidents.
    """

    def __init__(self, db: Session):
        self.db = db

    def play_stage(
        self,
        scenario_id: str,
        stage_number: int,
        run_detections: bool = True,
        correlate: bool = True
    ) -> Dict[str, Any]:
        scenario = ScenarioService.get_scenario_by_id(scenario_id)
        if not scenario:
            raise ValueError(f"Scenario {scenario_id} not found")

        events_data = ScenarioService.get_stage_events(scenario_id, stage_number)
        if not events_data:
            raise ValueError(f"Stage {stage_number} not found in scenario {scenario_id}")

        # Inject events with sequential UTC timestamps
        base_time = datetime.now(timezone.utc) - timedelta(minutes=15)
        injected_records = []
        for i, ed in enumerate(events_data):
            event_time = base_time + timedelta(seconds=i * 20)
            record = SecurityEvent(
                timestamp=event_time,
                source_type=ed.get("source_type", "windows_security"),
                event_category=ed.get("event_category", "authentication"),
                event_id_code=str(ed.get("event_id_code", "0")),
                username=ed.get("username"),
                hostname=ed.get("hostname"),
                source_ip=ed.get("source_ip"),
                destination_ip=ed.get("destination_ip"),
                destination_port=ed.get("destination_port"),
                process_name=ed.get("process_name"),
                process_command_line=ed.get("process_command_line"),
                parent_process_name=ed.get("parent_process_name"),
                event_description=ed.get("event_description"),
                severity=ed.get("severity", "LOW"),
                is_simulated=True,
                raw_payload=ed.get("raw_payload", {})
            )
            self.db.add(record)
            injected_records.append(record)

        self.db.commit()

        alerts_count = 0
        incidents_count = 0

        if run_detections:
            det_engine = DetectionEngine(self.db)
            det_result = det_engine.evaluate_all()
            alerts_count = det_result["alerts_generated"]

        if correlate:
            corr_engine = CorrelationEngine(self.db)
            corr_result = corr_engine.run_correlation()
            incidents_count = corr_result["incidents_created"]

        is_final_stage = stage_number >= scenario["total_stages"]
        stage_meta = next(
            (s for s in scenario["stages"] if s["stage_number"] == stage_number),
            None
        )

        return {
            "scenario_id": scenario["scenario_id"],
            "scenario_name": scenario["name"],
            "stage_executed": stage_number,
            "stage_title": stage_meta["stage_title"] if stage_meta else f"Stage {stage_number}",
            "is_all_stages": False,
            "events_injected": len(injected_records),
            "alerts_generated": alerts_count,
            "incidents_created": incidents_count,
            "is_final_stage": is_final_stage,
            "message": f"Successfully injected {len(injected_records)} events for Stage {stage_number}."
        }

    def play_all(
        self,
        scenario_id: str,
        run_detections: bool = True,
        correlate: bool = True
    ) -> Dict[str, Any]:
        scenario = ScenarioService.get_scenario_by_id(scenario_id)
        if not scenario:
            raise ValueError(f"Scenario {scenario_id} not found")

        all_events = ScenarioService.get_all_events_for_scenario(scenario_id)
        base_time = datetime.now(timezone.utc) - timedelta(minutes=len(all_events) * 2)

        injected_records = []
        for i, ed in enumerate(all_events):
            event_time = base_time + timedelta(seconds=i * 45)
            record = SecurityEvent(
                timestamp=event_time,
                source_type=ed.get("source_type", "windows_security"),
                event_category=ed.get("event_category", "authentication"),
                event_id_code=str(ed.get("event_id_code", "0")),
                username=ed.get("username"),
                hostname=ed.get("hostname"),
                source_ip=ed.get("source_ip"),
                destination_ip=ed.get("destination_ip"),
                destination_port=ed.get("destination_port"),
                process_name=ed.get("process_name"),
                process_command_line=ed.get("process_command_line"),
                parent_process_name=ed.get("parent_process_name"),
                event_description=ed.get("event_description"),
                severity=ed.get("severity", "LOW"),
                is_simulated=True,
                raw_payload=ed.get("raw_payload", {})
            )
            self.db.add(record)
            injected_records.append(record)

        self.db.commit()

        alerts_count = 0
        incidents_count = 0

        if run_detections:
            det_engine = DetectionEngine(self.db)
            det_result = det_engine.evaluate_all()
            alerts_count = det_result["alerts_generated"]

        if correlate:
            corr_engine = CorrelationEngine(self.db)
            corr_result = corr_engine.run_correlation()
            incidents_count = corr_result["incidents_created"]

        return {
            "scenario_id": scenario["scenario_id"],
            "scenario_name": scenario["name"],
            "stage_executed": scenario["total_stages"],
            "stage_title": f"All {scenario['total_stages']} Stages Completed",
            "is_all_stages": True,
            "events_injected": len(injected_records),
            "alerts_generated": alerts_count,
            "incidents_created": incidents_count,
            "is_final_stage": True,
            "message": f"Successfully simulated complete scenario {scenario_id}: {len(injected_records)} events ingested, {alerts_count} alerts generated, {incidents_count} incidents correlated."
        }

    def reset_lab(self) -> Dict[str, Any]:
        """Reset the entire simulation workbench: clear events, alerts, incidents, response actions."""
        del_notes = self.db.query(InvestigationNote).delete()
        del_inc_events = self.db.query(IncidentEvent).delete()
        del_incidents = self.db.query(Incident).delete()
        del_alerts = self.db.query(Alert).delete()
        del_events = self.db.query(SecurityEvent).delete()
        del_actions = self.db.query(ResponseAction).delete()

        self.db.commit()

        return {
            "status": "success",
            "message": "SOC Replay Lab reset successfully. All simulated telemetries and cases cleared.",
            "cleared": {
                "events": del_events,
                "alerts": del_alerts,
                "incidents": del_incidents,
                "response_actions": del_actions
            }
        }
