from pydantic import BaseModel
from typing import List, Optional, Dict, Any
from datetime import datetime


class EvidenceItem(BaseModel):
    category: str
    event_code: Optional[str] = None
    timestamp: datetime
    description: str
    details: Dict[str, Any] = {}


class TelemetryGapNotice(BaseModel):
    gap_type: str
    severity: str  # LOW, MEDIUM, HIGH
    description: str
    impact: str
    recommended_logging: str


class ActionStep(BaseModel):
    phase: str  # IMMEDIATE_CONTAINMENT, ERADICATION_FORENSICS, HUNTING_SCOPING
    title: str
    description: str
    priority: str  # P1_CRITICAL, P2_HIGH, P3_MEDIUM
    is_automated_candidate: bool = False


class IncidentAssessmentResponse(BaseModel):
    incident_id: int
    incident_code: str
    generated_at: datetime
    
    # 1. What Happened?
    what_happened: str
    incident_overview: Dict[str, Any]
    
    # 2. Why Generated?
    why_generated: List[str]
    triggered_rules: List[Dict[str, Any]]
    
    # 3. Supporting Evidence
    supporting_evidence: List[EvidenceItem]
    
    # 4. Missing Evidence / Telemetry Gaps
    missing_evidence: List[TelemetryGapNotice]
    
    # 5. Recommended Steps
    recommended_steps: List[ActionStep]
    
    # 6. Disposition & Escalation
    disposition_recommendation: str  # ESCALATE_TO_TIER_2, IMMEDIATE_CONTAINMENT, CONTINUE_INVESTIGATION, CLOSE_FALSE_POSITIVE
    disposition_title: str
    disposition_rationale: str
    risk_score_justification: str
    
    # 7. Formatted Analyst Handoff Markdown
    handoff_markdown: str
