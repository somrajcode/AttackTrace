from pydantic import BaseModel, ConfigDict
from typing import Optional, List, Dict, Any
from datetime import datetime
from app.schemas.event import SecurityEventResponse


class InvestigationNoteCreate(BaseModel):
    content: str
    tag: str = "OBSERVATION"


class InvestigationNoteResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    incident_id: int
    author_id: Optional[int] = None
    author_name: str
    content: str
    tag: str
    created_at: datetime


class IncidentUpdate(BaseModel):
    status: Optional[str] = None
    severity: Optional[str] = None
    assigned_to_id: Optional[int] = None
    summary_assessment: Optional[str] = None


class TimelineNode(BaseModel):
    id: str
    timestamp: datetime
    stage_number: int
    stage_name: str
    mitre_tactic: Optional[str] = None
    mitre_technique_id: Optional[str] = None
    mitre_technique_name: Optional[str] = None
    event_id: Optional[int] = None
    event_code: Optional[str] = None
    source_type: Optional[str] = None
    title: str
    description: str
    correlation_reason: str
    is_telemetry_gap: bool = False
    gap_notice: Optional[str] = None
    entities: Dict[str, Any] = {}
    severity: str = "MEDIUM"


class IncidentResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    incident_code: str
    title: str
    description: str
    severity: str
    status: str
    risk_score: int
    confidence_level: str
    primary_user: Optional[str] = None
    primary_host: Optional[str] = None
    primary_ip: Optional[str] = None
    mitre_tactics: List[str]
    mitre_techniques: List[str]
    first_seen_at: datetime
    last_seen_at: datetime
    closed_at: Optional[datetime] = None
    assigned_to_id: Optional[int] = None
    summary_assessment: Optional[str] = None
    created_at: datetime
    correlated_alert_count: Optional[int] = 0
    correlated_event_count: Optional[int] = 0
    jira_issue_key: Optional[str] = None
    jira_status_name: Optional[str] = None
    jira_url: Optional[str] = None


class IncidentDetailResponse(BaseModel):
    incident: IncidentResponse
    timeline_nodes: List[TimelineNode] = []
    notes: List[InvestigationNoteResponse] = []
    evidence_events: List[SecurityEventResponse] = []


class IncidentListResponse(BaseModel):
    items: List[IncidentResponse]
    total: int
    limit: int
    offset: int


class CorrelateResponse(BaseModel):
    incidents_created: int
    alerts_correlated: int
    events_linked: int
    incidents: List[IncidentResponse] = []
