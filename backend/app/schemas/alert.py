from pydantic import BaseModel, ConfigDict
from typing import Optional, List, Dict, Any
from datetime import datetime


class DetectionRuleResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    rule_code: str
    name: str
    description: str
    category: str
    severity: str
    confidence_level: str
    mitre_tactic: str
    mitre_technique_id: str
    mitre_technique_name: str
    threshold_count: int
    time_window_seconds: int
    is_enabled: bool
    investigation_playbook: List[str]
    response_playbook: List[str]
    created_at: datetime


class DetectionRuleUpdate(BaseModel):
    is_enabled: Optional[bool] = None
    threshold_count: Optional[int] = None
    time_window_seconds: Optional[int] = None
    severity: Optional[str] = None


class AlertResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    alert_uuid: str
    rule_id: Optional[int] = None
    rule_code: str
    title: str
    description: str
    severity: str
    confidence: str
    mitre_tactic: str
    mitre_technique_id: str
    mitre_technique_name: str
    primary_user: Optional[str] = None
    primary_host: Optional[str] = None
    primary_ip: Optional[str] = None
    triggering_event_ids: List[int]
    evidence_details: Dict[str, Any]
    incident_id: Optional[int] = None
    timestamp: datetime
    created_at: datetime


class AlertListResponse(BaseModel):
    items: List[AlertResponse]
    total: int
    limit: int
    offset: int


class RunDetectionsResponse(BaseModel):
    rules_evaluated: int
    events_scanned: int
    alerts_generated: int
    new_alerts: List[AlertResponse] = []
