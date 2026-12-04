from pydantic import BaseModel, ConfigDict, Field
from typing import Optional, Dict, Any, List
from datetime import datetime


class EventEntityUser(BaseModel):
    username: Optional[str] = None
    domain: Optional[str] = None
    is_privileged: Optional[bool] = False


class EventEntityHost(BaseModel):
    hostname: Optional[str] = None
    source_ip: Optional[str] = None
    destination_ip: Optional[str] = None
    destination_port: Optional[int] = None


class EventEntityProcess(BaseModel):
    process_name: Optional[str] = None
    process_command_line: Optional[str] = None
    parent_process_name: Optional[str] = None


class NormalizedEventCreate(BaseModel):
    timestamp: datetime
    source_type: str
    event_category: str
    event_id_code: str
    username: Optional[str] = None
    hostname: Optional[str] = None
    source_ip: Optional[str] = None
    destination_ip: Optional[str] = None
    destination_port: Optional[int] = None
    process_name: Optional[str] = None
    process_command_line: Optional[str] = None
    parent_process_name: Optional[str] = None
    event_description: Optional[str] = None
    severity: str = "INFORMATIONAL"
    is_simulated: bool = True
    external_event_id: Optional[str] = None
    source_system: str = "attacktrace"
    agent_id: Optional[str] = None
    agent_name: Optional[str] = None
    external_rule_id: Optional[str] = None
    raw_payload: Dict[str, Any]


class SecurityEventResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    event_uuid: str
    timestamp: datetime
    source_type: str
    event_category: str
    event_id_code: str
    username: Optional[str] = None
    hostname: Optional[str] = None
    source_ip: Optional[str] = None
    destination_ip: Optional[str] = None
    destination_port: Optional[int] = None
    process_name: Optional[str] = None
    process_command_line: Optional[str] = None
    parent_process_name: Optional[str] = None
    event_description: Optional[str] = None
    severity: str
    is_simulated: bool
    external_event_id: Optional[str] = None
    source_system: str = "attacktrace"
    agent_id: Optional[str] = None
    agent_name: Optional[str] = None
    external_rule_id: Optional[str] = None
    enrichment_status: str = "NOT_CHECKED"
    threat_intel_matches_count: int = 0
    threat_intel_enrichments: List[Dict[str, Any]] = []
    raw_payload: Dict[str, Any]
    created_at: datetime


class EventListResponse(BaseModel):
    items: List[SecurityEventResponse]
    total: int
    limit: int
    offset: int


class IngestStatsResponse(BaseModel):
    total_received: int
    total_ingested: int
    total_duplicates_or_skipped: int
    errors: List[str] = []
