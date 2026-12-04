from pydantic import BaseModel, ConfigDict
from typing import Optional, List, Dict, Any
from datetime import datetime


class ResponseActionCreate(BaseModel):
    action_type: str  # ISOLATE_HOST, DISABLE_ACCOUNT, REVOKE_SESSIONS, BLOCK_IP, COLLECT_FORENSICS
    target_identifier: str
    incident_id: Optional[int] = None
    execution_notes: Optional[str] = None
    parameters: Optional[Dict[str, Any]] = None


class RollbackRequest(BaseModel):
    reason: Optional[str] = "Analyst verified benign activity / remediation completed"


class ResponseActionResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    action_uuid: str
    action_type: str
    target_type: str
    target_identifier: str
    incident_id: Optional[int] = None
    incident_code: Optional[str] = None
    status: str
    executed_by_id: Optional[int] = None
    executed_by_name: str
    execution_notes: Optional[str] = None
    result_message: str
    parameters: Dict[str, Any] = {}
    is_simulated: bool
    executed_at: datetime
    rolled_back_at: Optional[datetime] = None
    rolled_back_by_name: Optional[str] = None
    rollback_reason: Optional[str] = None


class ResponseActionListResponse(BaseModel):
    total: int
    items: List[ResponseActionResponse]
    active_containments_count: int
    active_isolated_hosts: List[str]
    active_disabled_users: List[str]
    active_blocked_ips: List[str]
