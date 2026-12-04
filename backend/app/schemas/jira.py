from datetime import datetime
from typing import List, Optional, Dict, Any
from pydantic import BaseModel, ConfigDict, Field


class JiraConfigStatusResponse(BaseModel):
    configured: bool
    base_url: Optional[str] = None
    project_key: Optional[str] = None
    user_email: Optional[str] = None
    webhook_configured: bool = False
    background_sync_enabled: bool = False
    missing_fields: List[str] = []
    configuration_error: Optional[str] = None
    status_mapping: Dict[str, str] = {}


class JiraConnectionTestResponse(BaseModel):
    configured: bool
    connected: bool
    project_verified: bool = False
    project_key: Optional[str] = None
    project_name: Optional[str] = None
    authenticated_user: Optional[str] = None
    available_statuses: List[str] = []
    error: Optional[str] = None
    checked_at: datetime


class JiraStatusMappingUpdate(BaseModel):
    status_mapping: Dict[str, str]


class JiraEscalateIncidentRequest(BaseModel):
    incident_id: int
    issue_type: str = Field(default="Task", min_length=1, max_length=80)
    priority: Optional[str] = None
    assignee_account_id: Optional[str] = None
    additional_notes: Optional[str] = None
    labels: Optional[List[str]] = None


class JiraTransitionOption(BaseModel):
    id: str
    name: str
    to_status_name: str
    to_status_category: str


class JiraTransitionRequest(BaseModel):
    transition_id: str = Field(..., min_length=1)
    comment: Optional[str] = None


class JiraAssignRequest(BaseModel):
    account_id: Optional[str] = None


class JiraCommentCreate(BaseModel):
    body: str = Field(..., min_length=1, max_length=10000)


class JiraCommentResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    ticket_id: int
    jira_comment_id: Optional[str] = None
    author_display_name: str
    body: str
    source: str
    sync_state: str
    retry_count: int
    last_error: Optional[str] = None
    jira_created_at: Optional[datetime] = None
    created_at: datetime


class JiraTicketResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    incident_id: Optional[int] = None
    incident_code: Optional[str] = None
    incident_status: Optional[str] = None
    incident_severity: Optional[str] = None
    jira_issue_id: str
    jira_issue_key: str
    project_key: str
    jira_url: str
    summary: str
    description: Optional[str] = None
    issue_type: str
    status_name: str
    status_category: str
    board_column: str
    priority_name: str
    assignee_account_id: Optional[str] = None
    assignee_display_name: Optional[str] = None
    reporter_display_name: Optional[str] = None
    labels: List[str] = []
    sla_target_hours: int
    sla_due_at: Optional[datetime] = None
    sla_breached: bool = False
    sla_status: str = "ON_TRACK"
    jira_created_at: Optional[datetime] = None
    jira_updated_at: Optional[datetime] = None
    jira_resolved_at: Optional[datetime] = None
    last_synced_at: Optional[datetime] = None
    sync_status: str
    last_sync_error: Optional[str] = None
    pending_comments_count: int = 0


class JiraTicketDetailResponse(BaseModel):
    ticket: JiraTicketResponse
    comments: List[JiraCommentResponse] = []
    available_transitions: List[JiraTransitionOption] = []


class JiraTicketListResponse(BaseModel):
    configured: bool
    total: int
    limit: int
    offset: int
    last_synced_at: Optional[datetime] = None
    items: List[JiraTicketResponse]


class JiraSyncResultResponse(BaseModel):
    success: bool
    synced_count: int
    created_count: int
    updated_count: int
    incidents_updated: int
    pending_comments_retried: int
    pending_comments_succeeded: int
    partial_failures: List[str] = []
    last_synced_at: datetime
    message: str


class JiraSlaSummary(BaseModel):
    total_tracked: int
    on_track: int
    at_risk: int
    breached: int
    met_resolved: int
    compliance_percentage: Optional[float] = None


class JiraTrendItem(BaseModel):
    date: str
    created: int
    resolved: int


class JiraCountItem(BaseModel):
    name: str
    count: int


class JiraDashboardResponse(BaseModel):
    configured: bool
    configuration_error: Optional[str] = None
    project_key: Optional[str] = None
    base_url: Optional[str] = None
    last_synced_at: Optional[datetime] = None
    total_tickets: int
    open_tickets: int
    resolved_tickets: int
    linked_incidents_count: int
    partial_failure_count: int
    sla_summary: JiraSlaSummary
    created_vs_resolved: List[JiraTrendItem]
    priority_breakdown: List[JiraCountItem]
    assignee_workload: List[JiraCountItem]
    column_counts: Dict[str, int]


class JiraAssignableUserResponse(BaseModel):
    account_id: str
    display_name: str
    email_address: Optional[str] = None
    active: bool = True
