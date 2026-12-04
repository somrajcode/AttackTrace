import hmac
from typing import Optional, List, Dict, Any
from fastapi import APIRouter, Depends, HTTPException, Header, Query, Request, status
from sqlalchemy.orm import Session
from sqlalchemy import desc, or_

from app.core.config import settings
from app.database.session import get_db
from app.models.jira_ticket import JiraTicket, JiraComment
from app.models.user import User
from app.api.deps import get_current_user, require_admin
from app.schemas.jira import (
    JiraConfigStatusResponse,
    JiraConnectionTestResponse,
    JiraStatusMappingUpdate,
    JiraEscalateIncidentRequest,
    JiraTransitionOption,
    JiraTransitionRequest,
    JiraAssignRequest,
    JiraCommentCreate,
    JiraCommentResponse,
    JiraTicketResponse,
    JiraTicketDetailResponse,
    JiraTicketListResponse,
    JiraSyncResultResponse,
    JiraDashboardResponse,
    JiraAssignableUserResponse,
)
from app.services.jira.engine import JiraSyncEngine, compute_board_column
from app.services.jira.client import JiraApiError, JiraConfigError, JiraRateLimitError

router = APIRouter(prefix="/jira", tags=["Jira Cloud Integration"])


def _handle_jira_exception(exc: Exception):
    if isinstance(exc, JiraConfigError):
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=str(exc))
    if isinstance(exc, JiraRateLimitError):
        raise HTTPException(status_code=status.HTTP_429_TOO_MANY_REQUESTS, detail=str(exc))
    if isinstance(exc, JiraApiError):
        code = exc.status_code if exc.status_code and 400 <= exc.status_code < 500 else status.HTTP_502_BAD_GATEWAY
        raise HTTPException(status_code=code, detail=str(exc))
    if isinstance(exc, ValueError):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc))
    raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail="Unexpected Jira integration error")


@router.get("/config-status", response_model=JiraConfigStatusResponse)
def get_jira_config_status(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Return non-sensitive Jira Cloud configuration readiness status (tokens never exposed)."""
    engine = JiraSyncEngine(db)
    return engine.get_config_status()


@router.post("/test-connection", response_model=JiraConnectionTestResponse)
def test_jira_connection(
    db: Session = Depends(get_db),
    admin_user: User = Depends(require_admin),
):
    """Verify live authentication and project access against Atlassian Jira Cloud (Admin only)."""
    engine = JiraSyncEngine(db)
    return engine.test_connection(actor=admin_user)


@router.put("/status-mapping", response_model=Dict[str, str])
def update_jira_status_mapping(
    payload: JiraStatusMappingUpdate,
    db: Session = Depends(get_db),
    admin_user: User = Depends(require_admin),
):
    """Update configurable Jira workflow status to AttackTrace incident status mapping (Admin only)."""
    engine = JiraSyncEngine(db)
    try:
        return engine.update_status_mapping(payload.status_mapping, actor=admin_user)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))


@router.get("/dashboard", response_model=JiraDashboardResponse)
def get_jira_dashboard(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Return Jira Operations Dashboard metrics calculated from locally synchronized live Jira records."""
    engine = JiraSyncEngine(db)
    return engine.get_dashboard_metrics()


@router.get("/assignable-users", response_model=List[JiraAssignableUserResponse])
def get_assignable_users(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Retrieve assignable users directly from the configured Jira Cloud project."""
    engine = JiraSyncEngine(db)
    try:
        client = engine._build_client()
        project_key = (settings.JIRA_PROJECT_KEY or "").strip().upper()
        users_raw = client.get_assignable_users(project_key)
        return [
            JiraAssignableUserResponse(
                account_id=u.get("accountId"),
                display_name=u.get("displayName") or "Jira User",
                email_address=u.get("emailAddress"),
                active=u.get("active", True),
            )
            for u in users_raw
            if u.get("accountId")
        ]
    except Exception as exc:
        _handle_jira_exception(exc)


@router.get("/tickets", response_model=JiraTicketListResponse)
def list_jira_tickets(
    search: Optional[str] = None,
    board_column: Optional[str] = None,
    priority: Optional[str] = None,
    assignee: Optional[str] = None,
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """List locally synchronized Jira tickets with search, filtering, and pagination."""
    engine = JiraSyncEngine(db)
    cfg = engine.get_config_status()

    query = db.query(JiraTicket)
    if priority:
        query = query.filter(JiraTicket.priority_name.ilike(priority))
    if assignee:
        if assignee.lower() == "unassigned":
            query = query.filter(JiraTicket.assignee_display_name.is_(None))
        else:
            query = query.filter(JiraTicket.assignee_display_name.ilike(f"%{assignee}%"))
    if search:
        q = f"%{search}%"
        query = query.filter(
            or_(
                JiraTicket.jira_issue_key.ilike(q),
                JiraTicket.summary.ilike(q),
                JiraTicket.status_name.ilike(q),
                JiraTicket.assignee_display_name.ilike(q),
            )
        )

    all_matching = query.order_by(desc(JiraTicket.jira_updated_at), desc(JiraTicket.created_at)).all()
    if board_column:
        col_upper = board_column.strip().upper()
        all_matching = [
            t for t in all_matching
            if compute_board_column(t.status_name, t.status_category) == col_upper
        ]

    total = len(all_matching)
    paged = all_matching[offset: offset + limit]
    serialized = [engine.serialize_ticket(t) for t in paged]
    latest_sync = max((t.last_synced_at for t in all_matching if t.last_synced_at), default=None)

    return {
        "configured": cfg["configured"],
        "total": total,
        "limit": limit,
        "offset": offset,
        "last_synced_at": latest_sync,
        "items": serialized,
    }


@router.post("/escalate", response_model=Dict[str, Any])
def escalate_incident_to_jira(
    req: JiraEscalateIncidentRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Escalate an AttackTrace incident to a real Atlassian Jira Cloud issue (idempotent)."""
    engine = JiraSyncEngine(db)
    try:
        ticket, created = engine.escalate_incident(
            incident_id=req.incident_id,
            actor=current_user,
            issue_type=req.issue_type,
            priority=req.priority,
            assignee_account_id=req.assignee_account_id,
            additional_notes=req.additional_notes,
            labels=req.labels,
        )
        return {
            "created": created,
            "message": (
                f"Created live Jira issue {ticket.jira_issue_key}"
                if created
                else f"Incident already linked to existing Jira issue {ticket.jira_issue_key}"
            ),
            "ticket": engine.serialize_ticket(ticket),
        }
    except Exception as exc:
        _handle_jira_exception(exc)


@router.post("/sync", response_model=JiraSyncResultResponse)
def sync_jira_project(
    max_results: int = Query(50, ge=1, le=100),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Manually synchronize live issues from the configured Jira Cloud project and retry pending comments."""
    engine = JiraSyncEngine(db)
    try:
        return engine.sync_project_issues(actor=current_user, max_results=max_results)
    except Exception as exc:
        _handle_jira_exception(exc)


@router.get("/tickets/{ticket_key}", response_model=JiraTicketDetailResponse)
def get_jira_ticket_detail(
    ticket_key: str,
    refresh: bool = Query(False),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Retrieve a synchronized Jira ticket with live comments and available Jira workflow transitions."""
    engine = JiraSyncEngine(db)
    ticket = db.query(JiraTicket).filter(JiraTicket.jira_issue_key == ticket_key.upper()).first()
    if not ticket and not refresh:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Jira ticket {ticket_key} not found")

    transitions: List[Dict[str, str]] = []
    if refresh:
        try:
            ticket = engine.sync_single_ticket(ticket_key.upper(), actor=current_user)
        except Exception as exc:
            _handle_jira_exception(exc)

    if engine.get_config_status()["configured"]:
        try:
            transitions = engine.get_available_transitions(ticket.jira_issue_key)
        except (JiraConfigError, JiraApiError):
            transitions = []

    comments = (
        db.query(JiraComment)
        .filter(JiraComment.ticket_id == ticket.id)
        .order_by(JiraComment.created_at.asc())
        .all()
    )

    return {
        "ticket": engine.serialize_ticket(ticket),
        "comments": comments,
        "available_transitions": transitions,
    }


@router.get("/tickets/{ticket_key}/transitions", response_model=List[JiraTransitionOption])
def list_ticket_transitions(
    ticket_key: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Retrieve available Jira workflow transitions directly from Jira Cloud for a specific issue."""
    engine = JiraSyncEngine(db)
    try:
        return engine.get_available_transitions(ticket_key.upper())
    except Exception as exc:
        _handle_jira_exception(exc)


@router.post("/tickets/{ticket_key}/transition", response_model=JiraTicketResponse)
def transition_jira_ticket(
    ticket_key: str,
    req: JiraTransitionRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Execute an actual Jira workflow transition by transition ID and synchronize linked incident status."""
    engine = JiraSyncEngine(db)
    try:
        ticket = engine.transition_ticket(
            ticket_key=ticket_key.upper(),
            transition_id=req.transition_id,
            actor=current_user,
            comment=req.comment,
        )
        return engine.serialize_ticket(ticket)
    except Exception as exc:
        _handle_jira_exception(exc)


@router.post("/tickets/{ticket_key}/assign", response_model=JiraTicketResponse)
def assign_jira_ticket(
    ticket_key: str,
    req: JiraAssignRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Assign a Jira issue to a project user account ID via Jira Cloud REST API."""
    engine = JiraSyncEngine(db)
    try:
        ticket = engine.assign_ticket(
            ticket_key=ticket_key.upper(),
            account_id=req.account_id,
            actor=current_user,
        )
        return engine.serialize_ticket(ticket)
    except Exception as exc:
        _handle_jira_exception(exc)


@router.post("/tickets/{ticket_key}/comments", response_model=JiraCommentResponse)
def add_jira_ticket_comment(
    ticket_key: str,
    req: JiraCommentCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Post a real comment to Jira Cloud (or queue for retry if Jira Cloud is temporarily unreachable)."""
    engine = JiraSyncEngine(db)
    try:
        return engine.post_comment(
            ticket_key=ticket_key.upper(),
            body=req.body,
            author_name=current_user.full_name or current_user.username,
            source="ATTACKTRACE_ANALYST",
        )
    except Exception as exc:
        _handle_jira_exception(exc)


@router.post("/webhook", response_model=Dict[str, Any])
async def jira_cloud_webhook(
    request: Request,
    x_attacktrace_webhook_secret: Optional[str] = Header(default=None),
    db: Session = Depends(get_db),
):
    """
    Inbound Atlassian Jira Cloud webhook receiver.
    Requires JIRA_WEBHOOK_SECRET to be configured and matched via X-AttackTrace-Webhook-Secret header.
    """
    configured_secret = (settings.JIRA_WEBHOOK_SECRET or "").strip()
    if not configured_secret:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Jira webhook secret is not configured.",
        )

    if not x_attacktrace_webhook_secret or not hmac.compare_digest(
        x_attacktrace_webhook_secret, configured_secret
    ):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid webhook secret.",
        )

    payload = await request.json()
    engine = JiraSyncEngine(db)
    return engine.process_webhook(payload)
