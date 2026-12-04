from typing import Optional, List
from fastapi import APIRouter, Depends, HTTPException, status, Query
from sqlalchemy.orm import Session
from sqlalchemy import desc

from app.database.session import get_db
from app.models.response import ResponseAction
from app.models.user import User
from app.api.deps import get_current_user
from app.schemas.response import (
    ResponseActionCreate,
    ResponseActionResponse,
    ResponseActionListResponse,
    RollbackRequest
)
from app.services.response.engine import ResponseEngine

router = APIRouter(prefix="/response", tags=["Incident Response Center"])


@router.post("/actions", response_model=ResponseActionResponse)
def execute_response_action(
    action_in: ResponseActionCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    """
    Execute a simulated SOC containment or remediation action.
    Supports ISOLATE_HOST, DISABLE_ACCOUNT, REVOKE_SESSIONS, BLOCK_IP, COLLECT_FORENSICS.
    """
    engine = ResponseEngine(db)
    try:
        action = engine.execute_action(
            action_type=action_in.action_type,
            target_identifier=action_in.target_identifier,
            executed_by=current_user,
            incident_id=action_in.incident_id,
            execution_notes=action_in.execution_notes,
            parameters=action_in.parameters
        )
        return action
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))


@router.get("/actions", response_model=ResponseActionListResponse)
def list_response_actions(
    status_filter: Optional[str] = Query(None, alias="status"),
    action_type: Optional[str] = None,
    incident_id: Optional[int] = None,
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    """List response actions history with active containment tracking."""
    query = db.query(ResponseAction)

    if status_filter:
        query = query.filter(ResponseAction.status == status_filter.upper())
    if action_type:
        query = query.filter(ResponseAction.action_type == action_type.upper())
    if incident_id:
        query = query.filter(ResponseAction.incident_id == incident_id)

    total = query.count()
    items = query.order_by(desc(ResponseAction.executed_at)).offset(offset).limit(limit).all()

    # Calculate active containment rosters
    active_actions = (
        db.query(ResponseAction)
        .filter(ResponseAction.status == "EXECUTED")
        .all()
    )

    isolated_hosts = list(set(
        a.target_identifier for a in active_actions if a.action_type == "ISOLATE_HOST"
    ))
    disabled_users = list(set(
        a.target_identifier for a in active_actions if a.action_type == "DISABLE_ACCOUNT"
    ))
    blocked_ips = list(set(
        a.target_identifier for a in active_actions if a.action_type == "BLOCK_IP"
    ))

    return {
        "total": total,
        "items": items,
        "active_containments_count": len(isolated_hosts) + len(disabled_users) + len(blocked_ips),
        "active_isolated_hosts": sorted(isolated_hosts),
        "active_disabled_users": sorted(disabled_users),
        "active_blocked_ips": sorted(blocked_ips),
    }


@router.post("/actions/{action_id}/rollback", response_model=ResponseActionResponse)
def rollback_response_action(
    action_id: int,
    rollback_in: Optional[RollbackRequest] = None,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    """Roll back / undo a previously executed containment action."""
    action = db.query(ResponseAction).filter(ResponseAction.id == action_id).first()
    if not action:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Response action {action_id} not found"
        )

    engine = ResponseEngine(db)
    try:
        reason = rollback_in.reason if rollback_in else None
        updated_action = engine.rollback_action(action, current_user, reason)
        return updated_action
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))


@router.delete("/clear", response_model=dict)
def clear_response_actions(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    """Clear all response action records (convenience for lab reset)."""
    count = db.query(ResponseAction).delete()
    db.commit()
    return {"message": f"Successfully cleared {count} response actions"}
