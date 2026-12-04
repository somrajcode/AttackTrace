from typing import Optional, List
from fastapi import APIRouter, Depends, HTTPException, status, Query
from sqlalchemy.orm import Session
from sqlalchemy import or_, desc

from app.database.session import get_db
from app.models.alert import Alert
from app.models.event import SecurityEvent
from app.models.user import User
from app.schemas.alert import AlertResponse, AlertListResponse, RunDetectionsResponse
from app.services.detection.engine import DetectionEngine
from app.api.deps import get_current_user

router = APIRouter(prefix="/alerts", tags=["Detection Alerts"])


@router.get("", response_model=AlertListResponse)
def list_alerts(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
    limit: int = Query(25, ge=1, le=100),
    offset: int = Query(0, ge=0),
    search: Optional[str] = None,
    severity: Optional[str] = None,
    mitre_tactic: Optional[str] = None
):
    """Retrieve paginated detection alerts with search and filter capabilities."""
    query = db.query(Alert)

    if severity:
        query = query.filter(Alert.severity == severity.upper())
    if mitre_tactic:
        query = query.filter(Alert.mitre_tactic.ilike(f"%{mitre_tactic}%"))

    if search:
        search_filter = or_(
            Alert.title.ilike(f"%{search}%"),
            Alert.rule_code.ilike(f"%{search}%"),
            Alert.primary_user.ilike(f"%{search}%"),
            Alert.primary_host.ilike(f"%{search}%"),
            Alert.primary_ip.ilike(f"%{search}%"),
            Alert.mitre_technique_id.ilike(f"%{search}%"),
            Alert.mitre_technique_name.ilike(f"%{search}%"),
        )
        query = query.filter(search_filter)

    total = query.count()
    items = query.order_by(desc(Alert.timestamp)).offset(offset).limit(limit).all()

    return {
        "items": items,
        "total": total,
        "limit": limit,
        "offset": offset
    }


@router.get("/{alert_id}")
def get_alert_detail(
    alert_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    """Retrieve full details of an alert, including its triggering security events."""
    alert = db.query(Alert).filter(Alert.id == alert_id).first()
    if not alert:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Alert with ID {alert_id} not found"
        )

    # Fetch corresponding triggering events
    trigger_events = []
    if alert.triggering_event_ids:
        trigger_events = db.query(SecurityEvent).filter(
            SecurityEvent.id.in_(alert.triggering_event_ids)
        ).all()

    return {
        "alert": alert,
        "triggering_events": trigger_events
    }


@router.post("/run-detections", response_model=RunDetectionsResponse)
def trigger_detection_evaluation(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    """
    Run the deterministic detection engine over stored security events.
    Evaluates enabled rules, applies sliding-window logic, and persists alerts.
    """
    engine = DetectionEngine(db)
    result = engine.evaluate_all()
    return result


@router.delete("/clear", response_model=dict)
def clear_all_alerts(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    """Clear all alerts from the database (lab reset convenience)."""
    count = db.query(Alert).delete()
    db.commit()
    return {"message": f"Successfully cleared {count} alerts"}
