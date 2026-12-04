from typing import List
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.database.session import get_db
from app.models.rule import DetectionRule
from app.models.user import User
from app.schemas.alert import DetectionRuleResponse, DetectionRuleUpdate
from app.api.deps import get_current_user

router = APIRouter(prefix="/rules", tags=["Detection Rules"])


@router.get("", response_model=List[DetectionRuleResponse])
def list_detection_rules(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    """List all configured detection rules, thresholds, and playbooks."""
    rules = db.query(DetectionRule).order_by(DetectionRule.rule_code.asc()).all()
    return rules


@router.get("/{rule_code}", response_model=DetectionRuleResponse)
def get_detection_rule(
    rule_code: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    """Get single detection rule details."""
    rule = db.query(DetectionRule).filter(DetectionRule.rule_code == rule_code).first()
    if not rule:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Detection rule '{rule_code}' not found"
        )
    return rule


@router.patch("/{rule_code}", response_model=DetectionRuleResponse)
def update_detection_rule(
    rule_code: str,
    update_data: DetectionRuleUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    """Tune detection rule parameters (thresholds, time window, severity, toggle)."""
    rule = db.query(DetectionRule).filter(DetectionRule.rule_code == rule_code).first()
    if not rule:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Detection rule '{rule_code}' not found"
        )

    if update_data.is_enabled is not None:
        rule.is_enabled = update_data.is_enabled
    if update_data.threshold_count is not None:
        rule.threshold_count = update_data.threshold_count
    if update_data.time_window_seconds is not None:
        rule.time_window_seconds = update_data.time_window_seconds
    if update_data.severity is not None:
        rule.severity = update_data.severity.upper()

    db.commit()
    db.refresh(rule)
    return rule
