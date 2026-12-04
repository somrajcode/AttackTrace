from fastapi import APIRouter, HTTPException, status, Depends, Query
from typing import Optional

from app.models.user import User
from app.api.deps import get_current_user
from app.schemas.kql import (
    KqlListResponse,
    KqlDetectionDetail
)
from app.services.kql.catalog import KqlCatalogService

router = APIRouter(prefix="/kql", tags=["Microsoft Sentinel KQL Repository"])


@router.get("", response_model=KqlListResponse)
def list_kql_detections(
    search: Optional[str] = None,
    table: Optional[str] = None,
    tactic: Optional[str] = None,
    severity: Optional[str] = None,
    current_user: User = Depends(get_current_user)
):
    """
    Search and retrieve Microsoft Sentinel KQL detection queries.
    Filter by keyword, target data table, MITRE tactic, or severity.
    """
    items = KqlCatalogService.get_all_detections(
        search=search,
        table=table,
        tactic=tactic,
        severity=severity
    )
    return {
        "total": len(items),
        "items": items,
        "available_tables": KqlCatalogService.get_available_tables(),
        "available_tactics": KqlCatalogService.get_available_tactics()
    }


@router.get("/{kql_id}", response_model=KqlDetectionDetail)
def get_kql_detection(
    kql_id: str,
    current_user: User = Depends(get_current_user)
):
    """Retrieve complete KQL query, false positive profile, and analyst guidance."""
    det = KqlCatalogService.get_detection_by_id(kql_id)
    if not det:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"KQL detection {kql_id} not found"
        )
    return det
