from fastapi import APIRouter, HTTPException, status, Depends
from typing import List, Dict, Any, Optional
from sqlalchemy.orm import Session

from app.database.session import get_db
from app.models.alert import Alert
from app.models.user import User
from app.api.deps import get_current_user
from app.schemas.mitre import (
    MitreMatrixResponse,
    MitreCoverageSummary,
    MitreTechniqueDetail
)
from app.services.mitre.catalog import MitreCatalogService

router = APIRouter(prefix="/mitre", tags=["MITRE ATT&CK Matrix"])


@router.get("/matrix", response_model=MitreMatrixResponse)
def get_mitre_matrix(
    current_user: User = Depends(get_current_user)
):
    """Retrieve full MITRE ATT&CK enterprise matrix with coverage indicators."""
    return MitreCatalogService.get_matrix()


@router.get("/coverage-summary", response_model=MitreCoverageSummary)
def get_mitre_coverage_summary(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    """Get high-level ATT&CK coverage statistics and active alert technique mappings."""
    matrix = MitreCatalogService.get_matrix()
    
    # Query active alert tactics
    active_alerts = db.query(Alert).all()
    detected_tactics = sorted(list(set(a.mitre_tactic for a in active_alerts if a.mitre_tactic)))

    return MitreCoverageSummary(
        total_techniques=matrix["total_techniques"],
        covered_techniques=matrix["covered_techniques"],
        coverage_percentage=matrix["coverage_percentage"],
        detected_tactics=detected_tactics,
        active_alerts_count=len(active_alerts)
    )


@router.get("/techniques/{technique_id}", response_model=MitreTechniqueDetail)
def get_technique_detail(
    technique_id: str,
    current_user: User = Depends(get_current_user)
):
    """Retrieve in-depth details, data sources, and SOC guidance for a technique."""
    tech = MitreCatalogService.get_technique_by_id(technique_id)
    if not tech:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"MITRE Technique {technique_id} not found in catalog"
        )
    return tech
