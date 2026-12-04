from typing import List, Optional, Dict, Any
from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session
from sqlalchemy import desc, or_

from app.database.session import get_db
from app.models.user import User
from app.models.threat_intel import ThreatIndicator, CisaKevEntry
from app.api.deps import get_current_user, require_admin
from app.schemas.threat_intel import (
    IndicatorLookupRequest,
    IndicatorLookupResponse,
    ThreatIndicatorResponse,
    ThreatIntelOverviewResponse,
    ThreatProviderStatusItem,
    CisaKevEntryResponse,
    ThreatPulseResponse,
    OtxStatusResponse,
    OtxConfigUpdateRequest,
    EventMatchRelevanceUpdate,
)
from app.services.threat_intel.engine import ThreatIntelEngine
from app.services.threat_intel.enricher import EventEnrichmentService
from app.services.threat_intel.base import (
    IndicatorValidationError,
    PrivateIndicatorExcludedError,
    ThreatProviderError,
)

router = APIRouter(prefix="/threat-intel", tags=["Threat Intelligence"])


@router.get("/overview", response_model=ThreatIntelOverviewResponse)
def get_threat_intel_overview(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Return aggregate threat intelligence metrics, provider statuses, and recent indicators."""
    engine = ThreatIntelEngine(db)
    return engine.get_overview()


@router.get("/providers", response_model=List[ThreatProviderStatusItem])
def list_threat_intel_providers(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Return safe configuration and sync status for OTX, AbuseIPDB, URLhaus, and CISA KEV."""
    engine = ThreatIntelEngine(db)
    return engine.get_provider_statuses()


@router.post("/providers/{provider_name}/test", response_model=Dict[str, Any])
def test_threat_intel_provider(
    provider_name: str,
    db: Session = Depends(get_db),
    admin_user: User = Depends(require_admin),
):
    """Test live connection to a configured external threat intelligence provider (Admin only)."""
    engine = ThreatIntelEngine(db)
    try:
        return engine.test_provider(provider_name.lower(), actor=admin_user)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc))


@router.post("/lookup", response_model=IndicatorLookupResponse)
def lookup_indicator(
    req: IndicatorLookupRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """
    Validate and enrich an indicator (IPv4, IPv6, domain, URL, file hash, or CVE) across configured providers.
    Private/loopback/reserved IPs are excluded before any external lookup occurs.
    """
    engine = ThreatIntelEngine(db)
    try:
        return engine.lookup_indicator(
            raw_value=req.value,
            explicit_type=req.indicator_type,
            force_refresh=req.force_refresh,
            actor=current_user,
        )
    except PrivateIndicatorExcludedError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))
    except IndicatorValidationError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc))


@router.get("/indicators", response_model=Dict[str, Any])
def list_indicators(
    search: Optional[str] = None,
    indicator_type: Optional[str] = None,
    matches_only: bool = False,
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Search locally stored threat indicators and their provider enrichment history."""
    engine = ThreatIntelEngine(db)
    query = db.query(ThreatIndicator)

    if indicator_type:
        query = query.filter(ThreatIndicator.indicator_type == indicator_type.lower())
    if matches_only:
        query = query.filter(ThreatIndicator.match_count > 0)
    if search:
        query = query.filter(ThreatIndicator.indicator_value.ilike(f"%{search}%"))

    total = query.count()
    rows = query.order_by(desc(ThreatIndicator.updated_at)).offset(offset).limit(limit).all()

    return {
        "total": total,
        "limit": limit,
        "offset": offset,
        "items": [engine.serialize_indicator(r) for r in rows],
    }


@router.post("/sync/otx-pulses", response_model=Dict[str, Any])
def sync_otx_pulses(
    limit: int = Query(20, ge=1, le=50),
    max_pages: int = Query(3, ge=1, le=10),
    full_sync: bool = Query(False),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Retrieve subscribed AlienVault OTX pulses (paginated + incremental) and index pulses & indicators locally."""
    engine = ThreatIntelEngine(db)
    try:
        return engine.sync_otx_pulses(limit=limit, max_pages=max_pages, full_sync=full_sync, actor=current_user)
    except ThreatProviderError as exc:
        code = exc.status_code if exc.status_code and 400 <= exc.status_code < 500 else status.HTTP_503_SERVICE_UNAVAILABLE
        raise HTTPException(status_code=code, detail=str(exc))


@router.get("/otx/status", response_model=OtxStatusResponse)
def get_otx_integration_status(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Return AlienVault OTX connection state, sync metrics, and base URL (never returns API key)."""
    return ThreatIntelEngine(db).get_otx_status()


@router.patch("/otx/config", response_model=OtxStatusResponse)
def update_otx_integration_config(
    req: OtxConfigUpdateRequest,
    db: Session = Depends(get_db),
    admin_user: User = Depends(require_admin),
):
    """Enable or disable AlienVault OTX threat intelligence queries cleanly (Admin only)."""
    return ThreatIntelEngine(db).set_otx_enabled(enabled=req.enabled, actor=admin_user)


@router.get("/pulses", response_model=Dict[str, Any])
def list_otx_pulses(
    search: Optional[str] = None,
    limit: int = Query(25, ge=1, le=100),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """List locally normalized AlienVault OTX threat pulses with tags, TLP, and external references."""
    res = ThreatIntelEngine(db).list_pulses(search=search, limit=limit, offset=offset)
    return {
        "total": res["total"],
        "limit": res["limit"],
        "offset": res["offset"],
        "items": [ThreatPulseResponse.model_validate(p) for p in res["items"]],
    }


@router.get("/pulses/{pulse_id}", response_model=Dict[str, Any])
def get_otx_pulse_detail(
    pulse_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Fetch complete pulse metadata, tags, external references, and associated indicators."""
    detail = ThreatIntelEngine(db).get_pulse_detail(pulse_id)
    if not detail:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"OTX pulse '{pulse_id}' not found.")
    return detail


@router.get("/matches", response_model=Dict[str, Any])
def list_recent_event_matches(
    limit: int = Query(30, ge=1, le=100),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """List recent security event indicator matches with OTX attribution and analyst relevance status."""
    return EventEnrichmentService(db).list_recent_matches(limit=limit, offset=offset)


@router.patch("/event-matches/{link_id}", response_model=Dict[str, Any])
def update_event_match_relevance(
    link_id: int,
    req: EventMatchRelevanceUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Allow analysts to record whether a Threat Intel / OTX indicator match is relevant to an event or incident."""
    try:
        return EventEnrichmentService(db).update_match_relevance(
            link_id=link_id,
            analyst_relevance=req.analyst_relevance,
            relevance_notes=req.relevance_notes,
            actor=current_user,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc))


@router.post("/sync/cisa-kev", response_model=Dict[str, Any])
def sync_cisa_kev(
    force: bool = Query(False),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Synchronize the CISA Known Exploited Vulnerabilities (KEV) public catalog conditionally."""
    engine = ThreatIntelEngine(db)
    try:
        return engine.sync_cisa_kev(force=force, actor=current_user)
    except ThreatProviderError as exc:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=str(exc))


@router.get("/cisa-kev", response_model=Dict[str, Any])
def search_cisa_kev(
    search: Optional[str] = None,
    limit: int = Query(25, ge=1, le=100),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Search the locally indexed CISA KEV vulnerability catalog."""
    query = db.query(CisaKevEntry)
    if search:
        q = f"%{search}%"
        query = query.filter(
            or_(
                CisaKevEntry.cve_id.ilike(q),
                CisaKevEntry.vendor_project.ilike(q),
                CisaKevEntry.product.ilike(q),
                CisaKevEntry.vulnerability_name.ilike(q),
            )
        )
    total = query.count()
    items = query.order_by(desc(CisaKevEntry.date_added)).offset(offset).limit(limit).all()
    return {
        "total": total,
        "limit": limit,
        "offset": offset,
        "items": [CisaKevEntryResponse.model_validate(i) for i in items],
    }


@router.post("/enrich-events", response_model=Dict[str, Any])
def enrich_pending_security_events(
    limit: int = Query(50, ge=1, le=200),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Extract and enrich public indicators from un-checked security events using configured providers."""
    svc = EventEnrichmentService(db)
    return svc.enrich_pending_events(limit=limit)
