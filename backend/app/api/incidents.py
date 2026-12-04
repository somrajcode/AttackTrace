from typing import Optional, List
from fastapi import APIRouter, Depends, HTTPException, status, Query
from sqlalchemy.orm import Session
from sqlalchemy import or_, desc

from app.database.session import get_db
from app.models.incident import Incident, IncidentEvent, InvestigationNote
from app.models.event import SecurityEvent
from app.models.alert import Alert
from app.models.jira_ticket import JiraTicket
from app.models.user import User
from app.schemas.incident import (
    IncidentResponse,
    IncidentDetailResponse,
    IncidentListResponse,
    IncidentUpdate,
    TimelineNode,
    InvestigationNoteCreate,
    InvestigationNoteResponse,
    CorrelateResponse
)
from app.schemas.investigation import IncidentAssessmentResponse
from app.services.correlation.engine import CorrelationEngine
from app.services.correlation.timeline import AttackStoryBuilder
from app.services.investigation.decision_engine import IncidentDecisionEngine
from app.api.deps import get_current_user

router = APIRouter(prefix="/incidents", tags=["Security Incidents"])


@router.get("", response_model=IncidentListResponse)
def list_incidents(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
    limit: int = Query(25, ge=1, le=100),
    offset: int = Query(0, ge=0),
    search: Optional[str] = None,
    severity: Optional[str] = None,
    status_filter: Optional[str] = Query(None, alias="status")
):
    """Retrieve paginated security incidents with search and filter capabilities."""
    query = db.query(Incident)

    if severity:
        query = query.filter(Incident.severity == severity.upper())
    if status_filter:
        query = query.filter(Incident.status == status_filter.upper())

    if search:
        search_filter = or_(
            Incident.incident_code.ilike(f"%{search}%"),
            Incident.title.ilike(f"%{search}%"),
            Incident.primary_user.ilike(f"%{search}%"),
            Incident.primary_host.ilike(f"%{search}%"),
            Incident.primary_ip.ilike(f"%{search}%"),
            Incident.description.ilike(f"%{search}%"),
        )
        query = query.filter(search_filter)

    total = query.count()
    incidents = query.order_by(desc(Incident.risk_score), desc(Incident.first_seen_at)).offset(offset).limit(limit).all()

    items = []
    for inc in incidents:
        alert_count = db.query(Alert).filter(Alert.incident_id == inc.id).count()
        event_count = db.query(IncidentEvent).filter(IncidentEvent.incident_id == inc.id).count()
        jira_ticket = db.query(JiraTicket).filter(JiraTicket.incident_id == inc.id).first()
        inc_dict = {
            "id": inc.id,
            "incident_code": inc.incident_code,
            "title": inc.title,
            "description": inc.description,
            "severity": inc.severity,
            "status": inc.status,
            "risk_score": inc.risk_score,
            "confidence_level": inc.confidence_level,
            "primary_user": inc.primary_user,
            "primary_host": inc.primary_host,
            "primary_ip": inc.primary_ip,
            "mitre_tactics": inc.mitre_tactics or [],
            "mitre_techniques": inc.mitre_techniques or [],
            "first_seen_at": inc.first_seen_at,
            "last_seen_at": inc.last_seen_at,
            "closed_at": inc.closed_at,
            "assigned_to_id": inc.assigned_to_id,
            "summary_assessment": inc.summary_assessment,
            "created_at": inc.created_at,
            "correlated_alert_count": alert_count,
            "correlated_event_count": event_count,
            "jira_issue_key": jira_ticket.jira_issue_key if jira_ticket else None,
            "jira_status_name": jira_ticket.status_name if jira_ticket else None,
            "jira_url": jira_ticket.jira_url if jira_ticket else None,
        }
        items.append(inc_dict)

    return {
        "items": items,
        "total": total,
        "limit": limit,
        "offset": offset
    }


@router.get("/{incident_id}", response_model=IncidentDetailResponse)
def get_incident_detail(
    incident_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    """Retrieve full incident details, timeline nodes, investigation notes, and correlated events."""
    incident = db.query(Incident).filter(Incident.id == incident_id).first()
    if not incident:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Incident with ID {incident_id} not found"
        )

    # Reconstruct Attack Story Timeline
    timeline_builder = AttackStoryBuilder(db)
    timeline_nodes = timeline_builder.build_timeline(incident.id)

    # Fetch notes
    notes = db.query(InvestigationNote).filter(
        InvestigationNote.incident_id == incident.id
    ).order_by(InvestigationNote.created_at.asc()).all()

    # Fetch evidence events
    inc_events = db.query(IncidentEvent).filter(
        IncidentEvent.incident_id == incident.id
    ).all()
    event_ids = [ie.event_id for ie in inc_events]
    evidence_events = db.query(SecurityEvent).filter(SecurityEvent.id.in_(event_ids)).all()

    alert_count = db.query(Alert).filter(Alert.incident_id == incident.id).count()
    event_count = len(evidence_events)
    jira_ticket = db.query(JiraTicket).filter(JiraTicket.incident_id == incident.id).first()

    incident_dict = {
        "id": incident.id,
        "incident_code": incident.incident_code,
        "title": incident.title,
        "description": incident.description,
        "severity": incident.severity,
        "status": incident.status,
        "risk_score": incident.risk_score,
        "confidence_level": incident.confidence_level,
        "primary_user": incident.primary_user,
        "primary_host": incident.primary_host,
        "primary_ip": incident.primary_ip,
        "mitre_tactics": incident.mitre_tactics or [],
        "mitre_techniques": incident.mitre_techniques or [],
        "first_seen_at": incident.first_seen_at,
        "last_seen_at": incident.last_seen_at,
        "closed_at": incident.closed_at,
        "assigned_to_id": incident.assigned_to_id,
        "summary_assessment": incident.summary_assessment,
        "created_at": incident.created_at,
        "correlated_alert_count": alert_count,
        "correlated_event_count": event_count,
        "jira_issue_key": jira_ticket.jira_issue_key if jira_ticket else None,
        "jira_status_name": jira_ticket.status_name if jira_ticket else None,
        "jira_url": jira_ticket.jira_url if jira_ticket else None,
    }

    return {
        "incident": incident_dict,
        "timeline_nodes": timeline_nodes,
        "notes": notes,
        "evidence_events": evidence_events
    }


@router.get("/{incident_id}/timeline", response_model=List[TimelineNode])
def get_incident_timeline(
    incident_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    """Retrieve only the reconstructed attack story timeline nodes for an incident."""
    timeline_builder = AttackStoryBuilder(db)
    nodes = timeline_builder.build_timeline(incident_id)
    return nodes


@router.get("/{incident_id}/enrichments", response_model=List[dict])
def get_incident_threat_intel(
    incident_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Retrieve provider-attributed threat intelligence indicators associated with this incident."""
    from app.services.threat_intel.enricher import EventEnrichmentService
    return EventEnrichmentService(db).get_incident_enrichments(incident_id)


@router.post("/correlate", response_model=CorrelateResponse)
def trigger_correlation(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    """Execute the entity-pivot correlation engine to group alerts into incidents."""
    engine = CorrelationEngine(db)
    result = engine.run_correlation()
    return result


@router.patch("/{incident_id}", response_model=IncidentResponse)
def update_incident(
    incident_id: int,
    patch: IncidentUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    """Update incident status, severity, assignment, or summary assessment."""
    incident = db.query(Incident).filter(Incident.id == incident_id).first()
    if not incident:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Incident with ID {incident_id} not found"
        )

    if patch.status is not None:
        incident.status = patch.status.upper()
    if patch.severity is not None:
        incident.severity = patch.severity.upper()
    if patch.assigned_to_id is not None:
        incident.assigned_to_id = patch.assigned_to_id
    if patch.summary_assessment is not None:
        incident.summary_assessment = patch.summary_assessment

    db.commit()
    db.refresh(incident)

    alert_count = db.query(Alert).filter(Alert.incident_id == incident.id).count()
    event_count = db.query(IncidentEvent).filter(IncidentEvent.incident_id == incident.id).count()
    jira_ticket = db.query(JiraTicket).filter(JiraTicket.incident_id == incident.id).first()

    inc_dict = {
        "id": incident.id,
        "incident_code": incident.incident_code,
        "title": incident.title,
        "description": incident.description,
        "severity": incident.severity,
        "status": incident.status,
        "risk_score": incident.risk_score,
        "confidence_level": incident.confidence_level,
        "primary_user": incident.primary_user,
        "primary_host": incident.primary_host,
        "primary_ip": incident.primary_ip,
        "mitre_tactics": incident.mitre_tactics or [],
        "mitre_techniques": incident.mitre_techniques or [],
        "first_seen_at": incident.first_seen_at,
        "last_seen_at": incident.last_seen_at,
        "closed_at": incident.closed_at,
        "assigned_to_id": incident.assigned_to_id,
        "summary_assessment": incident.summary_assessment,
        "created_at": incident.created_at,
        "correlated_alert_count": alert_count,
        "correlated_event_count": event_count,
        "jira_issue_key": jira_ticket.jira_issue_key if jira_ticket else None,
        "jira_status_name": jira_ticket.status_name if jira_ticket else None,
        "jira_url": jira_ticket.jira_url if jira_ticket else None,
    }
    return inc_dict


@router.post("/{incident_id}/notes", response_model=InvestigationNoteResponse)
def add_investigation_note(
    incident_id: int,
    note_in: InvestigationNoteCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    """Add a structured analyst investigation note or finding to an incident."""
    incident = db.query(Incident).filter(Incident.id == incident_id).first()
    if not incident:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Incident with ID {incident_id} not found"
        )

    note = InvestigationNote(
        incident_id=incident.id,
        author_id=current_user.id,
        author_name=current_user.full_name or current_user.username,
        content=note_in.content,
        tag=note_in.tag.upper()
    )
    db.add(note)
    db.commit()
    db.refresh(note)
    return note


@router.get("/{incident_id}/assessment", response_model=IncidentAssessmentResponse)
def get_incident_assessment(
    incident_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    """
    Deterministic SOC Analyst Decision Assistant.
    Evaluates what happened, why generated, supporting evidence, missing telemetry gaps,
    recommended response actions, and disposition recommendations.
    """
    incident = db.query(Incident).filter(Incident.id == incident_id).first()
    if not incident:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Incident with ID {incident_id} not found"
        )

    decision_engine = IncidentDecisionEngine(db)
    assessment = decision_engine.assess_incident(incident)
    return assessment


@router.post("/{incident_id}/generate-summary", response_model=dict)
def generate_incident_summary(
    incident_id: int,
    save_as_note: bool = Query(False),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    """
    Generate a formatted analyst handoff summary / ticket description.
    Optionally auto-saves as an investigation note.
    """
    incident = db.query(Incident).filter(Incident.id == incident_id).first()
    if not incident:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Incident with ID {incident_id} not found"
        )

    decision_engine = IncidentDecisionEngine(db)
    assessment = decision_engine.assess_incident(incident)
    
    # Update incident summary_assessment column
    incident.summary_assessment = assessment.what_happened
    
    if save_as_note:
        note = InvestigationNote(
            incident_id=incident.id,
            author_id=current_user.id,
            author_name="AttackTrace Assistant",
            content=assessment.handoff_markdown,
            tag="RESOLUTION"
        )
        db.add(note)

    db.commit()
    return {
        "incident_code": incident.incident_code,
        "summary": assessment.what_happened,
        "markdown": assessment.handoff_markdown,
        "saved_as_note": save_as_note
    }


@router.delete("/clear", response_model=dict)
def clear_all_incidents(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    """Clear all incidents and correlated events (lab reset convenience)."""
    count = db.query(Incident).delete()
    db.commit()
    return {"message": f"Successfully cleared {count} incidents"}
