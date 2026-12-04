from typing import List, Dict, Any
from fastapi import APIRouter, Depends, HTTPException, status, Response
from sqlalchemy.orm import Session
from sqlalchemy import desc

from app.database.session import get_db
from app.models.incident import Incident
from app.models.user import User
from app.api.deps import get_current_user
from app.services.reporting.pdf_generator import IncidentPdfReportGenerator
from app.services.reporting.markdown_generator import IncidentMarkdownReportGenerator

router = APIRouter(prefix="/reports", tags=["Incident Reports"])


@router.get("/list", response_model=List[Dict[str, Any]])
def list_reportable_incidents(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    """Retrieve list of incidents available for report generation."""
    incidents = db.query(Incident).order_by(desc(Incident.created_at)).all()
    results = []
    for inc in incidents:
        results.append({
            "id": inc.id,
            "incident_code": inc.incident_code,
            "title": inc.title,
            "severity": inc.severity,
            "status": inc.status,
            "risk_score": inc.risk_score,
            "primary_user": inc.primary_user,
            "primary_host": inc.primary_host,
            "primary_ip": inc.primary_ip,
            "created_at": inc.created_at.isoformat() if inc.created_at else None,
        })
    return results


@router.get("/incidents/{incident_id}/pdf")
def download_incident_pdf_report(
    incident_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    """
    Generate and stream a publication-grade PDF incident report.
    Returns binary PDF stream with attachment content-disposition.
    """
    incident = db.query(Incident).filter(Incident.id == incident_id).first()
    if not incident:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Incident {incident_id} not found"
        )

    generator = IncidentPdfReportGenerator(db)
    pdf_bytes = generator.generate(incident)

    filename = f"AttackTrace-Report-{incident.incident_code}.pdf"
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "Access-Control-Expose-Headers": "Content-Disposition"
        }
    )


@router.get("/incidents/{incident_id}/markdown", response_model=Dict[str, Any])
def get_incident_markdown_report(
    incident_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    """
    Generate structured Markdown incident report suitable for clipboard copy or wiki export.
    """
    incident = db.query(Incident).filter(Incident.id == incident_id).first()
    if not incident:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Incident {incident_id} not found"
        )

    generator = IncidentMarkdownReportGenerator(db)
    markdown_text = generator.generate(incident)

    return {
        "incident_id": incident.id,
        "incident_code": incident.incident_code,
        "title": incident.title,
        "markdown": markdown_text
    }
