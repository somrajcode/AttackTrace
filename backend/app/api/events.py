import json
import csv
import io
from typing import Optional, List
from fastapi import APIRouter, Depends, HTTPException, status, UploadFile, File, Query
from sqlalchemy.orm import Session
from sqlalchemy import or_, desc

from app.database.session import get_db
from app.models.event import SecurityEvent
from app.models.user import User
from app.schemas.event import (
    SecurityEventResponse,
    EventListResponse,
    IngestStatsResponse
)
from app.services.ingestion.normalizer import normalize_event
from app.services.ingestion.sample_generator import generate_baseline_events
from app.services.threat_intel.enricher import EventEnrichmentService
from app.api.deps import get_current_user

router = APIRouter(prefix="/events", tags=["Security Events"])


@router.get("", response_model=EventListResponse)
def list_events(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
    limit: int = Query(25, ge=1, le=100),
    offset: int = Query(0, ge=0),
    search: Optional[str] = None,
    source_type: Optional[str] = None,
    category: Optional[str] = None,
    severity: Optional[str] = None
):
    """Retrieve paginated normalized security events with multi-field search and filters."""
    query = db.query(SecurityEvent)

    if source_type:
        query = query.filter(SecurityEvent.source_type == source_type)
    if category:
        query = query.filter(SecurityEvent.event_category == category)
    if severity:
        query = query.filter(SecurityEvent.severity == severity.upper())

    if search:
        search_filter = or_(
            SecurityEvent.username.ilike(f"%{search}%"),
            SecurityEvent.hostname.ilike(f"%{search}%"),
            SecurityEvent.source_ip.ilike(f"%{search}%"),
            SecurityEvent.destination_ip.ilike(f"%{search}%"),
            SecurityEvent.process_name.ilike(f"%{search}%"),
            SecurityEvent.process_command_line.ilike(f"%{search}%"),
            SecurityEvent.event_id_code.ilike(f"%{search}%"),
            SecurityEvent.event_description.ilike(f"%{search}%"),
        )
        query = query.filter(search_filter)

    total = query.count()
    items = query.order_by(desc(SecurityEvent.timestamp)).offset(offset).limit(limit).all()

    return {
        "items": items,
        "total": total,
        "limit": limit,
        "offset": offset
    }


@router.get("/{event_id}", response_model=SecurityEventResponse)
def get_event(
    event_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    """Retrieve full details of a specific security event, preserving raw payload and attached threat intel."""
    event = db.query(SecurityEvent).filter(SecurityEvent.id == event_id).first()
    if not event:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Security event with ID {event_id} not found"
        )
    enrichments = EventEnrichmentService(db).get_event_enrichments(event.id)
    resp = SecurityEventResponse.model_validate(event).model_dump()
    resp["threat_intel_enrichments"] = enrichments
    return resp


@router.post("/ingest/file", response_model=IngestStatsResponse)
async def ingest_telemetry_file(
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    """
    Ingest a telemetry file (JSON array or CSV) into the normalized security events store.
    Validates structure and normalizes timestamps and entities.
    """
    contents = await file.read()
    filename = file.filename.lower() if file.filename else ""
    raw_records: List[dict] = []
    errors: List[str] = []

    try:
        if filename.endswith(".json") or file.content_type == "application/json":
            data = json.loads(contents.decode("utf-8"))
            if isinstance(data, list):
                raw_records = data
            elif isinstance(data, dict):
                raw_records = [data]
            else:
                raise ValueError("JSON file must contain an object or an array of objects")
        elif filename.endswith(".csv") or file.content_type == "text/csv":
            stream = io.StringIO(contents.decode("utf-8"))
            reader = csv.DictReader(stream)
            raw_records = list(reader)
        else:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Unsupported file format. Please upload a .json or .csv telemetry file."
            )
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Failed to parse upload: {str(e)}"
        )

    ingested_count = 0
    for idx, item in enumerate(raw_records):
        try:
            normalized = normalize_event(item)
            event_obj = SecurityEvent(
                timestamp=normalized.timestamp,
                source_type=normalized.source_type,
                event_category=normalized.event_category,
                event_id_code=normalized.event_id_code,
                username=normalized.username,
                hostname=normalized.hostname,
                source_ip=normalized.source_ip,
                destination_ip=normalized.destination_ip,
                destination_port=normalized.destination_port,
                process_name=normalized.process_name,
                process_command_line=normalized.process_command_line,
                parent_process_name=normalized.parent_process_name,
                event_description=normalized.event_description,
                severity=normalized.severity,
                is_simulated=normalized.is_simulated,
                raw_payload=normalized.raw_payload
            )
            db.add(event_obj)
            ingested_count += 1
        except Exception as err:
            errors.append(f"Row {idx}: {str(err)}")

    db.commit()

    return {
        "total_received": len(raw_records),
        "total_ingested": ingested_count,
        "total_duplicates_or_skipped": len(raw_records) - ingested_count,
        "errors": errors[:10]  # Return at most first 10 errors
    }


@router.post("/seed-sample-data", response_model=IngestStatsResponse)
def seed_sample_telemetry(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    """
    Generate and ingest 130+ realistic demonstration events into the database.
    Includes normal enterprise baseline logs and multi-stage simulated attack threads.
    """
    sample_records = generate_baseline_events()
    ingested_count = 0

    for item in sample_records:
        normalized = normalize_event(item)
        event_obj = SecurityEvent(
            timestamp=normalized.timestamp,
            source_type=normalized.source_type,
            event_category=normalized.event_category,
            event_id_code=normalized.event_id_code,
            username=normalized.username,
            hostname=normalized.hostname,
            source_ip=normalized.source_ip,
            destination_ip=normalized.destination_ip,
            destination_port=normalized.destination_port,
            process_name=normalized.process_name,
            process_command_line=normalized.process_command_line,
            parent_process_name=normalized.parent_process_name,
            event_description=normalized.event_description,
            severity=normalized.severity,
            is_simulated=normalized.is_simulated,
            raw_payload=normalized.raw_payload
        )
        db.add(event_obj)
        ingested_count += 1

    db.commit()

    return {
        "total_received": len(sample_records),
        "total_ingested": ingested_count,
        "total_duplicates_or_skipped": 0,
        "errors": []
    }


@router.delete("/clear", response_model=dict)
def clear_events(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    """Clear all simulated events from the database (lab reset convenience)."""
    deleted = db.query(SecurityEvent).filter(SecurityEvent.is_simulated == True).delete()
    db.commit()
    return {"message": f"Successfully cleared {deleted} simulated security events"}
