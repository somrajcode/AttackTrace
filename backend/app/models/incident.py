from datetime import datetime, timezone
import uuid
from sqlalchemy import Column, Integer, String, Boolean, DateTime, Text, JSON, ForeignKey
from sqlalchemy.orm import relationship
from app.database.session import Base


class Incident(Base):
    __tablename__ = "incidents"

    id = Column(Integer, primary_key=True, index=True)
    incident_code = Column(String(50), unique=True, index=True, nullable=False)  # e.g., INC-2026-001
    title = Column(String(250), nullable=False)
    description = Column(Text, nullable=False)
    severity = Column(String(20), index=True, nullable=False)  # LOW, MEDIUM, HIGH, CRITICAL
    status = Column(String(30), default="NEW", index=True, nullable=False)  # NEW, ACKNOWLEDGED, INVESTIGATING, ESCALATED, RESOLVED, CLOSED
    risk_score = Column(Integer, default=50, nullable=False)  # 1 - 100
    confidence_level = Column(String(20), default="HIGH", nullable=False)  # LOW, MEDIUM, HIGH
    
    # Primary pivots
    primary_user = Column(String(100), index=True, nullable=True)
    primary_host = Column(String(100), index=True, nullable=True)
    primary_ip = Column(String(50), index=True, nullable=True)
    
    mitre_tactics = Column(JSON, default=list, nullable=False)
    mitre_techniques = Column(JSON, default=list, nullable=False)
    
    first_seen_at = Column(DateTime, nullable=False)
    last_seen_at = Column(DateTime, nullable=False)
    closed_at = Column(DateTime, nullable=True)
    
    assigned_to_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    summary_assessment = Column(Text, nullable=True)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc), nullable=False)

    # Relationships
    events_assoc = relationship("IncidentEvent", back_populates="incident", cascade="all, delete-orphan")
    notes = relationship("InvestigationNote", back_populates="incident", cascade="all, delete-orphan")

    def __repr__(self):
        return f"<Incident {self.incident_code} [{self.severity}] {self.status}>"


class IncidentEvent(Base):
    __tablename__ = "incident_events"

    id = Column(Integer, primary_key=True, index=True)
    incident_id = Column(Integer, ForeignKey("incidents.id", ondelete="CASCADE"), index=True, nullable=False)
    event_id = Column(Integer, ForeignKey("security_events.id", ondelete="CASCADE"), index=True, nullable=False)
    correlation_reason = Column(String(255), nullable=False)
    is_relevant = Column(Boolean, default=True, nullable=False)
    stage_label = Column(String(100), nullable=True)
    added_at = Column(DateTime, default=lambda: datetime.now(timezone.utc), nullable=False)

    incident = relationship("Incident", back_populates="events_assoc")
    event = relationship("SecurityEvent")

    def __repr__(self):
        return f"<IncidentEvent Inc={self.incident_id} Evt={self.event_id} ({self.stage_label})>"


class InvestigationNote(Base):
    __tablename__ = "investigation_notes"

    id = Column(Integer, primary_key=True, index=True)
    incident_id = Column(Integer, ForeignKey("incidents.id", ondelete="CASCADE"), index=True, nullable=False)
    author_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    author_name = Column(String(100), default="SOC Analyst", nullable=False)
    content = Column(Text, nullable=False)
    tag = Column(String(50), default="OBSERVATION", nullable=False)  # OBSERVATION, HYPOTHESIS, EVIDENCE, RESOLUTION
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc), nullable=False)

    incident = relationship("Incident", back_populates="notes")

    def __repr__(self):
        return f"<InvestigationNote Inc={self.incident_id} Tag={self.tag}>"
