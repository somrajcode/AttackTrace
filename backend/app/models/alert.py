from datetime import datetime, timezone
import uuid
from sqlalchemy import Column, Integer, String, DateTime, Text, JSON, ForeignKey
from app.database.session import Base


class Alert(Base):
    __tablename__ = "alerts"

    id = Column(Integer, primary_key=True, index=True)
    alert_uuid = Column(String(36), unique=True, index=True, default=lambda: str(uuid.uuid4()), nullable=False)
    rule_id = Column(Integer, ForeignKey("detection_rules.id", ondelete="SET NULL"), nullable=True)
    rule_code = Column(String(50), index=True, nullable=False)
    title = Column(String(200), nullable=False)
    description = Column(Text, nullable=False)
    severity = Column(String(20), index=True, nullable=False)  # LOW, MEDIUM, HIGH, CRITICAL
    confidence = Column(String(20), default="HIGH", nullable=False)  # LOW, MEDIUM, HIGH
    mitre_tactic = Column(String(50), nullable=False)
    mitre_technique_id = Column(String(50), index=True, nullable=False)
    mitre_technique_name = Column(String(100), nullable=False)
    
    # Primary pivots for correlation
    primary_user = Column(String(100), index=True, nullable=True)
    primary_host = Column(String(100), index=True, nullable=True)
    primary_ip = Column(String(50), index=True, nullable=True)
    
    # Supporting evidence
    triggering_event_ids = Column(JSON, default=list, nullable=False)
    evidence_details = Column(JSON, default=dict, nullable=False)
    
    # Incident grouping (Phase 4)
    incident_id = Column(Integer, nullable=True, index=True)
    
    timestamp = Column(DateTime, index=True, nullable=False)  # UTC
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc), nullable=False)

    def __repr__(self):
        return f"<Alert {self.rule_code} [{self.severity}] user={self.primary_user} host={self.primary_host}>"
