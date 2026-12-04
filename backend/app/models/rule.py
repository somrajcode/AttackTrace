from datetime import datetime, timezone
from sqlalchemy import Column, Integer, String, Boolean, DateTime, Text, JSON
from app.database.session import Base


class DetectionRule(Base):
    __tablename__ = "detection_rules"

    id = Column(Integer, primary_key=True, index=True)
    rule_code = Column(String(50), unique=True, index=True, nullable=False)
    name = Column(String(150), nullable=False)
    description = Column(Text, nullable=False)
    category = Column(String(50), index=True, nullable=False)
    severity = Column(String(20), default="MEDIUM", nullable=False)
    confidence_level = Column(String(20), default="HIGH", nullable=False)
    mitre_tactic = Column(String(50), nullable=False)
    mitre_technique_id = Column(String(50), index=True, nullable=False)
    mitre_technique_name = Column(String(100), nullable=False)
    threshold_count = Column(Integer, default=1, nullable=False)
    time_window_seconds = Column(Integer, default=300, nullable=False)
    is_enabled = Column(Boolean, default=True, nullable=False)
    investigation_playbook = Column(JSON, default=list, nullable=False)
    response_playbook = Column(JSON, default=list, nullable=False)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc), nullable=False)

    def __repr__(self):
        return f"<DetectionRule {self.rule_code}: {self.name}>"
