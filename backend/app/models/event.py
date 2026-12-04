from datetime import datetime, timezone
import uuid
from sqlalchemy import Column, Integer, String, Boolean, DateTime, Text, JSON
from app.database.session import Base


class SecurityEvent(Base):
    __tablename__ = "security_events"

    id = Column(Integer, primary_key=True, index=True)
    event_uuid = Column(String(36), unique=True, index=True, default=lambda: str(uuid.uuid4()), nullable=False)
    timestamp = Column(DateTime, index=True, nullable=False)  # Normalized to UTC
    source_type = Column(String(50), index=True, nullable=False)  # windows_security, sysmon, linux_auth, firewall_network, cloud_identity
    event_category = Column(String(50), index=True, nullable=False)  # authentication, process, network, credential_access, privilege_escalation
    event_id_code = Column(String(50), index=True, nullable=False)  # 4624, 4625, 1, 3, 10, sshd, etc.
    
    # Entity Pivots
    username = Column(String(100), index=True, nullable=True)
    hostname = Column(String(100), index=True, nullable=True)
    source_ip = Column(String(50), index=True, nullable=True)
    destination_ip = Column(String(50), nullable=True)
    destination_port = Column(Integer, nullable=True)
    
    # Process Lineage
    process_name = Column(String(255), index=True, nullable=True)
    process_command_line = Column(Text, nullable=True)
    parent_process_name = Column(String(255), nullable=True)
    
    # Context
    event_description = Column(Text, nullable=True)
    severity = Column(String(20), default="INFORMATIONAL", nullable=False)
    is_simulated = Column(Boolean, default=True, nullable=False)

    # External Source & Enrichment Tracking
    external_event_id = Column(String(150), unique=True, index=True, nullable=True)
    source_system = Column(String(50), default="attacktrace", index=True, nullable=False)
    agent_id = Column(String(64), index=True, nullable=True)
    agent_name = Column(String(120), nullable=True)
    external_rule_id = Column(String(64), index=True, nullable=True)
    enrichment_status = Column(String(30), default="NOT_CHECKED", nullable=False)
    threat_intel_matches_count = Column(Integer, default=0, nullable=False)
    
    # Preserved Raw Telemetry
    raw_payload = Column(JSON, nullable=False)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc), nullable=False)

    def __repr__(self):
        return f"<SecurityEvent {self.event_id_code} [{self.source_type}] user={self.username} host={self.hostname}>"
