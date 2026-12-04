from datetime import datetime, timezone
import uuid
from sqlalchemy import Column, Integer, String, Boolean, DateTime, Text, JSON, ForeignKey
from app.database.session import Base


class ResponseAction(Base):
    __tablename__ = "response_actions"

    id = Column(Integer, primary_key=True, index=True)
    action_uuid = Column(String(36), unique=True, index=True, default=lambda: str(uuid.uuid4()), nullable=False)
    action_type = Column(String(50), index=True, nullable=False)  # ISOLATE_HOST, DISABLE_ACCOUNT, REVOKE_SESSIONS, BLOCK_IP, COLLECT_FORENSICS
    target_type = Column(String(30), index=True, nullable=False)  # HOST, USER, IP
    target_identifier = Column(String(100), index=True, nullable=False)
    
    incident_id = Column(Integer, ForeignKey("incidents.id", ondelete="SET NULL"), nullable=True, index=True)
    incident_code = Column(String(50), nullable=True)
    
    status = Column(String(30), default="EXECUTED", index=True, nullable=False)  # EXECUTED, ROLLED_BACK, FAILED
    executed_by_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    executed_by_name = Column(String(100), default="SOC Analyst", nullable=False)
    
    execution_notes = Column(Text, nullable=True)
    result_message = Column(Text, nullable=False)
    parameters = Column(JSON, default=dict, nullable=False)
    
    is_simulated = Column(Boolean, default=True, nullable=False)
    executed_at = Column(DateTime, default=lambda: datetime.now(timezone.utc), nullable=False)
    rolled_back_at = Column(DateTime, nullable=True)
    rolled_back_by_name = Column(String(100), nullable=True)
    rollback_reason = Column(Text, nullable=True)

    def __repr__(self):
        return f"<ResponseAction {self.action_type} target={self.target_identifier} status={self.status}>"
