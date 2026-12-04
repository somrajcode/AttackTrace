from datetime import datetime, timezone
from sqlalchemy import Column, Integer, String, Boolean, DateTime, Text, JSON
from app.database.session import Base


class ProviderSyncState(Base):
    """Tracks configuration status, health, incremental watermarks, and errors for external providers."""

    __tablename__ = "provider_sync_states"

    id = Column(Integer, primary_key=True, index=True)
    provider_name = Column(String(50), unique=True, index=True, nullable=False)
    enabled = Column(Boolean, default=False, nullable=False)
    status = Column(String(30), default="UNCONFIGURED", index=True, nullable=False)  # CONNECTED, DEGRADED, DISCONNECTED, UNCONFIGURED

    last_sync_at = Column(DateTime, nullable=True)
    last_success_at = Column(DateTime, nullable=True)
    last_watermark = Column(String(120), nullable=True)
    records_synced_total = Column(Integer, default=0, nullable=False)
    last_error = Column(Text, nullable=True)
    metadata_json = Column(JSON, default=dict, nullable=False)

    updated_at = Column(
        DateTime,
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
        nullable=False,
    )


class IntegrationAuditLog(Base):
    """Persistent audit log for external integration tests, sync runs, and errors."""

    __tablename__ = "integration_audit_logs"

    id = Column(Integer, primary_key=True, index=True)
    provider_name = Column(String(50), index=True, nullable=False)
    action = Column(String(80), index=True, nullable=False)
    status = Column(String(30), default="SUCCESS", nullable=False)  # SUCCESS, PARTIAL, ERROR
    actor_username = Column(String(100), nullable=True)
    records_processed = Column(Integer, default=0, nullable=False)
    error_message = Column(Text, nullable=True)
    details = Column(JSON, default=dict, nullable=False)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc), index=True, nullable=False)
