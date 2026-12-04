from datetime import datetime, timezone
from sqlalchemy import Column, Integer, String, Boolean, DateTime, Text, JSON, ForeignKey
from sqlalchemy.orm import relationship
from app.database.session import Base


class JiraTicket(Base):
    """Stores synchronized Atlassian Jira Cloud issues linked to AttackTrace incidents."""

    __tablename__ = "jira_tickets"

    id = Column(Integer, primary_key=True, index=True)
    incident_id = Column(
        Integer,
        ForeignKey("incidents.id", ondelete="SET NULL"),
        unique=True,
        nullable=True,
        index=True,
    )

    # Real Jira Cloud identifiers
    jira_issue_id = Column(String(64), unique=True, index=True, nullable=False)
    jira_issue_key = Column(String(50), unique=True, index=True, nullable=False)
    project_key = Column(String(50), index=True, nullable=False)
    jira_url = Column(String(500), nullable=False)

    # Issue attributes synchronized from Jira Cloud
    summary = Column(String(300), nullable=False)
    description = Column(Text, nullable=True)
    issue_type = Column(String(80), default="Task", nullable=False)
    status_name = Column(String(100), index=True, nullable=False)
    status_category = Column(String(50), index=True, default="To Do", nullable=False)
    priority_name = Column(String(50), index=True, default="Medium", nullable=False)

    assignee_account_id = Column(String(128), nullable=True, index=True)
    assignee_display_name = Column(String(150), nullable=True)
    reporter_display_name = Column(String(150), nullable=True)
    labels = Column(JSON, default=list, nullable=False)

    # SLA & Timestamps
    sla_target_hours = Column(Integer, default=24, nullable=False)
    sla_due_at = Column(DateTime, nullable=True)
    jira_created_at = Column(DateTime, nullable=True)
    jira_updated_at = Column(DateTime, nullable=True)
    jira_resolved_at = Column(DateTime, nullable=True)

    # Sync tracking & partial failure visibility
    last_synced_at = Column(DateTime, nullable=True)
    sync_status = Column(String(40), default="SYNCED", nullable=False)  # SYNCED, PARTIAL_FAILURE, ERROR
    last_sync_error = Column(Text, nullable=True)

    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc), nullable=False)
    updated_at = Column(
        DateTime,
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
        nullable=False,
    )

    incident = relationship("Incident", backref="jira_ticket_rel")
    comments = relationship(
        "JiraComment",
        back_populates="ticket",
        cascade="all, delete-orphan",
        order_by="JiraComment.created_at.asc()",
    )

    def __repr__(self):
        return f"<JiraTicket {self.jira_issue_key} [{self.status_name}] inc={self.incident_id}>"


class JiraComment(Base):
    """Stores synchronized Jira comments and retry-safe outbound worklogs."""

    __tablename__ = "jira_comments"

    id = Column(Integer, primary_key=True, index=True)
    ticket_id = Column(
        Integer,
        ForeignKey("jira_tickets.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    jira_comment_id = Column(String(64), unique=True, index=True, nullable=True)
    author_display_name = Column(String(150), nullable=False)
    body = Column(Text, nullable=False)
    source = Column(String(50), default="JIRA", nullable=False)  # JIRA, ATTACKTRACE_ANALYST, RESPONSE_ENGINE

    # Retry-safe & idempotent delivery state
    sync_state = Column(String(30), default="SYNCED", nullable=False)  # SYNCED, PENDING_RETRY, FAILED
    retry_count = Column(Integer, default=0, nullable=False)
    idempotency_key = Column(String(128), unique=True, index=True, nullable=True)
    last_error = Column(Text, nullable=True)

    jira_created_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc), nullable=False)

    ticket = relationship("JiraTicket", back_populates="comments")

    def __repr__(self):
        return f"<JiraComment ticket={self.ticket_id} state={self.sync_state}>"


class JiraIntegrationSetting(Base):
    """Stores administrator-configured status mappings for Jira workflow synchronization."""

    __tablename__ = "jira_integration_settings"

    id = Column(Integer, primary_key=True, index=True)
    status_mapping = Column(JSON, default=dict, nullable=False)
    updated_by_username = Column(String(100), nullable=True)
    updated_at = Column(
        DateTime,
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
        nullable=False,
    )
