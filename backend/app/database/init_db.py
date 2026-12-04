"""
Database initialization and default analyst credential seeding
"""
from sqlalchemy import inspect, text
from sqlalchemy.orm import Session
from app.database.session import engine, Base, SessionLocal
import app.models  # Ensures all ORM models (User, SecurityEvent, etc.) are registered with Base.metadata
from app.models.user import User
from app.models.rule import DetectionRule
from app.services.detection.rules_catalog import INITIAL_DETECTION_RULES
from app.core.security import get_password_hash


def _ensure_schema_columns() -> None:
    """Safely add newly introduced columns on existing SQLite/PostgreSQL databases."""
    inspector = inspect(engine)
    if "security_events" not in inspector.get_table_names():
        return

    existing_cols = {col["name"] for col in inspector.get_columns("security_events")}
    migrations = [
        ("external_event_id", "VARCHAR(150)"),
        ("source_system", "VARCHAR(50) DEFAULT 'attacktrace' NOT NULL"),
        ("agent_id", "VARCHAR(64)"),
        ("agent_name", "VARCHAR(120)"),
        ("external_rule_id", "VARCHAR(64)"),
        ("enrichment_status", "VARCHAR(30) DEFAULT 'NOT_CHECKED' NOT NULL"),
        ("threat_intel_matches_count", "INTEGER DEFAULT 0 NOT NULL"),
    ]
    with engine.begin() as conn:
        for col_name, col_def in migrations:
            if col_name not in existing_cols:
                conn.execute(text(f"ALTER TABLE security_events ADD COLUMN {col_name} {col_def}"))
        conn.execute(text("CREATE UNIQUE INDEX IF NOT EXISTS ix_security_events_external_event_id ON security_events (external_event_id)"))
        conn.execute(text("CREATE INDEX IF NOT EXISTS ix_security_events_source_system ON security_events (source_system)"))
        conn.execute(text("CREATE INDEX IF NOT EXISTS ix_security_events_agent_id ON security_events (agent_id)"))
        conn.execute(text("CREATE INDEX IF NOT EXISTS ix_security_events_external_rule_id ON security_events (external_rule_id)"))

    if "event_indicator_links" in inspector.get_table_names():
        link_cols = {col["name"] for col in inspector.get_columns("event_indicator_links")}
        link_migrations = [
            ("analyst_relevance", "VARCHAR(30) DEFAULT 'UNREVIEWED' NOT NULL"),
            ("relevance_notes", "TEXT"),
            ("reviewed_by", "VARCHAR(100)"),
            ("reviewed_at", "DATETIME"),
        ]
        with engine.begin() as conn:
            for col_name, col_def in link_migrations:
                if col_name not in link_cols:
                    conn.execute(text(f"ALTER TABLE event_indicator_links ADD COLUMN {col_name} {col_def}"))


def init_db(db: Session) -> None:
    # Create all tables defined in models
    Base.metadata.create_all(bind=engine)
    _ensure_schema_columns()

    # Seed default SOC Analyst
    analyst = db.query(User).filter(User.username == "analyst").first()
    if not analyst:
        analyst = User(
            username="analyst",
            email="analyst@attacktrace.internal",
            hashed_password=get_password_hash("AttackTrace2026!"),
            role="analyst_l1",
            full_name="SOC Analyst",
            is_active=True
        )
        db.add(analyst)
    elif analyst.full_name and "Alex Chen" in analyst.full_name:
        analyst.full_name = "SOC Analyst"

    # Seed default Admin
    admin = db.query(User).filter(User.username == "admin").first()
    if not admin:
        admin = User(
            username="admin",
            email="admin@attacktrace.internal",
            hashed_password=get_password_hash("AdminTrace2026!"),
            role="admin",
            full_name="Admin",
            is_active=True
        )
        db.add(admin)
    elif admin.full_name and "Sarah Miller" in admin.full_name:
        admin.full_name = "Admin"

    # Seed 8 Initial Detection Rules
    for rule_data in INITIAL_DETECTION_RULES:
        rule_obj = db.query(DetectionRule).filter(DetectionRule.rule_code == rule_data["rule_code"]).first()
        if not rule_obj:
            rule_obj = DetectionRule(
                rule_code=rule_data["rule_code"],
                name=rule_data["name"],
                description=rule_data["description"],
                category=rule_data["category"],
                severity=rule_data["severity"],
                confidence_level=rule_data["confidence_level"],
                mitre_tactic=rule_data["mitre_tactic"],
                mitre_technique_id=rule_data["mitre_technique_id"],
                mitre_technique_name=rule_data["mitre_technique_name"],
                threshold_count=rule_data["threshold_count"],
                time_window_seconds=rule_data["time_window_seconds"],
                is_enabled=rule_data["is_enabled"],
                investigation_playbook=rule_data["investigation_playbook"],
                response_playbook=rule_data["response_playbook"]
            )
            db.add(rule_obj)
        else:
            rule_obj.is_enabled = True

    db.commit()


if __name__ == "__main__":
    db = SessionLocal()
    init_db(db)
    db.close()
    print("Database initialized and default analyst users seeded successfully.")
