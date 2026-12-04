from fastapi.testclient import TestClient

from app.main import app
from app.database.session import SessionLocal
from app.database.init_db import init_db
from app.models.event import SecurityEvent
from app.services.telemetry.windows_collector import WindowsLiveTelemetryCollector

client = TestClient(app)


def test_windows_live_telemetry_collector_deduplication_and_status(monkeypatch):
    db = SessionLocal()
    try:
        init_db(db)
        monkeypatch.setattr(
            WindowsLiveTelemetryCollector,
            "_collect_windows_events",
            lambda self, max_per_log=8: [
                {
                    "LogName": "System",
                    "RecordId": 999999001,
                    "EventId": 7036,
                    "Provider": "Service Control Manager",
                    "Level": "Information",
                    "LevelCode": 4,
                    "Machine": "TEST-HOST",
                    "TimeCreated": "2026-12-04T12:00:00Z",
                    "Message": "Live Windows host service event",
                }
            ],
        )
        monkeypatch.setattr(
            WindowsLiveTelemetryCollector,
            "_collect_network_connections",
            lambda self, max_conns=12: [],
        )

        collector = WindowsLiveTelemetryCollector(db)
        res1 = collector.collect_and_process(force=True)
        assert res1["collected"] == 1
        assert len(res1["errors"]) == 0

        # Second run with same RecordId deduplicates cleanly
        res2 = collector.collect_and_process(force=True)
        assert res2["collected"] == 0

        ev = db.query(SecurityEvent).filter(SecurityEvent.external_event_id == "winlog:System:999999001").first()
        assert ev is not None
        assert ev.is_simulated is False
        assert ev.source_system == "windows_host"

        # Clean up test row
        db.delete(ev)
        db.commit()
    finally:
        db.close()
