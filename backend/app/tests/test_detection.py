import pytest
from fastapi.testclient import TestClient
from app.main import app

client = TestClient(app)


@pytest.fixture
def auth_headers():
    resp = client.post(
        "/api/auth/login",
        data={"username": "analyst", "password": "AttackTrace2026!"}
    )
    token = resp.json()["access_token"]
    return {"Authorization": f"Bearer {token}"}


def test_detection_rules_seeded(auth_headers):
    """Verify that all 8 initial detection rules are seeded in the database."""
    resp = client.get("/api/rules", headers=auth_headers)
    assert resp.status_code == 200
    rules = resp.json()
    assert len(rules) >= 8

    rule_codes = [r["rule_code"] for r in rules]
    expected_codes = [
        "RULE-AUTH-001", "RULE-AUTH-002", "RULE-PROC-001", "RULE-PROC-002",
        "RULE-CRED-001", "RULE-PRIV-001", "RULE-NET-001", "RULE-EXFIL-001"
    ]
    for code in expected_codes:
        assert code in rule_codes


def test_tune_detection_rule(auth_headers):
    """Verify an analyst can tune detection thresholds on a rule."""
    patch_resp = client.patch(
        "/api/rules/RULE-AUTH-001",
        headers=auth_headers,
        json={"threshold_count": 6, "time_window_seconds": 360}
    )
    assert patch_resp.status_code == 200
    updated = patch_resp.json()
    assert updated["threshold_count"] == 6
    assert updated["time_window_seconds"] == 360

    # Reset back to standard
    client.patch(
        "/api/rules/RULE-AUTH-001",
        headers=auth_headers,
        json={"threshold_count": 5, "time_window_seconds": 300}
    )


def test_run_detection_engine_generates_alerts(auth_headers):
    """Verify executing detection evaluation over seeded baseline telemetry produces alerts."""
    # Reset alerts and ensure baseline data is seeded
    client.delete("/api/alerts/clear", headers=auth_headers)
    client.post("/api/events/seed-sample-data", headers=auth_headers)

    run_resp = client.post("/api/alerts/run-detections", headers=auth_headers)
    assert run_resp.status_code == 200
    result = run_resp.json()
    assert result["rules_evaluated"] >= 8
    assert result["events_scanned"] > 0
    assert result["alerts_generated"] >= 5

    # Fetch alerts list
    alerts_resp = client.get("/api/alerts?limit=100", headers=auth_headers)
    assert alerts_resp.status_code == 200
    alerts_data = alerts_resp.json()
    assert alerts_data["total"] >= 5

    rule_codes_triggered = [a["rule_code"] for a in alerts_data["items"]]
    assert "RULE-AUTH-001" in rule_codes_triggered  # Brute Force
    assert "RULE-PROC-001" in rule_codes_triggered  # PowerShell
    assert "RULE-CRED-001" in rule_codes_triggered  # LSASS access
    assert "RULE-PRIV-001" in rule_codes_triggered  # Privilege Escalation


def test_get_alert_detail_with_triggering_events(auth_headers):
    """Verify alert inspection returns triggering event details."""
    alerts_resp = client.get("/api/alerts?limit=1", headers=auth_headers)
    first_id = alerts_resp.json()["items"][0]["id"]

    detail_resp = client.get(f"/api/alerts/{first_id}", headers=auth_headers)
    assert detail_resp.status_code == 200
    data = detail_resp.json()
    assert "alert" in data
    assert "triggering_events" in data
    assert len(data["triggering_events"]) > 0


def test_deduplication_on_repeated_detection(auth_headers):
    """Verify repeated detection runs do not create duplicate alerts for identical conditions."""
    # Run once
    run1 = client.post("/api/alerts/run-detections", headers=auth_headers).json()
    total_before = client.get("/api/alerts", headers=auth_headers).json()["total"]

    # Run again
    run2 = client.post("/api/alerts/run-detections", headers=auth_headers).json()
    total_after = client.get("/api/alerts", headers=auth_headers).json()["total"]

    # No duplicate alerts should be generated
    assert total_after == total_before
    assert run2["alerts_generated"] == 0
