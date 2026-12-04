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


def test_correlate_alerts_into_incidents(auth_headers):
    """Verify running the correlation engine groups alerts into multi-stage incidents."""
    # Reset incidents to verify fresh creation
    client.delete("/api/incidents/clear", headers=auth_headers)
    client.delete("/api/alerts/clear", headers=auth_headers)
    client.post("/api/events/seed-sample-data", headers=auth_headers)
    client.post("/api/alerts/run-detections", headers=auth_headers)

    # Run correlation
    corr_resp = client.post("/api/incidents/correlate", headers=auth_headers)
    assert corr_resp.status_code == 200
    data = corr_resp.json()
    assert data["incidents_created"] >= 1
    assert data["alerts_correlated"] >= 2
    assert data["events_linked"] >= 2

    # Fetch incidents listing
    list_resp = client.get("/api/incidents", headers=auth_headers)
    assert list_resp.status_code == 200
    inc_list = list_resp.json()
    assert inc_list["total"] >= 1

    first_inc = inc_list["items"][0]
    assert "incident_code" in first_inc
    assert first_inc["risk_score"] >= 50
    assert first_inc["severity"] in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
    assert first_inc["correlated_alert_count"] >= 1


def test_get_incident_detail_and_timeline(auth_headers):
    """Verify full incident detail and attack story timeline with telemetry gap detection."""
    list_resp = client.get("/api/incidents?limit=1", headers=auth_headers)
    first_id = list_resp.json()["items"][0]["id"]

    detail_resp = client.get(f"/api/incidents/{first_id}", headers=auth_headers)
    assert detail_resp.status_code == 200
    detail = detail_resp.json()
    assert "incident" in detail
    assert "timeline_nodes" in detail
    assert "evidence_events" in detail

    timeline_nodes = detail["timeline_nodes"]
    assert len(timeline_nodes) >= 1

    # Check for timeline node structure
    stage1 = timeline_nodes[0]
    assert "stage_number" in stage1
    assert "stage_name" in stage1
    assert "title" in stage1

    # Verify that telemetry gap notices exist if there is a gap
    gap_nodes = [n for n in timeline_nodes if n["is_telemetry_gap"]]
    if gap_nodes:
        assert gap_nodes[0]["mitre_technique_id"] == "GAP-NOTICE"


def test_update_incident_status_and_notes(auth_headers):
    """Verify an analyst can update status, severity, and author investigation notes."""
    list_resp = client.get("/api/incidents?limit=1", headers=auth_headers)
    first_id = list_resp.json()["items"][0]["id"]

    # 1. Update status to INVESTIGATING
    patch_resp = client.patch(
        f"/api/incidents/{first_id}",
        headers=auth_headers,
        json={"status": "INVESTIGATING", "severity": "CRITICAL"}
    )
    assert patch_resp.status_code == 200
    updated = patch_resp.json()
    assert updated["status"] == "INVESTIGATING"
    assert updated["severity"] == "CRITICAL"

    # 2. Add an investigation note
    note_resp = client.post(
        f"/api/incidents/{first_id}/notes",
        headers=auth_headers,
        json={
            "content": "Reviewed initial failed logon sequence. Host isolation recommended.",
            "tag": "EVIDENCE"
        }
    )
    assert note_resp.status_code == 200
    note_data = note_resp.json()
    assert note_data["incident_id"] == first_id
    assert note_data["tag"] == "EVIDENCE"
    assert "Reviewed" in note_data["content"]
