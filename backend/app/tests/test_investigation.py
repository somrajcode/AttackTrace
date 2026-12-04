import pytest
from fastapi.testclient import TestClient
from app.main import app

client = TestClient(app)


@pytest.fixture(scope="module")
def auth_token():
    # Login as analyst
    res = client.post(
        "/api/auth/login",
        data={"username": "analyst", "password": "AttackTrace2026!"}
    )
    assert res.status_code == 200, res.text
    return res.json()["access_token"]


@pytest.fixture(scope="module")
def prepared_incident(auth_token):
    headers = {"Authorization": f"Bearer {auth_token}"}
    
    # 1. Seed events
    client.post("/api/events/seed-sample-data", headers=headers)
    
    # 2. Run detections
    client.post("/api/alerts/run-detections", headers=headers)
    
    # 3. Correlate
    res = client.post("/api/incidents/correlate", headers=headers)
    assert res.status_code == 200
    
    # 4. Get first incident
    inc_res = client.get("/api/incidents", headers=headers)
    assert inc_res.status_code == 200
    items = inc_res.json()["items"]
    assert len(items) > 0, "Expected at least 1 incident to be generated"
    return items[0]


def test_incident_decision_assessment(auth_token, prepared_incident):
    headers = {"Authorization": f"Bearer {auth_token}"}
    inc_id = prepared_incident["id"]
    
    res = client.get(f"/api/incidents/{inc_id}/assessment", headers=headers)
    assert res.status_code == 200, res.text
    data = res.json()
    
    # Verify core questions answered
    assert "what_happened" in data
    assert len(data["what_happened"]) > 10
    
    assert "why_generated" in data
    assert isinstance(data["why_generated"], list)
    assert len(data["why_generated"]) > 0
    
    assert "supporting_evidence" in data
    assert isinstance(data["supporting_evidence"], list)
    
    assert "missing_evidence" in data
    assert isinstance(data["missing_evidence"], list)
    assert len(data["missing_evidence"]) > 0
    
    assert "recommended_steps" in data
    assert isinstance(data["recommended_steps"], list)
    assert len(data["recommended_steps"]) > 0
    
    # Check containment phase recommendations
    containment_steps = [s for s in data["recommended_steps"] if s["phase"] == "IMMEDIATE_CONTAINMENT"]
    assert len(containment_steps) > 0
    
    assert "disposition_recommendation" in data
    assert data["disposition_recommendation"] in [
        "ESCALATE_TO_TIER_2",
        "IMMEDIATE_CONTAINMENT",
        "CONTINUE_INVESTIGATION",
        "CLOSE_FALSE_POSITIVE"
    ]
    
    assert "handoff_markdown" in data
    assert "SOC INCIDENT HANDOFF BRIEFING" in data["handoff_markdown"]


def test_generate_incident_summary_and_save_note(auth_token, prepared_incident):
    headers = {"Authorization": f"Bearer {auth_token}"}
    inc_id = prepared_incident["id"]
    
    res = client.post(
        f"/api/incidents/{inc_id}/generate-summary?save_as_note=true",
        headers=headers
    )
    assert res.status_code == 200, res.text
    data = res.json()
    assert data["saved_as_note"] is True
    assert "summary" in data
    assert "markdown" in data
    
    # Verify the note was created in incident detail
    detail_res = client.get(f"/api/incidents/{inc_id}", headers=headers)
    assert detail_res.status_code == 200
    notes = detail_res.json()["notes"]
    matching_notes = [n for n in notes if n["author_name"] == "AttackTrace Assistant"]
    assert len(matching_notes) >= 1


def test_assessment_nonexistent_incident(auth_token):
    headers = {"Authorization": f"Bearer {auth_token}"}
    res = client.get("/api/incidents/99999/assessment", headers=headers)
    assert res.status_code == 404
