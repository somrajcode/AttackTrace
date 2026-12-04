import pytest
import io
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


def test_seed_sample_data(auth_headers):
    """Verify seeding pre-packaged baseline telemetry populates the database."""
    resp = client.post("/api/events/seed-sample-data", headers=auth_headers)
    assert resp.status_code == 200
    data = resp.json()
    assert data["total_ingested"] >= 130
    assert data["total_received"] >= 130
    assert len(data["errors"]) == 0


def test_list_events(auth_headers):
    """Verify listing events returns paginated normalized records."""
    resp = client.get("/api/events?limit=10&offset=0", headers=auth_headers)
    assert resp.status_code == 200
    data = resp.json()
    assert "items" in data
    assert data["total"] >= 130
    assert len(data["items"]) == 10
    
    first_item = data["items"][0]
    assert "event_uuid" in first_item
    assert "source_type" in first_item
    assert "timestamp" in first_item
    assert first_item["is_simulated"] is True


def test_filter_and_search_events(auth_headers):
    """Verify search and filtering filters events accurately."""
    # Search for jdoe
    resp = client.get("/api/events?search=jdoe", headers=auth_headers)
    assert resp.status_code == 200
    data = resp.json()
    assert data["total"] > 0
    for item in data["items"]:
        assert (
            "jdoe" in (item["username"] or "").lower() or
            "jdoe" in (item["event_description"] or "").lower() or
            "jdoe" in (item["process_command_line"] or "").lower()
        )

    # Filter by source_type
    sysmon_resp = client.get("/api/events?source_type=sysmon", headers=auth_headers)
    assert sysmon_resp.status_code == 200
    sysmon_data = sysmon_resp.json()
    assert sysmon_data["total"] > 0
    for item in sysmon_data["items"]:
        assert item["source_type"] == "sysmon"


def test_get_event_detail(auth_headers):
    """Verify getting single event returns full normalized fields and raw payload."""
    list_resp = client.get("/api/events?limit=1", headers=auth_headers)
    first_id = list_resp.json()["items"][0]["id"]

    detail_resp = client.get(f"/api/events/{first_id}", headers=auth_headers)
    assert detail_resp.status_code == 200
    detail = detail_resp.json()
    assert detail["id"] == first_id
    assert "raw_payload" in detail
    assert isinstance(detail["raw_payload"], dict)


def test_ingest_json_file(auth_headers):
    """Verify JSON file upload ingestion works cleanly."""
    json_payload = b"""[
        {
            "EventID": 4625,
            "TimeCreated": "2026-11-23T12:00:00Z",
            "TargetUserName": "test_user_upload",
            "WorkstationName": "WKSTN-TEST",
            "IpAddress": "192.0.2.1"
        }
    ]"""
    files = {"file": ("test_logs.json", io.BytesIO(json_payload), "application/json")}
    resp = client.post("/api/events/ingest/file", headers=auth_headers, files=files)
    assert resp.status_code == 200
    data = resp.json()
    assert data["total_received"] == 1
    assert data["total_ingested"] == 1


def test_ingest_csv_file(auth_headers):
    """Verify CSV file upload ingestion works cleanly."""
    csv_payload = b"""timestamp,source_type,hostname,username,source_ip,destination_ip,destination_port,event_description
2026-11-23T12:01:00Z,firewall_network,WKSTN-TEST,test_user_csv,10.0.0.1,192.0.2.2,443,Permitted outbound TLS
"""
    files = {"file": ("test_logs.csv", io.BytesIO(csv_payload), "text/csv")}
    resp = client.post("/api/events/ingest/file", headers=auth_headers, files=files)
    assert resp.status_code == 200
    data = resp.json()
    assert data["total_received"] == 1
    assert data["total_ingested"] == 1


def test_ingest_invalid_file_rejected(auth_headers):
    """Verify unsupported file type is rejected with 400 Bad Request."""
    files = {"file": ("malicious.exe", io.BytesIO(b"MZ..."), "application/octet-stream")}
    resp = client.post("/api/events/ingest/file", headers=auth_headers, files=files)
    assert resp.status_code == 400
