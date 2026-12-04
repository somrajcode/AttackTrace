import pytest
from fastapi.testclient import TestClient
from app.main import app

client = TestClient(app)


@pytest.fixture(scope="module")
def auth_headers():
    res = client.post(
        "/api/auth/login",
        data={"username": "analyst", "password": "AttackTrace2026!"}
    )
    assert res.status_code == 200, res.text
    token = res.json()["access_token"]
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture(scope="module")
def active_incident(auth_headers):
    # Ensure at least one correlated incident exists
    client.post("/api/events/seed-sample-data", headers=auth_headers)
    client.post("/api/alerts/run-detections", headers=auth_headers)
    client.post("/api/incidents/correlate", headers=auth_headers)

    res = client.get("/api/incidents", headers=auth_headers)
    assert res.status_code == 200
    items = res.json()["items"]
    assert len(items) > 0
    return items[0]


def test_list_reportable_incidents(auth_headers, active_incident):
    res = client.get("/api/reports/list", headers=auth_headers)
    assert res.status_code == 200, res.text
    data = res.json()
    assert isinstance(data, list)
    assert len(data) >= 1
    first = data[0]
    assert "incident_code" in first
    assert "risk_score" in first


def test_download_incident_pdf_report(auth_headers, active_incident):
    inc_id = active_incident["id"]
    res = client.get(f"/api/reports/incidents/{inc_id}/pdf", headers=auth_headers)
    assert res.status_code == 200, res.text
    assert res.headers["content-type"] == "application/pdf"
    assert "attachment; filename=" in res.headers.get("content-disposition", "")
    assert f"AttackTrace-Report-{active_incident['incident_code']}.pdf" in res.headers.get("content-disposition", "")

    # Verify standard PDF magic header
    pdf_bytes = res.content
    assert pdf_bytes.startswith(b"%PDF-")
    assert len(pdf_bytes) > 2000, "Expected generated PDF to contain realistic page content"


def test_get_incident_markdown_report(auth_headers, active_incident):
    inc_id = active_incident["id"]
    res = client.get(f"/api/reports/incidents/{inc_id}/markdown", headers=auth_headers)
    assert res.status_code == 200, res.text
    data = res.json()
    assert data["incident_id"] == inc_id
    assert "markdown" in data
    md = data["markdown"]
    assert f"# AttackTrace SOC Incident Investigation Report: {active_incident['incident_code']}" in md
    assert "## 1. Incident Overview" in md
    assert "## 2. Executive Attack Narrative" in md
    assert "## 3. MITRE ATT&CK Framework Mapping" in md
    assert "## 4. Chronological Attack Timeline" in md


def test_reports_nonexistent_incident(auth_headers):
    res_pdf = client.get("/api/reports/incidents/99999/pdf", headers=auth_headers)
    assert res_pdf.status_code == 404

    res_md = client.get("/api/reports/incidents/99999/markdown", headers=auth_headers)
    assert res_md.status_code == 404
