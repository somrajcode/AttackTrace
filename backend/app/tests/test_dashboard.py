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


def test_dashboard_summary(auth_headers):
    """Verify SOC Overview summary aggregates actual database counts."""
    # Ensure baseline data is seeded and detections/correlation have run
    client.post("/api/events/seed-sample-data", headers=auth_headers)
    client.post("/api/alerts/run-detections", headers=auth_headers)
    client.post("/api/incidents/correlate", headers=auth_headers)

    resp = client.get("/api/dashboard/summary", headers=auth_headers)
    assert resp.status_code == 200
    data = resp.json()
    assert data["total_events"] > 0
    assert data["total_alerts"] > 0
    assert data["open_incidents"] >= 1
    assert "mtta_formatted" in data
    assert "mttr_formatted" in data
    assert data["simulation_mode"] is True


def test_dashboard_trends(auth_headers):
    """Verify dashboard trend series returns hourly bucketing."""
    resp = client.get("/api/dashboard/trends?hours=24", headers=auth_headers)
    assert resp.status_code == 200
    trends = resp.json()
    assert isinstance(trends, list)
    assert len(trends) > 0
    assert "time_label" in trends[0]
    assert "alerts" in trends[0]
    assert "events" in trends[0]


def test_dashboard_distributions(auth_headers):
    """Verify distribution breakdowns for severity, users, IPs, and tactics."""
    resp = client.get("/api/dashboard/distributions", headers=auth_headers)
    assert resp.status_code == 200
    dist = resp.json()

    assert "severity_distribution" in dist
    assert len(dist["severity_distribution"]) == 4  # CRITICAL, HIGH, MEDIUM, LOW

    assert "top_targeted_users" in dist
    assert "top_suspicious_ips" in dist
    assert "mitre_tactics_distribution" in dist
