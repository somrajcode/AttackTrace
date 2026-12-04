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


def test_mitre_matrix(auth_headers):
    res = client.get("/api/mitre/matrix", headers=auth_headers)
    assert res.status_code == 200, res.text
    data = res.json()
    assert data["total_tactics"] == 12
    assert data["total_techniques"] > 10
    assert data["covered_techniques"] >= 7
    assert data["coverage_percentage"] > 0
    assert len(data["tactics"]) == 12
    # Check first tactic
    first_tac = data["tactics"][0]
    assert "tactic_id" in first_tac
    assert len(first_tac["techniques"]) > 0


def test_mitre_coverage_summary(auth_headers):
    res = client.get("/api/mitre/coverage-summary", headers=auth_headers)
    assert res.status_code == 200, res.text
    data = res.json()
    assert "total_techniques" in data
    assert "covered_techniques" in data
    assert "coverage_percentage" in data
    assert isinstance(data["detected_tactics"], list)


def test_mitre_technique_detail(auth_headers):
    # Test valid technique
    res = client.get("/api/mitre/techniques/T1059.001", headers=auth_headers)
    assert res.status_code == 200, res.text
    data = res.json()
    assert data["technique_id"] == "T1059.001"
    assert data["name"] == "PowerShell"
    assert data["is_covered"] is True
    assert data["rule_code"] == "RULE-PROC-001"
    assert len(data["data_sources_needed"]) > 0
    assert "soc_analyst_significance" in data
    assert "attack.mitre.org" in data["mitre_url"]

    # Test invalid technique
    res_404 = client.get("/api/mitre/techniques/T9999.999", headers=auth_headers)
    assert res_404.status_code == 404


def test_kql_list_and_search(auth_headers):
    # List all
    res = client.get("/api/kql", headers=auth_headers)
    assert res.status_code == 200, res.text
    data = res.json()
    assert data["total"] >= 8
    assert len(data["items"]) >= 8
    assert len(data["available_tables"]) >= 3
    assert len(data["available_tactics"]) >= 4

    # Search filter
    search_res = client.get("/api/kql?search=powershell", headers=auth_headers)
    assert search_res.status_code == 200
    search_data = search_res.json()
    assert search_data["total"] >= 1
    for item in search_data["items"]:
        assert (
            "powershell" in item["rule_name"].lower()
            or "powershell" in item["query"].lower()
            or "powershell" in item["rule_code"].lower()
        )

    # Table filter
    table_res = client.get("/api/kql?table=SecurityEvent", headers=auth_headers)
    assert table_res.status_code == 200
    for item in table_res.json()["items"]:
        assert "SecurityEvent" in item["target_tables"]


def test_kql_detail(auth_headers):
    res = client.get("/api/kql/KQL-AUTH-001", headers=auth_headers)
    assert res.status_code == 200, res.text
    data = res.json()
    assert data["kql_id"] == "KQL-AUTH-001"
    assert data["rule_code"] == "RULE-AUTH-001"
    assert "EventID == 4625" in data["query"]
    assert "EventID == 4624" in data["query"]
    assert len(data["investigation_guidance"]) > 0
    assert "expected_false_positives" in data
    assert "tuning_advice" in data

    # 404 test
    res_404 = client.get("/api/kql/KQL-NONEXISTENT", headers=auth_headers)
    assert res_404.status_code == 404
