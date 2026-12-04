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


@pytest.fixture(autouse=True)
def clean_simulation_state(auth_headers):
    client.post("/api/simulation/reset", headers=auth_headers)


def test_list_and_get_scenarios(auth_headers):
    # List scenarios
    res = client.get("/api/simulation/scenarios", headers=auth_headers)
    assert res.status_code == 200, res.text
    data = res.json()
    assert len(data) == 5
    ids = [s["scenario_id"] for s in data]
    assert "SCENARIO-01" in ids
    assert "SCENARIO-05" in ids

    # Get Scenario 1 detail
    res_det = client.get("/api/simulation/scenarios/SCENARIO-01", headers=auth_headers)
    assert res_det.status_code == 200
    scen = res_det.json()
    assert scen["scenario_id"] == "SCENARIO-01"
    assert len(scen["stages"]) == 3
    assert len(scen["learning_objectives"]) >= 2

    # 404 test
    res_404 = client.get("/api/simulation/scenarios/SCENARIO-UNKNOWN", headers=auth_headers)
    assert res_404.status_code == 404


def test_scenario_1_play_all(auth_headers):
    res = client.post(
        "/api/simulation/scenarios/SCENARIO-01/play-all",
        headers=auth_headers
    )
    assert res.status_code == 200, res.text
    data = res.json()
    assert data["scenario_id"] == "SCENARIO-01"
    assert data["is_all_stages"] is True
    assert data["events_injected"] >= 5
    assert data["alerts_generated"] >= 1


def test_scenario_step_by_step(auth_headers):
    # Step 1
    res_s1 = client.post(
        "/api/simulation/scenarios/SCENARIO-02/step/1",
        headers=auth_headers
    )
    assert res_s1.status_code == 200, res_s1.text
    d1 = res_s1.json()
    assert d1["stage_executed"] == 1
    assert d1["events_injected"] >= 1
    assert d1["is_final_stage"] is False

    # Step 2
    res_s2 = client.post(
        "/api/simulation/scenarios/SCENARIO-02/step/2",
        headers=auth_headers
    )
    assert res_s2.status_code == 200, res_s2.text
    d2 = res_s2.json()
    assert d2["stage_executed"] == 2
    assert d2["is_final_stage"] is True


def test_reset_simulation_lab(auth_headers):
    # Play scenario
    client.post("/api/simulation/scenarios/SCENARIO-03/play-all", headers=auth_headers)

    # Reset
    res = client.post("/api/simulation/reset", headers=auth_headers)
    assert res.status_code == 200, res.text
    data = res.json()
    assert data["status"] == "success"
    assert data["cleared"]["events"] >= 1

    # Verify events table is clean
    evt_res = client.get("/api/events", headers=auth_headers)
    assert evt_res.json()["total"] == 0
