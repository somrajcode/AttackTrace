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
def clean_actions(auth_headers):
    client.delete("/api/response/clear", headers=auth_headers)


def test_execute_host_isolation_and_rollback(auth_headers):
    # 1. Execute Host Isolation
    payload = {
        "action_type": "ISOLATE_HOST",
        "target_identifier": "WKSTN-FIN-04",
        "execution_notes": "Host observed executing in-memory PowerShell cradle."
    }
    res = client.post("/api/response/actions", json=payload, headers=auth_headers)
    assert res.status_code == 200, res.text
    data = res.json()
    assert data["action_type"] == "ISOLATE_HOST"
    assert data["target_type"] == "HOST"
    assert data["target_identifier"] == "WKSTN-FIN-04"
    assert data["status"] == "EXECUTED"
    assert data["is_simulated"] is True
    action_id = data["id"]

    # 2. Check active containments
    list_res = client.get("/api/response/actions", headers=auth_headers)
    assert list_res.status_code == 200
    list_data = list_res.json()
    assert list_data["total"] == 1
    assert "WKSTN-FIN-04" in list_data["active_isolated_hosts"]

    # 3. Roll back host isolation
    rb_res = client.post(
        f"/api/response/actions/{action_id}/rollback",
        json={"reason": "Endpoint successfully sanitized and rebooted."},
        headers=auth_headers
    )
    assert rb_res.status_code == 200, rb_res.text
    rb_data = rb_res.json()
    assert rb_data["status"] == "ROLLED_BACK"
    assert rb_data["rolled_back_at"] is not None

    # 4. Verify host is removed from active isolated list
    list_res2 = client.get("/api/response/actions", headers=auth_headers)
    assert "WKSTN-FIN-04" not in list_res2.json()["active_isolated_hosts"]


def test_execute_account_and_ip_containment(auth_headers):
    # Disable Account
    res_user = client.post(
        "/api/response/actions",
        json={"action_type": "DISABLE_ACCOUNT", "target_identifier": "jdoe"},
        headers=auth_headers
    )
    assert res_user.status_code == 200
    assert res_user.json()["target_type"] == "USER"

    # Block IP
    res_ip = client.post(
        "/api/response/actions",
        json={"action_type": "BLOCK_IP", "target_identifier": "185.220.101.45"},
        headers=auth_headers
    )
    assert res_ip.status_code == 200
    assert res_ip.json()["target_type"] == "IP"

    # Verify active lists
    list_res = client.get("/api/response/actions", headers=auth_headers)
    assert list_res.status_code == 200
    data = list_res.json()
    assert "jdoe" in data["active_disabled_users"]
    assert "185.220.101.45" in data["active_blocked_ips"]
    assert data["active_containments_count"] >= 2


def test_invalid_action_rejected(auth_headers):
    res = client.post(
        "/api/response/actions",
        json={"action_type": "NUKE_SERVER", "target_identifier": "SRV-01"},
        headers=auth_headers
    )
    assert res.status_code == 400


def test_incident_containment_appends_note(auth_headers):
    # Prepare an incident
    client.post("/api/events/seed-sample-data", headers=auth_headers)
    client.post("/api/alerts/run-detections", headers=auth_headers)
    client.post("/api/incidents/correlate", headers=auth_headers)

    inc_res = client.get("/api/incidents", headers=auth_headers)
    items = inc_res.json()["items"]
    if len(items) > 0:
        inc_id = items[0]["id"]
        # Execute response linked to this incident
        act_res = client.post(
            "/api/response/actions",
            json={
                "action_type": "ISOLATE_HOST",
                "target_identifier": "WKSTN-FIN-04",
                "incident_id": inc_id
            },
            headers=auth_headers
        )
        assert act_res.status_code == 200

        # Check that incident notes has containment note
        detail_res = client.get(f"/api/incidents/{inc_id}", headers=auth_headers)
        assert detail_res.status_code == 200
        notes = detail_res.json()["notes"]
        containment_notes = [n for n in notes if "[CONTAINMENT EXECUTED]" in n["content"]]
        assert len(containment_notes) >= 1
