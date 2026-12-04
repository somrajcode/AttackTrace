import base64
import json
import httpx
import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.core.config import settings
from app.database.session import SessionLocal
from app.models.jira_ticket import JiraTicket, JiraComment, JiraIntegrationSetting
from app.models.response import ResponseAction
from app.services.jira.client import JiraCloudClient, JiraConfigError, JiraRateLimitError, validate_jira_base_url

client = TestClient(app)


@pytest.fixture(scope="module")
def analyst_headers():
    res = client.post(
        "/api/auth/login",
        data={"username": "analyst", "password": "AttackTrace2026!"},
    )
    assert res.status_code == 200
    return {"Authorization": f"Bearer {res.json()['access_token']}"}


@pytest.fixture(scope="module")
def admin_headers():
    res = client.post(
        "/api/auth/login",
        data={"username": "admin", "password": "AdminTrace2026!"},
    )
    assert res.status_code == 200
    return {"Authorization": f"Bearer {res.json()['access_token']}"}


@pytest.fixture(autouse=True)
def clean_jira_state():
    db = SessionLocal()
    try:
        db.query(JiraComment).delete()
        db.query(JiraTicket).delete()
        db.query(JiraIntegrationSetting).delete()
        db.commit()
    finally:
        db.close()


@pytest.fixture
def jira_env(monkeypatch):
    monkeypatch.setattr(settings, "JIRA_BASE_URL", "https://attacktrace-secops.atlassian.net")
    monkeypatch.setattr(settings, "JIRA_USER_EMAIL", "secops@example.com")
    monkeypatch.setattr(settings, "JIRA_API_TOKEN", "ATATT3xSecretTokenValue12345")
    monkeypatch.setattr(settings, "JIRA_PROJECT_KEY", "SEC")
    monkeypatch.setattr(settings, "JIRA_WEBHOOK_SECRET", "webhook-secret-999")


@pytest.fixture
def prepared_incident(analyst_headers):
    client.delete("/api/incidents/clear", headers=analyst_headers)
    client.delete("/api/alerts/clear", headers=analyst_headers)
    client.post("/api/events/seed-sample-data", headers=analyst_headers)
    client.post("/api/alerts/run-detections", headers=analyst_headers)
    client.post("/api/incidents/correlate", headers=analyst_headers)
    res = client.get("/api/incidents", headers=analyst_headers)
    assert res.status_code == 200
    items = res.json()["items"]
    assert len(items) >= 1
    return items[0]


def test_ssrf_url_validation():
    assert validate_jira_base_url("https://my-org.atlassian.net/") == "https://my-org.atlassian.net"

    invalid_urls = [
        "",
        "http://my-org.atlassian.net",
        "https://localhost",
        "https://127.0.0.1",
        "https://169.254.169.254",
        "https://10.0.0.5",
        "https://user:pass@my-org.atlassian.net",
        "https://my-org.atlassian.net:8443",
        "https://evil-domain.com",
        "https://my-org.atlassian.net/rest/api/3",
    ]
    for bad in invalid_urls:
        with pytest.raises(JiraConfigError):
            validate_jira_base_url(bad)


def test_missing_configuration_state(analyst_headers, admin_headers, monkeypatch):
    monkeypatch.setattr(settings, "JIRA_BASE_URL", "")
    monkeypatch.setattr(settings, "JIRA_USER_EMAIL", "")
    monkeypatch.setattr(settings, "JIRA_API_TOKEN", "")
    monkeypatch.setattr(settings, "JIRA_PROJECT_KEY", "")

    cfg_res = client.get("/api/jira/config-status", headers=analyst_headers)
    assert cfg_res.status_code == 200
    cfg = cfg_res.json()
    assert cfg["configured"] is False
    assert set(cfg["missing_fields"]) == {
        "JIRA_BASE_URL",
        "JIRA_USER_EMAIL",
        "JIRA_API_TOKEN",
        "JIRA_PROJECT_KEY",
    }

    # Test connection blocked for L1 analyst (admin required)
    forbid_res = client.post("/api/jira/test-connection", headers=analyst_headers)
    assert forbid_res.status_code == 403

    # Admin gets clear unconfigured error
    test_res = client.post("/api/jira/test-connection", headers=admin_headers)
    assert test_res.status_code == 200
    assert test_res.json()["configured"] is False
    assert test_res.json()["connected"] is False

    # Escalation returns 503 Service Unavailable cleanly
    sync_res = client.post("/api/jira/sync", headers=analyst_headers)
    assert sync_res.status_code == 503


def test_jira_basic_auth_and_connection_failure(admin_headers, jira_env, monkeypatch):
    captured_auth_headers = []

    def handler_ok(request: httpx.Request) -> httpx.Response:
        captured_auth_headers.append(request.headers.get("Authorization"))
        if request.url.path == "/rest/api/3/myself":
            return httpx.Response(200, json={"accountId": "acc-1", "displayName": "SecOps Bot"})
        if request.url.path == "/rest/api/3/project/SEC":
            return httpx.Response(200, json={"id": "10000", "key": "SEC", "name": "Security Operations"})
        if request.url.path == "/rest/api/3/project/SEC/statuses":
            return httpx.Response(200, json=[{"statuses": [{"name": "To Do"}, {"name": "In Progress"}, {"name": "Done"}]}])
        return httpx.Response(404)

    mock_client = JiraCloudClient(
        base_url=settings.JIRA_BASE_URL,
        user_email=settings.JIRA_USER_EMAIL,
        api_token=settings.JIRA_API_TOKEN,
        transport=httpx.MockTransport(handler_ok),
    )
    monkeypatch.setattr("app.services.jira.engine.JiraSyncEngine._build_client", lambda self: mock_client)

    res = client.post("/api/jira/test-connection", headers=admin_headers)
    assert res.status_code == 200
    data = res.json()
    assert data["connected"] is True
    assert data["project_verified"] is True
    assert data["project_name"] == "Security Operations"
    assert data["authenticated_user"] == "SecOps Bot"
    assert "To Do" in data["available_statuses"]

    # Verify strict Basic auth header construction & ensure token is never returned in JSON
    expected_b64 = base64.b64encode(b"secops@example.com:ATATT3xSecretTokenValue12345").decode()
    assert captured_auth_headers[0] == f"Basic {expected_b64}"
    assert "ATATT3xSecretTokenValue12345" not in res.text

    # Failure case: 401 unauthorized
    def handler_401(request: httpx.Request) -> httpx.Response:
        return httpx.Response(401, json={"message": "Unauthorized"})

    fail_client = JiraCloudClient(
        base_url=settings.JIRA_BASE_URL,
        user_email=settings.JIRA_USER_EMAIL,
        api_token=settings.JIRA_API_TOKEN,
        transport=httpx.MockTransport(handler_401),
    )
    monkeypatch.setattr("app.services.jira.engine.JiraSyncEngine._build_client", lambda self: fail_client)

    fail_res = client.post("/api/jira/test-connection", headers=admin_headers)
    assert fail_res.status_code == 200
    assert fail_res.json()["connected"] is False
    assert "authentication" in fail_res.json()["error"].lower()


def test_jira_rate_limit_handling(monkeypatch):
    attempts = {"count": 0}

    def handler_429_then_ok(request: httpx.Request) -> httpx.Response:
        attempts["count"] += 1
        if attempts["count"] == 1:
            return httpx.Response(429, headers={"Retry-After": "1"}, json={"message": "Too Many Requests"})
        return httpx.Response(200, json={"displayName": "Recovered Bot"})

    monkeypatch.setattr("app.services.jira.client.time.sleep", lambda _s: None)
    jc = JiraCloudClient(
        base_url="https://attacktrace-secops.atlassian.net",
        user_email="secops@example.com",
        api_token="tok-123",
        max_retries=2,
        transport=httpx.MockTransport(handler_429_then_ok),
    )
    me = jc.get_myself()
    assert me["displayName"] == "Recovered Bot"
    assert attempts["count"] == 2

    # Persistent 429 raises JiraRateLimitError
    def handler_always_429(request: httpx.Request) -> httpx.Response:
        return httpx.Response(429, headers={"Retry-After": "3"})

    jc_fail = JiraCloudClient(
        base_url="https://attacktrace-secops.atlassian.net",
        user_email="secops@example.com",
        api_token="tok-123",
        max_retries=1,
        transport=httpx.MockTransport(handler_always_429),
    )
    with pytest.raises(JiraRateLimitError):
        jc_fail.get_myself()


def test_incident_escalation_duplicate_prevention_transitions_and_comments(
    analyst_headers, jira_env, prepared_incident, monkeypatch
):
    state = {
        "issue_creates": 0,
        "status_name": "To Do",
        "status_cat": "To Do",
        "assignee": None,
        "comments": [],
    }

    def jira_handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if request.method == "POST" and path == "/rest/api/3/issue":
            state["issue_creates"] += 1
            body = json.loads(request.content.decode())
            assert body["fields"]["description"]["type"] == "doc"
            return httpx.Response(201, json={"id": "5001", "key": "SEC-101"})

        if request.method == "GET" and path == "/rest/api/3/issue/SEC-101":
            return httpx.Response(
                200,
                json={
                    "id": "5001",
                    "key": "SEC-101",
                    "fields": {
                        "project": {"key": "SEC"},
                        "summary": f"[{prepared_incident['incident_code']}] {prepared_incident['title']}",
                        "description": {"type": "doc", "version": 1, "content": [{"type": "paragraph", "content": [{"type": "text", "text": "Synced desc"}]}]},
                        "issuetype": {"name": "Task"},
                        "status": {"name": state["status_name"], "statusCategory": {"name": state["status_cat"]}},
                        "priority": {"name": "Highest"},
                        "assignee": state["assignee"],
                        "reporter": {"displayName": "SecOps Bot"},
                        "labels": ["attacktrace", prepared_incident["incident_code"]],
                        "created": "2026-12-04T10:00:00.000+0000",
                        "updated": "2026-12-04T10:05:00.000+0000",
                        "resolutiondate": "2026-12-04T10:30:00.000+0000" if state["status_cat"] == "Done" else None,
                    },
                },
            )

        if request.method == "GET" and path == "/rest/api/3/issue/SEC-101/transitions":
            return httpx.Response(
                200,
                json={
                    "transitions": [
                        {"id": "21", "name": "Start Investigation", "to": {"name": "In Progress", "statusCategory": {"name": "In Progress"}}},
                        {"id": "31", "name": "Resolve Issue", "to": {"name": "Done", "statusCategory": {"name": "Done"}}},
                    ]
                },
            )

        if request.method == "POST" and path == "/rest/api/3/issue/SEC-101/transitions":
            payload = json.loads(request.content.decode())
            tid = payload["transition"]["id"]
            if tid == "21":
                state["status_name"] = "In Progress"
                state["status_cat"] = "In Progress"
            elif tid == "31":
                state["status_name"] = "Done"
                state["status_cat"] = "Done"
            return httpx.Response(204)

        if request.method == "GET" and path == "/rest/api/3/issue/SEC-101/comment":
            return httpx.Response(200, json={"comments": state["comments"]})

        if request.method == "POST" and path == "/rest/api/3/issue/SEC-101/comment":
            payload = json.loads(request.content.decode())
            cid = str(900 + len(state["comments"]) + 1)
            comment_obj = {
                "id": cid,
                "author": {"displayName": "SOC Analyst"},
                "body": payload["body"],
                "created": "2026-12-04T10:15:00.000+0000",
            }
            state["comments"].append(comment_obj)
            return httpx.Response(201, json=comment_obj)

        if request.method == "PUT" and path == "/rest/api/3/issue/SEC-101/assignee":
            state["assignee"] = {"accountId": "usr-42", "displayName": "Admin"}
            return httpx.Response(204)

        return httpx.Response(404)

    mock_client = JiraCloudClient(
        base_url=settings.JIRA_BASE_URL,
        user_email=settings.JIRA_USER_EMAIL,
        api_token=settings.JIRA_API_TOKEN,
        transport=httpx.MockTransport(jira_handler),
    )
    monkeypatch.setattr("app.services.jira.engine.JiraSyncEngine._build_client", lambda self: mock_client)

    inc_id = prepared_incident["id"]

    # 1. Escalate incident -> creates real Jira issue
    esc1 = client.post("/api/jira/escalate", json={"incident_id": inc_id}, headers=analyst_headers)
    assert esc1.status_code == 200, esc1.text
    d1 = esc1.json()
    assert d1["created"] is True
    assert d1["ticket"]["jira_issue_key"] == "SEC-101"
    assert state["issue_creates"] == 1

    # 2. Duplicate escalation -> returns existing ticket without creating second issue in Jira
    esc2 = client.post("/api/jira/escalate", json={"incident_id": inc_id}, headers=analyst_headers)
    assert esc2.status_code == 200
    assert esc2.json()["created"] is False
    assert state["issue_creates"] == 1

    # 3. Get transitions & transition to Done -> linked incident becomes RESOLVED
    tr_list = client.get("/api/jira/tickets/SEC-101/transitions", headers=analyst_headers)
    assert tr_list.status_code == 200
    assert any(t["id"] == "31" for t in tr_list.json())

    tr_res = client.post(
        "/api/jira/tickets/SEC-101/transition",
        json={"transition_id": "31", "comment": "Containment verified"},
        headers=analyst_headers,
    )
    assert tr_res.status_code == 200
    assert tr_res.json()["status_name"] == "Done"
    assert tr_res.json()["incident_status"] == "RESOLVED"

    # 4. Assign ticket
    assign_res = client.post(
        "/api/jira/tickets/SEC-101/assign",
        json={"account_id": "usr-42"},
        headers=analyst_headers,
    )
    assert assign_res.status_code == 200
    assert assign_res.json()["assignee_display_name"] == "Admin"

    # 5. Post analyst comment
    cmt_res = client.post(
        "/api/jira/tickets/SEC-101/comments",
        json={"body": "Verified LSASS dump blocked by EDR."},
        headers=analyst_headers,
    )
    assert cmt_res.status_code == 200
    assert cmt_res.json()["sync_state"] == "SYNCED"


def test_response_engine_integration_and_partial_failure_retry(
    analyst_headers, jira_env, prepared_incident, monkeypatch
):
    inc_id = prepared_incident["id"]
    jira_up = {"healthy": True}
    posted_bodies = []

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if request.method == "POST" and path == "/rest/api/3/issue":
            return httpx.Response(201, json={"id": "6001", "key": "SEC-202"})
        if request.method == "GET" and path == "/rest/api/3/issue/SEC-202":
            return httpx.Response(
                200,
                json={
                    "id": "6001",
                    "key": "SEC-202",
                    "fields": {
                        "project": {"key": "SEC"},
                        "summary": "Linked Security Incident",
                        "issuetype": {"name": "Task"},
                        "status": {"name": "In Progress", "statusCategory": {"name": "In Progress"}},
                        "priority": {"name": "High"},
                        "created": "2026-12-04T11:00:00.000+0000",
                        "updated": "2026-12-04T11:05:00.000+0000",
                    },
                },
            )
        if request.method == "GET" and path == "/rest/api/3/search/jql":
            return httpx.Response(200, json={"issues": []})
        if request.method == "POST" and path == "/rest/api/3/issue/SEC-202/comment":
            if not jira_up["healthy"]:
                return httpx.Response(503, json={"message": "Service Unavailable"})
            payload = json.loads(request.content.decode())
            posted_bodies.append(payload)
            return httpx.Response(201, json={"id": str(len(posted_bodies)), "created": "2026-12-04T11:10:00.000+0000"})
        return httpx.Response(404)

    mock_client = JiraCloudClient(
        base_url=settings.JIRA_BASE_URL,
        user_email=settings.JIRA_USER_EMAIL,
        api_token=settings.JIRA_API_TOKEN,
        max_retries=0,
        transport=httpx.MockTransport(handler),
    )
    monkeypatch.setattr("app.services.jira.engine.JiraSyncEngine._build_client", lambda self: mock_client)

    # Link incident to SEC-202
    esc = client.post("/api/jira/escalate", json={"incident_id": inc_id}, headers=analyst_headers)
    assert esc.status_code == 200

    # Simulate Jira Cloud outage during ResponseEngine containment execution
    jira_up["healthy"] = False
    resp_act = client.post(
        "/api/response/actions",
        json={
            "action_type": "ISOLATE_HOST",
            "target_identifier": "WKSTN-FIN-04",
            "incident_id": inc_id,
            "execution_notes": "Immediate host containment",
        },
        headers=analyst_headers,
    )
    # Local response action MUST NOT fail or be lost!
    assert resp_act.status_code == 200
    assert resp_act.json()["status"] == "EXECUTED"

    # Ticket should visibly mark partial failure with pending comment
    detail = client.get("/api/jira/tickets/SEC-202", headers=analyst_headers)
    assert detail.status_code == 200
    assert detail.json()["ticket"]["sync_status"] == "PARTIAL_FAILURE"
    assert detail.json()["ticket"]["pending_comments_count"] == 1

    # Recover Jira Cloud and trigger manual sync -> pending comment retried and synced!
    jira_up["healthy"] = True
    sync_res = client.post("/api/jira/sync", headers=analyst_headers)
    assert sync_res.status_code == 200
    sync_data = sync_res.json()
    assert sync_data["pending_comments_retried"] == 1
    assert sync_data["pending_comments_succeeded"] == 1
    assert len(posted_bodies) == 1


def test_webhook_and_dashboard_metrics(analyst_headers, jira_env, prepared_incident):
    # Invalid webhook secret rejected
    bad_wh = client.post(
        "/api/jira/webhook",
        headers={"X-AttackTrace-Webhook-Secret": "wrong-secret"},
        json={"webhookEvent": "jira:issue_updated"},
    )
    assert bad_wh.status_code == 403

    # Valid webhook creates/updates local synchronized ticket & updates dashboard metrics
    ok_wh = client.post(
        "/api/jira/webhook",
        headers={"X-AttackTrace-Webhook-Secret": "webhook-secret-999"},
        json={
            "webhookEvent": "jira:issue_created",
            "issue": {
                "id": "7001",
                "key": "SEC-303",
                "fields": {
                    "project": {"key": "SEC"},
                    "summary": "Inbound Webhook SOC Case",
                    "issuetype": {"name": "Incident"},
                    "status": {"name": "In Progress", "statusCategory": {"name": "In Progress"}},
                    "priority": {"name": "High"},
                    "assignee": {"accountId": "u-1", "displayName": "SOC Analyst"},
                    "created": "2026-12-04T08:00:00.000+0000",
                    "updated": "2026-12-04T08:05:00.000+0000",
                },
            },
        },
    )
    assert ok_wh.status_code == 200
    assert ok_wh.json()["processed"] is True
    assert ok_wh.json()["ticket_key"] == "SEC-303"

    dash = client.get("/api/jira/dashboard", headers=analyst_headers)
    assert dash.status_code == 200
    d_json = dash.json()
    assert d_json["configured"] is True
    assert d_json["total_tickets"] == 1
    assert d_json["open_tickets"] == 1
    assert d_json["sla_summary"]["total_tracked"] == 1
    assert any(item["name"] == "SOC Analyst" for item in d_json["assignee_workload"])
