import pytest
from fastapi.testclient import TestClient
from app.main import app

client = TestClient(app)


def test_health_check():
    """Verify health endpoint returns status healthy and simulation mode flag."""
    response = client.get("/api/health")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "healthy"
    assert data["service"] == "AttackTrace"
    assert data["simulation_mode"] is True


def test_analyst_login_success():
    """Verify default analyst credentials authenticate and yield a valid JWT token."""
    response = client.post(
        "/api/auth/login",
        data={"username": "analyst", "password": "AttackTrace2026!"}
    )
    assert response.status_code == 200
    data = response.json()
    assert "access_token" in data
    assert data["token_type"] == "bearer"
    assert data["role"] == "analyst_l1"
    assert data["username"] == "analyst"


def test_analyst_login_json():
    """Verify JSON-body login endpoint for frontend client convenience."""
    response = client.post(
        "/api/auth/login/json",
        json={"username": "analyst", "password": "AttackTrace2026!"}
    )
    assert response.status_code == 200
    data = response.json()
    assert "access_token" in data
    assert data["role"] == "analyst_l1"


def test_admin_login_success():
    """Verify admin / lead analyst credentials authenticate properly."""
    response = client.post(
        "/api/auth/login",
        data={"username": "admin", "password": "AdminTrace2026!"}
    )
    assert response.status_code == 200
    data = response.json()
    assert data["role"] == "admin"


def test_login_invalid_password():
    """Verify bad password results in 401 Unauthorized."""
    response = client.post(
        "/api/auth/login",
        data={"username": "analyst", "password": "WrongPassword123!"}
    )
    assert response.status_code == 401
    assert "detail" in response.json()


def test_protected_me_endpoint():
    """Verify protected /api/auth/me endpoint returns analyst profile with Bearer token."""
    login_resp = client.post(
        "/api/auth/login",
        data={"username": "analyst", "password": "AttackTrace2026!"}
    )
    token = login_resp.json()["access_token"]

    me_resp = client.get(
        "/api/auth/me",
        headers={"Authorization": f"Bearer {token}"}
    )
    assert me_resp.status_code == 200
    user_info = me_resp.json()
    assert user_info["username"] == "analyst"
    assert user_info["role"] == "analyst_l1"
    assert user_info["email"] == "analyst@attacktrace.internal"
    assert user_info["is_active"] is True


def test_protected_me_unauthorized():
    """Verify accessing /api/auth/me without token returns 401."""
    response = client.get("/api/auth/me")
    assert response.status_code == 401
