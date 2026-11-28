"""Tests for AegisWLAN Genuine Authentication, RBAC & Session Security."""

import datetime
import pytest
from app import app
from auth_service import (
    create_session,
    create_user,
    get_user_by_username,
    hash_password,
    init_auth_tables,
    initialize_default_admin,
    revoke_session,
    validate_session,
    verify_user_credentials,
)
from data import incident_store


@pytest.fixture(autouse=True)
def setup_db():
    incident_store.initialize_database()
    init_auth_tables()


@pytest.fixture
def client():
    app.config["TESTING"] = True
    with app.test_client() as client:
        yield client


@pytest.fixture
def admin_token(client):
    """Create and authenticate a dedicated test administrator."""
    username = "test_admin"
    password = "AdminSecurePassword123!"
    if not get_user_by_username(username):
        create_user(username, password, role="ADMINISTRATOR")
    res = client.post("/api/admin/auth/login", json={"username": username, "password": password})
    assert res.status_code == 200
    return res.get_json()["token"]


@pytest.fixture
def analyst_token(client):
    """Create and authenticate a dedicated test security analyst."""
    username = "test_analyst"
    password = "AnalystPassword123!"
    if not get_user_by_username(username):
        create_user(username, password, role="SECURITY_ANALYST")
    res = client.post("/api/admin/auth/login", json={"username": username, "password": password})
    assert res.status_code == 200
    return res.get_json()["token"]


@pytest.fixture
def viewer_token(client):
    """Create and authenticate a dedicated test viewer."""
    username = "test_viewer"
    password = "ViewerPassword123!"
    if not get_user_by_username(username):
        create_user(username, password, role="VIEWER")
    res = client.post("/api/admin/auth/login", json={"username": username, "password": password})
    assert res.status_code == 200
    return res.get_json()["token"]


# =========================================================================
# 1. AUTHENTICATION TESTS
# =========================================================================

def test_unauthenticated_request_returns_401(client):
    """Unauthenticated request to protected admin endpoint must return 401."""
    res = client.get("/api/admin/wips/status")
    assert res.status_code == 401
    data = res.get_json()
    assert data["ok"] is False
    assert data["code"] == "AUTH_REQUIRED"


def test_missing_auth_does_not_default_to_admin(client):
    """Ensure missing credentials never grant administrator privileges."""
    res = client.post("/api/admin/wips/mode", json={"mode": "SUPERVISED_WIPS"})
    assert res.status_code == 401


def test_login_invalid_credentials_rejected(client):
    """Invalid credentials must return 401 and generic error."""
    res = client.post("/api/admin/auth/login", json={
        "username": "non_existent_user",
        "password": "wrongpassword123"
    })
    assert res.status_code == 401
    assert res.get_json()["ok"] is False


def test_login_valid_credentials_succeeds(client):
    """Valid credentials authenticate and issue session token and cookie."""
    username = "auth_test_user"
    password = "CorrectPassword123!"
    create_user(username, password, role="SECURITY_ANALYST")

    res = client.post("/api/admin/auth/login", json={
        "username": username,
        "password": password
    })
    assert res.status_code == 200
    data = res.get_json()
    assert data["ok"] is True
    assert "token" in data
    assert "csrf_token" in data
    assert data["user"]["username"] == username
    assert data["user"]["role"] == "SECURITY_ANALYST"
    assert "aegis_session" in res.headers.get("Set-Cookie", "")


def test_logout_invalidates_session(client, admin_token):
    """Logout endpoint must invalidate session token on server."""
    # Verified call before logout
    res_before = client.get(
        "/api/admin/auth/session",
        headers={"Authorization": f"Bearer {admin_token}"}
    )
    assert res_before.status_code == 200

    # Logout
    res_logout = client.post(
        "/api/admin/auth/logout",
        headers={"Authorization": f"Bearer {admin_token}"}
    )
    assert res_logout.status_code == 200

    # Call after logout must fail with 401
    res_after = client.get(
        "/api/admin/auth/session",
        headers={"Authorization": f"Bearer {admin_token}"}
    )
    assert res_after.status_code == 401


def test_expired_session_rejected(client):
    """Expired session tokens must be rejected with 401."""
    # Create expired session directly
    u = get_user_by_username("test_admin")
    if not u:
        u = create_user("test_admin", "AdminPass123!", role="ADMINISTRATOR")
    
    session = create_session(u["id"], u["username"], u["role"], duration_seconds=-10)
    res = client.get(
        "/api/admin/auth/session",
        headers={"Authorization": f"Bearer {session['token']}"}
    )
    assert res.status_code == 401
    assert "expired" in res.get_json()["error"].lower()


# =========================================================================
# 2. AUTHORIZATION & FORGED HEADER RESISTANCE TESTS
# =========================================================================

def test_viewer_cannot_execute_admin_operations(client, viewer_token):
    """VIEWER role cannot modify defense mode, vacuum, or create policies."""
    headers = {"Authorization": f"Bearer {viewer_token}"}

    # Attempt defense mode change
    res_mode = client.post("/api/admin/wips/mode", json={"mode": "SUPERVISED_WIPS"}, headers=headers)
    assert res_mode.status_code == 403
    assert res_mode.get_json()["code"] == "INSUFFICIENT_ROLE"

    # Attempt database vacuum
    res_vac = client.post("/api/admin/maintenance/vacuum", headers=headers)
    assert res_vac.status_code == 403


def test_analyst_cannot_execute_admin_only_operations(client, analyst_token):
    """SECURITY_ANALYST cannot approve containment or trigger emergency stop."""
    headers = {"Authorization": f"Bearer {analyst_token}"}

    # Attempt emergency stop
    res_estop = client.post("/api/admin/wips/emergency-stop", json={"reason": "test"}, headers=headers)
    assert res_estop.status_code == 403

    # Attempt containment approval
    res_app = client.post("/api/admin/responses/requests/1/approve", json={"review_notes": "test"}, headers=headers)
    assert res_app.status_code == 403


def test_analyst_can_execute_permitted_operations(client, analyst_token):
    """SECURITY_ANALYST can reject response requests and evaluate policies."""
    headers = {"Authorization": f"Bearer {analyst_token}"}

    # Create request
    from data.incident_store import create_response_request
    req_id = create_response_request({
        "target_bssid": "cc:cc:cc:cc:cc:01",
        "target_ssid": "Test-AP",
        "reason": "Test",
    })

    # Reject request (permitted for analyst)
    res_rej = client.post(
        f"/api/admin/responses/requests/{req_id}/reject",
        json={"review_notes": "Legitimate neighbor AP"},
        headers=headers
    )
    assert res_rej.status_code == 200


def test_forged_headers_do_not_escalate_privilege(client, viewer_token):
    """Supplying X-Admin-Role: ADMINISTRATOR with a VIEWER token must be rejected."""
    headers = {
        "Authorization": f"Bearer {viewer_token}",
        "X-Admin-Role": "ADMINISTRATOR",
        "X-Admin-User": "admin",
    }
    res = client.post("/api/admin/wips/mode", json={"mode": "SUPERVISED_WIPS"}, headers=headers)
    assert res.status_code == 403
    assert "VIEWER" in res.get_json()["error"]


def test_forged_headers_do_not_change_audit_attribution(client, viewer_token):
    """Audit attribution must reflect authenticated token identity, not header."""
    headers = {
        "Authorization": f"Bearer {viewer_token}",
        "X-Admin-User": "spoofed_superadmin",
        "X-Admin-Role": "ROOT",
    }
    # Read status (viewer allowed)
    res = client.get("/api/admin/wips/status", headers=headers)
    assert res.status_code == 200
    session_info = res.get_json()["session"]
    assert session_info["current_user"] == "test_viewer"
    assert session_info["role"] == "VIEWER"


# =========================================================================
# 3. SESSION SECURITY & BRUTE-FORCE LOCKOUT TESTS
# =========================================================================

def test_brute_force_lockout(client):
    """5 consecutive failed logins must trigger temporary account lockout."""
    username = "lockout_victim"
    password = "CorrectPass123!"
    create_user(username, password, role="VIEWER")

    # 4 failed attempts
    for _ in range(4):
        res = client.post("/api/admin/auth/login", json={"username": username, "password": "wrong"})
        assert res.status_code == 401

    # 5th failed attempt -> locks account
    res5 = client.post("/api/admin/auth/login", json={"username": username, "password": "wrong"})
    assert res5.status_code == 429
    assert "locked" in res5.get_json()["error"].lower()

    # Even with correct password, account remains locked
    res_locked = client.post("/api/admin/auth/login", json={"username": username, "password": password})
    assert res_locked.status_code == 429


def test_cookie_csrf_protection(client):
    """State-changing requests using cookie transport require X-CSRF-Token."""
    username = "csrf_test_user"
    password = "CsrfPassword123!"
    create_user(username, password, role="ADMINISTRATOR")

    # Login to receive cookie
    res_login = client.post("/api/admin/auth/login", json={"username": username, "password": password})
    assert res_login.status_code == 200
    csrf_token = res_login.get_json()["csrf_token"]

    # State-changing request WITHOUT CSRF header must fail with 403
    res_no_csrf = client.post("/api/admin/wips/mode", json={"mode": "SUPERVISED_WIPS"})
    assert res_no_csrf.status_code == 403
    assert res_no_csrf.get_json()["code"] == "CSRF_FAILED"

    # State-changing request WITH correct CSRF header must succeed
    res_with_csrf = client.post(
        "/api/admin/wips/mode",
        json={"mode": "SUPERVISED_WIPS"},
        headers={"X-CSRF-Token": csrf_token}
    )
    assert res_with_csrf.status_code == 200
