"""Tests for AegisWLAN WIPS Administration, Governance & Security Service."""

import json
import pytest
from app import app
from data import incident_store


from auth_service import init_auth_tables, create_user, get_user_by_username


@pytest.fixture
def client():
    app.config["TESTING"] = True
    incident_store.initialize_database()
    init_auth_tables()

    username = "service_test_admin"
    password = "ServiceAdminPassword123!"
    u = get_user_by_username(username)
    if not u:
        create_user(username, password, role="ADMINISTRATOR")

    with app.test_client() as c:
        # Authenticate as administrator
        login_res = c.post("/api/admin/auth/login", json={"username": username, "password": password})
        assert login_res.status_code == 200, f"Login failed: {login_res.get_json()}"
        token = login_res.get_json()["token"]

        class AuthenticatedClient:
            def __init__(self, raw_client, auth_token):
                self._c = raw_client
                self.token = auth_token
                self.headers = {"Authorization": f"Bearer {auth_token}"}

            def _merge_headers(self, kwargs):
                h = dict(self.headers)
                if "headers" in kwargs:
                    h.update(kwargs["headers"])
                kwargs["headers"] = h
                return kwargs

            def get(self, *args, **kwargs):
                return self._c.get(*args, **self._merge_headers(kwargs))

            def post(self, *args, **kwargs):
                return self._c.post(*args, **self._merge_headers(kwargs))

            def put(self, *args, **kwargs):
                return self._c.put(*args, **self._merge_headers(kwargs))

            def patch(self, *args, **kwargs):
                return self._c.patch(*args, **self._merge_headers(kwargs))

            def delete(self, *args, **kwargs):
                return self._c.delete(*args, **self._merge_headers(kwargs))

        yield AuthenticatedClient(c, token)


# =========================================================================
# SECTION 1: GLOBAL DEFENSE POSTURE & EMERGENCY OVERSIGHT TESTS
# =========================================================================

def test_wips_status_endpoint(client):
    res = client.get("/api/admin/wips/status")
    assert res.status_code == 200
    data = res.get_json()
    assert data["ok"] is True
    assert "defense_mode" in data
    assert "subsystems" in data
    assert data["subsystems"]["backend"]["status"] == "online"
    assert data["subsystems"]["database"]["status"] == "connected"
    assert "response_governance" in data


def test_set_defense_mode_validation(client):
    # Reject AUTOMATED_WIPS with honest error
    res_auto = client.post("/api/admin/wips/mode", json={"mode": "AUTOMATED_WIPS"})
    assert res_auto.status_code == 400
    assert "unavailable" in res_auto.get_json()["error"]

    # Reject invalid mode
    res_inv = client.post("/api/admin/wips/mode", json={"mode": "RANDOM_MODE"})
    assert res_inv.status_code == 400

    # Accept SUPERVISED_WIPS
    res_sup = client.post("/api/admin/wips/mode", json={"mode": "SUPERVISED_WIPS", "reason": "Test upgrade"})
    assert res_sup.status_code == 200
    assert res_sup.get_json()["defense_mode"]["mode"] == "SUPERVISED_WIPS"

    # Reset to PASSIVE_WIDS
    res_pas = client.post("/api/admin/wips/mode", json={"mode": "PASSIVE_WIDS", "reason": "Test restore"})
    assert res_pas.status_code == 200
    assert res_pas.get_json()["defense_mode"]["mode"] == "PASSIVE_WIDS"


def test_emergency_stop_lifecycle(client):
    # Enqueue a test response request
    res_req = client.post("/api/admin/responses/requests", json={
        "target_bssid": "00:11:22:33:44:55",
        "target_ssid": "RogueNet",
        "triggering_policy": "POL-02",
        "reason": "Evil twin detected",
        "risk_level": "Critical"
    })
    assert res_req.status_code == 201
    req_id = res_req.get_json()["request"]["id"]

    # Trigger emergency stop
    res_stop = client.post("/api/admin/wips/emergency-stop", json={"reason": "Drill test"})
    assert res_stop.status_code == 200
    data_stop = res_stop.get_json()
    assert data_stop["emergency_stop"] is True

    # Approval should be blocked while emergency stop is active
    res_app = client.post(f"/api/admin/responses/requests/{req_id}/approve", json={
        "review_notes": "Attempt during emergency stop"
    })
    assert res_app.status_code == 409
    assert "Emergency Stop is currently ACTIVE" in res_app.get_json()["error"]

    # Clear emergency stop
    res_clear = client.post("/api/admin/wips/emergency-stop/clear", json={"reason": "Drill complete"})
    assert res_clear.status_code == 200
    assert res_clear.get_json()["emergency_stop"] is False


# =========================================================================
# SECTION 2: NETWORK IDENTITY & CLASSIFICATION MATRIX TESTS
# =========================================================================

def test_network_identities_crud(client):
    test_bssid = "aa:bb:cc:dd:ee:01"
    # Create
    res_create = client.post("/api/admin/identities", json={
        "bssid": test_bssid,
        "ssid": "CorpSecure",
        "trust_tier": "SANCTIONED_CORP",
        "organization": "AegisCorp",
        "location_zone": "Building 1 - HQ",
        "verification_status": "VERIFIED",
        "notes": "Verified primary access point."
    })
    assert res_create.status_code == 200
    identity = res_create.get_json()["identity"]
    assert identity["trust_tier"] == "SANCTIONED_CORP"

    # Read
    res_list = client.get("/api/admin/identities?tier=SANCTIONED_CORP")
    assert res_list.status_code == 200
    identities = res_list.get_json()["identities"]
    assert any(i["bssid"] == test_bssid for i in identities)
    assert res_list.get_json()["tier_counts"]["SANCTIONED_CORP"] >= 1

    # Delete
    res_del = client.delete(f"/api/admin/identities/{test_bssid}")
    assert res_del.status_code == 200
    assert "removed" in res_del.get_json()["message"]


def test_sanctioned_corp_containment_protection(client):
    # Register sanctioned corporate network
    corp_bssid = "aa:bb:cc:dd:ee:99"
    client.post("/api/admin/identities", json={
        "bssid": corp_bssid,
        "ssid": "AegisCorporate",
        "trust_tier": "SANCTIONED_CORP",
        "verification_status": "VERIFIED"
    })

    # Enqueue response targeting this corporate network
    res_req = client.post("/api/admin/responses/requests", json={
        "target_bssid": corp_bssid,
        "target_ssid": "AegisCorporate",
        "triggering_policy": "POL-04",
        "reason": "Test deauth burst against corporate AP",
        "risk_level": "High"
    })
    req_id = res_req.get_json()["request"]["id"]

    # Attempt approval - MUST be blocked by blast-radius safety rule!
    res_app = client.post(f"/api/admin/responses/requests/{req_id}/approve", json={
        "review_notes": "Admin approval test"
    })
    assert res_app.status_code == 409
    assert "SANCTIONED_CORP" in res_app.get_json()["error"]

    # Clean up test identity
    client.delete(f"/api/admin/identities/{corp_bssid}")


# =========================================================================
# SECTION 3: AIRSPACE SECURITY POLICY TESTS
# =========================================================================

def test_policies_crud_and_safety(client):
    # List core policies
    res_list = client.get("/api/admin/policies")
    assert res_list.status_code == 200
    policies = res_list.get_json()["policies"]
    assert len(policies) >= 5
    assert any(p["policy_id"] == "POL-01" for p in policies)

    # Toggle policy
    res_toggle = client.patch("/api/admin/policies/POL-01/toggle", json={"enabled": False})
    assert res_toggle.status_code == 200
    assert res_toggle.get_json()["policy"]["enabled"] is False

    res_toggle_on = client.patch("/api/admin/policies/POL-01/toggle", json={"enabled": True})
    assert res_toggle_on.status_code == 200
    assert res_toggle_on.get_json()["policy"]["enabled"] is True

    # Reject deleting core baseline policy
    res_del_core = client.delete("/api/admin/policies/POL-01")
    assert res_del_core.status_code == 400
    assert "cannot be deleted" in res_del_core.get_json()["error"]


# =========================================================================
# SECTION 4 & 5: MAINTENANCE & STORAGE HEALTH TESTS
# =========================================================================

def test_maintenance_storage_and_vacuum(client):
    res_storage = client.get("/api/admin/maintenance/storage")
    assert res_storage.status_code == 200
    data = res_storage.get_json()
    assert "storage" in data
    assert "database_health" in data
    assert data["database_health"]["integrity_check"] == "ok"

    # Vacuum
    res_vac = client.post("/api/admin/maintenance/vacuum")
    assert res_vac.status_code == 200
    assert "freed_bytes" in res_vac.get_json()

    # Retention preview
    res_prev = client.post("/api/admin/maintenance/cleanup/preview", json={"incidents_days": 1})
    assert res_prev.status_code == 200
    assert "eligible_incidents" in res_prev.get_json()["preview"]


def test_backup_creation_and_listing(client):
    res_create = client.post("/api/admin/maintenance/backups/create")
    assert res_create.status_code == 201
    data = res_create.get_json()
    assert "backup" in data
    assert data["backup"]["integrity"] == "ok"

    res_list = client.get("/api/admin/maintenance/backups")
    assert res_list.status_code == 200
    assert res_list.get_json()["count"] >= 1


# =========================================================================
# SECTION 6: ADMINISTRATIVE SECURITY, RBAC & AUDIT LOGS TESTS
# =========================================================================

def test_rbac_permission_enforcement(client):
    # Create and authenticate a VIEWER user
    viewer_name = "test_rbac_viewer"
    viewer_pass = "ViewerPass123!"
    if not get_user_by_username(viewer_name):
        create_user(viewer_name, viewer_pass, role="VIEWER")

    raw_client = client._c
    res_login_viewer = raw_client.post("/api/admin/auth/login", json={"username": viewer_name, "password": viewer_pass})
    viewer_token = res_login_viewer.get_json()["token"]

    # VIEWER role attempting administrative modification should receive 403 Forbidden
    res_denied = raw_client.post(
        "/api/admin/wips/mode",
        json={"mode": "SUPERVISED_WIPS"},
        headers={"Authorization": f"Bearer {viewer_token}"}
    )
    assert res_denied.status_code == 403
    assert "Forbidden" in res_denied.get_json()["error"]

    # Session info for viewer
    res_sess = raw_client.get("/api/admin/auth/session", headers={"Authorization": f"Bearer {viewer_token}"})
    assert res_sess.status_code == 200
    sess = res_sess.get_json()
    assert sess["user"]["username"] == viewer_name
    assert sess["role"] == "VIEWER"
    assert "defense:write" not in sess["permissions"]
    assert "identities:read" in sess["permissions"]


def test_audit_logs_recording_and_export(client):
    # Query audit logs
    res_logs = client.get("/api/admin/audit-logs")
    assert res_logs.status_code == 200
    logs = res_logs.get_json()["audit_logs"]
    assert len(logs) >= 1  # Previous tests logged actions!

    # Export CSV
    res_csv = client.get("/api/admin/audit-logs/export?format=csv")
    assert res_csv.status_code == 200
    assert "timestamp,actor,role,action" in res_csv.data.decode("utf-8")
