"""Comprehensive test suite for Simplified Wi-Fi Network Administration & Router Access Control."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
import pytest
from app import app
from auth_service import create_user, init_auth_tables
from router_service import init_router_tables, register_managed_network, unregister_managed_network, save_router_config

DB_PATH = Path("backend/data/netshield.db")


def _clean_test_db():
    if not DB_PATH.exists():
        return
    with sqlite3.connect(DB_PATH) as conn:
        cur = conn.cursor()
        cur.execute("DELETE FROM managed_wifi_networks WHERE bssid IN ('00:11:22:33:44:55', 'AA:BB:CC:DD:EE:11', '11:22:33:44:55:77');")
        cur.execute("DELETE FROM managed_devices WHERE mac_address LIKE '12:34:56%' OR mac_address LIKE '11:22:33%';")
        cur.execute("DELETE FROM connection_activity_log WHERE device_mac LIKE '12:34:56%' OR device_mac LIKE '11:22:33%';")
        cur.execute("DELETE FROM network_identities WHERE bssid IN ('00:11:22:33:44:55', 'AA:BB:CC:DD:EE:11');")
        cur.execute("UPDATE router_integration_configs SET router_name = 'Primary Wi-Fi Router', router_type = 'unconfigured', target_bssid = NULL, host = NULL, status = 'UNCONFIGURED', status_message = 'Router monitoring is not configured.';")
        conn.commit()


@pytest.fixture(scope="module")
def wifi_admin_client():
    app.config["TESTING"] = True
    init_auth_tables()
    init_router_tables()
    _clean_test_db()

    # Provision test users with specific roles
    create_user("wifi_admin_user", "AdminPass123!", role="ADMINISTRATOR", full_name="Admin User")
    create_user("wifi_analyst_user", "AnalystPass123!", role="SECURITY_ANALYST", full_name="Analyst User")
    create_user("wifi_viewer_user", "ViewerPass123!", role="VIEWER", full_name="Viewer User")

    with app.test_client() as client:
        # Authenticate admin
        resp = client.post(
            "/api/admin/auth/login",
            data=json.dumps({"username": "wifi_admin_user", "password": "AdminPass123!"}),
            content_type="application/json",
        )
        assert resp.status_code == 200, f"Login failed: {resp.get_json()}"
        admin_token = resp.get_json()["token"]
        admin_csrf = resp.get_json()["csrf_token"]

        # Authenticate analyst
        resp = client.post(
            "/api/admin/auth/login",
            data=json.dumps({"username": "wifi_analyst_user", "password": "AnalystPass123!"}),
            content_type="application/json",
        )
        assert resp.status_code == 200
        analyst_token = resp.get_json()["token"]
        analyst_csrf = resp.get_json()["csrf_token"]

        # Authenticate viewer
        resp = client.post(
            "/api/admin/auth/login",
            data=json.dumps({"username": "wifi_viewer_user", "password": "ViewerPass123!"}),
            content_type="application/json",
        )
        assert resp.status_code == 200
        viewer_token = resp.get_json()["token"]
        viewer_csrf = resp.get_json()["csrf_token"]

        client.admin_headers = {
            "Authorization": f"Bearer {admin_token}",
            "X-CSRF-Token": admin_csrf,
        }
        client.analyst_headers = {
            "Authorization": f"Bearer {analyst_token}",
            "X-CSRF-Token": analyst_csrf,
        }
        client.viewer_headers = {
            "Authorization": f"Bearer {viewer_token}",
            "X-CSRF-Token": viewer_csrf,
        }

        yield client

    # Teardown: Clean up all test records so database remains clean
    _clean_test_db()


def test_wifi_overview_summary_cards(wifi_admin_client):
    """Verify overview endpoint returns 4 top summary metrics without complex jargon."""
    resp = wifi_admin_client.get("/api/admin/wifi/overview", headers=wifi_admin_client.admin_headers)
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["ok"] is True
    summary = data["summary"]
    assert "available_networks" in summary
    assert "my_networks" in summary
    assert "connected_devices" in summary
    assert "unknown_devices" in summary
    assert "router_status" in data
    assert "recent_activity" in data
    assert "scanner_status" in data


def test_wifi_networks_status_classification(wifi_admin_client):
    """Verify networks are listed with My Network / Authorized / Unknown status."""
    test_bssid = "00:11:22:33:44:55"
    register_managed_network(
        bssid=test_bssid,
        ssid="Office_Secure_WiFi",
        is_my_network=True,
        security_type="WPA3-Enterprise",
        vendor="Cisco Systems",
        notes="Primary Office Network",
        registered_by="wifi_admin_user",
        set_as_monitored=True,
    )

    resp = wifi_admin_client.get("/api/admin/wifi/networks", headers=wifi_admin_client.admin_headers)
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["ok"] is True
    networks = data["networks"]
    assert isinstance(networks, list)

    # Find the registered network
    matched = next((n for n in networks if n["bssid"] == test_bssid), None)
    assert matched is not None
    assert matched["status"] == "MY_NETWORK"
    assert matched["status_label"] == "My Network"
    assert matched["is_my_network"] is True
    assert matched["is_authorized"] is True


def test_register_and_unregister_network(wifi_admin_client):
    """Test registering an authorized network and unregistering it."""
    test_bssid = "AA:BB:CC:DD:EE:11"
    # Register as Authorized (guest/partner network)
    resp = wifi_admin_client.post(
        "/api/admin/wifi/networks/register",
        data=json.dumps({
            "bssid": test_bssid,
            "ssid": "Guest_Lounge_WiFi",
            "is_my_network": False,
            "security_type": "WPA2-PSK",
            "notes": "Authorized Guest Network",
        }),
        content_type="application/json",
        headers=wifi_admin_client.analyst_headers,
    )
    assert resp.status_code == 200
    assert resp.get_json()["ok"] is True

    # Verify details endpoint
    resp_details = wifi_admin_client.get(
        f"/api/admin/wifi/networks/{test_bssid}/details",
        headers=wifi_admin_client.viewer_headers,
    )
    assert resp_details.status_code == 200
    details = resp_details.get_json()["details"]
    assert details["status"] == "AUTHORIZED"
    assert details["ssid"] == "Guest_Lounge_WiFi"

    # Unregister with admin account
    resp_unreg = wifi_admin_client.post(
        "/api/admin/wifi/networks/unregister",
        data=json.dumps({"bssid": test_bssid}),
        content_type="application/json",
        headers=wifi_admin_client.admin_headers,
    )
    assert resp_unreg.status_code == 200
    assert resp_unreg.get_json()["ok"] is True


def test_connected_devices_unconfigured_behavior(wifi_admin_client):
    """Verify that unconfigured router returns honest configured=False and empty devices."""
    # Reset router to unconfigured
    save_router_config(
        router_name="Primary Wi-Fi Router",
        router_type="unconfigured",
        host="",
    )

    resp = wifi_admin_client.get("/api/admin/wifi/devices", headers=wifi_admin_client.viewer_headers)
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["ok"] is True
    assert data["configured"] is False
    assert data["devices"] == []
    assert data["active_count"] is None
    assert "Router integration is not configured" in data["message"]
    assert "instructions" in data


def test_allow_device(wifi_admin_client):
    """Test allowing a device on a managed network."""
    test_mac = "12:34:56:78:9A:BC"
    resp = wifi_admin_client.post(
        "/api/admin/wifi/devices/allow",
        data=json.dumps({
            "mac_address": test_mac,
            "device_name": "Admin Laptop",
            "target_bssid": "00:11:22:33:44:55",
        }),
        content_type="application/json",
        headers=wifi_admin_client.analyst_headers,
    )
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["ok"] is True
    assert data["result"]["status"] == "AUTHORIZED"


def test_block_device_requires_confirmation_and_owned_network(wifi_admin_client):
    """Test that blocking requires confirmed=True and refuses unowned networks."""
    test_mac = "12:34:56:78:9A:DE"

    # 1. Missing confirmation -> HTTP 400
    resp_no_conf = wifi_admin_client.post(
        "/api/admin/wifi/devices/block",
        data=json.dumps({
            "mac_address": test_mac,
            "reason": "Suspicious Activity",
            "target_bssid": "00:11:22:33:44:55",
            "confirmed": False,
        }),
        content_type="application/json",
        headers=wifi_admin_client.admin_headers,
    )
    assert resp_no_conf.status_code == 400
    assert "Confirmation required" in resp_no_conf.get_json()["error"]

    # 2. Block attempt on external/unregistered network -> HTTP 403
    resp_unowned = wifi_admin_client.post(
        "/api/admin/wifi/devices/block",
        data=json.dumps({
            "mac_address": test_mac,
            "reason": "Test Block",
            "target_bssid": "99:88:77:66:55:44",  # Not owned
            "confirmed": True,
        }),
        content_type="application/json",
        headers=wifi_admin_client.admin_headers,
    )
    assert resp_unowned.status_code == 403
    assert "UNAUTHORIZED_TARGET_NETWORK" in str(resp_unowned.get_json())

    # 3. Block on owned network with unconfigured router -> Reports honest router unconfigured status
    resp_unconf = wifi_admin_client.post(
        "/api/admin/wifi/devices/block",
        data=json.dumps({
            "mac_address": test_mac,
            "reason": "Policy violation",
            "target_bssid": "00:11:22:33:44:55",
            "confirmed": True,
        }),
        content_type="application/json",
        headers=wifi_admin_client.admin_headers,
    )
    assert resp_unconf.status_code == 400
    data = resp_unconf.get_json()
    assert data["ok"] is False
    assert "Router integration is not configured" in data["message"]


def test_disconnect_device_requires_confirmation(wifi_admin_client):
    """Test that disconnecting requires confirmed=True."""
    test_mac = "12:34:56:78:9A:FF"
    resp = wifi_admin_client.post(
        "/api/admin/wifi/devices/disconnect",
        data=json.dumps({
            "mac_address": test_mac,
            "target_bssid": "00:11:22:33:44:55",
            "confirmed": False,
        }),
        content_type="application/json",
        headers=wifi_admin_client.admin_headers,
    )
    assert resp.status_code == 400
    assert "Confirmation required" in resp.get_json()["error"]


def test_activity_log_retrieval(wifi_admin_client):
    """Verify activity log records administrative actions and reports router status."""
    resp = wifi_admin_client.get("/api/admin/wifi/activity-log", headers=wifi_admin_client.viewer_headers)
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["ok"] is True
    assert "events" in data
    assert "router_logging_supported" in data
    assert isinstance(data["events"], list)
    # The allow action from earlier should be recorded
    assert any("Device Allowed" in e.get("event", "") for e in data["events"])


def test_rbac_enforcement_on_wifi_endpoints(wifi_admin_client):
    """Verify VIEWER cannot register/block, and ANALYST cannot block."""
    test_mac = "11:22:33:44:55:66"

    # Viewer cannot register a network (HTTP 403)
    resp = wifi_admin_client.post(
        "/api/admin/wifi/networks/register",
        data=json.dumps({"bssid": "11:22:33:44:55:77", "ssid": "Test"}),
        content_type="application/json",
        headers=wifi_admin_client.viewer_headers,
    )
    assert resp.status_code == 403

    # Analyst cannot block a device (HTTP 403)
    resp = wifi_admin_client.post(
        "/api/admin/wifi/devices/block",
        data=json.dumps({"mac_address": test_mac, "confirmed": True, "target_bssid": "00:11:22:33:44:55"}),
        content_type="application/json",
        headers=wifi_admin_client.analyst_headers,
    )
    assert resp.status_code == 403


def test_clear_monitored_network_and_overview_timestamp(wifi_admin_client):
    """Verify monitoring target can be assigned, timestamped in overview, and disabled."""
    test_bssid = "00:11:22:33:44:55"
    set_resp = wifi_admin_client.post(
        "/api/admin/wifi/networks/set-monitored",
        data=json.dumps({"bssid": test_bssid}),
        content_type="application/json",
        headers=wifi_admin_client.analyst_headers,
    )
    assert set_resp.status_code == 200
    assert set_resp.get_json()["ok"] is True

    overview = wifi_admin_client.get("/api/admin/wifi/overview", headers=wifi_admin_client.viewer_headers)
    assert overview.status_code == 200
    ov_data = overview.get_json()
    assert ov_data["monitored_network"] is not None
    assert ov_data["monitored_network"]["bssid"] == test_bssid
    assert ov_data["monitoring_config_timestamp"] is not None

    # Viewer cannot disable monitoring (HTTP 403)
    viewer_clear = wifi_admin_client.post(
        "/api/admin/wifi/networks/clear-monitored",
        data=json.dumps({}),
        content_type="application/json",
        headers=wifi_admin_client.viewer_headers,
    )
    assert viewer_clear.status_code == 403

    # Analyst can disable monitoring (HTTP 200)
    clear_resp = wifi_admin_client.post(
        "/api/admin/wifi/networks/clear-monitored",
        data=json.dumps({}),
        content_type="application/json",
        headers=wifi_admin_client.analyst_headers,
    )
    assert clear_resp.status_code == 200
    assert clear_resp.get_json()["ok"] is True

    overview_after = wifi_admin_client.get("/api/admin/wifi/overview", headers=wifi_admin_client.viewer_headers)
    assert overview_after.status_code == 200
    assert overview_after.get_json()["monitored_network"] is None
