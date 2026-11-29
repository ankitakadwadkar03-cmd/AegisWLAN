"""Router and Access Point Integration Service for AegisWLAN Wi-Fi Administration.

Provides genuine integration boundaries for network access control, client monitoring,
and authorized Wi-Fi network management. Does NOT perform RF attacks or deauth frames;
all client operations operate via infrastructure-side router/AP controls on administrator-owned networks.
"""

from __future__ import annotations

import datetime
import json
import logging
import re
import sqlite3
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
import urllib.request
import urllib.error

logger = logging.getLogger(__name__)

DB_PATH = Path(__file__).resolve().parent / "data" / "netshield.db"

MAC_REGEX = re.compile(r"^([0-9A-Fa-f]{2}[:-]){5}([0-9A-Fa-f]{2})$")


def init_router_tables() -> None:
    """Initialize database tables for managed networks, router configurations, and activity logs."""
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(DB_PATH) as conn:
        cursor = conn.cursor()

        # 1. Managed / Authorized Wi-Fi Networks
        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS managed_wifi_networks (
                bssid           TEXT PRIMARY KEY,
                ssid            TEXT NOT NULL,
                is_my_network   INTEGER NOT NULL DEFAULT 1,
                security_type   TEXT,
                channel         TEXT,
                vendor          TEXT,
                notes           TEXT,
                registered_by   TEXT NOT NULL,
                registered_at   TEXT NOT NULL,
                is_monitored    INTEGER NOT NULL DEFAULT 0
            );
            """
        )

        # 2. Router Integration Configuration
        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS router_integration_configs (
                id                  INTEGER PRIMARY KEY AUTOINCREMENT,
                router_name         TEXT NOT NULL DEFAULT 'Primary Wi-Fi Router',
                router_type         TEXT NOT NULL DEFAULT 'unconfigured',
                target_bssid        TEXT,
                host                TEXT,
                port                INTEGER DEFAULT 80,
                username            TEXT,
                password_or_token   TEXT,
                use_https           INTEGER DEFAULT 0,
                verify_ssl          INTEGER DEFAULT 0,
                status              TEXT NOT NULL DEFAULT 'UNCONFIGURED',
                status_message      TEXT NOT NULL DEFAULT 'Router monitoring is not configured.',
                last_sync_at        TEXT,
                is_active           INTEGER NOT NULL DEFAULT 1,
                created_at          TEXT NOT NULL,
                updated_at          TEXT NOT NULL
            );
            """
        )

        # 3. Known / Managed Client Devices
        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS managed_devices (
                mac_address         TEXT PRIMARY KEY,
                device_name         TEXT,
                network_bssid       TEXT NOT NULL,
                ip_address          TEXT,
                connection_status   TEXT NOT NULL DEFAULT 'CONNECTED',
                authorization_status TEXT NOT NULL DEFAULT 'UNKNOWN',
                vendor              TEXT,
                first_seen          TEXT NOT NULL,
                last_seen           TEXT NOT NULL,
                blocked_reason      TEXT,
                updated_by          TEXT,
                updated_at          TEXT NOT NULL
            );
            """
        )

        # 4. Connection Activity Log
        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS connection_activity_log (
                id              INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp       TEXT NOT NULL,
                device_mac      TEXT NOT NULL,
                device_name     TEXT,
                target_bssid    TEXT NOT NULL,
                target_ssid     TEXT,
                event           TEXT NOT NULL,
                result          TEXT NOT NULL,
                actor           TEXT NOT NULL DEFAULT 'system',
                details         TEXT
            );
            """
        )

        # Seed default unconfigured router profile if table is empty
        cursor.execute("SELECT count(*) FROM router_integration_configs;")
        if cursor.fetchone()[0] == 0:
            now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
            cursor.execute(
                """
                INSERT INTO router_integration_configs (
                    router_name, router_type, status, status_message, is_active, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    "Primary Wi-Fi Router",
                    "unconfigured",
                    "UNCONFIGURED",
                    "Router monitoring is not configured.",
                    1,
                    now_iso,
                    now_iso,
                ),
            )
        conn.commit()


# ============================================================================
# MANAGED NETWORKS MANAGEMENT
# ============================================================================

def get_managed_networks() -> List[Dict[str, Any]]:
    """Retrieve all networks registered as 'My Network' or 'Authorized'."""
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        cursor.execute(
            "SELECT * FROM managed_wifi_networks ORDER BY is_monitored DESC, is_my_network DESC, ssid ASC;"
        )
        return [dict(row) for row in cursor.fetchall()]


def get_managed_network(bssid: str) -> Optional[Dict[str, Any]]:
    """Retrieve a single managed network by BSSID."""
    norm_bssid = bssid.strip().upper()
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM managed_wifi_networks WHERE bssid = ?;", (norm_bssid,))
        row = cursor.fetchone()
        return dict(row) if row else None


def register_managed_network(
    bssid: str,
    ssid: str,
    is_my_network: bool = True,
    security_type: Optional[str] = None,
    channel: Optional[str] = None,
    vendor: Optional[str] = None,
    notes: Optional[str] = None,
    registered_by: str = "admin",
    set_as_monitored: bool = False,
) -> Dict[str, Any]:
    """Register or update a Wi-Fi network as 'My Network' or 'Authorized'."""
    norm_bssid = bssid.strip().upper()
    if not MAC_REGEX.match(norm_bssid):
        raise ValueError(f"Invalid BSSID format: '{bssid}'. Must be standard 6-byte hex format (XX:XX:XX:XX:XX:XX).")

    clean_ssid = (ssid or "Unnamed Network").strip()
    now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()

    with sqlite3.connect(DB_PATH) as conn:
        cursor = conn.cursor()

        if set_as_monitored:
            # Clear previous monitored flag
            cursor.execute("UPDATE managed_wifi_networks SET is_monitored = 0;")

        cursor.execute(
            """
            INSERT INTO managed_wifi_networks (
                bssid, ssid, is_my_network, security_type, channel, vendor, notes, registered_by, registered_at, is_monitored
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(bssid) DO UPDATE SET
                ssid = excluded.ssid,
                is_my_network = excluded.is_my_network,
                security_type = COALESCE(excluded.security_type, managed_wifi_networks.security_type),
                channel = COALESCE(excluded.channel, managed_wifi_networks.channel),
                vendor = COALESCE(excluded.vendor, managed_wifi_networks.vendor),
                notes = COALESCE(excluded.notes, managed_wifi_networks.notes),
                registered_by = excluded.registered_by,
                is_monitored = CASE WHEN excluded.is_monitored = 1 THEN 1 ELSE managed_wifi_networks.is_monitored END;
            """,
            (
                norm_bssid,
                clean_ssid,
                1 if is_my_network else 0,
                security_type,
                channel,
                vendor,
                notes,
                registered_by,
                now_iso,
                1 if set_as_monitored else 0,
            ),
        )

        # Sync to network_identities for backwards compatibility with WIDS
        tier = "SANCTIONED_CORP" if is_my_network else "AUTHORIZED_GUEST"
        cursor.execute(
            """
            INSERT INTO network_identities (
                bssid, ssid, trust_tier, organization, verification_status, last_observed, notes, updated_by, updated_at
            ) VALUES (?, ?, ?, ?, 'VERIFIED', ?, ?, ?, ?)
            ON CONFLICT(bssid) DO UPDATE SET
                ssid = excluded.ssid,
                trust_tier = excluded.trust_tier,
                verification_status = 'VERIFIED',
                notes = excluded.notes,
                updated_by = excluded.updated_by,
                updated_at = excluded.updated_at;
            """,
            (
                norm_bssid,
                clean_ssid,
                tier,
                "Admin Managed",
                now_iso,
                notes or ("Registered as " + ("My Network" if is_my_network else "Authorized Network")),
                registered_by,
                now_iso,
            ),
        )
        conn.commit()

    return get_managed_network(norm_bssid) or {}


def unregister_managed_network(bssid: str, actor: str = "admin") -> bool:
    """Remove a network from managed status, returning it to 'Unknown'."""
    norm_bssid = bssid.strip().upper()
    with sqlite3.connect(DB_PATH) as conn:
        cursor = conn.cursor()
        cursor.execute("DELETE FROM managed_wifi_networks WHERE bssid = ?;", (norm_bssid,))
        deleted = cursor.rowcount > 0

        # Also remove/reset from network_identities
        cursor.execute("DELETE FROM network_identities WHERE bssid = ?;", (norm_bssid,))
        conn.commit()
    return deleted


def set_monitored_network(bssid: str) -> bool:
    """Select a specific authorized network for active router monitoring."""
    norm_bssid = bssid.strip().upper()
    with sqlite3.connect(DB_PATH) as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT bssid FROM managed_wifi_networks WHERE bssid = ?;", (norm_bssid,))
        if not cursor.fetchone():
            return False
        cursor.execute("UPDATE managed_wifi_networks SET is_monitored = 0;")
        cursor.execute("UPDATE managed_wifi_networks SET is_monitored = 1 WHERE bssid = ?;", (norm_bssid,))
        # Also update router config target_bssid if available
        cursor.execute("UPDATE router_integration_configs SET target_bssid = ? WHERE is_active = 1;", (norm_bssid,))
        conn.commit()
    return True


def clear_monitored_network() -> int:
    """Clear the assigned monitoring target across managed networks and active router config."""
    with sqlite3.connect(DB_PATH) as conn:
        cursor = conn.cursor()
        cursor.execute("UPDATE managed_wifi_networks SET is_monitored = 0 WHERE is_monitored = 1;")
        cleared = cursor.rowcount
        cursor.execute("UPDATE router_integration_configs SET target_bssid = NULL WHERE is_active = 1;")
        conn.commit()
    return cleared


# ============================================================================
# ROUTER INTEGRATION CONFIGURATION & CLIENT INTERFACE
# ============================================================================

def get_router_config() -> Dict[str, Any]:
    """Retrieve the active router integration configuration."""
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM router_integration_configs WHERE is_active = 1 ORDER BY id DESC LIMIT 1;")
        row = cursor.fetchone()
        if not row:
            return {
                "id": None,
                "router_name": "Primary Wi-Fi Router",
                "router_type": "unconfigured",
                "target_bssid": None,
                "host": None,
                "port": 80,
                "username": None,
                "use_https": 0,
                "verify_ssl": 0,
                "status": "UNCONFIGURED",
                "status_message": "Router monitoring is not configured.",
                "last_sync_at": None,
                "is_active": 1,
            }
        cfg = dict(row)
        # Omit password/token for security in normal read
        cfg["has_credentials"] = bool(cfg.get("password_or_token"))
        cfg.pop("password_or_token", None)
        return cfg


def save_router_config(
    router_name: str,
    router_type: str,
    target_bssid: Optional[str] = None,
    host: Optional[str] = None,
    port: int = 80,
    username: Optional[str] = None,
    password_or_token: Optional[str] = None,
    use_https: bool = False,
    verify_ssl: bool = False,
    actor: str = "admin",
) -> Dict[str, Any]:
    """Save or update router integration parameters."""
    valid_types = {"unconfigured", "openwrt", "unifi", "asuswrt", "generic_rest"}
    clean_type = (router_type or "unconfigured").lower().strip()
    if clean_type not in valid_types:
        raise ValueError(f"Invalid router type '{router_type}'. Must be one of: {', '.join(sorted(valid_types))}")

    clean_target = target_bssid.strip().upper() if target_bssid else None
    if clean_target and not MAC_REGEX.match(clean_target):
        raise ValueError(f"Invalid target BSSID format: '{target_bssid}'.")

    now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
    status = "UNCONFIGURED" if clean_type == "unconfigured" else "CONFIGURED"
    status_message = "Router monitoring is not configured." if clean_type == "unconfigured" else f"Configured for {router_name} ({clean_type})."

    with sqlite3.connect(DB_PATH) as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT id, password_or_token FROM router_integration_configs WHERE is_active = 1 LIMIT 1;")
        existing = cursor.fetchone()

        # Preserve existing secret if not provided in update
        secret_to_store = password_or_token
        if existing and not secret_to_store:
            secret_to_store = existing[1]

        if existing:
            cursor.execute(
                """
                UPDATE router_integration_configs SET
                    router_name = ?,
                    router_type = ?,
                    target_bssid = ?,
                    host = ?,
                    port = ?,
                    username = ?,
                    password_or_token = ?,
                    use_https = ?,
                    verify_ssl = ?,
                    status = ?,
                    status_message = ?,
                    updated_at = ?
                WHERE id = ?;
                """,
                (
                    router_name.strip() or "Primary Wi-Fi Router",
                    clean_type,
                    clean_target,
                    (host or "").strip() or None,
                    port or 80,
                    (username or "").strip() or None,
                    secret_to_store,
                    1 if use_https else 0,
                    1 if verify_ssl else 0,
                    status,
                    status_message,
                    now_iso,
                    existing[0],
                ),
            )
        else:
            cursor.execute(
                """
                INSERT INTO router_integration_configs (
                    router_name, router_type, target_bssid, host, port, username, password_or_token,
                    use_https, verify_ssl, status, status_message, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    router_name.strip() or "Primary Wi-Fi Router",
                    clean_type,
                    clean_target,
                    (host or "").strip() or None,
                    port or 80,
                    (username or "").strip() or None,
                    secret_to_store,
                    1 if use_https else 0,
                    1 if verify_ssl else 0,
                    status,
                    status_message,
                    now_iso,
                    now_iso,
                ),
            )
        conn.commit()

    return get_router_config()


def test_router_connection(router_config_override: Optional[Dict[str, Any]] = None) -> Tuple[bool, str, Dict[str, Any]]:
    """Test connectivity to the configured router or AP endpoint."""
    config = router_config_override or get_router_config()
    router_type = config.get("router_type", "unconfigured")

    if router_type == "unconfigured" or not config.get("host"):
        return False, "Router monitoring is not configured. Provide host, credentials, and select your router type.", {}

    host = config["host"]
    port = config.get("port", 80)
    use_https = bool(config.get("use_https", False))
    scheme = "https" if use_https else "http"
    url = f"{scheme}://{host}:{port}/api/status" if router_type == "generic_rest" else f"{scheme}://{host}:{port}/"

    try:
        req = urllib.request.Request(
            url,
            headers={"User-Agent": "AegisWLAN-Admin/1.0"},
            method="GET",
        )
        with urllib.request.urlopen(req, timeout=3.0) as resp:
            code = resp.status
            return True, f"Successfully reached {router_type} endpoint at {host}:{port} (HTTP {code}).", {"http_code": code}
    except urllib.error.HTTPError as he:
        # If server responded with 401/403/404, the router host is alive and reachable
        if he.code in (401, 403):
            return True, f"Router reachable at {host}:{port} (Authentication required - HTTP {he.code}).", {"http_code": he.code}
        return False, f"Router returned HTTP {he.code}: {he.reason}", {"http_code": he.code}
    except Exception as e:
        return False, f"Cannot connect to router at {host}:{port}: {str(e)}", {"error": str(e)}


# ============================================================================
# CONNECTED CLIENTS & ACCESS CONTROL
# ============================================================================

def get_connected_devices() -> Dict[str, Any]:
    """Retrieve connected clients from genuine router integration.

    If router integration is unconfigured, returns configured=False with clear explanation.
    Never fabricates client lists from Scapy beacons or returns stale DB records as live connected devices.
    """
    config = get_router_config()
    router_type = config.get("router_type", "unconfigured")

    # If unconfigured, return honest status with empty devices
    if router_type == "unconfigured" or not config.get("host"):
        return {
            "configured": False,
            "router_status": "UNCONFIGURED",
            "message": "Router integration is not configured. Live connected-device monitoring is unavailable.",
            "instructions": "Connect an authorized router or access point API in Settings to monitor real-time connected devices and connection attempts.",
            "devices": [],
            "active_count": None,
            "unknown_count": None,
        }

    # If configured, query the router integration endpoint
    host = config["host"]
    port = config.get("port", 80)
    use_https = bool(config.get("use_https", False))
    scheme = "https" if use_https else "http"
    url = f"{scheme}://{host}:{port}/api/clients"

    try:
        req = urllib.request.Request(
            url,
            headers={
                "User-Agent": "AegisWLAN-Admin/1.0",
                "Accept": "application/json",
            },
        )
        with urllib.request.urlopen(req, timeout=3.0) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            live_clients = data if isinstance(data, list) else data.get("clients", [])

            # Sync live clients to DB
            now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
            target_bssid = config.get("target_bssid") or "UNKNOWN_BSSID"
            with sqlite3.connect(DB_PATH) as conn:
                cursor = conn.cursor()
                for c in live_clients:
                    mac = (c.get("mac_address") or c.get("mac") or "").upper().strip()
                    if not mac:
                        continue
                    name = c.get("device_name") or c.get("name") or c.get("hostname") or "Unknown Device"
                    ip = c.get("ip_address") or c.get("ip") or ""
                    cursor.execute(
                        """
                        INSERT INTO managed_devices (
                            mac_address, device_name, network_bssid, ip_address, connection_status,
                            authorization_status, vendor, first_seen, last_seen, updated_at
                        ) VALUES (?, ?, ?, ?, 'CONNECTED', 'UNKNOWN', ?, ?, ?, ?)
                        ON CONFLICT(mac_address) DO UPDATE SET
                            device_name = excluded.device_name,
                            ip_address = excluded.ip_address,
                            connection_status = 'CONNECTED',
                            last_seen = excluded.last_seen,
                            updated_at = excluded.updated_at;
                        """,
                        (mac, name, target_bssid, ip, c.get("vendor", ""), now_iso, now_iso, now_iso),
                    )
                conn.commit()

            # Retrieve merged list from database
            with sqlite3.connect(DB_PATH) as conn:
                conn.row_factory = sqlite3.Row
                cursor = conn.cursor()
                cursor.execute("SELECT * FROM managed_devices ORDER BY connection_status ASC, last_seen DESC;")
                devices = [dict(r) for r in cursor.fetchall()]

            return {
                "configured": True,
                "router_status": "CONNECTED",
                "message": f"Connected to {config.get('router_name')} ({config.get('host')})",
                "devices": devices,
                "active_count": len([d for d in devices if d.get("connection_status") == "CONNECTED"]),
                "unknown_count": len([d for d in devices if d.get("authorization_status") == "UNKNOWN"]),
            }
    except Exception as e:
        logger.warning("Router query failed: %s", e)
        # Fetch local records
        with sqlite3.connect(DB_PATH) as conn:
            conn.row_factory = sqlite3.Row
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM managed_devices ORDER BY last_seen DESC;")
            devices = [dict(r) for r in cursor.fetchall()]

        return {
            "configured": True,
            "router_status": "ERROR",
            "message": f"Router connection failed ({str(e)}). Displaying cached records.",
            "devices": devices,
            "active_count": len([d for d in devices if d.get("connection_status") == "CONNECTED"]),
            "unknown_count": len([d for d in devices if d.get("authorization_status") == "UNKNOWN"]),
        }


def allow_device(
    mac_address: str,
    device_name: Optional[str] = None,
    target_bssid: Optional[str] = None,
    actor: str = "admin",
) -> Tuple[bool, str, Dict[str, Any]]:
    """Mark a device as AUTHORIZED on an administrator-owned network."""
    norm_mac = mac_address.strip().upper()
    if not MAC_REGEX.match(norm_mac):
        return False, f"Invalid MAC address format: '{mac_address}'.", {}

    # Check whether target network is managed by admin
    target_net = None
    if target_bssid:
        target_net = get_managed_network(target_bssid)
        if not target_net:
            return False, f"Cannot allow device on unmanaged network '{target_bssid}'. Only administrator-owned networks are supported.", {}

    now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
    network_bssid = target_net["bssid"] if target_net else (get_router_config().get("target_bssid") or "UNKNOWN")
    network_ssid = target_net["ssid"] if target_net else "Admin Network"

    with sqlite3.connect(DB_PATH) as conn:
        cursor = conn.cursor()
        cursor.execute(
            """
            INSERT INTO managed_devices (
                mac_address, device_name, network_bssid, authorization_status, first_seen, last_seen, updated_by, updated_at
            ) VALUES (?, ?, ?, 'AUTHORIZED', ?, ?, ?, ?)
            ON CONFLICT(mac_address) DO UPDATE SET
                authorization_status = 'AUTHORIZED',
                device_name = COALESCE(excluded.device_name, managed_devices.device_name),
                blocked_reason = NULL,
                updated_by = excluded.updated_by,
                updated_at = excluded.updated_at;
            """,
            (norm_mac, device_name or "Authorized Device", network_bssid, now_iso, now_iso, actor, now_iso),
        )
        conn.commit()

    # Log in activity log
    log_activity(
        device_mac=norm_mac,
        device_name=device_name or "Authorized Device",
        target_bssid=network_bssid,
        target_ssid=network_ssid,
        event="Device Allowed",
        result="Success",
        actor=actor,
        details="Administrator explicitly authorized device MAC for network access.",
    )

    return True, f"Device '{norm_mac}' successfully marked as AUTHORIZED.", {"mac": norm_mac, "status": "AUTHORIZED"}


def block_device(
    mac_address: str,
    reason: str = "Administrator blocked device",
    target_bssid: Optional[str] = None,
    actor: str = "admin",
) -> Tuple[bool, str, Dict[str, Any]]:
    """Block a device on an administrator-owned network via router infrastructure controls.

    Strictly refuses if router integration is unconfigured or target network is not owned.
    Never uses RF deauthentication or packet injection.
    """
    norm_mac = mac_address.strip().upper()
    if not MAC_REGEX.match(norm_mac):
        return False, f"Invalid MAC address format: '{mac_address}'.", {}

    # Verify administrator owns or manages the target network
    config = get_router_config()
    bssid = target_bssid or config.get("target_bssid")

    target_net = None
    if bssid:
        target_net = get_managed_network(bssid)

    if not target_net or not target_net.get("is_my_network"):
        return (
            False,
            "Access control is only permitted on networks owned by the administrator. Blocking devices on external or unknown networks is strictly prohibited.",
            {"code": "UNAUTHORIZED_TARGET_NETWORK"},
        )

    # Check router integration
    router_type = config.get("router_type", "unconfigured")
    if router_type == "unconfigured" or not config.get("host"):
        # Record intention in database but report honestly that router blocking is unconfigured
        now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
        with sqlite3.connect(DB_PATH) as conn:
            cursor = conn.cursor()
            cursor.execute(
                """
                INSERT INTO managed_devices (
                    mac_address, device_name, network_bssid, authorization_status, first_seen, last_seen, blocked_reason, updated_by, updated_at
                ) VALUES (?, 'Unknown Device', ?, 'BLOCKED', ?, ?, ?, ?, ?)
                ON CONFLICT(mac_address) DO UPDATE SET
                    authorization_status = 'BLOCKED',
                    blocked_reason = excluded.blocked_reason,
                    updated_by = excluded.updated_by,
                    updated_at = excluded.updated_at;
                """,
                (norm_mac, bssid, now_iso, now_iso, reason, actor, now_iso),
            )
            conn.commit()

        log_activity(
            device_mac=norm_mac,
            device_name="Device " + norm_mac[-5:],
            target_bssid=bssid,
            target_ssid=target_net.get("ssid", "Unknown"),
            event="Device Blocked",
            result="Failed",
            actor=actor,
            details=f"Block requested but router monitoring is not configured. Reason: {reason}",
        )

        return (
            False,
            "Router integration is not configured. The device status has been set to BLOCKED in AegisWLAN policy, but physical access-point blocking requires router integration.",
            {"code": "ROUTER_NOT_CONFIGURED", "policy_updated": True},
        )

    # If router IS configured, dispatch infrastructure block command
    host = config["host"]
    port = config.get("port", 80)
    use_https = bool(config.get("use_https", False))
    scheme = "https" if use_https else "http"
    url = f"{scheme}://{host}:{port}/api/clients/{norm_mac}/block"

    try:
        payload = json.dumps({"reason": reason, "actor": actor}).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=payload,
            headers={
                "Content-Type": "application/json",
                "User-Agent": "AegisWLAN-Admin/1.0",
            },
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=4.0) as resp:
            now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
            with sqlite3.connect(DB_PATH) as conn:
                cursor = conn.cursor()
                cursor.execute(
                    """
                    INSERT INTO managed_devices (
                        mac_address, device_name, network_bssid, authorization_status, connection_status,
                        first_seen, last_seen, blocked_reason, updated_by, updated_at
                    ) VALUES (?, 'Blocked Device', ?, 'BLOCKED', 'DISCONNECTED', ?, ?, ?, ?, ?)
                    ON CONFLICT(mac_address) DO UPDATE SET
                        authorization_status = 'BLOCKED',
                        connection_status = 'DISCONNECTED',
                        blocked_reason = excluded.blocked_reason,
                        updated_by = excluded.updated_by,
                        updated_at = excluded.updated_at;
                    """,
                    (norm_mac, bssid, now_iso, now_iso, reason, actor, now_iso),
                )
                conn.commit()

            log_activity(
                device_mac=norm_mac,
                device_name="Device " + norm_mac[-5:],
                target_bssid=bssid,
                target_ssid=target_net.get("ssid", "Unknown"),
                event="Device Blocked",
                result="Success",
                actor=actor,
                details=f"Infrastructure router blocked MAC from network. Reason: {reason}",
            )
            return True, f"Device '{norm_mac}' successfully blocked at router interface.", {"mac": norm_mac, "status": "BLOCKED"}
    except Exception as e:
        log_activity(
            device_mac=norm_mac,
            device_name="Device " + norm_mac[-5:],
            target_bssid=bssid,
            target_ssid=target_net.get("ssid", "Unknown"),
            event="Device Blocked",
            result="Failed",
            actor=actor,
            details=f"Router block command failed: {str(e)}",
        )
        return False, f"Failed to execute router block command: {str(e)}", {"code": "ROUTER_ERROR", "error": str(e)}


def disconnect_device(
    mac_address: str,
    target_bssid: Optional[str] = None,
    actor: str = "admin",
) -> Tuple[bool, str, Dict[str, Any]]:
    """Disconnect a client from the administrator's authorized network via router management API.

    Strictly refuses if router integration is unconfigured or target network is not owned.
    Never uses RF deauthentication frames or Scapy injection.
    """
    norm_mac = mac_address.strip().upper()
    if not MAC_REGEX.match(norm_mac):
        return False, f"Invalid MAC address format: '{mac_address}'.", {}

    config = get_router_config()
    bssid = target_bssid or config.get("target_bssid")

    target_net = None
    if bssid:
        target_net = get_managed_network(bssid)

    if not target_net or not target_net.get("is_my_network"):
        return (
            False,
            "Disconnection is only permitted on networks owned by the administrator. Disconnecting clients from arbitrary nearby networks is strictly prohibited.",
            {"code": "UNAUTHORIZED_TARGET_NETWORK"},
        )

    router_type = config.get("router_type", "unconfigured")
    if router_type == "unconfigured" or not config.get("host"):
        log_activity(
            device_mac=norm_mac,
            device_name="Device " + norm_mac[-5:],
            target_bssid=bssid,
            target_ssid=target_net.get("ssid", "Unknown"),
            event="Device Disconnected",
            result="Failed",
            actor=actor,
            details="Disconnection failed: Router monitoring is not configured.",
        )
        return (
            False,
            "Router integration is not configured. Client disconnection must be executed through the router/AP management interface.",
            {"code": "ROUTER_NOT_CONFIGURED"},
        )

    # Dispatch router disconnect command
    host = config["host"]
    port = config.get("port", 80)
    use_https = bool(config.get("use_https", False))
    scheme = "https" if use_https else "http"
    url = f"{scheme}://{host}:{port}/api/clients/{norm_mac}/disconnect"

    try:
        req = urllib.request.Request(
            url,
            data=b"{}",
            headers={
                "Content-Type": "application/json",
                "User-Agent": "AegisWLAN-Admin/1.0",
            },
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=4.0) as resp:
            now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
            with sqlite3.connect(DB_PATH) as conn:
                cursor = conn.cursor()
                cursor.execute(
                    "UPDATE managed_devices SET connection_status = 'DISCONNECTED', last_seen = ? WHERE mac_address = ?;",
                    (now_iso, norm_mac),
                )
                conn.commit()

            log_activity(
                device_mac=norm_mac,
                device_name="Device " + norm_mac[-5:],
                target_bssid=bssid,
                target_ssid=target_net.get("ssid", "Unknown"),
                event="Device Disconnected",
                result="Success",
                actor=actor,
                details="Router dissociated client session from AP.",
            )
            return True, f"Device '{norm_mac}' disconnected via router access point interface.", {"mac": norm_mac, "status": "DISCONNECTED"}
    except Exception as e:
        log_activity(
            device_mac=norm_mac,
            device_name="Device " + norm_mac[-5:],
            target_bssid=bssid,
            target_ssid=target_net.get("ssid", "Unknown"),
            event="Device Disconnected",
            result="Failed",
            actor=actor,
            details=f"Router disconnection command failed: {str(e)}",
        )
        return False, f"Router disconnection failed: {str(e)}", {"code": "ROUTER_ERROR", "error": str(e)}


# ============================================================================
# ACTIVITY & CONNECTION LOG
# ============================================================================

def log_activity(
    device_mac: str,
    device_name: str,
    target_bssid: str,
    target_ssid: str,
    event: str,
    result: str,
    actor: str = "system",
    details: str = "",
) -> None:
    """Record a connection attempt or administrative action in the activity log."""
    now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
    with sqlite3.connect(DB_PATH) as conn:
        cursor = conn.cursor()
        cursor.execute(
            """
            INSERT INTO connection_activity_log (
                timestamp, device_mac, device_name, target_bssid, target_ssid, event, result, actor, details
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?);
            """,
            (now_iso, device_mac.upper(), device_name, target_bssid.upper(), target_ssid, event, result, actor, details),
        )
        conn.commit()


def get_activity_log(limit: int = 100) -> Dict[str, Any]:
    """Retrieve recent connection events and administrator actions."""
    config = get_router_config()
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        cursor.execute(
            "SELECT * FROM connection_activity_log ORDER BY id DESC LIMIT ?;",
            (limit,),
        )
        events = [dict(r) for r in cursor.fetchall()]

    router_logging_supported = config.get("router_type") not in ("unconfigured", None)

    return {
        "router_logging_supported": router_logging_supported,
        "router_message": (
            "Live connection attempt logs active from configured router."
            if router_logging_supported
            else "Connection attempt events require router log forwarding or syslog integration. Administrator actions are recorded above."
        ),
        "events": events,
    }
