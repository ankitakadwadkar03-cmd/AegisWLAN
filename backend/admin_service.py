"""AegisWLAN WIPS Administration, Governance & Security Service.

Implements Section 1 through Section 6 administrative capabilities with genuine,
backend-enforced authentication, session management, and role-based access control.

Protected Endpoints:
- Authentication & Sessions: login, logout, session verification, user management
- Global Defense Posture: mode configuration, emergency stop trigger & clear
- Network Identity: classification matrix, scanner ingestion, CSV export
- Airspace Security: policy rules engine, toggle, evaluation against observed APs
- Threat Response: containment queue, human approval, blast-radius protection, termination
- System Maintenance: storage metrics, SQLite integrity, VACUUM, retention, purge preview, backups
- Administrative Security: tamper-evident audit logging, CSV export
"""

from __future__ import annotations

import csv
import datetime
import io
import json
import os
import shutil
import sqlite3
from pathlib import Path
from typing import Any

from flask import Blueprint, Response, g, jsonify, make_response, request, send_file

from auth_service import (
    ROLES,
    count_users,
    create_session,
    create_user,
    get_role_permissions,
    has_permission,
    initialize_default_admin,
    list_users,
    require_auth,
    require_permission,
    require_role,
    revoke_session,
    verify_user_credentials,
)
from data.incident_store import (
    DB_PATH,
    check_database_integrity,
    create_active_response,
    create_audit_log,
    create_response_request,
    create_wips_policy,
    delete_network_identity,
    delete_wips_policy,
    execute_data_cleanup,
    get_active_responses,
    get_active_targeted_analysis_job,
    get_audit_logs,
    get_defense_mode,
    get_defense_mode_history,
    get_network_identities,
    get_network_identity_by_bssid,
    get_response_request_by_id,
    get_response_requests,
    get_system_setting,
    get_wips_policies,
    preview_data_cleanup,
    set_system_setting,
    terminate_active_response,
    terminate_all_active_responses,
    update_defense_mode,
    update_response_request_status,
    update_wips_policy,
    upsert_network_identity,
    vacuum_database,
)
from packet_capture.capture_service import read_capture_status
from scanner.adapter_manager import read_adapter_status
from scanner.network_reader import read_networks
from scanner.scanner_service import read_scanner_status
from router_service import (
    clear_monitored_network,
    get_managed_networks,
    get_managed_network,
    register_managed_network,
    unregister_managed_network,
    set_monitored_network,
    get_router_config,
    save_router_config,
    test_router_connection,
    get_connected_devices,
    allow_device,
    block_device,
    disconnect_device,
    log_activity,
    get_activity_log,
)

# Directories
BACKEND_DIR = Path(__file__).resolve().parent
DATA_DIR = BACKEND_DIR / "data"
PACKET_LOG_PATH = DATA_DIR / "packet_logs" / "wifi_packets.csv"
PCAP_UPLOADS_DIR = DATA_DIR / "pcap_uploads"
BACKUPS_DIR = DATA_DIR / "backups"
BACKUPS_DIR.mkdir(parents=True, exist_ok=True)
PCAP_UPLOADS_DIR.mkdir(parents=True, exist_ok=True)

admin_bp = Blueprint("admin", __name__)
START_TIME = datetime.datetime.now(datetime.timezone.utc)


def _actor() -> str:
    """Return verified authenticated username from request context."""
    return getattr(g, "user", {}).get("username", "unknown")


def _role() -> str:
    """Return verified authenticated role from request context."""
    return getattr(g, "user", {}).get("role", "VIEWER")


def _ip() -> str:
    """Return remote client IP."""
    return request.remote_addr or "127.0.0.1"


# =========================================================================
# AUTHENTICATION & SESSION MANAGEMENT ENDPOINTS
# =========================================================================

@admin_bp.post("/auth/login")
def auth_login():
    """Authenticate with username and password; issue session token & HttpOnly cookie."""
    data = request.get_json(silent=True) or {}
    username = str(data.get("username", "")).strip()
    password = str(data.get("password", ""))
    ip_addr = _ip()

    if not username or not password:
        return jsonify({
            "ok": False,
            "error": "Both 'username' and 'password' are required.",
            "code": "MISSING_CREDENTIALS",
        }), 400

    user, err = verify_user_credentials(username, password, ip_address=ip_addr)
    if err or not user:
        create_audit_log(
            actor=username or "anonymous",
            role="UNAUTHENTICATED",
            action="USER_LOGIN_FAILED",
            target_entity="auth_system",
            details={"attempted_username": username, "reason": err or "Invalid credentials"},
            ip_address=ip_addr
        )
        status_code = 429 if "locked" in (err or "").lower() else 401
        return jsonify({
            "ok": False,
            "error": err or "Invalid username or password.",
            "code": "AUTH_FAILED",
        }), status_code

    # Create cryptographically secured session
    user_agent = request.headers.get("User-Agent", "")
    session_data = create_session(
        user_id=user["id"],
        username=user["username"],
        role=user["role"],
        ip_address=ip_addr,
        user_agent=user_agent
    )

    create_audit_log(
        actor=user["username"],
        role=user["role"],
        action="USER_LOGIN_SUCCESS",
        target_entity="auth_system",
        details={"user_id": user["id"], "role": user["role"]},
        ip_address=ip_addr
    )

    resp = make_response(jsonify({
        "ok": True,
        "message": f"Welcome back, {user['username']}.",
        "token": session_data["token"],
        "csrf_token": session_data["csrf_token"],
        "user": {
            "id": user["id"],
            "username": user["username"],
            "role": user["role"],
            "full_name": user.get("full_name") or "",
        },
        "permissions": sorted(get_role_permissions(user["role"])),
        "expires_at": session_data["expires_at"],
    }))

    # Set secure HttpOnly cookie
    is_secure = request.is_secure or request.headers.get("X-Forwarded-Proto", "").lower() == "https"
    resp.set_cookie(
        key="aegis_session",
        value=session_data["token"],
        max_age=session_data["duration_seconds"],
        path="/api/admin",
        httponly=True,
        samesite="Lax",
        secure=is_secure
    )

    return resp, 200


@admin_bp.post("/auth/logout")
@require_auth
def auth_logout():
    """Revoke active session and clear authentication cookie."""
    actor_name = _actor()
    actor_role = _role()
    token = getattr(g, "token", "")
    if token:
        revoke_session(token)

    create_audit_log(
        actor=actor_name,
        role=actor_role,
        action="USER_LOGOUT",
        target_entity="auth_system",
        details={"session_revoked": True},
        ip_address=_ip()
    )

    resp = make_response(jsonify({
        "ok": True,
        "message": "Successfully logged out.",
    }))
    resp.set_cookie("aegis_session", "", max_age=0, path="/api/admin", httponly=True, samesite="Lax")
    return resp, 200


@admin_bp.get("/auth/session")
@require_auth
def auth_session():
    """Return verified identity, role, and permission grants of active session."""
    user = g.user
    session_data = g.session
    return jsonify({
        "ok": True,
        "user": user,
        "role": user["role"],
        "role_level": ROLES.get(user["role"], 1),
        "permissions": sorted(get_role_permissions(user["role"])),
        "csrf_token": session_data.get("csrf_token", ""),
        "expires_at": session_data.get("expires_at", ""),
        "transport": getattr(g, "transport", "bearer"),
    })


@admin_bp.post("/auth/setup")
def auth_setup():
    """One-time administrative setup endpoint. Permanently locked once an admin exists."""
    existing_count = count_users()
    if existing_count > 0:
        return jsonify({
            "ok": False,
            "error": "Forbidden: System setup has already been completed. Administrative accounts exist.",
            "code": "SETUP_ALREADY_COMPLETED",
        }), 403

    data = request.get_json(silent=True) or {}
    username = str(data.get("username", "admin")).strip()
    password = str(data.get("password", ""))
    full_name = str(data.get("full_name", "Primary Administrator")).strip()

    if not username or len(username) < 3:
        return jsonify({"ok": False, "error": "Username must be at least 3 characters long."}), 400
    if not password or len(password) < 8:
        return jsonify({"ok": False, "error": "Password must be at least 8 characters long."}), 400

    try:
        user = create_user(
            username=username,
            password=password,
            role="ADMINISTRATOR",
            full_name=full_name,
            created_by="web_setup"
        )
    except Exception as exc:
        return jsonify({"ok": False, "error": str(exc)}), 400

    create_audit_log(
        actor=user["username"],
        role="ADMINISTRATOR",
        action="ADMIN_SETUP_COMPLETED",
        target_entity="auth_system",
        details={"username": user["username"], "full_name": full_name},
        ip_address=_ip()
    )

    return jsonify({
        "ok": True,
        "message": f"Administrator account '{user['username']}' provisioned successfully.",
        "user": user,
    }), 201


@admin_bp.get("/auth/users")
@require_role("ADMINISTRATOR")
def auth_list_users():
    """List all registered administrative accounts."""
    users = list_users()
    return jsonify({
        "ok": True,
        "count": len(users),
        "users": users,
    })


@admin_bp.post("/auth/users")
@require_role("ADMINISTRATOR")
def auth_create_user():
    """Create a new administrative operator account."""
    data = request.get_json(silent=True) or {}
    username = str(data.get("username", "")).strip()
    password = str(data.get("password", ""))
    role = str(data.get("role", "VIEWER")).strip().upper()
    full_name = str(data.get("full_name", "")).strip()

    actor_name = _actor()
    actor_role = _role()

    try:
        user = create_user(
            username=username,
            password=password,
            role=role,
            full_name=full_name,
            created_by=actor_name
        )
    except ValueError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 400

    create_audit_log(
        actor=actor_name,
        role=actor_role,
        action="USER_CREATED",
        target_entity=user["username"],
        details={"role": user["role"], "full_name": user.get("full_name")},
        ip_address=_ip()
    )

    return jsonify({
        "ok": True,
        "message": f"User '{user['username']}' created with role '{user['role']}'.",
        "user": user,
    }), 201


# =========================================================================
# SECTION 1: GLOBAL DEFENSE POSTURE & EMERGENCY OVERSIGHT
# =========================================================================

@admin_bp.get("/wips/status")
@require_role("VIEWER")
def wips_status():
    """Retrieve comprehensive system health, WIPS defense mode, and daemon statuses."""
    defense = get_defense_mode()
    adapter = read_adapter_status()
    scanner = read_scanner_status()
    capture = read_capture_status()
    targeted_job = get_active_targeted_analysis_job()

    db_ok = DB_PATH.exists()
    db_size = DB_PATH.stat().st_size if db_ok else 0

    pending_reqs = get_response_requests(status="PENDING")
    active_resps = [r for r in get_active_responses() if r.get("state") == "IN_PROGRESS"]

    now = datetime.datetime.now(datetime.timezone.utc)
    uptime_seconds = int((now - START_TIME).total_seconds())

    return jsonify({
        "ok": True,
        "defense_mode": defense,
        "subsystems": {
            "backend": {
                "status": "online",
                "uptime_seconds": uptime_seconds,
                "pid": os.getpid(),
            },
            "database": {
                "status": "connected" if db_ok else "unavailable",
                "path": str(DB_PATH),
                "size_bytes": db_size,
            },
            "adapter": adapter,
            "scanner": scanner,
            "capture": capture,
            "targeted_analyzer": {
                "active_job": targeted_job,
            },
        },
        "response_governance": {
            "pending_requests_count": len(pending_reqs),
            "active_containments_count": len(active_resps),
            "emergency_stop_active": defense.get("emergency_stop", False),
        },
        "session": {
            "current_user": _actor(),
            "role": _role(),
            "permissions": sorted(get_role_permissions(_role())),
        }
    })


@admin_bp.post("/wips/mode")
@require_role("ADMINISTRATOR")
def set_wips_mode():
    """Configure defense posture: PASSIVE_WIDS or SUPERVISED_WIPS."""
    data = request.get_json(silent=True) or {}
    new_mode = str(data.get("mode", "")).strip().upper()
    reason = str(data.get("reason", "")).strip()

    if new_mode == "AUTOMATED_WIPS":
        return jsonify({
            "ok": False,
            "error": "AUTOMATED_WIPS mode is currently unavailable. Autonomous wireless containment is disabled pending certified hardware isolation and local radio regulatory validation."
        }), 400

    if new_mode not in {"PASSIVE_WIDS", "SUPERVISED_WIPS"}:
        return jsonify({
            "ok": False,
            "error": f"Invalid mode '{new_mode}'. Supported modes: PASSIVE_WIDS, SUPERVISED_WIPS."
        }), 400

    actor_name = _actor()
    actor_role = _role()
    current_defense = get_defense_mode()
    prev_mode = current_defense.get("mode")

    result = update_defense_mode(
        mode=new_mode,
        emergency_stop=int(current_defense.get("emergency_stop", False)),
        user=actor_name,
        reason=reason
    )

    create_audit_log(
        actor=actor_name,
        role=actor_role,
        action="DEFENSE_MODE_CHANGE",
        target_entity="wips_defense_mode",
        details={"previous_mode": prev_mode, "new_mode": new_mode, "reason": reason},
        ip_address=_ip()
    )

    return jsonify({
        "ok": True,
        "message": f"Global defense posture successfully updated from '{prev_mode}' to '{new_mode}'.",
        "defense_mode": result
    })


@admin_bp.post("/wips/emergency-stop")
@require_role("ADMINISTRATOR")
def trigger_emergency_stop():
    """Trigger Global RF Emergency Stop: halts all active mitigations and suspends approvals."""
    data = request.get_json(silent=True) or {}
    reason = str(data.get("reason", "Manual emergency stop invoked by administrator")).strip()
    actor_name = _actor()
    actor_role = _role()

    # Terminate active operations and cancel pending requests
    term_active, canc_pending = terminate_all_active_responses(user=actor_name, reason=reason)

    # Set emergency_stop = 1
    current = get_defense_mode()
    update_defense_mode(
        mode=current.get("mode", "PASSIVE_WIDS"),
        emergency_stop=1,
        user=actor_name,
        reason=f"EMERGENCY STOP: {reason}"
    )

    create_audit_log(
        actor=actor_name,
        role=actor_role,
        action="EMERGENCY_STOP_TRIGGERED",
        target_entity="wips_containment_engine",
        details={
            "reason": reason,
            "terminated_active_operations": term_active,
            "cancelled_pending_requests": canc_pending,
        },
        ip_address=_ip()
    )

    return jsonify({
        "ok": True,
        "emergency_stop": True,
        "message": "Global RF Emergency Stop successfully activated. All active response workflows terminated and pending requests cancelled.",
        "terminated_active_operations": term_active,
        "cancelled_pending_requests": canc_pending,
    })


@admin_bp.post("/wips/emergency-stop/clear")
@require_role("ADMINISTRATOR")
def clear_emergency_stop():
    """Clear Global RF Emergency Stop and resume standard governance."""
    data = request.get_json(silent=True) or {}
    reason = str(data.get("reason", "Administrator resumed normal defense operations")).strip()
    actor_name = _actor()
    actor_role = _role()

    current = get_defense_mode()
    update_defense_mode(
        mode=current.get("mode", "PASSIVE_WIDS"),
        emergency_stop=0,
        user=actor_name,
        reason=f"EMERGENCY STOP CLEARED: {reason}"
    )

    create_audit_log(
        actor=actor_name,
        role=actor_role,
        action="EMERGENCY_STOP_CLEARED",
        target_entity="wips_containment_engine",
        details={"reason": reason},
        ip_address=_ip()
    )

    return jsonify({
        "ok": True,
        "emergency_stop": False,
        "message": "Global RF Emergency Stop cleared. Normal defensive response governance resumed.",
    })


@admin_bp.get("/wips/mode-history")
@require_role("VIEWER")
def mode_history():
    """Retrieve history of defense mode changes."""
    history = get_defense_mode_history(limit=20)
    return jsonify({"ok": True, "history": history})


# =========================================================================
# SECTION 2: NETWORK IDENTITY & CLASSIFICATION MATRIX
# =========================================================================

@admin_bp.get("/identities")
@require_role("VIEWER")
def list_identities():
    """List network identities with trust tier and search filtering."""
    tier = request.args.get("tier")
    search = request.args.get("search")
    identities = get_network_identities(trust_tier=tier, search=search)

    all_records = get_network_identities()
    tier_counts = {
        "SANCTIONED_CORP": 0,
        "AUTHORIZED_GUEST": 0,
        "KNOWN_NEIGHBOR": 0,
        "CONFIRMED_ROGUE": 0,
        "UNCLASSIFIED": 0,
        "TOTAL": len(all_records),
    }
    for rec in all_records:
        t = rec.get("trust_tier")
        if t in tier_counts:
            tier_counts[t] += 1

    return jsonify({
        "ok": True,
        "count": len(identities),
        "tier_counts": tier_counts,
        "identities": identities,
    })


@admin_bp.post("/identities")
@require_role("ADMINISTRATOR")
def save_identity():
    """Create or update a network identity in the trust registry."""
    data = request.get_json(silent=True) or {}
    actor_name = _actor()
    actor_role = _role()

    try:
        saved = upsert_network_identity(data, user=actor_name)
    except ValueError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 400

    create_audit_log(
        actor=actor_name,
        role=actor_role,
        action="NETWORK_IDENTITY_UPSERT",
        target_entity=saved["bssid"],
        details={
            "ssid": saved["ssid"],
            "trust_tier": saved["trust_tier"],
            "verification_status": saved["verification_status"],
            "location_zone": saved["location_zone"],
        },
        ip_address=_ip()
    )

    return jsonify({
        "ok": True,
        "message": f"Network identity '{saved['bssid']}' ({saved['ssid']}) classified as '{saved['trust_tier']}'.",
        "identity": saved,
    }), 200


@admin_bp.delete("/identities/<string:bssid>")
@require_role("ADMINISTRATOR")
def remove_identity(bssid: str):
    """Delete a network identity from the registry."""
    actor_name = _actor()
    actor_role = _role()
    existing = get_network_identity_by_bssid(bssid)
    if not existing:
        return jsonify({"ok": False, "error": f"Identity '{bssid}' not found."}), 404

    deleted = delete_network_identity(bssid)
    if deleted:
        create_audit_log(
            actor=actor_name,
            role=actor_role,
            action="NETWORK_IDENTITY_DELETE",
            target_entity=bssid,
            details={"previous_ssid": existing["ssid"], "previous_tier": existing["trust_tier"]},
            ip_address=_ip()
        )
        return jsonify({"ok": True, "message": f"Identity '{bssid}' removed from registry."})
    return jsonify({"ok": False, "error": f"Failed to delete identity '{bssid}'."}), 500


@admin_bp.post("/identities/populate-from-scanner")
@require_role("ADMINISTRATOR")
def populate_identities_from_scanner():
    """Populate network registry from current scanner cache without duplicating scanner interface."""
    actor_name = _actor()
    actor_role = _role()
    scanned_networks = read_networks()
    imported_count = 0
    updated_count = 0

    for net in scanned_networks:
        bssid = net.get("bssid") or net.get("BSSID")
        ssid = net.get("ssid") or net.get("SSID") or "<Hidden SSID>"
        if not bssid or bssid == "00:00:00:00:00:00":
            continue

        existing = get_network_identity_by_bssid(bssid)
        now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
        if not existing:
            upsert_network_identity({
                "bssid": bssid,
                "ssid": ssid,
                "trust_tier": "UNCLASSIFIED",
                "verification_status": "UNVERIFIED",
                "last_observed": now_iso,
                "notes": f"Discovered via passive scan sweep on channel {net.get('channel', '--')}.",
            }, user=actor_name)
            imported_count += 1
        else:
            upsert_network_identity({
                "bssid": bssid,
                "ssid": ssid,
                "trust_tier": existing["trust_tier"],
                "verification_status": existing["verification_status"],
                "last_observed": now_iso,
            }, user=actor_name)
            updated_count += 1

    create_audit_log(
        actor=actor_name,
        role=actor_role,
        action="IDENTITY_IMPORT_FROM_SCANNER",
        target_entity="network_identities",
        details={"newly_imported": imported_count, "timestamps_updated": updated_count},
        ip_address=_ip()
    )

    return jsonify({
        "ok": True,
        "message": f"Registry updated: {imported_count} new access points added as UNCLASSIFIED, {updated_count} observation timestamps updated.",
        "imported_count": imported_count,
        "updated_count": updated_count,
    })


@admin_bp.get("/identities/export")
@require_role("SECURITY_ANALYST")
def export_identities():
    """Export network registry as CSV or JSON."""
    fmt = request.args.get("format", "json").lower()
    identities = get_network_identities()

    if fmt == "csv":
        si = io.StringIO()
        fieldnames = ["bssid", "ssid", "trust_tier", "organization", "location_zone", "verification_status", "last_observed", "notes", "updated_by", "updated_at"]
        writer = csv.DictWriter(si, fieldnames=fieldnames)
        writer.writeheader()
        for r in identities:
            row_data = {k: r.get(k) or "" for k in fieldnames}
            writer.writerow(row_data)
        output = si.getvalue()
        return Response(
            output,
            mimetype="text/csv",
            headers={"Content-Disposition": "attachment; filename=aegiswlan_network_registry.csv"}
        )

    return jsonify({"ok": True, "count": len(identities), "identities": identities})


# =========================================================================
# SECTION 3: AIRSPACE SECURITY POLICY ENGINE
# =========================================================================

@admin_bp.get("/policies")
@require_role("VIEWER")
def list_policies():
    """List all configured airspace security policies."""
    category = request.args.get("category")
    policies = get_wips_policies(category=category)
    return jsonify({
        "ok": True,
        "count": len(policies),
        "policies": policies,
    })


@admin_bp.post("/policies")
@require_role("ADMINISTRATOR")
def create_policy():
    """Register a new custom airspace security policy."""
    data = request.get_json(silent=True) or {}
    actor_name = _actor()
    actor_role = _role()

    try:
        created = create_wips_policy(data, user=actor_name)
    except ValueError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 400

    create_audit_log(
        actor=actor_name,
        role=actor_role,
        action="POLICY_CREATE",
        target_entity=created["policy_id"],
        details={"name": created["name"], "category": created["category"], "mode": created["evaluation_mode"]},
        ip_address=_ip()
    )

    return jsonify({
        "ok": True,
        "message": f"Policy '{created['policy_id']}' ({created['name']}) successfully created.",
        "policy": created,
    }), 201


@admin_bp.put("/policies/<string:policy_id>")
@require_role("ADMINISTRATOR")
def update_policy(policy_id: str):
    """Modify parameters, scope, or evaluation mode of an existing policy."""
    data = request.get_json(silent=True) or {}
    actor_name = _actor()
    actor_role = _role()

    updated = update_wips_policy(policy_id, data, user=actor_name)
    if not updated:
        return jsonify({"ok": False, "error": f"Policy '{policy_id}' not found."}), 404

    create_audit_log(
        actor=actor_name,
        role=actor_role,
        action="POLICY_UPDATE",
        target_entity=policy_id,
        details={"evaluation_mode": updated["evaluation_mode"], "enabled": updated["enabled"], "severity": updated["severity"]},
        ip_address=_ip()
    )

    return jsonify({
        "ok": True,
        "message": f"Policy '{policy_id}' updated successfully.",
        "policy": updated,
    })


@admin_bp.patch("/policies/<string:policy_id>/toggle")
@require_role("ADMINISTRATOR")
def toggle_policy(policy_id: str):
    """Enable or disable a security policy."""
    data = request.get_json(silent=True) or {}
    if "enabled" not in data:
        return jsonify({"ok": False, "error": "Request body must contain boolean 'enabled' field."}), 400

    enabled = bool(data["enabled"])
    actor_name = _actor()
    actor_role = _role()

    updated = update_wips_policy(policy_id, {"enabled": enabled}, user=actor_name)
    if not updated:
        return jsonify({"ok": False, "error": f"Policy '{policy_id}' not found."}), 404

    create_audit_log(
        actor=actor_name,
        role=actor_role,
        action="POLICY_TOGGLE",
        target_entity=policy_id,
        details={"enabled": enabled},
        ip_address=_ip()
    )

    status_str = "Enabled" if enabled else "Disabled"
    return jsonify({
        "ok": True,
        "message": f"Policy '{policy_id}' is now {status_str}.",
        "policy": updated,
    })


@admin_bp.delete("/policies/<string:policy_id>")
@require_role("ADMINISTRATOR")
def delete_policy(policy_id: str):
    """Delete a custom security policy (rejects deleting core seed policies)."""
    actor_name = _actor()
    actor_role = _role()
    try:
        deleted = delete_wips_policy(policy_id)
    except ValueError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 400

    if not deleted:
        return jsonify({"ok": False, "error": f"Policy '{policy_id}' not found."}), 404

    create_audit_log(
        actor=actor_name,
        role=actor_role,
        action="POLICY_DELETE",
        target_entity=policy_id,
        details={},
        ip_address=_ip()
    )

    return jsonify({"ok": True, "message": f"Policy '{policy_id}' deleted."})


@admin_bp.post("/policies/evaluate")
@require_role("SECURITY_ANALYST")
def evaluate_policies():
    """Evaluate active policies against known identities and observed networks to detect violations."""
    policies = [p for p in get_wips_policies() if p.get("enabled")]
    identities_map = {r["bssid"].lower(): r for r in get_network_identities()}
    scanned_networks = read_networks()

    violations = []

    for net in scanned_networks:
        bssid = (net.get("bssid") or net.get("BSSID") or "").strip().lower()
        ssid = (net.get("ssid") or net.get("SSID") or "").strip()
        sec = (net.get("encryption") or net.get("security") or "").strip().upper()
        if not bssid:
            continue

        identity = identities_map.get(bssid)
        trust_tier = identity.get("trust_tier") if identity else "UNCLASSIFIED"

        for pol in policies:
            p_cat = pol.get("category")
            p_id = pol.get("policy_id")

            # POL-01: Encryption Baseline
            if p_cat == "ENCRYPTION_BASELINE" and trust_tier in {"SANCTIONED_CORP", "UNCLASSIFIED"}:
                if "OPEN" in sec or "NONE" in sec or sec == "" or "WEP" in sec:
                    violations.append({
                        "policy_id": p_id,
                        "policy_name": pol["name"],
                        "severity": pol["severity"],
                        "evaluation_mode": pol["evaluation_mode"],
                        "target_bssid": bssid,
                        "target_ssid": ssid,
                        "trust_tier": trust_tier,
                        "violation_detail": f"Insecure encryption standard '{sec or 'Open'}' detected on network {ssid}.",
                    })

            # POL-02: Corporate SSID Impersonation (Evil Twin)
            elif p_cat == "SSID_IMPERSONATION":
                matching_corp = any(
                    id_rec["ssid"].lower() == ssid.lower() and id_rec["trust_tier"] == "SANCTIONED_CORP"
                    for id_rec in identities_map.values()
                )
                if matching_corp and trust_tier != "SANCTIONED_CORP":
                    violations.append({
                        "policy_id": p_id,
                        "policy_name": pol["name"],
                        "severity": "Critical",
                        "evaluation_mode": pol["evaluation_mode"],
                        "target_bssid": bssid,
                        "target_ssid": ssid,
                        "trust_tier": trust_tier,
                        "violation_detail": f"CRITICAL: Unsanctioned BSSID {bssid} is broadcasting corporate SSID '{ssid}'. Potential Evil Twin rogue AP.",
                    })

    return jsonify({
        "ok": True,
        "evaluated_policies_count": len(policies),
        "evaluated_networks_count": len(scanned_networks),
        "violations_count": len(violations),
        "violations": violations,
    })


# =========================================================================
# SECTION 4: THREAT RESPONSE & CONTAINMENT GOVERNANCE
# =========================================================================

@admin_bp.get("/responses/requests")
@require_role("VIEWER")
def list_response_requests():
    """Retrieve pending and historical response requests."""
    status = request.args.get("status")
    requests_list = get_response_requests(status=status)
    return jsonify({
        "ok": True,
        "count": len(requests_list),
        "requests": requests_list,
    })


@admin_bp.post("/responses/requests")
@require_role("SECURITY_ANALYST")
def create_request():
    """Enqueue a new response request."""
    data = request.get_json(silent=True) or {}
    actor_name = _actor()
    actor_role = _role()

    try:
        new_id = create_response_request(data)
    except ValueError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 400

    create_audit_log(
        actor=actor_name,
        role=actor_role,
        action="RESPONSE_REQUEST_CREATED",
        target_entity=data.get("target_bssid", ""),
        details={"request_id": new_id, "policy": data.get("triggering_policy"), "reason": data.get("reason")},
        ip_address=_ip()
    )

    req = get_response_request_by_id(new_id)
    return jsonify({
        "ok": True,
        "message": f"Response request #{new_id} enqueued for administrator review.",
        "request": req,
    }), 201


@admin_bp.post("/responses/requests/<int:request_id>/approve")
@require_role("ADMINISTRATOR")
def approve_response_request(request_id: int):
    """Approve a response request and initiate supervised response workflow."""
    data = request.get_json(silent=True) or {}
    review_notes = str(data.get("review_notes", "Approved by administrator")).strip()
    authorized_scope = str(data.get("authorized_scope", "BSSID_ONLY")).strip()
    actor_name = _actor()
    actor_role = _role()

    try:
        updated = update_response_request_status(
            request_id=request_id,
            status="APPROVED",
            user=actor_name,
            review_notes=review_notes,
            authorized_scope=authorized_scope
        )
    except ValueError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 409

    if not updated:
        return jsonify({"ok": False, "error": f"Request #{request_id} not found."}), 404

    # Create active response operation
    op_id = create_active_response({
        "request_id": request_id,
        "target_bssid": updated["target_bssid"],
        "target_ssid": updated.get("target_ssid", ""),
        "response_method": updated.get("response_method", "INFRASTRUCTURE_MAC_BLACKLIST"),
        "authorized_scope": authorized_scope,
    }, user=actor_name)

    create_audit_log(
        actor=actor_name,
        role=actor_role,
        action="RESPONSE_REQUEST_APPROVED",
        target_entity=updated["target_bssid"],
        details={"request_id": request_id, "operation_id": op_id, "scope": authorized_scope, "notes": review_notes},
        ip_address=_ip()
    )

    return jsonify({
        "ok": True,
        "message": f"Request #{request_id} approved. Active response operation #{op_id} instantiated under scope '{authorized_scope}'.",
        "request": updated,
        "operation_id": op_id,
    })


@admin_bp.post("/responses/requests/<int:request_id>/reject")
@require_role("SECURITY_ANALYST")
def reject_response_request(request_id: int):
    """Reject a response request with mandatory rationale."""
    data = request.get_json(silent=True) or {}
    review_notes = str(data.get("review_notes", "")).strip()
    if not review_notes:
        return jsonify({"ok": False, "error": "Rejection requires mandatory 'review_notes' rationale."}), 400

    actor_name = _actor()
    actor_role = _role()

    try:
        updated = update_response_request_status(
            request_id=request_id,
            status="REJECTED",
            user=actor_name,
            review_notes=review_notes,
        )
    except ValueError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 400

    if not updated:
        return jsonify({"ok": False, "error": f"Request #{request_id} not found."}), 404

    create_audit_log(
        actor=actor_name,
        role=actor_role,
        action="RESPONSE_REQUEST_REJECTED",
        target_entity=updated["target_bssid"],
        details={"request_id": request_id, "reason": review_notes},
        ip_address=_ip()
    )

    return jsonify({
        "ok": True,
        "message": f"Request #{request_id} rejected.",
        "request": updated,
    })


@admin_bp.get("/responses/active")
@require_role("VIEWER")
def list_active_responses():
    """List running and recent response operations."""
    ops = get_active_responses()
    return jsonify({
        "ok": True,
        "count": len(ops),
        "operations": ops,
    })


@admin_bp.post("/responses/active/<int:operation_id>/terminate")
@require_role("ADMINISTRATOR")
def terminate_response(operation_id: int):
    """Terminate an active response operation."""
    data = request.get_json(silent=True) or {}
    reason = str(data.get("reason", "Terminated by administrator")).strip()
    actor_name = _actor()
    actor_role = _role()

    updated = terminate_active_response(operation_id, user=actor_name, reason=reason)
    if not updated:
        return jsonify({"ok": False, "error": f"Operation #{operation_id} not found or already terminated."}), 404

    create_audit_log(
        actor=actor_name,
        role=actor_role,
        action="RESPONSE_OPERATION_TERMINATED",
        target_entity=updated["target_bssid"],
        details={"operation_id": operation_id, "reason": reason},
        ip_address=_ip()
    )

    return jsonify({
        "ok": True,
        "message": f"Response operation #{operation_id} terminated.",
        "operation": updated,
    })


# =========================================================================
# SECTION 5: SYSTEM MAINTENANCE & DATA LIFECYCLE
# =========================================================================

def _get_dir_size(path: Path) -> int:
    """Calculate directory size in bytes recursively."""
    if not path.exists():
        return 0
    total = 0
    try:
        for p in path.rglob("*"):
            if p.is_file():
                total += p.stat().st_size
    except Exception:
        pass
    return total


@admin_bp.get("/maintenance/storage")
@require_role("ADMINISTRATOR")
def storage_health():
    """Retrieve verified file sizes, database integrity, and storage statistics."""
    db_size = DB_PATH.stat().st_size if DB_PATH.exists() else 0
    packet_logs_size = PACKET_LOG_PATH.stat().st_size if PACKET_LOG_PATH.exists() else 0
    pcap_size = _get_dir_size(PCAP_UPLOADS_DIR)
    backups_size = _get_dir_size(BACKUPS_DIR)

    integrity = check_database_integrity()

    with sqlite3.connect(DB_PATH) as conn:
        c_incidents = conn.execute("SELECT count(*) FROM incidents;").fetchone()[0]
        c_pcaps = conn.execute("SELECT count(*) FROM pcap_analyses;").fetchone()[0]
        c_identities = conn.execute("SELECT count(*) FROM network_identities;").fetchone()[0]
        c_audit = conn.execute("SELECT count(*) FROM admin_audit_logs;").fetchone()[0]

    backups = list(BACKUPS_DIR.glob("*.db"))
    latest_backup = None
    if backups:
        newest = max(backups, key=lambda f: f.stat().st_mtime)
        latest_backup = {
            "filename": newest.name,
            "size_bytes": newest.stat().st_size,
            "created_at": datetime.datetime.fromtimestamp(newest.stat().st_mtime, datetime.timezone.utc).isoformat(),
        }

    return jsonify({
        "ok": True,
        "storage": {
            "database_size_bytes": db_size,
            "packet_logs_size_bytes": packet_logs_size,
            "pcap_storage_size_bytes": pcap_size,
            "backups_storage_size_bytes": backups_size,
            "total_aegiswlan_storage_bytes": db_size + packet_logs_size + pcap_size + backups_size,
        },
        "database_health": {
            "integrity_check": integrity,
            "status": "healthy" if integrity == "ok" else "warning",
            "table_records": {
                "incidents": c_incidents,
                "pcap_analyses": c_pcaps,
                "network_identities": c_identities,
                "admin_audit_logs": c_audit,
            },
        },
        "backups": {
            "total_backups_count": len(backups),
            "latest_backup": latest_backup,
        }
    })


@admin_bp.get("/maintenance/retention")
@require_role("ADMINISTRATOR")
def get_retention():
    """Retrieve current data retention settings."""
    settings = get_system_setting("data_retention", {
        "logs_days": 14,
        "incidents_days": 30,
        "pcaps_days": 30,
        "scanner_history_days": 7,
        "audit_logs_days": 90,
    })
    return jsonify({"ok": True, "retention_settings": settings})


@admin_bp.post("/maintenance/retention")
@require_role("ADMINISTRATOR")
def update_retention():
    """Update data retention settings."""
    data = request.get_json(silent=True) or {}
    actor_name = _actor()
    actor_role = _role()

    set_system_setting("data_retention", data, user=actor_name)
    create_audit_log(
        actor=actor_name,
        role=actor_role,
        action="RETENTION_SETTINGS_UPDATED",
        target_entity="system_settings:data_retention",
        details=data,
        ip_address=_ip()
    )

    return jsonify({"ok": True, "message": "Data retention settings updated.", "retention_settings": data})


@admin_bp.post("/maintenance/cleanup/preview")
@require_role("ADMINISTRATOR")
def cleanup_preview():
    """Preview records eligible for purge without deleting anything."""
    data = request.get_json(silent=True) or {}
    settings = get_system_setting("data_retention", {
        "logs_days": 14,
        "incidents_days": 30,
        "pcaps_days": 30,
        "scanner_history_days": 7,
        "audit_logs_days": 90,
    })
    settings.update(data)
    preview = preview_data_cleanup(settings)
    return jsonify({"ok": True, "preview": preview})


@admin_bp.post("/maintenance/cleanup/execute")
@require_role("ADMINISTRATOR")
def cleanup_execute():
    """Execute confirmed data lifecycle cleanup."""
    data = request.get_json(silent=True) or {}
    actor_name = _actor()
    actor_role = _role()

    settings = get_system_setting("data_retention", {
        "logs_days": 14,
        "incidents_days": 30,
        "pcaps_days": 30,
        "scanner_history_days": 7,
        "audit_logs_days": 90,
    })

    options = {
        "purge_incidents": bool(data.get("purge_incidents", False)),
        "purge_pcaps": bool(data.get("purge_pcaps", False)),
        "purge_audit_logs": bool(data.get("purge_audit_logs", False)),
    }

    results = execute_data_cleanup(settings, options)

    if data.get("truncate_packet_logs") and PACKET_LOG_PATH.exists():
        try:
            with open(PACKET_LOG_PATH, "r", encoding="utf-8") as f:
                header = f.readline()
            with open(PACKET_LOG_PATH, "w", encoding="utf-8") as f:
                f.write(header)
            results["packet_logs_truncated"] = True
        except Exception as e:
            results["packet_logs_error"] = str(e)

    create_audit_log(
        actor=actor_name,
        role=actor_role,
        action="DATA_LIFECYCLE_CLEANUP",
        target_entity="maintenance_engine",
        details=results,
        ip_address=_ip()
    )

    return jsonify({
        "ok": True,
        "message": "Data lifecycle cleanup executed successfully.",
        "results": results,
    })


@admin_bp.post("/maintenance/vacuum")
@require_role("ADMINISTRATOR")
def db_vacuum():
    """Execute SQLite VACUUM optimization."""
    actor_name = _actor()
    actor_role = _role()
    size_before = DB_PATH.stat().st_size if DB_PATH.exists() else 0
    vacuum_database()
    size_after = DB_PATH.stat().st_size if DB_PATH.exists() else 0
    freed_bytes = max(0, size_before - size_after)

    create_audit_log(
        actor=actor_name,
        role=actor_role,
        action="DATABASE_VACUUM",
        target_entity="netshield.db",
        details={"size_before": size_before, "size_after": size_after, "freed_bytes": freed_bytes},
        ip_address=_ip()
    )

    return jsonify({
        "ok": True,
        "message": f"Database vacuum completed. Reclaimed {freed_bytes} bytes.",
        "size_before_bytes": size_before,
        "size_after_bytes": size_after,
        "freed_bytes": freed_bytes,
    })


@admin_bp.post("/maintenance/backups/create")
@require_role("ADMINISTRATOR")
def create_backup():
    """Create timestamped verified backup copy of netshield.db."""
    actor_name = _actor()
    actor_role = _role()
    now_str = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%d_%H%M%S")
    backup_filename = f"netshield_backup_{now_str}.db"
    backup_path = BACKUPS_DIR / backup_filename

    shutil.copy2(DB_PATH, backup_path)
    backup_size = backup_path.stat().st_size

    with sqlite3.connect(backup_path) as conn:
        res = conn.execute("PRAGMA integrity_check;").fetchone()
        backup_integrity = res[0] if res else "unknown"

    create_audit_log(
        actor=actor_name,
        role=actor_role,
        action="BACKUP_CREATE",
        target_entity=backup_filename,
        details={"size_bytes": backup_size, "integrity": backup_integrity},
        ip_address=_ip()
    )

    return jsonify({
        "ok": True,
        "message": f"Database backup '{backup_filename}' created and integrity verified ({backup_integrity}).",
        "backup": {
            "filename": backup_filename,
            "size_bytes": backup_size,
            "integrity": backup_integrity,
            "created_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        }
    }), 201


@admin_bp.get("/maintenance/backups")
@require_role("ADMINISTRATOR")
def list_backups():
    """List available database backups."""
    backups = []
    for f in sorted(BACKUPS_DIR.glob("*.db"), key=lambda p: p.stat().st_mtime, reverse=True):
        backups.append({
            "filename": f.name,
            "size_bytes": f.stat().st_size,
            "created_at": datetime.datetime.fromtimestamp(f.stat().st_mtime, datetime.timezone.utc).isoformat(),
        })
    return jsonify({"ok": True, "count": len(backups), "backups": backups})


@admin_bp.get("/maintenance/backups/<string:filename>/download")
@require_role("ADMINISTRATOR")
def download_backup(filename: str):
    """Download database backup file."""
    clean_filename = Path(filename).name
    target = BACKUPS_DIR / clean_filename
    if not target.exists() or not target.is_file():
        return jsonify({"ok": False, "error": f"Backup file '{clean_filename}' not found."}), 404

    return send_file(target, as_attachment=True, download_name=clean_filename)


# =========================================================================
# SECTION 6: ADMINISTRATIVE SECURITY, RBAC & AUDIT LOGS
# =========================================================================

@admin_bp.get("/audit-logs")
@require_role("VIEWER")
def list_audit_logs():
    """Retrieve administrative audit trail."""
    limit = int(request.args.get("limit", 100))
    action = request.args.get("action")
    actor = request.args.get("actor")
    from_date = request.args.get("from_date")

    logs = get_audit_logs(limit=limit, action=action, actor=actor, from_date=from_date)
    return jsonify({
        "ok": True,
        "count": len(logs),
        "audit_logs": logs,
    })


@admin_bp.get("/audit-logs/export")
@require_role("ADMINISTRATOR")
def export_audit_logs():
    """Export audit trail in CSV or JSON format."""
    fmt = request.args.get("format", "csv").lower()
    logs = get_audit_logs(limit=1000)

    if fmt == "json":
        return jsonify({"ok": True, "count": len(logs), "audit_logs": logs})

    si = io.StringIO()
    fieldnames = ["id", "timestamp", "actor", "role", "action", "target_entity", "details", "ip_address"]
    writer = csv.DictWriter(si, fieldnames=fieldnames)
    writer.writeheader()
    for l in logs:
        writer.writerow({
            "id": l["id"],
            "timestamp": l["timestamp"],
            "actor": l["actor"],
            "role": l["role"],
            "action": l["action"],
            "target_entity": l["target_entity"],
            "details": json.dumps(l.get("details", {})),
            "ip_address": l["ip_address"],
        })
    output = si.getvalue()
    return Response(
        output,
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=aegiswlan_audit_trail.csv"}
    )


# ============================================================================
# SECTION 7: SIMPLIFIED WI-FI NETWORK ADMINISTRATION & ACCESS CONTROL
# ============================================================================

@admin_bp.get("/wifi/overview")
@require_auth
@require_role("VIEWER")
def wifi_overview():
    """Retrieve simplified Wi-Fi network administration summary metrics."""
    # 1. Available scanned networks
    scanned = read_networks()
    available_count = len(scanned)

    # 2. Managed / Authorized networks
    managed = get_managed_networks()
    my_networks_count = len([m for m in managed if m.get("is_my_network") == 1])
    authorized_networks_count = len(managed)

    # 3. Router status & connected devices
    router_cfg = get_router_config()
    is_router_configured = router_cfg.get("router_type") != "unconfigured" and bool(router_cfg.get("host"))
    devices_data = get_connected_devices()
    connected_count = devices_data.get("active_count") if is_router_configured else None
    unknown_count = devices_data.get("unknown_count") if is_router_configured else None

    # 4. Currently monitored network (only if explicitly set as monitored)
    monitored_net = next((m for m in managed if m.get("is_monitored") == 1), None)

    # 5. Recent activity (10 most recent events)
    activity_data = get_activity_log(limit=10)

    # 6. Scanner & capture operational status
    scanner_telemetry = read_scanner_status()
    capture_telemetry = read_capture_status()

    # Latest monitoring target configuration timestamp from audit logs
    monitoring_config_timestamp = None
    try:
        recent_monitor_logs = [
            entry
            for entry in get_audit_logs(limit=25)
            if entry.get("action") in ("SET_MONITORED_NETWORK", "DISABLE_MONITORED_NETWORK")
        ]
        if recent_monitor_logs:
            monitoring_config_timestamp = recent_monitor_logs[0].get("timestamp")
        elif monitored_net:
            monitoring_config_timestamp = monitored_net.get("registered_at")
    except Exception:
        monitoring_config_timestamp = monitored_net.get("registered_at") if monitored_net else None

    # 7. Recorded security alerts
    try:
        incidents_list = get_incidents()
        security_alerts_count = len(incidents_list)
    except Exception:
        security_alerts_count = 0

    return jsonify({
        "ok": True,
        "summary": {
            "available_networks": available_count,
            "my_networks": my_networks_count,
            "authorized_networks": authorized_networks_count,
            "security_alerts": security_alerts_count,
            "connected_devices": connected_count,
            "unknown_devices": unknown_count,
        },
        "scanner_status": scanner_telemetry,
        "capture_status": capture_telemetry,
        "monitored_network": monitored_net,
        "monitoring_config_timestamp": monitoring_config_timestamp,
        "router_status": {
            "status": router_cfg.get("status", "UNCONFIGURED"),
            "status_message": router_cfg.get("status_message", "Router monitoring is not configured."),
            "router_name": router_cfg.get("router_name", "Primary Wi-Fi Router"),
            "router_type": router_cfg.get("router_type", "unconfigured"),
            "host": router_cfg.get("host"),
            "target_bssid": router_cfg.get("target_bssid"),
            "last_sync_at": router_cfg.get("last_sync_at"),
            "configured": is_router_configured,
        },
        "recent_activity": activity_data.get("events", []),
    })


@admin_bp.get("/wifi/networks")
@require_auth
@require_role("VIEWER")
def wifi_networks_list():
    """Retrieve all detected Wi-Fi networks cross-referenced with authorized status."""
    scanned_rows = read_networks()
    managed_rows = get_managed_networks()
    managed_by_bssid = {m["bssid"].upper(): m for m in managed_rows}

    merged_networks = []
    seen_bssids = set()

    for net in scanned_rows:
        bssid = (net.get("bssid") or "").upper().strip()
        if not bssid:
            continue
        seen_bssids.add(bssid)

        managed_meta = managed_by_bssid.get(bssid)
        if managed_meta:
            is_my = bool(managed_meta.get("is_my_network", 1))
            status = "MY_NETWORK" if is_my else "AUTHORIZED"
            status_label = "My Network" if is_my else "Authorized"
            is_monitored = bool(managed_meta.get("is_monitored", 0))
            notes = managed_meta.get("notes") or ""
            registered_at = managed_meta.get("registered_at")
            registered_by = managed_meta.get("registered_by")
        else:
            status = "UNKNOWN"
            status_label = "Unknown"
            is_my = False
            is_monitored = False
            notes = ""
            registered_at = None
            registered_by = None

        merged_networks.append({
            "ssid": net.get("ssid") or "Hidden Network",
            "bssid": bssid,
            "signal": net.get("signal") or "",
            "security": net.get("encryption") or "Unknown",
            "channel": net.get("channel") or "",
            "frequency": net.get("frequency") or "",
            "vendor": net.get("vendor") or "Unknown Vendor",
            "status": status,
            "status_label": status_label,
            "is_my_network": is_my,
            "is_authorized": status in ("MY_NETWORK", "AUTHORIZED"),
            "is_monitored": is_monitored,
            "is_in_scan": True,
            "registered_at": registered_at,
            "registered_by": registered_by,
            "notes": notes,
        })

    # Include any registered network not currently in RF scan range
    for bssid, m in managed_by_bssid.items():
        if bssid not in seen_bssids:
            is_my = bool(m.get("is_my_network", 1))
            status = "MY_NETWORK" if is_my else "AUTHORIZED"
            status_label = "My Network" if is_my else "Authorized"
            merged_networks.append({
                "ssid": m.get("ssid") or "Unknown Network",
                "bssid": bssid,
                "signal": "N/A (Out of Range)",
                "security": m.get("security_type") or "Unknown",
                "channel": m.get("channel") or "",
                "frequency": "",
                "vendor": m.get("vendor") or "Unknown Vendor",
                "status": status,
                "status_label": status_label,
                "is_my_network": is_my,
                "is_authorized": True,
                "is_monitored": bool(m.get("is_monitored", 0)),
                "is_in_scan": False,
                "registered_at": m.get("registered_at"),
                "registered_by": m.get("registered_by"),
                "notes": m.get("notes") or "",
            })

    scanner_telemetry = read_scanner_status()
    return jsonify({
        "ok": True,
        "count": len(merged_networks),
        "networks": merged_networks,
        "scanner_status": scanner_telemetry,
    })


@admin_bp.post("/wifi/networks/register")
@require_auth
@require_role("SECURITY_ANALYST")
def wifi_register_network():
    """Register or update a Wi-Fi network as 'My Network' or 'Authorized'."""
    data = request.get_json(silent=True) or {}
    bssid = data.get("bssid")
    ssid = data.get("ssid")

    if not bssid or not ssid:
        return jsonify({"ok": False, "error": "Both 'bssid' and 'ssid' are required."}), 400

    is_my_network = bool(data.get("is_my_network", True))
    security_type = data.get("security_type")
    channel = data.get("channel")
    vendor = data.get("vendor")
    notes = data.get("notes")
    set_as_monitored = bool(data.get("set_as_monitored", False))

    actor = g.user.get("username", "admin")

    try:
        registered = register_managed_network(
            bssid=bssid,
            ssid=ssid,
            is_my_network=is_my_network,
            security_type=security_type,
            channel=channel,
            vendor=vendor,
            notes=notes,
            registered_by=actor,
            set_as_monitored=set_as_monitored,
        )

        log_type = "REGISTER_MY_NETWORK" if is_my_network else "REGISTER_AUTHORIZED_NETWORK"
        create_audit_log(
            actor=actor,
            role=g.user.get("role", "SECURITY_ANALYST"),
            action=log_type,
            target_entity=bssid.upper(),
            details={"ssid": ssid, "is_my_network": is_my_network, "notes": notes},
            ip_address=request.remote_addr or "127.0.0.1",
        )

        return jsonify({
            "ok": True,
            "message": f"Network '{ssid}' ({bssid.upper()}) successfully registered as {'My Network' if is_my_network else 'Authorized Network'}.",
            "network": registered,
        })
    except ValueError as ve:
        return jsonify({"ok": False, "error": str(ve)}), 400


@admin_bp.post("/wifi/networks/unregister")
@require_auth
@require_role("ADMINISTRATOR")
def wifi_unregister_network():
    """Unregister a network, resetting it to Unknown."""
    data = request.get_json(silent=True) or {}
    bssid = data.get("bssid")
    if not bssid:
        return jsonify({"ok": False, "error": "BSSID is required."}), 400

    actor = g.user.get("username", "admin")
    norm_bssid = bssid.strip().upper()
    existing = get_managed_network(norm_bssid)
    if not existing:
        return jsonify({"ok": False, "error": f"Network '{norm_bssid}' is not in managed networks."}), 404

    unregister_managed_network(norm_bssid, actor=actor)

    create_audit_log(
        actor=actor,
        role=g.user.get("role", "ADMINISTRATOR"),
        action="UNREGISTER_NETWORK",
        target_entity=norm_bssid,
        details={"previous_ssid": existing.get("ssid")},
        ip_address=request.remote_addr or "127.0.0.1",
    )

    return jsonify({
        "ok": True,
        "message": f"Network '{norm_bssid}' unregistered and returned to Unknown status.",
    })


@admin_bp.post("/wifi/networks/set-monitored")
@require_auth
@require_role("SECURITY_ANALYST")
def wifi_set_monitored_network():
    """Select which authorized network is actively monitored by router integration."""
    data = request.get_json(silent=True) or {}
    bssid = data.get("bssid")
    if not bssid:
        return jsonify({"ok": False, "error": "BSSID is required."}), 400

    norm_bssid = bssid.strip().upper()
    success = set_monitored_network(norm_bssid)
    if not success:
        return jsonify({"ok": False, "error": f"Network '{norm_bssid}' must be registered before monitoring."}), 404

    actor = g.user.get("username", "admin")
    create_audit_log(
        actor=actor,
        role=g.user.get("role", "SECURITY_ANALYST"),
        action="SET_MONITORED_NETWORK",
        target_entity=norm_bssid,
        details={"bssid": norm_bssid},
        ip_address=request.remote_addr or "127.0.0.1",
    )

    return jsonify({
        "ok": True,
        "message": f"Network '{norm_bssid}' set as primary monitored network.",
    })


@admin_bp.post("/wifi/networks/clear-monitored")
@require_auth
@require_role("SECURITY_ANALYST")
def wifi_clear_monitored_network():
    """Disable/clear the assigned monitoring target across managed networks."""
    cleared_count = clear_monitored_network()
    actor = g.user.get("username", "admin")
    create_audit_log(
        actor=actor,
        role=g.user.get("role", "SECURITY_ANALYST"),
        action="DISABLE_MONITORED_NETWORK",
        target_entity="monitoring_target",
        details={"cleared_count": cleared_count},
        ip_address=request.remote_addr or "127.0.0.1",
    )
    return jsonify({
        "ok": True,
        "cleared_count": cleared_count,
        "message": "Monitoring target assignment disabled.",
    })


@admin_bp.get("/wifi/networks/<string:bssid>/details")
@require_auth
@require_role("VIEWER")
def wifi_network_details(bssid: str):
    """Retrieve detailed monitoring and AP data for a single network."""
    norm_bssid = bssid.strip().upper()
    managed_info = get_managed_network(norm_bssid)

    # Check scan data
    scanned_rows = read_networks()
    scan_match = next((s for s in scanned_rows if (s.get("bssid") or "").upper() == norm_bssid), None)

    router_cfg = get_router_config()
    is_target_of_router = (router_cfg.get("target_bssid") or "").upper() == norm_bssid

    # Connected clients for this network
    devices_data = get_connected_devices()
    network_devices = [
        d for d in devices_data.get("devices", [])
        if (d.get("network_bssid") or "").upper() == norm_bssid
    ]

    # Activity log for this network
    activity_data = get_activity_log(limit=50)
    network_events = [
        e for e in activity_data.get("events", [])
        if (e.get("target_bssid") or "").upper() == norm_bssid
    ]

    return jsonify({
        "ok": True,
        "details": {
            "bssid": norm_bssid,
            "ssid": (managed_info.get("ssid") if managed_info else (scan_match.get("ssid") if scan_match else "Unknown")),
            "status": ("MY_NETWORK" if (managed_info and managed_info.get("is_my_network")) else ("AUTHORIZED" if managed_info else "UNKNOWN")),
            "security_type": (managed_info.get("security_type") if managed_info else (scan_match.get("encryption") if scan_match else "Unknown")),
            "channel": (scan_match.get("channel") if scan_match else (managed_info.get("channel") if managed_info else "")),
            "signal": (scan_match.get("signal") if scan_match else "N/A"),
            "vendor": (scan_match.get("vendor") if scan_match else (managed_info.get("vendor") if managed_info else "Unknown")),
            "is_monitored": bool(managed_info.get("is_monitored")) if managed_info else False,
            "router_monitoring_configured": is_target_of_router and router_cfg.get("router_type") != "unconfigured",
            "router_status": router_cfg.get("status", "UNCONFIGURED"),
            "connected_devices": network_devices,
            "connected_count": len([d for d in network_devices if d.get("connection_status") == "CONNECTED"]),
            "recent_events": network_events[:10],
            "notes": managed_info.get("notes") if managed_info else "",
        }
    })


@admin_bp.get("/wifi/devices")
@require_auth
@require_role("VIEWER")
def wifi_devices_list():
    """Retrieve connected clients and access-control statuses.

    Obtained from genuine router integration. If unconfigured, honestly returns
    configured=False and instructions without fabricating devices.
    """
    devices_data = get_connected_devices()
    return jsonify({
        "ok": True,
        **devices_data,
    })


@admin_bp.post("/wifi/devices/allow")
@require_auth
@require_role("SECURITY_ANALYST")
def wifi_allow_device():
    """Mark a device as AUTHORIZED on an administrator-owned network."""
    data = request.get_json(silent=True) or {}
    mac = data.get("mac_address")
    device_name = data.get("device_name")
    target_bssid = data.get("target_bssid")

    if not mac:
        return jsonify({"ok": False, "error": "MAC address ('mac_address') is required."}), 400

    actor = g.user.get("username", "admin")
    success, msg, result = allow_device(
        mac_address=mac,
        device_name=device_name,
        target_bssid=target_bssid,
        actor=actor,
    )

    if not success:
        return jsonify({"ok": False, "error": msg}), 400

    create_audit_log(
        actor=actor,
        role=g.user.get("role", "SECURITY_ANALYST"),
        action="ALLOW_DEVICE",
        target_entity=mac.upper(),
        details={"device_name": device_name, "target_bssid": target_bssid, "result": result},
        ip_address=request.remote_addr or "127.0.0.1",
    )

    return jsonify({"ok": True, "message": msg, "result": result})


@admin_bp.post("/wifi/devices/block")
@require_auth
@require_role("ADMINISTRATOR")
def wifi_block_device():
    """Block a device from an administrator-owned network via router access-control API.

    Requires explicit confirmation. Refuses if target network is not owned or router is unconfigured.
    Never uses RF deauthentication or packet injection.
    """
    data = request.get_json(silent=True) or {}
    mac = data.get("mac_address")
    reason = data.get("reason", "Administrator blocked device")
    target_bssid = data.get("target_bssid")
    confirmed = bool(data.get("confirmed", False))

    if not mac:
        return jsonify({"ok": False, "error": "MAC address ('mac_address') is required."}), 400

    if not confirmed:
        return jsonify({
            "ok": False,
            "error": "Confirmation required: Set 'confirmed: true' in request payload to execute block action.",
        }), 400

    actor = g.user.get("username", "admin")
    success, msg, result = block_device(
        mac_address=mac,
        reason=reason,
        target_bssid=target_bssid,
        actor=actor,
    )

    create_audit_log(
        actor=actor,
        role=g.user.get("role", "ADMINISTRATOR"),
        action="BLOCK_DEVICE",
        target_entity=mac.upper(),
        details={"reason": reason, "target_bssid": target_bssid, "success": success, "result": result},
        ip_address=request.remote_addr or "127.0.0.1",
    )

    status_code = 200 if success else (400 if result.get("code") != "UNAUTHORIZED_TARGET_NETWORK" else 403)
    return jsonify({
        "ok": success,
        "message": msg,
        "result": result,
    }), status_code


@admin_bp.post("/wifi/devices/disconnect")
@require_auth
@require_role("ADMINISTRATOR")
def wifi_disconnect_device():
    """Disconnect a client from an administrator-owned network via router AP dissociation.

    Requires explicit confirmation. Refuses if router is unconfigured or network is not owned.
    Never uses RF deauthentication or packet injection.
    """
    data = request.get_json(silent=True) or {}
    mac = data.get("mac_address")
    target_bssid = data.get("target_bssid")
    confirmed = bool(data.get("confirmed", False))

    if not mac:
        return jsonify({"ok": False, "error": "MAC address ('mac_address') is required."}), 400

    if not confirmed:
        return jsonify({
            "ok": False,
            "error": "Confirmation required: Set 'confirmed: true' in request payload to execute disconnect action.",
        }), 400

    actor = g.user.get("username", "admin")
    success, msg, result = disconnect_device(
        mac_address=mac,
        target_bssid=target_bssid,
        actor=actor,
    )

    create_audit_log(
        actor=actor,
        role=g.user.get("role", "ADMINISTRATOR"),
        action="DISCONNECT_DEVICE",
        target_entity=mac.upper(),
        details={"target_bssid": target_bssid, "success": success, "result": result},
        ip_address=request.remote_addr or "127.0.0.1",
    )

    status_code = 200 if success else (400 if result.get("code") != "UNAUTHORIZED_TARGET_NETWORK" else 403)
    return jsonify({
        "ok": success,
        "message": msg,
        "result": result,
    }), status_code


@admin_bp.get("/wifi/activity-log")
@require_auth
@require_role("VIEWER")
def wifi_activity_log():
    """Retrieve connection attempts and administrative actions."""
    limit = int(request.args.get("limit", 100))
    activity_data = get_activity_log(limit=limit)
    return jsonify({
        "ok": True,
        **activity_data,
    })


@admin_bp.get("/wifi/router/config")
@require_auth
@require_role("SECURITY_ANALYST")
def wifi_get_router_config():
    """Retrieve active router integration settings."""
    cfg = get_router_config()
    return jsonify({"ok": True, "config": cfg})


@admin_bp.post("/wifi/router/config")
@require_auth
@require_role("ADMINISTRATOR")
def wifi_save_router_config():
    """Update router integration settings."""
    data = request.get_json(silent=True) or {}
    router_name = data.get("router_name", "Primary Wi-Fi Router")
    router_type = data.get("router_type", "unconfigured")
    target_bssid = data.get("target_bssid")
    host = data.get("host")
    port = int(data.get("port", 80))
    username = data.get("username")
    password_or_token = data.get("password_or_token")
    use_https = bool(data.get("use_https", False))
    verify_ssl = bool(data.get("verify_ssl", False))

    actor = g.user.get("username", "admin")
    try:
        updated = save_router_config(
            router_name=router_name,
            router_type=router_type,
            target_bssid=target_bssid,
            host=host,
            port=port,
            username=username,
            password_or_token=password_or_token,
            use_https=use_https,
            verify_ssl=verify_ssl,
            actor=actor,
        )

        create_audit_log(
            actor=actor,
            role=g.user.get("role", "ADMINISTRATOR"),
            action="UPDATE_ROUTER_CONFIG",
            target_entity=router_name,
            details={"router_type": router_type, "host": host, "target_bssid": target_bssid},
            ip_address=request.remote_addr or "127.0.0.1",
        )

        return jsonify({
            "ok": True,
            "message": "Router integration settings updated.",
            "config": updated,
        })
    except ValueError as ve:
        return jsonify({"ok": False, "error": str(ve)}), 400


@admin_bp.post("/wifi/router/test-connection")
@require_auth
@require_role("ADMINISTRATOR")
def wifi_test_router_connection():
    """Test connectivity to configured router endpoint."""
    data = request.get_json(silent=True) or None
    success, msg, details = test_router_connection(router_config_override=data)
    return jsonify({
        "ok": success,
        "message": msg,
        "details": details,
    })

