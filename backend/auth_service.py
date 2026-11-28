"""AegisWLAN Genuine Backend Authentication, RBAC & Session Security Service.

Implements production-grade, backend-enforced authentication:
- Scrypt password hashing via Werkzeug (salted, memory-hard, OWASP-compliant).
- High-entropy cryptographic session tokens (SHA-256 hashed in database).
- Dual authentication transport: HttpOnly cookies and Bearer tokens.
- Double-Submit CSRF protection for cookie-based state-changing requests.
- Brute-force rate limiting with temporary account lockouts.
- Centralized RBAC decorators (@require_auth, @require_role, @require_permission).
- Tamper-resistant audit attribution from verified backend identities.
"""

from __future__ import annotations

import datetime
import functools
import hashlib
import os
import secrets
import sqlite3
from pathlib import Path
from typing import Any, Callable

from flask import current_app, g, jsonify, make_response, request
from werkzeug.security import check_password_hash, generate_password_hash

# Database path resolution
BACKEND_DIR = Path(__file__).resolve().parent
DATA_DIR = BACKEND_DIR / "data"
DB_PATH = DATA_DIR / "netshield.db"
INITIAL_CRED_FILE = DATA_DIR / "initial_admin_credential.txt"

# Role Definitions & Hierarchy
ROLES: dict[str, int] = {
    "ADMINISTRATOR": 3,
    "SECURITY_ANALYST": 2,
    "VIEWER": 1,
}

# Granular Permission Matrix
PERMISSIONS: dict[str, set[str]] = {
    "ADMINISTRATOR": {
        "admin:read",
        "admin:write",
        "defense:write",
        "emergency_stop",
        "identities:read",
        "identities:write",
        "policies:read",
        "policies:write",
        "policies:evaluate",
        "response:read",
        "response:request",
        "response:approve",
        "response:reject",
        "response:terminate",
        "maintenance:read",
        "maintenance:execute",
        "audit:read",
        "audit:export",
        "users:manage",
    },
    "SECURITY_ANALYST": {
        "admin:read",
        "identities:read",
        "policies:read",
        "policies:evaluate",
        "response:read",
        "response:request",
        "response:reject",
        "audit:read",
    },
    "VIEWER": {
        "admin:read",
        "identities:read",
        "policies:read",
        "response:read",
        "maintenance:read",
        "audit:read",
    },
}

DEFAULT_SESSION_DURATION_SECONDS = 28800  # 8 hours
MAX_FAILED_LOGIN_ATTEMPTS = 5
LOCKOUT_MINUTES = 15


# =========================================================================
# DATABASE SCHEMA & INITIALIZATION
# =========================================================================

_AUTH_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS admin_users (
    id                      INTEGER PRIMARY KEY AUTOINCREMENT,
    username                TEXT UNIQUE NOT NULL COLLATE NOCASE,
    password_hash           TEXT NOT NULL,
    role                    TEXT NOT NULL DEFAULT 'VIEWER',
    full_name               TEXT,
    is_active               INTEGER NOT NULL DEFAULT 1,
    failed_login_attempts   INTEGER NOT NULL DEFAULT 0,
    locked_until            TEXT,
    created_at              TEXT NOT NULL,
    updated_at              TEXT NOT NULL,
    last_login_at           TEXT
);

CREATE TABLE IF NOT EXISTS admin_sessions (
    id                      INTEGER PRIMARY KEY AUTOINCREMENT,
    session_token_hash      TEXT UNIQUE NOT NULL,
    user_id                 INTEGER NOT NULL REFERENCES admin_users(id) ON DELETE CASCADE,
    username                TEXT NOT NULL,
    role                    TEXT NOT NULL,
    csrf_token              TEXT NOT NULL,
    created_at              TEXT NOT NULL,
    expires_at              TEXT NOT NULL,
    last_activity_at        TEXT NOT NULL,
    ip_address              TEXT,
    user_agent              TEXT,
    is_revoked              INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_sessions_token_hash ON admin_sessions(session_token_hash);
CREATE INDEX IF NOT EXISTS idx_sessions_expires ON admin_sessions(expires_at);
"""


def init_auth_tables() -> None:
    """Initialize authentication and session tables in netshield.db."""
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(DB_PATH) as conn:
        conn.executescript(_AUTH_SCHEMA_SQL)
        conn.commit()


# =========================================================================
# USER MANAGEMENT & CREDENTIAL OPERATIONS
# =========================================================================

def hash_password(password: str) -> str:
    """Hash password using Werkzeug's Scrypt implementation."""
    return generate_password_hash(password, method="scrypt")


def create_user(
    username: str,
    password: str,
    role: str = "VIEWER",
    full_name: str = "",
    is_active: bool = True,
    created_by: str = "system"
) -> dict:
    """Create a new user with hashed password."""
    init_auth_tables()
    clean_username = username.strip()
    if not clean_username or len(clean_username) < 3:
        raise ValueError("Username must be at least 3 characters long.")

    clean_role = role.strip().upper()
    if clean_role not in ROLES:
        raise ValueError(f"Invalid role '{clean_role}'. Allowed: {sorted(ROLES.keys())}")

    if not password or len(password) < 8:
        raise ValueError("Password must be at least 8 characters long.")

    pw_hash = hash_password(password)
    now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()

    sql = """
    INSERT INTO admin_users (
        username, password_hash, role, full_name, is_active,
        failed_login_attempts, locked_until, created_at, updated_at
    ) VALUES (?, ?, ?, ?, ?, 0, NULL, ?, ?)
    ON CONFLICT(username) DO UPDATE SET
        password_hash = excluded.password_hash,
        role = excluded.role,
        full_name = excluded.full_name,
        is_active = excluded.is_active,
        failed_login_attempts = 0,
        locked_until = NULL,
        updated_at = excluded.updated_at;
    """
    with sqlite3.connect(DB_PATH) as conn:
        cur = conn.execute(sql, (
            clean_username, pw_hash, clean_role, full_name.strip(),
            1 if is_active else 0, now_iso, now_iso
        ))
        conn.commit()
        # Retrieve row id
        user_row = conn.execute("SELECT id FROM admin_users WHERE lower(username) = ?;", (clean_username.lower(),)).fetchone()
        user_id = user_row[0] if user_row else cur.lastrowid

    return {
        "id": user_id,
        "username": clean_username,
        "role": clean_role,
        "full_name": full_name.strip(),
        "is_active": is_active,
        "created_at": now_iso,
    }


def get_user_by_username(username: str) -> dict | None:
    """Retrieve user record by username (case-insensitive)."""
    init_auth_tables()
    sql = "SELECT * FROM admin_users WHERE lower(username) = ?;"
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        cur = conn.execute(sql, (username.strip().lower(),))
        row = cur.fetchone()
        return dict(row) if row else None


def get_user_by_id(user_id: int) -> dict | None:
    """Retrieve user record by user ID."""
    init_auth_tables()
    sql = "SELECT * FROM admin_users WHERE id = ?;"
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        cur = conn.execute(sql, (user_id,))
        row = cur.fetchone()
        return dict(row) if row else None


def list_users() -> list[dict]:
    """List all user accounts without exposing password hashes."""
    init_auth_tables()
    sql = "SELECT id, username, role, full_name, is_active, last_login_at, created_at FROM admin_users ORDER BY id ASC;"
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        cur = conn.execute(sql)
        return [dict(r) for r in cur.fetchall()]


def count_users() -> int:
    """Count registered administrative users."""
    init_auth_tables()
    with sqlite3.connect(DB_PATH) as conn:
        return conn.execute("SELECT count(*) FROM admin_users;").fetchone()[0]


def verify_user_credentials(
    username: str,
    password: str,
    ip_address: str = "127.0.0.1"
) -> tuple[dict | None, str | None]:
    """Verify credentials with brute-force lockout protection.
    
    Returns (user_dict, error_message).
    """
    init_auth_tables()
    clean_username = username.strip()
    user = get_user_by_username(clean_username)

    now = datetime.datetime.now(datetime.timezone.utc)
    generic_error = "Invalid username or password."

    if not user:
        # Constant time work to prevent user enumeration timing attacks
        check_password_hash(
            "scrypt:32768:8:1$dummy$0000000000000000000000000000000000000000000000000000000000000000",
            password or "dummy"
        )
        return None, generic_error

    if not bool(user["is_active"]):
        return None, "Account is disabled. Contact your administrator."

    # Check lockout
    locked_until_str = user.get("locked_until")
    if locked_until_str:
        try:
            locked_until = datetime.datetime.fromisoformat(locked_until_str.replace("Z", "+00:00"))
            if now < locked_until:
                remaining_seconds = int((locked_until - now).total_seconds())
                remaining_minutes = max(1, remaining_seconds // 60)
                return None, f"Account temporarily locked due to excessive failed attempts. Please try again in {remaining_minutes} minute(s)."
        except Exception:
            pass

    # Verify hash
    pw_hash = user["password_hash"]
    if not check_password_hash(pw_hash, password):
        failed_attempts = user.get("failed_login_attempts", 0) + 1
        lockout_time = None
        if failed_attempts >= MAX_FAILED_LOGIN_ATTEMPTS:
            lockout_time = (now + datetime.timedelta(minutes=LOCKOUT_MINUTES)).isoformat()

        with sqlite3.connect(DB_PATH) as conn:
            conn.execute(
                "UPDATE admin_users SET failed_login_attempts = ?, locked_until = ? WHERE id = ?;",
                (failed_attempts, lockout_time, user["id"])
            )
            conn.commit()

        if lockout_time:
            return None, f"Account temporarily locked for {LOCKOUT_MINUTES} minutes due to {failed_attempts} failed login attempts."
        return None, generic_error

    # Password matched: reset failed attempts and record last login
    now_iso = now.isoformat()
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            "UPDATE admin_users SET failed_login_attempts = 0, locked_until = NULL, last_login_at = ? WHERE id = ?;",
            (now_iso, user["id"])
        )
        conn.commit()

    return {
        "id": user["id"],
        "username": user["username"],
        "role": user["role"],
        "full_name": user.get("full_name") or "",
        "is_active": bool(user["is_active"]),
        "last_login_at": now_iso,
    }, None


def initialize_default_admin() -> dict | None:
    """Safely provision the initial administrator account if netshield.db has 0 users.
    
    Reads AEGIS_ADMIN_PASSWORD or AEGIS_INITIAL_ADMIN_PASSWORD from environment.
    If not set, generates a high-entropy 16-character random password and writes a one-time
    bootstrap credential notice to backend/data/initial_admin_credential.txt.
    """
    init_auth_tables()
    if count_users() > 0:
        return None

    env_pw = os.getenv("AEGIS_ADMIN_PASSWORD") or os.getenv("AEGIS_INITIAL_ADMIN_PASSWORD")
    if env_pw and len(env_pw.strip()) >= 8:
        initial_pw = env_pw.strip()
        source = "environment variable"
    else:
        # Generate random high-entropy one-time password
        initial_pw = secrets.token_urlsafe(16)
        source = "generated bootstrap token"
        try:
            INITIAL_CRED_FILE.write_text(
                f"# AegisWLAN Initial Administrator Bootstrap Credential\n"
                f"# Generated: {datetime.datetime.now(datetime.timezone.utc).isoformat()}\n"
                f"# IMPORTANT: Change this password immediately after logging in.\n\n"
                f"USERNAME=admin\n"
                f"PASSWORD={initial_pw}\n"
                f"ROLE=ADMINISTRATOR\n",
                encoding="utf-8"
            )
        except Exception:
            pass

    admin_user = create_user(
        username="admin",
        password=initial_pw,
        role="ADMINISTRATOR",
        full_name="AegisWLAN Primary Administrator",
        created_by="system_bootstrap"
    )

    print(
        f"[AegisWLAN Security] Initial administrator account 'admin' provisioned via {source}.\n"
        f"[AegisWLAN Security] Credential file: {INITIAL_CRED_FILE}"
    )
    return admin_user


# =========================================================================
# SESSION MANAGEMENT & TOKEN HASHING
# =========================================================================

def hash_session_token(token: str) -> str:
    """Compute SHA-256 digest of session token for safe persistence."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def create_session(
    user_id: int,
    username: str,
    role: str,
    ip_address: str = "127.0.0.1",
    user_agent: str = "",
    duration_seconds: int = DEFAULT_SESSION_DURATION_SECONDS
) -> dict:
    """Generate high-entropy session token, hash it into DB, and return token + csrf."""
    init_auth_tables()
    raw_token = secrets.token_urlsafe(32)
    token_hash = hash_session_token(raw_token)
    csrf_token = secrets.token_hex(16)

    now = datetime.datetime.now(datetime.timezone.utc)
    expires_at = (now + datetime.timedelta(seconds=duration_seconds)).isoformat()
    now_iso = now.isoformat()

    sql = """
    INSERT INTO admin_sessions (
        session_token_hash, user_id, username, role, csrf_token,
        created_at, expires_at, last_activity_at, ip_address, user_agent, is_revoked
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0);
    """
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(sql, (
            token_hash, user_id, username, role, csrf_token,
            now_iso, expires_at, now_iso, ip_address, user_agent[:255]
        ))
        conn.commit()

    return {
        "token": raw_token,
        "csrf_token": csrf_token,
        "username": username,
        "role": role,
        "expires_at": expires_at,
        "duration_seconds": duration_seconds,
    }


def validate_session(raw_token: str) -> tuple[dict | None, str | None]:
    """Validate a session token against expiration, revocation, and user status.
    
    Returns (session_dict, error_message).
    """
    if not raw_token or not raw_token.strip():
        return None, "Session token is required."

    init_auth_tables()
    token_hash = hash_session_token(raw_token.strip())
    now = datetime.datetime.now(datetime.timezone.utc)

    sql = """
    SELECT s.*, u.is_active, u.full_name
    FROM admin_sessions s
    JOIN admin_users u ON s.user_id = u.id
    WHERE s.session_token_hash = ?;
    """
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        cur = conn.execute(sql, (token_hash,))
        row = cur.fetchone()

        if not row:
            return None, "Invalid or unrecognized session token."

        session_data = dict(row)

        if bool(session_data.get("is_revoked")):
            return None, "Session has been revoked. Please log in again."

        if not bool(session_data.get("is_active")):
            return None, "User account is disabled. Session invalidated."

        expires_str = session_data["expires_at"].replace("Z", "+00:00")
        try:
            expires_at = datetime.datetime.fromisoformat(expires_str)
            if now > expires_at:
                return None, "Session expired. Please log in again."
        except Exception:
            return None, "Malformed session expiration timestamp."

        # Update last activity
        now_iso = now.isoformat()
        conn.execute(
            "UPDATE admin_sessions SET last_activity_at = ? WHERE id = ?;",
            (now_iso, session_data["id"])
        )
        conn.commit()

    return session_data, None


def revoke_session(raw_token: str) -> bool:
    """Revoke an active session token."""
    init_auth_tables()
    token_hash = hash_session_token(raw_token.strip())
    with sqlite3.connect(DB_PATH) as conn:
        cur = conn.execute(
            "UPDATE admin_sessions SET is_revoked = 1 WHERE session_token_hash = ?;",
            (token_hash,)
        )
        conn.commit()
        return cur.rowcount > 0


def revoke_all_user_sessions(user_id: int) -> int:
    """Revoke all active sessions for a user."""
    init_auth_tables()
    with sqlite3.connect(DB_PATH) as conn:
        cur = conn.execute(
            "UPDATE admin_sessions SET is_revoked = 1 WHERE user_id = ? AND is_revoked = 0;",
            (user_id,)
        )
        conn.commit()
        return cur.rowcount


# =========================================================================
# RBAC PERMISSION HELPERS & DECORATORS
# =========================================================================

def get_role_permissions(role: str) -> set[str]:
    """Retrieve full set of permissions granted to a role."""
    return PERMISSIONS.get(role.upper(), set())


def has_permission(role: str, permission: str) -> bool:
    """Verify if a role possesses the specified permission."""
    return permission in get_role_permissions(role)


def get_auth_token_from_request() -> tuple[str | None, str]:
    """Extract session token from Authorization header or HttpOnly cookie.
    
    Returns (token, transport_source) where source is 'bearer', 'header', or 'cookie'.
    """
    # 1. Check Authorization: Bearer <token>
    auth_header = request.headers.get("Authorization", "").strip()
    if auth_header.startswith("Bearer "):
        token = auth_header[7:].strip()
        if token:
            return token, "bearer"

    # 2. Check X-Session-Token header
    session_hdr = request.headers.get("X-Session-Token", "").strip()
    if session_hdr:
        return session_hdr, "header"

    # 3. Check Cookie: aegis_session=<token>
    cookie_token = request.cookies.get("aegis_session")
    if cookie_token and cookie_token.strip():
        return cookie_token.strip(), "cookie"

    return None, "none"


def require_auth(f: Callable) -> Callable:
    """Enforce authentication on an administrative route."""
    @functools.wraps(f)
    def decorated_function(*args: Any, **kwargs: Any) -> Any:
        token, transport = get_auth_token_from_request()
        if not token:
            return jsonify({
                "ok": False,
                "error": "Authentication required. Please log in.",
                "code": "AUTH_REQUIRED",
            }), 401

        session_data, err = validate_session(token)
        if err or not session_data:
            return jsonify({
                "ok": False,
                "error": err or "Session expired or invalid. Please log in again.",
                "code": "SESSION_EXPIRED",
            }), 401

        # CSRF Protection for state-changing cookie requests
        if transport == "cookie" and request.method in {"POST", "PUT", "PATCH", "DELETE"}:
            csrf_client = request.headers.get("X-CSRF-Token", "").strip()
            if not csrf_client or not secrets.compare_digest(csrf_client, session_data.get("csrf_token", "")):
                return jsonify({
                    "ok": False,
                    "error": "Forbidden: Missing or invalid CSRF token.",
                    "code": "CSRF_FAILED",
                }), 403

        # Store authenticated context in Flask request global 'g'
        g.user = {
            "id": session_data["user_id"],
            "username": session_data["username"],
            "role": session_data["role"],
            "full_name": session_data.get("full_name", ""),
        }
        g.session = session_data
        g.token = token
        g.transport = transport

        return f(*args, **kwargs)
    return decorated_function


def require_role(min_role: str) -> Callable:
    """Enforce minimum role requirement after verifying authentication."""
    def decorator(f: Callable) -> Callable:
        @functools.wraps(f)
        @require_auth
        def decorated_function(*args: Any, **kwargs: Any) -> Any:
            user_role = g.user.get("role", "VIEWER")
            user_level = ROLES.get(user_role, 1)
            min_level = ROLES.get(min_role.upper(), 1)

            if user_level < min_level:
                # Import create_audit_log lazily to avoid circular imports
                try:
                    from data.incident_store import create_audit_log
                    create_audit_log(
                        actor=g.user.get("username", "unknown"),
                        role=user_role,
                        action="ACCESS_DENIED",
                        target_entity=request.path,
                        details={
                            "reason": f"Required role: {min_role}, current role: {user_role}",
                            "endpoint": request.endpoint,
                            "method": request.method,
                        },
                        ip_address=request.remote_addr or "127.0.0.1"
                    )
                except Exception:
                    pass

                return jsonify({
                    "ok": False,
                    "error": f"Forbidden: Action requires '{min_role}' privileges. Current role: '{user_role}'.",
                    "code": "INSUFFICIENT_ROLE",
                }), 403

            return f(*args, **kwargs)
        return decorated_function
    return decorator


def require_permission(perm: str) -> Callable:
    """Enforce specific granular permission check."""
    def decorator(f: Callable) -> Callable:
        @functools.wraps(f)
        @require_auth
        def decorated_function(*args: Any, **kwargs: Any) -> Any:
            user_role = g.user.get("role", "VIEWER")
            if not has_permission(user_role, perm):
                try:
                    from data.incident_store import create_audit_log
                    create_audit_log(
                        actor=g.user.get("username", "unknown"),
                        role=user_role,
                        action="PERMISSION_DENIED",
                        target_entity=request.path,
                        details={"required_permission": perm, "current_role": user_role},
                        ip_address=request.remote_addr or "127.0.0.1"
                    )
                except Exception:
                    pass

                return jsonify({
                    "ok": False,
                    "error": f"Forbidden: Action requires permission '{perm}'.",
                    "code": "PERMISSION_DENIED",
                }), 403

            return f(*args, **kwargs)
        return decorated_function
    return decorator
