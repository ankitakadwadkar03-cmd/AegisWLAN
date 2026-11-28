"""AegisWLAN Administrator CLI Utility.

Provides offline and local management of administrator accounts:
- Initial provisioning
- Password reset
- User creation and role assignment
- User listing

Usage:
    python backend/admin_cli.py list-users
    python backend/admin_cli.py create-user --username <user> --password <pass> --role <role> [--name <name>]
    python backend/admin_cli.py reset-password --username <user> --password <new_pass>
"""

import argparse
import sys
from pathlib import Path

# Add backend to path
sys.path.insert(0, str(Path(__file__).resolve().parent))

from auth_service import (
    ROLES,
    create_user,
    get_user_by_username,
    hash_password,
    init_auth_tables,
    initialize_default_admin,
    list_users,
    revoke_all_user_sessions,
    DB_PATH,
)
import sqlite3
import datetime


def cmd_list_users(args):
    users = list_users()
    if not users:
        print("No administrative users registered.")
        return
    print(f"\n{'ID':<4} {'Username':<18} {'Role':<18} {'Active':<8} {'Last Login':<25}")
    print("-" * 75)
    for u in users:
        last_login = u.get("last_login_at") or "Never"
        print(f"{u['id']:<4} {u['username']:<18} {u['role']:<18} {str(bool(u['is_active'])):<8} {last_login:<25}")
    print(f"\nTotal users: {len(users)}\n")


def cmd_create_user(args):
    try:
        user = create_user(
            username=args.username,
            password=args.password,
            role=args.role,
            full_name=args.name or "",
            created_by="cli"
        )
        print(f"\n[+] User '{user['username']}' created successfully with role '{user['role']}'.\n")
    except Exception as exc:
        print(f"\n[-] Error creating user: {exc}\n", file=sys.stderr)
        sys.exit(1)


def cmd_reset_password(args):
    username = args.username.strip()
    user = get_user_by_username(username)
    if not user:
        print(f"\n[-] Error: User '{username}' does not exist.\n", file=sys.stderr)
        sys.exit(1)

    if not args.password or len(args.password) < 8:
        print("\n[-] Error: Password must be at least 8 characters long.\n", file=sys.stderr)
        sys.exit(1)

    new_hash = hash_password(args.password)
    now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()

    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            "UPDATE admin_users SET password_hash = ?, failed_login_attempts = 0, locked_until = NULL, updated_at = ? WHERE id = ?;",
            (new_hash, now_iso, user["id"])
        )
        conn.commit()

    # Invalidate all active sessions for this user
    revoked = revoke_all_user_sessions(user["id"])
    print(f"\n[+] Password for user '{username}' updated successfully.")
    print(f"[+] Revoked {revoked} active session(s) for security.\n")


def cmd_init(args):
    user = initialize_default_admin()
    if user:
        print(f"\n[+] Initial administrator user '{user['username']}' provisioned.")
    else:
        print("\n[*] Administrative accounts already exist. No action taken.")


def main():
    parser = argparse.ArgumentParser(description="AegisWLAN Administrator Account CLI")
    subparsers = parser.add_subparsers(dest="command", required=True)

    # list-users
    sub = subparsers.add_parser("list-users", help="List all administrator accounts")
    sub.set_defaults(func=cmd_list_users)

    # create-user
    sub = subparsers.add_parser("create-user", help="Create a new administrative user")
    sub.add_argument("--username", required=True, help="Username")
    sub.add_argument("--password", required=True, help="Password (min 8 chars)")
    sub.add_argument("--role", default="VIEWER", choices=list(ROLES.keys()), help="User role")
    sub.add_argument("--name", default="", help="Full Name")
    sub.set_defaults(func=cmd_create_user)

    # reset-password
    sub = subparsers.add_parser("reset-password", help="Reset an administrator password")
    sub.add_argument("--username", required=True, help="Username")
    sub.add_argument("--password", required=True, help="New Password (min 8 chars)")
    sub.set_defaults(func=cmd_reset_password)

    # init
    sub = subparsers.add_parser("init", help="Initialize default administrator account if none exists")
    sub.set_defaults(func=cmd_init)

    args = parser.parse_args()
    init_auth_tables()
    args.func(args)


if __name__ == "__main__":
    main()
