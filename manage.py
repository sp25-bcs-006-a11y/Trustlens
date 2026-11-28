"""Command-line helpers for ExtensionGuard.

    python manage.py create-admin [username]   create the first administrator
    python manage.py create-user  <username> [--role viewer|admin]
    python manage.py reset-password <username>
    python manage.py verify-audit              check the audit-log hash chain
    python manage.py scan-domains              scan every watched domain (use from cron)

There is no default account: nobody can sign in until you create one here.
Passwords are read with getpass and are never printed or logged.
"""

import argparse
import getpass
import os
import sys

import accounts
import audit
import database
import domain_monitor


def _db_path():
    return os.environ.get("EXTENSIONGUARD_DB", database.DEFAULT_DB_PATH)


def _ask_password(username):
    while True:
        first = getpass.getpass("Password (12+ characters): ")
        if first != getpass.getpass("Repeat password: "):
            print("The passwords did not match. Try again.")
            continue
        try:
            accounts.validate_password(first, username)
        except accounts.AccountError as exc:
            print(f"Rejected: {exc}")
            continue
        return first


def main(argv=None):
    parser = argparse.ArgumentParser(description="ExtensionGuard administration")
    sub = parser.add_subparsers(dest="command", required=True)
    admin = sub.add_parser("create-admin")
    admin.add_argument("username", nargs="?", default="admin")
    user = sub.add_parser("create-user")
    user.add_argument("username")
    user.add_argument("--role", choices=accounts.ROLES, default="viewer")
    reset = sub.add_parser("reset-password")
    reset.add_argument("username")
    sub.add_parser("verify-audit")
    sub.add_parser("scan-domains")
    args = parser.parse_args(argv)

    path = _db_path()
    database.init_db(path)

    if args.command in {"create-admin", "create-user"}:
        role = "admin" if args.command == "create-admin" else args.role
        try:
            accounts.create_user(args.username, _ask_password(args.username), role, path=path)
        except accounts.AccountError as exc:
            print(f"Could not create the user: {exc}")
            return 1
        audit.record("cli", "user_create", args.username, {"role": role}, path=path)
        print(f"Created {role} '{args.username}'. Sign in at /login.")
        return 0
    if args.command == "reset-password":
        user_row = accounts.get_user_by_name(args.username, path=path)
        if user_row is None:
            print("No such user.")
            return 1
        try:
            accounts.set_password(user_row["id"], _ask_password(args.username), must_change=True, path=path)
        except accounts.AccountError as exc:
            print(f"Could not reset the password: {exc}")
            return 1
        audit.record("cli", "user_reset", args.username, path=path)
        print("Password reset. The user must change it at the next sign-in.")
        return 0
    if args.command == "scan-domains":
        for item in domain_monitor.scan_all(ct_lookup=domain_monitor.crtsh_recent
                                            if not os.environ.get("EXTENSIONGUARD_DISABLE_EXTERNAL") else None, path=path):
            print(f'{item["domain"]}: {item["checked"]} checked, {item["resolving"]} exist, {item["new_hits"]} new')
        return 0
    if args.command == "verify-audit":
        result = audit.verify_chain(path=path)
        if result["ok"]:
            print(f"Audit chain OK ({result['checked']} entries).")
            return 0
        print(f"Audit chain BROKEN at entry {result['broken_at']}: {result['reason']}")
        return 2
    return 1


if __name__ == "__main__":
    sys.exit(main())
