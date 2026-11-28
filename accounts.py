"""User accounts: scrypt password hashing, lockout, roles. No default credentials."""

import re
from datetime import datetime, timedelta, timezone

from werkzeug.security import check_password_hash, generate_password_hash

import database
from password_checker import COMMON_PASSWORDS, analyze_password

MIN_PASSWORD_LENGTH = 12
MAX_FAILED_ATTEMPTS = 5
LOCKOUT_MINUTES = 15
USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,32}$")
ROLES = ("admin", "viewer")
# Used so that unknown usernames cost the same time as wrong passwords.
_DUMMY_HASH = generate_password_hash("not-a-real-password-for-timing", method="scrypt")


class AccountError(ValueError):
    """Raised for invalid account input; messages are safe to show."""


def _now():
    return datetime.now(timezone.utc)


def validate_password(password, username=""):
    if not isinstance(password, str) or len(password) < MIN_PASSWORD_LENGTH:
        raise AccountError(f"Use at least {MIN_PASSWORD_LENGTH} characters.")
    if len(password) > 256:
        raise AccountError("The password is too long.")
    if password.casefold() in COMMON_PASSWORDS:
        raise AccountError("That password is too common.")
    if username and username.casefold() in password.casefold():
        raise AccountError("The password must not contain the username.")
    strength = analyze_password(password, check_breach=False, external_disabled=True)
    if strength["strength"] < 40:
        raise AccountError("Choose a stronger password (a longer passphrase works well).")


def create_user(username, password, role="viewer", must_change=False, path=None):
    username = (username or "").strip()
    if not USERNAME_RE.fullmatch(username):
        raise AccountError("Usernames use 3-32 letters, digits, dot, dash or underscore.")
    if role not in ROLES:
        raise AccountError("Unknown role.")
    validate_password(password, username)
    try:
        with database.connection(path) as conn:
            cursor = conn.execute(
                "INSERT INTO users (username, password_hash, role, must_change_password, created_at) "
                "VALUES (?, ?, ?, ?, ?)",
                (username, generate_password_hash(password, method="scrypt"), role,
                 1 if must_change else 0, _now().isoformat()),
            )
            return cursor.lastrowid
    except database.sqlite3.IntegrityError as exc:
        raise AccountError("That username already exists.") from exc


def _row_to_user(row):
    return dict(row) if row else None


def get_user(user_id, path=None):
    with database.connection(path) as conn:
        return _row_to_user(conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone())


def get_user_by_name(username, path=None):
    with database.connection(path) as conn:
        return _row_to_user(
            conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
        )


def list_users(path=None):
    with database.connection(path) as conn:
        rows = conn.execute(
            "SELECT id, username, role, active, must_change_password, failed_attempts, "
            "locked_until, created_at, last_login_at FROM users ORDER BY username"
        ).fetchall()
    return [dict(row) for row in rows]


def user_count(path=None):
    with database.connection(path) as conn:
        return conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]


def authenticate(username, password, path=None):
    """Return (user, code). code is 'ok', 'invalid', 'locked' or 'disabled'.

    'invalid' covers unknown user and wrong password alike (no enumeration).
    """
    user = get_user_by_name((username or "").strip(), path=path)
    if user is None:
        check_password_hash(_DUMMY_HASH, password or "")
        return None, "invalid"
    now = _now()
    locked_until = user["locked_until"]
    if locked_until:
        try:
            if datetime.fromisoformat(locked_until) > now:
                check_password_hash(_DUMMY_HASH, password or "")
                return None, "locked"
        except ValueError:
            pass
    ok = check_password_hash(user["password_hash"], password or "")
    with database.connection(path) as conn:
        if not ok:
            attempts = user["failed_attempts"] + 1
            lock = None
            if attempts >= MAX_FAILED_ATTEMPTS:
                lock = (now + timedelta(minutes=LOCKOUT_MINUTES)).isoformat()
                attempts = 0
            conn.execute(
                "UPDATE users SET failed_attempts = ?, locked_until = ? WHERE id = ?",
                (attempts, lock, user["id"]),
            )
            return None, "locked" if lock else "invalid"
        if not user["active"]:
            return None, "disabled"
        conn.execute(
            "UPDATE users SET failed_attempts = 0, locked_until = NULL, last_login_at = ? WHERE id = ?",
            (now.isoformat(), user["id"]),
        )
    return get_user(user["id"], path=path), "ok"


def set_password(user_id, new_password, must_change=False, path=None):
    user = get_user(user_id, path=path)
    if user is None:
        raise AccountError("User not found.")
    validate_password(new_password, user["username"])
    with database.connection(path) as conn:
        conn.execute(
            "UPDATE users SET password_hash = ?, must_change_password = ?, failed_attempts = 0, "
            "locked_until = NULL WHERE id = ?",
            (generate_password_hash(new_password, method="scrypt"), 1 if must_change else 0, user_id),
        )


def active_admin_count(path=None):
    with database.connection(path) as conn:
        return conn.execute(
            "SELECT COUNT(*) FROM users WHERE role = 'admin' AND active = 1"
        ).fetchone()[0]


def set_active(user_id, active, path=None):
    user = get_user(user_id, path=path)
    if user is None:
        raise AccountError("User not found.")
    if not active and user["role"] == "admin" and user["active"] and active_admin_count(path) <= 1:
        raise AccountError("You cannot disable the last active administrator.")
    with database.connection(path) as conn:
        conn.execute("UPDATE users SET active = ? WHERE id = ?", (1 if active else 0, user_id))


def set_role(user_id, role, path=None):
    user = get_user(user_id, path=path)
    if user is None or role not in ROLES:
        raise AccountError("User or role not found.")
    if user["role"] == "admin" and role != "admin" and user["active"] and active_admin_count(path) <= 1:
        raise AccountError("You cannot demote the last active administrator.")
    with database.connection(path) as conn:
        conn.execute("UPDATE users SET role = ? WHERE id = ?", (role, user_id))
