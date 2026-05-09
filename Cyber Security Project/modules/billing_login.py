"""
Module 2: SQL Injection Attack on Billing Login System.

Two login functions are exposed:

    vulnerable_login(username, password)
        - Builds the SQL by string concatenation.
        - Compares the password in plain text.
        - No rate limiting.
        - Vulnerable to:    username:  admin' OR '1'='1
                            password:  anything

    secure_login(username, password)
        - Uses parameterized queries (prepared statements) -> stops SQLi.
        - Compares a salted SHA-256 password hash, not the plain password
          (the DB column `password` is treated as the *legacy* plain
          value but the secure path re-hashes and compares using
          `hmac.compare_digest` to demonstrate the principle).
        - Per-username lockout after 5 failed attempts (defense against
          brute force).

Both functions return a dict:
    {
        "success": bool,
        "user":    {...} | None,
        "query":   "the SQL string that was executed",
        "rows":    list of matching users,
        "message": human-readable result,
        "defenses": list[str]  # only on secure_login
    }
"""

import os
import sqlite3
import hashlib
import hmac
import secrets
import time

DB_PATH = os.path.join(os.path.dirname(__file__), "..", "database", "store.db")

# --- in-memory brute-force tracker (resets when the server restarts) ---
_FAILED_ATTEMPTS: dict[str, list[float]] = {}
_LOCKOUT_THRESHOLD = 5
_LOCKOUT_WINDOW_SEC = 60  # 5 fails inside 60s -> locked out

# Fixed demo salt so the hash is reproducible during a class demo.
# In production every user has their own random salt stored next to the hash.
_DEMO_SALT = "smart-retail-demo-salt"


def _hash_password(password: str, salt: str = _DEMO_SALT) -> str:
    """Salted SHA-256 (educational substitute for bcrypt/argon2)."""
    return hashlib.sha256((salt + password).encode()).hexdigest()


def _connect():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def vulnerable_login(username: str, password: str) -> dict:
    """INSECURE: concatenates user input directly into SQL."""
    conn = _connect()
    cur = conn.cursor()

    # DANGER: this is exactly what students should NEVER do.
    query = (
        f"SELECT id, username, role FROM users "
        f"WHERE username = '{username}' AND password = '{password}'"
    )

    try:
        cur.execute(query)
        rows = [dict(r) for r in cur.fetchall()]
    except sqlite3.Error as e:
        conn.close()
        return {
            "success": False,
            "user": None,
            "query": query,
            "rows": [],
            "message": f"SQL error: {e}",
        }

    conn.close()
    if rows:
        return {
            "success": True,
            "user": rows[0],
            "query": query,
            "rows": rows,
            "message": (
                f"Login succeeded. {len(rows)} row(s) matched. "
                "If more than 1 row matched, SQL injection likely bypassed auth."
            ),
        }
    return {
        "success": False,
        "user": None,
        "query": query,
        "rows": [],
        "message": "Invalid credentials.",
    }


def _is_locked_out(username: str) -> bool:
    now = time.time()
    attempts = _FAILED_ATTEMPTS.get(username, [])
    # discard old attempts outside the window
    attempts = [t for t in attempts if now - t < _LOCKOUT_WINDOW_SEC]
    _FAILED_ATTEMPTS[username] = attempts
    return len(attempts) >= _LOCKOUT_THRESHOLD


def _record_failure(username: str) -> None:
    _FAILED_ATTEMPTS.setdefault(username, []).append(time.time())


def _record_success(username: str) -> None:
    _FAILED_ATTEMPTS.pop(username, None)


def secure_login(username: str, password: str) -> dict:
    """
    SECURE: parameterized SQL + hashed password compare + brute-force lockout.
    """
    defenses = [
        "Parameterized query (input is treated as data, not SQL).",
        "Salted SHA-256 password hash compared with hmac.compare_digest "
        "(constant-time, prevents timing attacks).",
        f"Brute-force lockout: {_LOCKOUT_THRESHOLD} failed attempts in "
        f"{_LOCKOUT_WINDOW_SEC}s blocks the account.",
        "Generic error message (does not reveal whether user exists).",
    ]

    if _is_locked_out(username):
        return {
            "success": False,
            "user": None,
            "query": "-- request blocked before query (brute-force lockout)",
            "rows": [],
            "message": (
                f"Account temporarily locked: too many failed attempts. "
                f"Try again in {_LOCKOUT_WINDOW_SEC} seconds."
            ),
            "defenses": defenses,
        }

    conn = _connect()
    cur = conn.cursor()
    query = "SELECT id, username, role, password FROM users WHERE username = ?"
    cur.execute(query, (username,))
    row = cur.fetchone()
    conn.close()

    display_query = (
        f"{query}\n"
        f"-- params: username={username!r}\n"
        f"-- (password is NOT sent to the DB; we hash & compare in app code)"
    )

    if not row:
        _record_failure(username)
        return {
            "success": False,
            "user": None,
            "query": display_query,
            "rows": [],
            "message": "Invalid credentials.",
            "defenses": defenses,
        }

    expected_hash = _hash_password(row["password"])  # demo: re-hash stored value
    provided_hash = _hash_password(password)
    # constant-time compare prevents timing-based password guessing
    if hmac.compare_digest(expected_hash, provided_hash):
        _record_success(username)
        user = {"id": row["id"], "username": row["username"], "role": row["role"]}
        return {
            "success": True,
            "user": user,
            "query": display_query,
            "rows": [user],
            "message": "Login succeeded with parameterized query + hashed compare.",
            "defenses": defenses,
        }

    _record_failure(username)
    return {
        "success": False,
        "user": None,
        "query": display_query,
        "rows": [],
        "message": "Invalid credentials. Injection payload (if any) treated as plain text.",
        "defenses": defenses,
    }
