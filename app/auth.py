"""Password validation, Argon2id verification, session digests and route guards."""
import hashlib
import hmac
import re
import secrets
from functools import wraps

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from flask import abort, g, redirect, session, url_for

HASHER = PasswordHasher()
# Same hashing cost for missing/inactive/locked accounts; process-local, never a real account.
DUMMY_HASH = HASHER.hash(secrets.token_hex(32))
USERNAME = re.compile(r"[A-Za-z0-9_]{3,30}", re.ASCII)
EMAIL = re.compile(r"[^\s@]+@[^\s@]+")
LOGIN_FAILURE = "Invalid username or password, or account temporarily unavailable."


def registration_fields(form):
    username = form.get("username", "").strip()
    password = form.get("password", "")
    confirm = form.get("confirmation", "")
    email = form.get("email", "").strip() or None
    name = form.get("full_name", "").strip() or None
    if not USERNAME.fullmatch(username):
        raise ValueError("Username must contain 3–30 ASCII letters, digits or underscores.")
    if not 10 <= len(password) <= 256 or password != confirm:
        raise ValueError("Use 10–256 characters and matching password confirmation.")
    if email and (len(email) > 254 or not EMAIL.fullmatch(email)):
        raise ValueError("Enter a valid email address or leave it blank.")
    if name and len(name) > 120:
        raise ValueError("Full name must be at most 120 characters.")
    if any("\x00" in v for v in (username,email or "",name or "",password)):
        raise ValueError("Invalid input.")
    return username, email, name, HASHER.hash(password)


def verify_password(encoded, password):
    try:
        return HASHER.verify(encoded, password)
    except (VerificationError, InvalidHashError):
        return False


def digest(token):
    return hashlib.sha256(token.encode("ascii")).hexdigest()


def csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(32)
    return session["csrf"]


def valid_csrf(value):
    token = session.get("csrf")
    return isinstance(token, str) and isinstance(value, str) and value.isascii() and hmac.compare_digest(token, value)


def require_roles(*roles):
    def decorate(fn):
        @wraps(fn)
        def wrapped(*args, **kwargs):
            if not g.actor:
                return redirect(url_for("auth.login"))
            if g.actor["role"] not in roles:
                abort(403)
            return fn(*args, **kwargs)
        return wrapped
    return decorate
