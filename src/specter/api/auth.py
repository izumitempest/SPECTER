"""Authentication — JWT cookie, argon2id, CSRF, rate limiting (§12, P-12).

- Password hashing uses argon2id with pinned parameters
  (``memory_cost=65536 KiB, time_cost=3, parallelism=1``; see ``security.py``).
- The JWT secret is a random 256-bit value generated at ``specter init`` and
  stored in a 0600 keyfile (or supplied via environment); production fails
  fast if neither is present.
- Tokens are served in an httponly cookie with ``SameSite=Lax``. Secure is
  set in production (HTTPS); on 127.0.0.1 dev, localhost is a secure context.
  CSRF double-submit on every form (``specter_csrf_token`` cookie + hidden
  ``csrf_token`` input).
- Rate limiting on the login route is a named, thread-safe token bucket.

Tasks: M4-2.
"""

from __future__ import annotations

import hmac
import secrets
import sqlite3
import threading
import time
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, cast

import jwt

from specter.config import Settings, resolve_jwt_secret
from specter.security import verify_password

#: JWT algorithm.
ALGORITHM = "HS256"

#: Cookie name for the access token.
ACCESS_TOKEN_COOKIE = "specter_access_token"

#: CSRF token cookie name.
CSRF_COOKIE = "specter_csrf_token"

#: Header name for the CSRF token (double-submit pattern).
CSRF_HEADER = "X-CSRF-TOKEN"

#: Form field name for the CSRF token.
CSRF_FORM_FIELD = "csrf_token"

#: Marker written into users.password_hash by the old ``specter init`` (before
#: passwords were hashed). Login refuses these rows and points at
#: ``specter set-password``.
PLACEHOLDER_HASH = "cli-local"


def _now() -> float:
    return time.time()


def _create_access_token(
    *,
    subject: str,
    secret: str,
    expires_delta: timedelta,
) -> str:
    now = datetime.now(UTC)
    expire = now + expires_delta
    payload = {
        "sub": subject,
        "iat": int(now.timestamp()),
        "exp": int(expire.timestamp()),
    }
    return jwt.encode(payload, secret, algorithm=ALGORITHM)


def _decode_access_token(token: str, secret: str) -> dict[str, Any]:
    """Validate expiry and signature. Raises jwt.PyJWTError on failure."""
    return jwt.decode(token, secret, algorithms=[ALGORITHM])


def validate_session(token: str | None, settings: Settings) -> dict[str, Any] | None:
    """Return the token claims when ``token`` is a valid, unexpired session."""
    if not token:
        return None
    try:
        claims = _decode_access_token(token, resolve_jwt_secret(settings))
    except Exception:
        return None
    if not isinstance(claims, dict) or "sub" not in claims:
        return None
    return claims


def _generate_csrf_token() -> str:
    return secrets.token_urlsafe(32)


@dataclass(frozen=True)
class AuthResult:
    """Result of a successful authentication."""

    access_token: str
    csrf_token: str
    username: str


def _fetch_user(conn: sqlite3.Connection, username: str) -> sqlite3.Row | None:
    return cast(sqlite3.Row | None, conn.execute(
        "SELECT id, username, password_hash, role FROM users WHERE username = ?",
        (username,),
    ).fetchone())


def authenticate(
    conn: sqlite3.Connection,
    settings: Settings,
    username: str,
    password: str,
) -> AuthResult | None:
    """Verify credentials against the users table (argon2id only).

    Returns None on bad credentials or an unrepairable placeholder hash.
    """
    user = _fetch_user(conn, username)
    if user is None:
        # Run a dummy verification so timing does not reveal which usernames exist.
        verify_password("$argon2id$v=19$m=65536,t=3,p=1$AAAA$AAAA", password)
        return None
    stored = str(user["password_hash"])
    if stored == PLACEHOLDER_HASH:
        # Legacy row from before passwords were hashed. Never authenticate.
        return None
    if not verify_password(stored, password):
        return None

    ttl = timedelta(hours=settings.token_ttl_hours)
    access_token = _create_access_token(
        subject=username,
        secret=resolve_jwt_secret(settings),
        expires_delta=ttl,
    )
    return AuthResult(
        access_token=access_token,
        csrf_token=_generate_csrf_token(),
        username=username,
    )


def session_user(
    conn: sqlite3.Connection, settings: Settings, token: str | None
) -> sqlite3.Row | None:
    """Resolve a session token to a users row (fresh role each call)."""
    claims = validate_session(token, settings)
    if claims is None:
        return None
    return _fetch_user(conn, str(claims["sub"]))


def password_needs_rotation(conn: sqlite3.Connection, username: str) -> bool:
    """True when ``username`` still carries the legacy placeholder hash."""
    row = _fetch_user(conn, username)
    return row is not None and str(row["password_hash"]) == PLACEHOLDER_HASH


def set_auth_cookies(
    response: Any,
    *,
    access_token: str,
    csrf_token: str,
    secure: bool,
) -> None:
    """Set the access token and CSRF cookies (httponly token, readable CSRF)."""
    response.set_cookie(
        ACCESS_TOKEN_COOKIE,
        access_token,
        httponly=True,
        samesite="lax",
        secure=secure,
        path="/",
    )
    response.set_cookie(
        CSRF_COOKIE,
        csrf_token,
        httponly=False,  # Must be readable for the double-submit form field
        samesite="lax",
        secure=secure,
        path="/",
    )


def clear_auth_cookies(response: Any) -> None:
    """Clear the auth cookies."""
    response.delete_cookie(ACCESS_TOKEN_COOKIE, path="/")
    response.delete_cookie(CSRF_COOKIE, path="/")


def extract_csrf_token(request: Any) -> str | None:
    """Extract the CSRF token from the header, falling back to the form body."""
    header_token = request.headers.get(CSRF_HEADER)
    if header_token:
        return str(header_token)
    # Starlette caches request._form, so this does not consume the body twice.
    try:
        form = request._form  # starlette cached form data, if parsed
    except AttributeError:
        return None
    token = form.get(CSRF_FORM_FIELD) if form is not None else None
    return str(token) if token else None


def validate_csrf(request: Any, csrf_cookie: str | None) -> bool:
    """Validate the request's CSRF token against the cookie (double-submit)."""
    if not csrf_cookie:
        return False
    token = extract_csrf_token(request)
    if not token:
        return False
    return hmac.compare_digest(token, csrf_cookie)


class RateLimiter:
    """In-process thread-safe token bucket rate limiter (§12).

    Suitable for the single-process deployment (E-07). ``check`` takes an
    unbounded number of identifiers so a caller can key on username+IP.
    """

    def __init__(self, max_requests: int = 10, window_seconds: int = 60) -> None:
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._tokens: dict[str, tuple[float, float]] = {}
        self._lock = threading.Lock()

    def _refill(self, tokens: float, updated: float, now: float) -> float:
        rate = self.max_requests / self.window_seconds
        return min(self.max_requests, tokens + (now - updated) * rate)

    def check(self, identifier: str) -> bool:
        """Return True if the request is allowed, False if rate-limited."""
        now = _now()
        with self._lock:
            tokens, updated = self._tokens.get(identifier, (self.max_requests, now))
            tokens = self._refill(tokens, updated, now)
            if tokens < 1.0:
                self._tokens[identifier] = (tokens, now)
                return False
            self._tokens[identifier] = (tokens - 1.0, now)
            return True

    def reset(self, identifier: str) -> None:
        """Reset the rate limit for an identifier (e.g. after successful auth)."""
        with self._lock:
            self._tokens.pop(identifier, None)


#: Global rate limiter instance for auth routes (10 requests / 60 seconds).
rate_limiter = RateLimiter()

__all__ = [
    "ACCESS_TOKEN_COOKIE",
    "CSRF_COOKIE",
    "CSRF_FORM_FIELD",
    "CSRF_HEADER",
    "AuthResult",
    "PLACEHOLDER_HASH",
    "RateLimiter",
    "authenticate",
    "clear_auth_cookies",
    "password_needs_rotation",
    "rate_limiter",
    "session_user",
    "set_auth_cookies",
    "validate_csrf",
    "validate_session",
]

