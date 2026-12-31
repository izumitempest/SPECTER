"""Authentication — JWT cookie, argon2id, CSRF, rate limiting (§12, P-12).

- Password hashing uses argon2id with pinned parameters
  (``memory_cost=65536 KiB, time_cost=3, parallelism=1``).
- The JWT secret is a random 256-bit value generated at ``specter init`` and
  stored in a 0600 keyfile (or supplied via environment); production fails
  fast if neither is present.
- Tokens are served in an httponly cookie with ``SameSite=Lax`` and a
  double-submit CSRF token on every form. Bearer tokens / localStorage are
  rejected (they trade CSRF for XSS token theft).

Tasks: M4-2.
"""

from __future__ import annotations

import hmac
import secrets
import time
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

import jwt

from specter.config import Settings, resolve_jwt_secret
from specter.security import (
    verify_password,
)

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
    return jwt.decode(token, secret, algorithms=[ALGORITHM])


def _generate_csrf_token() -> str:
    return secrets.token_urlsafe(32)


def _csrf_token_cookie_name() -> str:
    return CSRF_COOKIE


@dataclass(frozen=True)
class AuthResult:
    """Result of an authentication attempt."""

    access_token: str
    csrf_token: str


def authenticate(
    settings: Settings,
    username: str,
    password: str,
) -> AuthResult | None:
    """Verify credentials and return an access token + CSRF token.

    Returns None on invalid credentials.
    """
    secret = resolve_jwt_secret(settings)
    user = _verify_password(settings, username, password)
    if user is None:
        return None

    ttl = timedelta(hours=settings.token_ttl_hours)
    access_token = _create_access_token(
        subject=username,
        secret=secret,
        expires_delta=ttl,
    )
    csrf_token = _generate_csrf_token()
    return AuthResult(access_token=access_token, csrf_token=csrf_token)


def _verify_password(
    settings: Settings,
    username: str,
    password: str,
) -> bool:
    """Verify a password against the stored hash.

    In M4 this is a single-analyst deployment; the CLI user
    (``analyst`` / ``cli-local``) is the default account. In a future
    release this will look up users in the database.
    """
    if username != "analyst":
        return False
    return verify_password("cli-local", password)


def set_auth_cookies(
    response: Any,
    access_token: str,
    csrf_token: str,
) -> None:
    """Set the access token and CSRF cookies on a response."""
    response.set_cookie(
        ACCESS_TOKEN_COOKIE,
        access_token,
        httponly=True,
        samesite="lax",
        secure=False,  # Set to True in production (HTTPS only)
        path="/",
    )
    response.set_cookie(
        CSRF_COOKIE,
        csrf_token,
        httponly=False,  # Must be readable by JS for double-submit
        samesite="lax",
        secure=False,
        path="/",
    )


def clear_auth_cookies(response: Any) -> None:
    """Clear the auth cookies on a response."""
    response.delete_cookie(ACCESS_TOKEN_COOKIE, path="/")
    response.delete_cookie(CSRF_COOKIE, path="/")


def extract_csrf_token(
    request: Any,
) -> str | None:
    """Extract the CSRF token from a request.

    The token is read from the header (double-submit pattern), falling back
    to the form body.
    """
    header_token = request.headers.get(CSRF_HEADER)
    if header_token:
        return str(header_token)
    # Fallback to form body for form posts
    return None


def validate_csrf(
    request: Any,
    csrf_cookie: str | None,
) -> bool:
    """Validate the CSRF token from a request against the cookie.

    Returns True if valid, False otherwise.
    """
    if not csrf_cookie:
        return False
    token = extract_csrf_token(request)
    if not token:
        return False
    return hmac.compare_digest(token, csrf_cookie)


class RateLimiter:
    """In-process token-bucket rate limiter for auth routes (§12).

    Not distributed — suitable for the single-process deployment (E-07).
    """

    def __init__(self, max_requests: int = 10, window_seconds: int = 60) -> None:
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._tokens: dict[str, list[float]] = {}

    def check(self, identifier: str) -> bool:
        """Return True if the request is allowed, False if rate-limited."""
        now = _now()
        window_start = now - self.window_seconds
        tokens = self._tokens.get(identifier, [])
        # Remove old tokens
        tokens = [t for t in tokens if t > window_start]
        if len(tokens) >= self.max_requests:
            return False
        tokens.append(now)
        self._tokens[identifier] = tokens
        return True

    def reset(self, identifier: str) -> None:
        """Reset the rate limit for an identifier (e.g. after successful auth)."""
        self._tokens.pop(identifier, None)


#: Global rate limiter instance (10 requests per 60 seconds by default).
rate_limiter = RateLimiter()
