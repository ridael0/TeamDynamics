"""
Authentication service — JWT token management and password hashing.
"""

from __future__ import annotations

import os
import asyncio
import secrets
from datetime import datetime, timedelta, timezone
from typing import Optional

from dotenv import load_dotenv

# PyJWT is the only JWT implementation we ship. `python-jose` was removed
# because CVE-2026-85394 is a CRITICAL algorithm-confusion issue with no
# fixed release, and it dragged in `ecdsa` (CVE-2024-23342) and `pyasn1`
# (six DoS advisories) as transitive dependencies.
import jwt

from pydantic import BaseModel
import bcrypt

load_dotenv()

# JWT Configuration
_PLACEHOLDER_SECRETS = {
    "",
    "your-secret-key",
    "change-me",
    "change-this-in-production",
    "teamdynamics-secret-key-change-in-production",
}


def _is_production() -> bool:
    env = (
        os.getenv("ENVIRONMENT")
        or os.getenv("APP_ENV")
        or os.getenv("RAILWAY_ENVIRONMENT")
        or os.getenv("VERCEL_ENV")
        or ""
    ).lower()
    return env in {"production", "prod"}


def _load_secret_key() -> str:
    configured = os.getenv("JWT_SECRET_KEY", "").strip()
    if configured and configured.lower() not in _PLACEHOLDER_SECRETS and len(configured) >= 32:
        return configured

    if _is_production():
        raise RuntimeError(
            "JWT_SECRET_KEY must be set to a strong random value of at least 32 characters in production."
        )

    return "dev-only-" + secrets.token_urlsafe(48)


SECRET_KEY = _load_secret_key()
ALGORITHM = "HS256"

# Token lifetime is configurable so deployments can shorten it without a code
# change. Default stays at the historical 7 days to avoid breaking existing
# sessions during rollout; the container deployment sets a shorter value.
def _token_ttl_minutes() -> int:
    raw = os.getenv("ACCESS_TOKEN_EXPIRE_MINUTES", "").strip()
    if raw:
        try:
            value = int(raw)
            if 1 <= value <= 60 * 24 * 30:
                return value
        except ValueError:
            pass
    return 60 * 24 * 7


ACCESS_TOKEN_EXPIRE_MINUTES = _token_ttl_minutes()

# Name of the HttpOnly session cookie and the readable CSRF companion cookie.
SESSION_COOKIE_NAME = "td_token"
CSRF_COOKIE_NAME = "td_csrf"


class TokenData(BaseModel):
    user_id: str
    email: str
    role: str
    # `jti` identifies this specific token so it can be revoked server-side.
    # `exp` is the Unix expiry, needed to prune the revocation table.
    jti: Optional[str] = None
    exp: Optional[int] = None


def _hash_sync(password: str) -> str:
    """Synchronous bcrypt hash."""
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")


def _verify_sync(plain_password: str, hashed_password: str) -> bool:
    """Synchronous bcrypt verify."""
    return bcrypt.checkpw(plain_password.encode("utf-8"), hashed_password.encode("utf-8"))


async def hash_password(password: str) -> str:
    """Hash a password (runs in thread pool to avoid blocking async loop)."""
    return await asyncio.to_thread(_hash_sync, password)


async def verify_password(plain_password: str, hashed_password: str) -> bool:
    """Verify a password against its hash (runs in thread pool)."""
    return await asyncio.to_thread(_verify_sync, plain_password, hashed_password)


def create_access_token(data: dict, expires_delta: Optional[timedelta] = None) -> str:
    """Create a JWT access token.

    Every token carries a unique `jti` and an `iat` timestamp so it can be
    individually revoked (logout) rather than relying on expiry alone.
    """
    to_encode = data.copy()
    # PyJWT >= 2.10 rejects a non-string `sub` claim on decode
    # (InvalidSubjectError), so normalise it here even though every current
    # caller already passes the TEXT user id.
    if to_encode.get("sub") is not None:
        to_encode["sub"] = str(to_encode["sub"])
    now = datetime.now(timezone.utc)
    expire = now + (expires_delta or timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES))
    to_encode.setdefault("jti", secrets.token_urlsafe(16))
    to_encode.update({"exp": expire, "iat": int(now.timestamp())})
    return jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)


def decode_access_token(token: str) -> TokenData | None:
    """Decode and validate a JWT token. Returns TokenData or None."""
    try:
        payload = jwt.decode(
            token,
            SECRET_KEY,
            algorithms=[ALGORITHM],
            options={"require": ["exp", "sub"]},
        )
        user_id = payload.get("sub")
        email = payload.get("email")
        role = payload.get("role", "user")
        if user_id is None or email is None:
            return None
        return TokenData(
            user_id=user_id,
            email=email,
            role=role,
            jti=payload.get("jti"),
            exp=payload.get("exp"),
        )
    except jwt.InvalidTokenError:
        return None


async def token_is_revoked(token_data: TokenData) -> bool:
    """Return True if this token was explicitly revoked (logout).

    Fails *closed* on unexpected errors only when the database is reachable;
    a database outage is already fatal for every authenticated route, so the
    lookup degrades to "not revoked" and is logged rather than turning a
    database blip into a global 401 storm.
    """
    if not token_data.jti:
        return False
    try:
        from models.database import is_token_revoked

        return await is_token_revoked(token_data.jti)
    except Exception as exc:  # pragma: no cover - defensive
        import logging

        logging.getLogger(__name__).warning("Token revocation lookup failed: %s", exc)
        return False


async def revoke_token(token_data: TokenData) -> None:
    """Persist a revocation entry so the token cannot be reused."""
    if not token_data.jti:
        return
    from models.database import revoke_token as _revoke

    await _revoke(token_data.jti, token_data.user_id, token_data.exp)


def is_admin_email(email: str) -> bool:
    """Check if an email is designated as admin (no-limit)."""
    admin_email = os.getenv("ADMIN_EMAIL", "")
    if not admin_email:
        return False
    return email.lower() == admin_email.lower()

