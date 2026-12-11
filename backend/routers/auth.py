"""
Authentication routes — register, login, Google OAuth, and user profile.
"""

import os
import uuid
import secrets
import logging
from fastapi import APIRouter, Body, HTTPException, Depends, Request, Response
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel, EmailStr, Field
from typing import Annotated, Optional

import httpx

from services.auth_service import (
    hash_password, verify_password, create_access_token,
    decode_access_token, is_admin_email, TokenData,
    token_is_revoked, revoke_token,
    SESSION_COOKIE_NAME, CSRF_COOKIE_NAME, ACCESS_TOKEN_EXPIRE_MINUTES,
)
from models.database import (
    create_user, get_user_by_email, get_user_by_id,
    get_user_simulations,
)

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/api/auth", tags=["auth"])

# Security scheme
security = HTTPBearer(auto_error=False)

# Google OAuth config
GOOGLE_CLIENT_ID = os.getenv("GOOGLE_CLIENT_ID", "")
GOOGLE_CLIENT_SECRET = os.getenv("GOOGLE_CLIENT_SECRET", "")


# ── Request/Response Models ───────────────────────────────────────────

class RegisterRequest(BaseModel):
    email: EmailStr
    password: str = Field(min_length=6, max_length=128)
    name: str = Field(min_length=1, max_length=100)


class LoginRequest(BaseModel):
    email: EmailStr
    password: str


class GoogleAuthRequest(BaseModel):
    credential: str  # Google access token or ID token from frontend
    user_info: Optional[dict] = None  # Optional pre-fetched user info (will be verified server-side)


class AuthResponse(BaseModel):
    token: str
    user: dict


class UserResponse(BaseModel):
    id: str
    email: str
    name: str
    avatar_url: Optional[str] = None
    role: str
    credits: int
    auth_provider: str


# ── Session cookies ───────────────────────────────────────────────────

def _cookie_secure() -> bool:
    """Cookies must be Secure over HTTPS; allow plain HTTP for local lab use."""
    raw = os.getenv("COOKIE_SECURE", "").strip().lower()
    if raw in {"1", "true", "yes"}:
        return True
    if raw in {"0", "false", "no"}:
        return False
    env = (os.getenv("ENVIRONMENT") or os.getenv("APP_ENV") or "").lower()
    return env in {"production", "prod"}


def issue_session(response: Response, token: str) -> str:
    """Store the JWT in an HttpOnly cookie and return a CSRF token.

    The JWT is never readable by JavaScript, so an XSS payload can no longer
    exfiltrate a bearer token. The CSRF companion cookie is readable on
    purpose: the client echoes it in ``X-CSRF-Token`` for state-changing
    requests, which a cross-site attacker cannot read.
    """
    secure = _cookie_secure()
    csrf = secrets.token_urlsafe(24)
    max_age = ACCESS_TOKEN_EXPIRE_MINUTES * 60

    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=token,
        max_age=max_age,
        httponly=True,
        secure=secure,
        samesite="lax",
        path="/",
    )
    response.set_cookie(
        key=CSRF_COOKIE_NAME,
        value=csrf,
        max_age=max_age,
        httponly=False,
        secure=secure,
        samesite="lax",
        path="/",
    )
    return csrf


def clear_session(response: Response) -> None:
    for name in (SESSION_COOKIE_NAME, CSRF_COOKIE_NAME):
        response.delete_cookie(key=name, path="/")


# ── Auth Dependency ───────────────────────────────────────────────────

def _extract_token(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None,
) -> tuple[str | None, bool]:
    """Return (token, came_from_cookie).

    The Authorization header takes precedence so API clients and existing
    integrations keep working; the cookie is the browser default.
    """
    if credentials and credentials.credentials:
        return credentials.credentials, False
    cookie_token = request.cookies.get(SESSION_COOKIE_NAME)
    if cookie_token:
        return cookie_token, True
    return None, False


async def _resolve(token: str | None) -> TokenData | None:
    if not token:
        return None
    token_data = decode_access_token(token)
    if not token_data:
        return None
    if await token_is_revoked(token_data):
        return None
    return token_data


async def get_current_user(
    request: Request,
    credentials: HTTPAuthorizationCredentials = Depends(security),
) -> TokenData | None:
    """Extract and validate the current user from the JWT token.
    Returns None if no token is provided (allows optional auth)."""
    token, _ = _extract_token(request, credentials)
    return await _resolve(token)


async def require_auth(
    request: Request,
    credentials: HTTPAuthorizationCredentials = Depends(security),
) -> TokenData:
    """Require authentication — raises 401 if no valid token."""
    token, _ = _extract_token(request, credentials)
    if not token:
        raise HTTPException(status_code=401, detail="Authentication required")
    token_data = await _resolve(token)
    if not token_data:
        raise HTTPException(status_code=401, detail="Invalid or expired token")
    return token_data


# ── Routes ────────────────────────────────────────────────────────────
from services.rate_limiter import limiter

@router.post("/register", response_model=AuthResponse)
@limiter.limit("5/minute")
async def register(
    request: Request,
    response: Response,
    req: Annotated[RegisterRequest, Body()],
):
    """Register a new user with email and password."""
    # Check if email already exists
    existing = await get_user_by_email(req.email)
    if existing:
        raise HTTPException(status_code=409, detail="Email already registered")

    user_id = str(uuid.uuid4())[:12]
    role = "admin" if is_admin_email(req.email) else "user"

    user = await create_user(
        user_id=user_id,
        email=req.email,
        name=req.name,
        auth_provider="email",
        hashed_password=await hash_password(req.password),
        role=role,
    )

    token = create_access_token({
        "sub": user_id,
        "email": req.email,
        "role": role,
    })

    # Enroll in onboarding drip campaign
    try:
        from services.drip_engine import get_drip_engine
        await get_drip_engine().enroll_user(user_id, req.email, req.name)
    except Exception as e:
        logger.warning(f"Drip enrollment failed for {user_id}: {e}")

    issue_session(response, token)
    return {"token": token, "user": user}


@router.post("/login", response_model=AuthResponse)
@limiter.limit("10/minute")
async def login(
    request: Request,
    response: Response,
    req: Annotated[LoginRequest, Body()],
):
    """Login with email and password."""
    user = await get_user_by_email(req.email)
    if not user:
        raise HTTPException(status_code=401, detail="Invalid email or password")

    if not user.get("hashed_password"):
        raise HTTPException(
            status_code=401,
            detail="This account uses Google login. Please sign in with Google."
        )

    if not await verify_password(req.password, user["hashed_password"]):
        raise HTTPException(status_code=401, detail="Invalid email or password")

    token = create_access_token({
        "sub": user["id"],
        "email": user["email"],
        "role": user["role"],
    })

    issue_session(response, token)

    return {
        "token": token,
        "user": {
            "id": user["id"],
            "email": user["email"],
            "name": user["name"],
            "avatar_url": user.get("avatar_url"),
            "role": user["role"],
            "credits": user["credits"],
            "auth_provider": user["auth_provider"],
        },
    }


@router.post("/google", response_model=AuthResponse)
@limiter.limit("10/minute")
async def google_auth(
    request: Request,
    response: Response,
    req: Annotated[GoogleAuthRequest, Body()],
):
    """Authenticate with Google OAuth. Supports both access token and ID token flows.
    Creates account if new user."""
    google_data = None

    try:
        async with httpx.AsyncClient() as client:
            # Try as access token first (OAuth2 token client flow)
            resp = await client.get(
                "https://www.googleapis.com/oauth2/v3/userinfo",
                headers={"Authorization": f"Bearer {req.credential}"},
            )
            if resp.status_code == 200:
                google_data = resp.json()
            else:
                # Fallback: try as ID token (legacy flow)
                resp2 = await client.get(
                    f"https://oauth2.googleapis.com/tokeninfo?id_token={req.credential}"
                )
                if resp2.status_code == 200:
                    google_data = resp2.json()
                else:
                    raise HTTPException(status_code=401, detail="Invalid Google token")
    except httpx.RequestError:
        raise HTTPException(status_code=502, detail="Failed to verify Google token")

    email = google_data.get("email")
    name = google_data.get("name", email.split("@")[0] if email else "User")
    avatar = google_data.get("picture")

    if not email:
        raise HTTPException(status_code=400, detail="Could not get email from Google")

    # Check if user exists
    user = await get_user_by_email(email)

    if not user:
        # Create new user
        user_id = str(uuid.uuid4())[:12]
        role = "admin" if is_admin_email(email) else "user"

        user = await create_user(
            user_id=user_id,
            email=email,
            name=name,
            auth_provider="google",
            avatar_url=avatar,
            role=role,
        )

        # Enroll new Google user in onboarding drip campaign
        try:
            from services.drip_engine import get_drip_engine
            await get_drip_engine().enroll_user(user_id, email, name)
        except Exception as e:
            logger.warning(f"Drip enrollment failed for Google user {user_id}: {e}")
    else:
        user = {
            "id": user["id"],
            "email": user["email"],
            "name": user["name"],
            "avatar_url": user.get("avatar_url") or avatar,
            "role": user["role"],
            "credits": user["credits"],
            "auth_provider": user["auth_provider"],
        }

    token = create_access_token({
        "sub": user["id"],
        "email": user["email"],
        "role": user["role"],
    })

    issue_session(response, token)

    return {"token": token, "user": user}


@router.post("/logout")
async def logout(
    request: Request,
    response: Response,
    credentials: HTTPAuthorizationCredentials | None = Depends(security),
):
    """Revoke the current token server-side and clear the session cookies.

    Deliberately does not require a valid token: an expired or revoked session
    must still be able to clear its own cookies, otherwise the browser keeps a
    dead credential forever.
    """
    token, _ = _extract_token(request, credentials)
    token_data = await _resolve(token)
    if token_data:
        await revoke_token(token_data)
    clear_session(response)
    return {"status": "signed_out"}


@router.get("/me")
async def get_me(current_user: TokenData = Depends(require_auth)):
    """Get current user profile."""
    user = await get_user_by_id(current_user.user_id)
    if not user:
        raise HTTPException(status_code=404, detail="User not found")

    return {
        "id": user["id"],
        "email": user["email"],
        "name": user["name"],
        "avatar_url": user.get("avatar_url"),
        "role": user["role"],
        "credits": user["credits"],
        "auth_provider": user["auth_provider"],
    }


@router.get("/me/simulations")
async def get_my_simulations(current_user: TokenData = Depends(require_auth)):
    """Get all simulations for the current user."""
    sims = await get_user_simulations(current_user.user_id)
    return sims
