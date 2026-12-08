"""Authentication routes: registration, login, logout, and session identity."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, status

from intrasocial.api.deps import get_current_user, get_db, get_settings_dep, get_token_claims
from intrasocial.api.schemas import LoginRequest, RegisterRequest
from intrasocial.config import Settings
from intrasocial.models import User, UserRole
from intrasocial.security import (
    AuthenticationError,
    audit_log,
    create_access_token,
    hash_password,
    rate_limit,
    require_auth,
    verify_password,
)
from intrasocial.storage import Database

router = APIRouter(prefix="/api/v1/auth", tags=["Authentication"])


@router.post("/register", status_code=status.HTTP_201_CREATED)
@rate_limit(max_calls=10, window_seconds=60)
async def register(
    payload: RegisterRequest,
    request: Request,
    db: Database = Depends(get_db),
    settings: Settings = Depends(get_settings_dep),
) -> dict[str, Any]:
    """Register a new internal user with client-generated E2EE public keys."""
    existing = await db.get_user_by_username(payload.username)
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Username is already registered.",
        )

    try:
        pwd_hash, pwd_salt = hash_password(payload.password)
        # First registered account bootstraps as workspace admin.
        is_first_user = (await db.count_users()) == 0
        assigned_role = UserRole.ADMIN if is_first_user else UserRole.MEMBER
        user = User(
            username=payload.username,
            display_name=payload.display_name or payload.username,
            department=payload.department,
            role=assigned_role,
            bio=payload.bio,
            password_hash=pwd_hash,
            password_salt=pwd_salt,
            x25519_public_key=payload.x25519_public_key,
            ed25519_public_key=payload.ed25519_public_key,
            encrypted_private_bundle=payload.encrypted_private_bundle,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from exc

    await db.create_user(user)
    await db.record_audit("auth.register", user.username, "success", f"role={user.role.value}")
    token = create_access_token(
        user_id=user.id,
        username=user.username,
        role=user.role.value,
        secret_key=settings.secret_key,
        ttl_seconds=settings.token_ttl_seconds,
    )
    return {
        "access_token": token,
        "token_type": "bearer",
        "user": user.to_public_dict(),
        "encrypted_private_bundle": user.encrypted_private_bundle,
    }


@router.post("/login")
@rate_limit(max_calls=15, window_seconds=60)
@audit_log("auth.login")
async def login(
    payload: LoginRequest,
    request: Request,
    db: Database = Depends(get_db),
    settings: Settings = Depends(get_settings_dep),
) -> dict[str, Any]:
    """Authenticate user credentials and return bearer token plus encrypted E2EE key bundle."""
    user = await db.get_user_by_username(payload.username)
    if user is None or not user.is_active:
        raise AuthenticationError("Invalid username or password.")
    if not verify_password(payload.password, user.password_hash, user.password_salt):
        raise AuthenticationError("Invalid username or password.")

    token = create_access_token(
        user_id=user.id,
        username=user.username,
        role=user.role.value,
        secret_key=settings.secret_key,
        ttl_seconds=settings.token_ttl_seconds,
    )
    return {
        "access_token": token,
        "token_type": "bearer",
        "user": user.to_public_dict(),
        "encrypted_private_bundle": user.encrypted_private_bundle,
    }


@router.post("/logout")
@require_auth
@audit_log("auth.logout")
async def logout(
    claims: dict[str, Any] = Depends(get_token_claims),
    current_user: User = Depends(get_current_user),
    db: Database = Depends(get_db),
) -> dict[str, str]:
    """Revoke the active bearer token server-side."""
    await db.revoke_token(claims["jti"], int(claims["exp"]))
    return {"status": "logged_out"}


@router.get("/me")
@require_auth
async def get_me(current_user: User = Depends(get_current_user)) -> dict[str, Any]:
    """Return the authenticated user's profile."""
    return current_user.to_public_dict()
