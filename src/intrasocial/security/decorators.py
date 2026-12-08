"""Security decorators for login authentication, RBAC access control, rate limiting, and auditing."""

from __future__ import annotations

import functools
import inspect
import logging
import time
from collections import defaultdict, deque
from typing import Any, Callable

from intrasocial.models.user import User, UserRole

logger = logging.getLogger("intrasocial.security")


class SecurityError(Exception):
    """Base security exception."""

    status_code: int = 403


class AuthenticationError(SecurityError):
    """Raised when authentication credentials are missing or invalid."""

    status_code = 401


class AuthorizationError(SecurityError):
    """Raised when an authenticated user lacks required permissions."""

    status_code = 403


class RateLimitError(SecurityError):
    """Raised when a caller exceeds the configured request rate."""

    status_code = 429


def _extract_current_user(args: tuple[Any, ...], kwargs: dict[str, Any]) -> User | None:
    user = kwargs.get("current_user")
    if isinstance(user, User):
        return user
    for arg in args:
        if isinstance(arg, User):
            return arg
    return None


def require_auth(func: Callable[..., Any]) -> Callable[..., Any]:
    """Decorator ensuring an active authenticated User is present in the call."""
    if inspect.iscoroutinefunction(func):

        @functools.wraps(func)
        async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
            user = _extract_current_user(args, kwargs)
            if user is None or not user.is_active:
                raise AuthenticationError("Valid authenticated user session is required.")
            return await func(*args, **kwargs)

        return async_wrapper

    @functools.wraps(func)
    def sync_wrapper(*args: Any, **kwargs: Any) -> Any:
        user = _extract_current_user(args, kwargs)
        if user is None or not user.is_active:
            raise AuthenticationError("Valid authenticated user session is required.")
        return func(*args, **kwargs)

    return sync_wrapper


def require_roles(*allowed_roles: UserRole | str) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    """Decorator enforcing role-based access control on the authenticated user."""

    def decorator(func: Callable[..., Any]) -> Callable[..., Any]:
        if inspect.iscoroutinefunction(func):

            @functools.wraps(func)
            async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
                user = _extract_current_user(args, kwargs)
                if user is None or not user.is_active:
                    raise AuthenticationError("Authentication required.")
                if not user.has_role(*allowed_roles):
                    required = ", ".join(
                        r.value if isinstance(r, UserRole) else str(r) for r in allowed_roles
                    )
                    raise AuthorizationError(f"Insufficient permissions. Required role: {required}.")
                return await func(*args, **kwargs)

            return async_wrapper

        @functools.wraps(func)
        def sync_wrapper(*args: Any, **kwargs: Any) -> Any:
            user = _extract_current_user(args, kwargs)
            if user is None or not user.is_active:
                raise AuthenticationError("Authentication required.")
            if not user.has_role(*allowed_roles):
                required = ", ".join(
                    r.value if isinstance(r, UserRole) else str(r) for r in allowed_roles
                )
                raise AuthorizationError(f"Insufficient permissions. Required role: {required}.")
            return func(*args, **kwargs)

        return sync_wrapper

    return decorator


def require_api_key(func: Callable[..., Any]) -> Callable[..., Any]:
    """Decorator enforcing a validated integration API key context on external routes."""
    if inspect.iscoroutinefunction(func):

        @functools.wraps(func)
        async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
            api_key_record = kwargs.get("api_key_record")
            if not api_key_record or not api_key_record.get("is_active", False):
                raise AuthenticationError("Valid integration API key is required.")
            return await func(*args, **kwargs)

        return async_wrapper

    @functools.wraps(func)
    def sync_wrapper(*args: Any, **kwargs: Any) -> Any:
        api_key_record = kwargs.get("api_key_record")
        if not api_key_record or not api_key_record.get("is_active", False):
            raise AuthenticationError("Valid integration API key is required.")
        return func(*args, **kwargs)

    return sync_wrapper


def rate_limit(
    max_calls: int,
    window_seconds: int,
    key_fn: Callable[..., str] | None = None,
) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    """Sliding-window rate-limiting decorator supporting sync and async callables."""
    buckets: dict[str, deque[float]] = defaultdict(deque)

    def _check_bucket(key: str) -> None:
        now = time.monotonic()
        q = buckets[key]
        cutoff = now - window_seconds
        while q and q[0] <= cutoff:
            q.popleft()
        if len(q) >= max_calls:
            raise RateLimitError(
                f"Rate limit exceeded ({max_calls} requests per {window_seconds}s)."
            )
        q.append(now)

    def _resolve_key(args: tuple[Any, ...], kwargs: dict[str, Any]) -> str:
        if key_fn is not None:
            return key_fn(*args, **kwargs)
        user = _extract_current_user(args, kwargs)
        if user is not None:
            return f"user:{user.id}"
        request = kwargs.get("request")
        if request is not None and getattr(request, "client", None):
            return f"ip:{request.client.host}"
        return "global"

    def decorator(func: Callable[..., Any]) -> Callable[..., Any]:
        if inspect.iscoroutinefunction(func):

            @functools.wraps(func)
            async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
                _check_bucket(_resolve_key(args, kwargs))
                return await func(*args, **kwargs)

            return async_wrapper

        @functools.wraps(func)
        def sync_wrapper(*args: Any, **kwargs: Any) -> Any:
            _check_bucket(_resolve_key(args, kwargs))
            return func(*args, **kwargs)

        return sync_wrapper

    return decorator


def audit_log(action_name: str) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    """Decorator recording security-sensitive action execution to the audit sink."""

    def _log_event(actor: str, status: str, detail: str = "") -> None:
        logger.info("AUDIT action=%s actor=%s status=%s detail=%s", action_name, actor, status, detail)

    def decorator(func: Callable[..., Any]) -> Callable[..., Any]:
        if inspect.iscoroutinefunction(func):

            @functools.wraps(func)
            async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
                user = _extract_current_user(args, kwargs)
                actor = user.username if user else "anonymous"
                try:
                    result = await func(*args, **kwargs)
                    db = kwargs.get("db")
                    if db is not None and hasattr(db, "record_audit"):
                        await db.record_audit(action_name, actor, "success")
                    _log_event(actor, "success")
                    return result
                except Exception as exc:
                    _log_event(actor, "denied", str(exc))
                    raise

            return async_wrapper

        @functools.wraps(func)
        def sync_wrapper(*args: Any, **kwargs: Any) -> Any:
            user = _extract_current_user(args, kwargs)
            actor = user.username if user else "anonymous"
            try:
                result = func(*args, **kwargs)
                _log_event(actor, "success")
                return result
            except Exception as exc:
                _log_event(actor, "denied", str(exc))
                raise

        return sync_wrapper

    return decorator
