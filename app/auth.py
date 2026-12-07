"""JWT / API-key authentication, RBAC guards, and Redis/in-memory rate limiting."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import logging
import secrets
import time
import uuid
from collections import defaultdict, deque
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Annotated

import jwt
import redis.asyncio as aioredis
from fastapi import Depends, Header, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import Settings, get_settings, tenant_id_ctx
from app.models import ApiKey


@dataclass(frozen=True)
class Principal:
    """Authenticated caller identity bound to a tenant and RBAC role."""

    subject: str
    tenant_id: str
    role: str
    auth_method: str


def hash_api_key(raw_key: str) -> str:
    """Return SHA-256 hex digest of an API key."""
    return hashlib.sha256(raw_key.encode("utf-8")).hexdigest()


def generate_api_key() -> tuple[str, str, str]:
    """Generate (raw_key, key_prefix, key_hash)."""
    raw = f"oacp_{secrets.token_urlsafe(32)}"
    return raw, raw[:12], hash_api_key(raw)


def create_access_token(*, subject: str, tenant_id: str, role: str, settings: Settings) -> tuple[str, int]:
    """Sign a short-lived HS256 JWT bound to tenant_id, role, issuer, and audience."""
    ttl_seconds = settings.jwt_ttl_minutes * 60
    now = datetime.now(UTC)
    payload = {
        "sub": subject,
        "tenant_id": tenant_id,
        "role": role,
        "iss": settings.jwt_issuer,
        "aud": settings.jwt_audience,
        "jti": str(uuid.uuid4()),
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(seconds=ttl_seconds)).timestamp()),
    }
    token = jwt.encode(payload, settings.jwt_secret_key, algorithm=settings.jwt_algorithm)
    return token, ttl_seconds


class RateLimiter:
    """Per-tenant fixed-window rate limiter backed by Redis with in-memory fallback."""

    def __init__(self, limit_per_minute: int, redis_client: aioredis.Redis | None = None) -> None:
        self.limit = limit_per_minute
        self.redis = redis_client
        self._buckets: dict[str, deque[float]] = defaultdict(deque)
        self._lock = asyncio.Lock()

    async def check(self, tenant_id: str) -> None:
        """Raise 429 Too Many Requests if tenant exceeds per-minute quota."""
        if self.limit <= 0:
            return

        if self.redis is not None:
            try:
                minute_bucket = int(time.time() // 60)
                key = f"oacp:ratelimit:{tenant_id}:{minute_bucket}"
                count = int(await self.redis.incr(key))
                if count == 1:
                    await self.redis.expire(key, 65)
                if count > self.limit:
                    raise HTTPException(
                        status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                        detail="Rate limit exceeded",
                        headers={"Retry-After": "60"},
                    )
                return
            except HTTPException:
                raise
            except aioredis.RedisError as exc:
                logging.getLogger("control_plane").warning(
                    "Redis rate limiter fallback", extra={"extra_fields": {"error": str(exc)}}
                )

        now = time.monotonic()
        cutoff = now - 60.0
        async with self._lock:
            bucket = self._buckets[tenant_id]
            while bucket and bucket[0] < cutoff:
                bucket.popleft()
            if len(bucket) >= self.limit:
                raise HTTPException(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    detail="Rate limit exceeded",
                    headers={"Retry-After": "60"},
                )
            bucket.append(now)


async def _get_db(request: Request):
    async with request.app.state.session_maker() as session:
        yield session


async def get_current_principal(
    request: Request,
    db: Annotated[AsyncSession, Depends(_get_db)],
    authorization: Annotated[str | None, Header(alias="Authorization")] = None,
    x_api_key: Annotated[str | None, Header(alias="X-API-Key")] = None,
) -> Principal:
    """Authenticate caller via JWT Bearer token or X-API-Key and enforce tenant rate limit."""
    settings = get_settings()
    principal: Principal | None = None

    if authorization and authorization.lower().startswith("bearer "):
        token = authorization[7:].strip()
        try:
            decoded = jwt.decode(
                token,
                settings.jwt_secret_key,
                algorithms=[settings.jwt_algorithm],
                issuer=settings.jwt_issuer,
                audience=settings.jwt_audience,
                options={"require": ["exp", "iat", "sub", "iss", "aud"]},
            )
            subject = str(decoded.get("sub", ""))
            tenant_id = str(decoded.get("tenant_id", ""))
            role = str(decoded.get("role", ""))
            if not subject or not tenant_id or role not in {"agent_runner", "approver", "admin"}:
                raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token claims")
            principal = Principal(subject=subject, tenant_id=tenant_id, role=role, auth_method="jwt")
        except jwt.PyJWTError as exc:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=f"Invalid bearer token: {exc}") from exc
    elif x_api_key:
        digest = hash_api_key(x_api_key)
        api_key = await db.scalar(select(ApiKey).where(ApiKey.key_hash == digest, ApiKey.is_active.is_(True)))
        if api_key is None:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid API key")
        principal = Principal(
            subject=api_key.subject,
            tenant_id=api_key.tenant_id,
            role=api_key.role,
            auth_method="api_key",
        )
    else:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing Authorization Bearer token or X-API-Key header",
        )

    tenant_id_ctx.set(principal.tenant_id)
    rate_limiter: RateLimiter = request.app.state.rate_limiter
    await rate_limiter.check(principal.tenant_id)
    return principal


def require_roles(*allowed_roles: str) -> Callable[[Principal], Principal]:
    """Dependency enforcing RBAC role membership."""

    async def checker(principal: Annotated[Principal, Depends(get_current_principal)]) -> Principal:
        if principal.role not in allowed_roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Role '{principal.role}' lacks permission; requires one of {sorted(allowed_roles)}",
            )
        return principal

    return checker


def verify_bootstrap_secret(secret_header: str | None, settings: Settings) -> None:
    """Constant-time validation of the bootstrap admin secret."""
    if settings.disable_bootstrap_auth:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Bootstrap token issuance is disabled")
    if not secret_header or not hmac.compare_digest(secret_header, settings.bootstrap_admin_secret):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid bootstrap secret")
