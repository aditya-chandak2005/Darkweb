"""Authentication and Authorization middleware for the API.

Provides:
- Rate limiting via in-memory store (development) or Redis (production)
- API key authentication for protected endpoints
- Client identification via API key or IP address

Configuration:
- API_KEY: Secret key for authenticating protected endpoints
- RATE_LIMIT_REQUESTS: Max requests per window (default: 100)
- RATE_LIMIT_WINDOW_SECONDS: Window duration in seconds (default: 60)
- REDIS_URL: Optional Redis URL for distributed rate limiting
"""

from __future__ import annotations

import os
import time
from collections import defaultdict
from typing import Any, Callable, Dict, Optional

from fastapi import Depends, HTTPException, Request, Response, status
from fastapi.security import APIKeyHeader
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import JSONResponse

from backend.app.core.config import get_settings


class RateLimitMiddleware(BaseHTTPMiddleware):
    """Rate limiting middleware using in-memory store or Redis.

    In-memory store is used by default. For production deployments
    with multiple instances, set REDIS_URL environment variable.
    """

    def __init__(
        self, app, rate_limit_requests: int = 100, rate_limit_window_seconds: int = 60
    ):
        super().__init__(app)
        self.rate_limit_requests = rate_limit_requests
        self.rate_limit_window_seconds = rate_limit_window_seconds
        self._requests: Dict[str, list[float]] = defaultdict(list)
        self._redis: Optional[Any] = None
        self._use_redis = bool(os.getenv("REDIS_URL"))

    async def _get_redis(self):
        """Lazily initialize Redis connection for distributed rate limiting.

        Requires the redis package (pip install redis). Falls back to
        in-memory limiting if Redis is unavailable.
        """
        if self._use_redis and self._redis is None:
            try:
                import redis.asyncio as aioredis
            except ImportError:
                import logging

                logging.getLogger(__name__).warning(
                    "REDIS_URL set but redis package not installed; "
                    "falling back to in-memory rate limiting"
                )
                self._use_redis = False
                return None
            redis_url = os.getenv("REDIS_URL", "redis://localhost:6379")
            self._redis = aioredis.from_url(redis_url, decode_responses=True)
        return self._redis

    async def dispatch(self, request: Request, call_next: Callable) -> Response:
        client_id = self._get_client_id(request)

        if self._use_redis and self._redis:
            # Use Redis for distributed rate limiting
            allowed = await self._check_redis_rate_limit(client_id)
            if not allowed:
                return JSONResponse(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    content={
                        "detail": f"Rate limit exceeded. Retry after {self.rate_limit_window_seconds} seconds."
                    },
                    headers={"Retry-After": str(self.rate_limit_window_seconds)},
                )
        else:
            # Use in-memory rate limiting
            now = time.time()
            self._requests[client_id] = [
                t
                for t in self._requests[client_id]
                if now - t < self.rate_limit_window_seconds
            ]

            if len(self._requests[client_id]) >= self.rate_limit_requests:
                retry_after = self.rate_limit_window_seconds - (
                    now - self._requests[client_id][0]
                )
                return JSONResponse(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    content={
                        "detail": f"Rate limit exceeded. Retry after {int(retry_after)} seconds."
                    },
                    headers={"Retry-After": str(int(retry_after))},
                )
            self._requests[client_id].append(now)

        # Continue request
        response = await call_next(request)
        return response

    async def _check_redis_rate_limit(self, client_id: str):
        """Check rate limit using Redis key expiration pattern."""
        key = f"rate_limit:{client_id}"
        current = await self._redis.incr(key)
        if current == 1:
            await self._redis.expire(key, self.rate_limit_window_seconds)
        return current <= self.rate_limit_requests

    def _get_client_id(self, request: Request) -> str:
        """Get a unique identifier for the client."""
        # Prefer API key if present
        api_key = request.headers.get("X-API-Key")
        if api_key:
            return f"api:{api_key}"

        # Fall back to IP address
        forwarded = request.headers.get("X-Forwarded-For")
        if forwarded:
            return forwarded.split(",")[0].strip()

        return request.client.host if request.client else "unknown"


# API Key security scheme
api_key_header = APIKeyHeader(name="X-API-Key", auto_error=False)


async def verify_api_key(
    api_key: Optional[str] = Depends(api_key_header),
    x_api_key: Optional[str] = None,
) -> Optional[str]:
    """Verify API key for authenticated endpoints.

    Returns the API key if valid, None if not provided (for public endpoints).
    Raises 401 if provided but invalid.
    """
    settings = get_settings()

    # If no API key provided, allow access (public endpoint)
    if api_key is None and x_api_key is None:
        return None

    provided_key = api_key or x_api_key

    if provided_key is None:
        return None

    if settings.api_key is None:
        # API key auth configured but no key in settings
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="API authentication is not configured",
        )

    if provided_key != settings.api_key:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid API key",
            headers={"WWW-Authenticate": "ApiKey"},
        )

    return provided_key


def require_api_key() -> Callable:
    """Dependency decorator for endpoints requiring API key authentication."""

    async def verify(api_key: Optional[str] = Depends(verify_api_key)) -> Optional[str]:
        if api_key is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="API key required",
                headers={"WWW-Authenticate": "ApiKey"},
            )
        return api_key

    return verify
