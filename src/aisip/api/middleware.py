"""Security and observability middleware for the AISIP FastAPI service.

Provides pure-Python primitives (`RateLimiter`, `APIKeyAuth`, `AuditLogger`,
`build_security_headers`) and optional Starlette/FastAPI middleware wrappers.
"""

from __future__ import annotations

import collections
import hmac
import logging
import os
import threading
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Callable, Deque, Dict, Iterable, List, Optional, Set, Tuple

logger = logging.getLogger("aisip.api.middleware")

try:
    from starlette.middleware.base import BaseHTTPMiddleware
    from starlette.requests import Request
    from starlette.responses import JSONResponse, Response

    HAS_STARLETTE = True
except ImportError:  # pragma: no cover - exercised in minimal envs
    BaseHTTPMiddleware = object  # type: ignore[misc,assignment]
    Request = Any  # type: ignore[misc,assignment]
    JSONResponse = Any  # type: ignore[misc,assignment]
    Response = Any  # type: ignore[misc,assignment]
    HAS_STARLETTE = False


DEFAULT_PUBLIC_PATHS: Tuple[str, ...] = (
    "/health",
    "/ready",
    "/docs",
    "/redoc",
    "/openapi.json",
)


def build_security_headers(hsts_max_age: int = 31536000) -> Dict[str, str]:
    """Return hardened HTTP response security headers."""
    return {
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
        "Referrer-Policy": "strict-origin-when-cross-origin",
        "X-XSS-Protection": "0",
        "Permissions-Policy": "geolocation=(), microphone=(), camera=()",
        "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
        "Strict-Transport-Security": f"max-age={hsts_max_age}; includeSubDomains",
    }


@dataclass(frozen=True)
class RequestAuditRecord:
    """Structured audit entry recorded for each API request."""

    request_id: str
    method: str
    path: str
    status_code: int
    duration_ms: float
    client_ip: str
    timestamp: float = field(default_factory=time.time)
    api_key_authenticated: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return {
            "request_id": self.request_id,
            "method": self.method,
            "path": self.path,
            "status_code": self.status_code,
            "duration_ms": round(self.duration_ms, 2),
            "client_ip": self.client_ip,
            "timestamp": self.timestamp,
            "api_key_authenticated": self.api_key_authenticated,
        }


class AuditLogger:
    """Thread-safe bounded ring buffer of API request audit records."""

    def __init__(self, max_entries: int = 1000) -> None:
        self._max_entries = max(1, max_entries)
        self._entries: Deque[RequestAuditRecord] = collections.deque(maxlen=self._max_entries)
        self._lock = threading.Lock()

    def record(self, entry: RequestAuditRecord) -> None:
        with self._lock:
            self._entries.append(entry)

    def recent(self, limit: int = 100) -> List[RequestAuditRecord]:
        with self._lock:
            items = list(self._entries)
        if limit <= 0:
            return []
        return items[-limit:]

    def clear(self) -> None:
        with self._lock:
            self._entries.clear()

    def __len__(self) -> int:
        with self._lock:
            return len(self._entries)


class RateLimiter:
    """Thread-safe token-bucket rate limiter keyed by client identifier."""

    def __init__(
        self,
        requests_per_second: float = 20.0,
        burst: int = 40,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if requests_per_second <= 0:
            raise ValueError("requests_per_second must be positive")
        if burst <= 0:
            raise ValueError("burst must be positive")
        self.rate = float(requests_per_second)
        self.burst = float(burst)
        self._clock = clock
        self._buckets: Dict[str, Tuple[float, float]] = {}
        self._lock = threading.Lock()

    def allow(self, key: str, cost: float = 1.0) -> Tuple[bool, float]:
        """Consume `cost` tokens for `key`.

        Returns `(allowed, retry_after_seconds)`.
        """
        now = self._clock()
        with self._lock:
            tokens, last_ts = self._buckets.get(key, (self.burst, now))
            elapsed = max(0.0, now - last_ts)
            tokens = min(self.burst, tokens + elapsed * self.rate)
            if tokens >= cost:
                self._buckets[key] = (tokens - cost, now)
                return True, 0.0
            self._buckets[key] = (tokens, now)
            deficit = cost - tokens
            return False, deficit / self.rate

    def reset(self, key: Optional[str] = None) -> None:
        with self._lock:
            if key is None:
                self._buckets.clear()
            else:
                self._buckets.pop(key, None)


class APIKeyAuth:
    """Constant-time API key authenticator supporting `X-API-Key` and Bearer."""

    def __init__(
        self,
        api_key: Optional[str] = None,
        public_paths: Iterable[str] = DEFAULT_PUBLIC_PATHS,
    ) -> None:
        self._api_key = api_key if api_key is not None else os.getenv("AISIP_API_KEY", "")
        self._public_paths: Set[str] = set(public_paths)

    @property
    def enabled(self) -> bool:
        return bool(self._api_key)

    def is_public(self, path: str) -> bool:
        return path in self._public_paths

    def extract_key(self, headers: Dict[str, str]) -> str:
        lower = {k.lower(): v for k, v in headers.items()}
        direct = lower.get("x-api-key", "").strip()
        if direct:
            return direct
        auth_header = lower.get("authorization", "").strip()
        if auth_header.lower().startswith("bearer "):
            return auth_header[7:].strip()
        return ""

    def verify(self, provided_key: str) -> bool:
        if not self.enabled:
            return True
        if not provided_key:
            return False
        return hmac.compare_digest(provided_key.encode("utf-8"), self._api_key.encode("utf-8"))


if HAS_STARLETTE:

    class SecurityHeadersMiddleware(BaseHTTPMiddleware):
        """Attach hardened security headers to every HTTP response."""

        def __init__(self, app: Any, hsts_max_age: int = 31536000) -> None:
            super().__init__(app)
            self._headers = build_security_headers(hsts_max_age=hsts_max_age)

        async def dispatch(self, request: Request, call_next: Callable[..., Any]) -> Response:
            response = await call_next(request)
            for name, value in self._headers.items():
                response.headers.setdefault(name, value)
            return response

    class RequestContextMiddleware(BaseHTTPMiddleware):
        """Assign request correlation ID, measure latency, and emit audit logs."""

        def __init__(self, app: Any, audit_logger: Optional[AuditLogger] = None) -> None:
            super().__init__(app)
            self.audit_logger = audit_logger or AuditLogger()

        async def dispatch(self, request: Request, call_next: Callable[..., Any]) -> Response:
            request_id = request.headers.get("x-request-id") or str(uuid.uuid4())
            request.state.request_id = request_id
            start = time.perf_counter()
            client_ip = request.client.host if request.client else "unknown"
            response = await call_next(request)
            duration_ms = (time.perf_counter() - start) * 1000.0
            response.headers["X-Request-ID"] = request_id
            response.headers["X-Response-Time-Ms"] = f"{duration_ms:.2f}"
            authenticated = bool(getattr(request.state, "api_key_authenticated", False))
            self.audit_logger.record(
                RequestAuditRecord(
                    request_id=request_id,
                    method=request.method,
                    path=request.url.path,
                    status_code=response.status_code,
                    duration_ms=duration_ms,
                    client_ip=client_ip,
                    api_key_authenticated=authenticated,
                )
            )
            logger.debug(
                "%s %s -> %d (%.2fms) id=%s",
                request.method,
                request.url.path,
                response.status_code,
                duration_ms,
                request_id,
            )
            return response

    class RateLimitMiddleware(BaseHTTPMiddleware):
        """Apply token-bucket rate limiting per client IP."""

        def __init__(
            self,
            app: Any,
            limiter: Optional[RateLimiter] = None,
            exempt_paths: Iterable[str] = ("/health", "/ready"),
        ) -> None:
            super().__init__(app)
            self.limiter = limiter or RateLimiter()
            self.exempt_paths = set(exempt_paths)

        async def dispatch(self, request: Request, call_next: Callable[..., Any]) -> Response:
            if request.url.path in self.exempt_paths:
                return await call_next(request)
            client_ip = request.client.host if request.client else "unknown"
            allowed, retry_after = self.limiter.allow(client_ip)
            if not allowed:
                return JSONResponse(
                    status_code=429,
                    content={
                        "error": "rate_limit_exceeded",
                        "detail": "Too many requests. Retry shortly.",
                        "retry_after_seconds": round(retry_after, 2),
                    },
                    headers={"Retry-After": str(max(1, int(round(retry_after))))},
                )
            return await call_next(request)

    class APIKeyMiddleware(BaseHTTPMiddleware):
        """Enforce API key authentication on non-public paths when enabled."""

        def __init__(self, app: Any, auth: Optional[APIKeyAuth] = None) -> None:
            super().__init__(app)
            self.auth = auth or APIKeyAuth()

        async def dispatch(self, request: Request, call_next: Callable[..., Any]) -> Response:
            if (
                not self.auth.enabled
                or request.method == "OPTIONS"
                or self.auth.is_public(request.url.path)
            ):
                return await call_next(request)
            provided = self.auth.extract_key(dict(request.headers))
            if not self.auth.verify(provided):
                return JSONResponse(
                    status_code=401,
                    content={
                        "error": "unauthorized",
                        "detail": "Missing or invalid API key.",
                    },
                    headers={"WWW-Authenticate": "Bearer"},
                )
            request.state.api_key_authenticated = True
            return await call_next(request)

else:  # pragma: no cover - fallback placeholders when Starlette is absent

    class SecurityHeadersMiddleware:  # type: ignore[no-redef]
        def __init__(self, app: Any, hsts_max_age: int = 31536000) -> None:
            self.app = app
            self._headers = build_security_headers(hsts_max_age=hsts_max_age)

    class RequestContextMiddleware:  # type: ignore[no-redef]
        def __init__(self, app: Any, audit_logger: Optional[AuditLogger] = None) -> None:
            self.app = app
            self.audit_logger = audit_logger or AuditLogger()

    class RateLimitMiddleware:  # type: ignore[no-redef]
        def __init__(
            self,
            app: Any,
            limiter: Optional[RateLimiter] = None,
            exempt_paths: Iterable[str] = ("/health", "/ready"),
        ) -> None:
            self.app = app
            self.limiter = limiter or RateLimiter()
            self.exempt_paths = set(exempt_paths)

    class APIKeyMiddleware:  # type: ignore[no-redef]
        def __init__(self, app: Any, auth: Optional[APIKeyAuth] = None) -> None:
            self.app = app
            self.auth = auth or APIKeyAuth()
