"""AI Security Intelligence Platform (AISIP) REST API package.

All third-party web framework imports (FastAPI, Starlette, Pydantic, Uvicorn)
are guarded so core services and CLI tools remain importable in minimal
environments.
"""

from __future__ import annotations

from aisip.api.app import (
    HAS_FASTAPI,
    InMemoryStore,
    app,
    create_app,
    get_default_store,
)
from aisip.api.middleware import (
    HAS_STARLETTE,
    APIKeyAuth,
    AuditLogger,
    RateLimiter,
    RequestAuditRecord,
    build_security_headers,
)

__all__ = [
    "APIKeyAuth",
    "AuditLogger",
    "HAS_FASTAPI",
    "HAS_STARLETTE",
    "InMemoryStore",
    "RateLimiter",
    "RequestAuditRecord",
    "app",
    "build_security_headers",
    "create_app",
    "get_default_store",
]
