"""FastAPI application factory and thread-safe in-memory state store."""

from __future__ import annotations

import logging
import os
import threading
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from aisip.api.middleware import (
    APIKeyAuth,
    APIKeyMiddleware,
    AuditLogger,
    RateLimiter,
    RateLimitMiddleware,
    RequestContextMiddleware,
    SecurityHeadersMiddleware,
)

logger = logging.getLogger("aisip.api.app")

try:
    from fastapi import FastAPI, Request
    from fastapi.middleware.cors import CORSMiddleware
    from fastapi.responses import JSONResponse

    HAS_FASTAPI = True
except ImportError:  # pragma: no cover - exercised in minimal envs
    FastAPI = Any  # type: ignore[misc,assignment]
    Request = Any  # type: ignore[misc,assignment]
    CORSMiddleware = Any  # type: ignore[misc,assignment]
    JSONResponse = Any  # type: ignore[misc,assignment]
    HAS_FASTAPI = False


APP_VERSION = "0.1.0"
APP_TITLE = "AI Security Intelligence Platform API"


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class InMemoryStore:
    """Thread-safe repository backing API routes for dev, demo, and testing."""

    def __init__(self, seed: bool = True) -> None:
        self.lock = threading.RLock()
        self.started_at: float = time.time()
        self.alerts: Dict[str, Dict[str, Any]] = {}
        self.rules: Dict[str, Dict[str, Any]] = {}
        self.iocs: Dict[str, Dict[str, Any]] = {}
        self.findings: Dict[str, Dict[str, Any]] = {}
        self.compliance: Dict[str, Dict[str, Dict[str, Any]]] = {}
        self.audit_logger = AuditLogger(max_entries=2000)
        if seed:
            self._seed_defaults()

    def _seed_defaults(self) -> None:
        now = _utc_now_iso()
        self.alerts = {
            "alt-001": {
                "id": "alt-001",
                "title": "Repeated SSH brute-force attempts detected",
                "description": "42 failed SSH logins from 198.51.100.24 targeting bastion-01 within 3 minutes.",
                "severity": "high",
                "status": "open",
                "source": "syslog",
                "source_ip": "198.51.100.24",
                "dest_ip": "10.0.1.15",
                "mitre_technique": "T1110.001",
                "confidence": 0.92,
                "tags": ["ssh", "brute-force", "linux"],
                "created_at": now,
                "updated_at": now,
            },
            "alt-002": {
                "id": "alt-002",
                "title": "Impossible travel login anomaly",
                "description": "User alice@aisip.local authenticated from US-East and DE-Frankfurt 12 minutes apart.",
                "severity": "critical",
                "status": "investigating",
                "source": "identity",
                "source_ip": "203.0.113.77",
                "dest_ip": None,
                "mitre_technique": "T1078",
                "confidence": 0.89,
                "tags": ["identity", "impossible-travel", "sso"],
                "created_at": now,
                "updated_at": now,
            },
            "alt-003": {
                "id": "alt-003",
                "title": "Suspicious outbound DNS entropy spike",
                "description": "Host app-worker-04 resolved 180 high-entropy subdomains matching tunneling heuristics.",
                "severity": "medium",
                "status": "open",
                "source": "anomaly",
                "source_ip": "10.0.4.22",
                "dest_ip": "192.0.2.53",
                "mitre_technique": "T1071.004",
                "confidence": 0.74,
                "tags": ["dns", "exfiltration", "anomaly"],
                "created_at": now,
                "updated_at": now,
            },
        }
        self.rules = {
            "rule-ssh-bf": {
                "id": "rule-ssh-bf",
                "name": "SSH Brute Force Threshold",
                "severity": "high",
                "pattern": "failed password",
                "mitre_technique": "T1110.001",
                "enabled": True,
                "description": "Flags repeated SSH authentication failures.",
            },
            "rule-sqli": {
                "id": "rule-sqli",
                "name": "SQL Injection Probe",
                "severity": "critical",
                "pattern": "union select",
                "mitre_technique": "T1190",
                "enabled": True,
                "description": "Detects basic SQLi payloads in HTTP/app logs.",
            },
            "rule-sudo": {
                "id": "rule-sudo",
                "name": "Unauthorized Privilege Escalation",
                "severity": "high",
                "pattern": "not in sudoers",
                "mitre_technique": "T1548.003",
                "enabled": True,
                "description": "Alerts when an unauthorized user invokes sudo.",
            },
        }
        self.iocs = {
            "ioc-001": {
                "id": "ioc-001",
                "ioc_type": "ipv4",
                "value": "198.51.100.24",
                "confidence": 0.94,
                "severity": "high",
                "source": "otx-feed",
                "tags": ["scanner", "ssh", "botnet"],
                "description": "Known SSH brute-force origin.",
                "first_seen": now,
                "last_seen": now,
            },
            "ioc-002": {
                "id": "ioc-002",
                "ioc_type": "domain",
                "value": "c2-relay.example.invalid",
                "confidence": 0.91,
                "severity": "critical",
                "source": "internal-honeypot",
                "tags": ["c2", "dns-tunnel"],
                "description": "Observed DNS tunneling command-and-control domain.",
                "first_seen": now,
                "last_seen": now,
            },
            "ioc-003": {
                "id": "ioc-003",
                "ioc_type": "sha256",
                "value": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                "confidence": 0.62,
                "severity": "low",
                "source": "sandbox",
                "tags": ["hash", "benign-sample"],
                "description": "Reference SHA-256 fixture hash for lookup verification.",
                "first_seen": now,
                "last_seen": now,
            },
        }
        self.findings = {
            "fnd-001": {
                "id": "fnd-001",
                "title": "Hardcoded API token in legacy integration script",
                "scanner": "secret-scan",
                "severity": "critical",
                "status": "open",
                "file_path": "scripts/sync_legacy.py",
                "line": 42,
                "cwe": "CWE-798",
                "cvss_score": 9.1,
                "remediation": "Move token into environment/vault secret manager and rotate immediately.",
                "created_at": now,
            },
            "fnd-002": {
                "id": "fnd-002",
                "title": "Potential SQL injection via string formatting",
                "scanner": "sast",
                "severity": "high",
                "status": "triaged",
                "file_path": "src/aisip/legacy_query.py",
                "line": 88,
                "cwe": "CWE-89",
                "cvss_score": 8.6,
                "remediation": "Use parameterized SQL queries or ORM bind parameters.",
                "created_at": now,
            },
            "fnd-003": {
                "id": "fnd-003",
                "title": "Outdated transitive XML library vulnerability",
                "scanner": "sbom",
                "severity": "medium",
                "status": "open",
                "file_path": "requirements.lock",
                "line": None,
                "cwe": "CWE-611",
                "cvss_score": 6.5,
                "remediation": "Upgrade vulnerable dependency and disable external entity resolution.",
                "created_at": now,
            },
        }
        self.compliance = {
            "SOC2": {
                "CC6.1": {
                    "control_id": "CC6.1",
                    "framework": "SOC2",
                    "title": "Logical and Physical Access Controls",
                    "status": "compliant",
                    "evidence": "RBAC and MFA enforced across production services.",
                    "updated_at": now,
                },
                "CC7.2": {
                    "control_id": "CC7.2",
                    "framework": "SOC2",
                    "title": "System Monitoring and Anomaly Detection",
                    "status": "compliant",
                    "evidence": "Automated syslog/CEF ingestion and Sigma rules active.",
                    "updated_at": now,
                },
                "CC7.3": {
                    "control_id": "CC7.3",
                    "framework": "SOC2",
                    "title": "Evaluation of Security Events",
                    "status": "partial",
                    "evidence": "On-call alert triage automation in rollout.",
                    "updated_at": now,
                },
            },
            "NIST-CSF": {
                "DE.CM-1": {
                    "control_id": "DE.CM-1",
                    "framework": "NIST-CSF",
                    "title": "Network Monitoring",
                    "status": "compliant",
                    "evidence": "Centralized flow and DNS anomaly telemetry enabled.",
                    "updated_at": now,
                },
                "RS.RP-1": {
                    "control_id": "RS.RP-1",
                    "framework": "NIST-CSF",
                    "title": "Response Plan Execution",
                    "status": "compliant",
                    "evidence": "Automated incident playbooks tested quarterly.",
                    "updated_at": now,
                },
                "PR.DS-1": {
                    "control_id": "PR.DS-1",
                    "framework": "NIST-CSF",
                    "title": "Data-at-Rest Protection",
                    "status": "non_compliant",
                    "evidence": "Legacy archive bucket awaiting KMS rotation.",
                    "updated_at": now,
                },
            },
            "ISO27001": {
                "A.12.4.1": {
                    "control_id": "A.12.4.1",
                    "framework": "ISO27001",
                    "title": "Event Logging",
                    "status": "compliant",
                    "evidence": "Structured audit records retained for 365 days.",
                    "updated_at": now,
                },
                "A.14.2.5": {
                    "control_id": "A.14.2.5",
                    "framework": "ISO27001",
                    "title": "Secure System Engineering Principles",
                    "status": "partial",
                    "evidence": "SAST and SBOM scanning enabled in CI; DAST pending.",
                    "updated_at": now,
                },
            },
        }

    def uptime_seconds(self) -> float:
        return max(0.0, time.time() - self.started_at)


_DEFAULT_STORE = InMemoryStore(seed=True)


def get_default_store() -> InMemoryStore:
    """Return the process-wide default `InMemoryStore`."""
    return _DEFAULT_STORE


def create_app(
    store: Optional[InMemoryStore] = None,
    api_key: Optional[str] = None,
    cors_origins: Optional[List[str]] = None,
    rate_limit_rps: float = 50.0,
    rate_limit_burst: int = 100,
    enable_rate_limit: bool = True,
) -> FastAPI:
    """Create and configure a FastAPI application instance.

    Raises `ImportError` if FastAPI is not installed.
    """
    if not HAS_FASTAPI:
        raise ImportError(
            "FastAPI is required to run the AISIP HTTP server. "
            "Install optional dependencies with: pip install 'aisip[api]'"
        )

    active_store = store if store is not None else get_default_store()
    origins = cors_origins or [
        origin.strip()
        for origin in os.getenv("AISIP_CORS_ORIGINS", "http://localhost:5173,http://localhost:3000").split(",")
        if origin.strip()
    ]

    application = FastAPI(
        title=APP_TITLE,
        version=APP_VERSION,
        description=(
            "Unified REST API for SOC alert triage, log ingestion, threat intelligence "
            "IOC lookup, AppSec findings, and compliance scorecards."
        ),
        docs_url="/docs",
        redoc_url="/redoc",
    )
    application.state.store = active_store
    application.state.audit_logger = active_store.audit_logger

    # Register middleware (outermost runs first on incoming request).
    application.add_middleware(SecurityHeadersMiddleware)
    application.add_middleware(
        RequestContextMiddleware,
        audit_logger=active_store.audit_logger,
    )
    if enable_rate_limit:
        application.add_middleware(
            RateLimitMiddleware,
            limiter=RateLimiter(requests_per_second=rate_limit_rps, burst=rate_limit_burst),
        )
    auth = APIKeyAuth(api_key=api_key)
    if auth.enabled:
        application.add_middleware(APIKeyMiddleware, auth=auth)
    application.add_middleware(
        CORSMiddleware,
        allow_origins=origins,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["*"],
    )

    @application.exception_handler(KeyError)
    async def handle_not_found(_request: Request, exc: KeyError) -> JSONResponse:
        return JSONResponse(
            status_code=404,
            content={"error": "not_found", "detail": str(exc).strip("'")},
        )

    @application.exception_handler(ValueError)
    async def handle_bad_request(_request: Request, exc: ValueError) -> JSONResponse:
        return JSONResponse(
            status_code=400,
            content={"error": "bad_request", "detail": str(exc)},
        )

    @application.exception_handler(Exception)
    async def handle_internal_error(request: Request, exc: Exception) -> JSONResponse:
        logger.exception("Unhandled error on %s %s: %s", request.method, request.url.path, exc)
        return JSONResponse(
            status_code=500,
            content={"error": "internal_server_error", "detail": "An unexpected error occurred."},
        )

    @application.get("/health", tags=["system"])
    async def health() -> Dict[str, Any]:
        return {
            "status": "ok",
            "service": "aisip-api",
            "version": APP_VERSION,
            "uptime_seconds": round(active_store.uptime_seconds(), 2),
        }

    @application.get("/ready", tags=["system"])
    async def ready() -> Dict[str, Any]:
        with active_store.lock:
            counts = {
                "alerts": len(active_store.alerts),
                "rules": len(active_store.rules),
                "iocs": len(active_store.iocs),
                "findings": len(active_store.findings),
                "frameworks": len(active_store.compliance),
            }
        return {"status": "ready", "version": APP_VERSION, "counts": counts}

    @application.get("/api/v1/status", tags=["system"])
    async def api_status() -> Dict[str, Any]:
        with active_store.lock:
            return {
                "status": "ok",
                "version": APP_VERSION,
                "auth_enabled": auth.enabled,
                "uptime_seconds": round(active_store.uptime_seconds(), 2),
                "requests_logged": len(active_store.audit_logger),
                "alerts": len(active_store.alerts),
                "rules": len(active_store.rules),
                "iocs": len(active_store.iocs),
                "findings": len(active_store.findings),
                "frameworks": list(active_store.compliance.keys()),
            }

    @application.get("/api/v1/audit/requests", tags=["system"])
    async def recent_audit_requests(limit: int = 50) -> Dict[str, Any]:
        safe_limit = max(1, min(limit, 500))
        entries = [entry.to_dict() for entry in active_store.audit_logger.recent(safe_limit)]
        return {"items": entries, "total": len(entries)}

    # Mount domain routers.
    from aisip.api import routes_alerts, routes_intel

    if getattr(routes_alerts, "router", None) is not None:
        application.include_router(routes_alerts.router)
    if getattr(routes_intel, "router", None) is not None:
        application.include_router(routes_intel.router)

    return application


app: Optional[FastAPI] = create_app() if HAS_FASTAPI else None
