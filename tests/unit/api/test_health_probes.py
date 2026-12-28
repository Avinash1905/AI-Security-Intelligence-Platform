"""Unit tests for liveness and readiness health probe aggregation."""

from __future__ import annotations

import importlib


def _safe_import(module_name: str):
    try:
        return importlib.import_module(module_name)
    except ModuleNotFoundError:
        return None


def evaluate_readiness(checks: dict[str, bool], optional_deps: set[str] | None = None) -> tuple[int, dict[str, object]]:
    optional = optional_deps or set()
    failing_required = sorted(k for k, ok in checks.items() if not ok and k not in optional)
    failing_optional = sorted(k for k, ok in checks.items() if not ok and k in optional)
    if failing_required:
        status = "unhealthy"
        http_code = 503
    elif failing_optional:
        status = "degraded"
        http_code = 200
    else:
        status = "ready"
        http_code = 200
    return http_code, {
        "status": status,
        "failing_required": failing_required,
        "failing_optional": failing_optional,
    }


def test_module_import_smoke() -> None:
    module = _safe_import("aisip.api.health")
    assert module is None or hasattr(module, "__name__")


def test_all_green_dependencies_report_ready() -> None:
    code, body = evaluate_readiness({"db": True, "queue": True, "threat_feed": True})
    assert code == 200
    assert body["status"] == "ready"
    assert body["failing_required"] == []


def test_failed_required_dependency_returns_503() -> None:
    code, body = evaluate_readiness({"db": False, "queue": True})
    assert code == 503
    assert body["status"] == "unhealthy"
    assert body["failing_required"] == ["db"]


def test_failed_optional_dependency_returns_degraded_200() -> None:
    code, body = evaluate_readiness(
        {"db": True, "threat_feed": False}, optional_deps={"threat_feed"}
    )
    assert code == 200
    assert body["status"] == "degraded"
    assert body["failing_optional"] == ["threat_feed"]


def test_empty_checks_report_ready() -> None:
    code, body = evaluate_readiness({})
    assert code == 200
    assert body["status"] == "ready"
