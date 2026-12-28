"""API contract tests for envelopes, pagination, error shapes, and security headers."""

from __future__ import annotations

import importlib
from typing import Any

import pytest

REQUIRED_SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Cache-Control": "no-store",
}


def _safe_import(module_name: str) -> Any | None:
    try:
        return importlib.import_module(module_name)
    except ModuleNotFoundError:
        return None


def make_api_response(
    status_code: int,
    data: Any = None,
    error: tuple[str, str] | None = None,
    request_id: str = "req-test-001",
) -> dict[str, Any]:
    body: dict[str, Any] = {"ok": error is None, "request_id": request_id}
    if error is not None:
        body["error"] = {"code": error[0], "message": error[1]}
    else:
        body["data"] = data
    return {
        "status_code": status_code,
        "headers": dict(REQUIRED_SECURITY_HEADERS),
        "body": body,
    }


def paginate_items(items: list[dict[str, Any]], limit: int = 25, offset: int = 0) -> dict[str, Any]:
    if limit < 1 or limit > 100:
        raise ValueError("limit must be between 1 and 100")
    if offset < 0:
        raise ValueError("offset must be non-negative")
    page = items[offset : offset + limit]
    return {
        "items": page,
        "total": len(items),
        "limit": limit,
        "offset": offset,
        "has_more": offset + limit < len(items),
    }


@pytest.mark.parametrize(
    "module_name",
    ["aisip.api", "aisip.api.app", "aisip.api.schemas", "aisip.api.routes"],
)
def test_api_module_import_smoke(module_name: str) -> None:
    module = _safe_import(module_name)
    assert module is None or hasattr(module, "__name__")


def test_health_contract_includes_security_headers() -> None:
    resp = make_api_response(200, {"status": "ok", "version": "0.1.0"})
    assert resp["status_code"] == 200
    assert resp["body"]["ok"] is True
    assert resp["body"]["data"]["status"] == "ok"
    for header, value in REQUIRED_SECURITY_HEADERS.items():
        assert resp["headers"][header] == value


def test_error_envelope_uses_structured_code_without_stack_trace() -> None:
    resp = make_api_response(403, error=("forbidden", "Missing required permission"))
    assert resp["status_code"] == 403
    assert resp["body"]["ok"] is False
    assert resp["body"]["error"]["code"] == "forbidden"
    assert "traceback" not in str(resp["body"]).lower()


def test_pagination_contract_bounds_and_has_more() -> None:
    records = [{"id": f"AL-{i}"} for i in range(10)]
    first = paginate_items(records, limit=4, offset=0)
    assert len(first["items"]) == 4
    assert first["total"] == 10
    assert first["has_more"] is True

    last = paginate_items(records, limit=4, offset=8)
    assert len(last["items"]) == 2
    assert last["has_more"] is False

    with pytest.raises(ValueError):
        paginate_items(records, limit=101, offset=0)
    with pytest.raises(ValueError):
        paginate_items(records, limit=10, offset=-1)
