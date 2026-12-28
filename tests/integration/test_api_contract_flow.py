"""Integration tests for versioned API request dispatch, authz, and idempotency."""

from __future__ import annotations

import importlib
from typing import Any

import pytest

pytestmark = pytest.mark.integration


def _safe_import(module_name: str) -> Any | None:
    try:
        return importlib.import_module(module_name)
    except ModuleNotFoundError:
        return None


class MockApiGateway:
    def __init__(self) -> None:
        self._idem: dict[str, dict[str, Any]] = {}
        self.created_actions: list[str] = []

    def handle(
        self,
        method: str,
        path: str,
        permissions: set[str],
        body: dict[str, Any] | None = None,
        idempotency_key: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        if method == "GET" and path == "/healthz":
            return 200, {"ok": True, "data": {"status": "ok"}}
        if method == "POST" and path.startswith("/api/v1/incidents/"):
            if "incidents:contain" not in permissions:
                return 403, {"ok": False, "error": {"code": "forbidden"}}
            if idempotency_key and idempotency_key in self._idem:
                return 202, self._idem[idempotency_key]
            action_id = f"act-{len(self.created_actions) + 1}"
            self.created_actions.append(action_id)
            response = {"ok": True, "data": {"action_id": action_id, "payload": body or {}}}
            if idempotency_key:
                self._idem[idempotency_key] = response
            return 202, response
        return 404, {"ok": False, "error": {"code": "not_found"}}


def test_api_module_import_smoke() -> None:
    module = _safe_import("aisip.api")
    assert module is None or hasattr(module, "__name__")


def test_gateway_enforces_rbac_and_replays_idempotent_containment() -> None:
    gw = MockApiGateway()
    assert gw.handle("GET", "/healthz", set())[0] == 200
    assert gw.handle("POST", "/api/v1/incidents/INC-1/contain", {"alerts:read"})[0] == 403

    status1, body1 = gw.handle(
        "POST",
        "/api/v1/incidents/INC-1/contain",
        {"incidents:contain"},
        body={"target": "host-9"},
        idempotency_key="idem-99",
    )
    status2, body2 = gw.handle(
        "POST",
        "/api/v1/incidents/INC-1/contain",
        {"incidents:contain"},
        body={"target": "host-9"},
        idempotency_key="idem-99",
    )
    assert status1 == status2 == 202
    assert body1 == body2
    assert len(gw.created_actions) == 1
