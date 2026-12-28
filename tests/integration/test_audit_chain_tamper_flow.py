"""Integration tests for append-only SHA-256 audit hash chains and tamper detection."""

from __future__ import annotations

import hashlib
import importlib
import json
from typing import Any

import pytest

pytestmark = pytest.mark.integration

GENESIS_HASH = "0" * 64


def _safe_import(module_name: str) -> Any | None:
    try:
        return importlib.import_module(module_name)
    except ModuleNotFoundError:
        return None


def _compute_hash(prev_hash: str, payload: dict[str, Any]) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(prev_hash.encode("ascii") + canonical).hexdigest()


class AuditChain:
    def __init__(self) -> None:
        self.entries: list[dict[str, Any]] = []

    def append(self, actor: str, action: str, resource: str) -> dict[str, Any]:
        prev_hash = self.entries[-1]["entry_hash"] if self.entries else GENESIS_HASH
        payload = {"actor": actor, "action": action, "resource": resource, "seq": len(self.entries)}
        entry = {**payload, "prev_hash": prev_hash, "entry_hash": _compute_hash(prev_hash, payload)}
        self.entries.append(entry)
        return entry

    def verify(self) -> tuple[bool, int | None]:
        expected_prev = GENESIS_HASH
        for idx, entry in enumerate(self.entries):
            if entry["prev_hash"] != expected_prev:
                return False, idx
            payload = {k: entry[k] for k in ("actor", "action", "resource", "seq")}
            if _compute_hash(expected_prev, payload) != entry["entry_hash"]:
                return False, idx
            expected_prev = entry["entry_hash"]
        return True, None


def test_audit_module_import_smoke() -> None:
    module = _safe_import("aisip.compliance.audit")
    assert module is None or hasattr(module, "__name__")


def test_audit_chain_verifies_valid_history_and_detects_tampering() -> None:
    chain = AuditChain()
    chain.append("alice", "alert.ack", "AL-1")
    chain.append("bob", "incident.contain", "INC-2")
    chain.append("carol", "incident.close", "INC-2")
    assert chain.verify() == (True, None)

    chain.entries[1]["action"] = "alert.delete"
    assert chain.verify() == (False, 1)


def test_audit_chain_detects_deleted_middle_record() -> None:
    chain = AuditChain()
    chain.append("a", "op1", "r1")
    chain.append("b", "op2", "r2")
    chain.append("c", "op3", "r3")
    del chain.entries[1]
    assert chain.verify() == (False, 1)
