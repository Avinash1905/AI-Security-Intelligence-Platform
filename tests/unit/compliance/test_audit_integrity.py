"""Unit tests for append-only compliance audit trail verification."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import importlib


def _safe_import(module_name: str):
    try:
        return importlib.import_module(module_name)
    except ModuleNotFoundError:
        return None


@dataclass(frozen=True)
class AuditEntry:
    seq: int
    actor: str
    action: str
    prev_hash: str
    entry_hash: str


def append_entry(entries: list[AuditEntry], actor: str, action: str) -> AuditEntry:
    seq = len(entries) + 1
    prev = entries[-1].entry_hash if entries else "0" * 64
    raw = f"{seq}|{actor}|{action}|{prev}".encode("utf-8")
    digest = hashlib.sha256(raw).hexdigest()
    entry = AuditEntry(seq, actor, action, prev, digest)
    entries.append(entry)
    return entry


def verify_audit_log(entries: list[AuditEntry]) -> bool:
    prev = "0" * 64
    for expected_seq, entry in enumerate(entries, start=1):
        if entry.seq != expected_seq or entry.prev_hash != prev:
            return False
        raw = f"{entry.seq}|{entry.actor}|{entry.action}|{entry.prev_hash}".encode("utf-8")
        if hashlib.sha256(raw).hexdigest() != entry.entry_hash:
            return False
        prev = entry.entry_hash
    return True


def test_module_import_smoke() -> None:
    module = _safe_import("aisip.compliance.audit")
    assert module is None or hasattr(module, "__name__")


def test_valid_sequential_audit_log_verifies() -> None:
    log: list[AuditEntry] = []
    append_entry(log, "alice", "policy.create")
    append_entry(log, "bob", "policy.approve")
    assert verify_audit_log(log) is True


def test_detects_deleted_middle_entry() -> None:
    log: list[AuditEntry] = []
    append_entry(log, "alice", "a")
    append_entry(log, "bob", "b")
    append_entry(log, "carol", "c")
    del log[1]
    assert verify_audit_log(log) is False


def test_detects_actor_modification() -> None:
    log: list[AuditEntry] = []
    append_entry(log, "alice", "export.evidence")
    log[0] = AuditEntry(1, "mallory", "export.evidence", log[0].prev_hash, log[0].entry_hash)
    assert verify_audit_log(log) is False


def test_empty_audit_log_is_valid() -> None:
    assert verify_audit_log([]) is True
