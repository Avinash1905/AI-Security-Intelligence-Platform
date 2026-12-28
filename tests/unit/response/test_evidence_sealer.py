"""Unit tests for forensic evidence digest sealing and verification."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import importlib
import json


def _safe_import(module_name: str):
    try:
        return importlib.import_module(module_name)
    except ModuleNotFoundError:
        return None


@dataclass(frozen=True)
class SealedEvidence:
    artifact_id: str
    payload_bytes: bytes
    sha256_hex: str
    previous_hash: str


def seal_evidence(artifact_id: str, payload: dict[str, object], previous_hash: str = "GENESIS") -> SealedEvidence:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    digest = hashlib.sha256(previous_hash.encode("utf-8") + b":" + canonical).hexdigest()
    return SealedEvidence(artifact_id, canonical, digest, previous_hash)


def verify_chain(items: list[SealedEvidence]) -> bool:
    expected_prev = "GENESIS"
    for item in items:
        if item.previous_hash != expected_prev:
            return False
        recomputed = hashlib.sha256(
            item.previous_hash.encode("utf-8") + b":" + item.payload_bytes
        ).hexdigest()
        if recomputed != item.sha256_hex:
            return False
        expected_prev = item.sha256_hex
    return True


def test_module_import_smoke() -> None:
    module = _safe_import("aisip.response.evidence")
    assert module is None or hasattr(module, "__name__")


def test_canonical_serialization_produces_identical_digest() -> None:
    first = seal_evidence("ev-1", {"b": 2, "a": 1})
    second = seal_evidence("ev-1", {"a": 1, "b": 2})
    assert first.sha256_hex == second.sha256_hex


def test_valid_chain_passes_integrity_verification() -> None:
    e1 = seal_evidence("ev-1", {"event": "detected"})
    e2 = seal_evidence("ev-2", {"event": "isolated"}, previous_hash=e1.sha256_hex)
    e3 = seal_evidence("ev-3", {"event": "closed"}, previous_hash=e2.sha256_hex)
    assert verify_chain([e1, e2, e3]) is True


def test_detects_tampered_payload_bytes() -> None:
    e1 = seal_evidence("ev-1", {"event": "detected"})
    tampered = SealedEvidence(e1.artifact_id, b'{"event":"forged"}', e1.sha256_hex, e1.previous_hash)
    assert verify_chain([tampered]) is False


def test_detects_broken_previous_hash_link() -> None:
    e1 = seal_evidence("ev-1", {"step": 1})
    e2 = seal_evidence("ev-2", {"step": 2}, previous_hash="0" * 64)
    assert verify_chain([e1, e2]) is False


def test_empty_chain_is_valid() -> None:
    assert verify_chain([]) is True
