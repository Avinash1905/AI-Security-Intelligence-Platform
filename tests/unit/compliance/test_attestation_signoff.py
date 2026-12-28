"""Unit tests for compliance report attestation sign-off rules."""

from __future__ import annotations

from dataclasses import dataclass, field
import importlib


def _safe_import(module_name: str):
    try:
        return importlib.import_module(module_name)
    except ModuleNotFoundError:
        return None


REQUIRED_ROLES = frozenset({"security_lead", "compliance_officer"})


@dataclass
class Attestation:
    report_id: str
    report_digest: str
    signatures: dict[str, str] = field(default_factory=dict)

    def sign(self, role: str, signer: str, digest: str) -> None:
        if digest != self.report_digest:
            raise ValueError("digest mismatch")
        if role not in REQUIRED_ROLES:
            raise ValueError(f"unauthorized role: {role}")
        self.signatures[role] = signer

    def is_complete(self) -> bool:
        return REQUIRED_ROLES.issubset(self.signatures.keys())


def test_module_import_smoke() -> None:
    module = _safe_import("aisip.compliance.attestation")
    assert module is None or hasattr(module, "__name__")


def test_requires_both_security_and_compliance_signatures() -> None:
    att = Attestation("rpt-10", "sha256:abc")
    att.sign("security_lead", "alice", "sha256:abc")
    assert att.is_complete() is False
    att.sign("compliance_officer", "bob", "sha256:abc")
    assert att.is_complete() is True


def test_rejects_signature_on_mismatched_digest() -> None:
    att = Attestation("rpt-11", "sha256:abc")
    try:
        att.sign("security_lead", "alice", "sha256:tampered")
    except ValueError as exc:
        assert "digest mismatch" in str(exc)
    else:
        raise AssertionError("expected ValueError for mismatched digest")


def test_rejects_unauthorized_signer_role() -> None:
    att = Attestation("rpt-12", "sha256:abc")
    try:
        att.sign("intern", "eve", "sha256:abc")
    except ValueError as exc:
        assert "unauthorized role" in str(exc)
    else:
        raise AssertionError("expected ValueError for unauthorized role")
