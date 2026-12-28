"""Unit tests for canonical identity principal modeling and normalization."""

from __future__ import annotations

from dataclasses import dataclass
import importlib
import re

import pytest

VALID_TYPES = frozenset({"human", "service", "workload", "federated"})
ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{1,62}[a-z0-9]$")


@dataclass(frozen=True)
class Principal:
    principal_id: str
    principal_type: str
    tenant_id: str
    email: str | None = None
    groups: frozenset[str] = frozenset()


def normalize_principal(
    principal_id: str,
    principal_type: str,
    tenant_id: str,
    *,
    email: str | None = None,
    groups: list[str] | tuple[str, ...] = (),
) -> Principal:
    """Validate and canonicalize principal attributes for downstream identity checks."""
    pid = principal_id.strip().lower()
    ptype = principal_type.strip().lower()
    tid = tenant_id.strip().lower()
    if ptype not in VALID_TYPES:
        raise ValueError(f"unsupported principal_type: {ptype}")
    if not ID_RE.match(pid):
        raise ValueError(f"invalid principal_id: {pid}")
    if not ID_RE.match(tid):
        raise ValueError(f"invalid tenant_id: {tid}")
    norm_email = email.strip().lower() if email else None
    if ptype == "human" and (norm_email is None or "@" not in norm_email):
        raise ValueError("human principals require a valid email")
    norm_groups = frozenset(g.strip().lower() for g in groups if g.strip())
    return Principal(
        principal_id=pid,
        principal_type=ptype,
        tenant_id=tid,
        email=norm_email,
        groups=norm_groups,
    )


def principal_urn(p: Principal) -> str:
    """Format a deterministic URN identifier for audit log correlation."""
    return f"urn:aisip:{p.tenant_id}:{p.principal_type}:{p.principal_id}"


def test_module_smoke_import() -> None:
    try:
        mod = importlib.import_module("aisip.identity.principals")
    except ImportError:
        pytest.skip("aisip.identity.principals not installed in isolated run")
    assert mod is not None


def test_human_principal_normalization_is_canonical() -> None:
    p = normalize_principal(
        "  Alice.Smith ",
        "HUMAN",
        " Org-Prod ",
        email=" Alice.Smith@Example.COM ",
        groups=[" Admins ", "admins", "", "SecOps"],
    )
    assert p.principal_id == "alice.smith"
    assert p.principal_type == "human"
    assert p.tenant_id == "org-prod"
    assert p.email == "alice.smith@example.com"
    assert p.groups == frozenset({"admins", "secops"})
    assert principal_urn(p) == "urn:aisip:org-prod:human:alice.smith"


def test_service_principal_allows_missing_email() -> None:
    p = normalize_principal("ci-runner-01", "service", "tenant-a")
    assert p.email is None
    assert p.groups == frozenset()


@pytest.mark.parametrize(
    "ptype,email",
    [
        ("unknown", "a@b.com"),
        ("human", None),
        ("human", "not-an-email"),
    ],
)
def test_invalid_principal_attributes_raise(ptype: str, email: str | None) -> None:
    with pytest.raises(ValueError):
        normalize_principal("user-1", ptype, "tenant-a", email=email)
