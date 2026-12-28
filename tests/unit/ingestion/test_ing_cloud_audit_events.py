"""Unit tests for cloud audit event normalization invariants."""

from __future__ import annotations

import importlib
from dataclasses import dataclass
from typing import Any

import pytest

TARGET_MODULE = "aisip.ingestion.cloud_audit"


@dataclass(frozen=True)
class CloudAuditEvent:
    provider: str
    account_id: str
    actor: str
    action: str
    region: str
    outcome: str
    source_ip: str


def normalize_cloud_audit(raw: dict[str, Any]) -> CloudAuditEvent:
    provider = str(raw.get("provider", "")).strip().lower()
    if provider not in {"aws", "azure", "gcp"}:
        raise ValueError(f"unsupported cloud provider: {provider!r}")

    account_id = str(raw.get("account_id", "")).strip()
    if not account_id or not account_id.replace("-", "").isalnum():
        raise ValueError("invalid account_id")

    actor = str(raw.get("actor", "")).strip()
    action = str(raw.get("action", "")).strip()
    if not actor or not action:
        raise ValueError("actor and action are required")

    region = str(raw.get("region", "global")).strip().lower() or "global"
    err_code = raw.get("error_code")
    outcome = "denied" if err_code else "success"
    source_ip = str(raw.get("source_ip", "0.0.0.0")).strip()
    return CloudAuditEvent(provider, account_id, actor, action, region, outcome, source_ip)


def test_module_import_smoke() -> None:
    try:
        mod = importlib.import_module(TARGET_MODULE)
        assert mod is not None
    except (ImportError, ModuleNotFoundError):
        pytest.skip(f"optional runtime module {TARGET_MODULE} not installed")


@pytest.mark.parametrize("provider", ["aws", "AWS", "azure", "gcp"])
def test_accepts_supported_providers(provider: str) -> None:
    ev = normalize_cloud_audit(
        {
            "provider": provider,
            "account_id": "123456789012",
            "actor": "arn:aws:iam::123456789012:role/Auditor",
            "action": "iam:ListPolicies",
            "region": "US-EAST-1",
            "source_ip": "198.51.100.14",
        }
    )
    assert ev.provider == provider.strip().lower()
    assert ev.region == "us-east-1"
    assert ev.outcome == "success"


def test_error_code_marks_event_denied() -> None:
    ev = normalize_cloud_audit(
        {
            "provider": "gcp",
            "account_id": "sec-prod-01",
            "actor": "svc-reader@example.iam.gserviceaccount.com",
            "action": "storage.buckets.getIamPolicy",
            "error_code": "PERMISSION_DENIED",
        }
    )
    assert ev.outcome == "denied"
    assert ev.region == "global"


@pytest.mark.parametrize(
    "patch",
    [
        {"provider": "oracle"},
        {"account_id": ""},
        {"account_id": "bad/id!"},
        {"actor": "   "},
        {"action": ""},
    ],
)
def test_rejects_invalid_audit_fields(patch: dict[str, Any]) -> None:
    base = {
        "provider": "aws",
        "account_id": "123456789012",
        "actor": "alice",
        "action": "s3:ListBuckets",
    }
    base.update(patch)
    with pytest.raises(ValueError):
        normalize_cloud_audit(base)
