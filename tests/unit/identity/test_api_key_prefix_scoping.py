"""Unit tests for API key environment prefix parsing and scope validation."""

from __future__ import annotations

import importlib
import re

import pytest

KEY_FORMAT_RE = re.compile(r"^aisip_(live|test)_[a-z0-9]{8}_[a-zA-Z0-9]{24,}$")


def parse_api_key_metadata(token: str) -> tuple[dict[str, str] | None, str]:
    """Extract environment and key ID from a synthetic structured API key format."""
    if not KEY_FORMAT_RE.match(token):
        return None, "invalid_format"
    _, env, key_id, _ = token.split("_", 3)
    return {"environment": env, "key_id": key_id}, "ok"


def is_key_allowed_for_env(token: str, target_env: str) -> bool:
    """Prevent test keys from authenticating live requests and vice versa."""
    meta, status = parse_api_key_metadata(token)
    if status != "ok" or meta is None:
        return False
    return meta["environment"] == target_env


def test_module_smoke_import() -> None:
    try:
        mod = importlib.import_module("aisip.identity.api_keys")
    except ImportError:
        pytest.skip("aisip.identity.api_keys not installed in isolated run")
    assert hasattr(mod, "__name__")


def test_valid_live_and_test_keys_parse() -> None:
    live_key = "aisip_live_ab12cd34_" + ("x" * 24)
    test_key = "aisip_test_ef56gh78_" + ("y" * 24)
    assert parse_api_key_metadata(live_key) == (
        {"environment": "live", "key_id": "ab12cd34"},
        "ok",
    )
    assert is_key_allowed_for_env(live_key, "live")
    assert not is_key_allowed_for_env(test_key, "live")
    assert is_key_allowed_for_env(test_key, "test")


@pytest.mark.parametrize(
    "bad_token",
    [
        "",
        "aisip_stage_ab12cd34_" + ("z" * 24),
        "aisip_live_short_" + ("z" * 24),
        "aisip_live_ab12cd34_tooshort",
        "other_live_ab12cd34_" + ("z" * 24),
    ],
)
def test_malformed_or_unknown_env_keys_rejected(bad_token: str) -> None:
    meta, status = parse_api_key_metadata(bad_token)
    assert meta is None
    assert status == "invalid_format"
    assert not is_key_allowed_for_env(bad_token, "live")
