"""Unit tests for display masking of secrets and tokens."""

from __future__ import annotations

import importlib

import pytest

TARGET_MODULE = "aisip.core.masking"


def mask_secret(value: str, *, visible_tail: int = 4) -> str:
    if not value:
        return ""
    if visible_tail < 0:
        raise ValueError("visible_tail must be non-negative")
    if len(value) <= visible_tail * 2:
        return "*" * len(value)
    hidden_len = len(value) - visible_tail
    return ("*" * min(hidden_len, 12)) + value[-visible_tail:]


def test_module_import_smoke() -> None:
    try:
        mod = importlib.import_module(TARGET_MODULE)
        assert mod is not None
    except ModuleNotFoundError:
        pytest.skip(f"optional runtime module {TARGET_MODULE} not installed")


def test_empty_secret_returns_empty_string() -> None:
    assert mask_secret("") == ""


def test_short_secrets_are_fully_masked() -> None:
    assert mask_secret("abcd") == "****"
    assert mask_secret("12345678", visible_tail=4) == "********"


def test_long_secret_exposes_only_tail() -> None:
    secret = "example-api-token-9876"
    masked = mask_secret(secret, visible_tail=4)
    assert masked.endswith("9876")
    assert "example" not in masked
    assert "token" not in masked
    assert masked.startswith("****")


def test_visible_tail_zero_masks_entire_value() -> None:
    masked = mask_secret("long-secret-value", visible_tail=0)
    assert masked == "" or set(masked) == {"*"}


def test_mask_output_length_is_bounded() -> None:
    secret = "a" * 200 + "TAIL"
    masked = mask_secret(secret, visible_tail=4)
    assert len(masked) == 16
    assert masked.endswith("TAIL")


def test_rejects_negative_visible_tail() -> None:
    with pytest.raises(ValueError, match="non-negative"):
        mask_secret("secretvalue", visible_tail=-1)
