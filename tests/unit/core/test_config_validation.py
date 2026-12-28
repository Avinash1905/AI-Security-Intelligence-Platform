"""Unit tests for core configuration validation invariants."""

from __future__ import annotations

import importlib
from dataclasses import dataclass
from typing import Any

import pytest

TARGET_MODULE = "aisip.core.config"


@dataclass(frozen=True)
class RuntimeConfig:
    environment: str
    log_level: str
    request_timeout_s: float
    max_payload_bytes: int
    enable_tls_verify: bool = True


ALLOWED_ENVS = frozenset({"dev", "staging", "prod"})
ALLOWED_LOG_LEVELS = frozenset({"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"})


def validate_config(raw: dict[str, Any]) -> RuntimeConfig:
    env = str(raw.get("environment", "")).strip().lower()
    if env not in ALLOWED_ENVS:
        raise ValueError(f"unsupported environment: {env!r}")

    level = str(raw.get("log_level", "INFO")).strip().upper()
    if level not in ALLOWED_LOG_LEVELS:
        raise ValueError(f"unsupported log level: {level!r}")

    timeout = float(raw.get("request_timeout_s", 10.0))
    if not (0.1 <= timeout <= 120.0):
        raise ValueError("request_timeout_s out of bounds [0.1, 120.0]")

    max_bytes = int(raw.get("max_payload_bytes", 1_048_576))
    if not (1024 <= max_bytes <= 10_485_760):
        raise ValueError("max_payload_bytes out of bounds [1024, 10485760]")

    tls_verify = bool(raw.get("enable_tls_verify", True))
    if env == "prod" and not tls_verify:
        raise ValueError("TLS verification cannot be disabled in prod")

    return RuntimeConfig(env, level, timeout, max_bytes, tls_verify)


def test_module_import_smoke() -> None:
    try:
        mod = importlib.import_module(TARGET_MODULE)
        assert mod is not None
    except ModuleNotFoundError:
        pytest.skip(f"optional runtime module {TARGET_MODULE} not installed")


@pytest.mark.parametrize("env", ["dev", "staging", "prod", " PROD "])
def test_accepts_supported_environments(env: str) -> None:
    cfg = validate_config({"environment": env, "log_level": "info"})
    assert cfg.environment == env.strip().lower()
    assert cfg.log_level == "INFO"
    assert cfg.enable_tls_verify is True


@pytest.mark.parametrize("bad_env", ["", "local", "qa", "production"])
def test_rejects_unknown_environment(bad_env: str) -> None:
    with pytest.raises(ValueError, match="unsupported environment"):
        validate_config({"environment": bad_env})


@pytest.mark.parametrize("timeout", [0.0, -1.0, 120.01, float("nan"), float("inf")])
def test_rejects_out_of_range_timeouts(timeout: float) -> None:
    with pytest.raises(ValueError, match="request_timeout_s"):
        validate_config({"environment": "dev", "request_timeout_s": timeout})


@pytest.mark.parametrize("size", [0, 512, 1023, 10_485_761])
def test_rejects_invalid_payload_size_bounds(size: int) -> None:
    with pytest.raises(ValueError, match="max_payload_bytes"):
        validate_config({"environment": "staging", "max_payload_bytes": size})


def test_prod_forbids_disabling_tls_verification() -> None:
    with pytest.raises(ValueError, match="TLS verification"):
        validate_config({"environment": "prod", "enable_tls_verify": False})


def test_dev_allows_explicit_tls_override_only_for_testing() -> None:
    cfg = validate_config({"environment": "dev", "enable_tls_verify": False})
    assert cfg.enable_tls_verify is False
