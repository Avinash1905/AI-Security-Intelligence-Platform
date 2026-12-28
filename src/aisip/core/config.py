"""Typed, immutable settings and environment configuration loader for AISIP."""

from __future__ import annotations

import json
import os
import threading
from collections.abc import Mapping
from dataclasses import asdict, dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any

ENV_PREFIX = "AISIP_"
_TRUTHY = frozenset({"1", "true", "yes", "on"})
_FALSY = frozenset({"0", "false", "no", "off"})


class Environment(str, Enum):
    """Supported deployment environments."""

    DEVELOPMENT = "development"
    TESTING = "testing"
    STAGING = "staging"
    PRODUCTION = "production"


class LogLevel(str, Enum):
    """Supported structured logging levels."""

    DEBUG = "DEBUG"
    INFO = "INFO"
    WARNING = "WARNING"
    ERROR = "ERROR"
    CRITICAL = "CRITICAL"


def _parse_bool(raw: str, name: str) -> bool:
    normalized = raw.strip().lower()
    if normalized in _TRUTHY:
        return True
    if normalized in _FALSY:
        return False
    raise ValueError(f"Invalid boolean value for {name}: {raw!r}")


def _parse_int(raw: str, name: str, *, minimum: int | None = None, maximum: int | None = None) -> int:
    try:
        value = int(raw.strip())
    except ValueError as exc:
        raise ValueError(f"Invalid integer value for {name}: {raw!r}") from exc
    if minimum is not None and value < minimum:
        raise ValueError(f"{name} must be >= {minimum}, got {value}")
    if maximum is not None and value > maximum:
        raise ValueError(f"{name} must be <= {maximum}, got {value}")
    return value


def _parse_float(
    raw: str,
    name: str,
    *,
    minimum: float | None = None,
    maximum: float | None = None,
) -> float:
    try:
        value = float(raw.strip())
    except ValueError as exc:
        raise ValueError(f"Invalid float value for {name}: {raw!r}") from exc
    if minimum is not None and value < minimum:
        raise ValueError(f"{name} must be >= {minimum}, got {value}")
    if maximum is not None and value > maximum:
        raise ValueError(f"{name} must be <= {maximum}, got {value}")
    return value


def _parse_tuple(raw: str) -> tuple[str, ...]:
    items = [part.strip() for part in raw.split(",") if part.strip()]
    return tuple(items)


@dataclass(frozen=True)
class IngestionSettings:
    """Configuration for log ingestion pipelines and parser limits."""

    batch_size: int = 500
    max_event_bytes: int = 65_536
    max_clock_skew_seconds: int = 300
    max_event_age_seconds: int = 86_400
    dedup_window_seconds: int = 600
    dedup_cache_capacity: int = 50_000
    enable_enrichment: bool = True
    drop_malformed: bool = False
    allowed_sources: tuple[str, ...] = field(default_factory=tuple)

    def __post_init__(self) -> None:
        if self.batch_size < 1:
            raise ValueError("batch_size must be >= 1")
        if self.max_event_bytes < 256:
            raise ValueError("max_event_bytes must be >= 256")
        if self.max_clock_skew_seconds < 0:
            raise ValueError("max_clock_skew_seconds must be >= 0")
        if self.max_event_age_seconds < 1:
            raise ValueError("max_event_age_seconds must be >= 1")
        if self.dedup_window_seconds < 0:
            raise ValueError("dedup_window_seconds must be >= 0")
        if self.dedup_cache_capacity < 1:
            raise ValueError("dedup_cache_capacity must be >= 1")


@dataclass(frozen=True)
class DetectionSettings:
    """Configuration for correlation rules and anomaly thresholds."""

    min_alert_severity: str = "LOW"
    correlation_window_seconds: int = 300
    anomaly_zscore_threshold: float = 3.0
    max_alerts_per_minute: int = 1_000
    suppress_duplicate_alerts_seconds: int = 300

    def __post_init__(self) -> None:
        if self.correlation_window_seconds < 1:
            raise ValueError("correlation_window_seconds must be >= 1")
        if self.anomaly_zscore_threshold <= 0.0:
            raise ValueError("anomaly_zscore_threshold must be > 0")
        if self.max_alerts_per_minute < 1:
            raise ValueError("max_alerts_per_minute must be >= 1")
        if self.suppress_duplicate_alerts_seconds < 0:
            raise ValueError("suppress_duplicate_alerts_seconds must be >= 0")


@dataclass(frozen=True)
class TelemetrySettings:
    """Configuration for structured logging, metrics, and tracing."""

    log_level: LogLevel = LogLevel.INFO
    log_json: bool = True
    metrics_enabled: bool = True
    tracing_enabled: bool = True
    sample_rate: float = 1.0
    service_name: str = "aisip"

    def __post_init__(self) -> None:
        if not 0.0 <= self.sample_rate <= 1.0:
            raise ValueError("sample_rate must be between 0.0 and 1.0")
        if not self.service_name.strip():
            raise ValueError("service_name must not be empty")


@dataclass(frozen=True)
class SecuritySettings:
    """Defensive security guardrails and redaction controls."""

    redact_secrets: bool = True
    api_token: str = ""
    signing_key: str = ""
    trusted_proxies: tuple[str, ...] = field(default_factory=tuple)

    def safe_dict(self) -> dict[str, Any]:
        """Return a representation with sensitive credentials masked."""
        return {
            "redact_secrets": self.redact_secrets,
            "api_token": "***" if self.api_token else "",
            "signing_key": "***" if self.signing_key else "",
            "trusted_proxies": list(self.trusted_proxies),
        }


@dataclass(frozen=True)
class Settings:
    """Root application configuration container."""

    environment: Environment = Environment.DEVELOPMENT
    debug: bool = False
    data_dir: Path = field(default_factory=lambda: Path("data"))
    ingestion: IngestionSettings = field(default_factory=IngestionSettings)
    detection: DetectionSettings = field(default_factory=DetectionSettings)
    telemetry: TelemetrySettings = field(default_factory=TelemetrySettings)
    security: SecuritySettings = field(default_factory=SecuritySettings)

    def to_safe_dict(self) -> dict[str, Any]:
        """Serialize settings to a JSON-compatible dictionary with secrets redacted."""
        payload = asdict(self)
        payload["environment"] = self.environment.value
        payload["data_dir"] = str(self.data_dir)
        payload["telemetry"]["log_level"] = self.telemetry.log_level.value
        payload["security"] = self.security.safe_dict()
        return payload


def _load_json_overrides(config_path: Path | None) -> dict[str, Any]:
    if config_path is None:
        return {}
    if not config_path.is_file():
        raise FileNotFoundError(f"Configuration file not found: {config_path}")
    raw = json.loads(config_path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError(f"Configuration file must contain a JSON object: {config_path}")
    return raw


def _get(env: Mapping[str, str], key: str, default: str | None = None) -> str | None:
    return env.get(f"{ENV_PREFIX}{key}", default)


def load_settings(
    env: Mapping[str, str] | None = None,
    config_file: str | Path | None = None,
) -> Settings:
    """Load validated settings from an optional JSON file and environment variables.

    Environment variables use the ``AISIP_`` prefix and override JSON values.
    """
    source_env = os.environ if env is None else env
    file_path = Path(config_file) if config_file is not None else None
    if file_path is None and (env_cfg := _get(source_env, "CONFIG_FILE")):
        file_path = Path(env_cfg)
    overrides = _load_json_overrides(file_path)

    ing_raw = overrides.get("ingestion", {})
    det_raw = overrides.get("detection", {})
    tel_raw = overrides.get("telemetry", {})
    sec_raw = overrides.get("security", {})

    env_name = _get(source_env, "ENV", str(overrides.get("environment", "development"))) or "development"
    environment = Environment(env_name.strip().lower())

    debug_env = _get(source_env, "DEBUG")
    debug = _parse_bool(debug_env, "AISIP_DEBUG") if debug_env is not None else bool(overrides.get("debug", False))

    data_dir_str = _get(source_env, "DATA_DIR", str(overrides.get("data_dir", "data"))) or "data"

    ingestion = IngestionSettings(
        batch_size=(
            _parse_int(v, "AISIP_BATCH_SIZE", minimum=1)
            if (v := _get(source_env, "BATCH_SIZE")) is not None
            else int(ing_raw.get("batch_size", 500))
        ),
        max_event_bytes=(
            _parse_int(v, "AISIP_MAX_EVENT_BYTES", minimum=256)
            if (v := _get(source_env, "MAX_EVENT_BYTES")) is not None
            else int(ing_raw.get("max_event_bytes", 65_536))
        ),
        max_clock_skew_seconds=(
            _parse_int(v, "AISIP_MAX_CLOCK_SKEW_SECONDS", minimum=0)
            if (v := _get(source_env, "MAX_CLOCK_SKEW_SECONDS")) is not None
            else int(ing_raw.get("max_clock_skew_seconds", 300))
        ),
        max_event_age_seconds=(
            _parse_int(v, "AISIP_MAX_EVENT_AGE_SECONDS", minimum=1)
            if (v := _get(source_env, "MAX_EVENT_AGE_SECONDS")) is not None
            else int(ing_raw.get("max_event_age_seconds", 86_400))
        ),
        dedup_window_seconds=(
            _parse_int(v, "AISIP_DEDUP_WINDOW_SECONDS", minimum=0)
            if (v := _get(source_env, "DEDUP_WINDOW_SECONDS")) is not None
            else int(ing_raw.get("dedup_window_seconds", 600))
        ),
        dedup_cache_capacity=(
            _parse_int(v, "AISIP_DEDUP_CACHE_CAPACITY", minimum=1)
            if (v := _get(source_env, "DEDUP_CACHE_CAPACITY")) is not None
            else int(ing_raw.get("dedup_cache_capacity", 50_000))
        ),
        enable_enrichment=(
            _parse_bool(v, "AISIP_ENABLE_ENRICHMENT")
            if (v := _get(source_env, "ENABLE_ENRICHMENT")) is not None
            else bool(ing_raw.get("enable_enrichment", True))
        ),
        drop_malformed=(
            _parse_bool(v, "AISIP_DROP_MALFORMED")
            if (v := _get(source_env, "DROP_MALFORMED")) is not None
            else bool(ing_raw.get("drop_malformed", False))
        ),
        allowed_sources=(
            _parse_tuple(v)
            if (v := _get(source_env, "ALLOWED_SOURCES")) is not None
            else tuple(ing_raw.get("allowed_sources", ()))
        ),
    )

    detection = DetectionSettings(
        min_alert_severity=(
            _get(source_env, "MIN_ALERT_SEVERITY") or str(det_raw.get("min_alert_severity", "LOW"))
        ).upper(),
        correlation_window_seconds=(
            _parse_int(v, "AISIP_CORRELATION_WINDOW_SECONDS", minimum=1)
            if (v := _get(source_env, "CORRELATION_WINDOW_SECONDS")) is not None
            else int(det_raw.get("correlation_window_seconds", 300))
        ),
        anomaly_zscore_threshold=(
            _parse_float(v, "AISIP_ANOMALY_ZSCORE_THRESHOLD", minimum=0.01)
            if (v := _get(source_env, "ANOMALY_ZSCORE_THRESHOLD")) is not None
            else float(det_raw.get("anomaly_zscore_threshold", 3.0))
        ),
        max_alerts_per_minute=(
            _parse_int(v, "AISIP_MAX_ALERTS_PER_MINUTE", minimum=1)
            if (v := _get(source_env, "MAX_ALERTS_PER_MINUTE")) is not None
            else int(det_raw.get("max_alerts_per_minute", 1_000))
        ),
        suppress_duplicate_alerts_seconds=(
            _parse_int(v, "AISIP_SUPPRESS_DUPLICATE_ALERTS_SECONDS", minimum=0)
            if (v := _get(source_env, "SUPPRESS_DUPLICATE_ALERTS_SECONDS")) is not None
            else int(det_raw.get("suppress_duplicate_alerts_seconds", 300))
        ),
    )

    log_level_raw = _get(source_env, "LOG_LEVEL") or str(tel_raw.get("log_level", "INFO"))
    telemetry = TelemetrySettings(
        log_level=LogLevel(log_level_raw.strip().upper()),
        log_json=(
            _parse_bool(v, "AISIP_LOG_JSON")
            if (v := _get(source_env, "LOG_JSON")) is not None
            else bool(tel_raw.get("log_json", True))
        ),
        metrics_enabled=(
            _parse_bool(v, "AISIP_METRICS_ENABLED")
            if (v := _get(source_env, "METRICS_ENABLED")) is not None
            else bool(tel_raw.get("metrics_enabled", True))
        ),
        tracing_enabled=(
            _parse_bool(v, "AISIP_TRACING_ENABLED")
            if (v := _get(source_env, "TRACING_ENABLED")) is not None
            else bool(tel_raw.get("tracing_enabled", True))
        ),
        sample_rate=(
            _parse_float(v, "AISIP_SAMPLE_RATE", minimum=0.0, maximum=1.0)
            if (v := _get(source_env, "SAMPLE_RATE")) is not None
            else float(tel_raw.get("sample_rate", 1.0))
        ),
        service_name=_get(source_env, "SERVICE_NAME") or str(tel_raw.get("service_name", "aisip")),
    )

    security = SecuritySettings(
        redact_secrets=(
            _parse_bool(v, "AISIP_REDACT_SECRETS")
            if (v := _get(source_env, "REDACT_SECRETS")) is not None
            else bool(sec_raw.get("redact_secrets", True))
        ),
        api_token=_get(source_env, "API_TOKEN") or str(sec_raw.get("api_token", "")),
        signing_key=_get(source_env, "SIGNING_KEY") or str(sec_raw.get("signing_key", "")),
        trusted_proxies=(
            _parse_tuple(v)
            if (v := _get(source_env, "TRUSTED_PROXIES")) is not None
            else tuple(sec_raw.get("trusted_proxies", ()))
        ),
    )

    return Settings(
        environment=environment,
        debug=debug,
        data_dir=Path(data_dir_str),
        ingestion=ingestion,
        detection=detection,
        telemetry=telemetry,
        security=security,
    )


_LOCK = threading.Lock()
_CACHED_SETTINGS: Settings | None = None


def get_settings() -> Settings:
    """Return the process-wide cached ``Settings`` instance, loading it on first use."""
    global _CACHED_SETTINGS
    if _CACHED_SETTINGS is None:
        with _LOCK:
            if _CACHED_SETTINGS is None:
                _CACHED_SETTINGS = load_settings()
    return _CACHED_SETTINGS


def reset_settings(new_settings: Settings | None = None) -> None:
    """Replace or clear the cached global ``Settings`` instance (primarily for tests)."""
    global _CACHED_SETTINGS
    with _LOCK:
        _CACHED_SETTINGS = new_settings
