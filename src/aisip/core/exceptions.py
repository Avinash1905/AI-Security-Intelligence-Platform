"""Structured exception hierarchy with error codes and diagnostic context."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any


class AISIPError(Exception):
    """Base exception for all AI Security Intelligence Platform errors.

    Attributes:
        message: Human-readable explanation of the failure.
        code: Stable machine-readable error identifier.
        context: Optional structured key-value metadata for diagnostics.
        retryable: Hint indicating whether retrying the operation may succeed.
    """

    default_code: str = "AISIP_ERROR"
    default_retryable: bool = False

    def __init__(
        self,
        message: str,
        *,
        code: str | None = None,
        context: Mapping[str, Any] | None = None,
        retryable: bool | None = None,
        cause: BaseException | None = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.code = code or self.default_code
        self.context: dict[str, Any] = dict(context) if context else {}
        self.retryable = self.default_retryable if retryable is None else retryable
        if cause is not None:
            self.__cause__ = cause

    def with_context(self, **extra: Any) -> AISIPError:
        """Attach additional diagnostic context fields and return self."""
        self.context.update(extra)
        return self

    def to_dict(self) -> dict[str, Any]:
        """Serialize error details to a JSON-friendly dictionary."""
        payload: dict[str, Any] = {
            "error_type": type(self).__name__,
            "code": self.code,
            "message": self.message,
            "retryable": self.retryable,
        }
        if self.context:
            payload["context"] = dict(self.context)
        if self.__cause__ is not None:
            payload["cause"] = f"{type(self.__cause__).__name__}: {self.__cause__}"
        return payload

    def __repr__(self) -> str:
        return (
            f"{type(self).__name__}(code={self.code!r}, "
            f"message={self.message!r}, retryable={self.retryable!r})"
        )


class ConfigError(AISIPError):
    """Raised when configuration loading or validation fails."""

    default_code = "CONFIG_ERROR"


class ValidationError(AISIPError):
    """Raised when an input model, field, or schema violates constraints."""

    default_code = "VALIDATION_ERROR"

    def __init__(
        self,
        message: str,
        *,
        field_name: str | None = None,
        value: Any = None,
        **kwargs: Any,
    ) -> None:
        context = dict(kwargs.pop("context", None) or {})
        if field_name is not None:
            context["field"] = field_name
        if value is not None:
            context["value_type"] = type(value).__name__
        super().__init__(message, context=context, **kwargs)
        self.field_name = field_name


class IngestionError(AISIPError):
    """Base error for failures occurring during log collection or ingestion."""

    default_code = "INGESTION_ERROR"


class ParseError(IngestionError):
    """Raised when a raw log record cannot be parsed into structured fields."""

    default_code = "PARSE_ERROR"

    def __init__(
        self,
        message: str,
        *,
        format_name: str = "unknown",
        raw_preview: str | None = None,
        line_number: int | None = None,
        **kwargs: Any,
    ) -> None:
        context = dict(kwargs.pop("context", None) or {})
        context["format"] = format_name
        if line_number is not None:
            context["line_number"] = line_number
        if raw_preview is not None:
            context["raw_preview"] = raw_preview[:160]
        super().__init__(message, context=context, **kwargs)
        self.format_name = format_name
        self.line_number = line_number


class SourceLimitError(IngestionError):
    """Raised when an incoming record exceeds configured size or rate limits."""

    default_code = "SOURCE_LIMIT_EXCEEDED"


class EnrichmentError(IngestionError):
    """Raised when event enrichment fails."""

    default_code = "ENRICHMENT_ERROR"
    default_retryable = True


class DeduplicationError(IngestionError):
    """Raised when deduplication or timestamp skew validation rejects an event."""

    default_code = "DEDUPLICATION_ERROR"


class DetectionError(AISIPError):
    """Raised when rule evaluation, correlation, or scoring fails."""

    default_code = "DETECTION_ERROR"


class CorrelationError(DetectionError):
    """Raised when multi-event correlation state cannot be updated or queried."""

    default_code = "CORRELATION_ERROR"


class CacheError(AISIPError):
    """Raised when cache operations encounter an invalid state or capacity error."""

    default_code = "CACHE_ERROR"


class RegistryError(AISIPError):
    """Raised when plugin registration or dependency resolution fails."""

    default_code = "REGISTRY_ERROR"


class DependencyNotFoundError(RegistryError):
    """Raised when a requested plugin or DI service is not registered."""

    default_code = "DEPENDENCY_NOT_FOUND"


class DuplicateRegistrationError(RegistryError):
    """Raised when registering a duplicate name or service without override."""

    default_code = "DUPLICATE_REGISTRATION"


class CircularDependencyError(RegistryError):
    """Raised when dependency resolution encounters a cycle."""

    default_code = "CIRCULAR_DEPENDENCY"


class ResilienceError(AISIPError):
    """Base error for retry, rate limiting, and circuit breaker failures."""

    default_code = "RESILIENCE_ERROR"


class CircuitOpenError(ResilienceError):
    """Raised when a call is rejected because a circuit breaker is open."""

    default_code = "CIRCUIT_OPEN"
    default_retryable = True

    def __init__(
        self,
        message: str,
        *,
        breaker_name: str,
        retry_after_seconds: float,
        **kwargs: Any,
    ) -> None:
        context = dict(kwargs.pop("context", None) or {})
        context["breaker_name"] = breaker_name
        context["retry_after_seconds"] = round(retry_after_seconds, 3)
        super().__init__(message, context=context, **kwargs)
        self.breaker_name = breaker_name
        self.retry_after_seconds = retry_after_seconds


class RetryExhaustedError(ResilienceError):
    """Raised when all retry attempts for a transient operation fail."""

    default_code = "RETRY_EXHAUSTED"
    default_retryable = False

    def __init__(
        self,
        message: str,
        *,
        attempts: int,
        last_error: BaseException | None = None,
        **kwargs: Any,
    ) -> None:
        context = dict(kwargs.pop("context", None) or {})
        context["attempts"] = attempts
        super().__init__(message, context=context, cause=last_error, **kwargs)
        self.attempts = attempts
        self.last_error = last_error


class RateLimitExceededError(ResilienceError):
    """Raised when an operation exceeds a configured token-bucket rate limit."""

    default_code = "RATE_LIMIT_EXCEEDED"
    default_retryable = True


def format_exception_chain(exc: BaseException) -> list[dict[str, Any]]:
    """Flatten an exception and its causal chain into structured records."""
    chain: list[dict[str, Any]] = []
    seen: set[int] = set()
    current: BaseException | None = exc
    while current is not None and id(current) not in seen:
        seen.add(id(current))
        if isinstance(current, AISIPError):
            chain.append(current.to_dict())
        else:
            chain.append(
                {
                    "error_type": type(current).__name__,
                    "code": "UNHANDLED_EXCEPTION",
                    "message": str(current),
                    "retryable": False,
                }
            )
        current = current.__cause__ or current.__context__
    return chain


__all__ = [
    "AISIPError",
    "CacheError",
    "CircuitOpenError",
    "CircularDependencyError",
    "ConfigError",
    "CorrelationError",
    "DeduplicationError",
    "DependencyNotFoundError",
    "DetectionError",
    "DuplicateRegistrationError",
    "EnrichmentError",
    "IngestionError",
    "ParseError",
    "RateLimitExceededError",
    "RegistryError",
    "ResilienceError",
    "RetryExhaustedError",
    "SourceLimitError",
    "ValidationError",
    "format_exception_chain",
]
