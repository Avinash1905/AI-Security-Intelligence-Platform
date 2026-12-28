"""Defensive notification webhook dispatcher with HMAC signing and SSRF guard."""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from enum import Enum
from typing import Any
from urllib.parse import urlparse
from uuid import uuid4

from aisip.response.base import SeverityLevel, utc_now_iso

TransportFn = Callable[[str, dict[str, str], bytes], tuple[int, str]]


class DeliveryStatus(str, Enum):
    """Lifecycle status of an outbound webhook delivery attempt."""

    DELIVERED = "delivered"
    RETRY_SCHEDULED = "retry_scheduled"
    DEAD_LETTERED = "dead_lettered"
    FILTERED = "filtered"


def compute_signature(secret: str, timestamp: str, body: bytes) -> str:
    """Compute hex HMAC-SHA256 signature binding timestamp and request body."""
    mac = hmac.new(secret.encode("utf-8"), digestmod=hashlib.sha256)
    mac.update(timestamp.encode("utf-8"))
    mac.update(b".")
    mac.update(body)
    return mac.hexdigest()


def verify_signature(
    secret: str,
    timestamp: str,
    body: bytes,
    provided_signature: str,
    *,
    max_age_seconds: int = 300,
    now_epoch: int | None = None,
) -> bool:
    """Verify HMAC-SHA256 webhook signature with replay-window enforcement."""
    try:
        ts_val = int(timestamp)
    except ValueError:
        return False
    current = int(time.time()) if now_epoch is None else now_epoch
    if abs(current - ts_val) > max_age_seconds:
        return False
    expected = compute_signature(secret, timestamp, body)
    normalized = provided_signature.removeprefix("sha256=")
    return hmac.compare_digest(expected, normalized)


def validate_webhook_url(url: str, *, allow_http: bool = False, allow_private: bool = False) -> None:
    """Validate destination URL against scheme and SSRF address restrictions."""
    parsed = urlparse(url)
    allowed_schemes = {"https", "http"} if allow_http else {"https"}
    if parsed.scheme not in allowed_schemes:
        raise ValueError(f"Unsupported webhook URL scheme: {parsed.scheme!r}")
    hostname = parsed.hostname
    if not hostname:
        raise ValueError("Webhook URL must include a hostname")
    if hostname.lower() in {"localhost", "metadata.google.internal"} and not allow_private:
        raise ValueError(f"Disallowed webhook hostname: {hostname}")
    try:
        ip_obj = ipaddress.ip_address(hostname)
    except ValueError:
        return
    if not allow_private and (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
    ):
        raise ValueError(f"Disallowed non-public webhook IP address: {ip_obj}")


@dataclass(frozen=True)
class WebhookEndpoint:
    """Configured outbound notification webhook destination."""

    endpoint_id: str
    url: str
    secret: str
    min_severity: SeverityLevel = SeverityLevel.LOW
    event_types: frozenset[str] = field(default_factory=frozenset)
    max_retries: int = 3
    base_backoff_seconds: int = 5
    allow_http: bool = False
    allow_private: bool = False

    def __post_init__(self) -> None:
        validate_webhook_url(
            self.url, allow_http=self.allow_http, allow_private=self.allow_private
        )

    def accepts(self, event_type: str, severity: SeverityLevel) -> bool:
        if severity < self.min_severity:
            return False
        if self.event_types and event_type not in self.event_types:
            return False
        return True


@dataclass(frozen=True)
class WebhookDelivery:
    """Audit record describing a single outbound webhook dispatch outcome."""

    delivery_id: str
    endpoint_id: str
    event_type: str
    status: DeliveryStatus
    attempts: int
    status_code: int | None
    message: str
    next_retry_seconds: int | None = None
    headers: dict[str, str] = field(default_factory=dict)
    timestamp: str = field(default_factory=utc_now_iso)


def _recording_noop_transport(url: str, headers: dict[str, str], body: bytes) -> tuple[int, str]:
    del url, headers, body
    return 202, "accepted (offline transport)"


class WebhookDispatcher:
    """Dispatches signed defensive notifications with retry and dead-letter queues."""

    def __init__(self, transport: TransportFn | None = None) -> None:
        self._transport: TransportFn = transport or _recording_noop_transport
        self._endpoints: dict[str, WebhookEndpoint] = {}
        self._deliveries: list[WebhookDelivery] = []
        self._dead_letters: list[WebhookDelivery] = []

    def register_endpoint(self, endpoint: WebhookEndpoint) -> None:
        self._endpoints[endpoint.endpoint_id] = endpoint

    def remove_endpoint(self, endpoint_id: str) -> None:
        self._endpoints.pop(endpoint_id, None)

    def dispatch(
        self,
        event_type: str,
        payload: dict[str, Any],
        *,
        severity: SeverityLevel = SeverityLevel.MEDIUM,
        timestamp_epoch: int | None = None,
    ) -> list[WebhookDelivery]:
        """Deliver a canonical signed event payload to all matching endpoints."""
        ts = str(int(time.time()) if timestamp_epoch is None else timestamp_epoch)
        envelope = {
            "event_type": event_type,
            "severity": severity.label,
            "sent_at": utc_now_iso(),
            "payload": payload,
        }
        body = json.dumps(envelope, sort_keys=True, separators=(",", ":")).encode("utf-8")
        results: list[WebhookDelivery] = []

        for endpoint in self._endpoints.values():
            if not endpoint.accepts(event_type, severity):
                delivery = WebhookDelivery(
                    delivery_id=f"dlv-{uuid4().hex[:10]}",
                    endpoint_id=endpoint.endpoint_id,
                    event_type=event_type,
                    status=DeliveryStatus.FILTERED,
                    attempts=0,
                    status_code=None,
                    message="Filtered by endpoint severity/event policy",
                )
                results.append(delivery)
                self._deliveries.append(delivery)
                continue

            signature = compute_signature(endpoint.secret, ts, body)
            delivery_id = f"dlv-{uuid4().hex[:10]}"
            headers = {
                "Content-Type": "application/json",
                "X-AISIP-Event": event_type,
                "X-AISIP-Delivery": delivery_id,
                "X-AISIP-Timestamp": ts,
                "X-AISIP-Signature-256": f"sha256={signature}",
            }
            delivery = self._send_with_retries(endpoint, delivery_id, event_type, headers, body)
            results.append(delivery)
            self._deliveries.append(delivery)
            if delivery.status == DeliveryStatus.DEAD_LETTERED:
                self._dead_letters.append(delivery)

        return results

    def _send_with_retries(
        self,
        endpoint: WebhookEndpoint,
        delivery_id: str,
        event_type: str,
        headers: dict[str, str],
        body: bytes,
    ) -> WebhookDelivery:
        last_code: int | None = None
        last_msg = ""
        attempts = 0

        for attempt in range(endpoint.max_retries + 1):
            attempts = attempt + 1
            try:
                code, msg = self._transport(endpoint.url, headers, body)
            except Exception as exc:  # pragma: no cover - defensive boundary
                last_code = None
                last_msg = str(exc)
            else:
                last_code = code
                last_msg = msg
                if 200 <= code < 300:
                    return WebhookDelivery(
                        delivery_id=delivery_id,
                        endpoint_id=endpoint.endpoint_id,
                        event_type=event_type,
                        status=DeliveryStatus.DELIVERED,
                        attempts=attempts,
                        status_code=code,
                        message=msg,
                        headers=headers,
                    )
                if 400 <= code < 500 and code != 429:
                    return WebhookDelivery(
                        delivery_id=delivery_id,
                        endpoint_id=endpoint.endpoint_id,
                        event_type=event_type,
                        status=DeliveryStatus.DEAD_LETTERED,
                        attempts=attempts,
                        status_code=code,
                        message=f"Non-retryable client error: {msg}",
                        headers=headers,
                    )

        backoff = endpoint.base_backoff_seconds * (2 ** max(0, attempts - 1))
        return WebhookDelivery(
            delivery_id=delivery_id,
            endpoint_id=endpoint.endpoint_id,
            event_type=event_type,
            status=DeliveryStatus.DEAD_LETTERED,
            attempts=attempts,
            status_code=last_code,
            message=last_msg or "Exceeded maximum retry attempts",
            next_retry_seconds=backoff,
            headers=headers,
        )

    def dead_letters(self) -> list[WebhookDelivery]:
        return list(self._dead_letters)

    def delivery_log(self) -> list[WebhookDelivery]:
        return list(self._deliveries)
