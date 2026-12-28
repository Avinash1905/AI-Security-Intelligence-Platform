"""Python SDK client for the AISIP REST API (stdlib urllib with optional httpx)."""

from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Any

try:
    import httpx

    HAS_HTTPX = True
except ImportError:  # pragma: no cover - optional dependency
    httpx = None  # type: ignore[assignment]
    HAS_HTTPX = False


class AISIPClientError(RuntimeError):
    """Raised when an AISIP API request fails."""

    def __init__(self, message: str, *, status_code: int | None = None, body: Any = None) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.body = body


@dataclass(frozen=True)
class ClientConfig:
    """Connection configuration for ``AISIPClient``."""

    base_url: str = "http://127.0.0.1:8000"
    api_key: str | None = None
    timeout: float = 15.0
    prefer_httpx: bool = True


class AISIPClient:
    """Synchronous SDK client covering AISIP SOC, AppSec, IOC, and compliance APIs."""

    def __init__(
        self,
        base_url: str = "http://127.0.0.1:8000",
        *,
        api_key: str | None = None,
        timeout: float = 15.0,
        prefer_httpx: bool = True,
    ) -> None:
        self.config = ClientConfig(
            base_url=base_url.rstrip("/"),
            api_key=api_key,
            timeout=timeout,
            prefer_httpx=prefer_httpx,
        )
        self._use_httpx = bool(prefer_httpx and HAS_HTTPX)
        self._httpx_client: Any = None
        if self._use_httpx and httpx is not None:
            self._httpx_client = httpx.Client(
                base_url=self.config.base_url,
                timeout=self.config.timeout,
                headers=self._headers(),
            )

    def close(self) -> None:
        if self._httpx_client is not None:
            self._httpx_client.close()
            self._httpx_client = None

    def __enter__(self) -> AISIPClient:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def _headers(self) -> dict[str, str]:
        headers = {
            "Accept": "application/json",
            "Content-Type": "application/json",
            "User-Agent": "aisip-python-sdk/0.1.0",
        }
        if self.config.api_key:
            headers["X-API-Key"] = self.config.api_key
        return headers

    def request(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        json_body: dict[str, Any] | None = None,
    ) -> Any:
        """Issue an HTTP request and return decoded JSON."""
        clean_params = {k: v for k, v in (params or {}).items() if v is not None}
        if self._use_httpx and self._httpx_client is not None:
            try:
                response = self._httpx_client.request(
                    method.upper(), path, params=clean_params or None, json=json_body
                )
            except Exception as exc:  # pragma: no cover - network failure
                raise AISIPClientError(f"Request failed: {exc}") from exc
            if response.status_code >= 400:
                detail = response.text
                try:
                    detail = response.json()
                except ValueError:
                    pass
                raise AISIPClientError(
                    f"API {response.status_code} for {method.upper()} {path}",
                    status_code=response.status_code,
                    body=detail,
                )
            return response.json() if response.content else None

        url = f"{self.config.base_url}{path}"
        if clean_params:
            url = f"{url}?{urllib.parse.urlencode(clean_params)}"
        data = json.dumps(json_body).encode("utf-8") if json_body is not None else None
        req = urllib.request.Request(
            url, data=data, headers=self._headers(), method=method.upper()
        )
        try:
            with urllib.request.urlopen(req, timeout=self.config.timeout) as resp:  # noqa: S310
                raw = resp.read().decode("utf-8")
                return json.loads(raw) if raw else None
        except urllib.error.HTTPError as exc:
            raw_err = exc.read().decode("utf-8", errors="replace")
            parsed: Any = raw_err
            try:
                parsed = json.loads(raw_err)
            except json.JSONDecodeError:
                pass
            raise AISIPClientError(
                f"API {exc.code} for {method.upper()} {path}",
                status_code=exc.code,
                body=parsed,
            ) from exc
        except urllib.error.URLError as exc:
            raise AISIPClientError(f"Connection failed: {exc.reason}") from exc

    def health(self) -> dict[str, Any]:
        return dict(self.request("GET", "/health"))

    def status(self) -> dict[str, Any]:
        return dict(self.request("GET", "/api/v1/status"))

    def list_alerts(
        self,
        *,
        severity: str | None = None,
        status: str | None = None,
        query: str | None = None,
        limit: int = 50,
    ) -> dict[str, Any]:
        return dict(
            self.request(
                "GET",
                "/api/v1/alerts",
                params={"severity": severity, "status": status, "q": query, "limit": limit},
            )
        )

    def create_alert(self, payload: dict[str, Any]) -> dict[str, Any]:
        return dict(self.request("POST", "/api/v1/alerts", json_body=payload))

    def alert_summary(self) -> dict[str, Any]:
        return dict(self.request("GET", "/api/v1/alerts/summary"))

    def ingest_events(self, lines: list[str], *, event_format: str = "auto") -> dict[str, Any]:
        return dict(
            self.request(
                "POST",
                "/api/v1/events/ingest",
                json_body={"lines": lines, "format": event_format},
            )
        )

    def list_iocs(self, *, ioc_type: str | None = None, min_confidence: float = 0.0) -> list[Any]:
        return list(
            self.request(
                "GET",
                "/api/v1/iocs",
                params={"ioc_type": ioc_type, "min_confidence": min_confidence},
            )
        )

    def lookup_ioc(self, value: str) -> dict[str, Any]:
        return dict(self.request("GET", "/api/v1/iocs/lookup", params={"value": value}))

    def list_findings(self, *, severity: str | None = None, status: str | None = None) -> list[Any]:
        return list(
            self.request("GET", "/api/v1/findings", params={"severity": severity, "status": status})
        )

    def compliance_scorecards(self) -> dict[str, Any]:
        return dict(self.request("GET", "/api/v1/compliance"))
