"""Alerts, event ingestion, and detection rules API routes."""

from __future__ import annotations

import json
import re
import uuid
from collections import Counter
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from aisip.api.app import InMemoryStore, get_default_store
from aisip.api.schemas import (
    AlertCreate,
    AlertStatus,
    AlertUpdate,
    DetectionRuleCreate,
    EventIngestRequest,
    Severity,
)

try:
    from fastapi import APIRouter, HTTPException, Query, Request, status

    HAS_FASTAPI = True
except ImportError:  # pragma: no cover - exercised in minimal envs
    APIRouter = Any  # type: ignore[misc,assignment]
    HTTPException = Exception  # type: ignore[misc,assignment]
    Query = None  # type: ignore[assignment]
    Request = Any  # type: ignore[misc,assignment]
    status = None  # type: ignore[assignment]
    HAS_FASTAPI = False


VALID_SEVERITIES = {s.value for s in Severity}
VALID_STATUSES = {s.value for s in AlertStatus}
IPV4_PATTERN = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _parse_event_line(raw: str, event_format: str = "auto") -> Optional[Dict[str, Any]]:
    """Parse a raw syslog, CEF, LEEF, or JSON log line into a normalized dict."""
    line = raw.strip()
    if not line:
        return None
    detected = event_format.lower()
    if detected == "auto":
        if line.startswith("{"):
            detected = "json"
        elif line.startswith("CEF:"):
            detected = "cef"
        elif line.startswith("LEEF:"):
            detected = "leef"
        else:
            detected = "syslog"

    if detected == "json":
        try:
            payload = json.loads(line)
            if isinstance(payload, dict):
                message = str(payload.get("message") or payload.get("msg") or line)
                return {
                    "format": "json",
                    "message": message,
                    "source_ip": payload.get("source_ip") or payload.get("src"),
                    "dest_ip": payload.get("dest_ip") or payload.get("dst"),
                    "raw": line,
                }
        except json.JSONDecodeError:
            pass

    if detected == "cef":
        parts = line.split("|")
        if len(parts) >= 7:
            message = parts[5] or parts[4]
            ext = parts[7] if len(parts) > 7 else ""
            ips = IPV4_PATTERN.findall(ext or line)
            return {
                "format": "cef",
                "message": f"{parts[4]}: {message}",
                "source_ip": ips[0] if ips else None,
                "dest_ip": ips[1] if len(ips) > 1 else None,
                "raw": line,
            }

    if detected == "leef":
        parts = line.split("|")
        if len(parts) >= 5:
            ips = IPV4_PATTERN.findall(line)
            return {
                "format": "leef",
                "message": f"{parts[3]} {parts[4]}".strip(),
                "source_ip": ips[0] if ips else None,
                "dest_ip": ips[1] if len(ips) > 1 else None,
                "raw": line,
            }

    ips = IPV4_PATTERN.findall(line)
    return {
        "format": "syslog",
        "message": line,
        "source_ip": ips[0] if ips else None,
        "dest_ip": ips[1] if len(ips) > 1 else None,
        "raw": line,
    }


def list_alerts(
    store: InMemoryStore,
    severity: Optional[str] = None,
    alert_status: Optional[str] = None,
    source: Optional[str] = None,
    mitre_technique: Optional[str] = None,
    query: Optional[str] = None,
    limit: int = 50,
    offset: int = 0,
) -> Dict[str, Any]:
    with store.lock:
        items = list(store.alerts.values())

    if severity:
        sev = severity.lower()
        items = [a for a in items if a.get("severity", "").lower() == sev]
    if alert_status:
        st = alert_status.lower()
        items = [a for a in items if a.get("status", "").lower() == st]
    if source:
        src = source.lower()
        items = [a for a in items if a.get("source", "").lower() == src]
    if mitre_technique:
        tech = mitre_technique.upper()
        items = [a for a in items if (a.get("mitre_technique") or "").upper() == tech]
    if query:
        q = query.lower()
        items = [
            a
            for a in items
            if q in a.get("title", "").lower()
            or q in a.get("description", "").lower()
            or any(q in t.lower() for t in a.get("tags", []))
        ]

    items.sort(key=lambda a: a.get("created_at", ""), reverse=True)
    total = len(items)
    safe_limit = max(1, min(limit, 500))
    safe_offset = max(0, offset)
    return {
        "items": items[safe_offset : safe_offset + safe_limit],
        "total": total,
        "limit": safe_limit,
        "offset": safe_offset,
    }


def get_alert(store: InMemoryStore, alert_id: str) -> Dict[str, Any]:
    with store.lock:
        alert = store.alerts.get(alert_id)
        if alert is None:
            raise KeyError(f"Alert not found: {alert_id}")
        return dict(alert)


def create_alert(store: InMemoryStore, payload: Dict[str, Any]) -> Dict[str, Any]:
    severity = str(payload.get("severity", Severity.MEDIUM.value)).lower()
    if severity not in VALID_SEVERITIES:
        raise ValueError(f"Invalid severity '{severity}'. Expected one of {sorted(VALID_SEVERITIES)}")
    now = _utc_now_iso()
    alert_id = payload.get("id") or f"alt-{uuid.uuid4().hex[:8]}"
    record: Dict[str, Any] = {
        "id": alert_id,
        "title": str(payload["title"]),
        "description": str(payload.get("description", "")),
        "severity": severity,
        "status": AlertStatus.OPEN.value,
        "source": str(payload.get("source", "manual")),
        "source_ip": payload.get("source_ip"),
        "dest_ip": payload.get("dest_ip"),
        "mitre_technique": payload.get("mitre_technique"),
        "confidence": float(payload.get("confidence", 0.75)),
        "tags": list(payload.get("tags") or []),
        "created_at": now,
        "updated_at": now,
    }
    with store.lock:
        store.alerts[alert_id] = record
    return dict(record)


def update_alert(store: InMemoryStore, alert_id: str, changes: Dict[str, Any]) -> Dict[str, Any]:
    with store.lock:
        if alert_id not in store.alerts:
            raise KeyError(f"Alert not found: {alert_id}")
        record = store.alerts[alert_id]
        if "status" in changes and changes["status"] is not None:
            new_status = str(changes["status"]).lower()
            if new_status not in VALID_STATUSES:
                raise ValueError(f"Invalid status '{new_status}'. Expected one of {sorted(VALID_STATUSES)}")
            record["status"] = new_status
        if "severity" in changes and changes["severity"] is not None:
            new_sev = str(changes["severity"]).lower()
            if new_sev not in VALID_SEVERITIES:
                raise ValueError(f"Invalid severity '{new_sev}'. Expected one of {sorted(VALID_SEVERITIES)}")
            record["severity"] = new_sev
        for field_name in ("description", "mitre_technique"):
            if field_name in changes and changes[field_name] is not None:
                record[field_name] = changes[field_name]
        if "tags" in changes and changes["tags"] is not None:
            record["tags"] = list(changes["tags"])
        record["updated_at"] = _utc_now_iso()
        return dict(record)


def delete_alert(store: InMemoryStore, alert_id: str) -> None:
    with store.lock:
        if alert_id not in store.alerts:
            raise KeyError(f"Alert not found: {alert_id}")
        del store.alerts[alert_id]


def get_alert_summary(store: InMemoryStore) -> Dict[str, Any]:
    with store.lock:
        alerts = list(store.alerts.values())
    by_severity = Counter(a.get("severity", "unknown") for a in alerts)
    by_status = Counter(a.get("status", "unknown") for a in alerts)
    by_source = Counter(a.get("source", "unknown") for a in alerts)
    techniques = Counter(a["mitre_technique"] for a in alerts if a.get("mitre_technique"))
    return {
        "total": len(alerts),
        "by_severity": {sev: by_severity.get(sev, 0) for sev in ("critical", "high", "medium", "low")},
        "by_status": dict(by_status),
        "by_source": dict(by_source),
        "top_mitre_techniques": [
            {"technique": tech, "count": count} for tech, count in techniques.most_common(10)
        ],
    }


def list_rules(store: InMemoryStore) -> List[Dict[str, Any]]:
    with store.lock:
        return [dict(r) for r in store.rules.values()]


def create_rule(store: InMemoryStore, payload: Dict[str, Any]) -> Dict[str, Any]:
    severity = str(payload.get("severity", Severity.MEDIUM.value)).lower()
    if severity not in VALID_SEVERITIES:
        raise ValueError(f"Invalid severity '{severity}'. Expected one of {sorted(VALID_SEVERITIES)}")
    rule_id = payload.get("id") or f"rule-{uuid.uuid4().hex[:8]}"
    record: Dict[str, Any] = {
        "id": rule_id,
        "name": str(payload["name"]),
        "pattern": str(payload["pattern"]),
        "severity": severity,
        "mitre_technique": payload.get("mitre_technique"),
        "description": str(payload.get("description", "")),
        "enabled": bool(payload.get("enabled", True)),
    }
    with store.lock:
        store.rules[rule_id] = record
    return dict(record)


def delete_rule(store: InMemoryStore, rule_id: str) -> None:
    with store.lock:
        if rule_id not in store.rules:
            raise KeyError(f"Rule not found: {rule_id}")
        del store.rules[rule_id]


def ingest_events(
    store: InMemoryStore,
    events: List[str],
    source: str = "syslog",
    event_format: str = "auto",
) -> Dict[str, Any]:
    parsed_count = 0
    created_ids: List[str] = []
    with store.lock:
        active_rules = [dict(r) for r in store.rules.values() if r.get("enabled", True)]

    for raw_event in events:
        parsed = _parse_event_line(raw_event, event_format=event_format)
        if parsed is None:
            continue
        parsed_count += 1
        haystack = parsed["message"].lower()
        for rule in active_rules:
            pattern = rule.get("pattern", "").lower()
            if pattern and pattern in haystack:
                alert = create_alert(
                    store,
                    {
                        "title": f"Rule match: {rule['name']}",
                        "description": parsed["message"][:500],
                        "severity": rule["severity"],
                        "source": source,
                        "source_ip": parsed.get("source_ip"),
                        "dest_ip": parsed.get("dest_ip"),
                        "mitre_technique": rule.get("mitre_technique"),
                        "confidence": 0.85,
                        "tags": ["rule-match", rule["id"], parsed["format"]],
                    },
                )
                created_ids.append(alert["id"])

    return {
        "ingested": len(events),
        "parsed": parsed_count,
        "alerts_created": len(created_ids),
        "alert_ids": created_ids,
    }


def _store_from_request(request: Request) -> InMemoryStore:
    return getattr(request.app.state, "store", None) or get_default_store()


if HAS_FASTAPI:
    router = APIRouter(prefix="/api/v1", tags=["alerts-detection"])

    @router.get("/alerts")
    async def api_list_alerts(
        request: Request,
        severity: Optional[str] = Query(default=None),
        alert_status: Optional[str] = Query(default=None, alias="status"),
        source: Optional[str] = Query(default=None),
        mitre_technique: Optional[str] = Query(default=None),
        q: Optional[str] = Query(default=None),
        limit: int = Query(default=50, ge=1, le=500),
        offset: int = Query(default=0, ge=0),
    ) -> Dict[str, Any]:
        return list_alerts(
            _store_from_request(request),
            severity=severity,
            alert_status=alert_status,
            source=source,
            mitre_technique=mitre_technique,
            query=q,
            limit=limit,
            offset=offset,
        )

    @router.get("/alerts/summary")
    async def api_alert_summary(request: Request) -> Dict[str, Any]:
        return get_alert_summary(_store_from_request(request))

    @router.post("/alerts", status_code=status.HTTP_201_CREATED)
    async def api_create_alert(request: Request, payload: AlertCreate) -> Dict[str, Any]:
        return create_alert(_store_from_request(request), payload.model_dump())

    @router.get("/alerts/{alert_id}")
    async def api_get_alert(request: Request, alert_id: str) -> Dict[str, Any]:
        try:
            return get_alert(_store_from_request(request), alert_id)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @router.patch("/alerts/{alert_id}")
    async def api_update_alert(request: Request, alert_id: str, payload: AlertUpdate) -> Dict[str, Any]:
        try:
            return update_alert(_store_from_request(request), alert_id, payload.model_dump(exclude_none=True))
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @router.delete("/alerts/{alert_id}", status_code=status.HTTP_204_NO_CONTENT)
    async def api_delete_alert(request: Request, alert_id: str) -> None:
        try:
            delete_alert(_store_from_request(request), alert_id)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @router.post("/events/ingest")
    async def api_ingest_events(request: Request, payload: EventIngestRequest) -> Dict[str, Any]:
        return ingest_events(
            _store_from_request(request),
            events=payload.events,
            source=payload.source,
            event_format=payload.format,
        )

    @router.get("/rules")
    async def api_list_rules(request: Request) -> Dict[str, Any]:
        items = list_rules(_store_from_request(request))
        return {"items": items, "total": len(items)}

    @router.post("/rules", status_code=status.HTTP_201_CREATED)
    async def api_create_rule(request: Request, payload: DetectionRuleCreate) -> Dict[str, Any]:
        return create_rule(_store_from_request(request), payload.model_dump())

    @router.delete("/rules/{rule_id}", status_code=status.HTTP_204_NO_CONTENT)
    async def api_delete_rule(request: Request, rule_id: str) -> None:
        try:
            delete_rule(_store_from_request(request), rule_id)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
else:  # pragma: no cover
    router = None
