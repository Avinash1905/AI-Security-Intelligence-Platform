"""Threat intelligence (IOC/STIX), AppSec findings, and compliance API routes."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from aisip.api.app import InMemoryStore, get_default_store
from aisip.api.schemas import (
    AppSecFindingCreate,
    AppSecFindingUpdate,
    ComplianceControlUpdate,
    ControlStatus,
    FindingStatus,
    IOCCreate,
    IOCType,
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


VALID_IOC_TYPES = {t.value for t in IOCType}
VALID_SEVERITIES = {s.value for s in Severity}
VALID_FINDING_STATUSES = {s.value for s in FindingStatus}
VALID_CONTROL_STATUSES = {s.value for s in ControlStatus}

_SEVERITY_WEIGHT = {"low": 25.0, "medium": 50.0, "high": 75.0, "critical": 100.0}
_STIX_PATTERN_MAP = {
    "ipv4": lambda v: f"[ipv4-addr:value = '{v}']",
    "ipv6": lambda v: f"[ipv6-addr:value = '{v}']",
    "domain": lambda v: f"[domain-name:value = '{v}']",
    "url": lambda v: f"[url:value = '{v}']",
    "md5": lambda v: f"[file:hashes.MD5 = '{v}']",
    "sha1": lambda v: f"[file:hashes.'SHA-1' = '{v}']",
    "sha256": lambda v: f"[file:hashes.'SHA-256' = '{v}']",
    "email": lambda v: f"[email-addr:value = '{v}']",
}


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def list_iocs(
    store: InMemoryStore,
    ioc_type: Optional[str] = None,
    min_confidence: float = 0.0,
    tag: Optional[str] = None,
    query: Optional[str] = None,
) -> List[Dict[str, Any]]:
    with store.lock:
        items = [dict(i) for i in store.iocs.values()]
    if ioc_type:
        t = ioc_type.lower()
        items = [i for i in items if i.get("ioc_type", "").lower() == t]
    if min_confidence > 0:
        items = [i for i in items if float(i.get("confidence", 0.0)) >= min_confidence]
    if tag:
        tg = tag.lower()
        items = [i for i in items if any(tg == existing.lower() for existing in i.get("tags", []))]
    if query:
        q = query.lower()
        items = [
            i
            for i in items
            if q in i.get("value", "").lower() or q in i.get("description", "").lower()
        ]
    items.sort(key=lambda i: i.get("confidence", 0.0), reverse=True)
    return items


def create_ioc(store: InMemoryStore, payload: Dict[str, Any]) -> Dict[str, Any]:
    ioc_type = str(payload["ioc_type"]).lower()
    if ioc_type not in VALID_IOC_TYPES:
        raise ValueError(f"Invalid ioc_type '{ioc_type}'. Expected one of {sorted(VALID_IOC_TYPES)}")
    severity = str(payload.get("severity", Severity.MEDIUM.value)).lower()
    if severity not in VALID_SEVERITIES:
        raise ValueError(f"Invalid severity '{severity}'. Expected one of {sorted(VALID_SEVERITIES)}")
    value = str(payload["value"]).strip()
    if ioc_type in {"domain", "md5", "sha1", "sha256", "email"}:
        value = value.lower()
    now = _utc_now_iso()
    ioc_id = payload.get("id") or f"ioc-{uuid.uuid4().hex[:8]}"
    record: Dict[str, Any] = {
        "id": ioc_id,
        "ioc_type": ioc_type,
        "value": value,
        "confidence": float(payload.get("confidence", 0.8)),
        "severity": severity,
        "source": str(payload.get("source", "analyst")),
        "tags": list(payload.get("tags") or []),
        "description": str(payload.get("description", "")),
        "first_seen": now,
        "last_seen": now,
    }
    with store.lock:
        store.iocs[ioc_id] = record
    return dict(record)


def delete_ioc(store: InMemoryStore, ioc_id: str) -> None:
    with store.lock:
        if ioc_id not in store.iocs:
            raise KeyError(f"IOC not found: {ioc_id}")
        del store.iocs[ioc_id]


def lookup_ioc(store: InMemoryStore, value: str) -> Dict[str, Any]:
    normalized = value.strip().lower()
    with store.lock:
        matches = [
            dict(ioc)
            for ioc in store.iocs.values()
            if ioc.get("value", "").strip().lower() == normalized
        ]
    if not matches:
        return {"query": value, "matched": False, "risk_score": 0.0, "matches": []}
    score = max(
        _SEVERITY_WEIGHT.get(m.get("severity", "medium"), 50.0) * float(m.get("confidence", 0.5))
        for m in matches
    )
    return {
        "query": value,
        "matched": True,
        "risk_score": round(min(100.0, score), 2),
        "matches": matches,
    }


def export_stix_bundle(store: InMemoryStore) -> Dict[str, Any]:
    with store.lock:
        iocs = [dict(i) for i in store.iocs.values()]
    objects: List[Dict[str, Any]] = []
    for ioc in iocs:
        builder = _STIX_PATTERN_MAP.get(ioc["ioc_type"], lambda v: f"[artifact:payload_bin = '{v}']")
        objects.append(
            {
                "type": "indicator",
                "spec_version": "2.1",
                "id": f"indicator--{uuid.uuid5(uuid.NAMESPACE_URL, ioc['id'] + ':' + ioc['value'])}",
                "created": ioc["first_seen"],
                "modified": ioc["last_seen"],
                "name": f"{ioc['ioc_type'].upper()}: {ioc['value']}",
                "description": ioc.get("description", ""),
                "pattern": builder(ioc["value"]),
                "pattern_type": "stix",
                "valid_from": ioc["first_seen"],
                "confidence": int(round(float(ioc.get("confidence", 0.5)) * 100)),
                "labels": list(ioc.get("tags") or ["malicious-activity"]),
            }
        )
    return {
        "type": "bundle",
        "id": f"bundle--{uuid.uuid4()}",
        "spec_version": "2.1",
        "objects": objects,
    }


def list_findings(
    store: InMemoryStore,
    severity: Optional[str] = None,
    scanner: Optional[str] = None,
    finding_status: Optional[str] = None,
    cwe: Optional[str] = None,
) -> List[Dict[str, Any]]:
    with store.lock:
        items = [dict(f) for f in store.findings.values()]
    if severity:
        sev = severity.lower()
        items = [f for f in items if f.get("severity", "").lower() == sev]
    if scanner:
        sc = scanner.lower()
        items = [f for f in items if f.get("scanner", "").lower() == sc]
    if finding_status:
        st = finding_status.lower()
        items = [f for f in items if f.get("status", "").lower() == st]
    if cwe:
        target = cwe.upper()
        items = [f for f in items if (f.get("cwe") or "").upper() == target]
    items.sort(key=lambda f: float(f.get("cvss_score", 0.0)), reverse=True)
    return items


def create_finding(store: InMemoryStore, payload: Dict[str, Any]) -> Dict[str, Any]:
    severity = str(payload.get("severity", Severity.MEDIUM.value)).lower()
    if severity not in VALID_SEVERITIES:
        raise ValueError(f"Invalid severity '{severity}'. Expected one of {sorted(VALID_SEVERITIES)}")
    cvss = float(payload.get("cvss_score", 5.0))
    if not (0.0 <= cvss <= 10.0):
        raise ValueError("cvss_score must be between 0.0 and 10.0")
    finding_id = payload.get("id") or f"fnd-{uuid.uuid4().hex[:8]}"
    record: Dict[str, Any] = {
        "id": finding_id,
        "title": str(payload["title"]),
        "scanner": str(payload.get("scanner", "sast")),
        "severity": severity,
        "status": FindingStatus.OPEN.value,
        "file_path": str(payload["file_path"]),
        "line": payload.get("line"),
        "cwe": payload.get("cwe"),
        "cvss_score": cvss,
        "remediation": str(payload.get("remediation", "")),
        "created_at": _utc_now_iso(),
    }
    with store.lock:
        store.findings[finding_id] = record
    return dict(record)


def update_finding(store: InMemoryStore, finding_id: str, changes: Dict[str, Any]) -> Dict[str, Any]:
    with store.lock:
        if finding_id not in store.findings:
            raise KeyError(f"Finding not found: {finding_id}")
        record = store.findings[finding_id]
        if "status" in changes and changes["status"] is not None:
            new_status = str(changes["status"]).lower()
            if new_status not in VALID_FINDING_STATUSES:
                raise ValueError(
                    f"Invalid status '{new_status}'. Expected one of {sorted(VALID_FINDING_STATUSES)}"
                )
            record["status"] = new_status
        if "severity" in changes and changes["severity"] is not None:
            new_sev = str(changes["severity"]).lower()
            if new_sev not in VALID_SEVERITIES:
                raise ValueError(f"Invalid severity '{new_sev}'. Expected one of {sorted(VALID_SEVERITIES)}")
            record["severity"] = new_sev
        if "remediation" in changes and changes["remediation"] is not None:
            record["remediation"] = str(changes["remediation"])
        return dict(record)


def _scorecard_for_controls(framework: str, controls: List[Dict[str, Any]]) -> Dict[str, Any]:
    applicable = [c for c in controls if c.get("status") != ControlStatus.NOT_APPLICABLE.value]
    compliant = sum(1 for c in applicable if c.get("status") == ControlStatus.COMPLIANT.value)
    partial = sum(1 for c in applicable if c.get("status") == ControlStatus.PARTIAL.value)
    non_compliant = sum(1 for c in applicable if c.get("status") == ControlStatus.NON_COMPLIANT.value)
    total = len(applicable)
    score = ((compliant + 0.5 * partial) / total * 100.0) if total else 100.0
    return {
        "framework": framework,
        "total_controls": total,
        "compliant": compliant,
        "partial": partial,
        "non_compliant": non_compliant,
        "score_percent": round(score, 1),
        "controls": controls,
    }


def list_compliance_scorecards(store: InMemoryStore) -> List[Dict[str, Any]]:
    with store.lock:
        frameworks = {fw: [dict(c) for c in ctrls.values()] for fw, ctrls in store.compliance.items()}
    return [_scorecard_for_controls(fw, ctrls) for fw, ctrls in sorted(frameworks.items())]


def get_compliance_scorecard(store: InMemoryStore, framework: str) -> Dict[str, Any]:
    with store.lock:
        match_key = next((k for k in store.compliance if k.lower() == framework.lower()), None)
        if match_key is None:
            raise KeyError(f"Compliance framework not found: {framework}")
        controls = [dict(c) for c in store.compliance[match_key].values()]
    return _scorecard_for_controls(match_key, controls)


def update_compliance_control(
    store: InMemoryStore,
    framework: str,
    control_id: str,
    new_status: str,
    evidence: Optional[str] = None,
) -> Dict[str, Any]:
    st = new_status.lower()
    if st not in VALID_CONTROL_STATUSES:
        raise ValueError(f"Invalid control status '{st}'. Expected one of {sorted(VALID_CONTROL_STATUSES)}")
    with store.lock:
        match_fw = next((k for k in store.compliance if k.lower() == framework.lower()), None)
        if match_fw is None:
            raise KeyError(f"Compliance framework not found: {framework}")
        controls = store.compliance[match_fw]
        if control_id not in controls:
            raise KeyError(f"Control not found: {match_fw}/{control_id}")
        ctrl = controls[control_id]
        ctrl["status"] = st
        if evidence is not None:
            ctrl["evidence"] = evidence
        ctrl["updated_at"] = _utc_now_iso()
        return dict(ctrl)


def _store_from_request(request: Request) -> InMemoryStore:
    return getattr(request.app.state, "store", None) or get_default_store()


if HAS_FASTAPI:
    router = APIRouter(prefix="/api/v1", tags=["intel-appsec-compliance"])

    @router.get("/iocs")
    async def api_list_iocs(
        request: Request,
        ioc_type: Optional[str] = Query(default=None),
        min_confidence: float = Query(default=0.0, ge=0.0, le=1.0),
        tag: Optional[str] = Query(default=None),
        q: Optional[str] = Query(default=None),
    ) -> Dict[str, Any]:
        items = list_iocs(
            _store_from_request(request),
            ioc_type=ioc_type,
            min_confidence=min_confidence,
            tag=tag,
            query=q,
        )
        return {"items": items, "total": len(items)}

    @router.get("/iocs/lookup")
    async def api_lookup_ioc(
        request: Request,
        value: str = Query(..., min_length=1),
    ) -> Dict[str, Any]:
        return lookup_ioc(_store_from_request(request), value=value)

    @router.get("/iocs/export/stix")
    async def api_export_stix(request: Request) -> Dict[str, Any]:
        return export_stix_bundle(_store_from_request(request))

    @router.post("/iocs", status_code=status.HTTP_201_CREATED)
    async def api_create_ioc(request: Request, payload: IOCCreate) -> Dict[str, Any]:
        return create_ioc(_store_from_request(request), payload.model_dump())

    @router.delete("/iocs/{ioc_id}", status_code=status.HTTP_204_NO_CONTENT)
    async def api_delete_ioc(request: Request, ioc_id: str) -> None:
        try:
            delete_ioc(_store_from_request(request), ioc_id)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @router.get("/findings")
    async def api_list_findings(
        request: Request,
        severity: Optional[str] = Query(default=None),
        scanner: Optional[str] = Query(default=None),
        finding_status: Optional[str] = Query(default=None, alias="status"),
        cwe: Optional[str] = Query(default=None),
    ) -> Dict[str, Any]:
        items = list_findings(
            _store_from_request(request),
            severity=severity,
            scanner=scanner,
            finding_status=finding_status,
            cwe=cwe,
        )
        return {"items": items, "total": len(items)}

    @router.post("/findings", status_code=status.HTTP_201_CREATED)
    async def api_create_finding(request: Request, payload: AppSecFindingCreate) -> Dict[str, Any]:
        return create_finding(_store_from_request(request), payload.model_dump())

    @router.patch("/findings/{finding_id}")
    async def api_update_finding(
        request: Request,
        finding_id: str,
        payload: AppSecFindingUpdate,
    ) -> Dict[str, Any]:
        try:
            return update_finding(
                _store_from_request(request),
                finding_id,
                payload.model_dump(exclude_none=True),
            )
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @router.get("/compliance")
    async def api_list_compliance(request: Request) -> Dict[str, Any]:
        items = list_compliance_scorecards(_store_from_request(request))
        overall = (
            round(sum(s["score_percent"] for s in items) / len(items), 1)
            if items
            else 0.0
        )
        return {"overall_score_percent": overall, "frameworks": items}

    @router.get("/compliance/{framework}")
    async def api_get_compliance(request: Request, framework: str) -> Dict[str, Any]:
        try:
            return get_compliance_scorecard(_store_from_request(request), framework)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @router.patch("/compliance/{framework}/{control_id}")
    async def api_update_compliance_control(
        request: Request,
        framework: str,
        control_id: str,
        payload: ComplianceControlUpdate,
    ) -> Dict[str, Any]:
        try:
            return update_compliance_control(
                _store_from_request(request),
                framework=framework,
                control_id=control_id,
                new_status=payload.status,
                evidence=payload.evidence,
            )
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
else:  # pragma: no cover
    router = None
