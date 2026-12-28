"""Tamper-evident SHA-256 hash-chained audit log with optional HMAC signing."""

from __future__ import annotations

import hashlib
import hmac
import json
import threading
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

GENESIS_HASH = "0" * 64


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _canonical_json(data: Any) -> str:
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _compute_entry_hash(
    *,
    index: int,
    timestamp: str,
    actor: str,
    action: str,
    resource: str,
    outcome: str,
    details: dict[str, Any],
    prev_hash: str,
) -> str:
    payload = {
        "index": index,
        "timestamp": timestamp,
        "actor": actor,
        "action": action,
        "resource": resource,
        "outcome": outcome,
        "details": details,
        "prev_hash": prev_hash,
    }
    return hashlib.sha256(_canonical_json(payload).encode("utf-8")).hexdigest()


def _compute_signature(entry_hash: str, signing_key: bytes) -> str:
    return hmac.new(signing_key, entry_hash.encode("utf-8"), hashlib.sha256).hexdigest()


@dataclass(frozen=True)
class AuditEntry:
    """Single immutable event linked into a cryptographic audit hash chain."""

    index: int
    timestamp: str
    actor: str
    action: str
    resource: str
    outcome: str
    details: dict[str, Any]
    prev_hash: str
    entry_hash: str
    signature: str | None = None

    def to_dict(self) -> dict[str, Any]:
        record: dict[str, Any] = {
            "index": self.index,
            "timestamp": self.timestamp,
            "actor": self.actor,
            "action": self.action,
            "resource": self.resource,
            "outcome": self.outcome,
            "details": dict(self.details),
            "prev_hash": self.prev_hash,
            "entry_hash": self.entry_hash,
        }
        if self.signature is not None:
            record["signature"] = self.signature
        return record

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> AuditEntry:
        return cls(
            index=int(data["index"]),
            timestamp=str(data["timestamp"]),
            actor=str(data["actor"]),
            action=str(data["action"]),
            resource=str(data["resource"]),
            outcome=str(data["outcome"]),
            details=dict(data.get("details") or {}),
            prev_hash=str(data["prev_hash"]),
            entry_hash=str(data["entry_hash"]),
            signature=data.get("signature"),
        )


@dataclass(frozen=True)
class VerificationResult:
    """Detailed verification result for an ``AuditChain``."""

    valid: bool
    checked_entries: int
    broken_at_index: int | None = None
    issues: tuple[str, ...] = field(default_factory=tuple)

    def to_dict(self) -> dict[str, Any]:
        return {
            "valid": self.valid,
            "checked_entries": self.checked_entries,
            "broken_at_index": self.broken_at_index,
            "issues": list(self.issues),
        }


class AuditChain:
    """Thread-safe append-only audit log protected by SHA-256 hash chaining."""

    def __init__(self, *, signing_key: str | bytes | None = None) -> None:
        self._lock = threading.RLock()
        self._entries: list[AuditEntry] = []
        if signing_key is None:
            self._signing_key: bytes | None = None
        elif isinstance(signing_key, str):
            self._signing_key = signing_key.encode("utf-8")
        else:
            self._signing_key = signing_key

    def __len__(self) -> int:
        with self._lock:
            return len(self._entries)

    @property
    def tip_hash(self) -> str:
        with self._lock:
            return self._entries[-1].entry_hash if self._entries else GENESIS_HASH

    def entries(self) -> list[AuditEntry]:
        with self._lock:
            return list(self._entries)

    def append(
        self,
        *,
        actor: str,
        action: str,
        resource: str,
        outcome: str = "success",
        details: dict[str, Any] | None = None,
        timestamp: str | None = None,
    ) -> AuditEntry:
        """Append a new cryptographically chained entry and return it."""
        clean_details = dict(details or {})
        ts = timestamp or _utc_now()
        with self._lock:
            index = len(self._entries)
            prev_hash = self._entries[-1].entry_hash if self._entries else GENESIS_HASH
            entry_hash = _compute_entry_hash(
                index=index,
                timestamp=ts,
                actor=actor,
                action=action,
                resource=resource,
                outcome=outcome,
                details=clean_details,
                prev_hash=prev_hash,
            )
            signature = (
                _compute_signature(entry_hash, self._signing_key)
                if self._signing_key is not None
                else None
            )
            entry = AuditEntry(
                index=index,
                timestamp=ts,
                actor=actor,
                action=action,
                resource=resource,
                outcome=outcome,
                details=clean_details,
                prev_hash=prev_hash,
                entry_hash=entry_hash,
                signature=signature,
            )
            self._entries.append(entry)
            return entry

    def verify(self, *, signing_key: str | bytes | None = None) -> VerificationResult:
        """Verify sequential indices, hash links, digests, and optional HMAC signatures."""
        key: bytes | None
        if signing_key is not None:
            key = signing_key.encode("utf-8") if isinstance(signing_key, str) else signing_key
        else:
            key = self._signing_key

        with self._lock:
            snapshot = list(self._entries)

        issues: list[str] = []
        broken_at: int | None = None
        expected_prev = GENESIS_HASH

        for position, entry in enumerate(snapshot):
            if entry.index != position:
                issues.append(f"Index mismatch at position {position}: found {entry.index}")
                broken_at = broken_at if broken_at is not None else position
            if entry.prev_hash != expected_prev:
                issues.append(
                    f"Broken link at index {entry.index}: expected prev_hash {expected_prev[:12]}..."
                )
                broken_at = broken_at if broken_at is not None else entry.index
            recomputed = _compute_entry_hash(
                index=entry.index,
                timestamp=entry.timestamp,
                actor=entry.actor,
                action=entry.action,
                resource=entry.resource,
                outcome=entry.outcome,
                details=entry.details,
                prev_hash=entry.prev_hash,
            )
            if not hmac.compare_digest(recomputed, entry.entry_hash):
                issues.append(f"Entry hash mismatch at index {entry.index}")
                broken_at = broken_at if broken_at is not None else entry.index
            if key is not None:
                if entry.signature is None:
                    issues.append(f"Missing HMAC signature at index {entry.index}")
                    broken_at = broken_at if broken_at is not None else entry.index
                else:
                    expected_sig = _compute_signature(entry.entry_hash, key)
                    if not hmac.compare_digest(expected_sig, entry.signature):
                        issues.append(f"Invalid HMAC signature at index {entry.index}")
                        broken_at = broken_at if broken_at is not None else entry.index
            expected_prev = entry.entry_hash

        return VerificationResult(
            valid=len(issues) == 0,
            checked_entries=len(snapshot),
            broken_at_index=broken_at,
            issues=tuple(issues),
        )

    def export_jsonl(self, path: str | Path) -> Path:
        """Persist all entries to a newline-delimited JSON file."""
        destination = Path(path)
        destination.parent.mkdir(parents=True, exist_ok=True)
        with self._lock:
            lines = [_canonical_json(entry.to_dict()) for entry in self._entries]
        destination.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
        return destination

    @classmethod
    def load_jsonl(
        cls,
        path: str | Path,
        *,
        signing_key: str | bytes | None = None,
    ) -> AuditChain:
        """Load entries from JSONL into a new ``AuditChain`` instance."""
        source = Path(path)
        chain = cls(signing_key=signing_key)
        for line in source.read_text(encoding="utf-8").splitlines():
            stripped = line.strip()
            if not stripped:
                continue
            chain._entries.append(AuditEntry.from_dict(json.loads(stripped)))
        return chain
