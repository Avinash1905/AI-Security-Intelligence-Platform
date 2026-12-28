"""Tamper-evident compliance evidence collector and SHA-256 hash sealer."""

from __future__ import annotations

import hashlib
import json
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _canonical_json(payload: Any) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def compute_sha256(data: bytes | str) -> str:
    """Return the hex-encoded SHA-256 digest of ``data``."""
    raw = data.encode("utf-8") if isinstance(data, str) else data
    return hashlib.sha256(raw).hexdigest()


@dataclass(frozen=True)
class EvidenceArtifact:
    """Single sealed compliance evidence artifact bound to one or more controls."""

    artifact_id: str
    control_ids: tuple[str, ...]
    title: str
    source: str
    artifact_type: str
    content_hash: str
    size_bytes: int
    collected_at: str
    collector: str
    metadata: dict[str, Any] = field(default_factory=dict)
    content: str | None = None

    def to_dict(self, *, include_content: bool = False) -> dict[str, Any]:
        record: dict[str, Any] = {
            "artifact_id": self.artifact_id,
            "control_ids": list(self.control_ids),
            "title": self.title,
            "source": self.source,
            "artifact_type": self.artifact_type,
            "content_hash": self.content_hash,
            "size_bytes": self.size_bytes,
            "collected_at": self.collected_at,
            "collector": self.collector,
            "metadata": dict(self.metadata),
        }
        if include_content and self.content is not None:
            record["content"] = self.content
        return record

    def verify_integrity(self) -> bool:
        """Verify inline content still matches the recorded SHA-256 digest."""
        if self.content is None:
            return True
        return compute_sha256(self.content) == self.content_hash


@dataclass(frozen=True)
class EvidenceBundle:
    """Sealed manifest grouping evidence artifacts with a deterministic root hash."""

    bundle_id: str
    organization: str
    framework: str
    created_at: str
    artifacts: tuple[EvidenceArtifact, ...]
    manifest_hash: str

    def to_dict(self, *, include_content: bool = False) -> dict[str, Any]:
        return {
            "bundle_id": self.bundle_id,
            "organization": self.organization,
            "framework": self.framework,
            "created_at": self.created_at,
            "manifest_hash": self.manifest_hash,
            "artifact_count": len(self.artifacts),
            "artifacts": [a.to_dict(include_content=include_content) for a in self.artifacts],
        }


def compute_manifest_hash(
    organization: str,
    framework: str,
    artifacts: tuple[EvidenceArtifact, ...] | list[EvidenceArtifact],
) -> str:
    """Compute a deterministic SHA-256 seal over the bundle's artifact digests."""
    digest_entries = sorted(
        (
            {
                "artifact_id": a.artifact_id,
                "control_ids": sorted(a.control_ids),
                "content_hash": a.content_hash,
                "collected_at": a.collected_at,
            }
            for a in artifacts
        ),
        key=lambda item: item["artifact_id"],
    )
    envelope = {
        "organization": organization,
        "framework": framework,
        "artifacts": digest_entries,
    }
    return compute_sha256(_canonical_json(envelope))


def verify_bundle(bundle: EvidenceBundle) -> tuple[bool, list[str]]:
    """Verify both per-artifact hashes and the sealed bundle manifest hash."""
    issues: list[str] = []
    for artifact in bundle.artifacts:
        if not artifact.verify_integrity():
            issues.append(f"Artifact {artifact.artifact_id} failed SHA-256 content verification.")
    expected_manifest = compute_manifest_hash(
        bundle.organization, bundle.framework, bundle.artifacts
    )
    if expected_manifest != bundle.manifest_hash:
        issues.append(
            f"Manifest hash mismatch: expected {expected_manifest}, got {bundle.manifest_hash}."
        )
    return (len(issues) == 0, issues)


class EvidenceCollector:
    """Stateful collector that captures, hashes, and seals compliance evidence."""

    def __init__(self, organization: str, collector: str = "aisip-collector") -> None:
        self.organization = organization
        self.collector = collector
        self._artifacts: list[EvidenceArtifact] = []

    def add_text(
        self,
        *,
        control_ids: list[str] | tuple[str, ...],
        title: str,
        content: str,
        source: str = "manual",
        artifact_type: str = "text/plain",
        metadata: dict[str, Any] | None = None,
        retain_content: bool = True,
    ) -> EvidenceArtifact:
        """Hash and record a textual evidence artifact."""
        raw_bytes = content.encode("utf-8")
        artifact = EvidenceArtifact(
            artifact_id=f"ev-{uuid.uuid4().hex[:12]}",
            control_ids=tuple(sorted(set(control_ids))),
            title=title,
            source=source,
            artifact_type=artifact_type,
            content_hash=compute_sha256(raw_bytes),
            size_bytes=len(raw_bytes),
            collected_at=_utc_now(),
            collector=self.collector,
            metadata=dict(metadata or {}),
            content=content if retain_content else None,
        )
        self._artifacts.append(artifact)
        return artifact

    def add_json(
        self,
        *,
        control_ids: list[str] | tuple[str, ...],
        title: str,
        payload: Any,
        source: str = "automated",
        metadata: dict[str, Any] | None = None,
        retain_content: bool = True,
    ) -> EvidenceArtifact:
        """Canonically serialize JSON payload, hash it, and store the artifact."""
        serialized = _canonical_json(payload)
        return self.add_text(
            control_ids=control_ids,
            title=title,
            content=serialized,
            source=source,
            artifact_type="application/json",
            metadata=metadata,
            retain_content=retain_content,
        )

    def add_file(
        self,
        path: str | Path,
        *,
        control_ids: list[str] | tuple[str, ...],
        title: str | None = None,
        source: str = "filesystem",
        artifact_type: str = "application/octet-stream",
        metadata: dict[str, Any] | None = None,
    ) -> EvidenceArtifact:
        """Hash a local file in streaming chunks without loading it into memory."""
        file_path = Path(path)
        digest = hashlib.sha256()
        total = 0
        with file_path.open("rb") as handle:
            while chunk := handle.read(65536):
                digest.update(chunk)
                total += len(chunk)
        meta = dict(metadata or {})
        meta.setdefault("filename", file_path.name)
        artifact = EvidenceArtifact(
            artifact_id=f"ev-{uuid.uuid4().hex[:12]}",
            control_ids=tuple(sorted(set(control_ids))),
            title=title or file_path.name,
            source=source,
            artifact_type=artifact_type,
            content_hash=digest.hexdigest(),
            size_bytes=total,
            collected_at=_utc_now(),
            collector=self.collector,
            metadata=meta,
            content=None,
        )
        self._artifacts.append(artifact)
        return artifact

    def artifacts_for_control(self, control_id: str) -> list[EvidenceArtifact]:
        """Return all collected artifacts linked to ``control_id``."""
        return [a for a in self._artifacts if control_id in a.control_ids]

    def seal_bundle(self, framework: str) -> EvidenceBundle:
        """Seal collected artifacts into an immutable ``EvidenceBundle``."""
        frozen = tuple(self._artifacts)
        manifest_hash = compute_manifest_hash(self.organization, framework, frozen)
        return EvidenceBundle(
            bundle_id=f"bnd-{uuid.uuid4().hex[:12]}",
            organization=self.organization,
            framework=framework,
            created_at=_utc_now(),
            artifacts=frozen,
            manifest_hash=manifest_hash,
        )

    def export_manifest(
        self,
        bundle: EvidenceBundle,
        output_path: str | Path,
        *,
        include_content: bool = False,
    ) -> Path:
        """Write a sealed ``EvidenceBundle`` manifest as formatted JSON."""
        destination = Path(output_path)
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(
            json.dumps(bundle.to_dict(include_content=include_content), indent=2, sort_keys=True),
            encoding="utf-8",
        )
        return destination
