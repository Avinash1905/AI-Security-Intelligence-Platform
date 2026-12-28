"""CycloneDX-style Software Bill of Materials (SBOM) generator."""

from __future__ import annotations

import hashlib
import json
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Iterable

from aisip.appsec.sca import Dependency, parse_package_json, parse_requirements_txt

_PURL_TYPE_MAP = {
    "pypi": "pypi",
    "npm": "npm",
    "golang": "golang",
    "maven": "maven",
    "cargo": "cargo",
}


def build_purl(ecosystem: str, name: str, version: str = "") -> str:
    """Build a Package URL (pkg:type/name@version) identifier."""
    purl_type = _PURL_TYPE_MAP.get(ecosystem.lower(), ecosystem.lower() or "generic")
    clean_name = name.strip().lower().replace("_", "-") if purl_type == "pypi" else name.strip()
    clean_version = version.strip().lstrip("=<>~^")
    if clean_version:
        return f"pkg:{purl_type}/{clean_name}@{clean_version}"
    return f"pkg:{purl_type}/{clean_name}"


@dataclass(frozen=True)
class SBOMComponent:
    """Single software component entry inside an SBOM document."""

    name: str
    version: str
    ecosystem: str = "pypi"
    component_type: str = "library"
    scope: str = "required"
    supplier: str = ""
    licenses: tuple[str, ...] = ()
    hashes: dict[str, str] = field(default_factory=dict)
    properties: dict[str, str] = field(default_factory=dict)

    @property
    def bom_ref(self) -> str:
        return build_purl(self.ecosystem, self.name, self.version)

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "type": self.component_type,
            "bom-ref": self.bom_ref,
            "name": self.name,
            "version": self.version or "unspecified",
            "purl": self.bom_ref,
            "scope": self.scope,
        }
        if self.supplier:
            payload["supplier"] = {"name": self.supplier}
        if self.licenses:
            payload["licenses"] = [{"license": {"id": lic}} for lic in self.licenses]
        if self.hashes:
            payload["hashes"] = [
                {"alg": alg.upper(), "content": digest}
                for alg, digest in sorted(self.hashes.items())
            ]
        if self.properties:
            payload["properties"] = [
                {"name": key, "value": value}
                for key, value in sorted(self.properties.items())
            ]
        return payload


@dataclass
class SBOMDocument:
    """CycloneDX-inspired SBOM document supporting serialization and diffing."""

    project_name: str
    project_version: str = "0.0.0"
    spec_version: str = "1.5"
    tool_name: str = "aisip-sbom"
    serial_number: str = field(default_factory=lambda: f"urn:uuid:{uuid.uuid4()}")
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    components: list[SBOMComponent] = field(default_factory=list)
    dependencies: dict[str, set[str]] = field(default_factory=dict)

    def add_component(self, component: SBOMComponent, parent_ref: str | None = None) -> str:
        """Register a component (deduplicated by bom-ref) and link optional parent edge."""
        ref = component.bom_ref
        if not any(existing.bom_ref == ref for existing in self.components):
            self.components.append(component)
        self.dependencies.setdefault(ref, set())
        if parent_ref:
            self.dependencies.setdefault(parent_ref, set()).add(ref)
        return ref

    def sort_components(self) -> None:
        self.components.sort(key=lambda c: c.bom_ref)

    def content_digest(self) -> str:
        """Return a deterministic SHA-256 digest of the sorted component inventory."""
        refs = sorted(component.bom_ref for component in self.components)
        return hashlib.sha256("\n".join(refs).encode("utf-8")).hexdigest()

    def to_dict(self) -> dict[str, Any]:
        sorted_components = sorted(self.components, key=lambda c: c.bom_ref)
        dep_entries = [
            {"ref": ref, "dependsOn": sorted(children)}
            for ref, children in sorted(self.dependencies.items())
        ]
        return {
            "bomFormat": "CycloneDX",
            "specVersion": self.spec_version,
            "serialNumber": self.serial_number,
            "version": 1,
            "metadata": {
                "timestamp": self.timestamp,
                "tools": [{"vendor": "aisip", "name": self.tool_name}],
                "component": {
                    "type": "application",
                    "name": self.project_name,
                    "version": self.project_version,
                },
                "properties": [{"name": "aisip:inventory_digest", "value": self.content_digest()}],
            },
            "components": [comp.to_dict() for comp in sorted_components],
            "dependencies": dep_entries,
        }

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent, sort_keys=False)

    def diff_components(self, other: "SBOMDocument") -> dict[str, list[str]]:
        """Compare component inventories between two SBOM snapshots."""
        current = {c.bom_ref for c in self.components}
        previous = {c.bom_ref for c in other.components}
        return {
            "added": sorted(current - previous),
            "removed": sorted(previous - current),
            "unchanged": sorted(current & previous),
        }


def component_from_dependency(dep: Dependency) -> SBOMComponent:
    """Convert an SCA Dependency entry into an SBOMComponent."""
    version = dep.version_spec.lstrip("=<>~^") if dep.version_spec else "unspecified"
    return SBOMComponent(
        name=dep.name,
        version=version,
        ecosystem=dep.ecosystem,
        properties={"source_manifest": dep.file_path},
    )


def build_sbom_from_dependencies(
    project_name: str,
    dependencies: Iterable[Dependency],
    project_version: str = "0.0.0",
) -> SBOMDocument:
    """Create an SBOMDocument linked to a root application node."""
    doc = SBOMDocument(project_name=project_name, project_version=project_version)
    root_ref = f"pkg:application/{project_name.lower()}@{project_version}"
    doc.dependencies.setdefault(root_ref, set())
    for dep in dependencies:
        doc.add_component(component_from_dependency(dep), parent_ref=root_ref)
    doc.sort_components()
    return doc


def build_sbom_from_manifests(
    project_name: str,
    manifests: dict[str, str],
    project_version: str = "0.0.0",
) -> SBOMDocument:
    """Generate an SBOM directly from inline manifest filename-to-text pairs."""
    collected: list[Dependency] = []
    for path_label, content in manifests.items():
        lowered = path_label.lower()
        if lowered.endswith(".txt") and "requirements" in lowered:
            collected.extend(parse_requirements_txt(content, path_label))
        elif lowered.endswith("package.json"):
            collected.extend(parse_package_json(content, path_label))
    return build_sbom_from_dependencies(project_name, collected, project_version)
