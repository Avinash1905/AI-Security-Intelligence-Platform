"""Defensive Kubernetes workload manifest security linter (stdlib only)."""

from __future__ import annotations

import json
from typing import Any

from aisip.appsec.base import (
    BaseScanner,
    Confidence,
    Finding,
    FindingCategory,
    Location,
    ScanResult,
    ScanTarget,
    Severity,
)

_WORKLOAD_KINDS = frozenset(
    {"Pod", "Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job", "CronJob"}
)
_DANGEROUS_CAPS = frozenset({"ALL", "SYS_ADMIN", "NET_ADMIN", "SYS_PTRACE", "DAC_OVERRIDE"})


def _parse_simple_yaml_documents(content: str) -> list[dict[str, Any]]:
    """Parse JSON or indentation-based YAML subset into document dictionaries."""
    stripped = content.strip()
    if not stripped:
        return []
    if stripped.startswith("{") or stripped.startswith("["):
        try:
            loaded = json.loads(stripped)
            return loaded if isinstance(loaded, list) else [loaded]
        except json.JSONDecodeError:
            return []

    documents: list[dict[str, Any]] = []
    for chunk in stripped.split("\n---"):
        doc = _parse_yaml_block(chunk.splitlines())
        if isinstance(doc, dict) and doc:
            documents.append(doc)
    return documents


def _parse_scalar(raw: str) -> Any:
    val = raw.strip()
    if val in {"true", "True"}:
        return True
    if val in {"false", "False"}:
        return False
    if val in {"null", "None", "~", ""}:
        return None
    if (val.startswith('"') and val.endswith('"')) or (val.startswith("'") and val.endswith("'")):
        return val[1:-1]
    if val.isdigit():
        return int(val)
    return val


def _parse_yaml_block(lines: list[str]) -> dict[str, Any]:
    """Minimal indentation-aware parser sufficient for Kubernetes workload specs."""
    root: dict[str, Any] = {}
    stack: list[tuple[int, Any]] = [(-1, root)]

    cleaned = [
        (len(line) - len(line.lstrip(" ")), line.strip())
        for line in lines
        if line.strip() and not line.strip().startswith("#") and line.strip() != "---"
    ]
    for idx, (indent, text) in enumerate(cleaned):
        while len(stack) > 1 and indent <= stack[-1][0]:
            stack.pop()
        parent = stack[-1][1]
        next_is_list = idx + 1 < len(cleaned) and cleaned[idx + 1][1].startswith("- ") and cleaned[idx + 1][0] >= indent

        if text.startswith("- "):
            item_text = text[2:].strip()
            if not isinstance(parent, list):
                continue
            if ":" in item_text and not item_text.startswith(("http:", "https:")):
                key, value = item_text.split(":", 1)
                entry: dict[str, Any] = {key.strip(): _parse_scalar(value) if value.strip() else {}}
                parent.append(entry)
                stack.append((indent, entry))
            else:
                parent.append(_parse_scalar(item_text))
            continue

        if ":" not in text:
            continue
        key, value = text.split(":", 1)
        key = key.strip()
        value = value.strip()
        if isinstance(parent, dict):
            if value:
                if value.startswith("[") and value.endswith("]"):
                    inner = value[1:-1].strip()
                    parent[key] = [_parse_scalar(p) for p in inner.split(",")] if inner else []
                else:
                    parent[key] = _parse_scalar(value)
            else:
                container: Any = [] if next_is_list else {}
                parent[key] = container
                stack.append((indent, container))
    return root


def _extract_pod_spec(doc: dict[str, Any]) -> dict[str, Any]:
    kind = str(doc.get("kind", ""))
    spec = doc.get("spec")
    if not isinstance(spec, dict):
        return {}
    if kind == "Pod":
        return spec
    if kind == "CronJob":
        job_spec = spec.get("jobTemplate", {}).get("spec", {})
        return job_spec.get("template", {}).get("spec", {}) if isinstance(job_spec, dict) else {}
    template = spec.get("template", {})
    if isinstance(template, dict) and isinstance(template.get("spec"), dict):
        return template["spec"]
    return {}


class KubernetesLinter(BaseScanner):
    """Lint Kubernetes manifests for common workload hardening gaps."""

    name = "kubernetes-manifest-linter"
    category = FindingCategory.KUBERNETES

    def lint_document(self, doc: dict[str, Any], file_path: str = "manifest.yaml") -> list[Finding]:
        """Evaluate a single parsed Kubernetes manifest dictionary."""
        kind = str(doc.get("kind", ""))
        if kind not in _WORKLOAD_KINDS:
            return []
        meta_name = str(doc.get("metadata", {}).get("name", "unnamed"))
        pod_spec = _extract_pod_spec(doc)
        if not pod_spec:
            return []

        findings: list[Finding] = []
        for flag, rule_id, title, sev in (
            ("hostNetwork", "K8S-001", "Pod uses host network namespace", Severity.HIGH),
            ("hostPID", "K8S-002", "Pod uses host PID namespace", Severity.HIGH),
            ("hostIPC", "K8S-003", "Pod uses host IPC namespace", Severity.HIGH),
        ):
            if pod_spec.get(flag) is True:
                findings.append(
                    self._make_finding(
                        rule_id,
                        title,
                        f"{kind} '{meta_name}' enables {flag}, weakening pod isolation.",
                        sev,
                        file_path,
                        f"{flag}: true",
                        f"Set {flag}: false unless strictly required by platform infrastructure.",
                    )
                )

        if pod_spec.get("automountServiceAccountToken") is not False:
            findings.append(
                self._make_finding(
                    "K8S-004",
                    "Service account token auto-mounted",
                    f"{kind} '{meta_name}' does not disable automountServiceAccountToken.",
                    Severity.LOW,
                    file_path,
                    "automountServiceAccountToken",
                    "Set automountServiceAccountToken: false when API access is not needed.",
                )
            )

        pod_ctx = pod_spec.get("securityContext") or {}
        if not isinstance(pod_ctx, dict):
            pod_ctx = {}
        containers = list(pod_spec.get("containers") or []) + list(pod_spec.get("initContainers") or [])
        for container in containers:
            if isinstance(container, dict):
                findings.extend(self._lint_container(container, pod_ctx, file_path, meta_name))
        return findings

    def _lint_container(
        self,
        container: dict[str, Any],
        pod_ctx: dict[str, Any],
        file_path: str,
        workload: str,
    ) -> list[Finding]:
        cname = str(container.get("name", "container"))
        ctx = container.get("securityContext") or {}
        if not isinstance(ctx, dict):
            ctx = {}
        out: list[Finding] = []

        if ctx.get("privileged") is True:
            out.append(
                self._make_finding(
                    "K8S-005",
                    f"Privileged container: {cname}",
                    f"Container '{cname}' in '{workload}' runs in privileged mode.",
                    Severity.CRITICAL,
                    file_path,
                    f"container={cname} privileged=true",
                    "Remove privileged: true and grant only minimal required capabilities.",
                )
            )
        if ctx.get("allowPrivilegeEscalation") is not False:
            out.append(
                self._make_finding(
                    "K8S-006",
                    f"Privilege escalation not disabled: {cname}",
                    f"Container '{cname}' does not set allowPrivilegeEscalation: false.",
                    Severity.MEDIUM,
                    file_path,
                    f"container={cname} allowPrivilegeEscalation",
                    "Explicitly set securityContext.allowPrivilegeEscalation: false.",
                )
            )
        run_as_non_root = ctx.get("runAsNonRoot", pod_ctx.get("runAsNonRoot"))
        if run_as_non_root is not True:
            out.append(
                self._make_finding(
                    "K8S-007",
                    f"Container may run as root: {cname}",
                    f"Container '{cname}' does not enforce runAsNonRoot: true.",
                    Severity.HIGH,
                    file_path,
                    f"container={cname} runAsNonRoot",
                    "Set runAsNonRoot: true and specify an unprivileged runAsUser.",
                )
            )
        if ctx.get("readOnlyRootFilesystem") is not True:
            out.append(
                self._make_finding(
                    "K8S-008",
                    f"Writable root filesystem: {cname}",
                    f"Container '{cname}' does not set readOnlyRootFilesystem: true.",
                    Severity.LOW,
                    file_path,
                    f"container={cname} readOnlyRootFilesystem",
                    "Enable readOnlyRootFilesystem: true and mount writable emptyDir paths.",
                )
            )
        caps = ctx.get("capabilities") or {}
        if isinstance(caps, dict):
            added = {str(c).upper() for c in (caps.get("add") or [])}
            risky = sorted(added & _DANGEROUS_CAPS)
            if risky:
                out.append(
                    self._make_finding(
                        "K8S-009",
                        f"Excessive Linux capabilities on {cname}",
                        f"Container '{cname}' adds high-risk capabilities: {', '.join(risky)}.",
                        Severity.HIGH,
                        file_path,
                        f"capabilities.add={risky}",
                        "Drop ALL capabilities and add back only minimal required entries.",
                    )
                )
        resources = container.get("resources") or {}
        if not isinstance(resources, dict) or not resources.get("limits"):
            out.append(
                self._make_finding(
                    "K8S-010",
                    f"Missing resource limits: {cname}",
                    f"Container '{cname}' omits CPU/memory resource limits.",
                    Severity.LOW,
                    file_path,
                    f"container={cname} resources.limits",
                    "Define CPU and memory requests and limits for workload stability.",
                )
            )
        return out

    def _make_finding(
        self,
        rule_id: str,
        title: str,
        description: str,
        severity: Severity,
        file_path: str,
        snippet: str,
        remediation: str,
    ) -> Finding:
        return Finding(
            rule_id=rule_id,
            title=title,
            description=description,
            severity=severity,
            category=FindingCategory.KUBERNETES,
            confidence=Confidence.HIGH,
            location=Location(file_path=file_path, start_line=1, snippet=snippet),
            scanner=self.name,
            remediation=remediation,
            tags=("kubernetes", "hardening"),
        )

    def _run_scan(self, target: ScanTarget, result: ScanResult) -> None:
        for path_label, text in target.iter_sources(suffixes=(".yaml", ".yml", ".json")):
            docs = _parse_simple_yaml_documents(text)
            if not docs:
                continue
            result.scanned_files += 1
            for doc in docs:
                result.findings.extend(self.lint_document(doc, path_label))
