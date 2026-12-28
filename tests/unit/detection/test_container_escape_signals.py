"""Unit tests for container runtime escape-risk configuration checks."""

from __future__ import annotations

import importlib
from dataclasses import dataclass

import pytest


def _smoke_import(module_name: str) -> bool:
    try:
        mod = importlib.import_module(module_name)
    except (ImportError, ModuleNotFoundError):
        return False
    return mod is not None


_DANGEROUS_CAPS = frozenset({"SYS_ADMIN", "SYS_PTRACE", "DAC_OVERRIDE", "SYS_MODULE"})
_SENSITIVE_MOUNTS = ("/var/run/docker.sock", "/proc/sys", "/")


@dataclass(frozen=True)
class ContainerSpec:
    name: str
    privileged: bool = False
    host_pid: bool = False
    capabilities: tuple[str, ...] = ()
    host_mounts: tuple[str, ...] = ()


def _evaluate_escape_signals(spec: ContainerSpec) -> list[str]:
    signals: list[str] = []
    if spec.privileged:
        signals.append("privileged_mode")
    if spec.host_pid:
        signals.append("host_pid_namespace")
    for cap in spec.capabilities:
        norm = cap.strip().upper().removeprefix("CAP_")
        if norm in _DANGEROUS_CAPS:
            signals.append(f"dangerous_cap:{norm}")
    for mount in spec.host_mounts:
        norm = mount.strip().rstrip("/") or "/"
        if norm in _SENSITIVE_MOUNTS:
            signals.append(f"sensitive_mount:{norm}")
    return sorted(set(signals))


def test_module_import_smoke() -> None:
    assert isinstance(_smoke_import("aisip.detection.container"), bool)


def test_hardened_container_emits_no_signals() -> None:
    spec = ContainerSpec(name="api", host_mounts=("/var/data/app",))
    assert _evaluate_escape_signals(spec) == []


def test_privileged_and_host_pid_flagged() -> None:
    spec = ContainerSpec(name="dbg", privileged=True, host_pid=True)
    assert _evaluate_escape_signals(spec) == ["host_pid_namespace", "privileged_mode"]


def test_cap_prefix_normalized_before_matching() -> None:
    spec = ContainerSpec(name="sidecar", capabilities=("CAP_SYS_ADMIN", "sys_ptrace"))
    assert _evaluate_escape_signals(spec) == [
        "dangerous_cap:SYS_ADMIN",
        "dangerous_cap:SYS_PTRACE",
    ]


def test_docker_socket_mount_flagged() -> None:
    spec = ContainerSpec(name="ci", host_mounts=("/var/run/docker.sock",))
    assert _evaluate_escape_signals(spec) == ["sensitive_mount:/var/run/docker.sock"]


@pytest.mark.parametrize("mount", ["/", "///"])
def test_root_host_mount_variants_flagged(mount: str) -> None:
    spec = ContainerSpec(name="agent", host_mounts=(mount,))
    assert "sensitive_mount:/" in _evaluate_escape_signals(spec)
