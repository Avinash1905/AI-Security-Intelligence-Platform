"""Generic plugin registry and lightweight dependency injection container."""

from __future__ import annotations

import contextlib
import threading
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Generic, TypeVar

from aisip.core.exceptions import (
    CircularDependencyError,
    DependencyNotFoundError,
    DuplicateRegistrationError,
)

T = TypeVar("T")


@dataclass(frozen=True)
class PluginSpec(Generic[T]):
    """Metadata descriptor for a registered plugin implementation."""

    name: str
    factory: Callable[..., T]
    version: str = "1.0.0"
    description: str = ""
    tags: frozenset[str] = field(default_factory=frozenset)
    metadata: dict[str, Any] = field(default_factory=dict)


class PluginRegistry(Generic[T]):
    """Thread-safe registry mapping unique plugin names to factories and metadata."""

    def __init__(self, namespace: str) -> None:
        self.namespace = namespace
        self._plugins: dict[str, PluginSpec[T]] = {}
        self._lock = threading.RLock()

    def register(
        self,
        name: str,
        factory: Callable[..., T],
        *,
        version: str = "1.0.0",
        description: str = "",
        tags: set[str] | frozenset[str] | tuple[str, ...] = (),
        metadata: dict[str, Any] | None = None,
        override: bool = False,
    ) -> PluginSpec[T]:
        key = name.strip()
        if not key:
            raise ValueError("Plugin name must not be empty")
        spec = PluginSpec(
            name=key,
            factory=factory,
            version=version,
            description=description,
            tags=frozenset(t.strip().lower() for t in tags if t.strip()),
            metadata=dict(metadata) if metadata else {},
        )
        with self._lock:
            if key in self._plugins and not override:
                raise DuplicateRegistrationError(
                    f"Plugin {key!r} is already registered in namespace {self.namespace!r}",
                    context={"namespace": self.namespace, "plugin": key},
                )
            self._plugins[key] = spec
        return spec

    def decorator(
        self,
        name: str,
        *,
        version: str = "1.0.0",
        description: str = "",
        tags: tuple[str, ...] = (),
        override: bool = False,
    ) -> Callable[[Callable[..., T]], Callable[..., T]]:
        """Return a decorator registering the decorated class or factory."""

        def _wrap(target: Callable[..., T]) -> Callable[..., T]:
            self.register(
                name,
                target,
                version=version,
                description=description or (target.__doc__ or "").strip().splitlines()[0:1][0]
                if (target.__doc__ or "").strip()
                else description,
                tags=tags,
                override=override,
            )
            return target

        return _wrap

    def get_spec(self, name: str) -> PluginSpec[T]:
        with self._lock:
            spec = self._plugins.get(name)
            if spec is None:
                raise DependencyNotFoundError(
                    f"Plugin {name!r} is not registered in namespace {self.namespace!r}",
                    context={"namespace": self.namespace, "plugin": name},
                )
            return spec

    def create(self, name: str, *args: Any, **kwargs: Any) -> T:
        spec = self.get_spec(name)
        return spec.factory(*args, **kwargs)

    def unregister(self, name: str) -> bool:
        with self._lock:
            return self._plugins.pop(name, None) is not None

    def contains(self, name: str) -> bool:
        with self._lock:
            return name in self._plugins

    def list_specs(self, *, tag: str | None = None) -> list[PluginSpec[T]]:
        with self._lock:
            specs = list(self._plugins.values())
        if tag is not None:
            normalized = tag.strip().lower()
            specs = [s for s in specs if normalized in s.tags]
        return sorted(specs, key=lambda s: s.name)

    def names(self) -> list[str]:
        with self._lock:
            return sorted(self._plugins)

    def clear(self) -> None:
        with self._lock:
            self._plugins.clear()

    def __len__(self) -> int:
        with self._lock:
            return len(self._plugins)

    def __contains__(self, name: object) -> bool:
        return isinstance(name, str) and self.contains(name)


class ServiceLifetime(str, Enum):
    """Lifecycle policies supported by ``Container``."""

    SINGLETON = "singleton"
    TRANSIENT = "transient"


@dataclass
class _Registration:
    factory: Callable[[Container], Any]
    lifetime: ServiceLifetime
    instance: Any = None
    instantiated: bool = False


class Container:
    """Lightweight dependency injection container with cycle detection."""

    def __init__(self, parent: Container | None = None) -> None:
        self._parent = parent
        self._registrations: dict[Any, _Registration] = {}
        self._lock = threading.RLock()
        self._local = threading.local()

    def register_instance(self, token: Any, instance: Any, *, override: bool = False) -> None:
        with self._lock:
            if token in self._registrations and not override:
                raise DuplicateRegistrationError(
                    f"Service {token!r} is already registered",
                    context={"service": repr(token)},
                )
            self._registrations[token] = _Registration(
                factory=lambda _c: instance,
                lifetime=ServiceLifetime.SINGLETON,
                instance=instance,
                instantiated=True,
            )

    def register_factory(
        self,
        token: Any,
        factory: Callable[[Container], Any],
        *,
        lifetime: ServiceLifetime = ServiceLifetime.SINGLETON,
        override: bool = False,
    ) -> None:
        with self._lock:
            if token in self._registrations and not override:
                raise DuplicateRegistrationError(
                    f"Service {token!r} is already registered",
                    context={"service": repr(token)},
                )
            self._registrations[token] = _Registration(factory=factory, lifetime=lifetime)

    def register_singleton(
        self,
        token: Any,
        factory: Callable[[Container], Any],
        *,
        override: bool = False,
    ) -> None:
        self.register_factory(token, factory, lifetime=ServiceLifetime.SINGLETON, override=override)

    def register_transient(
        self,
        token: Any,
        factory: Callable[[Container], Any],
        *,
        override: bool = False,
    ) -> None:
        self.register_factory(token, factory, lifetime=ServiceLifetime.TRANSIENT, override=override)

    def _resolving_stack(self) -> list[Any]:
        stack = getattr(self._local, "stack", None)
        if stack is None:
            stack = []
            self._local.stack = stack
        return stack

    def resolve(self, token: Any) -> Any:
        with self._lock:
            reg = self._registrations.get(token)
            if reg is None:
                if self._parent is not None:
                    return self._parent.resolve(token)
                raise DependencyNotFoundError(
                    f"Service {token!r} is not registered in container",
                    context={"service": repr(token)},
                )

            if reg.lifetime is ServiceLifetime.SINGLETON and reg.instantiated:
                return reg.instance

            stack = self._resolving_stack()
            if token in stack:
                cycle = " -> ".join(repr(item) for item in [*stack, token])
                raise CircularDependencyError(
                    f"Circular dependency detected: {cycle}",
                    context={"cycle": cycle},
                )

            stack.append(token)
            try:
                instance = reg.factory(self)
            finally:
                stack.pop()

            if reg.lifetime is ServiceLifetime.SINGLETON:
                reg.instance = instance
                reg.instantiated = True
            return instance

    def has(self, token: Any) -> bool:
        with self._lock:
            if token in self._registrations:
                return True
        return self._parent.has(token) if self._parent is not None else False

    def create_child(self) -> Container:
        """Create a child container inheriting registrations from this container."""
        return Container(parent=self)

    @contextlib.contextmanager
    def override(self, token: Any, instance: Any) -> Iterator[None]:
        """Temporarily replace a service binding for the duration of a block."""
        with self._lock:
            previous = self._registrations.get(token)
            self._registrations[token] = _Registration(
                factory=lambda _c: instance,
                lifetime=ServiceLifetime.SINGLETON,
                instance=instance,
                instantiated=True,
            )
        try:
            yield
        finally:
            with self._lock:
                if previous is None:
                    self._registrations.pop(token, None)
                else:
                    self._registrations[token] = previous


__all__ = [
    "Container",
    "PluginRegistry",
    "PluginSpec",
    "ServiceLifetime",
]
