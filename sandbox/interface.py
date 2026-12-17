from typing import Protocol, Any, runtime_checkable

@runtime_checkable
class InfrastructureProvider(Protocol):
    def lookup_cached(self, *, domain: str) -> dict[str, Any] | None: ...
