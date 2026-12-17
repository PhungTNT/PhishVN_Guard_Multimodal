"""Interface only; Gia Bảo implements detector later."""
from typing import Protocol, Any
class Detector(Protocol):
    def predict(self, *, url: str, dom: str | None, image_bytes: bytes | None, infrastructure: dict[str, Any] | None) -> dict[str, Any]: ...
