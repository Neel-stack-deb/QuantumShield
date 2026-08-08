from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any


@dataclass(frozen=True)
class Finding:
    """A single cryptographic asset discovered in source/config text."""

    algorithm: str
    category: str
    file: str
    line: int
    context: str
    detection_method: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
