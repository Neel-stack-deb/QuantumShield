from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class AlgorithmRecommendation:
    """Central registry entry describing a migration direction."""

    algorithm_key: str
    current_status: str
    migration_required: bool
    primary_target: str
    alternative_target: str | None
    migration_type: str
    rationale: str


@dataclass(frozen=True)
class RoleInference:
    """Deterministic inference of the cryptographic role."""

    role: str
    confidence: str
    evidence: str


@dataclass(frozen=True)
class Recommendation:
    """Serializable recommendation attached to a Feature 02 finding."""

    target: str
    migration_type: str
    priority: str
    rationale: str
    actions: tuple[str, ...]
    confidence: str
    role: str
    role_evidence: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "migration_type": self.migration_type,
            "priority": self.priority,
            "rationale": self.rationale,
            "actions": list(self.actions),
            "confidence": self.confidence,
            "role": self.role,
            "role_evidence": self.role_evidence,
        }
