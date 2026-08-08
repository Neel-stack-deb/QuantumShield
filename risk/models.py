from dataclasses import dataclass
from typing import Dict


@dataclass(frozen=True)
class RiskFactors:
    algorithm_risk: int
    sensitivity: int
    lifetime: int
    exposure: int

    @property
    def raw_risk(self) -> int:
        return self.algorithm_risk * self.sensitivity * self.lifetime * self.exposure

    @property
    def score(self) -> int:
        return round((self.raw_risk / 375) * 100)


@dataclass(frozen=True)
class AlgorithmProfile:
    risk: int
    quantum_safe: bool
    status: str


@dataclass(frozen=True)
class Inference:
    value: int
    reason: str


@dataclass(frozen=True)
class RiskAssessment:
    factors: RiskFactors
    severity: str
    explanations: Dict[str, str]
