"""Deterministic risk scoring for Feature 02."""

SEVERITY_BANDS = ((20, "LOW"), (40, "MEDIUM"), (70, "HIGH"), (100, "CRITICAL"))


def severity_for_score(score: int) -> str:
    if not 0 <= score <= 100:
        raise ValueError("risk score must be between 0 and 100")
    for upper, label in SEVERITY_BANDS:
        if score <= upper:
            return label
    return "CRITICAL"


def calculate_risk_score(algorithm_risk: int, sensitivity: int, lifetime: int, exposure: int) -> int:
    if not 0 <= algorithm_risk <= 5:
        raise ValueError("algorithm_risk must be 0..5")
    if not 1 <= sensitivity <= 5:
        raise ValueError("sensitivity must be 1..5")
    if not 1 <= lifetime <= 5:
        raise ValueError("lifetime must be 1..5")
    if not 1 <= exposure <= 3:
        raise ValueError("exposure must be 1..3")
    raw = algorithm_risk * sensitivity * lifetime * exposure
    return round((raw / 375) * 100)


def readiness_score(risk_scores: list[int]) -> int:
    if not risk_scores:
        return 100
    average_risk = sum(risk_scores) / len(risk_scores)
    return max(0, min(100, round(100 - average_risk)))


def readiness_label(score: int) -> str:
    if score >= 80:
        return "PQC_READY"
    if score >= 60:
        return "MOSTLY_READY"
    if score >= 40:
        return "NEEDS_MIGRATION"
    return "HIGH_MIGRATION_PRIORITY"
