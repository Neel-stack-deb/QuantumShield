"""Read-only data access layer for the Feature 04 dashboard.

This module intentionally performs no crypto discovery, risk calculation,
recommendation generation, or source-code scanning. It only loads and
normalizes the three JSON artifacts produced by Features 01-03.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any


class DashboardDataError(ValueError):
    """Raised when a dashboard input artifact cannot be loaded."""


def load_json(path: str | Path) -> dict[str, Any]:
    p = Path(path)
    if not p.exists():
        raise DashboardDataError(f"Missing artifact: {p}")
    try:
        value = json.loads(p.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise DashboardDataError(f"Invalid JSON in {p}: {exc}") from exc

    if not isinstance(value, dict):
        raise DashboardDataError(f"Expected a JSON object in {p}")
    return value


def _find_list(payload: dict[str, Any], *keys: str) -> list[dict[str, Any]]:
    for key in keys:
        value = payload.get(key)
        if isinstance(value, list):
            return [x for x in value if isinstance(x, dict)]

    # Some inventory/report variants wrap findings under data/results.
    for wrapper in ("data", "results", "report"):
        value = payload.get(wrapper)
        if isinstance(value, dict):
            for key in keys:
                nested = value.get(key)
                if isinstance(nested, list):
                    return [x for x in nested if isinstance(x, dict)]
    return []


def inventory_findings(payload: dict[str, Any]) -> list[dict[str, Any]]:
    return _find_list(payload, "findings", "assets", "inventory")


def risk_findings(payload: dict[str, Any]) -> list[dict[str, Any]]:
    return _find_list(payload, "findings", "assets", "risks")


def migration_findings(payload: dict[str, Any]) -> list[dict[str, Any]]:
    return _find_list(payload, "findings", "recommendations", "assets")


def readiness(payload: dict[str, Any]) -> dict[str, Any]:
    value = payload.get("readiness")
    if isinstance(value, dict):
        return value
    summary = payload.get("summary")
    if isinstance(summary, dict):
        value = summary.get("readiness")
        if isinstance(value, dict):
            return value
    return {}


def safe_int(value: Any, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def safe_float(value: Any, default: float = 0.0) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def severity_of(finding: dict[str, Any]) -> str:
    return str(finding.get("severity", "")).upper() or "UNKNOWN"


def recommendation_of(finding: dict[str, Any]) -> dict[str, Any]:
    value = finding.get("recommendation")
    return value if isinstance(value, dict) else {}


def priority_of(finding: dict[str, Any]) -> str:
    rec = recommendation_of(finding)
    return str(rec.get("priority", finding.get("priority", finding.get("migration_priority", "")))).upper() or "UNKNOWN"


def role_of(finding: dict[str, Any]) -> str:
    rec = recommendation_of(finding)
    return str(rec.get("role", finding.get("role", ""))) or "Not specified"


def confidence_of(finding: dict[str, Any]) -> str:
    rec = recommendation_of(finding)
    return str(rec.get("confidence", finding.get("confidence", ""))) or "Not specified"


def target_of(finding: dict[str, Any]) -> str:
    rec = recommendation_of(finding)
    target = rec.get("target", finding.get("target", ""))
    return target if isinstance(target, str) and target else "No target provided."


def rationale_of(finding: dict[str, Any]) -> str:
    rec = recommendation_of(finding)
    value = rec.get("rationale", finding.get("rationale", ""))
    return str(value) if value else ""


def actions_of(finding: dict[str, Any]) -> list[str]:
    rec = recommendation_of(finding)
    value = rec.get("actions", finding.get("actions", []))
    return value if isinstance(value, list) else []


def quantum_safe_of(finding: dict[str, Any]) -> bool | None:
    value = finding.get("quantum_safe")
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        normalized = value.strip().lower()
        if normalized in {"true", "yes", "safe", "pqc"}:
            return True
        if normalized in {"false", "no", "unsafe", "classical"}:
            return False
    return None


def finding_location(finding: dict[str, Any]) -> str:
    file = str(finding.get("file", "")).strip()
    line = finding.get("line")
    if file and line not in (None, ""):
        return f"{file}:{line}"
    return file or "Unknown location"


def metric_counts(
    inventory: list[dict[str, Any]],
    risks: list[dict[str, Any]],
    migration: list[dict[str, Any]],
) -> dict[str, int]:
    """Calculate display counts from supplied artifacts only.

    These are dashboard presentation metrics, not new security analysis.
    """
    total = len(inventory) or len(risks) or len(migration)
    safe = sum(1 for f in risks if quantum_safe_of(f) is True)
    vulnerable = sum(1 for f in risks if quantum_safe_of(f) is False)
    critical = sum(1 for f in risks if severity_of(f) == "CRITICAL")
    high = sum(1 for f in risks if severity_of(f) == "HIGH")

    priorities = {
        "IMMEDIATE": sum(1 for f in migration if priority_of(f) == "IMMEDIATE"),
        "HIGH": sum(1 for f in migration if priority_of(f) == "HIGH"),
        "PLANNED": sum(1 for f in migration if priority_of(f) == "PLANNED"),
        "LOW": sum(1 for f in migration if priority_of(f) == "LOW"),
    }

    return {
        "total": total,
        "quantum_safe": safe,
        "classical_vulnerable": vulnerable,
        "critical": critical,
        "high": high,
        **{f"migration_{k.lower()}": v for k, v in priorities.items()},
    }


def risk_distribution(risks: list[dict[str, Any]]) -> list[dict[str, Any]]:
    order = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")
    counts = {key: 0 for key in order}
    for finding in risks:
        severity = severity_of(finding)
        counts[severity if severity in counts else "UNKNOWN"] += 1
    return [{"severity": key, "count": counts[key]} for key in order if counts[key]]


def top_risks(risks: list[dict[str, Any]], limit: int = 10) -> list[dict[str, Any]]:
    return sorted(
        risks,
        key=lambda f: safe_float(f.get("risk_score"), -1),
        reverse=True,
    )[:limit]
