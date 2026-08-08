from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .recommender import recommend_findings


def _roadmap() -> dict[str, Any]:
    return {
        "phases": [
            {
                "name": "DISCOVER",
                "description": "Identify and validate high-risk cryptographic assets.",
            },
            {
                "name": "PREPARE",
                "description": "Introduce crypto-agile interfaces and identify protocol dependencies.",
            },
            {
                "name": "TRANSITION",
                "description": "Deploy appropriate PQC or hybrid mechanisms after validation.",
            },
            {
                "name": "RETIRE",
                "description": "Remove or deprecate legacy classical mechanisms after compatibility validation.",
            },
            {
                "name": "CONTINUOUS_AGILITY",
                "description": "Continue inventory and reassessment as standards and systems evolve.",
            },
        ]
    }


def build_migration_plan(report: dict[str, Any], source: str = "output/risk_report.json") -> dict[str, Any]:
    if not isinstance(report, dict) or not isinstance(report.get("findings"), list):
        raise ValueError("risk report must be an object containing a 'findings' list")

    findings = report["findings"]
    enriched = recommend_findings(findings)

    counts = {key: 0 for key in ("immediate", "high", "planned", "low")}
    for finding in enriched:
        counts[finding["recommendation"]["priority"].lower()] += 1

    pqc_types = {"PQC_TRANSITION"}
    pqc_findings = sum(1 for f in enriched if f["recommendation"]["migration_type"] in pqc_types)

    summary = {
        "total_findings": len(enriched),
        "immediate": counts["immediate"],
        "high": counts["high"],
        "planned": counts["planned"],
        "low": counts["low"],
        "pqc_findings": pqc_findings,
        "recommendations_generated": len(enriched),
    }

    return {
        "metadata": {
            "feature": "pqc-migration-recommendation",
            "version": "1.0",
            "source": source,
        },
        "summary": summary,
        "findings": enriched,
        "roadmap": _roadmap(),
    }


def load_risk_report(path: str | Path) -> dict[str, Any]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("findings"), list):
        raise ValueError("risk report JSON must be an object containing a 'findings' list")
    return data


def write_migration_plan(plan: dict[str, Any], path: str | Path) -> None:
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(json.dumps(plan, indent=2) + "\n", encoding="utf-8")
