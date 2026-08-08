"""Inventory loader and risk-report generation. This module never rescans source files."""

import json
from pathlib import Path
from typing import Any

from .classifier import classify_algorithm, infer_exposure, infer_lifetime, infer_sensitivity
from .scoring import readiness_label, readiness_score, severity_for_score, calculate_risk_score


def load_inventory(path: str | Path) -> list[dict[str, Any]]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if isinstance(data, list):
        findings = data
    elif isinstance(data, dict) and isinstance(data.get("findings"), list):
        findings = data["findings"]
    else:
        raise ValueError("inventory JSON must be a finding list or an object containing a 'findings' list")
    required = {"algorithm", "category", "file", "line", "context", "detection_method"}
    for i, finding in enumerate(findings):
        missing = required - finding.keys()
        if missing:
            raise ValueError(f"finding {i} is missing Feature 01 fields: {sorted(missing)}")
    return findings


def _enrich(finding: dict[str, Any]) -> dict[str, Any]:
    profile = classify_algorithm(finding["algorithm"])
    sensitivity = infer_sensitivity(finding)
    lifetime = infer_lifetime(finding)
    exposure = infer_exposure(finding)
    score = calculate_risk_score(profile.risk, sensitivity.value, lifetime.value, exposure.value)
    severity = severity_for_score(score)

    enriched = dict(finding)  # preserve every Feature 01 field verbatim
    enriched.update({
        "quantum_safe": profile.quantum_safe,
        "algorithm_risk": profile.risk,
        "algorithm_status": profile.status,
        "sensitivity": sensitivity.value,
        "lifetime": lifetime.value,
        "exposure": exposure.value,
        "risk_score": score,
        "severity": severity,
        "risk_explanation": {
            "algorithm": (
                "Classical public-key cryptography is vulnerable to sufficiently capable quantum attacks."
                if not profile.quantum_safe and profile.status == "classical_quantum_vulnerable"
                else "This algorithm is classified as a legacy/insecure primitive in the project risk model."
                if profile.status in {"legacy_insecure", "legacy_weak"}
                else "This algorithm is treated as a strong classical or PQC baseline in the simplified project model."
            ),
            "sensitivity": sensitivity.reason,
            "lifetime": lifetime.reason,
            "exposure": exposure.reason,
        },
        "risk_factors": {
            "algorithm_risk": f"{profile.risk}/5",
            "sensitivity": f"{sensitivity.value}/5",
            "lifetime": f"{lifetime.value}/5",
            "exposure": f"{exposure.value}/3",
            "raw_risk": profile.risk * sensitivity.value * lifetime.value * exposure.value,
        },
    })
    return enriched


def analyze_inventory(findings: list[dict[str, Any]]) -> dict[str, Any]:
    enriched = [_enrich(f) for f in findings]
    enriched.sort(key=lambda f: (-f["risk_score"], str(f["file"]), int(f["line"])))
    scores = [f["risk_score"] for f in enriched]
    counts = {label.lower(): 0 for label in ("CRITICAL", "HIGH", "MEDIUM", "LOW")}
    for f in enriched:
        counts[f["severity"].lower()] += 1

    summary = {
        "files_scanned": len({f["file"] for f in findings}),
        "total_findings": len(enriched),
        "quantum_safe": sum(1 for f in enriched if f["quantum_safe"]),
        "classical": sum(1 for f in enriched if not f["quantum_safe"]),
        **counts,
        "pqc_readiness": readiness_score(scores),
    }
    ready = readiness_score(scores)
    return {
        "metadata": {"feature": "quantum-risk-assessment", "version": "1.0"},
        "summary": summary,
        "findings": enriched,
        "readiness": {"score": ready, "label": readiness_label(ready)},
    }


def write_risk_report(report: dict[str, Any], path: str | Path) -> None:
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(json.dumps(report, indent=2) + "\\n", encoding="utf-8")
