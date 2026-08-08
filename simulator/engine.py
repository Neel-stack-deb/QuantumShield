from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from risk.classifier import classify_algorithm
from risk.scoring import calculate_risk_score, severity_for_score


# Targets are deliberately role-aware. The simulator does not pretend that
# ML-KEM is a generic replacement for signatures or that ML-DSA replaces KEMs.
SUPPORTED_TARGETS: dict[str, dict[str, Any]] = {
    "ML-KEM-768": {
        "canonical": "ML-KEM",
        "roles": {"key_establishment", "encryption", "ambiguous_public_key"},
        "label": "ML-KEM-768",
        "rationale": "PQC key-establishment direction based on ML-KEM.",
    },
    "ML-DSA": {
        "canonical": "ML-DSA",
        "roles": {"signature", "authentication", "ambiguous_public_key"},
        "label": "ML-DSA",
        "rationale": "PQC digital-signature direction based on ML-DSA.",
    },
    "SLH-DSA": {
        "canonical": "SLH-DSA",
        "roles": {"signature", "authentication", "ambiguous_public_key"},
        "label": "SLH-DSA",
        "rationale": "PQC hash-based signature direction based on SLH-DSA.",
    },
    "AES-256": {
        "canonical": "AES-256",
        "roles": {"encryption", "symmetric"},
        "label": "AES-256",
        "rationale": "Stronger symmetric baseline for AES-128.",
    },
    "SHA-256": {
        "canonical": "SHA-256",
        "roles": {"hash"},
        "label": "SHA-256",
        "rationale": "Modern hash baseline for legacy SHA-1/MD5 usage.",
    },
    "X25519 + ML-KEM": {
        "canonical": "X25519 + ML-KEM",
        "roles": {"key_establishment", "ambiguous_public_key"},
        "label": "X25519 + ML-KEM hybrid",
        "rationale": "Hybrid transition direction preserving classical/PQC interoperability.",
    },
}


def _role_from_finding(finding: dict[str, Any]) -> str:
    existing = finding.get("recommendation", {})
    if isinstance(existing, dict):
        role = existing.get("role")
        if role:
            return str(role)

    text = " ".join(
        str(finding.get(key, ""))
        for key in ("algorithm", "category", "file", "context")
    ).lower()

    if any(token in text for token in (
        "key exchange", "key_exchange", "exchange", "derive",
        "ecdh", "x25519", "kem",
    )):
        return "key_establishment"

    if any(token in text for token in (
        "sign", "signature", "signing", "verify", "certificate", "jwt", "token",
    )):
        return "signature"

    if any(token in text for token in (
        "encrypt", "encryption", "cipher", "aes",
    )):
        return "encryption"

    if any(token in text for token in ("hash", "digest", "sha", "md5")):
        return "hash"

    if str(finding.get("category", "")).lower() in {
        "asymmetric", "public_key", "pqc"
    }:
        return "ambiguous_public_key"

    return "ambiguous_public_key"


def _target_profile(target: str) -> tuple[str, int, bool]:
    if target not in SUPPORTED_TARGETS:
        supported = ", ".join(SUPPORTED_TARGETS)
        raise ValueError(f"Unsupported target '{target}'. Choose one of: {supported}")

    config = SUPPORTED_TARGETS[target]
    profile = classify_algorithm(config["canonical"])
    return config["canonical"], profile.risk, profile.quantum_safe


def _validate_target_role(target: str, role: str) -> None:
    allowed = SUPPORTED_TARGETS[target]["roles"]
    if role not in allowed:
        raise ValueError(
            f"{target} is not a valid target for role '{role}'. "
            f"Allowed roles: {', '.join(sorted(allowed))}."
        )


def _severity_delta(before: int, after: int) -> str:
    if before == after:
        return "UNCHANGED"
    order = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}
    return "IMPROVED" if order[after] < order[before] else "WORSENED"


def simulate_migration(
    finding: dict[str, Any],
    target: str,
) -> dict[str, Any]:
    required = ("algorithm", "risk_score", "sensitivity", "lifetime", "exposure")
    missing = [key for key in required if key not in finding]
    if missing:
        raise ValueError(
            f"Finding is missing required Feature 02 fields: {', '.join(missing)}"
        )

    role = _role_from_finding(finding)
    _validate_target_role(target, role)

    canonical_target, target_algorithm_risk, target_quantum_safe = _target_profile(target)

    sensitivity = int(finding["sensitivity"])
    lifetime = int(finding["lifetime"])
    exposure = int(finding["exposure"])

    before_score = int(finding["risk_score"])
    after_score = calculate_risk_score(
        target_algorithm_risk,
        sensitivity,
        lifetime,
        exposure,
    )

    before_severity = str(finding.get("severity", severity_for_score(before_score)))
    after_severity = severity_for_score(after_score)

    score_delta = before_score - after_score
    reduction_percent = (
        round((score_delta / before_score) * 100)
        if before_score > 0
        else 0
    )

    return {
        "asset": {
            "algorithm": finding.get("algorithm"),
            "file": finding.get("file"),
            "line": finding.get("line"),
            "context": finding.get("context"),
            "role": role,
        },
        "current": {
            "algorithm": finding.get("algorithm"),
            "algorithm_risk": finding.get("algorithm_risk"),
            "risk_score": before_score,
            "severity": before_severity,
        },
        "proposed": {
            "algorithm": canonical_target,
            "display_target": SUPPORTED_TARGETS[target]["label"],
            "algorithm_risk": target_algorithm_risk,
            "risk_score": after_score,
            "severity": after_severity,
            "quantum_safe": target_quantum_safe,
        },
        "impact": {
            "risk_reduction_points": score_delta,
            "risk_reduction_percent": reduction_percent,
            "severity_change": _severity_delta(before_severity, after_severity),
            "same_context_assumption": True,
        },
        "explanation": {
            "method": (
                "Recalculates the existing deterministic Feature 02 risk model "
                "with only the algorithm factor changed."
            ),
            "preserved_factors": {
                "sensitivity": sensitivity,
                "lifetime": lifetime,
                "exposure": exposure,
            },
            "target_rationale": SUPPORTED_TARGETS[target]["rationale"],
            "caveat": (
                "This is a planning simulation, not proof of application-level "
                "compatibility or a deployed cryptographic replacement."
            ),
        },
    }


def simulate_from_report(
    report: dict[str, Any],
    finding_index: int,
    target: str,
) -> dict[str, Any]:
    findings = report.get("findings")
    if not isinstance(findings, list):
        raise ValueError("Risk report must contain a 'findings' list.")

    if not 0 <= finding_index < len(findings):
        raise IndexError(
            f"Finding index {finding_index} is out of range for {len(findings)} findings."
        )

    finding = findings[finding_index]
    if not isinstance(finding, dict):
        raise ValueError("Selected finding is not a JSON object.")

    return {
        "metadata": {
            "feature": "migration-what-if-simulator",
            "version": "1.0",
            "source": "risk_report.json",
        },
        "simulation": simulate_migration(finding, target),
    }


def write_simulation(result: dict[str, Any], path: str | Path) -> Path:
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(
        json.dumps(result, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    return destination
