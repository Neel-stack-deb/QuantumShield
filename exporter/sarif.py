from __future__ import annotations

from typing import Any

from .common import finding_list, write_json


LEVEL_MAP = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
}


def _level_for_finding(finding: dict[str, Any]) -> str:
    severity = str(finding.get("severity", "")).upper()
    if severity in LEVEL_MAP:
        return LEVEL_MAP[severity]

    quantum_status = str(finding.get("quantum", {}).get("status", "")).upper()
    hndl = str(finding.get("assessment", {}).get("hndl_relevance", "")).upper()

    if quantum_status == "CLASSICAL":
        return "warning" if hndl in {"ELEVATED", "MODERATE"} else "note"

    return "note"


def _rule_id(algorithm: str) -> str:
    safe = "".join(
        ch.lower() if ch.isalnum() else "-"
        for ch in algorithm
    ).strip("-")
    return f"QS-{safe or 'unknown'}"


def _risk_message(finding: dict[str, Any]) -> str:
    algorithm = finding.get("algorithm", "Unknown cryptographic asset")
    score = finding.get("risk_score")
    severity = finding.get("severity")

    if score is not None and severity:
        return f"{algorithm} is classified as {severity} with a QuantumShield risk score of {score}/100."

    return f"{algorithm} is a classical or otherwise review-worthy cryptographic asset."


def _risk_result(finding: dict[str, Any]) -> dict[str, Any]:
    algorithm = str(finding.get("algorithm", "UNKNOWN"))
    file_path = str(finding.get("file", "unknown"))
    line = finding.get("line", 1)
    if not isinstance(line, int) or line < 1:
        line = 1

    properties = {}
    for field in (
        "quantum_safe",
        "algorithm_risk",
        "sensitivity",
        "lifetime",
        "exposure",
        "risk_score",
        "severity",
    ):
        if field in finding:
            properties[field] = finding[field]

    location = {
        "physicalLocation": {
            "artifactLocation": {
                "uri": file_path,
            },
            "region": {
                "startLine": line,
            },
        }
    }

    return {
        "ruleId": _rule_id(algorithm),
        "level": _level_for_finding(finding),
        "message": {
            "text": _risk_message(finding),
        },
        "locations": [location],
        "properties": properties,
    }


def _tls_result(finding: dict[str, Any]) -> dict[str, Any]:
    endpoint = finding.get("endpoint", {})
    host = str(endpoint.get("host", "unknown"))
    port = endpoint.get("port", 443)
    uri = f"tls://{host}:{port}"

    quantum = finding.get("quantum", {})
    certificate = finding.get("certificate", {})
    assessment = finding.get("assessment", {})
    recommendation = finding.get("recommendation", {})

    status = str(quantum.get("status", "UNKNOWN"))
    algorithm = str(certificate.get("public_key_algorithm", "UNKNOWN"))
    rule_id = _rule_id(f"TLS-{algorithm}")

    if not finding.get("connection", {}).get("success"):
        level = "warning"
        text = (
            f"TLS endpoint {host}:{port} could not be analyzed: "
            f"{finding.get('connection', {}).get('error', 'unknown error')}"
        )
    else:
        level = "warning" if status == "CLASSICAL" else "note"
        text = (
            f"TLS endpoint {host}:{port} exposes a {algorithm}-"
            f"{certificate.get('public_key_size', 'unknown')} certificate "
            f"classified as {status}."
        )

    properties = {
        "endpoint": uri,
        "tls_version": finding.get("connection", {}).get("tls_version"),
        "quantum_status": status,
        "hndl_relevance": assessment.get("hndl_relevance"),
        "recommendation": recommendation.get("target"),
    }

    return {
        "ruleId": rule_id,
        "level": level,
        "message": {"text": text},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {
                        "uri": uri,
                    }
                }
            }
        ],
        "properties": {
            key: value
            for key, value in properties.items()
            if value is not None
        },
    }


def build_sarif(
    inventory: dict[str, Any],
    risk_report: dict[str, Any] | None = None,
    tls_report: dict[str, Any] | None = None,
) -> dict[str, Any]:
    risk_report = risk_report or {}
    tls_report = tls_report or {}

    risk_findings = finding_list(risk_report)
    inventory_findings = finding_list(inventory)

    source_findings = risk_findings or inventory_findings

    results = [_risk_result(finding) for finding in source_findings]
    results.extend(_tls_result(finding) for finding in finding_list(tls_report))

    rules: dict[str, dict[str, Any]] = {}

    for finding in source_findings:
        algorithm = str(finding.get("algorithm", "UNKNOWN"))
        rule_id = _rule_id(algorithm)
        rules[rule_id] = {
            "id": rule_id,
            "name": f"Quantum cryptographic exposure: {algorithm}",
            "shortDescription": {
                "text": f"Review use of {algorithm} for post-quantum migration."
            },
            "helpUri": "https://github.com/",
        }

    for finding in finding_list(tls_report):
        algorithm = str(
            finding.get("certificate", {}).get(
                "public_key_algorithm",
                "UNKNOWN",
            )
        )
        rule_id = _rule_id(f"TLS-{algorithm}")
        rules[rule_id] = {
            "id": rule_id,
            "name": f"TLS certificate cryptographic exposure: {algorithm}",
            "shortDescription": {
                "text": f"Review the TLS certificate public-key mechanism {algorithm}."
            },
        }

    return {
        "version": "2.1.0",
        "$schema": (
            "https://json.schemastore.org/sarif-2.1.0.json"
        ),
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "QuantumShield",
                        "version": "1.0",
                        "informationUri": "https://github.com/",
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
            }
        ],
    }


def write_sarif(
    inventory: dict[str, Any],
    path: str,
    risk_report: dict[str, Any] | None = None,
    tls_report: dict[str, Any] | None = None,
) -> Any:
    return write_json(
        build_sarif(inventory, risk_report, tls_report),
        path,
    )
