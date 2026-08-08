from __future__ import annotations

from datetime import datetime, timezone
from typing import Any
from uuid import uuid4

from .common import finding_list, write_json


def _ref(prefix: str, value: str) -> str:
    safe = "".join(ch if ch.isalnum() else "-" for ch in value.lower()).strip("-")
    return f"urn:quantumshield:{prefix}:{safe or 'unknown'}"


def _primitive(category: str, algorithm: str) -> str | None:
    value = algorithm.upper()
    if "RSA" in value:
        return "pke"
    if "ECDSA" in value:
        return "signature"
    if "ECDH" in value or "X25519" in value:
        return "key-agreement"
    if "ML-KEM" in value or "KYBER" in value:
        return "kem"
    if "ML-DSA" in value or "DILITHIUM" in value or "SLH-DSA" in value:
        return "signature"
    if "AES" in value:
        return "blockcipher"
    if "CHACHA" in value:
        return "streamcipher"
    if "SHA" in value or "MD5" in value:
        return "hash"
    return None


def _algorithm_component(
    finding: dict[str, Any],
    index: int,
) -> dict[str, Any]:
    algorithm = str(finding.get("algorithm", "UNKNOWN"))
    ref = _ref("algorithm", f"{index}-{algorithm}")

    crypto_properties: dict[str, Any] = {
        "assetType": "algorithm",
        "algorithmProperties": {},
    }

    primitive = _primitive(str(finding.get("category", "")), algorithm)
    if primitive:
        crypto_properties["algorithmProperties"]["primitive"] = primitive

    # Preserve QuantumShield's analysis as custom properties. These are
    # intentionally namespaced to avoid pretending they are native CycloneDX fields.
    custom_properties = [
        {"name": "quantumshield:algorithm", "value": algorithm},
    ]

    if "quantum_safe" in finding:
        custom_properties.append(
            {
                "name": "quantumshield:quantum_safe",
                "value": str(bool(finding["quantum_safe"])).lower(),
            }
        )

    if "risk_score" in finding:
        custom_properties.append(
            {
                "name": "quantumshield:risk_score",
                "value": str(finding["risk_score"]),
            }
        )

    if "severity" in finding:
        custom_properties.append(
            {
                "name": "quantumshield:severity",
                "value": str(finding["severity"]),
            }
        )

    for field in ("sensitivity", "lifetime", "exposure", "algorithm_risk"):
        if field in finding:
            custom_properties.append(
                {
                    "name": f"quantumshield:{field}",
                    "value": str(finding[field]),
                }
            )

    component = {
        "type": "cryptographic-asset",
        "bom-ref": ref,
        "name": algorithm,
        "version": "detected",
        "cryptoProperties": crypto_properties,
        "properties": custom_properties,
    }

    file_path = finding.get("file")
    line = finding.get("line")
    if file_path:
        component["evidence"] = {
            "occurrences": [
                {
                    "location": {
                        "uri": str(file_path),
                        **(
                            {"line": int(line)}
                            if isinstance(line, int)
                            else {}
                        ),
                    }
                }
            ]
        }

    return component


def _tls_certificate_component(finding: dict[str, Any], index: int) -> dict[str, Any]:
    endpoint = finding.get("endpoint", {})
    host = str(endpoint.get("host", "unknown"))
    port = endpoint.get("port", 443)
    certificate = finding.get("certificate", {})
    quantum = finding.get("quantum", {})
    assessment = finding.get("assessment", {})

    ref = _ref("certificate", f"{index}-{host}-{port}")

    certificate_properties: dict[str, Any] = {
        "certificateFormat": "X.509",
    }

    for source, target in (
        ("serial_number", "serialNumber"),
        ("subject", "subjectName"),
        ("issuer", "issuerName"),
        ("not_before", "notValidBefore"),
        ("not_after", "notValidAfter"),
    ):
        if certificate.get(source) is not None:
            certificate_properties[target] = str(certificate[source])

    component = {
        "type": "cryptographic-asset",
        "bom-ref": ref,
        "name": f"{host}:{port} TLS certificate",
        "cryptoProperties": {
            "assetType": "certificate",
            "certificateProperties": certificate_properties,
        },
        "properties": [
            {"name": "quantumshield:public_key_algorithm",
             "value": str(certificate.get("public_key_algorithm", "UNKNOWN"))},
            {"name": "quantumshield:public_key_size",
             "value": str(certificate.get("public_key_size", "UNKNOWN"))},
            {"name": "quantumshield:signature_algorithm",
             "value": str(certificate.get("signature_algorithm", "UNKNOWN"))},
            {"name": "quantumshield:quantum_status",
             "value": str(quantum.get("status", "UNKNOWN"))},
            {"name": "quantumshield:exposure",
             "value": str(finding.get("exposure", {}).get("status", "UNKNOWN"))},
            {"name": "quantumshield:hndl_relevance",
             "value": str(assessment.get("hndl_relevance", "UNKNOWN"))},
        ],
    }

    return component


def build_cbom(
    inventory: dict[str, Any],
    risk_report: dict[str, Any] | None = None,
    migration_plan: dict[str, Any] | None = None,
    tls_report: dict[str, Any] | None = None,
) -> dict[str, Any]:
    risk_report = risk_report or {}
    migration_plan = migration_plan or {}
    tls_report = tls_report or {}

    components: list[dict[str, Any]] = []

    risk_findings = finding_list(risk_report)
    inventory_findings = finding_list(inventory)

    # Prefer enriched risk findings when available because they retain the
    # original Feature 01 fields plus Feature 02 context.
    source_findings = risk_findings or inventory_findings

    for index, finding in enumerate(source_findings, start=1):
        components.append(_algorithm_component(finding, index))

    for index, finding in enumerate(finding_list(tls_report), start=1):
        # Include successful and failed endpoint evidence; failed scans are
        # represented as an assessment artifact without fabricating a certificate.
        if finding.get("connection", {}).get("success"):
            components.append(
                _tls_certificate_component(finding, index)
            )

    metadata_properties = [
        {
            "name": "quantumshield:inventory_findings",
            "value": str(len(inventory_findings)),
        },
        {
            "name": "quantumshield:risk_findings",
            "value": str(len(risk_findings)),
        },
        {
            "name": "quantumshield:migration_findings",
            "value": str(len(finding_list(migration_plan))),
        },
        {
            "name": "quantumshield:tls_findings",
            "value": str(len(finding_list(tls_report))),
        },
    ]

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.7",
        "serialNumber": f"urn:uuid:{uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "tools": [
                {
                    "vendor": "QuantumShield",
                    "name": "QuantumShield",
                    "version": "1.0",
                }
            ],
            "properties": metadata_properties,
        },
        "components": components,
    }


def write_cbom(
    inventory: dict[str, Any],
    path: str,
    risk_report: dict[str, Any] | None = None,
    migration_plan: dict[str, Any] | None = None,
    tls_report: dict[str, Any] | None = None,
) -> Any:
    return write_json(
        build_cbom(
            inventory,
            risk_report,
            migration_plan,
            tls_report,
        ),
        path,
    )
