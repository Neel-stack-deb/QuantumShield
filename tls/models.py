from dataclasses import asdict, dataclass
from typing import Any, Optional


@dataclass(frozen=True)
class Endpoint:
    host: str
    port: int = 443


@dataclass
class TLSFinding:
    endpoint: dict[str, Any]
    connection: dict[str, Any]
    certificate: dict[str, Any]
    quantum: dict[str, Any]
    exposure: dict[str, Any]
    assessment: dict[str, Any]
    recommendation: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class TLSReport:
    metadata: dict[str, Any]
    summary: dict[str, Any]
    findings: list[dict[str, Any]]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def failure_report(endpoint: Endpoint, reason: str, error_type: str) -> TLSFinding:
    return TLSFinding(
        endpoint={"host": endpoint.host, "port": endpoint.port},
        connection={
            "success": False,
            "tls_version": None,
            "error_type": error_type,
            "error": reason,
        },
        certificate={},
        quantum={
            "status": "UNKNOWN",
            "reason": "Certificate analysis was not completed.",
        },
        exposure={
            "status": "UNKNOWN",
            "evidence": "TLS endpoint could not be successfully reached.",
        },
        assessment={
            "hndl_relevance": "UNKNOWN",
            "status": "MANUAL_REVIEW",
        },
        recommendation={
            "target": "Manual review",
            "rationale": reason,
        },
    )
