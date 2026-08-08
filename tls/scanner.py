from __future__ import annotations

import ipaddress
import json
import socket
import ssl
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from .classifier import (
    assessment_status,
    calculate_days_until_expiry,
    classify_key_algorithm,
    expiry_bucket,
    hndl_relevance,
    recommendation_for_status,
)
from .models import Endpoint, TLSFinding, TLSReport, failure_report


DEFAULT_TIMEOUT = 8.0


def parse_endpoint(value: str) -> Endpoint:
    raw = value.strip()
    if not raw:
        raise ValueError("TLS endpoint cannot be empty.")

    # Explicitly support https://... while rejecting other schemes.
    if "://" in raw:
        parsed = urlparse(raw)
        if parsed.scheme.lower() != "https":
            raise ValueError("Only https:// endpoints are supported.")
        if not parsed.hostname:
            raise ValueError("TLS endpoint must include a hostname.")
        host = parsed.hostname
        port = parsed.port or 443
        _validate_host(host)
        _validate_port(port)
        return Endpoint(host=host, port=port)

    # Bracketed IPv6: [::1]:443
    if raw.startswith("["):
        end = raw.find("]")
        if end == -1:
            raise ValueError("Malformed IPv6 endpoint.")
        host = raw[1:end]
        remainder = raw[end + 1 :]
        if remainder:
            if not remainder.startswith(":"):
                raise ValueError("Malformed endpoint after IPv6 address.")
            port_text = remainder[1:]
            if not port_text:
                raise ValueError("Port must be numeric.")
            port = _parse_port(port_text)
        else:
            port = 443
        _validate_host(host)
        _validate_port(port)
        return Endpoint(host=host, port=port)

    # A single colon means host:port. Multiple colons are treated as raw IPv6.
    if raw.count(":") == 1:
        host, port_text = raw.rsplit(":", 1)
        if not host or not port_text:
            raise ValueError("Endpoint must be host[:port].")
        port = _parse_port(port_text)
    else:
        host = raw
        port = 443

    _validate_host(host)
    _validate_port(port)
    return Endpoint(host=host, port=port)


def _parse_port(value: str) -> int:
    if not value.isdigit():
        raise ValueError("Port must be numeric.")
    port = int(value)
    _validate_port(port)
    return port


def _validate_port(port: int) -> None:
    if not 1 <= port <= 65535:
        raise ValueError("Port must be between 1 and 65535.")


def _validate_host(host: str) -> None:
    if not host or any(ch.isspace() for ch in host):
        raise ValueError("Hostname cannot be empty or contain whitespace.")

    # Reject obvious URL/path injection attempts; no shell is ever used.
    if any(ch in host for ch in "/\\?#"):
        raise ValueError("Malformed hostname.")

    try:
        ipaddress.ip_address(host)
        return
    except ValueError:
        pass

    if len(host) > 253:
        raise ValueError("Hostname is too long.")


def _name_from_x509_name(name: Any) -> str:
    return ", ".join(
        f"{attribute.oid._name or attribute.oid.dotted_string}={attribute.value}"
        for attribute in name
    )


def _public_key_info(cert: Any) -> tuple[str, int | None]:
    key = cert.public_key()
    key_name = type(key).__name__.upper()

    if "RSA" in key_name:
        return "RSA", getattr(key, "key_size", None)

    if "ELLIPTICCURVE" in key_name or "ECDSA" in key_name or "EC" in key_name:
        return "EC", getattr(key, "key_size", None)

    if "ED25519" in key_name:
        return "ED25519", 255

    if "ED448" in key_name:
        return "ED448", 448

    # Keep the registry extensible without pretending an unknown key is PQC.
    return key_name, getattr(key, "key_size", None)


def _signature_algorithm(cert: Any) -> str | None:
    try:
        oid = cert.signature_algorithm_oid
        return oid._name or oid.dotted_string
    except Exception:
        return None


def analyze_certificate(cert_der: bytes, now: datetime | None = None) -> dict[str, Any]:
    try:
        from cryptography import x509
    except ImportError as exc:
        raise RuntimeError(
            "Feature 05 requires the 'cryptography' package for certificate analysis."
        ) from exc

    cert = x509.load_der_x509_certificate(cert_der)

    not_before = cert.not_valid_before_utc
    not_after = cert.not_valid_after_utc
    days_until_expiry = calculate_days_until_expiry(not_after, now)

    public_key_algorithm, public_key_size = _public_key_info(cert)
    quantum_status, quantum_reason = classify_key_algorithm(public_key_algorithm)

    recommendation, rationale, assessment = recommendation_for_status(quantum_status)
    exposure = "INTERNET_FACING"
    hndl = hndl_relevance(quantum_status, exposure, days_until_expiry)

    return {
        "certificate": {
            "subject": _name_from_x509_name(cert.subject),
            "issuer": _name_from_x509_name(cert.issuer),
            "serial_number": str(cert.serial_number),
            "not_before": not_before.isoformat(),
            "not_after": not_after.isoformat(),
            "days_until_expiry": days_until_expiry,
            "expiry_bucket": expiry_bucket(days_until_expiry),
            "public_key_algorithm": public_key_algorithm,
            "public_key_size": public_key_size,
            "signature_algorithm": _signature_algorithm(cert),
        },
        "quantum": {
            "status": quantum_status,
            "reason": quantum_reason,
        },
        "exposure": {
            "status": exposure,
            "evidence": "TLS endpoint successfully reached from scanner.",
        },
        "assessment": {
            "hndl_relevance": hndl,
            "status": assessment_status(quantum_status),
        },
        "recommendation": {
            "target": recommendation,
            "rationale": rationale,
        },
    }


class TLSScanner:
    def __init__(self, timeout: float = DEFAULT_TIMEOUT) -> None:
        if timeout <= 0:
            raise ValueError("TLS timeout must be greater than zero.")
        self.timeout = float(timeout)

    def scan(self, endpoint: str | Endpoint) -> TLSFinding:
        parsed = parse_endpoint(endpoint) if isinstance(endpoint, str) else endpoint

        try:
            context = ssl.create_default_context()
            with socket.create_connection(
                (parsed.host, parsed.port), timeout=self.timeout
            ) as raw_socket:
                with context.wrap_socket(raw_socket, server_hostname=parsed.host) as tls_socket:
                    cert_der = tls_socket.getpeercert(binary_form=True)
                    if not cert_der:
                        return failure_report(
                            parsed,
                            "TLS peer did not provide a certificate.",
                            "missing_certificate",
                        )

                    analyzed = analyze_certificate(cert_der)
                    return TLSFinding(
                        endpoint={"host": parsed.host, "port": parsed.port},
                        connection={
                            "success": True,
                            "tls_version": tls_socket.version(),
                        },
                        **analyzed,
                    )

        except socket.gaierror as exc:
            return failure_report(parsed, f"DNS resolution failed: {exc}", "dns_error")
        except socket.timeout:
            return failure_report(parsed, "Connection timed out.", "timeout")
        except ConnectionRefusedError:
            return failure_report(parsed, "Connection refused.", "connection_refused")
        except ssl.CertificateError as exc:
            return failure_report(
                parsed,
                f"TLS certificate verification failed: {exc}",
                "certificate_verification_error",
            )
        except ssl.SSLError as exc:
            return failure_report(
                parsed,
                f"TLS handshake failed: {exc}",
                "tls_error",
            )
        except (ValueError, RuntimeError) as exc:
            return failure_report(parsed, str(exc), "certificate_analysis_error")
        except OSError as exc:
            return failure_report(parsed, f"Network error: {exc}", "network_error")

    def report(self, endpoint: str | Endpoint) -> TLSReport:
        finding = self.scan(endpoint)
        status = finding.quantum.get("status", "UNKNOWN")
        return TLSReport(
            metadata={
                "feature": "tls-certificate-analysis",
                "version": "1.0",
            },
            summary={
                "total_endpoints": 1,
                "successful": 1 if finding.connection.get("success") else 0,
                "failed": 0 if finding.connection.get("success") else 1,
                "classical": 1 if status == "CLASSICAL" else 0,
                "quantum_safe": 1 if status == "QUANTUM_SAFE" else 0,
                "unknown": 1 if status == "UNKNOWN" else 0,
            },
            findings=[finding.to_dict()],
        )


def write_report(report: TLSReport, path: str | Path) -> Path:
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(
        json.dumps(report.to_dict(), indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    return destination
