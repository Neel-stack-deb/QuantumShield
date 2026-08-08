from __future__ import annotations

from datetime import datetime, timezone
from typing import Any


CLASSICAL_KEY_TYPES = {
    "RSA",
    "EC",
    "ECDSA",
    "ECDH",
    "X25519",
    "ED25519",
    "ED448",
}

PQC_KEY_TYPES = {
    "ML-KEM",
    "ML-DSA",
    "SLH-DSA",
    "KYBER",
    "DILITHIUM",
    "SPHINCS+",
    "SPHINCS",
}


def normalize_key_algorithm(name: str | None) -> str:
    if not name:
        return "UNKNOWN"

    value = name.strip().upper().replace("_", "-")
    aliases = {
        "ELLIPTIC CURVE": "EC",
        "ECDSA": "EC",
        "ECDH": "EC",
        "KYBER512": "ML-KEM",
        "KYBER768": "ML-KEM",
        "KYBER1024": "ML-KEM",
        "DILITHIUM": "ML-DSA",
        "SPHINCS+": "SLH-DSA",
        "SPHINCS": "SLH-DSA",
    }
    return aliases.get(value, value)


def classify_key_algorithm(name: str | None) -> tuple[str, str]:
    normalized = normalize_key_algorithm(name)

    if normalized == "UNKNOWN":
        return "UNKNOWN", "Certificate public-key type is unsupported or unavailable."

    if normalized in PQC_KEY_TYPES:
        return "QUANTUM_SAFE", (
            f"Certificate uses recognized post-quantum public-key cryptography ({normalized})."
        )

    if normalized in CLASSICAL_KEY_TYPES:
        return "CLASSICAL", (
            f"Certificate uses classical public-key cryptography ({normalized})."
        )

    return "UNKNOWN", f"Certificate public-key type '{normalized}' is not in the scanner registry."


def expiry_bucket(days_until_expiry: int) -> str:
    if days_until_expiry < 0:
        return "EXPIRED"
    if days_until_expiry < 30:
        return "<30_DAYS"
    if days_until_expiry <= 180:
        return "30_180_DAYS"
    if days_until_expiry <= 365:
        return "181_365_DAYS"
    return ">365_DAYS"


def calculate_days_until_expiry(not_after: datetime, now: datetime | None = None) -> int:
    if now is None:
        now = datetime.now(timezone.utc)

    if not_after.tzinfo is None:
        not_after = not_after.replace(tzinfo=timezone.utc)
    else:
        not_after = not_after.astimezone(timezone.utc)

    delta = not_after - now.astimezone(timezone.utc)
    # Full calendar days remaining, intentionally deterministic around expiry.
    return delta.days


def recommendation_for_status(status: str) -> tuple[str, str, str]:
    if status == "CLASSICAL":
        return (
            "Plan PQC / hybrid TLS transition",
            "The endpoint exposes a classical certificate public-key mechanism.",
            "MIGRATION_PLANNED",
        )

    if status == "QUANTUM_SAFE":
        return (
            "Maintain / monitor",
            "The certificate public-key mechanism is recognized as post-quantum safe.",
            "MONITOR",
        )

    return (
        "Manual review",
        "The certificate public-key mechanism could not be classified confidently.",
        "MANUAL_REVIEW",
    )


def hndl_relevance(status: str, exposure: str, days_until_expiry: int) -> str:
    if status == "QUANTUM_SAFE":
        return "LOW"

    if status != "CLASSICAL":
        return "UNKNOWN"

    if exposure == "INTERNET_FACING":
        # This is a migration-relevance signal, not evidence of active harvesting.
        if days_until_expiry <= 365:
            return "ELEVATED"
        return "ELEVATED"

    return "MODERATE"


def assessment_status(status: str) -> str:
    if status == "CLASSICAL":
        return "MIGRATION_PLANNED"
    if status == "QUANTUM_SAFE":
        return "MONITOR"
    return "MANUAL_REVIEW"
