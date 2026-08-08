from __future__ import annotations

import re
from typing import Any, Iterable

from .models import Recommendation, RoleInference
from .registry import get_recommendation_profile, normalize_algorithm

PRIORITY_BANDS = ((71, "IMMEDIATE"), (41, "HIGH"), (21, "PLANNED"), (0, "LOW"))

ROLE_RULES = {
    "key_establishment": (
        "key exchange", "key_exchange", "exchange", "derive", "ecdh", "x25519",
        "kem", "encapsulat", "decapsulat", "key agreement", "handshake",
    ),
    "signature": (
        "sign", "signature", "signing", "verify", "verification", "certificate",
        "jwt", "token",
    ),
    "encryption": ("encrypt", "encryption", "cipher", "decrypt", "database", "storage"),
    "hash": ("hash", "digest", "sha", "md5", "password"),
}


def _haystack(finding: dict[str, Any]) -> str:
    return " ".join(str(finding.get(k, "")) for k in ("category", "algorithm", "context", "file")).lower()


def _hits(text: str, words: tuple[str, ...]) -> list[str]:
    found: list[str] = []
    for word in words:
        pattern = r"(?<![a-z0-9])" + re.escape(word.lower()) + r"(?![a-z0-9])"
        if re.search(pattern, text):
            found.append(word)
    return found


def infer_role(finding: dict[str, Any]) -> RoleInference:
    text = _haystack(finding)
    algorithm = normalize_algorithm(str(finding.get("algorithm", "")))

    # Algorithm-specific evidence has priority over broad words such as
    # "database" that may only describe where an asset is stored.
    if algorithm in {"ECDH", "X25519"}:
        hits = _hits(text, ROLE_RULES["key_establishment"])
        if hits:
            return RoleInference("key_establishment", "HIGH", f"Key-establishment evidence: {hits[0]}." )
        return RoleInference("key_establishment", "MEDIUM", "The algorithm is primarily associated with key establishment, but the exact application role is not explicit.")

    if algorithm == "ECDSA":
        hits = _hits(text, ROLE_RULES["signature"])
        if hits:
            return RoleInference("signature", "HIGH", f"Signature evidence: {hits[0]}." )
        return RoleInference("signature", "MEDIUM", "ECDSA is a signature algorithm; the finding context does not explicitly describe the signing workflow.")

    if algorithm in {"RSA", "ECC"}:
        enc_hits = _hits(text, ROLE_RULES["encryption"])
        sig_hits = _hits(text, ROLE_RULES["signature"])
        key_hits = _hits(text, ROLE_RULES["key_establishment"])
        if enc_hits and not sig_hits and not key_hits:
            return RoleInference("encryption", "HIGH", f"Encryption evidence: {enc_hits[0]}.")
        if sig_hits and not key_hits:
            return RoleInference("signature", "HIGH", f"Signature evidence: {sig_hits[0]}.")
        if key_hits and not sig_hits:
            return RoleInference("key_establishment", "HIGH", f"Key-establishment evidence: {key_hits[0]}.")
        suffix = str(finding.get("file", "")).lower()
        if suffix.endswith((".json", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf", ".txt")):
            return RoleInference("ambiguous_public_key", "LOW", "A public-key algorithm was detected in a generic configuration/text context without reliable role evidence.")
        return RoleInference("ambiguous_public_key", "MEDIUM", "A classical public-key algorithm was identified, but its exact cryptographic role is ambiguous in the available context.")

    if algorithm in {"MD5", "SHA-1", "SHA-256", "SHA-384", "SHA-512"}:
        hits = _hits(text, ROLE_RULES["hash"])
        return RoleInference("hash", "HIGH", f"Hash evidence: {hits[0]}." if hits else "The algorithm is a hash primitive; its exact security role is not explicit.")

    if algorithm in {"AES", "AES-128", "AES-256", "ChaCha20", "ChaCha20-Poly1305"}:
        hits = _hits(text, ROLE_RULES["encryption"])
        return RoleInference("encryption", "HIGH" if hits else "MEDIUM", f"Encryption evidence: {hits[0]}." if hits else "The algorithm is a symmetric encryption primitive; the exact protocol role is not explicit.")

    if algorithm in {"ML-KEM", "X25519 + ML-KEM"}:
        return RoleInference("key_establishment", "HIGH", "The algorithm is a KEM or hybrid KEM/key-establishment configuration.")
    if algorithm in {"ML-DSA", "SLH-DSA"}:
        return RoleInference("signature", "HIGH", "The algorithm is a post-quantum signature configuration.")

    return RoleInference("unknown", "LOW", "No reliable cryptographic role could be inferred from the available finding context.")


def priority_for_score(score: int) -> str:
    if not 0 <= score <= 100:
        raise ValueError("risk score must be between 0 and 100")
    for lower, label in PRIORITY_BANDS:
        if score >= lower:
            return label
    return "LOW"


def _confidence_for(profile_type: str, role: RoleInference) -> str:
    if profile_type in {"MAINTAIN", "HYBRID_MAINTAIN"}:
        return "HIGH" if role.confidence == "HIGH" else role.confidence
    return role.confidence


def _actions_for(migration_type: str, role: str) -> tuple[str, ...]:
    if migration_type == "PQC_TRANSITION" and role == "key_establishment":
        return (
            "Confirm the asset's key-establishment role and protocol dependencies.",
            "Introduce a crypto-agile interface around the current mechanism.",
            "Evaluate ML-KEM or an appropriate hybrid transition where interoperability requires it.",
            "Test interoperability, performance, and key lifecycle changes.",
            "Plan retirement or rotation of the classical mechanism after validation.",
        )
    if migration_type == "PQC_TRANSITION" and role == "signature":
        return (
            "Confirm the asset performs signing or verification.",
            "Identify certificate, token, and signature-format dependencies.",
            "Evaluate ML-DSA or SLH-DSA as the signature migration direction.",
            "Introduce crypto agility before changing production formats.",
            "Test verification interoperability and key lifecycle changes.",
        )
    if migration_type == "PQC_TRANSITION":
        return (
            "Confirm the asset's cryptographic role and protocol dependencies.",
            "Introduce a crypto-agile abstraction around the current implementation.",
            "Evaluate the appropriate PQC or hybrid mechanism for that role.",
            "Test interoperability and performance before retiring the classical mechanism.",
        )
    if migration_type == "HASH_MIGRATION":
        return (
            "Identify whether the hash is security-sensitive or legacy compatibility code.",
            "Replace it with a modern approved hash where appropriate.",
            "Check stored hashes, signatures, certificates, and protocol dependencies.",
            "Retest compatibility before removing the legacy primitive.",
        )
    if migration_type == "SYMMETRIC_STRENGTHENING":
        return (
            "Confirm the security role and protocol constraints.",
            "Evaluate AES-256 as the stronger symmetric baseline.",
            "Check key-management, storage, and interoperability implications.",
            "Migrate during the normal cryptographic lifecycle.",
        )
    if migration_type == "HYBRID_MAINTAIN":
        return (
            "Maintain the hybrid configuration while validating interoperability.",
            "Keep the implementation crypto-agile so either component can evolve.",
            "Continue monitoring PQC standards and deployment guidance.",
        )
    if migration_type == "MAINTAIN":
        return (
            "No immediate PQC migration is required under the project risk model.",
            "Continue monitoring standards and implementation guidance.",
            "Maintain crypto-agile interfaces where practical.",
        )
    return (
        "Review the algorithm and cryptographic role manually.",
        "Do not perform an automated algorithm replacement without engineering validation.",
    )


def _target_for(profile, role: RoleInference) -> str:
    if profile.migration_type == "PQC_TRANSITION":
        if role.role == "key_establishment":
            return "ML-KEM / hybrid key establishment"
        if role.role == "signature":
            return "ML-DSA / SLH-DSA signature migration"
    return profile.primary_target


def _rationale(profile, role: RoleInference, finding: dict[str, Any]) -> str:
    base = profile.rationale
    if profile.migration_type == "PQC_TRANSITION":
        if role.role == "key_establishment":
            return f"{base} Detected role: key establishment."
        if role.role == "signature":
            return f"{base} Detected role: digital signature."
        return f"{base} The cryptographic role is not sufficiently specific for a single target; application review is required."
    return base


def recommend_finding(finding: dict[str, Any]) -> dict[str, Any]:
    """Enrich one Feature 02 finding without changing existing fields."""
    required = {"algorithm", "risk_score", "quantum_safe"}
    missing = required - finding.keys()
    if missing:
        raise ValueError(f"finding missing Feature 02 fields: {sorted(missing)}")

    profile = get_recommendation_profile(str(finding["algorithm"]))
    role = infer_role(finding)
    priority = priority_for_score(int(finding["risk_score"]))
    confidence = _confidence_for(profile.migration_type, role)

    # A quantum-safe finding should not be pushed into migration merely because
    # it has a risk score. Registry entries such as AES-128 are an explicit
    # exception because the project model calls for strengthening its baseline.
    recommendation = Recommendation(
        target=_target_for(profile, role),
        migration_type=profile.migration_type,
        priority=priority,
        rationale=_rationale(profile, role, finding),
        actions=_actions_for(profile.migration_type, role.role),
        confidence=confidence,
        role=role.role,
        role_evidence=role.evidence,
    )

    enriched = dict(finding)
    enriched["recommendation"] = recommendation.to_dict()
    return enriched


def recommend_findings(findings: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    enriched = [recommend_finding(f) for f in findings]
    priority_rank = {"IMMEDIATE": 0, "HIGH": 1, "PLANNED": 2, "LOW": 3}
    enriched.sort(key=lambda f: (
        priority_rank[f["recommendation"]["priority"]],
        -int(f["risk_score"]),
        str(f.get("file", "")),
        int(f.get("line", 0)),
    ))
    return enriched
