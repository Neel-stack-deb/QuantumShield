from __future__ import annotations

import re
from typing import Final

from .models import AlgorithmRecommendation


# Project-defined migration guidance. These are planning heuristics, not
# official NIST migration decisions.
RECOMMENDATION_REGISTRY: Final[dict[str, AlgorithmRecommendation]] = {
    "RSA": AlgorithmRecommendation(
        "RSA", "classical_quantum_vulnerable", True,
        "Role-dependent PQC / hybrid transition",
        "ML-KEM for key establishment or ML-DSA/SLH-DSA for signatures",
        "PQC_TRANSITION",
        "RSA is classical public-key cryptography and should be assessed for a PQC transition according to its cryptographic role.",
    ),
    "ECDSA": AlgorithmRecommendation(
        "ECDSA", "classical_quantum_vulnerable", True,
        "ML-DSA / SLH-DSA signature migration",
        "Crypto-agile or hybrid signature transition where supported",
        "PQC_TRANSITION",
        "ECDSA is a classical public-key signature mechanism and should be evaluated for a post-quantum signature transition.",
    ),
    "ECDH": AlgorithmRecommendation(
        "ECDH", "classical_quantum_vulnerable", True,
        "ML-KEM / hybrid key establishment",
        "Crypto-agile key-establishment abstraction",
        "PQC_TRANSITION",
        "ECDH is a classical key-establishment mechanism and should be evaluated for a PQC or hybrid transition.",
    ),
    "X25519": AlgorithmRecommendation(
        "X25519", "classical_quantum_vulnerable", True,
        "ML-KEM / hybrid key establishment",
        "Crypto-agile key-establishment abstraction",
        "PQC_TRANSITION",
        "X25519 is a classical key-establishment mechanism and should be evaluated for a PQC or hybrid transition.",
    ),
    "ECC": AlgorithmRecommendation(
        "ECC", "classical_quantum_vulnerable", True,
        "Role-dependent PQC migration",
        "ML-KEM for key establishment or ML-DSA/SLH-DSA for signatures",
        "PQC_TRANSITION",
        "ECC is a broad classical public-key category; the exact PQC target depends on the detected cryptographic role.",
    ),
    "MD5": AlgorithmRecommendation(
        "MD5", "legacy_insecure", True,
        "SHA-256 or stronger modern hash",
        "SHA-384 or SHA-512 where appropriate",
        "HASH_MIGRATION",
        "MD5 is a legacy insecure hash and should be replaced where it has a security-sensitive role.",
    ),
    "SHA-1": AlgorithmRecommendation(
        "SHA-1", "legacy_weak", True,
        "SHA-256 or stronger modern hash",
        "SHA-384 or SHA-512 where appropriate",
        "HASH_MIGRATION",
        "SHA-1 is a legacy weak hash and should be replaced where it participates in a security-sensitive operation.",
    ),
    "AES-128": AlgorithmRecommendation(
        "AES-128", "reduced_quantum_margin", True,
        "AES-256",
        None,
        "SYMMETRIC_STRENGTHENING",
        "AES-128 is treated by the project model as a reduced symmetric security margin; evaluate AES-256 during the normal cryptographic lifecycle.",
    ),
    "AES": AlgorithmRecommendation(
        "AES", "symmetric_classical", False,
        "No immediate PQC migration required",
        "AES-256 as a stronger symmetric baseline when appropriate",
        "MAINTAIN",
        "AES is treated as a strong classical symmetric baseline in the project model; the exact key size should be validated.",
    ),
    "AES-256": AlgorithmRecommendation(
        "AES-256", "strong_symmetric_classical", False,
        "No immediate PQC migration required",
        None,
        "MAINTAIN",
        "AES-256 is treated as a strong symmetric baseline in the project model.",
    ),
    "ChaCha20": AlgorithmRecommendation(
        "ChaCha20", "strong_symmetric_classical", False,
        "No immediate PQC migration required",
        None,
        "MAINTAIN",
        "ChaCha20 is treated as a strong symmetric classical baseline in the project model.",
    ),
    "ChaCha20-Poly1305": AlgorithmRecommendation(
        "ChaCha20-Poly1305", "strong_symmetric_classical", False,
        "No immediate PQC migration required",
        None,
        "MAINTAIN",
        "ChaCha20-Poly1305 is treated as a strong symmetric classical baseline in the project model.",
    ),
    "SHA-256": AlgorithmRecommendation(
        "SHA-256", "strong_symmetric_classical", False,
        "No immediate PQC migration required",
        None,
        "MAINTAIN",
        "SHA-256 is treated as a strong classical hash baseline in the project model.",
    ),
    "SHA-384": AlgorithmRecommendation(
        "SHA-384", "strong_symmetric_classical", False,
        "No immediate PQC migration required",
        None,
        "MAINTAIN",
        "SHA-384 is treated as a strong classical hash baseline in the project model.",
    ),
    "SHA-512": AlgorithmRecommendation(
        "SHA-512", "strong_symmetric_classical", False,
        "No immediate PQC migration required",
        None,
        "MAINTAIN",
        "SHA-512 is treated as a strong classical hash baseline in the project model.",
    ),
    "ML-KEM": AlgorithmRecommendation(
        "ML-KEM", "pqc", False,
        "No immediate PQC migration required",
        None,
        "MAINTAIN",
        "ML-KEM is already a post-quantum key-establishment direction in the project model.",
    ),
    "ML-DSA": AlgorithmRecommendation(
        "ML-DSA", "pqc", False,
        "No immediate PQC migration required",
        None,
        "MAINTAIN",
        "ML-DSA is already a post-quantum signature direction in the project model.",
    ),
    "SLH-DSA": AlgorithmRecommendation(
        "SLH-DSA", "pqc", False,
        "No immediate PQC migration required",
        None,
        "MAINTAIN",
        "SLH-DSA is already a post-quantum signature direction in the project model.",
    ),
    "X25519 + ML-KEM": AlgorithmRecommendation(
        "X25519 + ML-KEM", "hybrid_pqc_transition", False,
        "Maintain hybrid / transition configuration",
        "Continue evaluating crypto-agile interoperability",
        "HYBRID_MAINTAIN",
        "The finding is already represented as a classical-plus-PQC hybrid transition configuration.",
    ),
}


def normalize_algorithm(algorithm: str) -> str:
    """Normalize Feature 02 algorithm labels to registry keys."""
    a = re.sub(r"\\s+", " ", str(algorithm).strip()).upper()
    if "X25519" in a and ("ML-KEM" in a or "KYBER" in a):
        return "X25519 + ML-KEM"
    if "ML-KEM" in a or "KYBER" in a:
        return "ML-KEM"
    if "ML-DSA" in a or "DILITHIUM" in a:
        return "ML-DSA"
    if "SLH-DSA" in a or "SPHINCS" in a:
        return "SLH-DSA"
    if "CHACHA20-POLY1305" in a:
        return "ChaCha20-Poly1305"
    if "CHACHA20" in a:
        return "ChaCha20"
    if "SHA-512" in a or "SHA512" in a:
        return "SHA-512"
    if "SHA-384" in a or "SHA384" in a:
        return "SHA-384"
    if "SHA-256" in a or "SHA256" in a:
        return "SHA-256"
    if "SHA-1" in a or "SHA1" in a:
        return "SHA-1"
    if "MD5" in a:
        return "MD5"
    if "AES-256" in a or "AES256" in a:
        return "AES-256"
    if "AES-128" in a or "AES128" in a:
        return "AES-128"
    if "AES" in a:
        return "AES"
    for key in ("ECDSA", "ECDH", "X25519", "ECC", "RSA"):
        if key in a:
            return key
    return "UNKNOWN"


def get_recommendation_profile(algorithm: str) -> AlgorithmRecommendation:
    key = normalize_algorithm(algorithm)
    if key in RECOMMENDATION_REGISTRY:
        return RECOMMENDATION_REGISTRY[key]
    return AlgorithmRecommendation(
        key, "unclassified", False,
        "Manual cryptographic review required",
        None,
        "MANUAL_REVIEW",
        "The algorithm is outside the project's migration registry, so an automated target would be unsafe to assert.",
    )
