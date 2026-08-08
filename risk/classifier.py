"""Centralized algorithm classification and context heuristics for Feature 02."""

import re
from typing import Dict

from .models import AlgorithmProfile, Inference

# Project prioritization values. These are NOT official NIST risk ratings.
ALGORITHM_REGISTRY: Dict[str, AlgorithmProfile] = {
    "RSA": AlgorithmProfile(5, False, "classical_quantum_vulnerable"),
    "ECDSA": AlgorithmProfile(5, False, "classical_quantum_vulnerable"),
    "ECDH": AlgorithmProfile(5, False, "classical_quantum_vulnerable"),
    "X25519": AlgorithmProfile(5, False, "classical_quantum_vulnerable"),
    "ECC": AlgorithmProfile(5, False, "classical_quantum_vulnerable"),
    "MD5": AlgorithmProfile(5, False, "legacy_insecure"),
    "SHA-1": AlgorithmProfile(4, False, "legacy_weak"),
    "SHA-256": AlgorithmProfile(2, True, "strong_symmetric_classical"),
    "SHA-384": AlgorithmProfile(2, True, "strong_symmetric_classical"),
    "SHA-512": AlgorithmProfile(2, True, "strong_symmetric_classical"),
    "AES-128": AlgorithmProfile(2, True, "reduced_quantum_margin"),
    "AES-256": AlgorithmProfile(1, True, "strong_symmetric_classical"),
    "AES": AlgorithmProfile(2, True, "symmetric_classical"),
    "ChaCha20": AlgorithmProfile(1, True, "strong_symmetric_classical"),
    "ChaCha20-Poly1305": AlgorithmProfile(1, True, "strong_symmetric_classical"),
    "ML-KEM": AlgorithmProfile(1, True, "pqc"),
    "ML-DSA": AlgorithmProfile(1, True, "pqc"),
    "SLH-DSA": AlgorithmProfile(1, True, "pqc"),
    "X25519 + ML-KEM": AlgorithmProfile(1, True, "hybrid_pqc_transition"),
}

SENSITIVITY_RULES = {
    5: ("medical", "health", "patient", "secret", "credential", "password", "private"),
    4: ("payment", "finance", "financial", "customer", "pii"),
    3: ("business", "record", "data"),
    2: ("internal", "service"),
    1: ("public", "docs", "documentation"),
}

LIFETIME_RULES = {
    5: ("archive", "backup", "history", "medical", "patient", "financial", "finance", "legal", "contract", "secret", "long_term", "retention"),
    4: ("long-lived", "long_lived", "persistent", "record"),
    3: ("database", "db", "storage", "data"),
}

EXPOSURE_RULES = {
    3: ("api", "http", "https", "server", "endpoint", "route", "public", "web", "gateway", "tls", "network", "socket"),
    1: ("internal", "localhost", "private_network"),
}


def _haystack(finding: dict) -> str:
    return " ".join(str(finding.get(k, "")) for k in ("file", "context", "algorithm")).lower()


def _algorithm_key(algorithm: str) -> str:
    a = re.sub(r"\s+", " ", algorithm.strip()).upper()
    if "X25519" in a and ("ML-KEM" in a or "KYBER" in a):
        return "X25519 + ML-KEM"
    if "ML-KEM" in a or "KYBER" in a:
        return "ML-KEM"
    if "ML-DSA" in a or "DILITHIUM" in a:
        return "ML-DSA"
    if "SLH-DSA" in a or "SPHINCS" in a:
        return "SLH-DSA"
    if "CHACha20-POLY1305" in a:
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


def classify_algorithm(algorithm: str) -> AlgorithmProfile:
    key = _algorithm_key(algorithm)
    return ALGORITHM_REGISTRY.get(key, AlgorithmProfile(3, False, "unclassified"))


def infer_sensitivity(finding: dict) -> Inference:
    text = _haystack(finding)
    for value in sorted(SENSITIVITY_RULES, reverse=True):
        hits = [k for k in SENSITIVITY_RULES[value] if re.search(r"\b" + re.escape(k) + r"\b", text)]
        if hits:
            label = {5: "highly sensitive/critical", 4: "sensitive", 3: "confidential", 2: "internal", 1: "public"}[value]
            return Inference(value, f"{label.capitalize()} sensitivity inferred from {hits[0]} context.")
    return Inference(3, "Confidential sensitivity used as the deterministic default; no stronger context signal was found.")


def infer_lifetime(finding: dict) -> Inference:
    text = _haystack(finding)
    for value in sorted(LIFETIME_RULES, reverse=True):
        hits = [k for k in LIFETIME_RULES[value] if re.search(r"\b" + re.escape(k) + r"\b", text)]
        if hits:
            label = {5: ">10 years", 4: "5–10 years", 3: "3–5 years"}[value]
            return Inference(value, f"Estimated confidentiality lifetime of {label} inferred from {hits[0]} context.")
    return Inference(3, "Estimated confidentiality lifetime of 3–5 years used as the deterministic default; actual retention is unknown.")


def infer_exposure(finding: dict) -> Inference:
    text = _haystack(finding)
    public_hits = [k for k in EXPOSURE_RULES[3] if re.search(r"\b" + re.escape(k) + r"\b", text)]
    if public_hits:
        return Inference(3, f"Internet-facing exposure estimated from {public_hits[0]} context.")
    internal_hits = [k for k in EXPOSURE_RULES[1] if re.search(r"\b" + re.escape(k) + r"\b", text)]
    if internal_hits:
        return Inference(1, f"Internal exposure estimated from {internal_hits[0]} context.")
    return Inference(2, "Controlled/limited exposure used as the deterministic default; deployment topology is unknown.")
