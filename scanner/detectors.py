from __future__ import annotations

import ast
import re
from dataclasses import dataclass
from typing import Iterable

from .models import Finding


@dataclass(frozen=True)
class Rule:
    algorithm: str
    category: str
    pattern: re.Pattern[str]


# Ordered from the most specific forms to the more generic forms.
RULES: tuple[Rule, ...] = (
    Rule("ML-KEM", "pqc", re.compile(r"\bML[\s_-]?KEM\b", re.I)),
    Rule("ML-KEM-512", "pqc", re.compile(r"\b(?:ML[\s_-]?KEM[\s_-]?512|Kyber[\s_-]?512)\b", re.I)),
    Rule("ML-KEM-768", "pqc", re.compile(r"\b(?:ML[\s_-]?KEM[\s_-]?768|Kyber[\s_-]?768)\b", re.I)),
    Rule("ML-KEM-1024", "pqc", re.compile(r"\b(?:ML[\s_-]?KEM[\s_-]?1024|Kyber[\s_-]?1024)\b", re.I)),
    Rule("ML-DSA", "pqc", re.compile(r"\bML[\s_-]?DSA\b", re.I)),
    Rule("Dilithium", "pqc", re.compile(r"\bDilithium\b", re.I)),
    Rule("SLH-DSA", "pqc", re.compile(r"\bSLH[\s_-]?DSA\b", re.I)),
    Rule("SPHINCS+", "pqc", re.compile(r"\bSPHINCS\s*\+?\b", re.I)),
    Rule("RSA", "asymmetric", re.compile(r"\bRSA\b", re.I)),
    Rule("ECDSA", "asymmetric", re.compile(r"\bECDSA\b|ec\.ECDSA\b", re.I)),
    Rule("ECDH", "asymmetric", re.compile(r"\bECDH\b|ec\.ECDH\b", re.I)),
    Rule("X25519", "asymmetric", re.compile(r"\bX25519\b", re.I)),
    Rule("ECC", "asymmetric", re.compile(r"\bECC\b", re.I)),
    Rule("P-256", "asymmetric", re.compile(r"\bP[\s_-]?256\b", re.I)),
    Rule("P-384", "asymmetric", re.compile(r"\bP[\s_-]?384\b", re.I)),
    Rule("P-521", "asymmetric", re.compile(r"\bP[\s_-]?521\b", re.I)),
    Rule("MD5", "hash", re.compile(r"\bMD5\b", re.I)),
    Rule("SHA-1", "hash", re.compile(r"\bSHA[\s_-]?1\b", re.I)),
    Rule("SHA-256", "hash", re.compile(r"\bSHA[\s_-]?256\b", re.I)),
    Rule("SHA-384", "hash", re.compile(r"\bSHA[\s_-]?384\b", re.I)),
    Rule("SHA-512", "hash", re.compile(r"\bSHA[\s_-]?512\b", re.I)),
    Rule("ChaCha20", "symmetric", re.compile(r"\bChaCha20\b|ChaCha20[-_]Poly1305", re.I)),
    Rule("AES-128", "symmetric", re.compile(r"\bAES[\s_-]?128\b", re.I)),
    Rule("AES-256", "symmetric", re.compile(r"\bAES[\s_-]?256\b", re.I)),
    Rule("AES", "symmetric", re.compile(r"\bAES\b|AES\.MODE_(?:GCM|CBC|CTR|ECB)\b", re.I)),
)


def _normalize_context(context: str) -> str:
    return " ".join(context.strip().split())


def _rsa_algorithm(line: str) -> str | None:
    if not re.search(r"\bRSA\b", line, re.I):
        return None
    match = re.search(r"\bRSA(?:[\s_-]?(1024|2048|3072|4096|8192))\b", line, re.I)
    if match:
        return f"RSA-{match.group(1)}"
    # Common key-generation forms where RSA and the size are separated.
    if re.search(r"RSA.*?\b(?:generate|key_size|bits)\b.*?\b(1024|2048|3072|4096|8192)\b", line, re.I):
        match = re.search(r"\b(1024|2048|3072|4096|8192)\b", line)
        return f"RSA-{match.group(1)}"
    return "RSA"


def _elliptic_algorithm(line: str) -> str | None:
    has_ecdsa = bool(re.search(r"\bECDSA\b|ec\.ECDSA\b", line, re.I))
    has_ecdh = bool(re.search(r"\bECDH\b|ec\.ECDH\b", line, re.I))
    curve = None
    curve_aliases = {
        "256": r"P[\s_-]?256|SECP256R1|prime256v1",
        "384": r"P[\s_-]?384|SECP384R1",
        "521": r"P[\s_-]?521|SECP521R1",
    }
    for raw, aliases in curve_aliases.items():
        if re.search(rf"\b(?:{aliases})\b", line, re.I):
            curve = raw
            break
    if has_ecdsa:
        return f"ECDSA-P{curve}" if curve else "ECDSA"
    if has_ecdh:
        return f"ECDH-P{curve}" if curve else "ECDH"
    if curve:
        return f"ECC-P{curve}"
    return None


def _pqc_algorithm(line: str) -> str | None:
    compact = re.sub(r"[\s_-]", "", line).lower()
    if "mlkem512" in compact or "kyber512" in compact:
        return "ML-KEM-512"
    if "mlkem768" in compact or "kyber768" in compact:
        return "ML-KEM-768"
    if "mlkem1024" in compact or "kyber1024" in compact:
        return "ML-KEM-1024"
    if re.search(r"\bML[\s_-]?KEM\b", line, re.I) or re.search(r"\bKyber\b", line, re.I):
        return "ML-KEM"
    if re.search(r"\bML[\s_-]?DSA\b", line, re.I):
        return "ML-DSA"
    if re.search(r"\bDilithium\b", line, re.I):
        return "Dilithium"
    if re.search(r"\bSLH[\s_-]?DSA\b", line, re.I):
        return "SLH-DSA"
    if re.search(r"\bSPHINCS\s*\+?\b", line, re.I):
        return "SPHINCS+"
    return None


def _is_hybrid(line: str) -> bool:
    return bool(re.search(r"\bX25519\b", line, re.I)) and bool(
        re.search(r"\b(?:ML[\s_-]?KEM|Kyber(?:512|768|1024)?)\b", line, re.I)
    )


def detect_line(line: str, line_number: int, file_path: str, *, method: str = "regex") -> list[Finding]:
    """Detect cryptographic assets in one source line."""
    context = _normalize_context(line)
    if not context:
        return []
    # Imports identify a dependency, not necessarily a cryptographic asset usage.
    if re.match(r"^\s*(?:from\s+.+\s+import\s+|import\s+)", line) and not re.search(
        r"(?:generate|generate_private_key|sha1|sha256|sha384|sha512|md5|AES\.new|ECDSA\(|ECDH\()",
        line,
        re.I,
    ):
        return []

    findings: list[Finding] = []
    seen: set[str] = set()

    def add(algorithm: str, category: str, detection_method: str = method) -> None:
        key = algorithm
        if key in seen:
            return
        seen.add(key)
        findings.append(Finding(algorithm, category, file_path, line_number, context, detection_method))

    if _is_hybrid(line):
        add("X25519 + ML-KEM", "hybrid")
        # The hybrid finding is more useful than two noisy component findings on the same line.
        return findings

    rsa = _rsa_algorithm(line)
    if rsa:
        add(rsa, "asymmetric")

    elliptic = _elliptic_algorithm(line)
    if elliptic:
        add(elliptic, "asymmetric")

    pqc = _pqc_algorithm(line)
    if pqc:
        add(pqc, "pqc")

    # Generic rules cover hashes, symmetric algorithms, and standalone names.
    for rule in RULES:
        if not rule.pattern.search(line):
            continue
        # Specialized handlers above already normalize these families.
        if rule.algorithm in {"RSA", "ECDSA", "ECDH", "P-256", "P-384", "P-521"}:
            continue
        if rule.algorithm.startswith("ML-KEM") or rule.algorithm in {"ML-DSA", "Dilithium", "SLH-DSA", "SPHINCS+"}:
            continue
        # Prefer the most specific AES rule.
        if rule.algorithm == "AES" and re.search(r"\bAES[\s_-]?(?:128|256)\b", line, re.I):
            continue
        add(rule.algorithm, rule.category)

    return findings


def detect_python_ast(source: str, file_path: str) -> dict[int, set[str]]:
    """Return high-confidence Python call detections keyed by source line."""
    result: dict[int, set[str]] = {}
    try:
        tree = ast.parse(source, filename=file_path)
    except SyntaxError:
        return result

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        name = _call_name(node.func)
        normalized = name.lower()
        algorithm = None
        if normalized in {"hashlib.md5", "md5"}:
            algorithm = "MD5"
        elif normalized in {"hashlib.sha1", "sha1"}:
            algorithm = "SHA-1"
        elif normalized in {"hashlib.sha256", "sha256"}:
            algorithm = "SHA-256"
        elif normalized in {"hashlib.sha384", "sha384"}:
            algorithm = "SHA-384"
        elif normalized in {"hashlib.sha512", "sha512"}:
            algorithm = "SHA-512"
        elif normalized.endswith("rsa.generate") or normalized.endswith("rsa.generate_private_key"):
            algorithm = "RSA"
        elif normalized.endswith("aes.new"):
            algorithm = "AES"
        if algorithm:
            result.setdefault(node.lineno, set()).add(algorithm)
    return result


def _call_name(node: ast.AST) -> str:
    parts: list[str] = []
    current = node
    while isinstance(current, ast.Attribute):
        parts.append(current.attr)
        current = current.value
    if isinstance(current, ast.Name):
        parts.append(current.id)
    return ".".join(reversed(parts))
