from __future__ import annotations

import argparse
import sys
from collections import Counter
from pathlib import Path

from scanner import CryptoScanner, build_inventory, save_inventory

PQC_ALGORITHMS = {
    "ML-KEM", "ML-KEM-512", "ML-KEM-768", "ML-KEM-1024", "ML-DSA", "Dilithium", "SLH-DSA", "SPHINCS+",
}


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Discover cryptographic assets in a project directory.")
    parser.add_argument("target", help="Target project directory to scan")
    parser.add_argument("--json", dest="json_path", help="Write structured inventory JSON to this path")
    return parser.parse_args()


def status_for(algorithm: str) -> str:
    if algorithm in PQC_ALGORITHMS:
        return "PQC"
    if algorithm == "X25519 + ML-KEM":
        return "HYBRID"
    return "CLASSICAL"


def main() -> int:
    args = parse_args()
    target = Path(args.target)
    if not target.exists() or not target.is_dir():
        print(f"Error: target directory not found: {args.target}", file=sys.stderr)
        return 2

    scanner = CryptoScanner()
    try:
        files_scanned, findings = scanner.scan(target)
    except OSError as exc:
        print(f"Error scanning target: {exc}", file=sys.stderr)
        return 2

    inventory = build_inventory(str(args.target), files_scanned, findings)

    print("PQC Scanner")
    print("─" * 56)
    print(f"Target: {args.target}")
    print()
    print(f"Files scanned: {files_scanned}")
    print(f"Crypto assets found: {len(findings)}")
    print()

    counts = Counter(f.algorithm for f in findings)
    for algorithm, count in counts.most_common():
        print(f"{algorithm:<20} {count}")

    print()
    print("Findings")
    print("─" * 56)
    for finding in findings:
        status = status_for(finding.algorithm)
        print(f"{status:<8} {finding.algorithm:<18} {finding.file}:{finding.line}")
        print(f"         {finding.context}")

    if args.json_path:
        save_inventory(args.json_path, inventory)
        print()
        print(f"JSON inventory: {args.json_path}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
