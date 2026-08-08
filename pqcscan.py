from __future__ import annotations

import argparse
import sys
from collections import Counter
from pathlib import Path

from scanner import CryptoScanner, build_inventory, save_inventory
from risk.analyzer import analyze_inventory, load_inventory, write_risk_report


PQC_ALGORITHMS = {
    "ML-KEM",
    "ML-KEM-512",
    "ML-KEM-768",
    "ML-KEM-1024",
    "ML-DSA",
    "Dilithium",
    "SLH-DSA",
    "SPHINCS+",
}


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="QuantumShield — cryptographic discovery and quantum risk assessment."
    )

    parser.add_argument(
        "target",
        nargs="?",
        help="Target project directory to scan. Not required when using --risk.",
    )

    parser.add_argument(
        "--json",
        dest="json_path",
        help="Write structured output JSON to this path.",
    )

    parser.add_argument(
        "--risk",
        dest="risk_path",
        help="Analyze an existing Feature 01 inventory JSON instead of scanning source code.",
    )

    return parser.parse_args()


def status_for(algorithm: str) -> str:
    if algorithm in PQC_ALGORITHMS:
        return "PQC"

    if algorithm == "X25519 + ML-KEM":
        return "HYBRID"

    return "CLASSICAL"


def run_scanner(args: argparse.Namespace) -> int:
    if not args.target:
        print(
            "Error: target directory is required when running the scanner.",
            file=sys.stderr,
        )
        return 2

    target = Path(args.target)

    if not target.exists() or not target.is_dir():
        print(
            f"Error: target directory not found: {args.target}",
            file=sys.stderr,
        )
        return 2

    scanner = CryptoScanner()

    try:
        files_scanned, findings = scanner.scan(target)
    except OSError as exc:
        print(f"Error scanning target: {exc}", file=sys.stderr)
        return 2

    inventory = build_inventory(
        str(args.target),
        files_scanned,
        findings,
    )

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

        print(
            f"{status:<8} "
            f"{finding.algorithm:<18} "
            f"{finding.file}:{finding.line}"
        )
        print(f"         {finding.context}")

    if args.json_path:
        save_inventory(args.json_path, inventory)

        print()
        print(f"JSON inventory: {args.json_path}")

    return 0


def run_risk_analysis(args: argparse.Namespace) -> int:
    if not args.risk_path:
        print(
            "Error: --risk requires an inventory JSON path.",
            file=sys.stderr,
        )
        return 2

    inventory_path = Path(args.risk_path)

    if not inventory_path.exists() or not inventory_path.is_file():
        print(
            f"Error: inventory file not found: {args.risk_path}",
            file=sys.stderr,
        )
        return 2

    output_path = args.json_path or "output/risk_report.json"
    Path(output_path).parent.mkdir(parents=True, exist_ok=True)

    try:
        findings = load_inventory(inventory_path)
        report = analyze_inventory(findings)
        write_risk_report(report, output_path)
    except (OSError, ValueError) as exc:
        print(
            f"Error generating risk report: {exc}",
            file=sys.stderr,
        )
        return 2

    summary = report["summary"]
    readiness = report["readiness"]

    print("QuantumShield — Quantum Risk Assessment")
    print("─" * 56)
    print(f"Inventory: {args.risk_path}")
    print()

    print(f"Crypto assets: {summary['total_findings']}")
    print(f"Quantum safe:  {summary['quantum_safe']}")
    print(f"Classical:     {summary['classical']}")
    print()

    print(f"Critical:      {summary['critical']}")
    print(f"High:          {summary['high']}")
    print(f"Medium:        {summary['medium']}")
    print(f"Low:           {summary['low']}")
    print()

    print(f"PQC READINESS: {readiness['score']}%")
    print(f"Status:        {readiness['label']}")

    if report["findings"]:
        print()
        print("Top migration priorities")
        print("─" * 56)

        for finding in report["findings"][:5]:
            print(
                f"{finding['severity']:<9} "
                f"{finding['risk_score']:>3}/100  "
                f"{finding['algorithm']:<22} "
                f"{finding['file']}:{finding['line']}"
            )

        top = report["findings"][0]

        print()
        print("Highest-priority finding")
        print("─" * 56)
        print(f"Algorithm:        {top['algorithm']}")
        print(f"Location:         {top['file']}:{top['line']}")
        print(f"Risk score:       {top['risk_score']}/100")
        print(f"Severity:         {top['severity']}")
        print()
        print("Risk factors:")

        factors = top["risk_factors"]

        print(f"  Algorithm risk : {factors['algorithm_risk']}")
        print(f"  Sensitivity    : {factors['sensitivity']}")
        print(f"  Lifetime       : {factors['lifetime']}")
        print(f"  Exposure       : {factors['exposure']}")

    print()
    print(f"Risk report: {output_path}")

    return 0


def main() -> int:
    args = parse_args()

    # Feature 02 mode:
    # Load an existing Feature 01 inventory.
    #
    # IMPORTANT:
    # This path never calls CryptoScanner.
    if args.risk_path:
        if args.target:
            print(
                "Error: do not provide a target directory together with --risk.",
                file=sys.stderr,
            )
            return 2

        return run_risk_analysis(args)

    # Feature 01 mode:
    # Scan the target project and optionally save inventory JSON.
    return run_scanner(args)


if __name__ == "__main__":
    raise SystemExit(main())

