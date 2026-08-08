#!/usr/bin/env python3
"""Standalone Feature 02 CLI until integrated into pqcscan.py."""

import argparse

from risk.analyzer import analyze_inventory, load_inventory, write_risk_report


def main() -> int:
    parser = argparse.ArgumentParser(description="QuantumShield — Quantum Risk Assessment")
    parser.add_argument("--risk", required=True, help="Feature 01 inventory.json")
    parser.add_argument("--json", default="output/risk_report.json", help="Risk report output path")
    args = parser.parse_args()

    report = analyze_inventory(load_inventory(args.risk))
    write_risk_report(report, args.json)
    s = report["summary"]
    print("QuantumShield — Quantum Risk Assessment")
    print("────────────────────────────────────────")
    print(f"Inventory: {args.risk}")
    print(f"Crypto assets: {s['total_findings']}")
    print(f"Critical:       {s['critical']}")
    print(f"High:           {s['high']}")
    print(f"Medium:         {s['medium']}")
    print(f"Low:            {s['low']}")
    print(f"\\nPQC READINESS: {s['pqc_readiness']}%")
    print("\\nTop migration priorities:")
    for f in report["findings"][:5]:
        print(f"{f['severity']:<9} {f['risk_score']:>3}  {f['algorithm']:<22} {f['file']}:{f['line']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
