from __future__ import annotations

import argparse
import os
import sys
from collections import Counter
from pathlib import Path

from analysis_pipeline import build_ignored_dirs, run_analysis_pipeline
from scanner import CryptoScanner, build_inventory, save_inventory
from risk.analyzer import analyze_inventory, load_inventory, write_risk_report
from migration.planner import (
    build_migration_plan,
    load_risk_report,
    write_migration_plan,
)
from tls.scanner import TLSScanner, parse_endpoint, write_report
from exporter.cli import run_export
from simulator.engine import simulate_from_report, write_simulation
from github_source.actions_installer import (
    GitHubActionsInstallError,
    install_quantumshield_workflow,
)
from github_source.repository import (
    GitHubRepositoryError,
    clone_public_repository,
    is_github_repository_url,
)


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
        description=(
            "QuantumShield — cryptographic discovery, quantum risk "
            "assessment, and PQC migration planning."
        )
    )

    parser.add_argument(
        "target",
        nargs="?",
        help=(
            "Target project directory to scan. "
            "Not required with --risk, --recommend, --tls, or --export."
        ),
    )

    parser.add_argument(
        "--json",
        dest="json_path",
        help="Write structured output JSON to this path.",
    )

    parser.add_argument(
        "--risk",
        dest="risk_path",
        help=(
            "Analyze an existing Feature 01 inventory JSON "
            "instead of scanning source code."
        ),
    )

    parser.add_argument(
        "--recommend",
        dest="recommend_path",
        help=(
            "Generate a migration plan from an existing "
            "Feature 02 risk report JSON."
        ),
    )

    parser.add_argument(
        "--tls",
        dest="tls_endpoint",
        metavar="HOST[:PORT]",
        help="Scan a TLS endpoint and analyze its certificate.",
    )

    parser.add_argument(
        "--export",
        dest="export_type",
        choices=("cbom", "sarif", "all"),
        help="Export existing QuantumShield reports as CBOM, SARIF, or both.",
    )

    parser.add_argument(
        "--simulate",
        dest="simulate_index",
        type=int,
        metavar="INDEX",
        help="Simulate migration for a finding from risk_report.json.",
    )

    parser.add_argument(
        "--to",
        dest="simulate_target",
        choices=(
            "ML-KEM-768",
            "ML-DSA",
            "SLH-DSA",
            "AES-256",
            "SHA-256",
            "X25519 + ML-KEM",
        ),
        help="Proposed target algorithm for --simulate.",
    )
    parser.add_argument(
        "--github",
        dest="github_url",
        metavar="URL",
        help="Scan or install CI/CD for a public GitHub repository URL.",
    )
    parser.add_argument(
        "--install-ci",
        dest="install_ci",
        action="store_true",
        help="Install the QuantumShield GitHub Actions workflow into a GitHub repository.",
    )
    parser.add_argument(
        "--exclude",
        dest="exclude",
        action="append",
        default=[],
        metavar="PATH",
        help=(
            "Exclude a directory or path from scanning. "
            "May be repeated."
        ),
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

    scanner = CryptoScanner(ignored_dirs=build_ignored_dirs(args.exclude))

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


def run_recommendation(args: argparse.Namespace) -> int:
    if not args.recommend_path:
        print(
            "Error: --recommend requires a risk report JSON path.",
            file=sys.stderr,
        )
        return 2

    risk_report_path = Path(args.recommend_path)

    if not risk_report_path.exists() or not risk_report_path.is_file():
        print(
            f"Error: risk report file not found: {args.recommend_path}",
            file=sys.stderr,
        )
        return 2

    output_path = args.json_path or "output/migration_plan.json"
    Path(output_path).parent.mkdir(parents=True, exist_ok=True)

    try:
        report = load_risk_report(risk_report_path)
        plan = build_migration_plan(
            report,
            source=args.recommend_path,
        )
        write_migration_plan(plan, output_path)
    except (OSError, ValueError, TypeError) as exc:
        print(
            f"Error generating migration plan: {exc}",
            file=sys.stderr,
        )
        return 2

    summary = plan["summary"]

    print("QuantumShield — PQC Migration Recommendations")
    print("─" * 56)
    print(f"Risk report: {args.recommend_path}")
    print()

    print(f"Crypto assets:   {summary['total_findings']}")
    print(f"Recommendations: {summary['recommendations_generated']}")
    print()

    print(f"IMMEDIATE: {summary['immediate']}")
    print(f"HIGH:      {summary['high']}")
    print(f"PLANNED:   {summary['planned']}")
    print(f"LOW:       {summary['low']}")
    print()

    print("Top migration priorities")
    print("─" * 56)

    for finding in plan["findings"][:5]:
        recommendation = finding["recommendation"]

        print(
            f"{recommendation['priority']:<10} "
            f"{finding['risk_score']:>3}/100  "
            f"{finding['algorithm']:<18} "
            f"{finding['file']}:{finding['line']}"
        )

    if plan["findings"]:
        top = plan["findings"][0]
        recommendation = top["recommendation"]

        print()
        print("Highest-priority recommendation")
        print("─" * 56)
        print(f"Algorithm:        {top['algorithm']}")
        print(f"Location:         {top['file']}:{top['line']}")
        print(f"Risk score:       {top['risk_score']}/100")
        print(f"Priority:         {recommendation['priority']}")
        print(f"Role:             {recommendation['role']}")
        print(f"Confidence:       {recommendation['confidence']}")
        print()
        print("Target:")
        print(f"  {recommendation['target']}")
        print()
        print("Rationale:")
        print(f"  {recommendation['rationale']}")
        print()
        print("Actions:")
        for index, action in enumerate(recommendation["actions"], start=1):
            print(f"  {index}. {action}")

    print()
    print(f"Migration plan: {output_path}")

    return 0


def run_tls_scan(args: argparse.Namespace) -> int:
    if not args.tls_endpoint:
        print(
            "Error: --tls requires a hostname or hostname:port.",
            file=sys.stderr,
        )
        return 2

    try:
        endpoint = parse_endpoint(args.tls_endpoint)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    output_path = args.json_path or "output/tls_report.json"
    scanner = TLSScanner(timeout=8.0)

    try:
        report = scanner.report(endpoint)
        write_report(report, output_path)
    except (OSError, ValueError, RuntimeError) as exc:
        print(
            f"Error generating TLS report: {exc}",
            file=sys.stderr,
        )
        return 2

    finding = report.findings[0]
    connection = finding["connection"]

    print("QuantumShield — TLS Analysis")
    print("─" * 56)
    print()
    print("Endpoint:")
    print(f"  {endpoint.host}:{endpoint.port}")

    if not connection["success"]:
        print()
        print("Status: FAILED")
        print()
        print("Reason:")
        print(f"  {connection['error']}")
        print()
        print(f"TLS report: {output_path}")
        return 1

    certificate = finding["certificate"]

    print()
    print("Connection:")
    print("  Status:      SUCCESS")
    print(f"  TLS version: {connection.get('tls_version') or 'UNKNOWN'}")

    print()
    print("Certificate:")
    print(f"  Subject:     {certificate.get('subject', 'UNKNOWN')}")
    print(f"  Issuer:      {certificate.get('issuer', 'UNKNOWN')}")

    public_key_algorithm = certificate.get(
        "public_key_algorithm",
        "UNKNOWN",
    )
    public_key_size = certificate.get(
        "public_key_size",
        "UNKNOWN",
    )

    if public_key_algorithm == "EC":
        public_key_display = f"ECDSA / P-{public_key_size}"
    elif public_key_algorithm == "RSA":
        public_key_display = f"RSA-{public_key_size}"
    else:
        public_key_display = (
            f"{public_key_algorithm}-{public_key_size}"
        )

    print(f"  Public key:  {public_key_display}")
    print(
        f"  Signature:   "
        f"{certificate.get('signature_algorithm', 'UNKNOWN')}"
    )
    print(
        f"  Valid until: "
        f"{certificate.get('not_after', 'UNKNOWN')}"
    )
    print(
        f"  Remaining:   "
        f"{certificate.get('days_until_expiry', 'UNKNOWN')} days"
    )

    print()
    print("Quantum posture:")
    print(f"  Status:      {finding['quantum']['status']}")
    print(f"  Exposure:    {finding['exposure']['status']}")

    print()
    print("HNDL relevance:")
    print(f"  {finding['assessment']['hndl_relevance']}")

    print()
    print("Recommendation:")
    print(f"  {finding['recommendation']['target']}")
    print(f"  {finding['recommendation']['rationale']}")

    print()
    print(f"TLS report: {output_path}")

    return 0


def run_export_mode(args: argparse.Namespace) -> int:
    if not args.export_type:
        print(
            "Error: --export requires cbom, sarif, or all.",
            file=sys.stderr,
        )
        return 2

    if args.target:
        print(
            "Error: do not provide a target directory together with --export.",
            file=sys.stderr,
        )
        return 2

    try:
        outputs = run_export(
            args.export_type,
            inventory_path="output/inventory.json",
            risk_path="output/risk_report.json",
            migration_path="output/migration_plan.json",
            tls_path="output/tls_report.json",
            output_path=args.json_path,
        )
    except (OSError, ValueError) as exc:
        print(
            f"Error generating export: {exc}",
            file=sys.stderr,
        )
        return 2

    print("QuantumShield — Export")
    print("─" * 56)
    print()

    for output in outputs:
        print(f"Created: {output}")

    return 0

def run_simulation(args: argparse.Namespace) -> int:
    if args.simulate_index is None:
        print(
            "Error: --simulate requires a finding index.",
            file=sys.stderr,
        )
        return 2

    if args.simulate_target is None:
        print(
            "Error: --simulate requires --to TARGET.",
            file=sys.stderr,
        )
        return 2

    risk_path = Path("output/risk_report.json")

    if not risk_path.exists() or not risk_path.is_file():
        print(
            f"Error: risk report not found: {risk_path}",
            file=sys.stderr,
        )
        return 2

    try:
        report = load_risk_report(risk_path)

        result = simulate_from_report(
            report,
            args.simulate_index,
            args.simulate_target,
        )

        output_path = (
            args.json_path
            or "output/migration_simulation.json"
        )

        write_simulation(result, output_path)

    except (OSError, ValueError, IndexError) as exc:
        print(
            f"Error generating migration simulation: {exc}",
            file=sys.stderr,
        )
        return 2

    simulation = result["simulation"]

    print("QuantumShield — Migration What-If")
    print("─" * 56)
    print()

    print(
        f"Asset:       "
        f"{simulation['asset']['algorithm']} "
        f"({simulation['asset']['file']}:"
        f"{simulation['asset']['line']})"
    )

    print(f"Role:        {simulation['asset']['role']}")

    print()
    print("Current:")
    print(
        f"  Algorithm: {simulation['current']['algorithm']}"
    )
    print(
        f"  Risk:      "
        f"{simulation['current']['risk_score']}/100"
    )
    print(
        f"  Severity:  "
        f"{simulation['current']['severity']}"
    )

    print()
    print("Proposed:")
    print(
        f"  Target:    "
        f"{simulation['proposed']['display_target']}"
    )
    print(
        f"  Risk:      "
        f"{simulation['proposed']['risk_score']}/100"
    )
    print(
        f"  Severity:  "
        f"{simulation['proposed']['severity']}"
    )

    print()
    print("Impact:")
    print(
        f"  Reduction: "
        f"{simulation['impact']['risk_reduction_points']} points "
        f"({simulation['impact']['risk_reduction_percent']}%)"
    )
    print(
        f"  Severity:  "
        f"{simulation['impact']['severity_change']}"
    )

    print()
    print("Assumption:")
    print(
        "  Sensitivity, lifetime, and exposure remain unchanged."
    )

    print()
    print(
        "Note: This is a planning simulation, "
        "not a proof of application compatibility."
    )

    print()
    print(f"Simulation: {output_path}")

    return 0

def run_github_scan(args: argparse.Namespace) -> int:
    if not args.github_url:
        print(
            "Error: --github requires a repository URL.",
            file=sys.stderr,
        )
        return 2

    if not is_github_repository_url(args.github_url):
        print(
            "Error: only public HTTPS GitHub repository URLs are supported.",
            file=sys.stderr,
        )
        return 2

    if getattr(args, "install_ci", False):
        return run_github_ci_install(args)

    temporary_directory = None
    pipeline_result = None

    try:
        repository_path, temporary_directory = clone_public_repository(
            args.github_url
        )

        pipeline_result = run_analysis_pipeline(
            repository_path,
            args.github_url,
            inventory_output_path=args.json_path or "output/inventory.json",
            ignored_dirs=build_ignored_dirs(args.exclude),
        )

        summary = pipeline_result.risk_report["summary"]

        print("QuantumShield — GitHub Repository Assessment")
        print("─" * 56)
        print(f"Repository: {args.github_url}")
        print()
        print(f"Files scanned:       {pipeline_result.files_scanned}")
        print(f"Crypto assets:       {pipeline_result.crypto_assets}")
        print()
        print(f"PQC readiness:       {pipeline_result.risk_report['readiness']['score']}%")
        print()
        print(f"Critical:            {summary['critical']}")
        print(f"High:                {summary['high']}")
        print(f"Medium:              {summary['medium']}")
        print(f"Low:                 {summary['low']}")

        counts = Counter(
            finding["algorithm"]
            for finding in pipeline_result.inventory["findings"]
        )

        if counts:
            print()
            print("Algorithms:")
            for algorithm, count in counts.most_common():
                print(f"  {algorithm:<20} {count}")

        if pipeline_result.risk_report["findings"]:
            top = pipeline_result.risk_report["findings"][0]
            print()
            print("Top risk:")
            print(f"  {top['algorithm']}")
            print(f"  {top['file']}:{top['line']}")
            print(f"  Risk: {top['risk_score']}/100")
            print(f"  Severity: {top['severity']}")

        print()
        print("Artifacts:")
        print(f"  {pipeline_result.inventory_path}")
        print(f"  {pipeline_result.risk_path}")
        print(f"  {pipeline_result.migration_path}")
        for output in pipeline_result.export_paths:
            print(f"  {output}")

        return 0

    except GitHubRepositoryError as exc:
        print(
            f"Error: {exc}",
            file=sys.stderr,
        )
        return 2

    except (OSError, ValueError, RuntimeError) as exc:
        print(
            f"Error scanning repository: {exc}",
            file=sys.stderr,
        )
        return 2

    finally:
        if temporary_directory is not None:
            temporary_directory.cleanup()

def run_github_ci_install(args: argparse.Namespace) -> int:
    if not args.github_url:
        print(
            "Error: --install-ci requires --github URL.",
            file=sys.stderr,
        )
        return 2

    if not is_github_repository_url(args.github_url):
        print(
            "Error: only public HTTPS GitHub repository URLs are supported.",
            file=sys.stderr,
        )
        return 2

    token = os.environ.get("GITHUB_TOKEN", "")
    if not token:
        print(
            "Error: GitHub CI installation requires GITHUB_TOKEN.",
            file=sys.stderr,
        )
        return 2

    try:
        workflow_content = _load_workflow_template()
        result = install_quantumshield_workflow(
            args.github_url,
            token,
            workflow_content,
        )
    except GitHubActionsInstallError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    print("QuantumShield — CI/CD Installation")
    print("─" * 56)
    print()
    print("Repository:")
    print(f"  {args.github_url}")
    print()
    print("Workflow:")
    print(f"  {result['workflow_path']}")
    print()
    print("Status:")
    print(f"  {result['status']}")
    if result.get("commit"):
        print()
        print("Commit:")
        print(f"  {result['commit']}")
    print()
    print("GitHub Actions will now run QuantumShield on future pushes")
    print("and pull requests.")
    return 0


def _load_workflow_template() -> str:
    workflow_path = Path(__file__).resolve().parent / ".github" / "workflows" / "quantumshield.yml"
    return workflow_path.read_text(encoding="utf-8")


def main() -> int:
    args = parse_args()

    if args.install_ci and not args.github_url:
        print(
            "Error: --install-ci requires --github URL.",
            file=sys.stderr,
        )
        return 2

    active_modes = sum(
        value is not None
        for value in (
            args.risk_path,
            args.recommend_path,
            args.tls_endpoint,
            args.export_type,
            args.simulate_index,
            args.github_url,
        )
    )

    if active_modes > 1:
        print(
            "Error: --risk, --recommend, --tls, --export, --simulate, and --github cannot be used together.",
            file=sys.stderr,
        )
        return 2

    if args.simulate_index is not None:
        if args.target:
            print(
                "Error: do not provide a target directory together with --simulate.",
                file=sys.stderr,
            )
            return 2

        return run_simulation(args)

    if args.export_type:
        return run_export_mode(args)

    if args.tls_endpoint:
        return run_tls_scan(args)

    if args.risk_path:
        if args.target:
            print(
                "Error: do not provide a target directory together with --risk.",
                file=sys.stderr,
            )
            return 2

        return run_risk_analysis(args)

    if args.recommend_path:
        if args.target:
            print(
                "Error: do not provide a target directory together with --recommend.",
                file=sys.stderr,
            )
            return 2

        return run_recommendation(args)

    if args.github_url:
        if args.target:
            print(
                "Error: do not provide a target directory "
                "together with --github.",
                file=sys.stderr,
            )
            return 2

        return run_github_scan(args)

    # Feature 01 mode:
    # Scan the target project and optionally save inventory JSON.
    return run_scanner(args)


if __name__ == "__main__":
    raise SystemExit(main())
