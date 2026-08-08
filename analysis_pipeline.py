from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

from exporter.cli import run_export
from migration.planner import build_migration_plan, write_migration_plan
from risk.analyzer import analyze_inventory, write_risk_report
from scanner import CryptoScanner, build_inventory, save_inventory
from scanner.scanner import DEFAULT_IGNORED_DIRS


@dataclass(frozen=True)
class PipelineResult:
    source: str
    source_root: Path
    files_scanned: int
    crypto_assets: int
    inventory_path: Path
    risk_path: Path
    migration_path: Path
    inventory: dict[str, Any]
    risk_report: dict[str, Any]
    migration_plan: dict[str, Any]
    export_paths: tuple[Path, ...]


def build_ignored_dirs(extra_excludes: Iterable[str] | None = None) -> set[str]:
    ignored = set(DEFAULT_IGNORED_DIRS)
    for value in extra_excludes or []:
        text = str(value).strip()
        if not text:
            continue
        for part in Path(text).parts:
            if part and part not in {".", ".."}:
                ignored.add(part)
    return ignored


def run_analysis_pipeline(
    source_root: str | Path,
    source_label: str,
    *,
    inventory_output_path: str | Path = "output/inventory.json",
    risk_output_path: str | Path = "output/risk_report.json",
    migration_output_path: str | Path = "output/migration_plan.json",
    cbom_output_path: str | Path = "output/cbom.json",
    sarif_output_path: str | Path = "output/results.sarif",
    ignored_dirs: Iterable[str] | None = None,
) -> PipelineResult:
    scanner = CryptoScanner(ignored_dirs=build_ignored_dirs(ignored_dirs))
    files_scanned, findings = scanner.scan(source_root)

    if files_scanned == 0:
        raise ValueError("No supported source files were found in the repository.")

    inventory = build_inventory(source_label, files_scanned, findings)
    inventory_path = Path(inventory_output_path)
    save_inventory(inventory_path, inventory)

    risk_report = analyze_inventory(inventory["findings"])
    risk_path = Path(risk_output_path)
    write_risk_report(risk_report, risk_path)

    migration_plan = build_migration_plan(risk_report, source=str(risk_path))
    migration_path = Path(migration_output_path)
    write_migration_plan(migration_plan, migration_path)

    export_paths = tuple(
        [
            *run_export(
                "cbom",
                inventory_path=str(inventory_path),
                risk_path=str(risk_path),
                migration_path=str(migration_path),
                tls_path="output/tls_report.json",
                output_path=str(cbom_output_path),
            ),
            *run_export(
                "sarif",
                inventory_path=str(inventory_path),
                risk_path=str(risk_path),
                migration_path=str(migration_path),
                tls_path="output/tls_report.json",
                output_path=str(sarif_output_path),
            ),
        ]
    )

    return PipelineResult(
        source=source_label,
        source_root=Path(source_root),
        files_scanned=files_scanned,
        crypto_assets=len(inventory["findings"]),
        inventory_path=inventory_path,
        risk_path=risk_path,
        migration_path=migration_path,
        inventory=inventory,
        risk_report=risk_report,
        migration_plan=migration_plan,
        export_paths=export_paths,
    )