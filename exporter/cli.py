from __future__ import annotations

from pathlib import Path

from .cbom import write_cbom
from .common import load_json
from .sarif import write_sarif


def run_export(
    export_type: str,
    *,
    inventory_path: str = "output/inventory.json",
    risk_path: str = "output/risk_report.json",
    migration_path: str = "output/migration_plan.json",
    tls_path: str = "output/tls_report.json",
    output_path: str | None = None,
) -> list[Path]:
    export_type = export_type.lower()

    if export_type not in {"cbom", "sarif", "all"}:
        raise ValueError("Export type must be cbom, sarif, or all.")

    inventory = load_json(inventory_path)

    # Risk/migration/TLS are optional so export can work after only Feature 01.
    risk_report = load_json(risk_path, required=False)
    migration_plan = load_json(migration_path, required=False)
    tls_report = load_json(tls_path, required=False)

    outputs: list[Path] = []

    if export_type in {"cbom", "all"}:
        path = (
            output_path
            if export_type == "cbom" and output_path
            else "output/cbom.json"
        )
        outputs.append(
            write_cbom(
                inventory,
                path,
                risk_report,
                migration_plan,
                tls_report,
            )
        )

    if export_type in {"sarif", "all"}:
        path = (
            output_path
            if export_type == "sarif" and output_path
            else "output/results.sarif"
        )
        outputs.append(
            write_sarif(
                inventory,
                path,
                risk_report,
                tls_report,
            )
        )

    return outputs
