from __future__ import annotations

from pathlib import Path
from typing import Any
import json


def load_json(path: str | Path, *, required: bool = True) -> dict[str, Any]:
    source = Path(path)

    if not source.exists():
        if required:
            raise FileNotFoundError(f"Input JSON not found: {source}")
        return {}

    if not source.is_file():
        raise ValueError(f"Input path is not a file: {source}")

    try:
        data = json.loads(source.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid JSON in {source}: {exc}") from exc

    if not isinstance(data, dict):
        raise ValueError(f"Expected a JSON object in {source}")

    return data


def write_json(data: dict[str, Any], path: str | Path) -> Path:
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(
        json.dumps(data, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    return destination


def finding_list(data: dict[str, Any]) -> list[dict[str, Any]]:
    findings = data.get("findings", [])
    if not isinstance(findings, list):
        raise ValueError("Expected 'findings' to be a list.")
    return [item for item in findings if isinstance(item, dict)]
