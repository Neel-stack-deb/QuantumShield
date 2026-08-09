from __future__ import annotations

import json
from pathlib import Path
from typing import Iterable

from .detectors import detect_line, detect_python_ast
from .models import Finding

DEFAULT_EXTENSIONS = {
    ".py", ".js", ".ts", ".jsx", ".tsx", ".java", ".go", ".rs", ".cpp", ".c", ".h",
    ".cs", ".rb", ".php", ".yaml", ".yml", ".json", ".xml", ".conf", ".cfg", ".ini",
    ".toml", ".env",
}

DEFAULT_IGNORED_DIRS = {
    ".git", "node_modules", "venv", ".venv", "__pycache__", "dist", "build", "target", "coverage",
}

DEFAULT_MAX_FILE_SIZE = 1_000_000


class CryptoScanner:
    def __init__(
        self,
        extensions: set[str] | None = None,
        ignored_dirs: set[str] | None = None,
        max_file_size: int = DEFAULT_MAX_FILE_SIZE,
    ) -> None:
        self.extensions = extensions or DEFAULT_EXTENSIONS
        self.ignored_dirs = ignored_dirs or DEFAULT_IGNORED_DIRS
        self.max_file_size = max_file_size

    # def scan(self, target: str | Path) -> tuple[int, list[Finding]]:
        root = Path(target).expanduser().resolve()
        if not root.exists():
            raise FileNotFoundError(f"Target does not exist: {target}")
        if not root.is_dir():
            raise NotADirectoryError(f"Target is not a directory: {target}")

        findings: list[Finding] = []
        files_scanned = 0
        seen: set[tuple[str, int, str]] = set()

        for path in self._iter_files(root):
            try:
                if path.stat().st_size > self.max_file_size:
                    continue
                source = path.read_text(encoding="utf-8", errors="ignore")
            except (OSError, UnicodeError):
                continue

            files_scanned += 1
            relative = path.relative_to(root).as_posix()
            ast_lines = detect_python_ast(source, relative) if path.suffix.lower() == ".py" else {}

            for line_number, line in enumerate(source.splitlines(), start=1):
                line_findings = detect_line(line, line_number, relative, method="regex")
                for finding in line_findings:
                    # AST is used as a high-confidence signal when the same algorithm was
                    # found in a Python call. We retain regex as the fallback detector.
                    if finding.algorithm in ast_lines.get(line_number, set()):
                        finding = Finding(
                            finding.algorithm,
                            finding.category,
                            finding.file,
                            finding.line,
                            finding.context,
                            "ast",
                        )
                    key = (finding.file, finding.line, finding.algorithm)
                    if key not in seen:
                        seen.add(key)
                        findings.append(finding)

        return files_scanned, findings

    def scan(self, target: str | Path) -> tuple[int, list[Finding]]:
        root = Path(target).expanduser().resolve()

        if not root.exists():
            raise FileNotFoundError(f"Target does not exist: {target}")

        if not root.is_dir():
            raise NotADirectoryError(f"Target is not a directory: {target}")

        findings: list[Finding] = []
        files_scanned = 0
        seen: set[tuple[str, int, str]] = set()

        for path in self._iter_files(root):
            try:
                if path.stat().st_size > self.max_file_size:
                    continue

                source = path.read_text(
                    encoding="utf-8",
                    errors="ignore",
                )

            except (OSError, UnicodeError):
                continue

            files_scanned += 1

            relative = path.relative_to(root).as_posix()

            # Keep the source split into lines so we can provide
            # surrounding context to downstream risk analysis.
            source_lines = source.splitlines()

            ast_lines = (
                detect_python_ast(source, relative)
                if path.suffix.lower() == ".py"
                else {}
            )

            for line_number, line in enumerate(source_lines, start=1):

                line_findings = detect_line(
                    line,
                    line_number,
                    relative,
                    method="regex",
                )

                for finding in line_findings:

                    # -------------------------------------------------
                    # Build contextual source window.
                    #
                    # Include up to 4 lines before and 3 lines after
                    # the detected crypto usage.
                    # -------------------------------------------------
                    start = max(0, line_number - 4)
                    end = min(len(source_lines), line_number + 3)

                    context = " ".join(
                        source_lines[start:end]
                    ).strip()

                    detection_method = "regex"

                    # AST is a higher-confidence signal when the same
                    # algorithm is detected in a Python call.
                    if finding.algorithm in ast_lines.get(
                        line_number,
                        set(),
                    ):
                        detection_method = "ast"

                    # Reconstruct the Finding with the expanded context.
                    finding = Finding(
                        finding.algorithm,
                        finding.category,
                        finding.file,
                        finding.line,
                        context,
                        detection_method,
                    )

                    key = (
                        finding.file,
                        finding.line,
                        finding.algorithm,
                    )

                    if key not in seen:
                        seen.add(key)
                        findings.append(finding)

        return files_scanned, findings

    def _iter_files(self, root: Path) -> Iterable[Path]:
        for path in root.rglob("*"):
            if not path.is_file():
                continue

            relative_parts = path.relative_to(root).parts

            if any(part in self.ignored_dirs for part in relative_parts[:-1]):
                continue

            if (
                path.suffix.lower() not in self.extensions
                and path.name.lower() not in {"dockerfile"}
            ):
                continue

            yield path

def build_inventory(target: str, files_scanned: int, findings: list[Finding]) -> dict:
    return {
        "target": target,
        "files_scanned": files_scanned,
        "findings": [finding.to_dict() for finding in findings],
    }


def save_inventory(path: str | Path, inventory: dict) -> None:
    output = Path(path)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(inventory, indent=2), encoding="utf-8")
