#!/usr/bin/env python3
"""Fail closed when tracked docs, shell scripts, or workflows add download-to-shell pipelines."""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path
from typing import Iterable

SCAN_SUFFIXES = {".md", ".sh", ".yaml", ".yml"}
SCAN_EXCLUDES = {
    Path("scripts/check_install_example_sha256.py"),
    Path("scripts/test_install_example_sha256_gate.py"),
}
# Historical debt in released changelogs. The gate scans every tracked guidance
# surface and allows no increase above these counts.
LEGACY_PIPELINE_BASELINE = {
    "crates/cli/CHANGELOG.md": 1,
}


def find_download_to_shell_pipelines(text: str) -> list[str]:
    """Return curl/wget commands whose bytes are piped directly to a shell."""
    logical_lines = text.replace("\\\n", " ").splitlines()
    pattern = re.compile(r"\b(?:curl|wget)\b[^\n]*\|\s*(?:ba)?sh\b")
    return [line.strip() for line in logical_lines if pattern.search(line)]


def scan_paths(root: Path, paths: Iterable[Path]) -> list[str]:
    errors: list[str] = []
    for relative in paths:
        if relative in SCAN_EXCLUDES:
            continue
        path = root / relative
        if not path.is_file() or path.suffix not in SCAN_SUFFIXES:
            continue
        text = path.read_text(encoding="utf-8")
        for line in find_download_to_shell_pipelines(text):
            errors.append(f"{relative}: download-to-shell pipeline: {line}")
    return errors


def tracked_paths(root: Path) -> list[Path]:
    result = subprocess.run(
        ["git", "ls-files", "-z"],
        cwd=root,
        check=True,
        capture_output=True,
    )
    return [Path(raw.decode("utf-8")) for raw in result.stdout.split(b"\0") if raw]


def repository_errors(root: Path) -> list[str]:
    pipeline_hits = scan_paths(root, tracked_paths(root))
    hits_by_path: dict[str, list[str]] = {}
    for hit in pipeline_hits:
        path = hit.split(":", 1)[0]
        hits_by_path.setdefault(path, []).append(hit)

    errors: list[str] = []
    for path, hits in sorted(hits_by_path.items()):
        allowed = LEGACY_PIPELINE_BASELINE.get(path, 0)
        if len(hits) > allowed:
            errors.extend(hits[allowed:])
    return errors


def main() -> int:
    root = Path(__file__).resolve().parent.parent
    errors = repository_errors(root)
    if errors:
        for error in errors:
            print(f"error: {error}", file=sys.stderr)
        return 1
    print("install example SHA-256 gate: clean")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
