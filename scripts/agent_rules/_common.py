"""Helpers shared by the agent-rules modules."""

from __future__ import annotations

import fnmatch
import re
import subprocess
from pathlib import Path
from typing import Iterator


def tracked_files(root: Path, *pathspecs: str) -> list[Path]:
    """Tracked files under `root` matching git pathspecs, relative to `root`.

    Outside a git checkout (unit tests build throwaway trees) it walks the
    filesystem with git's pathspec semantics: a plain `*` also matches `/`,
    while `:(glob)` specs use `**`-style globbing.
    """
    try:
        out = subprocess.run(
            ["git", "-C", str(root), "ls-files", "-z", "--", *pathspecs],
            check=True,
            capture_output=True,
        ).stdout
    except (subprocess.CalledProcessError, FileNotFoundError):
        return _walk(root, pathspecs or ("*",))
    # Uncommitted deletions stay in the index; the checks see the worktree.
    paths = (Path(p) for p in out.decode().split("\0") if p)
    return [p for p in paths if (root / p).is_file() or (root / p).is_symlink()]


def _walk(root: Path, pathspecs: tuple[str, ...]) -> list[Path]:
    every = [
        p.relative_to(root)
        for p in root.rglob("*")
        if (p.is_file() or p.is_symlink()) and ".git" not in p.parts
    ]
    files = set()
    for spec in pathspecs:
        if spec.startswith(":(glob)"):
            files.update(p.relative_to(root) for p in root.glob(spec[len(":(glob)"):]) if p.is_file())
        else:
            files.update(p for p in every if fnmatch.fnmatchcase(p.as_posix(), spec))
    return sorted(files)


def numbered_lines(path: Path) -> Iterator[tuple[int, str]]:
    with path.open(encoding="utf-8", errors="replace") as handle:
        for number, line in enumerate(handle, start=1):
            yield number, line.rstrip("\n")


def skip_attributes(lines: list[str], index: int) -> int:
    """Index of the first line at or after `index` that is not a comment or
    part of an attribute; an attribute may span lines (`#[expect(\\n ...\\n)]`)."""
    depth = 0
    while index < len(lines):
        stripped = lines[index].strip()
        if depth == 0 and not stripped.startswith(("//", "#[")):
            return index
        if depth or stripped.startswith("#["):
            depth += stripped.count("[") - stripped.count("]")
        index += 1
    return index


CFG_TEST = re.compile(r"^\s*#\[cfg\((?:test|all\(test.*|any\(test.*)\)\]\s*$")
MOD_OPEN = re.compile(r"^(\s*)(?:pub(?:\([^)]*\))?\s+)?mod\s+\w+\s*\{\s*$")


def production_lines(path: Path) -> list[tuple[int, str]]:
    """Lines of a Rust file outside inline `#[cfg(test)] mod x { ... }` blocks,
    however many other attributes sit between the `cfg` and the `mod`."""
    lines = list(numbered_lines(path))
    texts = [line for _, line in lines]
    kept: list[tuple[int, str]] = []
    index = 0
    while index < len(lines):
        number, line = lines[index]
        if CFG_TEST.match(line):
            ahead = skip_attributes(texts, index + 1)
            opened = MOD_OPEN.match(texts[ahead]) if ahead < len(texts) else None
            if opened:
                close = f"{opened.group(1)}}}"
                index = ahead + 1
                while index < len(texts) and texts[index] != close:
                    index += 1
                index += 1
                continue
        kept.append((number, line))
        index += 1
    return kept


def default_features(features: dict[str, list[str]]) -> set[str]:
    reached: set[str] = set()
    pending = list(features.get("default", ()))
    while pending:
        feature = pending.pop()
        if feature in reached:
            continue
        reached.add(feature)
        pending.extend(features.get(feature, ()))
    return reached
