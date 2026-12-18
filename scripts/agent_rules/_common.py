"""Helpers shared by the agent-rules modules."""

from __future__ import annotations

import fnmatch
import re
import subprocess
import sys
import tomllib
from pathlib import Path
from typing import Callable, Iterator

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from check_test_timing_ratchet import cfg_requires_test, strip_comments_and_strings  # noqa: E402


def repo_files(root: Path, *pathspecs: str) -> list[Path]:
    """Tracked and untracked, not ignored, files under `root` matching git
    pathspecs, relative to `root`, so a local run sees files not yet staged.

    Outside a git checkout (unit tests build throwaway trees) it walks the
    filesystem with git's pathspec semantics: a plain `*` also matches `/`,
    while `:(glob)` specs use `**`-style globbing.
    """
    try:
        out = subprocess.run(
            ["git", "-C", str(root), "ls-files", "-z", "--cached", "--others", "--exclude-standard", "--",
             *pathspecs],
            check=True,
            capture_output=True,
        ).stdout
    except (subprocess.CalledProcessError, FileNotFoundError):
        return _walk(root, pathspecs or ("*",))
    # Uncommitted deletions stay in the index; the checks see the worktree.
    paths = (Path(p) for p in dict.fromkeys(out.decode().split("\0")) if p)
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


CFG = re.compile(r"^\s*#\[cfg\((?P<predicate>.*)\)\]\s*$")
MOD_OPEN = re.compile(r"^(\s*)(?:pub(?:\([^)]*\))?\s+)?mod\s+\w+\s*\{\s*$")


def production_lines(path: Path) -> list[tuple[int, str]]:
    """Lines of a Rust file outside inline `#[cfg(...)] mod x { ... }` blocks
    whose `cfg` holds only in test builds (`test`, `all(test, ...)`), however
    many other attributes sit between the `cfg` and the `mod`. A module behind
    `any(test, feature = "...")` also ships, so its lines stay."""
    lines = list(numbered_lines(path))
    texts = [line for _, line in lines]
    kept: list[tuple[int, str]] = []
    index = 0
    while index < len(lines):
        number, line = lines[index]
        cfg = CFG.match(line)
        if cfg and cfg_requires_test(strip_comments_and_strings(cfg["predicate"])):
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


def reach(features: dict[str, list[str]], items) -> set[str]:
    """Every feature item `items` enables, following local features."""
    reached: set[str] = set()
    pending = list(items)
    while pending:
        feature = pending.pop()
        if feature in reached:
            continue
        reached.add(feature)
        pending.extend(features.get(feature, ()))
    return reached


def default_features(features: dict[str, list[str]]) -> set[str]:
    return reach(features, features.get("default", ()))


def block_above(lines: list[str], index: int) -> list[str]:
    """The stripped comment and attribute lines directly above `lines[index]`,
    top first; an attribute may span lines (`#[cfg(\\n    test,\\n)]`)."""
    found = []
    depth = 0
    back = index - 1
    while back >= 0:
        stripped = lines[back].strip()
        closes = stripped.count("]") - stripped.count("[")
        if depth == 0 and not stripped.startswith(("//", "#[")) and not (stripped.endswith("]") and closes > 0):
            break
        if not stripped.startswith("//"):
            depth += closes
        found.append(stripped)
        back -= 1
    return found[::-1]


def attributes_above(lines: list[str], index: int) -> str:
    """The comments and attributes directly above `lines[index]`, joined."""
    return " ".join(block_above(lines, index))


def github_slug(heading: str) -> str:
    """The anchor GitHub gives a Markdown heading. Code spans keep their text
    (`Engine<S>` stays `engines`); outside them links keep their text and HTML
    tags drop."""
    parts = re.split(r"`([^`]*)`", heading)
    text = "".join(
        part if index % 2 else re.sub(r"<[^>]+>", "", re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", part))
        for index, part in enumerate(parts)
    )
    text = text.strip().lower()
    text = re.sub(r"[^\w\- ]", "", text, flags=re.UNICODE)
    return text.replace(" ", "-")


def manifest_line(path: Path, pattern: str) -> int:
    needle = re.compile(pattern)
    return next((number for number, line in numbered_lines(path) if needle.search(line)), 1)


def _normal_dependency_tables(manifest: dict) -> list[dict]:
    tables = [manifest.get(name, {}) for name in ("dependencies", "build-dependencies")]
    for target in manifest.get("target", {}).values():
        tables += [target.get(name, {}) for name in ("dependencies", "build-dependencies")]
    tables.append(manifest.get("workspace", {}).get("dependencies", {}))
    return tables


# Workspace members that are test harnesses themselves and never ship in an
# app; their manifests may enable test-only features from normal dependencies.
TEST_HARNESS_DIRS = frozenset({"crates/cgka-conformance-simulator", "fuzz"})


def leaked_test_features(root: Path, guarded: dict[str, Callable[[str], bool]], rule: str,
                       harness_dirs: frozenset[str] = frozenset()) -> list[str]:
    """Every way a guarded crate's test-only feature can reach a production build.

    `guarded` maps a package name to a predicate naming its test-only features.
    A manifest fails when a non-dev dependency entry (target and
    `[workspace.dependencies]` tables included) enables one, unless the
    manifest is a test harness in `harness_dirs`; when a feature not named
    `test-*` reaches one, directly (`crate/feature`, `crate?/feature`, a
    dependency renamed with `package =`) or through other features, its own
    test features included; and when its `default` features reach one.
    """
    violations = []
    for rel in repo_files(root, "Cargo.toml", "**/Cargo.toml"):
        path = root / rel
        if rel.name != "Cargo.toml" or not path.is_file():
            continue
        manifest = tomllib.loads(path.read_text(encoding="utf-8"))
        own = guarded.get(manifest.get("package", {}).get("name"))
        packages = {key: spec.get("package", key) if isinstance(spec, dict) else key
                    for table in _normal_dependency_tables(manifest)[:-1] for key, spec in table.items()}

        def test_only(item: str) -> bool:
            crate, _, feature = item.partition("/")
            if not feature:
                return own is not None and own(item)
            crate = crate.removeprefix("dep:").rstrip("?")
            test = guarded.get(packages.get(crate, crate))
            return test is not None and test(feature)

        if rel.parent.as_posix() not in harness_dirs:
            for table in _normal_dependency_tables(manifest):
                for key, spec in table.items():
                    if not isinstance(spec, dict):
                        continue
                    name = spec.get("package", key)
                    test = guarded.get(name)
                    enabled = [f for f in spec.get("features", []) if test is not None and test(f)]
                    if enabled:
                        line = manifest_line(path, rf"^\s*{re.escape(key)}\s*[.=]")
                        violations.append(f"{rel.as_posix()}:{line}: non-dev dependency on {name} enables "
                                          f"{', '.join(enabled)}; enable it only from [dev-dependencies] [{rule}]")
        features = manifest.get("features", {})
        for name, items in sorted(features.items()):
            if name != "default" and not name.startswith("test-") and any(map(test_only, reach(features, items))):
                line = manifest_line(path, rf"^\s*{re.escape(name)}\s*=")
                violations.append(f"{rel.as_posix()}:{line}: feature `{name}` reaches a test-only feature; name it "
                                  f"`test-*` so production builds never select it [{rule}]")
        leaked = sorted(filter(test_only, reach(features, features.get("default", ()))))
        if leaked:
            line = manifest_line(path, r"^\s*default\s*=")
            violations.append(f"{rel.as_posix()}:{line}: default features reach test-only {', '.join(leaked)} [{rule}]")
    return violations
