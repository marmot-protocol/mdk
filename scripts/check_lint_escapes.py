#!/usr/bin/env python3
"""Hold Rust lint escapes to the workspace lint policy.

Three checks:

- Every workspace member inherits `[workspace.lints]`, or sets the same clippy
  lints in its own `[lints.clippy]`. Clippy then rejects `#[allow(...)]` and any
  `#[expect(...)]` without a `reason`.
- Every member gets the workspace-wide bans in the root `clippy.toml`. Clippy
  reads only the nearest `clippy.toml`, so a member whose nearest file is not
  the root one must repeat every root `disallowed-methods` path, unless
  `SHARED_BAN_EXEMPT` names it.
- Escapes from `clippy.toml` bans (`clippy::disallowed_methods` and
  `clippy::disallowed_types`) in production code do not grow. Each member's
  count may not rise above `scripts/lint_escape_baseline.json`; a new escape
  means a new caller of an API the crate routes elsewhere, so call the
  sanctioned API instead. Escapes in test code are not counted: they still
  need a reason, but tests may reach past a ban to set up or inspect state.

This is a textual scan of tracked and untracked-but-not-ignored Rust files
(comments and string literals ignored). A file belongs to the workspace member
whose directory is its longest prefix; files outside every member are skipped.
Test code is what `check_test_timing_ratchet.py` treats as test code.
"""

from __future__ import annotations

import argparse
import functools
import json
import re
import sys
import tomllib
from pathlib import Path

from check_test_timing_ratchet import (
    _in_merged, _merge_ranges, brace_pairs, child_modules, rust_files, strip_comments_and_strings, test_ranges)

ROOT = Path(__file__).resolve().parents[1]
BASELINE = ROOT / "scripts" / "lint_escape_baseline.json"
UPDATE_HINT = "python3 scripts/check_lint_escapes.py --update"
REQUIRED_CLIPPY_LINTS = ("allow_attributes", "allow_attributes_without_reason")
ENFORCING_LEVELS = {"warn", "deny", "forbid"}
# One `expect(...)` or `allow(...)` lint list naming a ban, whether written as
# `#[...]`, `#![...]` or inside `cfg_attr(...)`. Counted once per list.
BAN_ESCAPE = re.compile(r"\b(?:expect|allow)\s*\([^()]*\bclippy\s*::\s*disallowed_(?:methods|types)\b")
DISALLOWED_LINT = re.compile(r"disallowed_(?:methods|types)\b")
# Members that implement what the root clippy.toml bans, and why.
SHARED_BAN_EXEMPT = {"crates/fs-private": "implements the owner-only file, directory and socket creation"}
TARGET_ROOT = re.compile(r"(?:^|/)(?:src/bin/[^/]+|src/main\.rs|src/lib\.rs|build\.rs)$|(?:^|/)src/bin/[^/]+/main\.rs$")


def _level(value: object) -> str | None:
    if isinstance(value, dict):
        value = value.get("level")
    return value if isinstance(value, str) else None


def _enforces(clippy: object) -> bool:
    return isinstance(clippy, dict) and all(
        _level(clippy.get(lint)) in ENFORCING_LEVELS for lint in REQUIRED_CLIPPY_LINTS)


def members(root: Path) -> list[str]:
    manifest = tomllib.loads((root / "Cargo.toml").read_text(encoding="utf-8"))
    return list(manifest["workspace"]["members"])


def check_policy(root: Path) -> list[str]:
    manifest = tomllib.loads((root / "Cargo.toml").read_text(encoding="utf-8"))
    errors = []
    if not _enforces(manifest["workspace"].get("lints", {}).get("clippy")):
        errors.append("Cargo.toml: [workspace.lints.clippy] must set "
                      + " and ".join(REQUIRED_CLIPPY_LINTS) + " to warn or deny")
    for member in manifest["workspace"]["members"]:
        path = f"{member}/Cargo.toml"
        lints = tomllib.loads((root / path).read_text(encoding="utf-8")).get("lints", {})
        if lints.get("workspace") is not True and not _enforces(lints.get("clippy")):
            errors.append(f"{path}: add `[lints]` with `workspace = true` to inherit the workspace lint policy")
    return errors


def _ban_paths(path: Path) -> set[str]:
    entries = tomllib.loads(path.read_text(encoding="utf-8")).get("disallowed-methods", [])
    return {entry["path"] if isinstance(entry, dict) else entry for entry in entries}


def _clippy_config(directory: Path) -> Path | None:
    """The clippy configuration file in `directory`, as Clippy looks for one."""
    return next((directory / name for name in (".clippy.toml", "clippy.toml") if (directory / name).is_file()), None)


def check_shared_bans(root: Path) -> list[str]:
    root_config = _clippy_config(root)
    shared = _ban_paths(root_config) if root_config else set()
    if not shared:
        return []
    errors, checked = [], set()
    for member in members(root):
        if member in SHARED_BAN_EXEMPT:
            continue
        directory = Path(member)
        while directory != Path(".") and _clippy_config(root / directory) is None:
            directory = directory.parent
        if directory == Path(".") or directory in checked:
            continue
        checked.add(directory)
        config = _clippy_config(root / directory)
        missing = sorted(shared - _ban_paths(config))
        if missing:
            errors.append(f"{config.relative_to(root).as_posix()}: repeat the root clippy.toml bans it shadows: "
                          + ", ".join(missing))
    return errors


def _test_only_modules(files: list[str], sources: dict[str, str]) -> set[str]:
    """Out-of-line modules only test code declares, followed down to their own children.

    A file that production code also declares stays production code, and so
    does a crate root (library, binary or build script) that a test includes
    by `#[path]`: each still builds on its own.
    """
    walk = functools.cache(lambda path, whole, production: child_modules(path, sources[path], whole, production))
    production: set[str] = set()
    while True:
        test_only: set[str] = set()
        pending = [(path, False) for path in files]
        while pending:
            path, whole = pending.pop()
            for child in walk(path, whole, False):
                if (child in sources and child not in test_only and child not in production
                        and not TARGET_ROOT.search(child)):
                    test_only.add(child)
                    pending.append((child, True))
        declared = {child for path in files if path not in test_only
                    for child in walk(path, False, True) if child in sources}
        if declared <= production:
            return test_only
        production |= declared


def scan(root: Path) -> dict[str, int]:
    prefixes = sorted(members(root), key=len, reverse=True)
    files = rust_files(root)
    sources = {path: (root / path).read_text(encoding="utf-8", errors="replace") for path in files}
    test_only = _test_only_modules(files, sources)
    counts: dict[str, int] = {}
    for path in files:
        owner = next((member for member in prefixes if path.startswith(member + "/")), None)
        if owner is None or "disallowed_" not in sources[path]:
            continue
        code = strip_comments_and_strings(sources[path])
        if not DISALLOWED_LINT.search(code):
            continue
        starts, ends = _merge_ranges(test_ranges(path, code, brace_pairs(code), path in test_only))
        # Find each `disallowed_*` hit first (fast literal scan) and verify its
        # enclosing `expect(...)`/`allow(...)` once per list.
        seen_lists: set[int] = set()
        for hit in DISALLOWED_LINT.finditer(code):
            open_paren = code.rfind("(", 0, hit.start())
            if open_paren == -1 or open_paren in seen_lists:
                continue
            kw_end = open_paren
            while kw_end > 0 and code[kw_end - 1].isspace():
                kw_end -= 1
            window_start = max(0, kw_end - 8)
            match = BAN_ESCAPE.search(code, window_start, hit.end())
            if match is None or match.start() in seen_lists:
                continue
            seen_lists.add(open_paren)
            seen_lists.add(match.start())
            if not _in_merged(match.start(), starts, ends):
                counts[owner] = counts.get(owner, 0) + 1
    return counts


def load_baseline(path: Path) -> dict[str, int]:
    document = json.loads(path.read_text(encoding="utf-8"))
    if document.get("version") != 1 or not isinstance(document.get("crates"), dict):
        raise ValueError(f"{path}: unexpected baseline format")
    return document["crates"]


def write_baseline(path: Path, counts: dict[str, int]) -> None:
    document = {
        "version": 1,
        "comment": "Escapes from clippy.toml bans (clippy::disallowed_methods/types), per workspace member. "
                   "Only decreases are expected; see scripts/check_lint_escapes.py.",
        "crates": {crate: counts[crate] for crate in sorted(counts)},
    }
    path.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")


def compare(baseline: dict[str, int], current: dict[str, int]):
    """Return (increases, decreases) as lists of (crate, before, after)."""
    increases, decreases = [], []
    for crate in sorted(baseline.keys() | current.keys()):
        before, after = baseline.get(crate, 0), current.get(crate, 0)
        if after > before:
            increases.append((crate, before, after))
        elif after < before:
            decreases.append((crate, before, after))
    return increases, decreases


def describe(change: tuple[str, int, int]) -> str:
    crate, before, after = change
    return f"  {crate}: {before} -> {after}"


def main(argv: list[str] | None = None, root: Path = ROOT, baseline_path: Path | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n", 1)[0])
    parser.add_argument("--update", action="store_true",
                        help="rewrite the baseline with current counts; only decreases unless --allow-increase")
    parser.add_argument("--allow-increase", action="store_true",
                        help="with --update, also record increases (an explicitly reviewed exception)")
    args = parser.parse_args(argv)
    if args.allow_increase and not args.update:
        parser.error("--allow-increase only applies with --update")

    for header, errors in (("workspace lint policy not inherited", check_policy(root)),
                           ("workspace clippy.toml bans not repeated", check_shared_bans(root))):
        if errors:
            print(f"lint escapes: {header}:", file=sys.stderr)
            print("\n".join(f"  {error}" for error in errors), file=sys.stderr)
            return 1

    baseline_path = baseline_path or BASELINE
    baseline = load_baseline(baseline_path)
    current = scan(root)
    increases, decreases = compare(baseline, current)

    if args.update:
        if increases and not args.allow_increase:
            print("lint escapes: refusing to record more clippy.toml ban escapes:", file=sys.stderr)
            print("\n".join(map(describe, increases)), file=sys.stderr)
            print("Remove them, or pass --allow-increase for a reviewed exception.", file=sys.stderr)
            return 1
        write_baseline(baseline_path, current)
        print(f"lint escapes: baseline updated ({len(decreases)} decreases, {len(increases)} increases)")
        return 0

    if increases:
        print("lint escapes: clippy.toml ban escapes rose above the baseline:", file=sys.stderr)
        print("\n".join(map(describe, increases)), file=sys.stderr)
        print("Call the API the crate's clippy.toml names instead. For a reviewed exception, run\n"
              f"`{UPDATE_HINT} --allow-increase` and commit the baseline.", file=sys.stderr)
        return 1
    if decreases:
        print(f"lint escapes: {len(decreases)} counts dropped below the baseline; "
              f"run `{UPDATE_HINT}` and commit it to lock them in.")
    else:
        print("lint escapes: no new clippy.toml ban escapes")
    return 0


if __name__ == "__main__":
    sys.exit(main())
