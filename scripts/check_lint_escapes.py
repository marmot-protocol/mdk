#!/usr/bin/env python3
"""Hold Rust lint escapes to the workspace lint policy.

Two checks:

- Every workspace member inherits `[workspace.lints]`, or sets the same clippy
  lints in its own `[lints.clippy]`. Clippy then rejects `#[allow(...)]` and any
  `#[expect(...)]` without a `reason`.
- Escapes from a crate's `clippy.toml` bans (`clippy::disallowed_methods` and
  `clippy::disallowed_types`) do not grow. Each member's count may not rise
  above `scripts/lint_escape_baseline.json`; a new escape means a new caller of
  an API the crate routes elsewhere, so call the sanctioned API instead.

This is a textual scan of tracked and untracked-but-not-ignored Rust files
(comments and string literals ignored). A file belongs to the workspace member
whose directory is its longest prefix; files outside every member are skipped.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import tomllib
from pathlib import Path

from check_test_timing_ratchet import rust_files, strip_comments_and_strings

ROOT = Path(__file__).resolve().parents[1]
BASELINE = ROOT / "scripts" / "lint_escape_baseline.json"
UPDATE_HINT = "python3 scripts/check_lint_escapes.py --update"
REQUIRED_CLIPPY_LINTS = ("allow_attributes", "allow_attributes_without_reason")
ENFORCING_LEVELS = {"warn", "deny", "forbid"}
# One `expect(...)` or `allow(...)` lint list naming a ban, whether written as
# `#[...]`, `#![...]` or inside `cfg_attr(...)`. Counted once per list.
BAN_ESCAPE = re.compile(r"\b(?:expect|allow)\s*\([^()]*\bclippy\s*::\s*disallowed_(?:methods|types)\b")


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


def scan(root: Path) -> dict[str, int]:
    prefixes = sorted(members(root), key=len, reverse=True)
    counts: dict[str, int] = {}
    for path in rust_files(root):
        owner = next((member for member in prefixes if path.startswith(member + "/")), None)
        if owner is None:
            continue
        source = (root / path).read_text(encoding="utf-8", errors="replace")
        if "disallowed_" not in source:
            continue
        found = len(BAN_ESCAPE.findall(strip_comments_and_strings(source)))
        if found:
            counts[owner] = counts.get(owner, 0) + found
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

    policy = check_policy(root)
    if policy:
        print("lint escapes: workspace lint policy not inherited:", file=sys.stderr)
        print("\n".join(f"  {error}" for error in policy), file=sys.stderr)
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
