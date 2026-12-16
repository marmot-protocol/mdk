#!/usr/bin/env python3
"""Count Rust lines by crate from a Git commit, optionally against a baseline."""

from __future__ import annotations

import argparse
from collections import defaultdict
from pathlib import Path, PurePosixPath
import subprocess
import tarfile
import tomllib


def git_text(root: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(root), *args], check=True, stdout=subprocess.PIPE, text=True
    ).stdout.strip()


def count_crates(root: Path, commit: str) -> dict[str, tuple[int, int]]:
    """Return (lines in test files, lines in other Rust files) by crate path."""
    directories = git_text(
        root, "ls-tree", "--name-only", commit, "--", "crates", "integrations"
    ).splitlines()
    if not directories:
        return {}

    packages = set()
    by_directory = defaultdict(lambda: [0, 0])
    command = ["git", "-C", str(root), "archive", "--format=tar", commit, "--", *directories]
    with subprocess.Popen(command, stdout=subprocess.PIPE) as process:
        with tarfile.open(fileobj=process.stdout, mode="r|") as archive:
            for entry in archive:
                if not entry.isfile():
                    continue
                path = PurePosixPath(entry.name)
                if path.name == "Cargo.toml":
                    with archive.extractfile(entry) as source:
                        if "package" in tomllib.load(source):
                            packages.add(path.parent)
                elif path.suffix == ".rs":
                    is_test = (
                        any(part in ("test", "tests") for part in path.parts[:-1])
                        or path.name in ("test.rs", "tests.rs")
                        or path.name.endswith(("_test.rs", "_tests.rs"))
                    )
                    with archive.extractfile(entry) as source:
                        by_directory[path.parent][0 if is_test else 1] += source.read().count(b"\n")
        # Tar ends before Git's final padding. Drain stdout before waiting for Git.
        while process.stdout.read(65536):
            pass
        if process.wait():
            raise subprocess.CalledProcessError(process.returncode, command)

    totals = {package: [0, 0] for package in packages}
    for directory, counts in by_directory.items():
        for candidate in (directory, *directory.parents):
            if candidate in totals:
                totals[candidate][0] += counts[0]
                totals[candidate][1] += counts[1]
                break
    return {str(path): (lines[0], lines[1]) for path, lines in totals.items()}


def render_report(root: Path, target_ref: str, baseline_ref: str | None = None) -> str:
    target = git_text(root, "rev-parse", "--verify", "--end-of-options", f"{target_ref}^{{commit}}")
    current = count_crates(root, target)
    comparison = baseline_ref is not None
    if comparison:
        baseline = git_text(root, "rev-parse", "--verify", "--end-of-options", f"{baseline_ref}^{{commit}}")
        previous = count_crates(root, baseline)
        provenance = f"Source: `{target}`. Changes are relative to `{baseline}`."
        heading = "| Crate path | Test-file lines | Change | Other Rust lines | Change |"
        separator = "| --- | ---: | ---: | ---: | ---: |"
    else:
        previous = {}
        provenance = f"Source: `{target}`."
        heading = "| Crate path | Test-file lines | Other Rust lines |"
        separator = "| --- | ---: | ---: |"

    lines = [
        "## Rust line counts", "", provenance,
        "Counts use filenames and directories; inline tests in other files count as other Rust.",
        "", heading, separator,
    ]
    for path in sorted(current.keys() | previous.keys()):
        tests, other = current.get(path, (0, 0))
        if comparison:
            prior_tests, prior_other = previous.get(path, (0, 0))
            lines.append(f"| `{path}` | {tests} | {tests - prior_tests:+d} | {other} | {other - prior_other:+d} |")
        else:
            lines.append(f"| `{path}` | {tests} | {other} |")
    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("commit", help="Git commit or ref to count")
    parser.add_argument("baseline", nargs="?", help="Git commit or ref to compare against")
    args = parser.parse_args()
    try:
        print(render_report(Path(__file__).resolve().parents[1], args.commit, args.baseline))
    except (OSError, subprocess.CalledProcessError, tarfile.TarError, ValueError) as error:
        parser.exit(1, f"error: {error}\n")


if __name__ == "__main__":
    main()
