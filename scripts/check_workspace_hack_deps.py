#!/usr/bin/env python3
"""Fail unless every workspace member takes the workspace-hack as a dev-dependency only.

A dev-dependency unifies third-party features for builds that include tests,
which is where the target/ duplicates come from, and leaves library and release
builds with their own feature sets. A normal dependency would put test-only
features (tokio `test-util`, ...) into shipped artifacts. See .config/hakari.toml.
"""

from __future__ import annotations

import json
import subprocess
import sys

HACK = "workspace-hack"


def errors(metadata: dict) -> list[str]:
    problems = []
    for package in metadata["packages"]:
        if package["name"] == HACK:
            continue
        kinds = sorted(
            (dep["kind"] or "normal", dep.get("target") or "")
            for dep in package["dependencies"]
            if dep["name"] == HACK
        )
        if kinds != [("dev", "")]:
            problems.append(
                f"{package['name']}: needs exactly `{HACK}.workspace = true` under [dev-dependencies], found {kinds}"
            )
    return problems


def main() -> int:
    metadata = json.loads(
        subprocess.check_output(["cargo", "metadata", "--no-deps", "--format-version", "1", "--locked"])
    )
    problems = errors(metadata)
    for problem in problems:
        print(f"error: {problem}", file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main())
