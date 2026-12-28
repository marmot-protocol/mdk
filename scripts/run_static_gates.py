#!/usr/bin/env python3
"""Run independent `just` static-gate recipes concurrently.

`just fast-ci` and `just ci` used to invoke ~25 static/contract gates serially,
even though `.github/workflows/ci.yml` already runs the same checks
concurrently. Running them across a bounded worker pool preserves deterministic
argument-order output (including notices from passing gates) and emits every
failing gate after passing gates in argument order so failed-gate diagnostics
stay at the tail of the log.
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import os
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _run_recipe(recipe: str, cwd: Path) -> tuple[str, int, float, str]:
    t0 = time.monotonic()
    proc = subprocess.run(
        ["just", recipe],
        cwd=cwd,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        check=False,
    )
    return recipe, proc.returncode, time.monotonic() - t0, proc.stdout


def _print_result(recipe: str, rc: int, elapsed: float, output: str) -> None:
    if rc != 0:
        print(f"=== FAILED: just {recipe} (exit {rc}, {elapsed:.1f}s) ===", flush=True)
    else:
        print(f"=== ok: just {recipe} ({elapsed:.1f}s) ===", flush=True)
    if output:
        sys.stdout.write(output)
        if not output.endswith("\n"):
            sys.stdout.write("\n")
        sys.stdout.flush()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run independent just static gates in parallel.")
    parser.add_argument(
        "--jobs",
        type=int,
        default=int(os.environ.get("MDK_STATIC_GATE_JOBS", "0")) or min(8, max(1, os.cpu_count() or 4)),
        help="Maximum concurrent `just` recipes (default: min(8, CPUs), or MDK_STATIC_GATE_JOBS).",
    )
    parser.add_argument("--cwd", type=Path, default=ROOT, help="Working directory (default: repo root).")
    parser.add_argument("recipes", nargs="+", help="Independent `just` recipe names to run.")
    args = parser.parse_args(argv)

    workers = max(1, min(args.jobs, len(args.recipes)))
    failed: list[tuple[str, int, float, str]] = []
    with ThreadPoolExecutor(max_workers=workers) as pool:
        for recipe, rc, elapsed, output in pool.map(lambda r: _run_recipe(r, args.cwd), args.recipes):
            if rc != 0:
                failed.append((recipe, rc, elapsed, output))
                continue
            _print_result(recipe, rc, elapsed, output)

    for recipe, rc, elapsed, output in failed:
        _print_result(recipe, rc, elapsed, output)

    if failed:
        names = ", ".join(r for r, _, _, _ in failed)
        print(f"static-gates: {len(failed)}/{len(args.recipes)} failed ({names})", flush=True)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
