#!/usr/bin/env python3
"""Delete this checkout's Cargo target dir once it outgrows a size limit.

The dev shell (flake.nix) runs this on entry, so a `target/` that grew past
the limit (default 50 GB, `MDK_TARGET_LIMIT_GB` overrides it) is removed
before the next build instead of filling the disk. It leaves the dir alone
while a cargo build holds one of its locks or a process runs a binary from it.
`--throttle` (the shell's mode) skips the measurement when the dir was found
under the limit in the last ten minutes, so every command does not pay for it.

Usage: python3 scripts/target_size_guard.py [--limit-gb N] [--dry-run] [--throttle]
"""

from __future__ import annotations

import argparse
from collections.abc import Callable
import contextlib
import fcntl
import math
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time

DEFAULT_LIMIT_GB = 50
GB = 1 << 30
THROTTLE_SECONDS = 600
STAMP = ".size-guard-checked"
# Variables that point git at another repository than the one at a call's
# working dir (git hooks set GIT_DIR, for one), or stop its search for one.
GIT_LOCATION_VARS = (
    "GIT_DIR", "GIT_WORK_TREE", "GIT_COMMON_DIR", "GIT_INDEX_FILE",
    "GIT_OBJECT_DIRECTORY", "GIT_ALTERNATE_OBJECT_DIRECTORIES", "GIT_PREFIX",
    "GIT_CEILING_DIRECTORIES",
)
GIT_ENV = {k: v for k, v in os.environ.items() if k not in GIT_LOCATION_VARS}
# Finding the repository a dir lies in: across mount points, with git's English message for none.
DISCOVERY_ENV = {**GIT_ENV, "GIT_DISCOVERY_ACROSS_FILESYSTEM": "1", "LC_ALL": "C"}


def target_dir(env: dict[str, str], cwd: Path) -> Path | None:
    """The target dir cargo uses from `cwd`, or None when it is not one this may delete.

    `CARGO_TARGET_DIR` is relative to `cwd`, as cargo reads it; otherwise the
    workspace's `target/` at the repository root. It is never a candidate when
    it is the working dir, the repository or a parent of either, when it is a
    repository root or holds a file git tracks, wherever it lies, or when cargo
    has not marked it with `.rustc_info.json`.
    """
    root = subprocess.run(
        ["git", "rev-parse", "--show-toplevel"], cwd=cwd, capture_output=True, text=True, env=GIT_ENV
    )
    if root.returncode != 0:
        return None
    top = Path(root.stdout.strip()).resolve()
    cwd = cwd.resolve()
    configured = env.get("CARGO_TARGET_DIR")
    target = (cwd / configured).resolve() if configured else top / "target"
    if any(target == p or target in p.parents for p in (cwd, top)):
        return None
    if not (target / ".rustc_info.json").is_file() or (target / ".git").exists():
        return None
    # This repository's index decides for a dir inside it; elsewhere, the index of the repository
    # holding the dir, and only a confirmed absence of one makes it a dedicated Cargo cache.
    if top in target.parents:
        repo = top
    else:
        found = subprocess.run(
            ["git", "rev-parse", "--show-toplevel"], cwd=target, capture_output=True, text=True, env=DISCOVERY_ENV
        )
        if found.returncode != 0:
            return target if "not a git repository" in found.stderr else None
        repo = Path(found.stdout.strip())
    tracked = subprocess.run(
        ["git", "ls-files", "-z", "--", str(target)], cwd=repo, capture_output=True, text=True, env=GIT_ENV
    )
    if tracked.returncode != 0 or tracked.stdout:
        return None
    return target


def limit_gb(text: str) -> float:
    """A size limit in GB: a finite number, at least 0; empty means the default."""
    value = float(text) if text.strip() else DEFAULT_LIMIT_GB
    if not math.isfinite(value) or value < 0:
        raise argparse.ArgumentTypeError(f"not a size in GB: {text!r}")
    return value


def size_bytes(path: Path) -> int:
    out = subprocess.run(["du", "-sk", str(path)], capture_output=True, text=True).stdout
    return int(out.split()[0]) * 1024 if out else 0


# Where running processes are listed: /proc on Linux, else (macOS) ps, whose
# `comm` column there is each process's full executable path.
PROC = "/proc"
PS = ("ps", "-axo", "comm=")


def executables() -> list[str] | None:
    """The executable path of every running process; None when they cannot be listed."""
    if os.path.isdir(PROC):
        paths = []
        for pid in os.listdir(PROC):
            if pid.isdigit():
                with contextlib.suppress(OSError):
                    paths.append(os.readlink(f"{PROC}/{pid}/exe"))
        return paths
    try:
        out = subprocess.run(PS, capture_output=True, text=True)
    except OSError:
        return None
    return [line.strip() for line in out.stdout.splitlines()] if out.returncode == 0 else None


def running_from(path: Path) -> bool | None:
    """Whether a process executes a binary under `path`, such as a test still running; None when unknown."""
    paths = executables()
    if paths is None:
        return None
    prefix = str(path.resolve()) + os.sep
    return any(p.startswith(prefix) for p in paths)


@contextlib.contextmanager
def build_locks(path: Path):
    """Hold every `.cargo-lock` cargo takes under `path`; yield False when a build holds one."""
    with contextlib.ExitStack() as stack:
        for lock in sorted(path.glob("*/.cargo-lock")) + sorted(path.glob("*/*/.cargo-lock")):
            handle = stack.enter_context(open(lock, "rb"))
            try:
                fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                yield False
                return
        yield True


def delete(target: Path, announce: Callable[[], None], dry_run: bool = False) -> str | None:
    """Delete `target` unless a build or test uses it, calling `announce` first; why it stays, or None."""
    running = running_from(target)
    if running is not False:
        return "a process runs from it" if running else "cannot tell whether a process runs from it"
    with build_locks(target) as free:
        if not free:
            return "a cargo build holds it"
        announce()
        if not dry_run:
            shutil.rmtree(target, ignore_errors=True)
    return None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument(
        "--limit-gb", type=limit_gb, default=os.environ.get("MDK_TARGET_LIMIT_GB", str(DEFAULT_LIMIT_GB))
    )
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--throttle", action="store_true")
    args = parser.parse_args(argv)

    target = target_dir(dict(os.environ), Path.cwd())
    if target is None:
        return 0
    stamp = target / STAMP
    with contextlib.suppress(OSError):
        if args.throttle and time.time() - stamp.stat().st_mtime < THROTTLE_SECONDS:
            return 0
    size = size_bytes(target)
    if size <= args.limit_gb * GB:
        with contextlib.suppress(OSError):
            stamp.touch()
        return 0
    what = f"mdk: {target} is {size / GB:.0f} GB, over the {args.limit_gb:g} GB limit"
    busy = delete(
        target,
        lambda: print(f"{what}; {'would remove' if args.dry_run else 'removing'} it", file=sys.stderr),
        args.dry_run,
    )
    if busy:
        print(f"{what}; {busy}, leaving it for now", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
