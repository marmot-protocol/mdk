#!/usr/bin/env python3
"""Remove ovnfs checkouts of this repository whose pull request has merged.

An agent stops at a green PR, so nobody is around to delete its checkout (and
its target/) when the PR merges later. This removes every checkout of this
repository whose branch head is exactly the head of a merged PR and that holds
no other work: no uncommitted changes, no untracked or ignored file the source
folder does not hold identically (regenerable build outputs excepted), no
stash, and no local branch commits that are neither on a remote nor part of
the merged head. A failed git or GitHub query keeps the checkout, and the
removal is refused if the checkout changed after it was inspected. The
checkout this runs in is never removed.

Usage: python3 scripts/prune_merged_checkouts.py [--dry-run]
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import filecmp
import fnmatch
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

# Read-only git calls must not refresh the index: that write would change the
# checkout's touched time, which guards the removal.
GIT_ENV = {**os.environ, "GIT_OPTIONAL_LOCKS": "0"}


@dataclass(frozen=True)
class Checkout:
    name: str
    id: str
    path: Path
    source: Path
    touched: str


@dataclass(frozen=True)
class State:
    """What the checkout holds, or None for a field git could not report."""

    branch: str | None
    head: str | None
    held: str | None
    stashed: bool | None
    unpublished: str | None


def run(*args: str, cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(list(args), cwd=cwd, capture_output=True, text=True, env=GIT_ENV)


def verdict(state: State, merged_heads: set[str] | None) -> str | None:
    """Why the checkout must stay, or None when its merged PR makes it safe to remove."""
    if None in (state.head, state.held, state.stashed, state.unpublished):
        return "git could not report its state"
    if state.branch is None:
        return "detached HEAD"
    if state.held:
        first = state.held.splitlines()[0]
        return f"files only this checkout holds ({first}, ...)"
    if state.stashed:
        return "stashed changes"
    if state.unpublished.strip():
        return "local commits outside the merged head"
    if merged_heads is None:
        return "cannot query GitHub"
    if state.head not in merged_heads:
        return "no merged PR at this head"
    return None


def same_in_source(rel: str, checkout: Path, source: Path) -> bool:
    """Whether `rel` (a file or a directory) exists identically in the source folder."""
    here, there = checkout / rel, source / rel
    if here.is_symlink() or there.is_symlink():
        return here.is_symlink() and there.is_symlink() and os.readlink(here) == os.readlink(there)
    if here.is_dir():
        return there.is_dir() and all(
            same_in_source(str((Path(rel) / child.name)), checkout, source) for child in here.iterdir()
        )
    return there.is_file() and filecmp.cmp(here, there, shallow=False)


# Ignored outputs a build or gate regenerates: Cargo's target dir, Python
# caches, and the generated bindings header, references and packages.
DISPOSABLE = (
    "target/*",
    "__pycache__/*",
    "*/__pycache__/*",
    "crates/*/API-REFERENCE.md",
    "crates/marmot-c/include/*",
    "crates/marmot-c/output/*",
    "crates/marmot-uniffi/output/*",
    "crates/marmot-uniffi/build/*",
)


def disposable(rel: str) -> bool:
    return any(fnmatch.fnmatchcase(rel, pattern) for pattern in DISPOSABLE)


def held_files(status: str, checkout: Path, source: Path) -> str:
    """The paths of `git status --porcelain -z --ignored` that only this checkout holds."""
    held = []
    fields = iter(status.split("\0"))
    for entry in fields:
        if not entry:
            continue
        code, rel = entry[:2], entry[3:]
        if code[0] in "RC":
            next(fields, None)  # the rename or copy source follows
        if code in ("??", "!!"):
            if disposable(rel) or same_in_source(rel, checkout, source):
                continue
        held.append(rel)
    return "\n".join(held)


def inspect(path: Path, source: Path) -> State:
    def git(*args: str) -> str | None:
        out = run("git", *args, cwd=path)
        return out.stdout if out.returncode == 0 else None

    branch_out = run("git", "symbolic-ref", "--quiet", "--short", "HEAD", cwd=path)
    head = git("rev-parse", "HEAD")
    stash = run("git", "rev-parse", "--quiet", "--verify", "refs/stash", cwd=path)
    # Untracked and ignored files are listed explicitly, whatever the config says.
    status = git("status", "--porcelain", "-z", "--untracked-files=all", "--ignored=traditional")
    return State(
        # Empty on a detached HEAD (exit 1) or a failure: both keep the checkout.
        branch=branch_out.stdout.strip() or None,
        head=head.strip() if head else None,
        held=None if status is None else held_files(status, path, source),
        # `rev-parse --verify` exits 1 when there is no stash, 128 on failure.
        stashed={0: True, 1: False}.get(stash.returncode),
        unpublished=git("rev-list", "--branches", "--not", "--remotes", "HEAD"),
    )


def merged_heads(branch: str, cwd: Path) -> set[str] | None:
    """Head commits of the merged PRs from `branch`, or None when GitHub cannot be asked."""
    out = run("gh", "pr", "list", "--head", branch, "--state", "merged", "--json", "headRefOid", cwd=cwd)
    if out.returncode != 0:
        return None
    return {pr["headRefOid"] for pr in json.loads(out.stdout or "[]")}


def checkouts() -> list[Checkout]:
    out = run("ovnfs", "ls", "--json")
    if out.returncode != 0:
        return []
    return [
        Checkout(c["name"], c["id"], Path(c["path"]), Path(c["source"]).resolve(), c["touched"])
        for c in json.loads(out.stdout).get("checkouts", [])
    ]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args(argv)
    for tool in ("ovnfs", "gh"):
        if shutil.which(tool) is None:
            print(f"prune-checkouts: {tool} is not installed; nothing to prune")
            return 0

    here = Path(run("git", "rev-parse", "--show-toplevel").stdout.strip() or ".").resolve()
    all_checkouts = checkouts()
    current = next((c for c in all_checkouts if c.path.resolve() == here), None)
    source = current.source if current else here
    for checkout in all_checkouts:
        if checkout.source != source or checkout == current or not checkout.path.is_dir():
            continue
        state = inspect(checkout.path, checkout.source)
        # Ask GitHub only about a checkout that holds nothing else.
        reason = verdict(state, {state.head}) or verdict(state, merged_heads(state.branch, checkout.path))
        if reason:
            print(f"prune-checkouts: keep {checkout.name}: {reason}")
            continue
        print(f"prune-checkouts: {'would remove' if args.dry_run else 'remove'} {checkout.name} ({state.branch} merged)")
        if args.dry_run:
            continue
        # Squash merges leave the branch commits unreachable from master, hence --force;
        # --if-touched refuses if anything changed in the checkout since it was listed.
        removed = run(
            "ovnfs", "rm", checkout.name, "--force",
            f"--if-id={checkout.id}", f"--if-touched={checkout.touched}",
        )
        if removed.returncode != 0:
            print(f"prune-checkouts: kept {checkout.name}: {removed.stderr.strip() or 'ovnfs refused'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
