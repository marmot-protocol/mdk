#!/usr/bin/env python3
"""Remove checkouts of this repository whose pull request has merged.

An agent stops at a green PR, so nobody is around to delete its checkout (and
its target/) when the PR merges later. This covers ovnfs checkouts and linked
git worktrees (from `git worktree add` or worktrunk's `wt switch --create`).
It removes every one whose branch head is exactly the head of a merged PR and
that holds no other work: no uncommitted changes, no untracked or ignored file
the source folder does not hold identically (regenerable build outputs
excepted), no stash, and, for an ovnfs checkout, which has its own branches, no
local branch commits that are neither on a remote nor part of the merged head.
A failed git or GitHub query keeps the checkout, and the removal is refused if
the checkout changed after it was inspected: ovnfs checks its touched time, and
a worktree is first moved aside, where nothing reaches it by its path, then
inspected again and kept if a process works in it. A worktree also loses its
branch, as long as that still points at the merged head. The checkout this
runs in, the source folder and locked worktrees are never removed.

Usage: python3 scripts/prune_merged_checkouts.py [--dry-run]
"""

from __future__ import annotations

import argparse
import contextlib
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
    """An ovnfs checkout (with its `id` and `touched` time) or a linked git worktree (without)."""

    name: str
    path: Path
    source: Path
    id: str | None = None
    touched: str | None = None
    locked: bool = False

    @property
    def is_worktree(self) -> bool:
        return self.id is None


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


def inspect(path: Path, source: Path, worktree: bool = False) -> State:
    """The state of the checkout at `path`.

    A linked worktree shares its branches and stash with the source folder, so
    only stash entries made on its own branch count, and the other branches,
    which outlive it, do not.
    """

    def git(*args: str) -> str | None:
        out = run("git", *args, cwd=path)
        return out.stdout if out.returncode == 0 else None

    branch_out = run("git", "symbolic-ref", "--quiet", "--short", "HEAD", cwd=path)
    # Empty on a detached HEAD (exit 1) or a failure: both keep the checkout.
    branch = branch_out.stdout.strip() or None
    head = git("rev-parse", "HEAD")
    stashes = git("stash", "list", "--format=%gs")
    if stashes is None:
        stashed = None
    elif worktree:
        stashed = any(s.startswith((f"WIP on {branch}:", f"On {branch}:")) for s in stashes.splitlines())
    else:
        stashed = bool(stashes.strip())
    # Untracked and ignored files are listed explicitly, whatever the config says.
    status = git("status", "--porcelain", "-z", "--untracked-files=all", "--ignored=traditional")
    return State(
        branch=branch,
        head=head.strip() if head else None,
        held=None if status is None else held_files(status, path, source),
        stashed=stashed,
        unpublished="" if worktree else git("rev-list", "--branches", "--not", "--remotes", "HEAD"),
    )


def merged_heads(branch: str, cwd: Path) -> set[str] | None:
    """Head commits of the merged PRs from `branch`, or None when GitHub cannot be asked."""
    out = run("gh", "pr", "list", "--head", branch, "--state", "merged", "--json", "headRefOid", cwd=cwd)
    if out.returncode != 0:
        return None
    return {pr["headRefOid"] for pr in json.loads(out.stdout or "[]")}


def checkouts() -> list[Checkout]:
    """Every ovnfs checkout, of any source folder."""
    if shutil.which("ovnfs") is None:
        return []
    out = run("ovnfs", "ls", "--json")
    if out.returncode != 0:
        return []
    return [
        Checkout(c["name"], Path(c["path"]), Path(c["source"]).resolve(), c["id"], c["touched"])
        for c in json.loads(out.stdout).get("checkouts", [])
    ]


def worktrees(cwd: Path) -> tuple[Path | None, list[Checkout]]:
    """The main worktree of the repository at `cwd` (its git dir when bare) and its linked worktrees."""
    out = run("git", "worktree", "list", "--porcelain", "-z", cwd=cwd)
    # Records are NUL-separated "key value" fields ending in an empty field; the first is the main worktree.
    records = [
        dict(field.partition(" ")[::2] for field in record.split("\0") if field)
        for record in out.stdout.split("\0\0") if record.strip("\0")
    ] if out.returncode == 0 else []
    if not records:
        return None, []
    main = Path(records[0]["worktree"]).resolve()
    return main, [
        Checkout(fields["worktree"], Path(fields["worktree"]), main, locked="locked" in fields)
        for fields in records[1:]
    ]


def in_use(path: Path) -> bool | None:
    """Whether a process works in `path` or holds a file open under it; None when that cannot be told."""
    prefix = str(path.resolve())

    def under(link: str) -> bool:
        return link == prefix or link.startswith(prefix + os.sep)

    if os.path.isdir("/proc/self/fd"):
        for pid in os.listdir("/proc"):
            if not pid.isdigit():
                continue
            links = [f"/proc/{pid}/cwd"]
            with contextlib.suppress(OSError):
                links += [f"/proc/{pid}/fd/{fd}" for fd in os.listdir(f"/proc/{pid}/fd")]
            for link in links:
                with contextlib.suppress(OSError):
                    if under(os.readlink(link)):
                        return True
        return False
    # Without /proc (macOS), the working dirs lsof lists; it always lists its own.
    if shutil.which("lsof") is None:
        return None
    out = run("lsof", "-w", "-d", "cwd", "-Fn").stdout
    if not out:
        return None
    return any(under(line[1:]) for line in out.splitlines() if line.startswith("n"))


def remove_worktree(checkout: Checkout, state: State) -> str | None:
    """Remove a worktree and its branch; None when that worked, otherwise what was kept and why.

    git and wt check only tracked and untracked files before removing, so the
    worktree is moved aside, where nothing reaches it by its path, and checked
    there again: unchanged since `state`, and no process in it.
    """
    path, source = checkout.path, checkout.source
    if in_use(path) is not False:
        return "kept: a process may be using it"
    aside = path.with_name(f".{path.name}.pruning")
    moved = run("git", "worktree", "move", str(path), str(aside), cwd=source)
    if moved.returncode != 0:
        return f"kept: {moved.stderr.strip() or 'could not move it aside'}"

    def restore(why: str) -> str:
        back = run("git", "worktree", "move", str(aside), str(path), cwd=source)
        return f"kept{'' if back.returncode == 0 else f' at {aside}'}: {why}"

    if in_use(aside) is not False or inspect(aside, source, worktree=True) != state:
        return restore("it changed or came into use while being removed")
    if shutil.which("wt") is not None:
        # wt runs the user's remove hooks; the branch is deleted below, against the inspected head.
        out = run("wt", "remove", str(aside), "--foreground", "--no-delete-branch", cwd=source)
    else:
        out = run("git", "worktree", "remove", str(aside), cwd=source)
    if out.returncode != 0:
        return restore(out.stderr.strip() or "removal refused")
    # A squash merge leaves the branch unmerged by ancestry; delete it only while it still points at the merged head.
    branch = run("git", "update-ref", "-d", f"refs/heads/{state.branch}", state.head, cwd=source)
    if branch.returncode != 0:
        return f"removed, but kept branch {state.branch}: {branch.stderr.strip()}"
    return None


def remove(checkout: Checkout, state: State) -> str | None:
    """Remove the checkout; None when that worked, otherwise what was kept and why."""
    if checkout.is_worktree:
        return remove_worktree(checkout, state)
    # Squash merges leave the branch commits unreachable from master, hence --force;
    # --if-touched refuses if anything changed in the checkout since it was listed.
    out = run(
        "ovnfs", "rm", checkout.name, "--force",
        f"--if-id={checkout.id}", f"--if-touched={checkout.touched}",
    )
    return None if out.returncode == 0 else f"kept: {out.stderr.strip() or 'removal refused'}"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args(argv)
    if shutil.which("gh") is None:
        print("prune-checkouts: gh is not installed; nothing to prune")
        return 0

    here = Path(run("git", "rev-parse", "--show-toplevel").stdout.strip() or ".").resolve()
    all_checkouts = checkouts()
    current = next((c for c in all_checkouts if c.path.resolve() == here), None)
    start = current.source if current else here
    main_tree, linked = worktrees(start)
    source = main_tree or start
    candidates = [c for c in all_checkouts if c.source == source] + linked
    for checkout in candidates:
        if checkout.path.resolve() in (here, source) or not checkout.path.is_dir():
            continue
        if checkout.locked:
            print(f"prune-checkouts: keep {checkout.name}: locked")
            continue
        state = inspect(checkout.path, checkout.source, worktree=checkout.is_worktree)
        # Ask GitHub only about a checkout that holds nothing else.
        reason = verdict(state, {state.head}) or verdict(state, merged_heads(state.branch, checkout.path))
        if reason:
            print(f"prune-checkouts: keep {checkout.name}: {reason}")
            continue
        print(f"prune-checkouts: {'would remove' if args.dry_run else 'remove'} {checkout.name} ({state.branch} merged)")
        if args.dry_run:
            continue
        outcome = remove(checkout, state)
        if outcome:
            print(f"prune-checkouts: {checkout.name}: {outcome}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
