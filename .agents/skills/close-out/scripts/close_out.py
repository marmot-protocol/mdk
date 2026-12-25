#!/usr/bin/env python3
"""Show which branches can go, with their worktrees, and remove the ones that can.

usage: close_out.py [--remove] <branch>...

Run it in the repository, outside any worktree it may remove. A branch can go when
nothing would be lost with it: its last commit is on the default branch or in a
merged pull request, and its worktree has no uncommitted or untracked files.
Everything else is kept, with the reason. There is no way to force it.

Without --remove nothing changes. With it, each branch that can go loses its
worktree, its local branch, and its remote branch if that holds nothing more. A
branch that is checked out in the main checkout is replaced there by the default
branch, brought up to date. A branch that is left on the remote only counts too.
Exits 1 if any branch was kept or not found.
"""

import json
import subprocess
import sys
from pathlib import Path


def run(*args: str, cwd: Path | None = None) -> str:
    """The command's output. Raises with the command's own message if it fails."""
    done = subprocess.run(args, cwd=cwd, capture_output=True, text=True)
    if done.returncode != 0:
        raise RuntimeError(f"{' '.join(args)}: {done.stderr.strip()}")
    return done.stdout.rstrip("\n")


def succeeds(*args: str) -> bool:
    return subprocess.run(args, capture_output=True).returncode == 0


def contains(commit: str, ancestor: str) -> bool:
    return succeeds("git", "merge-base", "--is-ancestor", ancestor, commit)


def worktrees() -> list[tuple[Path, str]]:
    """Each worktree and its branch ("" when detached), the main checkout first."""
    found = []
    for block in run("git", "worktree", "list", "--porcelain").split("\n\n"):
        fields = dict(line.partition(" ")[::2] for line in block.splitlines())
        found.append((Path(fields["worktree"]), fields.get("branch", "").removeprefix("refs/heads/")))
    return found


def position(branch: str) -> tuple[str, str, Path | None]:
    """The branch's ref, its last commit, and the worktree that has it checked out.

    The ref is the remote one if there is no local branch, and "" if there is neither."""
    for ref in (f"refs/heads/{branch}", f"refs/remotes/origin/{branch}"):
        if succeeds("git", "show-ref", "--verify", ref):
            tree = next((path for path, checked_out in worktrees() if checked_out == branch), None)
            return ref, run("git", "rev-parse", "--verify", ref), tree
    return "", "", None


def pull_requests(status: str, side: str, branch: str) -> list[dict]:
    """The pull requests that have the branch as their head or as their base."""
    return json.loads(run("gh", "pr", "list", "--state", status, f"--{side}", branch,
                          "--json", "number,headRefOid,baseRefName"))


def where_landed(branch: str, tip: str, default: str) -> str | None:
    """Where the branch's last commit landed, or None if it did not."""
    if contains(f"refs/remotes/origin/{default}", tip):
        return f"on {default}"
    for pr in pull_requests("merged", "head", branch):
        # A squash merge leaves no trace of the branch's commits, so compare with the
        # pull request's own head, which may have been pushed from another machine.
        if not succeeds("git", "cat-file", "-e", pr["headRefOid"]):
            run("git", "fetch", "--quiet", "origin", f"refs/pull/{pr['number']}/head")
        if contains(pr["headRefOid"], tip):
            return f"in #{pr['number']}, merged into {pr['baseRefName']}"
    return None


def remote_branch(branch: str, tip: str) -> tuple[str, str]:
    """The remote branch's last commit ("" if there is none), and why it has to stay, if it does."""
    pushed = run("git", "ls-remote", "origin", f"refs/heads/{branch}").partition("\t")[0]
    if pushed and not contains(tip, pushed):
        return pushed, "it has commits that yours does not"
    if pushed and (stacked := pull_requests("open", "base", branch)):
        # GitHub closes a pull request whose base branch goes away.
        return pushed, f"#{stacked[0]['number']} is open and based on it"
    return pushed, ""


def main() -> int:
    remove = "--remove" in sys.argv
    branches = [arg for arg in sys.argv[1:] if arg != "--remove"]
    if not branches or any(branch.startswith("-") for branch in branches):
        print(__doc__, file=sys.stderr)
        return 2

    run("git", "fetch", "--quiet", "--prune", "origin")
    default = run("git", "symbolic-ref", "refs/remotes/origin/HEAD").removeprefix("refs/remotes/origin/")
    main_checkout = worktrees()[0][0]
    kept = False
    for branch in branches:
        ref, tip, tree = position(branch)
        if not ref:
            kept = True
            print(f"NOT FOUND {branch}: there is no such branch here or on origin")
            continue
        landed = where_landed(branch, tip, default)
        pushed, remote_stays = remote_branch(branch, tip) if landed else ("", "")
        only_remote = ref.startswith("refs/remotes/")
        reasons, ignored = [], []
        # Asking GitHub took a moment, and other agents work in this repository too.
        if position(branch) != (ref, tip, tree):
            reasons.append("somebody committed to it or checked it out during this check")
        if branch == default:
            reasons.append("it is the default branch")
        elif landed is None:
            reasons.append(f"its last commit {tip[:9]} is not on {default} or in a merged pull request")
        if only_remote and remote_stays:
            reasons.append(remote_stays)
        if tree and not tree.exists():
            reasons.append(f"its worktree {tree} is not there; its disk may be unmounted")
        elif tree:
            status = run("git", "status", "--porcelain", "--ignored", cwd=tree).splitlines()
            ignored = [line[3:] for line in status if line.startswith("!!")]
            changed = [line for line in status if not line.startswith("!!")]
            if changed:
                reasons.append(f"{tree} has uncommitted or untracked files: {', '.join(changed)}")
            if tree != main_checkout and Path.cwd().resolve().is_relative_to(tree.resolve()):
                reasons.append(f"you are inside its worktree; run this from {main_checkout}")
            for other, _ in worktrees():
                if tree not in (main_checkout, other) and other.is_relative_to(tree):
                    reasons.append(f"another worktree is inside its worktree: {other}")

        if reasons:
            kept = True
            print(f"KEEP {branch}: {'; '.join(reasons)}")
            continue
        print(f"{'REMOVE' if remove else 'CAN GO'} {branch}: {landed}{f'; worktree {tree}' if tree else ''}")
        if ignored and tree != main_checkout:
            print(f"  ignored files that go with the worktree: {', '.join(ignored)}")
        if remote_stays:
            print(f"  origin/{branch} stays: {remote_stays}")
        if not remove:
            continue

        if tree == main_checkout:
            # By default git overwrites an ignored file that the other branch tracks.
            run("git", "checkout", "--quiet", "--no-overwrite-ignore", default, "--", cwd=tree)
            run("git", "merge", "--quiet", "--ff-only", "--no-overwrite-ignore",
                f"refs/remotes/origin/{default}", cwd=tree)
        elif tree:
            # Not --force: git refuses if the worktree changed since the check above.
            run("git", "worktree", "remove", str(tree), cwd=main_checkout)
        # `git branch -D` would delete a commit added since the check. update-ref does not,
        # but it does not look whether somebody has the branch checked out.
        if position(branch)[2]:
            raise RuntimeError(f"kept {branch}: somebody checked it out just now")
        if not only_remote:
            run("git", "update-ref", "--no-deref", "-d", ref, tip, cwd=main_checkout)
            succeeds("git", "config", "--remove-section", f"branch.{branch}")
        if pushed and not remote_stays:
            lease = f"--force-with-lease=refs/heads/{branch}:{pushed}"
            run("git", "push", "--quiet", lease, "origin", f":refs/heads/{branch}", cwd=main_checkout)
    return 1 if kept else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except RuntimeError as error:
        print(error, file=sys.stderr)
        sys.exit(1)
