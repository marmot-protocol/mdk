#!/usr/bin/env python3
"""Check independent, signed team PRs together without moving a branch or the checkout."""

from __future__ import annotations

from collections.abc import Callable
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

import check_pr_signatures as signatures
from ci_batch_checks import Checks, UnsupportedInput, git_output, tool_env
from classify_ci_changes import EXECUTABLE_MARKDOWN, EXECUTABLE_MARKDOWN_PREFIXES


def git(*args: str) -> str:
    return git_output(*args).decode().rstrip("\n")


def numbers(value: str) -> list[int]:
    if not re.fullmatch(r"[1-9][0-9]*(?:[ ,]+[1-9][0-9]*){0,7}", value.strip()):
        raise ValueError("supply one to eight PR numbers separated by spaces or commas")
    result = [int(n) for n in re.split(r"[ ,]+", value.strip())]
    if len(set(result)) != len(result):
        raise ValueError("duplicate PR number")
    return result


def snapshot(repo: str, base: str, prs: list[int]) -> dict[int, str]:
    heads = {}
    for number in prs:
        pr = signatures.api(f"repos/{repo}/pulls/{number}")
        if (pr["state"] != "open" or pr["draft"] or pr["base"]["ref"] != "master"
                or pr["base"]["sha"] != base or (pr["head"]["repo"] or {}).get("full_name") != repo):
            raise ValueError(f"#{number} must be open, ready, in this repository and target the pinned master")
        heads[number] = pr["head"]["sha"]
    if signatures.api(f"repos/{repo}/git/ref/heads/master")["object"]["sha"] != base:
        raise ValueError("master moved. Dispatch a fresh batch")
    return heads


def inputs(repo: str, base: str, prs: list[int]) -> dict[int, str]:
    heads = snapshot(repo, base, prs)
    seen = set()
    for number, head in heads.items():
        if signatures.inspect_signatures(repo, number, head):
            raise ValueError(f"#{number} has unsigned or unverified commits")
        # Full checkout includes same-repository heads. Never fetch a mutable ref in their place.
        commits = set(git("rev-list", f"{base}..{head}").splitlines())
        if not commits or commits & seen:
            raise ValueError(f"#{number} has no independent commit range. Split stacked PRs first")
        seen.update(commits)
    return heads


def test_changes(base: str, head: str) -> dict[str, str]:
    """Include inline Rust tests even if the diff only edits an assertion in the body."""
    start = git("merge-base", base, head)
    entries = git("diff", "--no-renames", "--name-status", "-z", start, head).split("\0")
    changes = {}
    for status, name in zip(entries[::2], entries[1::2]):
        path = Path(name)
        if ({"test", "tests", "test_support", "fixtures", "vectors"}.intersection(path.parts)
                or path.name.startswith("test_") or path.stem.endswith(("_test", "tests"))
                or name in EXECUTABLE_MARKDOWN or name.startswith(EXECUTABLE_MARKDOWN_PREFIXES)
                or name in ("Justfile", ".config/nextest.toml") or name.startswith(".github/workflows/")):
            changes[name] = status
        elif path.suffix == ".rs":
            for rev in ([start] if status == "D" else [head] if status == "A" else [start, head]):
                if re.search(rb"#\s*!?\s*\[\s*(?:[\w:]*test\b|cfg(?:_attr)?\s*\([^\]]*\btest\b|ignore\b)",
                             git_output("cat-file", "blob", f"{rev}:{name}")):
                    changes[name] = status
                    break
    return changes


def merge(parent: str, head: str) -> tuple[str | None, list[str]]:
    result = subprocess.run(["git", "merge-tree", "--write-tree", "--name-only", "--no-messages", "-z",
                             parent, head], stdout=subprocess.PIPE, text=True, env=tool_env())
    if result.returncode not in (0, 1):
        result.check_returncode()
    tree, *paths = result.stdout.rstrip("\0").split("\0")
    if result.returncode == 1:
        return None, paths
    # Keep both parents so the next three-way merge sees the right ancestry.
    commit = git("-c", "user.name=Batch CI", "-c", "user.email=batch@localhost", "commit-tree", tree,
                 "-p", parent, "-p", head, "-m", "Temporary batch candidate")
    return commit, []


def patch(base: str, tree: str, path: Path) -> str:
    with path.open("xb") as output:
        subprocess.run(["git", "diff", "--binary", "--full-index", "--no-renames", "--no-ext-diff",
                        "--no-textconv", base, tree], stdout=output, check=True, env=tool_env())
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def batch(base: str, heads: dict[int, str], run: Callable[[str, str], list[dict]], out: Path) -> dict:
    """Try the whole group first. On failure keep a tested prefix and split the rest in order."""
    accepted = []
    refused = []
    trials = {}
    tip = base
    base_tree = git("rev-parse", f"{base}^{{tree}}")

    def try_group(group: list[int]) -> None:
        nonlocal tip
        candidate = tip
        for number in group:
            merged, paths = merge(candidate, heads[number])
            if merged is None:
                problem = {"reason": "conflict", "paths": paths}
                break
            if git("rev-parse", f"{merged}^{{tree}}") in (base_tree, git("rev-parse", f"{candidate}^{{tree}}")):
                problem = {"reason": "empty_change"}
                break
            candidate = merged
        else:
            tree = git("rev-parse", f"{candidate}^{{tree}}")
            if tree not in trials:
                try:
                    rows = run(base, tree)
                except UnsupportedInput as error:
                    rows = [{"status": "unsupported", "output": str(error)}]
                if not rows:
                    raise ValueError("no checks selected")
                trials[tree] = {"prs": accepted + group, "checks": rows}
            trial = trials[tree]
            if all(row["status"] in ("passed", "reused") for row in trial["checks"]):
                tip = candidate
                accepted.extend(group)
                return
            if "patch" not in trial:
                trial["patch"] = f"repro-{tree}.patch"
                trial["sha256"] = patch(base, tree, out / trial["patch"])
            problem = {"reason": trial["checks"][-1]["status"], "tree": tree}
            if problem["reason"] == "flaky":
                # A passing retry doesn't identify a culprit. Don't admit any of these inputs.
                raise FlakyBatch(tree)
        if len(group) == 1:
            refused.append({"pr": group[0], "with": accepted.copy(), **problem})
            return
        middle = len(group) // 2
        try_group(group[:middle])
        try_group(group[middle:])

    if not heads:
        raise ValueError("empty batch")
    try:
        try_group(list(heads))
    except FlakyBatch as error:
        accepted.clear()
        refused = [{"pr": n, "reason": "flaky", "tree": str(error)} for n in heads]
    report = {"base": base, "heads": heads, "accepted": accepted, "refused": refused, "trials": trials,
              "test_changes": {n: test_changes(base, head) for n, head in heads.items()}}
    if accepted:
        tree = git("rev-parse", f"{tip}^{{tree}}")
        report.update(tree=tree, sha256=patch(base, tree, out / "batch.patch"))
    return report


class FlakyBatch(Exception):
    """The same tree failed and then passed. No subset may be published."""


def previous(repo: str) -> dict[str, str]:
    """Read only an attested report from a successful dispatch on master, never a PR cache."""
    workflow = "ci-batch.yml"
    with tempfile.TemporaryDirectory() as tmp:
        try:
            runs = signatures.api(f"repos/{repo}/actions/workflows/{workflow}/runs?branch=master"
                                  "&event=workflow_dispatch&status=success&per_page=1")["workflow_runs"]
            if not runs:
                return {}
            run = runs[0]
            subprocess.run(["gh", "run", "download", str(run["id"]), "--repo", repo, "--dir", tmp,
                            "--name", "batch"], check=True, timeout=90)
            path = Path(tmp) / "report.json"
            subprocess.run(["gh", "attestation", "verify", str(path), "--repo", repo, "--deny-self-hosted-runners",
                            "--signer-workflow", f"{repo}/.github/workflows/{workflow}", "--source-ref",
                            "refs/heads/master", "--source-digest", run["head_sha"]], check=True, timeout=90)
            data = json.loads(path.read_bytes())
            if data["base"] != run["head_sha"] or not data["accepted"] or data["refused"]:
                return {}
            return {row["key"]: row.get("source", run["html_url"])
                    for row in data["trials"][data["tree"]]["checks"] if row["status"] in ("passed", "reused")}
        except (OSError, KeyError, ValueError, TypeError, subprocess.SubprocessError) as error:
            print(f"No usable prior batch evidence ({error}). Running checks.", file=sys.stderr)
            return {}


def publish(repo: str, base: str, heads: dict[int, str], run: Callable[[str, str], list[dict]], out: Path) -> dict:
    with tempfile.TemporaryDirectory(dir=out.parent) as tmp:
        staged = Path(tmp) / "batch"
        staged.mkdir()
        report = batch(base, heads, run, staged)
        if snapshot(repo, base, list(heads)) != heads:
            raise ValueError("PR head moved. Dispatch a fresh batch")
        (staged / "report.json").write_text(json.dumps(report, indent=2) + "\n")
        staged.rename(out)
    return report


def main() -> int:
    os.umask(0o077)
    repo, base = os.environ["GITHUB_REPOSITORY"], os.environ["GITHUB_SHA"]
    if os.environ["GITHUB_REF"] != "refs/heads/master" or git("rev-parse", "HEAD") != base:
        raise ValueError("dispatch on master and check out the event SHA")
    heads = inputs(repo, base, numbers(os.environ["BATCH_PRS"]))
    out = Path(os.environ["RUNNER_TEMP"]) / "batch"
    report = publish(repo, base, heads, Checks(previous(repo)).run, out)
    with Path(os.environ["GITHUB_STEP_SUMMARY"]).open("a") as summary:
        print(f"Batch on `{base}`\n", file=summary)
        for number in report["accepted"]:
            print(f"- #{number}: included", file=summary)
        for rejection in report["refused"]:
            print(f"- #{rejection['pr']}: {rejection['reason']}", file=summary)
        if report["accepted"]:
            print(f"\n`batch.patch` produces `{report['tree']}`. Review `report.json` before use.", file=summary)
    return 0


if __name__ == "__main__":
    sys.exit(main())
