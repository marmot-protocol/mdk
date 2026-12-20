"""Publish finished bare-metal Canary runs' test outcomes for the flaky test leaderboard.

The bare-metal Canary (`/srv/mdk/bin/mdk-canary.sh`) writes one log per run,
`canary-<UTC start>-<short sha>.log`, and names the newest finished one in
`canary-status.json`. Each poll summarizes the finished logs not yet on the
signed `flake-feed` branch with `flake_report.bare_metal_run` (test names,
panic locations and panic message lines only) and pushes a new
`bare-metal.json` holding the last `FEED_DAYS` days of runs, where
`scripts/flake_report.py` reads it.
"""

from __future__ import annotations

import datetime as dt
import json
from pathlib import Path
import re
import subprocess
import tarfile
from typing import Any

from scripts.flake_report import FEED_BRANCH, FEED_PATH, bare_metal_run
from scripts.rust_line_counts import count_crates

# One day past the leaderboard's seven-day window.
FEED_DAYS = 8
LOG_NAME = re.compile(r"canary-(\d{8}T\d{6}Z)-[0-9a-f]+\.log")
TRACKING_REF = f"refs/remotes/origin/{FEED_BRANCH}"
GIT_REMOTE_TIMEOUT_SECS = 60
GIT_LOCAL_TIMEOUT_SECS = 30


def finished_logs(status_path: Path) -> list[tuple[str, str, Path]]:
    """(run id, created_at, path) for each bare-metal log whose run has finished, oldest first.

    Log names sort by start time. A log newer than the one `canary-status.json`
    names belongs to the run still going.
    """
    try:
        latest = Path(str(json.loads(status_path.read_text(encoding="utf-8")).get("log") or ""))
    except (OSError, ValueError, AttributeError):
        return []
    if not LOG_NAME.fullmatch(latest.name):
        return []
    logs = sorted(path for path in latest.parent.glob("canary-*.log") if LOG_NAME.fullmatch(path.name))
    finished = []
    for path in logs:
        if path.name > latest.name:
            break
        started = dt.datetime.strptime(LOG_NAME.fullmatch(path.name).group(1), "%Y%m%dT%H%M%SZ")
        finished.append((path.stem, started.strftime("%Y-%m-%dT%H:%M:%SZ"), path))
    return finished


def _git(repo: Path, *args: str, stdin: str | None = None, remote: bool = False) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-C", str(repo), *args],
        input=stdin,
        check=False,
        capture_output=True,
        text=True,
        timeout=GIT_REMOTE_TIMEOUT_SECS if remote else GIT_LOCAL_TIMEOUT_SECS,
    )


def _read_feed(repo: Path) -> tuple[str | None, list[dict[str, Any]]]:
    """The local copy of the feed branch: (commit, runs), or (None, []) when there is none."""
    rev = _git(repo, "rev-parse", "--verify", "--quiet", f"{TRACKING_REF}^{{commit}}")
    if rev.returncode != 0:
        return None, []
    commit = rev.stdout.strip()
    show = _git(repo, "show", f"{commit}:{FEED_PATH}")
    if show.returncode != 0:
        raise RuntimeError(f"{FEED_BRANCH} has no {FEED_PATH}")
    runs = json.loads(show.stdout).get("runs")
    if not isinstance(runs, list):
        raise RuntimeError(f"{FEED_BRANCH}:{FEED_PATH} has no runs list")
    return commit, runs


def _fetch_feed(repo: Path) -> None:
    listed = _git(repo, "ls-remote", "--exit-code", "origin", f"refs/heads/{FEED_BRANCH}", remote=True)
    if listed.returncode == 2:
        # Not created yet: the first publish creates it.
        _git(repo, "update-ref", "-d", TRACKING_REF)
        return
    if listed.returncode != 0:
        raise RuntimeError(f"ls-remote {FEED_BRANCH} failed")
    fetched = _git(repo, "fetch", "--no-tags", "origin", f"+refs/heads/{FEED_BRANCH}:{TRACKING_REF}", remote=True)
    if fetched.returncode != 0:
        raise RuntimeError(f"fetch {FEED_BRANCH} failed")


def _rust_lines_for_sha(repo: Path, sha: str | None) -> dict[str, int] | None:
    """Count total test and non-test Rust lines for `sha` when available in `repo`."""
    if not sha:
        return None
    rev = _git(repo, "rev-parse", "--verify", "--quiet", f"{sha}^{{commit}}")
    if rev.returncode != 0:
        return None
    commit = rev.stdout.strip()
    try:
        counts = count_crates(repo, commit)
    except (OSError, subprocess.CalledProcessError, tarfile.TarError, ValueError):
        return None
    if not counts:
        return None
    return {
        "test": sum(test_lines for test_lines, _ in counts.values()),
        "other": sum(other_lines for _, other_lines in counts.values()),
    }


def _summarize_run(repo: Path, run_id: str, created_at: str, path: Path) -> dict[str, Any]:
    summary = bare_metal_run(run_id, created_at, path.read_text(encoding="utf-8", errors="replace"))
    rust_lines = _rust_lines_for_sha(repo, summary.get("sha"))
    if rust_lines is not None:
        summary["rust_lines"] = rust_lines
    return summary


def publish_bare_metal_runs(
    repo: Path,
    status_path: Path,
    *,
    now: float,
    dry_run: bool,
    sign_commits: bool = True,
) -> dict[str, Any] | None:
    """Push the finished bare-metal runs missing from the feed; None when there are none.

    The local copy of the branch is checked first, so a poll with nothing new
    makes no network call. The push is not forced: if the branch moved since
    the fetch, it fails and the next poll starts over.
    """
    cutoff = dt.datetime.fromtimestamp(now, dt.timezone.utc) - dt.timedelta(days=FEED_DAYS)

    def recent(created_at: str) -> bool:
        return dt.datetime.fromisoformat(created_at.replace("Z", "+00:00")) >= cutoff

    logs = [(run_id, created_at, path) for run_id, created_at, path in finished_logs(status_path) if recent(created_at)]
    _parent, runs = _read_feed(repo)
    if {run_id for run_id, _, _ in logs} <= {run.get("run_id") for run in runs}:
        return None
    _fetch_feed(repo)
    parent, runs = _read_feed(repo)
    known = {run.get("run_id") for run in runs}
    pending = [(run_id, created_at, path) for run_id, created_at, path in logs if run_id not in known]
    if not pending:
        return None
    if dry_run:
        return {"source": "flake_feed", "result": "dry_run", "runs": len(pending)}
    new = [_summarize_run(repo, run_id, created_at, path) for run_id, created_at, path in pending]
    kept = sorted((run for run in runs + new if recent(str(run.get("created_at")))), key=lambda run: run["created_at"])
    document = json.dumps({"schema_version": 1, "runs": kept}, separators=(",", ":"), sort_keys=True) + "\n"
    blob = _git(repo, "hash-object", "-w", "--stdin", stdin=document)
    tree = _git(repo, "mktree", stdin=f"100644 blob {blob.stdout.strip()}\t{FEED_PATH}\n")
    if blob.returncode != 0 or tree.returncode != 0:
        raise RuntimeError(f"writing {FEED_PATH} failed")
    commit_args = ["commit-tree", tree.stdout.strip(), "-S" if sign_commits else "--no-gpg-sign"]
    if parent:
        commit_args += ["-p", parent]
    commit_args += ["-m", f"Add {len(new)} bare-metal Canary run{'s' if len(new) != 1 else ''}"]
    commit = _git(repo, *commit_args)
    if commit.returncode != 0:
        raise RuntimeError(f"committing {FEED_PATH} failed")
    pushed = _git(repo, "push", "origin", f"{commit.stdout.strip()}:refs/heads/{FEED_BRANCH}", remote=True)
    if pushed.returncode != 0:
        raise RuntimeError(f"push to {FEED_BRANCH} failed")
    _git(repo, "update-ref", TRACKING_REF, commit.stdout.strip())
    return {"source": "flake_feed", "result": "published", "runs": len(new)}
