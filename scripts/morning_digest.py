#!/usr/bin/env python3
"""Collect a lightweight, read-only Morning Digest for MDK and the Marmot ecosystem.

Reads local git metadata refs (`origin/tree-state`, `origin/canary`, `origin/master`,
`origin/flake-feed`, `origin/rc-meta`) and runs batched GitHub GraphQL queries via
`gh` across the ecosystem repositories listed in `docs/product-constitution.md`.
Emits concise Markdown (default) or JSON (`--format json`).
"""

from __future__ import annotations

import argparse
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import json
import math
from pathlib import Path
import re
import statistics
import subprocess
import sys
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import workflow_metrics  # noqa: E402

MDK_REPO = "marmot-protocol/mdk"

METRICS_RE = workflow_metrics.METRICS_RE
RC_BUMP_RE = re.compile(
    r"\b(?:mdk|marmotkit|marmot[-_ ]?c)\b.*\b(?:v?\d+\.\d+(?:\.\d+)?(?:-rc\.\d+)?|rc\.\d+)\b"
    r"|\b(?:v?\d+\.\d+(?:\.\d+)?(?:-rc\.\d+)?|rc\.\d+)\b.*\b(?:mdk|marmotkit|marmot[-_ ]?c)\b"
    r"|\b0\.\d+\.\d+-rc\.\d+\b",
    re.IGNORECASE,
)

ACTION_LABELS = (
    "tier-0b",
    "proposal",
    "needs-decision",
    "escalation",
    "staff-arbiter",
    "revert",
    "tree-fix",
)

KNOWN_TIERS = workflow_metrics.KNOWN_TIERS
DEFAULT_MAX_MERGED_PRS = 500
DEFAULT_MAX_LIST_ITEMS = 200
STALE_PR_HOURS = 48
STALE_TRACKING_DAYS = 14
DEFAULT_PROPOSALS_PATH = Path.home() / ".local" / "share" / "mdk-swarm" / "tier0b-proposals.jsonl"


@dataclass(frozen=True)
class RepoSpec:
    slug: str
    role: str
    informational: bool = False
    canonical_note: str | None = None

    @property
    def owner(self) -> str:
        return self.slug.split("/", 1)[0]

    @property
    def name(self) -> str:
        return self.slug.split("/", 1)[1]


# Mirrors `docs/product-constitution.md` §5 Ecosystem Repo Map.
ECOSYSTEM_REPOS: tuple[RepoSpec, ...] = (
    RepoSpec("marmot-protocol/mdk", "Core & bindings"),
    RepoSpec("marmot-protocol/marmot", "Protocol spec"),
    RepoSpec("marmot-protocol/whitenoise-ios", "White Noise iOS"),
    RepoSpec("marmot-protocol/whitenoise-android", "White Noise Android"),
    RepoSpec("marmot-protocol/whitenoise-mac", "White Noise macOS"),
    RepoSpec(
        "marmot-protocol/whitenoise-linux",
        "White Noise Linux",
        canonical_note="GitHub mirror; canonical forge on ngit/Committish",
    ),
    RepoSpec("marmot-protocol/transponder", "Push server"),
    RepoSpec("marmot-protocol/marmot-agents", "Agent connectors"),
    RepoSpec(
        "marmot-protocol/marmot-ts",
        "Independent interop",
        informational=True,
        canonical_note="Informational only",
    ),
)


def parse_iso_utc(raw: str | None) -> datetime | None:
    if not raw or not isinstance(raw, str):
        return None
    text = raw.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def format_duration(secs: float | int | None) -> str:
    if secs is None:
        return "n/a"
    total = int(round(secs))
    if total < 60:
        return f"{total}s"
    mins, rem = divmod(total, 60)
    if mins < 60:
        return f"{mins}m {rem:02d}s"
    hours, mins = divmod(mins, 60)
    return f"{hours}h {mins:02d}m"


def median_or_none(values: list[float | int]) -> float | None:
    if not values:
        return None
    return float(statistics.median(values))


def parse_mdk_metrics(body: str | None) -> dict[str, Any] | None:
    return workflow_metrics.parse_mdk_metrics(body)


def is_revert_pr(title: str | None, labels: list[str]) -> bool:
    if any(label.lower() == "revert" for label in labels):
        return True
    if not title:
        return False
    lower = title.strip().lower()
    return lower.startswith("revert ") or lower.startswith("revert:") or lower.startswith('revert "')


def is_rc_bump_pr(title: str | None) -> bool:
    return bool(title and RC_BUMP_RE.search(title))


def _summarize_canary_window(runs: list[dict[str, Any]], cutoff: datetime) -> dict[str, Any]:
    selected: list[dict[str, Any]] = []
    for run in runs:
        ts = parse_iso_utc(run.get("created_at"))
        if ts is not None and ts >= cutoff:
            selected.append(run)

    total = len(selected)
    green = sum(1 for r in selected if r.get("complete") is True)
    durations = [
        float(r["duration_secs"])
        for r in selected
        if isinstance(r.get("duration_secs"), (int, float))
        and not isinstance(r.get("duration_secs"), bool)
        and r["duration_secs"] >= 0
    ]

    step_samples: dict[str, list[float]] = {}
    failed_steps: Counter[str] = Counter()
    failing_tests: Counter[str] = Counter()

    for run in selected:
        steps = run.get("step_durations")
        if isinstance(steps, dict):
            for step_name, secs in steps.items():
                if isinstance(secs, (int, float)) and not isinstance(secs, bool) and secs >= 0:
                    step_samples.setdefault(str(step_name), []).append(float(secs))
        fstep = run.get("failed_step")
        if isinstance(fstep, str) and fstep.strip():
            failed_steps[fstep.strip()] += 1
        outcomes = run.get("outcomes")
        if isinstance(outcomes, dict):
            for key, info in outcomes.items():
                if not isinstance(info, dict):
                    continue
                failed_cnt = info.get("failed", 0)
                if isinstance(failed_cnt, int) and not isinstance(failed_cnt, bool) and failed_cnt > 0:
                    cls = str(info.get("classname") or "").strip()
                    name = str(info.get("name") or key).strip()
                    label = f"{cls}::{name}" if cls and not name.startswith(f"{cls}::") else name
                    failing_tests[label] += 1

    return {
        "total_runs": total,
        "green_runs": green,
        "green_pct": round((green / total) * 100.0, 1) if total else None,
        "p50_duration_secs": median_or_none(durations),
        "step_p50_secs": {k: median_or_none(v) for k, v in sorted(step_samples.items())},
        "failed_steps": failed_steps.most_common(5),
        "failing_tests": failing_tests.most_common(5),
    }


def summarize_flake_feed(
    feed_doc: dict[str, Any] | None,
    now: datetime,
    warnings: list[str] | None = None,
) -> dict[str, Any]:
    raw_runs = feed_doc.get("runs", []) if isinstance(feed_doc, dict) else []
    valid_runs: list[dict[str, Any]] = []
    malformed = 0
    if not isinstance(raw_runs, list):
        if feed_doc is not None and warnings is not None:
            warnings.append("flake-feed `runs` field is not a list; ignoring malformed feed.")
    else:
        for entry in raw_runs:
            if isinstance(entry, dict):
                valid_runs.append(entry)
            else:
                malformed += 1
        if malformed and warnings is not None:
            warnings.append(f"skipped {malformed} malformed non-object entry/entries in flake-feed.")

    cutoff_24h = now - timedelta(hours=24)
    cutoff_7d = now - timedelta(days=7)

    win_24h = _summarize_canary_window(valid_runs, cutoff_24h)
    win_7d = _summarize_canary_window(valid_runs, cutoff_7d)

    loc_points: list[tuple[datetime, int, int]] = []
    for run in valid_runs:
        ts = parse_iso_utc(run.get("created_at"))
        rl = run.get("rust_lines")
        if ts is None or not isinstance(rl, dict):
            continue
        other = rl.get("other")
        test = rl.get("test")
        if (
            isinstance(other, int)
            and not isinstance(other, bool)
            and isinstance(test, int)
            and not isinstance(test, bool)
        ):
            loc_points.append((ts, other, test))
    loc_points.sort(key=lambda item: item[0])

    rust_loc: dict[str, Any] | None = None
    if loc_points:
        latest_ts, latest_other, latest_test = loc_points[-1]
        in_7d = [pt for pt in loc_points if pt[0] >= cutoff_7d]
        delta_total: int | None = None
        delta_other: int | None = None
        delta_test: int | None = None
        if len(in_7d) >= 2:
            _, first_other, first_test = in_7d[0]
            delta_other = latest_other - first_other
            delta_test = latest_test - first_test
            delta_total = (latest_other + latest_test) - (first_other + first_test)
        rust_loc = {
            "as_of": latest_ts.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "other": latest_other,
            "test": latest_test,
            "total": latest_other + latest_test,
            "delta_7d_other": delta_other,
            "delta_7d_test": delta_test,
            "delta_7d_total": delta_total,
        }

    return {
        "total_recorded_runs": len(valid_runs),
        "malformed_entries": malformed,
        "window_24h": win_24h,
        "window_7d": win_7d,
        "rust_loc": rust_loc,
    }


def summarize_mdk_merged_prs(
    prs: list[dict[str, Any]],
    now: datetime,
    *,
    baseline_workflow: dict[str, Any] | None = None,
) -> dict[str, Any]:
    cutoff_24h = now - timedelta(hours=24)
    cutoff_7d = now - timedelta(days=7)

    def summarize(cutoff_start: datetime, cutoff_end: datetime | None, window_hours: float) -> dict[str, Any]:
        by_tier: dict[str, int] = {"0a": 0, "0b": 0, "1": 0, "untagged": 0}
        reverts = 0
        additions = 0
        deletions = 0
        build_vals: list[float] = []
        test_vals: list[float] = []
        review_sec_vals: list[float] = []
        total_vals: list[float] = []
        round_vals: list[int] = []
        parsed_records: list[dict[str, Any] | None] = []
        metrics_count = 0
        total = 0

        for pr in prs:
            if not isinstance(pr, dict):
                continue
            merged_at = parse_iso_utc(pr.get("mergedAt"))
            if merged_at is None or merged_at < cutoff_start:
                continue
            if cutoff_end is not None and merged_at >= cutoff_end:
                continue
            total += 1
            labels = _extract_labels(pr)
            if is_revert_pr(pr.get("title"), labels):
                reverts += 1
            add = pr.get("additions")
            dele = pr.get("deletions")
            if isinstance(add, int) and not isinstance(add, bool):
                additions += add
            if isinstance(dele, int) and not isinstance(dele, bool):
                deletions += dele

            metrics = parse_mdk_metrics(pr.get("body"))
            parsed_records.append(metrics)
            if metrics is not None:
                metrics_count += 1
                tier = metrics.get("tier", "untagged")
                by_tier[tier] = by_tier.get(tier, 0) + 1
                if "build_secs" in metrics:
                    build_vals.append(metrics["build_secs"])
                if "test_secs" in metrics:
                    test_vals.append(metrics["test_secs"])
                if "review_secs" in metrics:
                    review_sec_vals.append(metrics["review_secs"])
                if "total_secs" in metrics:
                    total_vals.append(metrics["total_secs"])
                if "review_rounds" in metrics:
                    round_vals.append(metrics["review_rounds"])
            else:
                by_tier["untagged"] += 1

        workflow_summary = workflow_metrics.summarize_by_cohort(parsed_records, window_hours=window_hours)
        return {
            "merged_count": total,
            "by_tier": by_tier,
            "revert_count": reverts,
            "revert_pct": round((reverts / total) * 100.0, 1) if total else 0.0,
            "additions": additions,
            "deletions": deletions,
            "net_loc": additions - deletions,
            "metrics_count": metrics_count,
            "p50_build_secs": median_or_none(build_vals),
            "p95_build_secs": workflow_metrics.percentile(build_vals, 0.95),
            "p50_test_secs": median_or_none(test_vals),
            "p95_test_secs": workflow_metrics.percentile(test_vals, 0.95),
            "p50_review_secs": median_or_none(review_sec_vals),
            "p95_review_secs": workflow_metrics.percentile(review_sec_vals, 0.95),
            "p50_total_secs": median_or_none(total_vals),
            "p95_total_secs": workflow_metrics.percentile(total_vals, 0.95),
            "p50_review_rounds": median_or_none(round_vals),
            "p95_review_rounds": workflow_metrics.percentile(round_vals, 0.95),
            "measured_counts": {
                "build_secs": len(build_vals),
                "test_secs": len(test_vals),
                "review_secs": len(review_sec_vals),
                "total_secs": len(total_vals),
                "review_rounds": len(round_vals),
            },
            "workflow": workflow_summary,
        }

    win_24h = summarize(cutoff_24h, None, 24.0)
    win_7d = summarize(cutoff_7d, None, 168.0)
    prior_6d = summarize(cutoff_7d, cutoff_24h, 144.0)

    if baseline_workflow is not None:
        comparison = {
            "baseline_source": "file",
            "current_window": "window_7d",
            **workflow_metrics.compare_reports(baseline_workflow, win_7d["workflow"]),
        }
    else:
        comparison = {
            "baseline_source": "prior_6d",
            "current_window": "window_24h",
            **workflow_metrics.compare_reports(prior_6d["workflow"], win_24h["workflow"]),
        }

    return {
        "window_24h": win_24h,
        "window_7d": win_7d,
        "workflow_comparison": comparison,
    }


def _extract_labels(node: dict[str, Any]) -> list[str]:
    raw = node.get("labels")
    if isinstance(raw, list):
        return [str(x.get("name") if isinstance(x, dict) else x) for x in raw if x]
    if isinstance(raw, dict):
        nodes = raw.get("nodes")
        if isinstance(nodes, list):
            return [str(x.get("name")) for x in nodes if isinstance(x, dict) and x.get("name")]
    return []


def _run_cmd(args: list[str], cwd: Path | None = None, timeout: int = 30) -> tuple[int, str, str]:
    try:
        proc = subprocess.run(
            args,
            cwd=str(cwd) if cwd else None,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return proc.returncode, proc.stdout, proc.stderr
    except (OSError, subprocess.TimeoutExpired) as exc:
        return 1, "", str(exc)


def fetch_git_refs(repo_dir: Path, warnings: list[str]) -> None:
    # Never pass --depth=1 (creates .git/shallow and breaks review-local).
    rc, _, err = _run_cmd(
        [
            "git",
            "-C",
            str(repo_dir),
            "fetch",
            "origin",
            "master",
            "canary",
            "+refs/heads/flake-feed:refs/remotes/origin/flake-feed",
            "+refs/heads/tree-state:refs/remotes/origin/tree-state",
            "+refs/heads/rc-meta:refs/remotes/origin/rc-meta",
        ],
        timeout=60,
    )
    if rc != 0:
        warnings.append(f"git fetch failed: {err.strip() or f'exit {rc}'}")


def _git_show_json(repo_dir: Path, spec: str, warnings: list[str]) -> dict[str, Any] | None:
    rc, out, err = _run_cmd(["git", "-C", str(repo_dir), "show", spec], timeout=15)
    if rc != 0:
        warnings.append(f"git show {spec} unavailable: {err.strip() or f'exit {rc}'}")
        return None
    try:
        parsed = json.loads(out)
    except json.JSONDecodeError as exc:
        warnings.append(f"invalid JSON in {spec}: {exc}")
        return None
    if not isinstance(parsed, dict):
        warnings.append(f"expected JSON object in {spec}")
        return None
    return parsed


def collect_git_metadata(repo_dir: Path, now: datetime, warnings: list[str]) -> dict[str, Any]:
    tree_state = _git_show_json(repo_dir, "origin/tree-state:state.json", warnings)
    flake_feed_raw = _git_show_json(repo_dir, "origin/flake-feed:bare-metal.json", warnings)
    rc_latest_raw = _git_show_json(repo_dir, "origin/rc-meta:rc/latest.json", warnings)

    canary_info: dict[str, Any] = {
        "master_sha": None,
        "canary_sha": None,
        "lag_commits": None,
        "canary_commit_at": None,
        "canary_age_hours": None,
    }
    rc_m, m_sha, err_m = _run_cmd(["git", "-C", str(repo_dir), "rev-parse", "--short=9", "origin/master"])
    rc_c, c_sha, err_c = _run_cmd(["git", "-C", str(repo_dir), "rev-parse", "--short=9", "origin/canary"])
    if rc_m == 0:
        canary_info["master_sha"] = m_sha.strip()
    else:
        warnings.append(f"origin/master unavailable: {err_m.strip() or f'exit {rc_m}'}")
    if rc_c == 0:
        canary_info["canary_sha"] = c_sha.strip()
    else:
        warnings.append(f"origin/canary unavailable: {err_c.strip() or f'exit {rc_c}'}")
    if rc_m == 0 and rc_c == 0:
        rc_l, lag, err_l = _run_cmd(
            ["git", "-C", str(repo_dir), "rev-list", "--count", "origin/canary..origin/master"]
        )
        if rc_l == 0 and lag.strip().isdigit():
            canary_info["lag_commits"] = int(lag.strip())
        else:
            warnings.append(f"failed to compute origin/canary..origin/master lag: {err_l.strip() or f'exit {rc_l}'}")
        rc_t, ct, _ = _run_cmd(["git", "-C", str(repo_dir), "show", "-s", "--format=%cI", "origin/canary"])
        if rc_t == 0:
            c_dt = parse_iso_utc(ct.strip())
            if c_dt is not None:
                canary_info["canary_commit_at"] = c_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
                canary_info["canary_age_hours"] = round(max(0.0, (now - c_dt).total_seconds() / 3600.0), 1)

    rc_summary: dict[str, Any] | None = None
    if isinstance(rc_latest_raw, dict):
        source_sha = rc_latest_raw.get("source_sha")
        commits_since_rc: int | None = None
        valid_sha: str | None = None
        if isinstance(source_sha, str) and source_sha:
            if re.fullmatch(r"[0-9a-fA-F]{7,40}", source_sha):
                valid_sha = source_sha
                rc_cnt, cnt_out, _ = _run_cmd(
                    ["git", "-C", str(repo_dir), "rev-list", "--count", f"{valid_sha}..origin/canary"]
                )
                if rc_cnt == 0 and cnt_out.strip().isdigit():
                    commits_since_rc = int(cnt_out.strip())
            else:
                warnings.append(f"invalid source_sha in origin/rc-meta:rc/latest.json: {source_sha!r}")
        rc_summary = {
            "version": rc_latest_raw.get("version"),
            "date": rc_latest_raw.get("date"),
            "impact": rc_latest_raw.get("impact"),
            "source_sha": valid_sha[:9] if valid_sha else None,
            "commits_on_canary_since_rc": commits_since_rc,
        }

    return {
        "tree_state": tree_state,
        "canary_branch": canary_info,
        "canary_telemetry": summarize_flake_feed(flake_feed_raw, now, warnings=warnings),
        "latest_rc": rc_summary,
    }


def _gh_graphql(query: str, variables: dict[str, Any] | None = None) -> dict[str, Any] | None:
    cmd = ["gh", "api", "graphql", "-f", f"query={query}"]
    if variables:
        for key, value in variables.items():
            if value is None:
                continue
            cmd.extend(["-f", f"{key}={value}"])
    rc, out, _ = _run_cmd(cmd, timeout=30)
    if rc != 0:
        return None
    try:
        payload = json.loads(out)
    except json.JSONDecodeError:
        return None
    return payload.get("data") if isinstance(payload, dict) else None


def _paginate_search(
    query_str: str,
    graphql_template: str,
    *,
    max_items: int,
    warnings: list[str],
    label: str,
) -> tuple[list[dict[str, Any]], int | None, bool, bool]:
    items: list[dict[str, Any]] = []
    total_count: int | None = None
    truncated = False
    ok = True
    cursor: str | None = None

    while len(items) < max_items:
        data = _gh_graphql(graphql_template, {"q": query_str, "cursor": cursor})
        if data is None:
            warnings.append(f"GitHub {label} GraphQL query failed.")
            ok = False
            break
        block = data.get("search") or {}
        if isinstance(block.get("issueCount"), int):
            total_count = block["issueCount"]
        nodes = block.get("nodes") or []
        for node in nodes:
            if isinstance(node, dict) and node.get("number") is not None:
                items.append(node)
                if len(items) >= max_items:
                    break
        page_info = block.get("pageInfo") or {}
        if page_info.get("hasNextPage") and page_info.get("endCursor"):
            if len(items) >= max_items:
                truncated = True
                break
            cursor = str(page_info["endCursor"])
        else:
            break

    if total_count is not None and total_count > len(items):
        truncated = True
    return items, total_count, truncated, ok


def _only_datawav_requested_changes(pr: dict[str, Any]) -> bool:
    reviews = pr.get("latestOpinionatedReviews") or {}
    nodes = reviews.get("nodes") or []
    # Incomplete reviewer data cannot rule out a human change request.
    if len(nodes) != reviews.get("totalCount") or any(not r for r in nodes):
        return False
    requesters = {
        ((r.get("author") or {}).get("login") or "").lower()
        for r in nodes
        if r["state"] == "CHANGES_REQUESTED"
    }
    return requesters == {"datawav"}


def collect_github_data(
    now: datetime,
    warnings: list[str],
    notes: list[str] | None = None,
    *,
    baseline_workflow: dict[str, Any] | None = None,
) -> dict[str, Any]:
    since_24h = (now - timedelta(hours=24)).strftime("%Y-%m-%dT%H:%M:%SZ")
    since_7d = (now - timedelta(days=7)).strftime("%Y-%m-%dT%H:%M:%SZ")
    stale_pr_cutoff_str = (now - timedelta(hours=STALE_PR_HOURS)).strftime("%Y-%m-%dT%H:%M:%SZ")

    # Query 1: Ecosystem pulse across all 9 repos in one batched GraphQL request.
    parts: list[str] = []
    for idx, spec in enumerate(ECOSYSTEM_REPOS):
        parts.append(
            f"""
  r{idx}_repo: repository(owner: "{spec.owner}", name: "{spec.name}") {{
    openIssues: issues(states: OPEN) {{ totalCount }}
    openPrs: pullRequests(states: OPEN, first: 50, orderBy: {{field: UPDATED_AT, direction: DESC}}) {{
      totalCount
      nodes {{
        number title isDraft reviewDecision createdAt updatedAt url
        labels(first: 10) {{ nodes {{ name }} }}
      }}
    }}
  }}
  r{idx}_m24: search(type: ISSUE, query: "repo:{spec.slug} is:pr is:merged merged:>={since_24h}", first: 1) {{ issueCount }}
  r{idx}_m7d: search(type: ISSUE, query: "repo:{spec.slug} is:pr is:merged merged:>={since_7d}", first: 1) {{ issueCount }}
  r{idx}_o7d: search(type: ISSUE, query: "repo:{spec.slug} is:issue created:>={since_7d}", first: 1) {{ issueCount }}
  r{idx}_c7d: search(type: ISSUE, query: "repo:{spec.slug} is:issue closed:>={since_7d}", first: 1) {{ issueCount }}
"""
        )
    parts.append(
        f"""
  mdk_o24: search(type: ISSUE, query: "repo:{MDK_REPO} is:issue created:>={since_24h}", first: 1) {{ issueCount }}
  mdk_c24: search(type: ISSUE, query: "repo:{MDK_REPO} is:issue closed:>={since_24h}", first: 1) {{ issueCount }}
"""
    )

    pulse_data = _gh_graphql("query {" + "".join(parts) + "\n}")
    ecosystem_available = pulse_data is not None
    ecosystem: list[dict[str, Any]] = []
    rc_bump_prs: list[dict[str, Any]] = []
    open_prs_truncated_repos: list[str] = []
    mdk_issue_burn = {"opened_24h": None, "closed_24h": None, "opened_7d": None, "closed_7d": None, "open_total": None}

    if pulse_data is None:
        warnings.append("GitHub ecosystem pulse GraphQL query failed (check `gh auth status`).")
    else:
        mdk_issue_burn["opened_24h"] = (pulse_data.get("mdk_o24") or {}).get("issueCount")
        mdk_issue_burn["closed_24h"] = (pulse_data.get("mdk_c24") or {}).get("issueCount")
        for idx, spec in enumerate(ECOSYSTEM_REPOS):
            repo_node = pulse_data.get(f"r{idx}_repo") or {}
            open_issues_total = (repo_node.get("openIssues") or {}).get("totalCount")
            open_prs_block = repo_node.get("openPrs") or {}
            open_prs_total = open_prs_block.get("totalCount")
            open_pr_nodes = open_prs_block.get("nodes") or []
            if isinstance(open_prs_total, int) and open_prs_total > len(open_pr_nodes) and spec.slug != MDK_REPO:
                open_prs_truncated_repos.append(f"{spec.slug} ({len(open_pr_nodes)}/{open_prs_total})")
            merged_24h = (pulse_data.get(f"r{idx}_m24") or {}).get("issueCount")
            merged_7d = (pulse_data.get(f"r{idx}_m7d") or {}).get("issueCount")
            opened_7d = (pulse_data.get(f"r{idx}_o7d") or {}).get("issueCount")
            closed_7d = (pulse_data.get(f"r{idx}_c7d") or {}).get("issueCount")

            repo_rc_prs: list[dict[str, Any]] = []
            for pr in open_pr_nodes:
                if not isinstance(pr, dict):
                    continue
                if spec.slug != MDK_REPO and not spec.informational and is_rc_bump_pr(pr.get("title")):
                    entry = {
                        "repo": spec.slug,
                        "number": pr.get("number"),
                        "title": pr.get("title"),
                        "isDraft": bool(pr.get("isDraft")),
                        "updatedAt": pr.get("updatedAt"),
                        "url": pr.get("url"),
                    }
                    repo_rc_prs.append(entry)
                    rc_bump_prs.append(entry)

            if spec.slug == MDK_REPO:
                mdk_issue_burn["opened_7d"] = opened_7d
                mdk_issue_burn["closed_7d"] = closed_7d
                mdk_issue_burn["open_total"] = open_issues_total

            ecosystem.append(
                {
                    "repo": spec.slug,
                    "role": spec.role,
                    "informational": spec.informational,
                    "canonical_note": spec.canonical_note,
                    "merged_24h": merged_24h,
                    "merged_7d": merged_7d,
                    "open_prs": open_prs_total,
                    "rc_bump_prs": len(repo_rc_prs),
                    "open_issues": open_issues_total,
                    "opened_7d": opened_7d,
                    "closed_7d": closed_7d,
                }
            )

    if open_prs_truncated_repos:
        msg = "downstream open-PR RC-bump scan sampled most recent 50 PRs in: " + ", ".join(open_prs_truncated_repos)
        if notes is not None:
            notes.append(msg)
        else:
            warnings.append(msg)

    # Query 2: Paginated MDK merged PRs in last 7d (for tier/revert/LOC/mdk-metrics).
    merged_query = """
query($q: String!, $cursor: String) {
  search(type: ISSUE, query: $q, first: 100, after: $cursor) {
    issueCount
    pageInfo { hasNextPage endCursor }
    nodes {
      ... on PullRequest {
        number title mergedAt additions deletions body
        labels(first: 10) { nodes { name } }
      }
    }
  }
}
"""
    mdk_merged_prs, _, mdk_merged_truncated, _ = _paginate_search(
        f"repo:{MDK_REPO} is:pr is:merged merged:>={since_7d}",
        merged_query,
        max_items=DEFAULT_MAX_MERGED_PRS,
        warnings=warnings,
        label="MDK merged-PR",
    )

    # Query 3: Paginated org-wide action-labeled items.
    label_terms = ",".join(ACTION_LABELS)
    action_search_query = """
query($q: String!, $cursor: String) {
  search(type: ISSUE, query: $q, first: 100, after: $cursor) {
    issueCount
    pageInfo { hasNextPage endCursor }
    nodes {
      ... on Issue {
        number title updatedAt url
        repository { nameWithOwner }
        labels(first: 10) { nodes { name } }
      }
      ... on PullRequest {
        number title isDraft updatedAt url
        repository { nameWithOwner }
        labels(first: 10) { nodes { name } }
      }
    }
  }
}
"""
    raw_action_nodes, action_items_total, action_items_truncated, action_items_available = _paginate_search(
        f"org:marmot-protocol is:open label:{label_terms}",
        action_search_query,
        max_items=DEFAULT_MAX_LIST_ITEMS,
        warnings=warnings,
        label="action-queue",
    )
    action_items: list[dict[str, Any]] = []
    for node in raw_action_nodes:
        repo_name = (node.get("repository") or {}).get("nameWithOwner") or ""
        action_items.append(
            {
                "repo": repo_name,
                "number": node["number"],
                "title": node.get("title", ""),
                "labels": _extract_labels(node),
                "updatedAt": node.get("updatedAt"),
                "url": node.get("url"),
                "is_pr": "isDraft" in node,
            }
        )

    # Query 4: Paginated MDK open tracking issues (all open, so stalest never drop off).
    tracking_query = """
query($q: String!, $cursor: String) {
  search(type: ISSUE, query: $q, first: 100, after: $cursor) {
    issueCount
    pageInfo { hasNextPage endCursor }
    nodes {
      ... on Issue {
        number title updatedAt url
      }
    }
  }
}
"""
    tracking_issues, tracking_total, tracking_truncated, tracking_available = _paginate_search(
        f"repo:{MDK_REPO} is:issue is:open label:tracking-issue",
        tracking_query,
        max_items=DEFAULT_MAX_LIST_ITEMS,
        warnings=warnings,
        label="MDK tracking-issues",
    )

    # Query 5: Dedicated MDK open non-draft PR attention queries (changes requested + stale >48h).
    attention_pr_query = f"""
fragment AttentionPR on PullRequest {{
  number title createdAt url reviewDecision
  labels(first: 10) {{ nodes {{ name }} }}
  latestOpinionatedReviews(first: 50) {{
    totalCount
    nodes {{ state author {{ login }} }}
  }}
}}
query {{
  changesRequested: search(type: ISSUE, query: "repo:{MDK_REPO} is:pr is:open -is:draft review:changes_requested", first: 50) {{
    issueCount
    nodes {{ ...AttentionPR }}
  }}
  staleOpen: search(type: ISSUE, query: "repo:{MDK_REPO} is:pr is:open -is:draft created:<={stale_pr_cutoff_str} sort:created-asc", first: 50) {{
    issueCount
    nodes {{ ...AttentionPR }}
  }}
}}
"""
    attn_data = _gh_graphql(attention_pr_query)
    mdk_attention_available = attn_data is not None
    mdk_attention_prs: list[dict[str, Any]] = []
    mdk_attention_total = 0
    mdk_attention_cr_total = 0
    mdk_attention_stale_total = 0
    mdk_attention_truncated = False
    if attn_data is None:
        warnings.append("GitHub MDK attention-PR GraphQL query failed.")
    else:
        cr_block = attn_data.get("changesRequested") or {}
        st_block = attn_data.get("staleOpen") or {}
        cr_nodes = [n for n in (cr_block.get("nodes") or []) if isinstance(n, dict) and n.get("number") is not None]
        st_nodes = [n for n in (st_block.get("nodes") or []) if isinstance(n, dict) and n.get("number") is not None]
        cr_pr_nums = {int(pr["number"]) for pr in cr_nodes}
        cr_total = cr_block.get("issueCount") if isinstance(cr_block.get("issueCount"), int) else len(cr_nodes)
        st_total = st_block.get("issueCount") if isinstance(st_block.get("issueCount"), int) else len(st_nodes)
        mdk_attention_cr_total = cr_total
        mdk_attention_stale_total = st_total
        if cr_total > len(cr_nodes) or st_total > len(st_nodes):
            mdk_attention_truncated = True

        seen_pr_nums: dict[int, dict[str, Any]] = {}
        stale_cutoff = now - timedelta(hours=STALE_PR_HOURS)
        for pr in cr_nodes + st_nodes:
            num = int(pr["number"])
            if num in seen_pr_nums:
                continue
            labels = _extract_labels(pr)
            decision = pr.get("reviewDecision")
            created_at = parse_iso_utc(pr.get("createdAt"))
            reasons: list[str] = []
            # Under zero-required-approvals repos, reviewDecision can be null even when
            # `review:changes_requested` matched, so preserve cr_nodes membership directly.
            if num in cr_pr_nums or decision == "CHANGES_REQUESTED":
                reasons.append("datawav_advisory" if _only_datawav_requested_changes(pr) else "changes_requested")
            if any(lbl.lower() in ACTION_LABELS for lbl in labels):
                reasons.append("action_label")
            if created_at is not None and created_at <= stale_cutoff:
                age_h = int((now - created_at).total_seconds() // 3600)
                reasons.append(f"open_{age_h}h")
            if reasons:
                seen_pr_nums[num] = {
                    "number": num,
                    "title": pr.get("title", ""),
                    "reasons": reasons,
                    "url": pr.get("url"),
                }
        mdk_attention_prs = list(seen_pr_nums.values())
        mdk_attention_total = max(len(mdk_attention_prs), cr_total, st_total)

    active_tracking: list[dict[str, Any]] = []
    stale_tracking: list[dict[str, Any]] = []
    active_cutoff = now - timedelta(days=7)
    stale_track_cutoff = now - timedelta(days=STALE_TRACKING_DAYS)
    for issue in tracking_issues:
        upd = parse_iso_utc(issue.get("updatedAt"))
        if upd is not None and upd >= active_cutoff:
            active_tracking.append(issue)
        elif upd is not None and upd < stale_track_cutoff:
            stale_tracking.append(issue)

    active_tracking.sort(key=lambda x: str(x.get("updatedAt") or ""), reverse=True)
    stale_tracking.sort(key=lambda x: str(x.get("updatedAt") or ""))

    return {
        "mdk_velocity": summarize_mdk_merged_prs(mdk_merged_prs, now, baseline_workflow=baseline_workflow),
        "mdk_merged_truncated": mdk_merged_truncated,
        "mdk_issue_burn": mdk_issue_burn,
        "ecosystem": ecosystem,
        "ecosystem_available": ecosystem_available,
        "action_queue": {
            "labeled_items": action_items,
            "labeled_items_total": action_items_total if action_items_total is not None else len(action_items),
            "labeled_items_truncated": action_items_truncated,
            "labeled_items_available": action_items_available,
            "mdk_attention_prs": mdk_attention_prs,
            "mdk_attention_total": mdk_attention_total,
            "mdk_attention_changes_requested_total": mdk_attention_cr_total,
            "mdk_attention_stale_total": mdk_attention_stale_total,
            "mdk_attention_truncated": mdk_attention_truncated,
            "mdk_attention_available": mdk_attention_available,
            "rc_bump_prs": rc_bump_prs,
            "rc_bump_available": ecosystem_available,
            "active_tracking_issues": active_tracking,
            "stale_tracking_issues": stale_tracking,
            "tracking_total": tracking_total if tracking_total is not None else len(tracking_issues),
            "tracking_truncated": tracking_truncated,
            "tracking_available": tracking_available,
        },
    }


def load_tier0b_proposals(path: Path, notes: list[str] | None = None) -> list[dict[str, Any]]:
    """Read append-only local Tier 0b architectural proposals JSONL.

    Latest record per normalized title wins, so a proposal can be resolved by
    appending a line with status 'approved', 'deferred', or 'rejected'. Missing
    files return [] without warnings.
    """
    if not path.exists():
        return []
    try:
        raw_lines = path.read_bytes().splitlines()
    except OSError as exc:
        if notes is not None:
            notes.append(f"could not read Tier 0b proposals file {path}: {exc}")
        return []

    latest_by_key: dict[str, dict[str, Any]] = {}
    malformed = 0
    for raw_line in raw_lines:
        try:
            stripped = raw_line.decode("utf-8").strip()
        except UnicodeDecodeError:
            malformed += 1
            continue
        if not stripped:
            continue
        try:
            obj = json.loads(stripped)
        except json.JSONDecodeError:
            malformed += 1
            continue
        if not isinstance(obj, dict):
            malformed += 1
            continue
        title = obj.get("title")
        if not isinstance(title, str) or not title.strip():
            malformed += 1
            continue
        key = title.strip().lower()
        score_raw = obj.get("score")
        score = (
            float(score_raw)
            if isinstance(score_raw, (int, float)) and not isinstance(score_raw, bool) and math.isfinite(score_raw)
            else 0.0
        )
        crates_raw = obj.get("crates")
        crates = [str(c).strip() for c in crates_raw if isinstance(c, str) and c.strip()] if isinstance(crates_raw, list) else []
        status_raw = obj.get("status")
        status = status_raw.strip().lower() if isinstance(status_raw, str) and status_raw.strip() else "proposed"
        latest_by_key[key] = {
            "created_at": str(obj.get("created_at") or "").strip(),
            "title": title.strip(),
            "lens": str(obj.get("lens") or "").strip(),
            "score": score,
            "crates": crates,
            "summary": str(obj.get("summary") or "").strip(),
            "status": status,
        }

    if malformed and notes is not None:
        notes.append(f"skipped {malformed} malformed line(s) in Tier 0b proposals file.")

    proposed = [item for item in latest_by_key.values() if item["status"] == "proposed"]
    proposed.sort(key=lambda item: (item["score"], item["created_at"]), reverse=True)
    return proposed


def compute_overall_status(
    git_meta: dict[str, Any],
    gh_data: dict[str, Any] | None,
    warnings: list[str] | None = None,
) -> tuple[str, list[str]]:
    tree = git_meta.get("tree_state")
    if isinstance(tree, dict) and isinstance(tree.get("state"), str) and tree["state"] != "green":
        return "RED", [f"tree-state is `{tree['state']}` ({tree.get('reason') or 'no reason'})"]

    missing: list[str] = []
    if not isinstance(tree, dict) or not isinstance(tree.get("state"), str):
        missing.append("`origin/tree-state` unavailable")
    lag = (git_meta.get("canary_branch") or {}).get("lag_commits")
    if not isinstance(lag, int):
        missing.append("`origin/canary` lag unavailable")
    if warnings:
        missing.append(f"{len(warnings)} collector warning(s)")
    if missing:
        return "UNKNOWN", ["incomplete telemetry: " + ", ".join(missing)]

    reasons: list[str] = []
    if lag > 0:
        reasons.append(f"`origin/canary` is {lag} commit(s) behind `origin/master`")

    w24 = (git_meta.get("canary_telemetry") or {}).get("window_24h") or {}
    total_24h = w24.get("total_runs") or 0
    green_24h = w24.get("green_runs") or 0
    failed_24h = max(0, total_24h - green_24h)
    if w24.get("failing_tests"):
        top_test, top_cnt = w24["failing_tests"][0]
        reasons.append(f"Canary 24h failure: `{top_test}` ({top_cnt} run(s))")
    if w24.get("failed_steps"):
        top_step, step_cnt = w24["failed_steps"][0]
        reasons.append(f"Canary 24h failure: step `{top_step}` failed in {step_cnt}/{total_24h} run(s)")
    elif failed_24h > 0 and not w24.get("failing_tests"):
        reasons.append(f"Canary 24h failure: {failed_24h}/{total_24h} non-green run(s)")

    action_truncated_no_urgent = False
    if gh_data is not None:
        aq = gh_data.get("action_queue") or {}
        labeled = aq.get("labeled_items") or []
        urgent = [
            item
            for item in labeled
            if any(lbl.lower() in ("revert", "tree-fix", "escalation", "staff-arbiter") for lbl in item["labels"])
        ]
        if urgent:
            reasons.append(f"{len(urgent)} urgent escalation/revert item(s) open")
        elif aq.get("labeled_items_truncated"):
            action_truncated_no_urgent = True

    if reasons:
        return "YELLOW", reasons
    if action_truncated_no_urgent:
        return "UNKNOWN", ["incomplete telemetry: action-queue search truncated with no urgent items in sample"]
    if gh_data is None:
        return "GREEN", ["tree-state green, canary caught up, no 24h Canary failures (GitHub checks skipped)"]
    return "GREEN", ["tree-state green, canary caught up, no 24h Canary failures or urgent escalations"]


def _render_tier0b_lines(tier0b: list[dict[str, Any]]) -> list[str]:
    out: list[str] = []
    shown = tier0b[:10]
    for prop in shown:
        score_txt = f"score {prop['score']:g}" if prop.get("score") else "unscored"
        crates_txt = f", crates: {', '.join(prop['crates'])}" if prop.get("crates") else ""
        lens_txt = f", lens: {prop['lens']}" if prop.get("lens") else ""
        summary_txt = f" — {prop['summary']}" if prop.get("summary") else ""
        out.append(f"- **{prop['title']}** ({score_txt}{lens_txt}{crates_txt}){summary_txt}")
    if len(tier0b) > len(shown):
        out.append(f"- *… showing {len(shown)} of {len(tier0b)} proposed item(s).*")
    return out


def render_markdown(report: dict[str, Any]) -> str:
    now_str = report["generated_at"]
    git_meta = report["git"]
    gh_data = report.get("github")
    warnings = report.get("warnings") or []
    status, status_reasons = compute_overall_status(git_meta, gh_data, warnings)

    lines: list[str] = [
        f"# MDK Morning Digest — {now_str[:10]}",
        "",
        f"**Overall Status: `{status}`** — {'; '.join(status_reasons)}",
        f"*(Generated `{now_str}`)*",
        "",
        "## 1. Canary, Tree & RC Health",
        "",
    ]

    tree = git_meta.get("tree_state") or {}
    canary = git_meta.get("canary_branch") or {}
    telem = git_meta.get("canary_telemetry") or {}
    w24 = telem.get("window_24h") or {}
    w7 = telem.get("window_7d") or {}
    rc = git_meta.get("latest_rc")

    lines.append(
        f"- **Tree state:** `{tree.get('state', 'unknown')}`"
        + (f" — {tree['reason']} (`{tree.get('updated_at', '')}`)" if tree.get("reason") else "")
    )
    if canary.get("canary_sha") and canary.get("master_sha"):
        lag_text = f"{canary['lag_commits']} commit(s) behind" if canary.get("lag_commits") is not None else "lag n/a"
        age_text = f", canary tip {canary['canary_age_hours']}h old" if canary.get("canary_age_hours") is not None else ""
        lines.append(
            f"- **Branch lag:** `origin/canary` `{canary['canary_sha']}` vs `origin/master` `{canary['master_sha']}` "
            f"({lag_text}{age_text})"
        )
    if rc:
        since_txt = (
            f", {rc['commits_on_canary_since_rc']} commit(s) on canary since RC"
            if rc.get("commits_on_canary_since_rc") is not None
            else ""
        )
        lines.append(
            f"- **Latest RC:** `{rc.get('version')}` (`{rc.get('date')}`, impact `{rc.get('impact')}`, "
            f"source `{rc.get('source_sha')}`{since_txt})"
        )

    def _fmt_canary_win(w: dict[str, Any]) -> str:
        if not w.get("total_runs"):
            return "no runs recorded"
        pct = f"{w['green_pct']}%" if w.get("green_pct") is not None else "n/a"
        dur = format_duration(w.get("p50_duration_secs"))
        steps = w.get("step_p50_secs") or {}
        step_bits = ", ".join(f"{k}={format_duration(v)}" for k, v in steps.items())
        return (
            f"{w['green_runs']}/{w['total_runs']} green ({pct}), p50 {dur}"
            + (f" [{step_bits}]" if step_bits else "")
        )

    lines.append(f"- **Canary 24h:** {_fmt_canary_win(w24)}")
    lines.append(f"- **Canary 7d:** {_fmt_canary_win(w7)}")

    rust_loc = telem.get("rust_loc")
    if rust_loc:
        delta_txt = ""
        if rust_loc.get("delta_7d_total") is not None:
            sign = "+" if rust_loc["delta_7d_total"] >= 0 else ""
            delta_txt = f" (7d delta: {sign}{rust_loc['delta_7d_total']:,})"
        lines.append(
            f"- **Rust LOC:** {rust_loc['total']:,} total "
            f"({rust_loc['other']:,} prod / {rust_loc['test']:,} test){delta_txt}"
        )

    if w24.get("failed_steps"):
        lines.append("- **Failed Canary steps (24h)**")
        for step, count in w24["failed_steps"]:
            lines.append(f"  - `{step}` — failed in {count} run(s)")

    if w24.get("failing_tests"):
        lines.append("- **Failing Canary tests (24h)** — run `just flake-report` for the full ranking")
        for test_name, count in w24["failing_tests"]:
            tag = " [recurring]" if count >= 2 else ""
            lines.append(f"  - `{test_name}` — failed in {count} run(s){tag}")

    if gh_data:
        vel = gh_data.get("mdk_velocity") or {}
        v24 = vel.get("window_24h") or {}
        v7 = vel.get("window_7d") or {}
        burn = gh_data.get("mdk_issue_burn") or {}

        lines.extend(["", "## 2. MDK Vital Signs (24h vs 7d)", ""])
        lines.append("| Metric | 24h | 7d |")
        lines.append("| --- | --- | --- |")

        def _tier_str(v: dict[str, Any]) -> str:
            t = v.get("by_tier") or {}
            return (
                f"{v.get('merged_count', 0)} (0a:{t.get('0a', 0)} / 0b:{t.get('0b', 0)} / "
                f"1:{t.get('1', 0)} / untagged:{t.get('untagged', 0)})"
            )

        def _loc_str(v: dict[str, Any]) -> str:
            net = v.get("net_loc", 0)
            sign = "+" if net >= 0 else ""
            return f"{sign}{net:,} (`+{v.get('additions', 0):,}` / `-{v.get('deletions', 0):,}`)"

        def _metrics_str(v: dict[str, Any]) -> str:
            if not v.get("metrics_count"):
                return "n/a (0 PRs)"
            merged_n = v.get("merged_count") or 0
            mc = v.get("measured_counts") or {}
            parts_m = [
                f"build={format_duration(v.get('p50_build_secs'))} ({mc.get('build_secs', 0)}/{merged_n})",
                f"test={format_duration(v.get('p50_test_secs'))} ({mc.get('test_secs', 0)}/{merged_n})",
                f"review={format_duration(v.get('p50_review_secs'))} ({mc.get('review_secs', 0)}/{merged_n})",
                f"total={format_duration(v.get('p50_total_secs'))}/{format_duration(v.get('p95_total_secs'))} ({mc.get('total_secs', 0)}/{merged_n})",
            ]
            rounds = v.get("p50_review_rounds")
            rounds_txt = f"{rounds:g}" if rounds is not None else "n/a"
            return f"{v['metrics_count']}/{merged_n} PRs (rounds p50={rounds_txt}; " + ", ".join(parts_m) + ")"

        lines.append(f"| Merged PRs (by tier) | {_tier_str(v24)} | {_tier_str(v7)} |")
        lines.append(
            f"| Revert rate | {v24.get('revert_count', 0)} ({v24.get('revert_pct', 0.0)}%) "
            f"| {v7.get('revert_count', 0)} ({v7.get('revert_pct', 0.0)}%) |"
        )
        lines.append(f"| Net PR LOC delta | {_loc_str(v24)} | {_loc_str(v7)} |")
        lines.append(f"| Local `mdk-metrics` p50/p95 | {_metrics_str(v24)} | {_metrics_str(v7)} |")
        o24, c24 = burn.get("opened_24h"), burn.get("closed_24h")
        o7, c7 = burn.get("opened_7d"), burn.get("closed_7d")
        lines.append(
            f"| Issue burn (opened / closed) | {o24 if o24 is not None else 'n/a'} / "
            f"{c24 if c24 is not None else 'n/a'} | {o7 if o7 is not None else 'n/a'} / "
            f"{c7 if c7 is not None else 'n/a'} (open: {burn.get('open_total', 'n/a')}) |"
        )
        if gh_data.get("mdk_merged_truncated"):
            lines.append("")
            lines.append(f"*Note: MDK 7d merged-PR sample capped at {DEFAULT_MAX_MERGED_PRS} PRs.*")

        wf7 = (v7.get("workflow") or {})
        wf7_ov = wf7.get("overall") or {}
        wf_cmp = vel.get("workflow_comparison") or {}
        if wf7_ov.get("total_changes"):
            wm = wf7_ov.get("metrics") or {}
            wflags = ", ".join(wf7_ov.get("quality_flags") or []) or "ok"
            tp7 = wf7_ov.get("throughput_changes_per_hour")
            tp24 = ((v24.get("workflow") or {}).get("overall") or {}).get("throughput_changes_per_hour")
            tp_txt = f"24h={tp24:.2f}/h, 7d={tp7:.2f}/h" if (tp24 is not None and tp7 is not None) else "n/a"
            lines.extend(["", "### Agent Workflow Telemetry, Cohorts & Regressions (7d)", ""])
            lines.append(
                f"- **Coverage & throughput:** {wf7_ov.get('metrics_count', 0)}/{wf7_ov.get('total_changes', 0)} PRs "
                f"({wf7_ov.get('metrics_coverage_pct', 0.0):.1f}%), throughput {tp_txt}, quality `{wflags}`"
            )
            res_bits = [
                f"CPU/change={workflow_metrics.format_p50_p95(wm.get('spent_cpu_secs') or {}, unit='cpu')}",
                f"peak mem={workflow_metrics.format_p50_p95(wm.get('peak_mem_mib') or {}, unit='mib')}",
                f"target growth={workflow_metrics.format_p50_p95(wm.get('target_growth_mib') or {}, unit='mib')}",
                f"target GiB-h={workflow_metrics.format_p50_p95(wm.get('target_gib_hours') or {}, unit='gibh')}",
                f"queue={workflow_metrics.format_p50_p95(wm.get('queue_secs') or {}, unit='s')}",
            ]
            lines.append("- **Resources (p50 / p95):** " + "; ".join(res_bits))
            ret = wf7_ov.get("retries") or {}
            if ret.get("measured"):
                lines.append(
                    f"- **Retries & interruptions:** {ret.get('total_retries', 0)} retries across "
                    f"{ret.get('changes_with_retries', 0)}/{ret['measured']} measured PRs "
                    f"({ret.get('retry_rate_pct', 0.0):.1f}%), "
                    f"{ret.get('total_interrupted', 0)} interrupted, "
                    f"{ret.get('total_failed_attempts', 0)} failed attempts"
                )
            cohorts = wf7.get("cohorts") or {}
            if cohorts:
                lines.extend([
                    "",
                    "| Cohort (`workload / conc / cache`) | n | Elapsed p50 / p95 | Test p50 / p95 | CPU p50 | Flags |",
                    "| --- | ---: | --- | --- | --- | --- |",
                ])
                for clabel, cinfo in cohorts.items():
                    cm = cinfo.get("metrics") or {}
                    cflags = ", ".join(cinfo.get("quality_flags") or []) or "ok"
                    cpu_d = cm.get("spent_cpu_secs") or {}
                    cpu_s = f"{cpu_d['p50']:.0f}s" if cpu_d.get("p50") is not None else "n/a"
                    el_d = cm.get("total_secs") or {}
                    if not el_d.get("measured") and (cm.get("local_elapsed_secs") or {}).get("measured"):
                        el_d = cm["local_elapsed_secs"]
                        el_txt = f"{workflow_metrics.format_p50_p95(el_d, unit='s')} [local]"
                    else:
                        el_txt = workflow_metrics.format_p50_p95(el_d, unit="s")
                    lines.append(
                        f"| `{clabel}` | {cinfo.get('total_changes', 0)} | "
                        f"{el_txt} | "
                        f"{workflow_metrics.format_p50_p95(cm.get('test_secs') or {}, unit='s')} | "
                        f"{cpu_s} | `{cflags}` |"
                    )
            if wf_cmp:
                src = wf_cmp.get("baseline_source", "prior_6d")
                ov_cmp = wf_cmp.get("overall") or {}
                incomp = bool(ov_cmp.get("incomparable_cohorts"))
                ta = ov_cmp.get("target_assessment") or {}
                el = ta.get("elapsed") or {}
                cp = ta.get("cpu") or {}
                el_dp = f"{el['delta_pct']:+.1f}%" if el.get("delta_pct") is not None else "n/a"
                cp_dp = f"{cp['delta_pct']:+.1f}%" if cp.get("delta_pct") is not None else "n/a"
                el_incomp = bool(el.get("incomparable_cohorts")) or (incomp and not el.get("matched_cohorts"))
                cp_incomp = bool(cp.get("incomparable_cohorts")) or (incomp and not cp.get("matched_cohorts"))
                el_note = (
                    " [incomparable cohorts]"
                    if (el_incomp and el.get("status") == "insufficient_data")
                    else (" [baseline-weighted avg of matched cohort p50s]" if el.get("aggregation") == "baseline_weighted_cohort_p50" else "")
                )
                cp_note = (
                    " [incomparable cohorts]"
                    if (cp_incomp and cp.get("status") == "insufficient_data")
                    else (" [baseline-weighted avg of matched cohort p50s]" if cp.get("aggregation") == "baseline_weighted_cohort_p50" else "")
                )
                tgt_pct = el.get("target_delta_pct")
                tgt_txt = f"{tgt_pct:g}% p50 goal" if isinstance(tgt_pct, (int, float)) else "-30% p50 goal"
                lines.append(
                    f"- **Target vs `{src}` ({tgt_txt}):** elapsed (`{el.get('metric')}`) `{el.get('status')}` ({el_dp}){el_note}, "
                    f"CPU (`{cp.get('metric')}`) `{cp.get('status')}` ({cp_dp}){cp_note}"
                )
                regs = wf_cmp.get("regressions") or []
                if regs:
                    lines.append("- **Workflow regressions flagged:**")
                    for reg in regs[:8]:
                        ntag = " [noisy/small cohort]" if reg.get("noisy_cohort") else ""
                        lines.append(
                            f"  - `{reg['cohort']}` `{reg['metric']}` {reg['stat']}: {reg['baseline']} -> {reg['current']} "
                            f"({reg['delta_pct']:+.1f}%, n={reg['baseline_n']}->{reg['current_n']}){ntag}"
                        )
                shifts = wf_cmp.get("cost_shifts") or []
                if shifts:
                    lines.append("- **Phase cost shifts:**")
                    for sh in shifts[:5]:
                        imp = ", ".join(f"{x['metric']} ({x['delta_pct']:+.1f}%)" for x in sh["improved"])
                        rg = ", ".join(f"{x['metric']} ({x['delta_pct']:+.1f}%)" for x in sh["regressed"])
                        lines.append(f"  - `{sh['cohort']}`: improved [{imp}] while regressed [{rg}]")

        lines.extend(["", "## 3. Ecosystem Pulse", ""])
        lines.append("| Repo | Role | Merged 24h | Merged 7d | Open PRs (RC bumps) | Open Issues (7d + / -) | Notes |")
        lines.append("| --- | --- | ---: | ---: | ---: | ---: | --- |")
        for row in gh_data.get("ecosystem") or []:
            rc_note = f" ({row['rc_bump_prs']} RC)" if row.get("rc_bump_prs") else ""
            burn_cell = (
                f"{row['open_issues']} (+{row['opened_7d']}/-{row['closed_7d']})"
                if row.get("open_issues") is not None
                else "n/a"
            )
            note = row.get("canonical_note") or ""
            lines.append(
                f"| `{row['repo']}` | {row['role']} | {row.get('merged_24h', 'n/a')} | "
                f"{row.get('merged_7d', 'n/a')} | {row.get('open_prs', 'n/a')}{rc_note} | {burn_cell} | {note} |"
            )

        aq = gh_data.get("action_queue") or {}
        lines.extend(["", "## 4. Today's Action Queue", ""])

        tier0b = report.get("tier0b_proposals") or []
        if tier0b:
            lines.append("### Tier 0b Architectural Proposals (Private Queue)")
            lines.extend(_render_tier0b_lines(tier0b))
            lines.append("")

        labeled = aq.get("labeled_items") or []
        labeled_total = aq.get("labeled_items_total", len(labeled))
        lines.append("### Proposals, Decisions & Escalations")
        if not aq.get("labeled_items_available", True):
            lines.append("- Unavailable (GitHub action-queue query failed).")
        elif labeled:
            shown_l = labeled[:15]
            for item in shown_l:
                lbls = ", ".join(f"`{l}`" for l in item["labels"])
                kind = "PR" if item.get("is_pr") else "Issue"
                lines.append(f"- [{item['repo']}#{item['number']}]({item['url']}) ({kind}, {lbls}): {item['title']}")
            if labeled_total > len(shown_l) or aq.get("labeled_items_truncated"):
                lines.append(f"- *… showing {len(shown_l)} of {labeled_total} matching item(s).*")
        else:
            lines.append("- None open.")

        rc_prs = aq.get("rc_bump_prs") or []
        lines.extend(["", "### Downstream RC-Bump PRs"])
        if not aq.get("rc_bump_available", True):
            lines.append("- Unavailable (GitHub ecosystem pulse query failed).")
        elif rc_prs:
            for pr in rc_prs:
                draft = " [draft]" if pr.get("isDraft") else ""
                lines.append(f"- [{pr['repo']}#{pr['number']}]({pr['url']}){draft}: {pr['title']}")
        else:
            lines.append("- None open.")

        attn_prs = aq.get("mdk_attention_prs") or []
        attn_total = aq.get("mdk_attention_total", len(attn_prs))
        lines.extend(["", "### MDK Open PRs Needing Attention (non-draft: changes requested or >48h)"])
        if not aq.get("mdk_attention_available", True):
            lines.append("- Unavailable (GitHub MDK attention-PR query failed).")
        elif attn_prs:
            shown_p = attn_prs[:10]
            for pr in shown_p:
                rs = ", ".join(pr["reasons"])
                lines.append(f"- [#{pr['number']}]({pr['url']}) ({rs}): {pr['title']}")
            if aq.get("mdk_attention_truncated"):
                cr_tot = aq.get("mdk_attention_changes_requested_total", 0)
                st_tot = aq.get("mdk_attention_stale_total", 0)
                lines.append(
                    f"- *… showing {len(shown_p)} of at least {attn_total} matching open PR(s) "
                    f"({cr_tot} changes-requested, {st_tot} stale >{STALE_PR_HOURS}h).*"
                )
            elif attn_total > len(shown_p):
                lines.append(f"- *… showing {len(shown_p)} of {attn_total} matching open PR(s).*")
        else:
            lines.append("- None.")

        active_tr = aq.get("active_tracking_issues") or []
        stale_tr = aq.get("stale_tracking_issues") or []
        lines.extend(["", "### MDK Tracking Issues"])
        if not aq.get("tracking_available", True):
            lines.append("- Unavailable (GitHub tracking-issues query failed).")
        else:
            lines.append(f"- **Active (updated <=7d):** {len(active_tr)}")
            for iss in active_tr[:8]:
                lines.append(f"  - [#{iss['number']}]({iss['url']}): {iss['title']}")
            if len(active_tr) > 8:
                lines.append(f"  - *… (+{len(active_tr) - 8} more)*")
            if stale_tr:
                shown_s = stale_tr[:8]
                stale_refs = ", ".join(f"[#{iss['number']}]({iss['url']})" for iss in shown_s)
                extra = f" … (+{len(stale_tr) - len(shown_s)} more)" if len(stale_tr) > len(shown_s) else ""
                lines.append(f"- **Untouched >{STALE_TRACKING_DAYS}d ({len(stale_tr)}):** {stale_refs}{extra}")
            if aq.get("tracking_truncated"):
                lines.append(
                    f"- *Note: tracking-issue sample capped at {DEFAULT_MAX_LIST_ITEMS} of "
                    f"{aq.get('tracking_total', 'many')} open tracking issues.*"
                )

    else:
        tier0b = report.get("tier0b_proposals") or []
        if tier0b:
            lines.extend(["", "## Tier 0b Architectural Proposals (Private Queue)", ""])
            lines.extend(_render_tier0b_lines(tier0b))

    notes = report.get("notes") or []
    if notes:
        lines.extend(["", "## Collector Notes", ""])
        for n in notes:
            lines.append(f"- {n}")

    if warnings:
        lines.extend(["", "## Collector Warnings", ""])
        for w in warnings:
            lines.append(f"- {w}")

    return "\n".join(lines) + "\n"


def build_report(
    repo_dir: Path,
    *,
    fetch: bool = False,
    skip_github: bool = False,
    now: datetime | None = None,
    proposals_file: Path | None = None,
    baseline_file: Path | None = None,
) -> dict[str, Any]:
    now_dt = now.astimezone(timezone.utc) if now else datetime.now(timezone.utc)
    warnings: list[str] = []
    notes: list[str] = []
    baseline_workflow: dict[str, Any] | None = None
    if baseline_file is not None:
        try:
            baseline_workflow = workflow_metrics.load_summary_file(baseline_file)
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            warnings.append(f"could not load baseline workflow report {baseline_file}: {exc}")
    if fetch:
        fetch_git_refs(repo_dir, warnings)
    git_meta = collect_git_metadata(repo_dir, now_dt, warnings)
    gh_data = None if skip_github else collect_github_data(
        now_dt, warnings, notes=notes, baseline_workflow=baseline_workflow
    )
    prop_path = proposals_file if proposals_file is not None else DEFAULT_PROPOSALS_PATH
    tier0b_proposals = load_tier0b_proposals(prop_path, notes=notes)
    return {
        "generated_at": now_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "git": git_meta,
        "github": gh_data,
        "tier0b_proposals": tier0b_proposals,
        "notes": notes,
        "warnings": warnings,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Generate the MDK & Marmot Ecosystem Morning Digest.")
    parser.add_argument("--repo-dir", type=Path, default=Path("."), help="Path to local MDK git checkout.")
    parser.add_argument("--fetch", action="store_true", help="Fetch origin master/canary/metadata refs first.")
    parser.add_argument("--skip-github", action="store_true", help="Skip GitHub GraphQL queries (git refs only).")
    parser.add_argument("--format", choices=("markdown", "json"), default="markdown", help="Output format.")
    parser.add_argument("--now", type=str, default=None, help="Override current UTC timestamp (ISO-8601).")
    parser.add_argument(
        "--proposals-file",
        type=Path,
        default=None,
        help=f"Optional local Tier 0b proposals JSONL path (default: {DEFAULT_PROPOSALS_PATH}).",
    )
    parser.add_argument(
        "--baseline",
        type=Path,
        default=None,
        help="Optional saved workflow_metrics or morning_digest JSON baseline for regression/target comparison.",
    )
    args = parser.parse_args(argv)

    now_dt: datetime | None = None
    if args.now:
        now_dt = parse_iso_utc(args.now)
        if now_dt is None:
            print(f"error: invalid --now timestamp: {args.now!r}", file=sys.stderr)
            return 2

    report = build_report(
        args.repo_dir,
        fetch=args.fetch,
        skip_github=args.skip_github,
        now=now_dt,
        proposals_file=args.proposals_file,
        baseline_file=args.baseline,
    )
    if args.format == "json":
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print(render_markdown(report), end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
