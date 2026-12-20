#!/usr/bin/env python3
"""Collect a lightweight, read-only Morning Digest for MDK and the Marmot ecosystem.

Reads local git metadata refs (`origin/tree-state`, `origin/canary`, `origin/master`,
`origin/flake-feed`, `origin/rc-meta`) and runs a small number of batched GitHub
GraphQL queries via `gh` across the ecosystem repositories listed in
`docs/product-constitution.md`. Emits concise Markdown (default) or JSON (`--format json`).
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

MDK_REPO = "marmot-protocol/mdk"

METRICS_RE = re.compile(r"<!--\s*mdk-metrics:\s*(\{.*?\})\s*-->", re.DOTALL)
RC_BUMP_RE = re.compile(
    r"\b(?:mdk|marmotkit|marmot[-_ ]?c)\b.*\b(?:\d+\.\d+\.\d+(?:-rc\.\d+)?|rc\.\d+|bump|upgrade|update)\b"
    r"|\bbump\b.*\b(?:mdk|marmotkit|marmot[-_ ]?c)\b"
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

KNOWN_TIERS = ("0a", "0b", "1")
DEFAULT_MAX_MERGED_PRS = 500
STALE_PR_HOURS = 48
STALE_TRACKING_DAYS = 14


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
    if not body:
        return None
    match = METRICS_RE.search(body)
    if not match:
        return None
    try:
        parsed = json.loads(match.group(1))
    except json.JSONDecodeError:
        return None
    if not isinstance(parsed, dict):
        return None

    out: dict[str, Any] = {}
    tier_raw = parsed.get("tier")
    if isinstance(tier_raw, str):
        norm = tier_raw.strip().lower()
        if norm in KNOWN_TIERS:
            out["tier"] = norm
    for num_key in ("build_secs", "test_secs", "review_secs", "total_secs", "review_rounds"):
        val = parsed.get(num_key)
        if isinstance(val, (int, float)) and not isinstance(val, bool) and math.isfinite(val) and val >= 0:
            out[num_key] = float(val) if num_key.endswith("_secs") else int(val)
    return out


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
                if isinstance(failed_cnt, int) and failed_cnt > 0:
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
        "recurring_failures": failing_tests.most_common(5),
    }


def summarize_flake_feed(feed_doc: dict[str, Any] | None, now: datetime) -> dict[str, Any]:
    runs = feed_doc.get("runs", []) if isinstance(feed_doc, dict) else []
    if not isinstance(runs, list):
        runs = []

    cutoff_24h = now - timedelta(hours=24)
    cutoff_7d = now - timedelta(days=7)

    win_24h = _summarize_canary_window(runs, cutoff_24h)
    win_7d = _summarize_canary_window(runs, cutoff_7d)

    loc_points: list[tuple[datetime, int, int]] = []
    for run in runs:
        ts = parse_iso_utc(run.get("created_at"))
        rl = run.get("rust_lines")
        if ts is None or not isinstance(rl, dict):
            continue
        other = rl.get("other")
        test = rl.get("test")
        if isinstance(other, int) and isinstance(test, int):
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
        "total_recorded_runs": len(runs),
        "window_24h": win_24h,
        "window_7d": win_7d,
        "rust_loc": rust_loc,
    }


def summarize_mdk_merged_prs(prs: list[dict[str, Any]], now: datetime) -> dict[str, Any]:
    cutoff_24h = now - timedelta(hours=24)
    cutoff_7d = now - timedelta(days=7)

    def summarize(cutoff: datetime) -> dict[str, Any]:
        by_tier: dict[str, int] = {"0a": 0, "0b": 0, "1": 0, "untagged": 0}
        reverts = 0
        additions = 0
        deletions = 0
        build_vals: list[float] = []
        test_vals: list[float] = []
        review_sec_vals: list[float] = []
        total_vals: list[float] = []
        round_vals: list[int] = []
        metrics_count = 0
        total = 0

        for pr in prs:
            merged_at = parse_iso_utc(pr.get("mergedAt"))
            if merged_at is None or merged_at < cutoff:
                continue
            total += 1
            labels = _extract_labels(pr)
            if is_revert_pr(pr.get("title"), labels):
                reverts += 1
            add = pr.get("additions")
            dele = pr.get("deletions")
            if isinstance(add, int):
                additions += add
            if isinstance(dele, int):
                deletions += dele

            metrics = parse_mdk_metrics(pr.get("body"))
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
            "p50_test_secs": median_or_none(test_vals),
            "p50_review_secs": median_or_none(review_sec_vals),
            "p50_total_secs": median_or_none(total_vals),
            "p50_review_rounds": median_or_none(round_vals),
            "measured_counts": {
                "build_secs": len(build_vals),
                "test_secs": len(test_vals),
                "review_secs": len(review_sec_vals),
                "total_secs": len(total_vals),
                "review_rounds": len(round_vals),
            },
        }

    return {
        "window_24h": summarize(cutoff_24h),
        "window_7d": summarize(cutoff_7d),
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
    return parsed if isinstance(parsed, dict) else None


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
    rc_m, m_sha, _ = _run_cmd(["git", "-C", str(repo_dir), "rev-parse", "--short=9", "origin/master"])
    rc_c, c_sha, _ = _run_cmd(["git", "-C", str(repo_dir), "rev-parse", "--short=9", "origin/canary"])
    if rc_m == 0:
        canary_info["master_sha"] = m_sha.strip()
    if rc_c == 0:
        canary_info["canary_sha"] = c_sha.strip()
    if rc_m == 0 and rc_c == 0:
        rc_l, lag, _ = _run_cmd(["git", "-C", str(repo_dir), "rev-list", "--count", "origin/canary..origin/master"])
        if rc_l == 0 and lag.strip().isdigit():
            canary_info["lag_commits"] = int(lag.strip())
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
        if isinstance(source_sha, str) and source_sha:
            rc_cnt, cnt_out, _ = _run_cmd(
                ["git", "-C", str(repo_dir), "rev-list", "--count", f"{source_sha}..origin/canary"]
            )
            if rc_cnt == 0 and cnt_out.strip().isdigit():
                commits_since_rc = int(cnt_out.strip())
        rc_summary = {
            "version": rc_latest_raw.get("version"),
            "date": rc_latest_raw.get("date"),
            "impact": rc_latest_raw.get("impact"),
            "source_sha": source_sha[:9] if isinstance(source_sha, str) else None,
            "commits_on_canary_since_rc": commits_since_rc,
        }

    return {
        "tree_state": tree_state,
        "canary_branch": canary_info,
        "canary_telemetry": summarize_flake_feed(flake_feed_raw, now),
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


def collect_github_data(now: datetime, warnings: list[str]) -> dict[str, Any]:
    since_24h = (now - timedelta(hours=24)).strftime("%Y-%m-%dT%H:%M:%SZ")
    since_7d = (now - timedelta(days=7)).strftime("%Y-%m-%dT%H:%M:%SZ")

    # Query 1: Ecosystem pulse across all 9 repos in one batched GraphQL request.
    parts: list[str] = []
    for idx, spec in enumerate(ECOSYSTEM_REPOS):
        parts.append(
            f"""
  r{idx}_repo: repository(owner: "{spec.owner}", name: "{spec.name}") {{
    openIssues: issues(states: OPEN) {{ totalCount }}
    openPrs: pullRequests(states: OPEN, first: 30, orderBy: {{field: UPDATED_AT, direction: DESC}}) {{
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
    ecosystem: list[dict[str, Any]] = []
    mdk_open_prs: list[dict[str, Any]] = []
    rc_bump_prs: list[dict[str, Any]] = []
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
            merged_24h = (pulse_data.get(f"r{idx}_m24") or {}).get("issueCount")
            merged_7d = (pulse_data.get(f"r{idx}_m7d") or {}).get("issueCount")
            opened_7d = (pulse_data.get(f"r{idx}_o7d") or {}).get("issueCount")
            closed_7d = (pulse_data.get(f"r{idx}_c7d") or {}).get("issueCount")

            repo_rc_prs: list[dict[str, Any]] = []
            for pr in open_pr_nodes:
                if not isinstance(pr, dict):
                    continue
                if spec.slug == MDK_REPO:
                    mdk_open_prs.append(pr)
                elif not spec.informational and is_rc_bump_pr(pr.get("title")):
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

    # Query 2: Paginated MDK merged PRs in last 7d (for tier/revert/LOC/mdk-metrics).
    mdk_merged_prs: list[dict[str, Any]] = []
    truncated = False
    cursor: str | None = None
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
    search_q = f"repo:{MDK_REPO} is:pr is:merged merged:>={since_7d}"
    while len(mdk_merged_prs) < DEFAULT_MAX_MERGED_PRS:
        data = _gh_graphql(merged_query, {"q": search_q, "cursor": cursor})
        if data is None:
            warnings.append("GitHub MDK merged-PR GraphQL query failed.")
            break
        block = data.get("search") or {}
        nodes = block.get("nodes") or []
        for node in nodes:
            if isinstance(node, dict) and node.get("number") is not None:
                mdk_merged_prs.append(node)
        page_info = block.get("pageInfo") or {}
        if page_info.get("hasNextPage") and page_info.get("endCursor"):
            cursor = str(page_info["endCursor"])
            if len(mdk_merged_prs) >= DEFAULT_MAX_MERGED_PRS:
                truncated = True
                break
        else:
            break

    # Query 3: Action queue (decision/escalation items across org + MDK tracking issues).
    label_terms = ",".join(ACTION_LABELS)
    action_query = f"""
query {{
  actionItems: search(type: ISSUE, query: "org:marmot-protocol is:open label:{label_terms}", first: 30) {{
    issueCount
    nodes {{
      ... on Issue {{
        number title updatedAt url
        repository {{ nameWithOwner }}
        labels(first: 10) {{ nodes {{ name }} }}
      }}
      ... on PullRequest {{
        number title isDraft updatedAt url
        repository {{ nameWithOwner }}
        labels(first: 10) {{ nodes {{ name }} }}
      }}
    }}
  }}
  trackingIssues: repository(owner: "marmot-protocol", name: "mdk") {{
    issues(states: OPEN, labels: ["tracking-issue"], first: 30, orderBy: {{field: UPDATED_AT, direction: DESC}}) {{
      totalCount
      nodes {{ number title updatedAt url }}
    }}
  }}
}}
"""
    action_data = _gh_graphql(action_query)
    action_items: list[dict[str, Any]] = []
    tracking_issues: list[dict[str, Any]] = []
    if action_data is None:
        warnings.append("GitHub action-queue GraphQL query failed.")
    else:
        for node in (action_data.get("actionItems") or {}).get("nodes") or []:
            if not isinstance(node, dict) or node.get("number") is None:
                continue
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
        t_block = (action_data.get("trackingIssues") or {}).get("issues") or {}
        for node in t_block.get("nodes") or []:
            if isinstance(node, dict) and node.get("number") is not None:
                tracking_issues.append(node)

    # Identify MDK open PRs needing review / stuck >48h.
    stale_cutoff = now - timedelta(hours=STALE_PR_HOURS)
    mdk_attention_prs: list[dict[str, Any]] = []
    for pr in mdk_open_prs:
        if pr.get("isDraft"):
            continue
        labels = _extract_labels(pr)
        decision = pr.get("reviewDecision")
        created_at = parse_iso_utc(pr.get("createdAt"))
        reasons: list[str] = []
        if decision == "CHANGES_REQUESTED":
            reasons.append("changes_requested")
        if any(lbl.lower() in ACTION_LABELS for lbl in labels):
            reasons.append("action_label")
        if created_at is not None and created_at < stale_cutoff:
            age_h = int((now - created_at).total_seconds() // 3600)
            reasons.append(f"open_{age_h}h")
        if reasons:
            mdk_attention_prs.append(
                {
                    "number": pr.get("number"),
                    "title": pr.get("title", ""),
                    "reasons": reasons,
                    "url": pr.get("url"),
                }
            )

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

    return {
        "mdk_velocity": summarize_mdk_merged_prs(mdk_merged_prs, now),
        "mdk_merged_truncated": truncated,
        "mdk_issue_burn": mdk_issue_burn,
        "ecosystem": ecosystem,
        "action_queue": {
            "labeled_items": action_items,
            "mdk_attention_prs": mdk_attention_prs[:10],
            "rc_bump_prs": rc_bump_prs,
            "active_tracking_issues": active_tracking,
            "stale_tracking_issues": stale_tracking,
        },
    }


def compute_overall_status(git_meta: dict[str, Any], gh_data: dict[str, Any] | None) -> tuple[str, list[str]]:
    reasons: list[str] = []
    tree = git_meta.get("tree_state")
    if isinstance(tree, dict) and tree.get("state") != "green":
        reasons.append(f"tree-state is `{tree.get('state')}` ({tree.get('reason') or 'no reason'})")
        return "RED", reasons

    lag = (git_meta.get("canary_branch") or {}).get("lag_commits")
    if isinstance(lag, int) and lag > 0:
        reasons.append(f"`origin/canary` is {lag} commit(s) behind `origin/master`")

    w24 = (git_meta.get("canary_telemetry") or {}).get("window_24h") or {}
    if w24.get("recurring_failures"):
        top_test, top_cnt = w24["recurring_failures"][0]
        reasons.append(f"Canary 24h failure: `{top_test}` ({top_cnt} run(s))")

    if gh_data:
        labeled = (gh_data.get("action_queue") or {}).get("labeled_items") or []
        urgent = [
            item
            for item in labeled
            if any(lbl.lower() in ("revert", "tree-fix", "escalation", "staff-arbiter") for lbl in item["labels"])
        ]
        if urgent:
            reasons.append(f"{len(urgent)} urgent escalation/revert item(s) open")

    if reasons:
        return "YELLOW", reasons
    return "GREEN", ["tree-state green, canary caught up, no recurring failures or urgent escalations"]


def render_markdown(report: dict[str, Any]) -> str:
    now_str = report["generated_at"]
    git_meta = report["git"]
    gh_data = report.get("github")
    warnings = report.get("warnings") or []
    status, status_reasons = compute_overall_status(git_meta, gh_data)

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

    if w24.get("recurring_failures"):
        lines.append("- **Recurring Canary failures (24h):**")
        for test_name, count in w24["recurring_failures"]:
            lines.append(f"  - `{test_name}` — failed in {count} run(s) (see `#3351`)")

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
            return f"{v.get('merged_count', 0)} (0a:{t.get('0a',0)} / 0b:{t.get('0b',0)} / 1:{t.get('1',0)} / untagged:{t.get('untagged',0)})"

        def _loc_str(v: dict[str, Any]) -> str:
            net = v.get("net_loc", 0)
            sign = "+" if net >= 0 else ""
            return f"{sign}{net:,} (`+{v.get('additions', 0):,}` / `-{v.get('deletions', 0):,}`)"

        def _metrics_str(v: dict[str, Any]) -> str:
            if not v.get("metrics_count"):
                return "n/a (0 PRs)"
            parts_m = [
                f"build={format_duration(v.get('p50_build_secs'))}",
                f"test={format_duration(v.get('p50_test_secs'))}",
                f"review={format_duration(v.get('p50_review_secs'))}",
                f"total={format_duration(v.get('p50_total_secs'))}",
            ]
            rounds = v.get("p50_review_rounds")
            rounds_txt = f"{rounds:g}" if rounds is not None else "n/a"
            return f"{v['metrics_count']} PRs (rounds p50={rounds_txt}; " + ", ".join(parts_m) + ")"

        lines.append(f"| Merged PRs (by tier) | {_tier_str(v24)} | {_tier_str(v7)} |")
        lines.append(
            f"| Revert rate | {v24.get('revert_count', 0)} ({v24.get('revert_pct', 0.0)}%) "
            f"| {v7.get('revert_count', 0)} ({v7.get('revert_pct', 0.0)}%) |"
        )
        lines.append(f"| Net PR LOC delta | {_loc_str(v24)} | {_loc_str(v7)} |")
        lines.append(f"| Local `mdk-metrics` p50 | {_metrics_str(v24)} | {_metrics_str(v7)} |")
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

        labeled = aq.get("labeled_items") or []
        lines.append("### Proposals, Decisions & Escalations")
        if labeled:
            for item in labeled[:15]:
                lbls = ", ".join(f"`{l}`" for l in item["labels"])
                kind = "PR" if item.get("is_pr") else "Issue"
                lines.append(f"- [{item['repo']}#{item['number']}]({item['url']}) ({kind}, {lbls}): {item['title']}")
        else:
            lines.append("- None open.")

        rc_prs = aq.get("rc_bump_prs") or []
        lines.extend(["", "### Downstream RC-Bump PRs"])
        if rc_prs:
            for pr in rc_prs:
                draft = " [draft]" if pr.get("isDraft") else ""
                lines.append(f"- [{pr['repo']}#{pr['number']}]({pr['url']}){draft}: {pr['title']}")
        else:
            lines.append("- None open.")

        attn_prs = aq.get("mdk_attention_prs") or []
        lines.extend(["", "### MDK Open PRs Needing Attention (recent non-draft PRs: changes requested or >48h)"])
        if attn_prs:
            for pr in attn_prs:
                rs = ", ".join(pr["reasons"])
                lines.append(f"- [#{pr['number']}]({pr['url']}) ({rs}): {pr['title']}")
        else:
            lines.append("- None.")

        active_tr = aq.get("active_tracking_issues") or []
        stale_tr = aq.get("stale_tracking_issues") or []
        lines.extend(["", "### MDK Tracking Issues"])
        lines.append(f"- **Active (updated <=7d):** {len(active_tr)}")
        for iss in active_tr[:8]:
            lines.append(f"  - [#{iss['number']}]({iss['url']}): {iss['title']}")
        if stale_tr:
            shown = stale_tr[:8]
            stale_refs = ", ".join(f"[#{iss['number']}]({iss['url']})" for iss in shown)
            extra = f" … (+{len(stale_tr) - len(shown)} more)" if len(stale_tr) > len(shown) else ""
            lines.append(f"- **Untouched >{STALE_TRACKING_DAYS}d ({len(stale_tr)}):** {stale_refs}{extra}")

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
) -> dict[str, Any]:
    now_dt = now.astimezone(timezone.utc) if now else datetime.now(timezone.utc)
    warnings: list[str] = []
    if fetch:
        fetch_git_refs(repo_dir, warnings)
    git_meta = collect_git_metadata(repo_dir, now_dt, warnings)
    gh_data = None if skip_github else collect_github_data(now_dt, warnings)
    return {
        "generated_at": now_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "git": git_meta,
        "github": gh_data,
        "warnings": warnings,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Generate the MDK & Marmot Ecosystem Morning Digest.")
    parser.add_argument("--repo-dir", type=Path, default=Path("."), help="Path to local MDK git checkout.")
    parser.add_argument("--fetch", action="store_true", help="Fetch origin master/canary/metadata refs first.")
    parser.add_argument("--skip-github", action="store_true", help="Skip GitHub GraphQL queries (git refs only).")
    parser.add_argument("--format", choices=("markdown", "json"), default="markdown", help="Output format.")
    parser.add_argument("--now", type=str, default=None, help="Override current UTC timestamp (ISO-8601).")
    args = parser.parse_args(argv)

    now_dt: datetime | None = None
    if args.now:
        now_dt = parse_iso_utc(args.now)
        if now_dt is None:
            print(f"error: invalid --now timestamp: {args.now!r}", file=sys.stderr)
            return 2

    report = build_report(args.repo_dir, fetch=args.fetch, skip_github=args.skip_github, now=now_dt)
    if args.format == "json":
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print(render_markdown(report), end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
