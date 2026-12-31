#!/usr/bin/env python3
"""Shared end-to-end agent workflow metrics, cohort aggregation, and regression reporting.

Single source of truth for:
- `<!-- mdk-metrics: {...} -->` v1 (legacy) and v2 (extended) parsing & strict allowlist
  privacy sanitization (never emits paths, identifiers, env values, commands, or logs).
- Exact interval-union accounting across lifecycle phases (`plan`, `edit`, `verify`,
  `review`, `ci`, `merge`, `cleanup`, `queue`) so concurrent work and parallel review
  seats never double-count wall time.
- Explicit separation of confirmed passing verification time vs total spent time across
  retries, canceled/interrupted attempts, failed attempts, and superseded runs.
- Resource accounting (CPU per landed change, peak physical memory preferring PSS over
  summed RSS, target growth, peak size, lifetime, and GiB-hours).
- Cohort summaries (p50/p95, sample coverage, throughput, small/noisy cohort flags) and
  baseline comparison for #5339 target tracking (-30% median elapsed & CPU) and
  regression / phase cost-shifting detection.

Usage:
  python3 scripts/workflow_metrics.py report --input runs.jsonl [--window-hours 24] [--baseline base.json] [--format markdown|json]
  python3 scripts/workflow_metrics.py compare --baseline base.json --current cur.json [--format markdown|json]
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import math
from pathlib import Path
import re
import sys
from typing import Any

SCHEMA_VERSION = 2

METRICS_RE = re.compile(r"<!--\s*mdk-metrics:\s*(\{.*?\})\s*-->", re.DOTALL)
VERIFY_LOCK_WAIT_RE = re.compile(
    r"verify-lock\s*\([^)]*\):\s*acquired slot\s+\d+/\d+\s+after\s+([0-9]+(?:\.[0-9]+)?)s"
)
VERIFY_LOCK_WAITING_RE = re.compile(
    r"verify-lock\s*\([^)]*\):\s*all\s+\d+\s+slot\(s\).*waiting\.\.\."
)

KNOWN_TIERS = ("0a", "0b", "1")
KNOWN_WORKLOADS = (
    "app",
    "engine-storage",
    "transport-cli",
    "bindings",
    "leaf",
    "docs-scripts",
    "wide",
    "mixed",
    "unspecified",
)
KNOWN_CACHE_STATES = ("cold", "warm")
KNOWN_MEM_METRICS = ("pss", "maxrss")
LIFECYCLE_PHASES = ("plan", "edit", "verify", "review", "ci", "merge", "cleanup", "queue")
ACTIVE_PHASES = frozenset({"plan", "edit", "verify", "review", "merge", "cleanup"})
START_BOUNDARY_PHASES = frozenset({"plan", "edit"})
END_BOUNDARY_PHASES = frozenset({"merge", "cleanup"})

LEGACY_REQUIRED_KEYS = (
    "tier",
    "build_secs",
    "test_secs",
    "review_rounds",
    "review_secs",
    "total_secs",
)

# Strict schema allowlist for published `mdk-metrics` payloads.
# Every field is either a closed-set enum or a finite non-negative number.
INT_METRIC_KEYS = (
    "review_rounds",
    "concurrency",
    "retries",
    "interrupted",
    "failed_attempts",
    "resumed_steps",
    "peak_mem_mib",
    "target_peak_mib",
    "target_growth_mib",
    "target_lifetime_secs",
)
FLOAT_METRIC_KEYS = (
    "build_secs",
    "test_secs",
    "review_secs",
    "total_secs",
    "check_secs",
    "active_secs",
    "local_elapsed_secs",
    "queue_secs",
    "overlap_secs",
    "first_feedback_secs",
    "spent_wall_secs",
    "non_passing_wall_secs",
    "cpu_secs",
    "spent_cpu_secs",
    "target_gib_hours",
)
ENUM_METRIC_ALLOWED: dict[str, tuple[str, ...]] = {
    "tier": KNOWN_TIERS,
    "workload": KNOWN_WORKLOADS,
    "cache_state": KNOWN_CACHE_STATES,
    "mem_metric": KNOWN_MEM_METRICS,
}

# Workload crate groups matching MDK's crate architecture and #5339 test buckets.
APP_CRATES = frozenset({"marmot-app", "marmot-app-tests"})
ENGINE_STORAGE_CRATES = frozenset({"cgka-traits", "cgka-engine", "storage-sqlite", "marmot-session"})
TRANSPORT_CLI_CRATES = frozenset({
    "transport-nostr",
    "transport-nostr-adapter",
    "transport-nostr-peeler",
    "marmot-account",
    "marmot-pairing",
    "wn-cli",
})
BINDINGS_CRATES = frozenset({
    "marmot-uniffi",
    "marmot-uniffi-macros",
    "marmot-c",
    "marmot-c-bindgen",
    "marmot-ffi-runtime",
})
LEAF_CRATES = frozenset({
    "marmot-markdown",
    "fs-private",
    "media-store",
    "nostr-directory",
    "marmot-observability",
    "marmot-forensics",
})

# Cohort quality and regression defaults.
MIN_COHORT_SAMPLES = 5
MIN_REGRESSION_SAMPLES = 3
LOW_COVERAGE_PCT = 50.0
NOISY_P95_P50_RATIO = 2.5
DEFAULT_TARGET_REDUCTION_PCT = 30.0
DEFAULT_REGRESSION_THRESHOLD_PCT = 15.0

# Metrics summarized in cohort reports and checked for regressions.
SUMMARY_METRICS = (
    "total_secs",
    "local_elapsed_secs",
    "active_secs",
    "build_secs",
    "test_secs",
    "review_secs",
    "first_feedback_secs",
    "queue_secs",
    "spent_wall_secs",
    "non_passing_wall_secs",
    "cpu_secs",
    "spent_cpu_secs",
    "peak_mem_mib",
    "target_growth_mib",
    "target_peak_mib",
    "target_gib_hours",
    "target_lifetime_secs",
    "review_rounds",
)

REGRESSION_CHECK_METRICS: tuple[tuple[str, float], ...] = (
    ("total_secs", 10.0),
    ("local_elapsed_secs", 10.0),
    ("active_secs", 10.0),
    ("build_secs", 5.0),
    ("test_secs", 10.0),
    ("review_secs", 10.0),
    ("first_feedback_secs", 10.0),
    ("queue_secs", 5.0),
    ("spent_wall_secs", 10.0),
    ("spent_cpu_secs", 15.0),
    ("cpu_secs", 15.0),
    ("peak_mem_mib", 64.0),
    ("target_growth_mib", 64.0),
    ("target_gib_hours", 0.25),
)

PHASE_SHIFT_METRICS = (
    "build_secs",
    "test_secs",
    "review_secs",
    "queue_secs",
    "spent_wall_secs",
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


def _is_nonneg_number(val: Any) -> bool:
    return isinstance(val, (int, float)) and not isinstance(val, bool) and math.isfinite(val) and val >= 0


def _is_positive_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool) and val >= 1


def _to_epoch(raw: Any) -> float | None:
    if isinstance(raw, (int, float)) and not isinstance(raw, bool) and math.isfinite(raw):
        return float(raw)
    if isinstance(raw, str):
        dt = parse_iso_utc(raw)
        if dt is not None:
            return dt.timestamp()
    return None


def classify_workload(
    raw_changed_crates: list[str] | set[str],
    *,
    full: bool = False,
    has_shared_input: bool = False,
) -> str:
    """Map changed workspace crates and mode into a comparable workload cohort."""
    if full or has_shared_input:
        return "wide"
    crates = set(raw_changed_crates)
    if not crates:
        return "docs-scripts"
    if crates <= APP_CRATES:
        return "app"
    if crates <= ENGINE_STORAGE_CRATES:
        return "engine-storage"
    if crates <= TRANSPORT_CLI_CRATES:
        return "transport-cli"
    if crates <= BINDINGS_CRATES:
        return "bindings"
    if crates <= LEAF_CRATES:
        return "leaf"
    return "mixed"


def parse_verify_lock_queue_secs(log_text: str) -> float:
    """Sum `with_verify_lock.py` slot-wait seconds reported inside a step log."""
    total = 0.0
    for match in VERIFY_LOCK_WAIT_RE.finditer(log_text):
        with_val = float(match.group(1))
        if math.isfinite(with_val) and with_val >= 0:
            total += with_val
    return round(total, 3)


def merge_intervals(intervals: list[tuple[float, float]]) -> tuple[list[tuple[float, float]], float, float]:
    """Merge `[start, end]` intervals and return `(merged, union_secs, overlap_secs)`.

    Invalid intervals (`end < start` or non-finite endpoints) are ignored.
    `overlap_secs = max(0.0, raw_sum - union_secs)` quantifies deduplicated concurrent time.
    """
    valid: list[tuple[float, float]] = []
    raw_sum = 0.0
    for start, end in intervals:
        if not (math.isfinite(start) and math.isfinite(end)) or end < start:
            continue
        valid.append((float(start), float(end)))
        raw_sum += float(end) - float(start)
    if not valid:
        return [], 0.0, 0.0
    valid.sort(key=lambda pair: (pair[0], pair[1]))
    merged: list[tuple[float, float]] = [valid[0]]
    for start, end in valid[1:]:
        prev_start, prev_end = merged[-1]
        if start <= prev_end:
            if end > prev_end:
                merged[-1] = (prev_start, end)
        else:
            merged.append((start, end))
    union_secs = sum(end - start for start, end in merged)
    overlap_secs = max(0.0, raw_sum - union_secs)
    return merged, round(union_secs, 3), round(overlap_secs, 3)


def compute_target_stats(samples: list[tuple[float, int]]) -> dict[str, Any]:
    """Compute start/end/peak/growth MiB, lifetime seconds, and trapezoidal GiB-hours."""
    raw_valid = sorted(
        (
            (float(ts), int(size_bytes))
            for ts, size_bytes in samples
            if math.isfinite(ts) and isinstance(size_bytes, int) and not isinstance(size_bytes, bool) and size_bytes >= 0
        ),
        key=lambda item: item[0],
    )
    # Deduplicate identical `(ts, size_bytes)` observations so recording one measurement in
    # multiple journals cannot fabricate a second sample (`target_growth_mib: 0`).
    valid: list[tuple[float, int]] = []
    for pair in raw_valid:
        if not valid or valid[-1] != pair:
            valid.append(pair)
    if not valid:
        return {
            "target_start_mib": None,
            "target_end_mib": None,
            "target_peak_mib": None,
            "target_growth_mib": None,
            "target_lifetime_secs": None,
            "target_gib_hours": None,
        }
    mib = float(1024 * 1024)
    gib = float(1024 * 1024 * 1024)
    start_b = valid[0][1]
    end_b = valid[-1][1]
    peak_b = max(b for _, b in valid)
    growth_mib: float | None = None
    lifetime_secs: float | None = None
    gib_hours: float | None = None
    if len(valid) >= 2:
        growth_mib = round(max(0, peak_b - start_b) / mib, 1)
        lifetime_secs = round(max(0.0, valid[-1][0] - valid[0][0]), 3)
        area = 0.0
        for (t0, b0), (t1, b1) in zip(valid, valid[1:]):
            dt = max(0.0, t1 - t0)
            avg_gib = ((b0 + b1) / 2.0) / gib
            area += avg_gib * (dt / 3600.0)
        gib_hours = round(area, 4)
    return {
        "target_start_mib": round(start_b / mib, 1),
        "target_end_mib": round(end_b / mib, 1),
        "target_peak_mib": round(peak_b / mib, 1),
        "target_growth_mib": growth_mib,
        "target_lifetime_secs": lifetime_secs,
        "target_gib_hours": gib_hours,
    }


def sanitize_published_metrics(raw: dict[str, Any], *, include_legacy_nulls: bool = True) -> dict[str, Any]:
    """Enforce strict privacy allowlist on published `mdk-metrics` dictionaries.

    Drops every unknown key (paths, task IDs, env vars, hostnames, branch names, logs)
    and validates every value against closed enums or finite non-negative numbers.
    """
    out: dict[str, Any] = {}
    if include_legacy_nulls:
        out["tier"] = "0a"
        out["build_secs"] = None
        out["test_secs"] = None
        out["review_rounds"] = None
        out["review_secs"] = None
        out["total_secs"] = None

    if isinstance(raw, dict):
        schema_val = raw.get("schema")
        if _is_positive_int(schema_val) and schema_val >= 2:
            out["schema"] = schema_val

        for key, allowed in ENUM_METRIC_ALLOWED.items():
            val = raw.get(key)
            if isinstance(val, str):
                norm = val.strip().lower()
                if norm in allowed:
                    out[key] = norm

        for key in INT_METRIC_KEYS:
            val = raw.get(key)
            if not _is_nonneg_number(val):
                continue
            int_val = int(round(float(val)))
            if key == "concurrency" and int_val < 1:
                continue
            out[key] = int_val

        for key in FLOAT_METRIC_KEYS:
            val = raw.get(key)
            if not _is_nonneg_number(val):
                continue
            if key in ("cpu_secs", "spent_cpu_secs"):
                out[key] = round(float(val), 1)
            elif key == "target_gib_hours":
                out[key] = round(float(val), 3)
            else:
                out[key] = int(round(float(val)))

    # Keep canonical legacy key order first, then sorted v2 keys for deterministic output.
    ordered: dict[str, Any] = {}
    for key in LEGACY_REQUIRED_KEYS:
        if key in out:
            ordered[key] = out[key]
    for key in sorted(out):
        if key not in ordered:
            ordered[key] = out[key]
    return ordered


FENCE_OPEN_RE = re.compile(r"^[ ]{0,3}(`{3,}|~{3,})")
# Standalone HTML comment carrying a single mdk-metrics object without crossing `<!--` or `-->`.
# Rejects inline code spans (e.g. `` `<!-- mdk-metrics: {...} -->` ``) and prevents a malformed
# unclosed opening comment from swallowing intervening PR prose up to a later valid comment.
STANDALONE_METRICS_RE = re.compile(
    r"^[ \t]*(<!--\s*mdk-metrics:\s*(\{(?:(?!-->|<!--).)*?\})\s*-->)[ \t]*\r?$",
    re.MULTILINE | re.DOTALL,
)


def _non_fenced_spans(body: str) -> list[tuple[int, int]]:
    """Return `(start, end)` character spans in `body` that lie outside Markdown fenced code blocks."""
    spans: list[tuple[int, int]] = []
    pos = 0
    seg_start: int | None = None
    fence_char: str | None = None
    fence_len = 0
    for line in body.splitlines(keepends=True):
        line_end = pos + len(line)
        stripped = line.rstrip("\r\n")
        if fence_char is None:
            m = FENCE_OPEN_RE.match(stripped)
            if m and not (m.group(1)[0] == "`" and "`" in stripped[m.end() :]):
                if seg_start is not None and pos > seg_start:
                    spans.append((seg_start, pos))
                    seg_start = None
                fence_char = m.group(1)[0]
                fence_len = len(m.group(1))
            elif seg_start is None:
                seg_start = pos
        else:
            m_close = re.match(rf"^[ ]{{0,3}}{re.escape(fence_char)}{{{fence_len},}}[ \t]*$", stripped)
            if m_close:
                fence_char = None
                fence_len = 0
        pos = line_end
    if fence_char is None and seg_start is not None and pos > seg_start:
        spans.append((seg_start, pos))
    return spans


def _find_live_metrics_matches(body: str) -> list[tuple[int, int, str]]:
    """Return `(comment_start, comment_end, json_str)` for valid standalone comments outside fences."""
    matches: list[tuple[int, int, str]] = []
    for seg_start, seg_end in _non_fenced_spans(body):
        for m in STANDALONE_METRICS_RE.finditer(body, seg_start, seg_end):
            raw_json = m.group(2)
            try:
                parsed = json.loads(raw_json)
            except json.JSONDecodeError:
                continue
            if isinstance(parsed, dict):
                matches.append((m.start(1), m.end(1), raw_json))
    return matches


def format_mdk_metrics_comment(raw: dict[str, Any]) -> str:
    """Serialize sanitized metrics into the single-line PR HTML comment format."""
    sanitized = sanitize_published_metrics(raw, include_legacy_nulls=True)
    return f"<!-- mdk-metrics: {json.dumps(sanitized, separators=(',', ':'))} -->"


def upsert_mdk_metrics_comment(body: str, comment_or_metrics: str | dict[str, Any]) -> tuple[str, bool]:
    """Insert or replace the single live `<!-- mdk-metrics: ... -->` comment in `body`.

    Preserves all existing PR prose, inline code spans, malformed comments, other HTML
    comments, CRLF/LF line endings, and any example `mdk-metrics` comments inside Markdown
    fenced code blocks. Re-sanitizes the metrics payload through `sanitize_published_metrics`
    so private data cannot enter the output, and returns `(body, False)` when the PR body
    already carries the exact comment.
    """
    if isinstance(comment_or_metrics, dict):
        canonical = format_mdk_metrics_comment(comment_or_metrics)
    elif isinstance(comment_or_metrics, str):
        match = METRICS_RE.fullmatch(comment_or_metrics.strip())
        if not match:
            raise ValueError("comment must be a single `<!-- mdk-metrics: {...} -->` HTML comment")
        try:
            parsed = json.loads(match.group(1))
        except json.JSONDecodeError as exc:
            raise ValueError(f"invalid mdk-metrics JSON: {exc}") from exc
        if not isinstance(parsed, dict):
            raise ValueError("mdk-metrics payload must be a JSON object")
        canonical = format_mdk_metrics_comment(parsed)
    else:
        raise TypeError("comment_or_metrics must be a dict or mdk-metrics HTML comment string")

    matches = _find_live_metrics_matches(body)
    if not matches:
        nl = "\r\n" if "\r\n" in body else "\n"
        if not body:
            return f"{canonical}{nl}", True
        if body.endswith(nl * 2):
            return f"{body}{canonical}{nl}", True
        if body.endswith(nl):
            return f"{body}{nl}{canonical}{nl}", True
        return f"{body}{nl}{nl}{canonical}{nl}", True

    if len(matches) == 1:
        start, end, _ = matches[0]
        if body[start:end] == canonical:
            return body, False
        return body[:start] + canonical + body[end:], True

    # Multiple live comments outside fences: keep a single canonical comment at the last
    # occurrence and strip earlier duplicates cleanly without disturbing surrounding text.
    parts: list[str] = []
    cursor = 0
    for idx, (start, end, _) in enumerate(matches):
        if idx < len(matches) - 1:
            line_start = body.rfind("\n", 0, start) + 1
            after_nl = end
            if body[end : end + 2] == "\r\n":
                after_nl = end + 2
            elif body[end : end + 1] == "\n":
                after_nl = end + 1
            if body[line_start:start].strip() == "" and after_nl > end:
                parts.append(body[cursor:line_start])
                cursor = after_nl
            else:
                parts.append(body[cursor:start])
                cursor = end
        else:
            parts.append(body[cursor:start])
            parts.append(canonical)
            cursor = end
    parts.append(body[cursor:])
    updated = "".join(parts)
    return updated, (updated != body)


def parse_mdk_metrics(body: str | None, *, live_only: bool = False) -> dict[str, Any] | None:
    """Parse `<!-- mdk-metrics: {...} -->` from a PR body (compatible with v1 and v2).

    Prefers the last valid standalone `mdk-metrics` comment outside Markdown fenced code
    blocks. When `live_only=False` (default, for doc-template compatibility), falls back to
    the first raw match only if no standalone live comment exists outside fences; when
    `live_only=True`, ignores fenced and inline examples completely.
    Returns only validated, measured fields (omitting `null`/unknown/invalid values) so older
    PRs and partial measurements degrade cleanly without fabricating zeros.
    """
    if not body:
        return None
    matches = _find_live_metrics_matches(body)
    if matches:
        raw_json = matches[-1][2]
    elif live_only:
        return None
    else:
        fallback = METRICS_RE.search(body)
        if not fallback:
            return None
        raw_json = fallback.group(1)
    try:
        parsed = json.loads(raw_json)
    except json.JSONDecodeError:
        return None
    if not isinstance(parsed, dict):
        return None

    out: dict[str, Any] = {}
    schema_val = parsed.get("schema")
    if _is_positive_int(schema_val):
        out["schema"] = schema_val

    for key, allowed in ENUM_METRIC_ALLOWED.items():
        val = parsed.get(key)
        if isinstance(val, str):
            norm = val.strip().lower()
            if norm in allowed:
                out[key] = norm

    for key in INT_METRIC_KEYS:
        val = parsed.get(key)
        if _is_nonneg_number(val):
            int_val = int(val) if isinstance(val, int) else int(round(float(val)))
            if key == "concurrency" and int_val < 1:
                continue
            out[key] = int_val

    for key in FLOAT_METRIC_KEYS:
        val = parsed.get(key)
        if _is_nonneg_number(val):
            out[key] = float(val)

    return out


def _record_interval(rec: dict[str, Any]) -> tuple[float, float] | None:
    s = _to_epoch(rec.get("started_epoch"))
    if s is None:
        s = _to_epoch(rec.get("started_at"))
    e = _to_epoch(rec.get("finished_epoch"))
    if e is None:
        e = _to_epoch(rec.get("finished_at"))
    wall = rec.get("wall_secs") if _is_nonneg_number(rec.get("wall_secs")) else rec.get("duration_secs")
    if s is not None and e is not None and e >= s:
        # Sub-second steps serialized at integer-second resolution can collapse e==s;
        # prefer monotonic wall_secs when it adds sub-second precision.
        if _is_nonneg_number(wall) and (e - s) < 1.0 and float(wall) > (e - s):
            return (s, s + float(wall))
        return (s, e)
    if s is not None and _is_nonneg_number(wall):
        return (s, s + float(wall))
    if e is not None and _is_nonneg_number(wall):
        return (e - float(wall), e)
    return None


def _intervals_overlap(a: tuple[float, float], b: tuple[float, float]) -> bool:
    return a[0] < b[1] and b[0] < a[1]


def _has_valid_terminal_boundary(events: list[dict[str, Any]]) -> bool:
    """Return True if `events` contains at least one usable `merge` or `cleanup` end timestamp."""
    for ev in events:
        if not isinstance(ev, dict):
            continue
        if str(ev.get("kind") or "phase").strip().lower() != "phase":
            continue
        phase = str(ev.get("phase") or "").strip().lower()
        if phase not in END_BOUNDARY_PHASES:
            continue
        iv = _record_interval(ev)
        if iv is not None or _end_boundary_ts(ev) is not None:
            return True
    return False


def _start_boundary_ts(rec: dict[str, Any]) -> float | None:
    """Return only an explicit start timestamp (never a bare finish time without duration)."""
    for key in ("started_epoch", "started_at"):
        ts = _to_epoch(rec.get(key))
        if ts is not None:
            return ts
    return None


def _end_boundary_ts(rec: dict[str, Any]) -> float | None:
    """Return only an explicit finish timestamp (never a bare start time without duration)."""
    for key in ("finished_epoch", "finished_at"):
        ts = _to_epoch(rec.get(key))
        if ts is not None:
            return ts
    return None


LOCAL_PHASES = frozenset({"plan", "edit", "verify", "review"})


def summarize_task_metrics(
    *,
    planned_steps: list[dict[str, Any]],
    confirmed_records: dict[str, dict[str, Any]],
    attempts: list[dict[str, Any]],
    events: list[dict[str, Any]] | None = None,
    target_samples: list[tuple[float, int]] | None = None,
    workload: str | None = None,
    cache_state: str | None = None,
    concurrency: int | None = None,
    tier: str = "0a",
) -> dict[str, Any]:
    """Derive comprehensive local verification & lifecycle metrics from raw evidence.

    Guarantees:
    - Confirmed passing verification totals (`build_secs`, `test_secs`, `check_secs`,
      `cpu_secs`) include ONLY `confirmed_records` that passed strict resume validation.
      Canceled, failed, uncertain, or stale attempts are NEVER included in passing totals.
    - Spent totals track wall and CPU completeness across all recorded attempts; if any
      attempt is missing wall or CPU (e.g., SIGKILL), observed subtotals stay local and
      incomplete totals are omitted from published `mdk_metrics`.
    - `retries` counts only reruns following a non-succeeded (`failed`, `interrupted`,
      `uncertain`) attempt on the same step; passing reruns on newer commits stay in
      `superseded_attempts`.
    - Concurrent phases and parallel review seats are merged with `merge_intervals`
      so `active_secs` and `review_secs` never double-count overlapping wall time; if an
      unlocated duration-only queue wait overlaps another active phase, `active_secs`
      fails closed (`None`) rather than fabricating an overlap split.
    - End-to-end `total_secs` is populated ONLY from actual start (`plan`/`edit`) and
      terminal (`merge`/`cleanup`) timestamps with `end >= start`; otherwise `None`.
    - Published `mdk_metrics` passes through `sanitize_published_metrics` (strict privacy).
    """
    events = list(events or [])
    target_samples = list(target_samples or [])

    # 1. Confirmed passing verification (current commit/inputs only).
    passing_totals = {"build": 0.0, "test": 0.0, "check": 0.0}
    seen_passing = {"build": False, "test": False, "check": False}
    passing_cpu = 0.0
    has_passing_cpu = False
    confirmed_count = 0
    all_confirmed = bool(planned_steps)
    confirmed_identities: set[tuple[str, Any, Any, Any]] = set()

    for step in planned_steps:
        sid = step["step_id"]
        rec = confirmed_records.get(sid)
        if rec is None:
            all_confirmed = False
            continue
        confirmed_count += 1
        confirmed_identities.add((sid, rec.get("attempt_id"), rec.get("input_fingerprint"), rec.get("started_at")))
        wall = rec.get("wall_secs")
        if _is_nonneg_number(wall):
            phase = rec.get("phase") if rec.get("phase") in passing_totals else "check"
            passing_totals[phase] += float(wall)
            seen_passing[phase] = True
        cpu = rec.get("cpu_secs")
        if _is_nonneg_number(cpu):
            passing_cpu += float(cpu)
            has_passing_cpu = True

    # 2. All attempts (including retries, canceled/interrupted, failed, uncertain, superseded).
    effective_attempts = list(attempts)
    if not effective_attempts and confirmed_records:
        effective_attempts = list(confirmed_records.values())

    spent_wall_raw = 0.0
    has_spent_wall = False
    non_passing_wall_raw = 0.0
    missing_wall_attempts = 0
    spent_cpu = 0.0
    has_spent_cpu = False
    missing_cpu_attempts = 0
    interrupted_attempts = 0
    failed_attempts = 0
    uncertain_attempts = 0
    superseded_attempts = 0
    retries = 0
    last_status_by_step: dict[str, str] = {}

    verify_intervals: list[tuple[float, float]] = []
    verify_active_intervals: list[tuple[float, float]] = []
    unlocated_queue_attempts: list[tuple[tuple[float, float] | None, float]] = []
    has_internal_queue = False
    has_unmeasured_queue = False
    peak_pss_kib: int | None = None
    peak_maxrss_kib: int | None = None
    observed_concurrencies: list[int] = []
    first_completed_ts: float | None = None
    matched_confirmed: set[tuple[str, Any, Any, Any]] = set()

    for att in effective_attempts:
        sid = str(att.get("step_id") or "")
        status = str(att.get("status") or "")
        if sid:
            prev_status = last_status_by_step.get(sid)
            if prev_status is not None and prev_status != "succeeded":
                retries += 1
            last_status_by_step[sid] = status

        if status == "interrupted":
            interrupted_attempts += 1
        elif status == "failed":
            failed_attempts += 1
        elif status == "uncertain":
            uncertain_attempts += 1

        ident = (sid, att.get("attempt_id"), att.get("input_fingerprint"), att.get("started_at"))
        is_current_confirmed = (
            status == "succeeded" and ident in confirmed_identities and ident not in matched_confirmed
        )
        if is_current_confirmed:
            matched_confirmed.add(ident)
        elif status == "succeeded":
            superseded_attempts += 1

        wall = att.get("wall_secs")
        if _is_nonneg_number(wall):
            spent_wall_raw += float(wall)
            has_spent_wall = True
            if not is_current_confirmed:
                non_passing_wall_raw += float(wall)
        else:
            missing_wall_attempts += 1

        cpu = att.get("cpu_secs")
        if _is_nonneg_number(cpu):
            spent_cpu += float(cpu)
            has_spent_cpu = True
        else:
            missing_cpu_attempts += 1

        if att.get("queue_unmeasured") is True:
            has_unmeasured_queue = True
        q_val = att.get("queue_secs")
        clamped_q = 0.0
        if _is_nonneg_number(q_val):
            clamped_q = min(float(q_val), float(wall)) if _is_nonneg_number(wall) else float(q_val)
            has_internal_queue = True

        pss = att.get("peak_pss_kib")
        if isinstance(pss, int) and not isinstance(pss, bool) and pss >= 0:
            peak_pss_kib = pss if peak_pss_kib is None else max(peak_pss_kib, pss)
        mrss = att.get("maxrss_kib")
        if isinstance(mrss, int) and not isinstance(mrss, bool) and mrss >= 0:
            peak_maxrss_kib = mrss if peak_maxrss_kib is None else max(peak_maxrss_kib, mrss)

        c_obs = att.get("concurrency_observed")
        if _is_positive_int(c_obs):
            observed_concurrencies.append(c_obs)

        interval = _record_interval(att)
        if interval is not None:
            verify_intervals.append(interval)
            verify_active_intervals.append(interval)
            if clamped_q > 0:
                unlocated_queue_attempts.append((interval, clamped_q))
            if status in ("succeeded", "failed"):
                if first_completed_ts is None or interval[1] < first_completed_ts:
                    first_completed_ts = interval[1]
        elif clamped_q > 0:
            unlocated_queue_attempts.append((None, clamped_q))

        # Harvest target samples embedded in attempts if caller didn't pass separate samples.
        t_start = interval[0] if interval is not None else _to_epoch(att.get("started_at"))
        t_end = interval[1] if interval is not None else _to_epoch(att.get("finished_at"))
        tb = att.get("target_before_bytes")
        ta = att.get("target_after_bytes")
        if t_start is not None and isinstance(tb, int) and not isinstance(tb, bool) and tb >= 0:
            target_samples.append((t_start, tb))
        if t_end is not None and isinstance(ta, int) and not isinstance(ta, bool) and ta >= 0:
            target_samples.append((t_end, ta))

    spent_wall_complete = bool(effective_attempts) and missing_wall_attempts == 0
    spent_cpu_complete = bool(effective_attempts) and missing_cpu_attempts == 0

    # 3. Lifecycle events (`plan`, `edit`, `verify`, `review`, `ci`, `merge`, `cleanup`, `queue`).
    phase_intervals: dict[str, list[tuple[float, float]]] = {p: [] for p in LIFECYCLE_PHASES}
    phase_intervals["verify"].extend(verify_intervals)

    review_round_nums: set[int] = set()
    resumed_steps = 0
    reused_wall_secs = 0.0
    reattach_wait_total = 0.0
    has_reattach_wait = False
    explicit_queue_durations = sum(q for _, q in unlocated_queue_attempts)
    has_explicit_queue = bool(unlocated_queue_attempts)
    start_boundary_ts: float | None = None
    end_boundary_ts: float | None = None
    local_point_end_timestamps: list[float] = []
    event_tier: str | None = None

    for ev in events:
        if not isinstance(ev, dict):
            continue
        kind = str(ev.get("kind") or "phase").strip().lower()
        if kind == "resumed":
            resumed_steps += 1
            if _is_nonneg_number(ev.get("prior_wall_secs")):
                reused_wall_secs += float(ev["prior_wall_secs"])
            continue
        if kind == "reattach_wait":
            # Waiting on this task's own already-running runner is not a verify-slot queue wait;
            # keep it separate so it never inflates `queue_secs`.
            if _is_nonneg_number(ev.get("wait_secs")):
                reattach_wait_total += float(ev["wait_secs"])
                has_reattach_wait = True
            else:
                iv = _record_interval(ev)
                if iv is not None:
                    reattach_wait_total += iv[1] - iv[0]
                    has_reattach_wait = True
            continue
        if kind == "plan_invocation":
            # Internal `verify_plan.py plan` runtime is diagnostic only, never a workflow start boundary.
            continue

        ev_tier = ev.get("tier")
        if isinstance(ev_tier, str) and ev_tier.strip().lower() in KNOWN_TIERS:
            event_tier = ev_tier.strip().lower()

        c_ev = ev.get("concurrency")
        if _is_positive_int(c_ev):
            observed_concurrencies.append(c_ev)

        phase = str(ev.get("phase") or "").strip().lower()
        if phase not in phase_intervals:
            continue

        iv = _record_interval(ev)
        if phase in START_BOUNDARY_PHASES:
            s_ts = iv[0] if iv is not None else _start_boundary_ts(ev)
            if s_ts is not None:
                start_boundary_ts = s_ts if start_boundary_ts is None else min(start_boundary_ts, s_ts)
        if phase in END_BOUNDARY_PHASES:
            e_ts = iv[1] if iv is not None else _end_boundary_ts(ev)
            if e_ts is not None:
                end_boundary_ts = e_ts if end_boundary_ts is None else max(end_boundary_ts, e_ts)

        if iv is not None:
            phase_intervals[phase].append(iv)
        elif phase in LOCAL_PHASES:
            # Preserve an explicit finish timestamp on a local phase for `local_elapsed_secs`
            # even when duration/start was omitted (while leaving that phase's duration unknown).
            local_fin = _end_boundary_ts(ev)
            if local_fin is not None:
                local_point_end_timestamps.append(local_fin)
        elif phase == "queue" and _is_nonneg_number(ev.get("duration_secs")):
            explicit_queue_durations += float(ev["duration_secs"])
            has_explicit_queue = True

        if phase == "review":
            rnum = ev.get("round")
            if _is_positive_int(rnum):
                review_round_nums.add(rnum)

        ev_q = ev.get("queue_secs")
        if _is_nonneg_number(ev_q):
            explicit_queue_durations += float(ev_q)
            has_explicit_queue = True

        ev_tb = ev.get("target_bytes")
        ev_ts = iv[1] if iv is not None else (_end_boundary_ts(ev) or _start_boundary_ts(ev))
        if ev_ts is not None and isinstance(ev_tb, int) and not isinstance(ev_tb, bool) and ev_tb >= 0:
            target_samples.append((ev_ts, ev_tb))

    # Merge intervals per phase and across all active phases to eliminate double-counting.
    phase_merged: dict[str, list[tuple[float, float]]] = {}
    phase_union_secs: dict[str, float] = {}
    for phase, ivs in phase_intervals.items():
        merged_p, union_p, _ = merge_intervals(ivs)
        phase_merged[phase] = merged_p
        phase_union_secs[phase] = union_p

    explicit_verify_events = list(phase_intervals["verify"][len(verify_intervals):])
    non_verify_active: list[tuple[float, float]] = list(explicit_verify_events)
    for p in ACTIVE_PHASES:
        if p != "verify":
            non_verify_active.extend(phase_intervals[p])
    all_active_raw: list[tuple[float, float]] = list(verify_active_intervals) + non_verify_active
    _, active_union_secs, active_overlap_secs = merge_intervals(all_active_raw)

    # Check if any unlocated duration-only internal queue wait overlaps another active interval,
    # or if an attempt was canceled mid-slot-wait (unmeasured queue vs active split).
    # In either case, fail closed (`active_secs = None`, `overlap_secs = None`) rather than fabricating.
    active_ambiguous = has_unmeasured_queue
    unlocated_deduct_secs = 0.0
    if not active_ambiguous:
        for q_iv, q_dur in unlocated_queue_attempts:
            if q_iv is None:
                active_ambiguous = True
                break
            overlaps_other = any(_intervals_overlap(q_iv, other) for other in non_verify_active)
            if not overlaps_other:
                # Also check if another verify attempt overlapped this attempt.
                other_verify_overlaps = sum(1 for other in verify_intervals if _intervals_overlap(q_iv, other)) > 1
                overlaps_other = other_verify_overlaps
            if overlaps_other:
                active_ambiguous = True
                break
            unlocated_deduct_secs += q_dur

    all_recorded_intervals: list[tuple[float, float]] = []
    for ivs in phase_intervals.values():
        all_recorded_intervals.extend(ivs)

    # Queue time: merged located `queue` intervals + unlocated duration waits; omit (`None`) if any wait was unmeasured.
    queue_secs: float | None = None
    if not has_unmeasured_queue and (phase_merged["queue"] or has_explicit_queue or has_internal_queue):
        queue_secs = round(phase_union_secs["queue"] + explicit_queue_durations, 3)

    # Active execution wall time: merged non-overlapping active intervals minus non-overlapping internal waits.
    active_secs: float | None = None
    overlap_secs: float | None = None
    if active_ambiguous:
        active_secs = None
        overlap_secs = None
    elif all_active_raw or has_internal_queue:
        active_secs = round(max(0.0, active_union_secs - unlocated_deduct_secs), 3)
        overlap_secs = active_overlap_secs

    # Elapsed boundaries derived strictly from usable start/terminal timestamps:
    # - `local_elapsed_secs`: start boundary -> latest local phase (`plan`/`edit`/`verify`/`review`)
    #   end timestamp, excluding `ci`/`merge`/`cleanup` so post-merge backfill never changes its meaning.
    # - `total_secs`: start boundary -> end boundary (`merge`/`cleanup`), when BOTH exist with end >= start.
    local_end_candidates = [
        iv[1]
        for p in LOCAL_PHASES
        for iv in phase_intervals[p]
    ] + local_point_end_timestamps
    latest_local_ts = max(local_end_candidates, default=None)
    earliest_any_ts = min(
        [iv[0] for iv in all_recorded_intervals]
        + ([start_boundary_ts] if start_boundary_ts is not None else []),
        default=None,
    )
    local_elapsed_secs: float | None = None
    total_secs: float | None = None
    if start_boundary_ts is not None and latest_local_ts is not None and latest_local_ts >= start_boundary_ts:
        local_elapsed_secs = round(latest_local_ts - start_boundary_ts, 3)
    if start_boundary_ts is not None and end_boundary_ts is not None and end_boundary_ts >= start_boundary_ts:
        total_secs = round(end_boundary_ts - start_boundary_ts, 3)

    # First useful feedback: earliest start -> first completed (succeeded/failed) verification step.
    first_feedback_secs: float | None = None
    if earliest_any_ts is not None and first_completed_ts is not None and first_completed_ts >= earliest_any_ts:
        first_feedback_secs = round(first_completed_ts - earliest_any_ts, 3)

    # Review rounds and deduplicated review wall seconds.
    review_secs: float | None = phase_union_secs["review"] if phase_intervals["review"] else None
    review_rounds: int | None = None
    if review_round_nums:
        review_rounds = len(review_round_nums)
    elif phase_merged["review"]:
        review_rounds = len(phase_merged["review"])

    # Peak physical memory: prefer PSS (no shared-page double-counting), else wait4 maxrss.
    peak_mem_mib: int | None = None
    mem_metric: str | None = None
    if peak_pss_kib is not None:
        peak_mem_mib = int(round(peak_pss_kib / 1024.0))
        mem_metric = "pss"
    elif peak_maxrss_kib is not None:
        peak_mem_mib = int(round(peak_maxrss_kib / 1024.0))
        mem_metric = "maxrss"

    target_stats = compute_target_stats(target_samples)

    effective_concurrency: int | None = concurrency if _is_positive_int(concurrency) else (
        max(observed_concurrencies) if observed_concurrencies else None
    )
    effective_tier = event_tier or (tier if tier in KNOWN_TIERS else "0a")

    # Build published `mdk-metrics` payload through strict allowlist sanitizer.
    # Incomplete spent totals (e.g., after a SIGKILL without duration/rusage) are omitted from published metrics.
    published_raw: dict[str, Any] = {
        "schema": SCHEMA_VERSION,
        "tier": effective_tier,
        "build_secs": passing_totals["build"] if seen_passing["build"] else None,
        "test_secs": passing_totals["test"] if seen_passing["test"] else None,
        "review_rounds": review_rounds,
        "review_secs": review_secs,
        "total_secs": total_secs,
        "workload": workload if workload in KNOWN_WORKLOADS else None,
        "cache_state": cache_state if cache_state in KNOWN_CACHE_STATES else None,
        "concurrency": effective_concurrency,
        "check_secs": passing_totals["check"] if seen_passing["check"] else None,
        "active_secs": active_secs,
        "local_elapsed_secs": local_elapsed_secs,
        "queue_secs": queue_secs,
        "overlap_secs": overlap_secs if (overlap_secs is not None and overlap_secs > 0) else None,
        "first_feedback_secs": first_feedback_secs,
        "spent_wall_secs": spent_wall_raw if (has_spent_wall and spent_wall_complete) else None,
        "non_passing_wall_secs": non_passing_wall_raw if (spent_wall_complete and non_passing_wall_raw > 0) else None,
        "cpu_secs": passing_cpu if has_passing_cpu else None,
        "spent_cpu_secs": spent_cpu if (has_spent_cpu and spent_cpu_complete) else None,
        "peak_mem_mib": peak_mem_mib,
        "mem_metric": mem_metric,
        "target_peak_mib": target_stats["target_peak_mib"],
        "target_growth_mib": target_stats["target_growth_mib"],
        "target_lifetime_secs": target_stats["target_lifetime_secs"],
        "target_gib_hours": target_stats["target_gib_hours"],
        "retries": retries if effective_attempts else None,
        "interrupted": interrupted_attempts if effective_attempts else None,
        "failed_attempts": failed_attempts if effective_attempts else None,
        "resumed_steps": resumed_steps if resumed_steps > 0 else None,
    }
    mdk_metrics = sanitize_published_metrics(published_raw, include_legacy_nulls=True)
    comment = format_mdk_metrics_comment(mdk_metrics)

    return {
        # Legacy top-level keys preserved verbatim for `verify_plan.py` callers/tests.
        "completed_planned_steps": confirmed_count,
        "planned_steps": len(planned_steps),
        "all_planned_steps_succeeded": all_confirmed,
        "check_secs": int(round(passing_totals["check"])) if seen_passing["check"] else None,
        "build_secs": mdk_metrics["build_secs"],
        "test_secs": mdk_metrics["test_secs"],
        "cpu_secs": round(passing_cpu, 2) if has_passing_cpu else None,
        # Rich v2 breakdowns (still privacy-safe: no paths, task IDs, or env values).
        "workload": mdk_metrics.get("workload"),
        "cache_state": mdk_metrics.get("cache_state"),
        "concurrency": mdk_metrics.get("concurrency"),
        "timing": {
            "total_secs": total_secs,
            "local_elapsed_secs": local_elapsed_secs,
            "active_secs": active_secs,
            "active_ambiguous": active_ambiguous,
            "queue_secs": queue_secs,
            "reattach_wait_secs": round(reattach_wait_total, 3) if has_reattach_wait else None,
            "overlap_secs": overlap_secs,
            "first_feedback_secs": first_feedback_secs,
            "review_rounds": review_rounds,
            "review_secs": review_secs,
            "phase_wall_secs": {k: v for k, v in phase_union_secs.items() if phase_intervals[k]},
            "has_start_boundary": start_boundary_ts is not None,
            "has_end_boundary": end_boundary_ts is not None,
        },
        "spent": {
            "total_attempts": len(effective_attempts),
            "spent_wall_secs": round(spent_wall_raw, 3) if has_spent_wall else None,
            "spent_wall_complete": spent_wall_complete,
            "missing_wall_attempts": missing_wall_attempts,
            "passing_wall_secs": round(
                passing_totals["build"] + passing_totals["test"] + passing_totals["check"], 3
            )
            if any(seen_passing.values())
            else None,
            "non_passing_wall_secs": round(non_passing_wall_raw, 3) if has_spent_wall else None,
            "spent_cpu_secs": round(spent_cpu, 2) if has_spent_cpu else None,
            "spent_cpu_complete": spent_cpu_complete,
            "missing_cpu_attempts": missing_cpu_attempts,
            "retries": retries,
            "interrupted_attempts": interrupted_attempts,
            "failed_attempts": failed_attempts,
            "uncertain_attempts": uncertain_attempts,
            "superseded_attempts": superseded_attempts,
            "resumed_steps": resumed_steps,
            "reused_wall_secs": round(reused_wall_secs, 3) if resumed_steps > 0 else 0.0,
        },
        "resources": {
            "cpu_secs": round(passing_cpu, 2) if has_passing_cpu else None,
            "spent_cpu_secs": round(spent_cpu, 2) if has_spent_cpu else None,
            "spent_cpu_complete": spent_cpu_complete,
            "peak_mem_mib": peak_mem_mib,
            "mem_metric": mem_metric,
            **target_stats,
        },
        "mdk_metrics": mdk_metrics,
        "mdk_metrics_comment": comment,
    }


def percentile(values: list[float | int], q: float) -> float | None:
    """Linear-interpolated percentile (R-7: matches `statistics.median` at q=0.5)."""
    if not values:
        return None
    if not (0.0 <= q <= 1.0):
        raise ValueError(f"percentile q must be in [0, 1], got {q!r}")
    ordered = sorted(float(v) for v in values)
    if len(ordered) == 1:
        return ordered[0]
    pos = (len(ordered) - 1) * q
    lo = int(math.floor(pos))
    hi = int(math.ceil(pos))
    if lo == hi:
        return ordered[lo]
    frac = pos - lo
    return ordered[lo] + (ordered[hi] - ordered[lo]) * frac


def _metric_dist(values: list[float], total_n: int) -> dict[str, Any]:
    measured = len(values)
    p50 = percentile(values, 0.5)
    p95 = percentile(values, 0.95)
    return {
        "measured": measured,
        "total": total_n,
        "coverage_pct": round((measured / total_n) * 100.0, 1) if total_n else 0.0,
        "p50": round(p50, 2) if p50 is not None else None,
        "p95": round(p95, 2) if p95 is not None else None,
        "min": round(min(values), 2) if values else None,
        "max": round(max(values), 2) if values else None,
    }


def summarize_cohort(
    records: list[dict[str, Any] | None],
    *,
    window_hours: float | None = None,
    min_samples: int = MIN_COHORT_SAMPLES,
) -> dict[str, Any]:
    """Summarize p50/p95, sample coverage, resource use, throughput, and noise flags for a cohort.

    `records` contains one entry per landed change (`dict` of parsed `mdk-metrics` or
    `None` when the PR had no `mdk-metrics` comment).
    """
    total = len(records)
    with_metrics = [r for r in records if isinstance(r, dict)]
    metrics_count = len(with_metrics)

    buckets: dict[str, list[float]] = {k: [] for k in SUMMARY_METRICS}
    v2_total_vals: list[float] = []
    v1_total_count = 0
    v2_total_count = 0
    total_retries = 0
    total_interrupted = 0
    total_failed = 0
    changes_with_retries = 0
    changes_with_interruptions = 0
    retry_measured = 0
    interrupted_measured = 0
    pss_count = 0
    maxrss_count = 0

    for rec in with_metrics:
        schema_ver = rec.get("schema") if _is_positive_int(rec.get("schema")) else 1
        for key in SUMMARY_METRICS:
            val = rec.get(key)
            if _is_nonneg_number(val):
                buckets[key].append(float(val))
                if key == "total_secs":
                    if schema_ver >= 2:
                        v2_total_vals.append(float(val))
                        v2_total_count += 1
                    else:
                        v1_total_count += 1
        r_val = rec.get("retries")
        if _is_nonneg_number(r_val):
            retry_measured += 1
            total_retries += int(round(float(r_val)))
            if float(r_val) > 0:
                changes_with_retries += 1
        i_val = rec.get("interrupted")
        if _is_nonneg_number(i_val):
            interrupted_measured += 1
            total_interrupted += int(round(float(i_val)))
            if float(i_val) > 0:
                changes_with_interruptions += 1
        f_val = rec.get("failed_attempts")
        if _is_nonneg_number(f_val):
            total_failed += int(round(float(f_val)))
        mm = rec.get("mem_metric")
        if mm == "pss":
            pss_count += 1
        elif mm == "maxrss":
            maxrss_count += 1

    metrics_dist = {k: _metric_dist(buckets[k], total) for k in SUMMARY_METRICS}

    # Identify small, low-coverage, or noisy cohorts explicitly.
    quality_flags: list[str] = []
    if total < min_samples:
        quality_flags.append("small_sample")

    # Check coverage on elapsed/verification telemetry.
    primary_cov_keys = ("total_secs", "local_elapsed_secs", "test_secs", "build_secs", "review_secs")
    best_timing_cov = max((metrics_dist[k]["coverage_pct"] for k in primary_cov_keys), default=0.0)
    if total > 0 and best_timing_cov < LOW_COVERAGE_PCT:
        quality_flags.append("low_coverage")

    # High variance / noisy check on primary latency metrics when n >= 3.
    for key in ("total_secs", "local_elapsed_secs", "active_secs", "test_secs"):
        d = metrics_dist[key]
        if d["measured"] >= 3 and d["p50"] is not None and d["p95"] is not None and d["p50"] > 0:
            if (d["p95"] / d["p50"]) >= NOISY_P95_P50_RATIO:
                quality_flags.append("noisy")
                break

    throughput = (
        round(total / window_hours, 2)
        if (window_hours is not None and math.isfinite(window_hours) and window_hours > 0)
        else None
    )

    return {
        "total_changes": total,
        "metrics_count": metrics_count,
        "metrics_coverage_pct": round((metrics_count / total) * 100.0, 1) if total else 0.0,
        "throughput_changes_per_hour": throughput,
        "quality_flags": quality_flags,
        "reliable": not quality_flags,
        "retries": {
            "measured": retry_measured,
            "total_retries": total_retries,
            "changes_with_retries": changes_with_retries,
            "retry_rate_pct": round((changes_with_retries / retry_measured) * 100.0, 1) if retry_measured else None,
            "interrupted_measured": interrupted_measured,
            "total_interrupted": total_interrupted,
            "changes_with_interruptions": changes_with_interruptions,
            "interrupted_rate_pct": (
                round((changes_with_interruptions / interrupted_measured) * 100.0, 1)
                if interrupted_measured
                else None
            ),
            "total_failed_attempts": total_failed,
        },
        "mem_metric_counts": {"pss": pss_count, "maxrss": maxrss_count},
        "total_secs_schema_counts": {"v1": v1_total_count, "v2": v2_total_count},
        "v2_total_secs": _metric_dist(v2_total_vals, total),
        "metrics": metrics_dist,
    }


def cohort_key(record: dict[str, Any] | None) -> tuple[str, int | None, str]:
    """Return comparable `(workload, concurrency, cache_state)` key for a record."""
    if not isinstance(record, dict):
        return ("unspecified", None, "unknown")
    wl = record.get("workload") if record.get("workload") in KNOWN_WORKLOADS else "unspecified"
    conc = record.get("concurrency") if _is_positive_int(record.get("concurrency")) else None
    cs = record.get("cache_state") if record.get("cache_state") in KNOWN_CACHE_STATES else "unknown"
    return (wl, conc, cs)


def format_cohort_label(wl: str, conc: int | None, cs: str) -> str:
    c_str = f"c={conc}" if conc is not None else "c=?"
    return f"{wl} / {c_str} / {cs}"


def summarize_by_cohort(
    records: list[dict[str, Any] | None],
    *,
    window_hours: float | None = None,
    min_samples: int = MIN_COHORT_SAMPLES,
) -> dict[str, Any]:
    """Compute overall summary plus comparable `(workload, concurrency, cache_state)` cohorts."""
    grouped: dict[tuple[str, int | None, str], list[dict[str, Any] | None]] = {}
    for rec in records:
        grouped.setdefault(cohort_key(rec), []).append(rec)

    cohorts: dict[str, Any] = {}
    for key in sorted(grouped, key=lambda k: (k[0] == "unspecified", k[0], k[1] or 0, k[2])):
        wl, conc, cs = key
        label = format_cohort_label(wl, conc, cs)
        cohorts[label] = {
            "workload": wl,
            "concurrency": conc,
            "cache_state": cs,
            **summarize_cohort(grouped[key], window_hours=window_hours, min_samples=min_samples),
        }

    return {
        "overall": summarize_cohort(records, window_hours=window_hours, min_samples=min_samples),
        "cohorts": cohorts,
    }


def _pct_delta(base_val: float | None, cur_val: float | None) -> float | None:
    if base_val is None or cur_val is None or base_val <= 0:
        return None
    return round(((cur_val - base_val) / base_val) * 100.0, 1)


def _assess_target_metric(
    *,
    metric_name: str,
    base_dist: dict[str, Any],
    cur_dist: dict[str, Any],
    target_reduction_pct: float,
    regression_threshold_pct: float,
    min_samples: int,
) -> dict[str, Any]:
    b_n, c_n = int(base_dist.get("measured") or 0), int(cur_dist.get("measured") or 0)
    b_p50, c_p50 = base_dist.get("p50"), cur_dist.get("p50")
    delta_pct = _pct_delta(b_p50, c_p50)
    if b_n < min_samples or c_n < min_samples or delta_pct is None:
        status = "insufficient_data"
    elif delta_pct <= -target_reduction_pct:
        status = "met"
    elif delta_pct <= -5.0:
        status = "improved_below_target"
    elif delta_pct >= regression_threshold_pct:
        status = "regressed"
    else:
        status = "flat"
    return {
        "metric": metric_name,
        "baseline_p50": b_p50,
        "baseline_n": b_n,
        "current_p50": c_p50,
        "current_n": c_n,
        "delta_pct": delta_pct,
        "target_delta_pct": -abs(target_reduction_pct),
        "status": status,
    }


def compare_cohort_summaries(
    baseline: dict[str, Any],
    current: dict[str, Any],
    *,
    cohort_label: str = "overall",
    target_reduction_pct: float = DEFAULT_TARGET_REDUCTION_PCT,
    regression_threshold_pct: float = DEFAULT_REGRESSION_THRESHOLD_PCT,
    min_samples: int = MIN_REGRESSION_SAMPLES,
) -> dict[str, Any]:
    """Compare a current cohort summary against a baseline for #5339 targets, regressions, and cost shifts."""
    b_metrics = baseline.get("metrics") or {}
    c_metrics = current.get("metrics") or {}

    # Choose elapsed metric strictly from comparable schema definitions:
    # Legacy v1 `total_secs` is `build + test + review`, whereas v2 `total_secs` is
    # end-to-end `plan..merge/cleanup`. Never compare v1 against v2 for the #5339 target!
    b_v2_tot = baseline.get("v2_total_secs") or {}
    c_v2_tot = current.get("v2_total_secs") or {}
    if int(b_v2_tot.get("measured") or 0) >= min_samples and int(c_v2_tot.get("measured") or 0) >= min_samples:
        elapsed_key = "total_secs"
        b_elapsed_dist, c_elapsed_dist = b_v2_tot, c_v2_tot
    elif (
        int((b_metrics.get("local_elapsed_secs") or {}).get("measured") or 0) >= min_samples
        and int((c_metrics.get("local_elapsed_secs") or {}).get("measured") or 0) >= min_samples
    ):
        elapsed_key = "local_elapsed_secs"
        b_elapsed_dist = b_metrics.get("local_elapsed_secs") or {}
        c_elapsed_dist = c_metrics.get("local_elapsed_secs") or {}
    else:
        # Neither v2 end-to-end total nor v2 local_elapsed has enough samples on both sides.
        elapsed_key = "total_secs"
        b_elapsed_dist, c_elapsed_dist = b_v2_tot, c_v2_tot

    cpu_key = "spent_cpu_secs"
    if (
        int((c_metrics.get("spent_cpu_secs") or {}).get("measured") or 0) < min_samples
        and int((c_metrics.get("cpu_secs") or {}).get("measured") or 0) >= min_samples
        and int((b_metrics.get("cpu_secs") or {}).get("measured") or 0) >= min_samples
    ):
        cpu_key = "cpu_secs"

    target_elapsed = _assess_target_metric(
        metric_name=elapsed_key,
        base_dist=b_elapsed_dist,
        cur_dist=c_elapsed_dist,
        target_reduction_pct=target_reduction_pct,
        regression_threshold_pct=regression_threshold_pct,
        min_samples=min_samples,
    )
    target_cpu = _assess_target_metric(
        metric_name=cpu_key,
        base_dist=b_metrics.get(cpu_key) or {},
        cur_dist=c_metrics.get(cpu_key) or {},
        target_reduction_pct=target_reduction_pct,
        regression_threshold_pct=regression_threshold_pct,
        min_samples=min_samples,
    )

    noisy_or_small = bool((baseline.get("quality_flags") or []) or (current.get("quality_flags") or []))
    b_sc = baseline.get("total_secs_schema_counts") or {}
    c_sc = current.get("total_secs_schema_counts") or {}
    b_v1, b_v2 = int(b_sc.get("v1") or 0), int(b_sc.get("v2") or 0)
    c_v1, c_v2 = int(c_sc.get("v1") or 0), int(c_sc.get("v2") or 0)
    total_secs_comparable = (
        (b_v2 > 0 and c_v2 > 0 and b_v1 == 0 and c_v1 == 0)
        or (b_v1 > 0 and c_v1 > 0 and b_v2 == 0 and c_v2 == 0)
    )

    b_mm = baseline.get("mem_metric_counts") or {}
    c_mm = current.get("mem_metric_counts") or {}
    b_pss, b_mrss = int(b_mm.get("pss") or 0), int(b_mm.get("maxrss") or 0)
    c_pss, c_mrss = int(c_mm.get("pss") or 0), int(c_mm.get("maxrss") or 0)
    mem_metric_comparable = (
        (b_pss > 0 and c_pss > 0 and b_mrss == 0 and c_mrss == 0)
        or (b_mrss > 0 and c_mrss > 0 and b_pss == 0 and c_pss == 0)
        or (b_pss == 0 and b_mrss == 0 and c_pss == 0 and c_mrss == 0)
    )

    regressions: list[dict[str, Any]] = []
    for metric_name, abs_floor in REGRESSION_CHECK_METRICS:
        if metric_name == "total_secs" and not total_secs_comparable:
            continue
        if metric_name == "peak_mem_mib" and not mem_metric_comparable:
            continue
        bd = b_metrics.get(metric_name) or {}
        cd = c_metrics.get(metric_name) or {}
        b_n, c_n = int(bd.get("measured") or 0), int(cd.get("measured") or 0)
        if b_n < min_samples or c_n < min_samples:
            continue
        for stat_key in ("p50", "p95"):
            bv, cv = bd.get(stat_key), cd.get(stat_key)
            if bv is None or cv is None:
                continue
            delta_pct = _pct_delta(bv, cv)
            if delta_pct is not None and delta_pct >= regression_threshold_pct and (cv - bv) >= abs_floor:
                regressions.append({
                    "cohort": cohort_label,
                    "metric": metric_name,
                    "stat": stat_key,
                    "baseline": bv,
                    "current": cv,
                    "delta_pct": delta_pct,
                    "baseline_n": b_n,
                    "current_n": c_n,
                    "noisy_cohort": noisy_or_small,
                })

    # Detect phase cost-shifting (one phase improved >=15% while another regressed >=15%).
    improved_phases: list[tuple[str, float]] = []
    regressed_phases: list[tuple[str, float]] = []
    for pm in PHASE_SHIFT_METRICS:
        bd = b_metrics.get(pm) or {}
        cd = c_metrics.get(pm) or {}
        if int(bd.get("measured") or 0) < min_samples or int(cd.get("measured") or 0) < min_samples:
            continue
        dp = _pct_delta(bd.get("p50"), cd.get("p50"))
        if dp is None:
            continue
        if dp <= -regression_threshold_pct and (bd["p50"] - cd["p50"]) >= 5.0:
            improved_phases.append((pm, dp))
        elif dp >= regression_threshold_pct and (cd["p50"] - bd["p50"]) >= 5.0:
            regressed_phases.append((pm, dp))

    cost_shifts: list[dict[str, Any]] = []
    if improved_phases and regressed_phases:
        cost_shifts.append({
            "cohort": cohort_label,
            "improved": [{"metric": m, "delta_pct": d} for m, d in improved_phases],
            "regressed": [{"metric": m, "delta_pct": d} for m, d in regressed_phases],
        })

    return {
        "cohort": cohort_label,
        "noisy_or_small": noisy_or_small,
        "target_assessment": {
            "elapsed": target_elapsed,
            "cpu": target_cpu,
        },
        "regressions": regressions,
        "cost_shifts": cost_shifts,
    }


def compare_reports(
    baseline_report: dict[str, Any],
    current_report: dict[str, Any],
    *,
    target_reduction_pct: float = DEFAULT_TARGET_REDUCTION_PCT,
    regression_threshold_pct: float = DEFAULT_REGRESSION_THRESHOLD_PCT,
    min_samples: int = MIN_REGRESSION_SAMPLES,
) -> dict[str, Any]:
    """Compare overall and every matching comparable cohort between baseline and current reports."""
    b_cohorts = baseline_report.get("cohorts") or {}
    c_cohorts = current_report.get("cohorts") or {}
    overlapping_cohorts = sorted(set(b_cohorts) & set(c_cohorts))

    by_cohort: dict[str, Any] = {}
    for label in overlapping_cohorts:
        by_cohort[label] = compare_cohort_summaries(
            b_cohorts[label],
            c_cohorts[label],
            cohort_label=label,
            target_reduction_pct=target_reduction_pct,
            regression_threshold_pct=regression_threshold_pct,
            min_samples=min_samples,
        )

    if not (b_cohorts and c_cohorts):
        overall_cmp = compare_cohort_summaries(
            baseline_report.get("overall") or {},
            current_report.get("overall") or {},
            cohort_label="overall",
            target_reduction_pct=target_reduction_pct,
            regression_threshold_pct=regression_threshold_pct,
            min_samples=min_samples,
        )
        return {
            "overall": overall_cmp,
            "by_cohort": by_cohort,
            "regressions": list(overall_cmp["regressions"]),
            "cost_shifts": list(overall_cmp["cost_shifts"]),
        }

    single_identical_cohort = (
        len(b_cohorts) == 1 and len(c_cohorts) == 1 and set(b_cohorts) == set(c_cohorts)
    )
    comparable_labels = [lbl for lbl in overlapping_cohorts if lbl != "unspecified / c=? / unknown"]

    def _cohort_metric_dist(cohort: dict[str, Any], metric_name: str, *, require_v2_total: bool) -> dict[str, Any]:
        if require_v2_total and metric_name == "total_secs":
            return cohort.get("v2_total_secs") or {}
        return (cohort.get("metrics") or {}).get(metric_name) or {}

    def _matched_cohort_target(
        metric_candidates: tuple[str, ...], *, require_v2_total: bool
    ) -> dict[str, Any]:
        # Keep one consistent metric definition across every cohort included in the aggregate,
        # weighting baseline and current cohort medians by the same fixed baseline sample counts.
        for metric_name in metric_candidates:
            qualifying: list[tuple[str, int, int, float, float]] = []
            for label in comparable_labels:
                bd = _cohort_metric_dist(b_cohorts[label], metric_name, require_v2_total=require_v2_total)
                cd = _cohort_metric_dist(c_cohorts[label], metric_name, require_v2_total=require_v2_total)
                b_n, c_n = int(bd.get("measured") or 0), int(cd.get("measured") or 0)
                b_p50, c_p50 = bd.get("p50"), cd.get("p50")
                if b_n >= min_samples and c_n >= min_samples and isinstance(b_p50, (int, float)) and isinstance(c_p50, (int, float)) and b_p50 > 0:
                    qualifying.append((label, b_n, c_n, float(b_p50), float(c_p50)))
            if qualifying:
                total_w = sum(item[1] for item in qualifying)
                total_cur_n = sum(item[2] for item in qualifying)
                weighted_base = round(sum(item[1] * item[3] for item in qualifying) / total_w, 3)
                weighted_cur = round(sum(item[1] * item[4] for item in qualifying) / total_w, 3)
                delta_pct = _pct_delta(weighted_base, weighted_cur)
                if delta_pct is None:
                    status = "insufficient_data"
                elif delta_pct <= -target_reduction_pct:
                    status = "met"
                elif delta_pct <= -5.0:
                    status = "improved_below_target"
                elif delta_pct >= regression_threshold_pct:
                    status = "regressed"
                else:
                    status = "flat"
                return {
                    "metric": metric_name,
                    "baseline_p50": weighted_base,
                    "baseline_n": total_w,
                    "current_p50": weighted_cur,
                    "current_n": total_cur_n,
                    "delta_pct": delta_pct,
                    "target_delta_pct": -abs(target_reduction_pct),
                    "status": status,
                    "aggregation": "cohort_p50" if len(qualifying) == 1 else "baseline_weighted_cohort_p50",
                    "matched_cohorts": [item[0] for item in qualifying],
                }
        return {
            "metric": metric_candidates[0],
            "baseline_p50": None,
            "baseline_n": 0,
            "current_p50": None,
            "current_n": 0,
            "delta_pct": None,
            "target_delta_pct": -abs(target_reduction_pct),
            "status": "insufficient_data",
            "aggregation": "none",
            "matched_cohorts": [],
        }

    target_elapsed = _matched_cohort_target(("total_secs", "local_elapsed_secs"), require_v2_total=True)
    target_cpu = _matched_cohort_target(("spent_cpu_secs", "cpu_secs"), require_v2_total=False)

    b_ov = baseline_report.get("overall") or {}
    c_ov = current_report.get("overall") or {}
    base_incomparable = (not overlapping_cohorts) or (not comparable_labels and not single_identical_cohort)
    pooled_has_elapsed = any(
        int(_cohort_metric_dist(b_ov, m_name, require_v2_total=req_v2).get("measured") or 0) >= min_samples
        and int(_cohort_metric_dist(c_ov, m_name, require_v2_total=req_v2).get("measured") or 0) >= min_samples
        for m_name, req_v2 in (("total_secs", True), ("local_elapsed_secs", False))
    )
    pooled_has_cpu = any(
        int(_cohort_metric_dist(b_ov, m_name, require_v2_total=False).get("measured") or 0) >= min_samples
        and int(_cohort_metric_dist(c_ov, m_name, require_v2_total=False).get("measured") or 0) >= min_samples
        for m_name in ("spent_cpu_secs", "cpu_secs")
    )
    elapsed_incomparable = base_incomparable or (pooled_has_elapsed and not target_elapsed["matched_cohorts"])
    cpu_incomparable = base_incomparable or (pooled_has_cpu and not target_cpu["matched_cohorts"])
    if elapsed_incomparable:
        target_elapsed["incomparable_cohorts"] = True
    if cpu_incomparable:
        target_cpu["incomparable_cohorts"] = True
    incomparable_cohorts = elapsed_incomparable or cpu_incomparable
    matched_labels = sorted(set(target_elapsed["matched_cohorts"]) | set(target_cpu["matched_cohorts"]))
    noisy_or_small = (
        any(by_cohort[lbl]["noisy_or_small"] for lbl in matched_labels)
        if matched_labels
        else bool((b_ov.get("quality_flags") or []) or (c_ov.get("quality_flags") or []))
    )

    overall_cmp: dict[str, Any] = {
        "cohort": "overall",
        "noisy_or_small": noisy_or_small,
        "target_assessment": {
            "elapsed": target_elapsed,
            "cpu": target_cpu,
        },
        "regressions": [],
        "cost_shifts": [],
    }
    if incomparable_cohorts:
        overall_cmp["incomparable_cohorts"] = True

    all_regressions: list[dict[str, Any]] = []
    all_cost_shifts: list[dict[str, Any]] = []
    for label in overlapping_cohorts:
        cmp = by_cohort[label]
        all_regressions.extend(cmp["regressions"])
        all_cost_shifts.extend(cmp["cost_shifts"])

    return {
        "overall": overall_cmp,
        "by_cohort": by_cohort,
        "regressions": all_regressions,
        "cost_shifts": all_cost_shifts,
    }


def _fmt_secs(val: float | None) -> str:
    if val is None:
        return "n/a"
    total = int(round(val))
    if total < 60:
        return f"{total}s"
    mins, rem = divmod(total, 60)
    if mins < 60:
        return f"{mins}m {rem:02d}s"
    hours, mins = divmod(mins, 60)
    return f"{hours}h {mins:02d}m"


def format_p50_p95(dist: dict[str, Any], *, unit: str = "s") -> str:
    if not dist or not dist.get("measured"):
        return f"n/a (0/{dist.get('total', 0)})"
    p50, p95 = dist["p50"], dist["p95"]
    if unit == "s":
        s50, s95 = _fmt_secs(p50), _fmt_secs(p95)
    elif unit == "cpu":
        s50, s95 = f"{p50:.0f}s", f"{p95:.0f}s"
    elif unit == "mib":
        s50, s95 = f"{p50:.0f} MiB", f"{p95:.0f} MiB"
    elif unit == "gibh":
        s50, s95 = f"{p50:.2f}", f"{p95:.2f}"
    else:
        s50, s95 = f"{p50:g}", f"{p95:g}"
    return f"{s50} / {s95} ({dist['measured']}/{dist['total']}, {dist['coverage_pct']:.0f}%)"


def render_report_markdown(report: dict[str, Any], comparison: dict[str, Any] | None = None) -> str:
    """Render a concise Markdown summary of cohorts, resources, coverage, and regressions."""
    ov = report.get("overall") or {}
    m = ov.get("metrics") or {}
    flags = ", ".join(ov.get("quality_flags") or []) or "ok"
    tp = ov.get("throughput_changes_per_hour")
    tp_str = f"{tp:.2f} changes/h" if tp is not None else "n/a"

    lines = [
        "# MDK Agent Workflow Metrics Report",
        "",
        f"- **Sample:** {ov.get('total_changes', 0)} changes ({ov.get('metrics_count', 0)} with `mdk-metrics`, "
        f"{ov.get('metrics_coverage_pct', 0.0):.1f}% coverage), throughput {tp_str}, quality `{flags}`",
        "",
        "## Overall Metrics (p50 / p95, coverage)",
        "",
        "| Metric | p50 / p95 (measured/total, cov%) |",
        "| --- | --- |",
        f"| Elapsed (`total_secs`) | {format_p50_p95(m.get('total_secs') or {}, unit='s')} |",
        f"| Active (`active_secs`) | {format_p50_p95(m.get('active_secs') or {}, unit='s')} |",
        f"| First feedback | {format_p50_p95(m.get('first_feedback_secs') or {}, unit='s')} |",
        f"| Build / Test / Review | {format_p50_p95(m.get('build_secs') or {}, unit='s')} ; "
        f"{format_p50_p95(m.get('test_secs') or {}, unit='s')} ; {format_p50_p95(m.get('review_secs') or {}, unit='s')} |",
        f"| Queue wait | {format_p50_p95(m.get('queue_secs') or {}, unit='s')} |",
        f"| Spent wall (incl. retries/canceled) | {format_p50_p95(m.get('spent_wall_secs') or {}, unit='s')} |",
        f"| CPU / landed change (`spent_cpu_secs`) | {format_p50_p95(m.get('spent_cpu_secs') or {}, unit='cpu')} |",
        f"| Peak memory (`peak_mem_mib`) | {format_p50_p95(m.get('peak_mem_mib') or {}, unit='mib')} |",
        f"| Target growth / GiB-h | {format_p50_p95(m.get('target_growth_mib') or {}, unit='mib')} ; "
        f"{format_p50_p95(m.get('target_gib_hours') or {}, unit='gibh')} GiB-h |",
    ]

    cohorts = report.get("cohorts") or {}
    if cohorts:
        lines.extend([
            "",
            "## Comparable Cohorts",
            "",
            "| Cohort (`workload / conc / cache`) | n | Elapsed p50 / p95 | CPU p50 / p95 | Peak Mem p50 | Target Growth p50 | Flags |",
            "| --- | ---: | --- | --- | --- | --- | --- |",
        ])
        for label, c in cohorts.items():
            cm = c.get("metrics") or {}
            cflags = ", ".join(c.get("quality_flags") or []) or "ok"
            pm = cm.get("peak_mem_mib") or {}
            tg = cm.get("target_growth_mib") or {}
            pm_s = f"{pm['p50']:.0f} MiB" if pm.get("p50") is not None else "n/a"
            tg_s = f"{tg['p50']:.0f} MiB" if tg.get("p50") is not None else "n/a"
            lines.append(
                f"| `{label}` | {c.get('total_changes', 0)} | {format_p50_p95(cm.get('total_secs') or {}, unit='s')} | "
                f"{format_p50_p95(cm.get('spent_cpu_secs') or {}, unit='cpu')} | {pm_s} | {tg_s} | `{cflags}` |"
            )

    if comparison is not None:
        lines.extend(["", "## Tracker Target & Regressions", ""])
        ov_cmp = comparison.get("overall") or {}
        incomp = bool(ov_cmp.get("incomparable_cohorts"))
        ta = ov_cmp.get("target_assessment") or {}
        for label_t, key_t in (("Elapsed", "elapsed"), ("CPU/change", "cpu")):
            item = ta.get(key_t) or {}
            dp = f"{item['delta_pct']:+.1f}%" if item.get("delta_pct") is not None else "n/a"
            tgt = item.get("target_delta_pct")
            tgt_txt = f"{tgt:g}% target" if isinstance(tgt, (int, float)) else "-30% target"
            agg = item.get("aggregation")
            mc = item.get("matched_cohorts") or []
            if agg == "baseline_weighted_cohort_p50":
                detail = (
                    f"baseline-weighted avg of {len(mc)} matched cohort p50s: "
                    f"baseline={item.get('baseline_p50')}, current={item.get('current_p50')}, delta={dp}"
                )
            elif agg == "cohort_p50":
                detail = (
                    f"matched cohort p50: baseline={item.get('baseline_p50')}, "
                    f"current={item.get('current_p50')}, delta={dp}"
                )
            else:
                item_incomp = bool(item.get("incomparable_cohorts")) or incomp
                reason = "; incomparable cohorts" if (item_incomp and item.get("status") == "insufficient_data") else ""
                detail = (
                    f"baseline p50={item.get('baseline_p50')}, current p50={item.get('current_p50')}, "
                    f"delta={dp}{reason}"
                )
            lines.append(
                f"- **{label_t} ({tgt_txt})** (`{item.get('metric')}`): `{item.get('status')}` ({detail})"
            )
        regs = comparison.get("regressions") or []
        if regs:
            lines.append("- **Flagged regressions:**")
            for r in regs:
                noisy_tag = " [noisy/small cohort]" if r.get("noisy_cohort") else ""
                lines.append(
                    f"  - `{r['cohort']}` `{r['metric']}` {r['stat']}: {r['baseline']} -> {r['current']} "
                    f"({r['delta_pct']:+.1f}%, n={r['baseline_n']}->{r['current_n']}){noisy_tag}"
                )
        else:
            lines.append("- **Flagged regressions:** none.")
        shifts = comparison.get("cost_shifts") or []
        if shifts:
            lines.append("- **Phase cost shifts:**")
            for s in shifts:
                imp = ", ".join(f"{x['metric']} ({x['delta_pct']:+.1f}%)" for x in s["improved"])
                reg = ", ".join(f"{x['metric']} ({x['delta_pct']:+.1f}%)" for x in s["regressed"])
                lines.append(f"  - `{s['cohort']}`: improved [{imp}] while regressed [{reg}]")

    return "\n".join(lines) + "\n"


def _load_records_file(path: Path) -> list[dict[str, Any] | None]:
    raw_text = path.read_text(encoding="utf-8").strip()
    if not raw_text:
        return []
    if path.suffix == ".jsonl":
        items = [json.loads(line) for line in raw_text.splitlines() if line.strip()]
    else:
        parsed = json.loads(raw_text)
        if isinstance(parsed, list):
            items = parsed
        elif isinstance(parsed, dict) and isinstance(parsed.get("records"), list):
            items = parsed["records"]
        elif isinstance(parsed, dict):
            items = [parsed]
        else:
            raise ValueError(f"unsupported metrics input structure in {path}")

    out: list[dict[str, Any] | None] = []
    for item in items:
        if item is None:
            out.append(None)
        elif isinstance(item, dict):
            # Accept raw `verify_plan.py metrics --json` output, raw PR objects with `body`, or direct `mdk_metrics` dicts.
            if isinstance(item.get("mdk_metrics"), dict):
                out.append(sanitize_published_metrics(item["mdk_metrics"], include_legacy_nulls=False))
            elif isinstance(item.get("mdk_metrics_comment"), str):
                out.append(parse_mdk_metrics(item["mdk_metrics_comment"]))
            elif isinstance(item.get("body"), str):
                out.append(parse_mdk_metrics(item["body"]))
            else:
                sanitized = sanitize_published_metrics(item, include_legacy_nulls=False)
                out.append(sanitized if sanitized else None)
        else:
            out.append(None)
    return out


def load_summary_file(path: Path) -> dict[str, Any]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(data, dict) and "overall" in data and "cohorts" in data:
        return data
    # Accept unmodified `workflow_metrics.py report --format json` envelope (`{"report": ..., "comparison": ...}`).
    if isinstance(data, dict) and isinstance(data.get("report"), dict):
        rep = data["report"]
        if "overall" in rep and "cohorts" in rep:
            return rep
    # Allow passing a `morning_digest.py --format json` dump directly as a baseline.
    if isinstance(data, dict):
        vel = (data.get("github") or {}).get("mdk_velocity") or {}
        if isinstance(vel.get("window_7d"), dict) and "workflow" in vel["window_7d"]:
            return vel["window_7d"]["workflow"]
    raise ValueError(f"{path} is not a workflow_metrics report or morning_digest JSON baseline")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Aggregate MDK agent workflow metrics and detect regressions.")
    sub = parser.add_subparsers(dest="subcommand", required=True)

    p_rep = sub.add_parser("report", help="Summarize raw run/PR records by comparable workload and concurrency.")
    p_rep.add_argument("--input", type=Path, required=True, help="JSON or JSONL file of task metrics or PR objects.")
    p_rep.add_argument("--window-hours", type=float, default=None, help="Observation window hours for throughput.")
    p_rep.add_argument("--baseline", type=Path, default=None, help="Optional baseline report JSON to compare against.")
    p_rep.add_argument("--format", choices=("markdown", "json"), default="markdown")

    p_cmp = sub.add_parser("compare", help="Compare two saved workflow_metrics JSON reports.")
    p_cmp.add_argument("--baseline", type=Path, required=True)
    p_cmp.add_argument("--current", type=Path, required=True)
    p_cmp.add_argument("--target-reduction-pct", type=float, default=DEFAULT_TARGET_REDUCTION_PCT)
    p_cmp.add_argument("--regression-threshold-pct", type=float, default=DEFAULT_REGRESSION_THRESHOLD_PCT)
    p_cmp.add_argument("--format", choices=("markdown", "json"), default="markdown")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.subcommand == "report":
        records = _load_records_file(args.input)
        report = summarize_by_cohort(records, window_hours=args.window_hours)
        comparison = compare_reports(load_summary_file(args.baseline), report) if args.baseline else None
        payload = {"report": report, "comparison": comparison}
        if args.format == "json":
            print(json.dumps(payload, indent=2, sort_keys=True))
        else:
            print(render_report_markdown(report, comparison), end="")
        return 0

    if args.subcommand == "compare":
        baseline = load_summary_file(args.baseline)
        current = load_summary_file(args.current)
        comparison = compare_reports(
            baseline,
            current,
            target_reduction_pct=args.target_reduction_pct,
            regression_threshold_pct=args.regression_threshold_pct,
        )
        if args.format == "json":
            print(json.dumps(comparison, indent=2, sort_keys=True))
        else:
            print(render_report_markdown(current, comparison), end="")
        return 0

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
