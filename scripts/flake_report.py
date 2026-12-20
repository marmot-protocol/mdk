#!/usr/bin/env python3
"""Rank flaky tests from hosted and bare-metal Canary runs.

Every test job wraps nextest in scripts/ci_runner.py, which writes a JUnit
report into the job's `ci-runner-<job>-<index>-<attempt>` artifact. GitHub
keeps those artifacts for seven days. This script lists recent `canary.yml`
scheduled and dispatched runs by default (override `--workflow` and `--event`
for historical `ci.yml` `merge_group` runs), downloads only the test jobs' artifacts, and
keeps a compact per-run summary in a local cache, so a rerun fetches only runs
it has not seen. Cached summaries outlive the artifacts, so a longer window
works from the cache.

Before each run it re-reads the GitHub API rate limit and stops fetching once
fewer than `--reserve` calls remain, then reports the leaderboard from what it
has, with a note saying the data is partial. A run is cached only once all of
its reports are in, so a run cut off midway is fetched again next time.

The bare-metal Canary on `mdk-ci-1` uploads no reports. The Bisect Agent there
parses each finished run's log with `bare_metal_run` and keeps the last eight
days of runs in `bare-metal.json` on the `flake-feed` branch, which this
script reads (`--bare-metal-feed`). Each row says which Canary saw it.

Only test names, panic locations and the panic message line leave a report or
a bare-metal log.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import datetime as dt
import gzip
import hashlib
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import threading
import time
import zipfile
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path

CACHE_VERSION = 3
DEFAULT_REPO = "marmot-protocol/mdk"
DEFAULT_EVENTS = "schedule,workflow_dispatch"
HOSTED, BARE_METAL = "hosted", "bare metal"
FEED_BRANCH = "flake-feed"
FEED_PATH = "bare-metal.json"
DEFAULT_JOBS = ("rust-test", "cli-e2e", "relay-runtime", "relay-e2e", "conformance", "conformance-extras")
# A testcase with one of these failed every attempt; nextest adds a
# rerunFailure for each retry after the first failure.
HARD_FAILURES = {"failure", "error"}
RETRY_FAILURES = {"rerunFailure", "rerunError"}
FLAKY_FAILURES = {"flakyFailure", "flakyError"}
# CI cancelling a job interrupts the test it was running; that is not a test failure.
CANCELLED = re.compile(r"\((SIGTERM|SIGINT|SIGHUP)\)")
PANIC = re.compile(r"panicked at (\S+?:\d+:\d+):?\s*$")
RATE_LIMITED = re.compile(r"rate limit|HTTP 429|abuse detection", re.IGNORECASE)
SERVER_ERROR = re.compile(r"HTTP 5\d\d")
# Bare-metal Canary logs hold nextest's human-readable output between the
# canary script's `=== [time] STEP|PASS|FAIL: <step> ===` lines. Only known
# bare-metal step names are accepted so arbitrary command output cannot spoof
# headers or leak local paths into the public feed.
KNOWN_BARE_METAL_STEPS = frozenset({
    "fast-ci",
    "cargo-audit",
    "wasm-check",
    "android-check",
    "workspace-nextest",
    "simulator-smoke",
})
CANARY_STEP = re.compile(r"^=== \[([^\]]*)\] (STEP|PASS|FAIL): (.+?)(?:\s*===)?\s*$")
BARE_METAL_RUN_ID = re.compile(r"^canary-\d{8}T\d{6}Z-([0-9a-f]{7,40})$")
STEP_TIME_ONLY = re.compile(r"^(\d{2}):(\d{2}):(\d{2})Z$")
STEP_ISO_TIME = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
MIDNIGHT_ROLLOVER_SECS = 12 * 3600
# A result line, in the grammar `bisect_agent/classifier.py` documents for the pinned
# cargo-nextest: long or short status, optional stress counters and progress.
NEXTEST_RESULT = re.compile(
    r"^\s*(?:\[\s*\d+(?:/\d+)?\s*\]\s+)?(?:TRY\s+\d+\s+)?"
    r"(PASS|LEAK|FAIL|XFAIL|TIMEOUT|TMT|ABORT|ABRT|LEAK-FAIL|LKFL|EXECFAIL|SIG[A-Z0-9]+)"
    r"\s+\[[^\]]*\]\s+(?:\[\s*\d+(?:/\d+)?\s*\]\s+)?(?:\([^)]*\)\s+)?(\S+)\s+(\S+)\s*$")
# Any nextest event line, which ends the output printed under a failed attempt.
NEXTEST_EVENT = re.compile(r"^\s*(?:\[\s*\d+(?:/\d+)?\s*\]\s+)?(?:TRY \d+ |RETRY \d+/\d+ )?[A-Z][A-Z-]*(?: \d+/\d+)? \[")
NEXTEST_START = re.compile(r"^\s*Starting \d+ tests? across ")
# The recap after `Summary` repeats the result lines already counted.
NEXTEST_SUMMARY = re.compile(r"^\s*Summary \[")
NEXTEST_PASSED = {"PASS", "LEAK"}
NEXTEST_CANCELLED = {"SIGTERM", "SIGINT", "SIGHUP"}
MAX_FAILURE_OUTPUT_LINES = 400
# A run that fails more tests than this is broken, not flaky.
MAX_RUN_OUTCOMES = 100
RETRY_DELAYS = (2.0, 10.0)
MAX_REPORT_BYTES = 256 * 1024 * 1024
MAX_MESSAGE_CHARS = 240
MAX_SAMPLES = 5
# The features ci.yml builds these packages' tests with; without them some
# tests do not exist or behave differently.
STRESS_FEATURES = {
    "cgka-engine": "test-policy-overrides,test-crash-hooks",
    "marmot-app": "test-policy-overrides",
    "marmot-app-tests": "test-policy-overrides",
    "marmot-session": "test-policy-overrides",
    "wn-cli": "test-policy-overrides",
}


class MalformedReport(ValueError):
    """A JUnit report that is not the XML nextest writes."""


class RateLimited(RuntimeError):
    """Fewer API calls than the reserve remain, or GitHub refused a call for its rate limit."""


class GhError(RuntimeError):
    """A `gh` call failed for a reason other than the rate limit."""


@dataclass
class Outcome:
    classname: str
    name: str
    flaky: int = 0
    failed: int = 0
    samples: list[list[str]] = field(default_factory=list)

    def add_sample(self, sample: list[str]) -> None:
        if sample not in self.samples and len(self.samples) < MAX_SAMPLES:
            self.samples.append(sample)


def failure_sample(element: ET.Element) -> list[str]:
    """Return [location, message line] for one failed attempt.

    A panic yields its location and the line right after it, which is the
    panic message (empty if the next line is not). Anything else (a timeout,
    a signal) yields only nextest's failure type, never output.
    """
    lines = (element.text or element.get("message") or "").splitlines()
    return panic_sample(lines, element.get("type") or "test failure")


def panic_sample(lines: list[str], fallback: str) -> list[str]:
    for index, line in enumerate(lines):
        match = PANIC.search(line)
        if match is None:
            continue
        message = lines[index + 1].strip() if index + 1 < len(lines) else ""
        if message.startswith("note: run with `RUST_BACKTRACE"):
            message = ""
        return [match.group(1), message[:MAX_MESSAGE_CHARS]]
    return ["", fallback[:MAX_MESSAGE_CHARS]]


def parse_report(data: bytes) -> tuple[list[str], dict[str, Outcome]]:
    """Parse one nextest JUnit report into (test ids seen, failed-attempt outcomes)."""
    if b"<!DOCTYPE" in data or b"<!ENTITY" in data:
        raise MalformedReport("JUnit reports carry no DTD")
    try:
        root = ET.fromstring(data)
    except ET.ParseError as error:
        raise MalformedReport(str(error)) from error
    if root.tag not in {"testsuites", "testsuite"}:
        raise MalformedReport(f"unexpected root element {root.tag!r}")
    seen: list[str] = []
    outcomes: dict[str, Outcome] = {}
    for case in root.iter("testcase"):
        name = case.get("name")
        if not name:
            raise MalformedReport("testcase without a name")
        classname = case.get("classname")
        # Both halves can hold `::`, so a tab keeps a unit test and an
        # integration test with the same joined path apart.
        test = f"{classname}\t{name}"
        seen.append(test)
        failures = [child for child in case if child.tag in HARD_FAILURES | RETRY_FAILURES | FLAKY_FAILURES]
        attempts = [child for child in failures if not CANCELLED.search(child.get("message") or "")]
        if not attempts:
            continue
        outcome = outcomes.setdefault(test, Outcome(classname or "", name))
        # A retry cut off by cancellation never passed either.
        hard = any(child.tag in HARD_FAILURES for child in failures)
        for child in attempts:
            if hard:
                outcome.failed += 1
            else:
                outcome.flaky += 1
            outcome.add_sample(failure_sample(child))
    return seen, outcomes


def _step_timestamp_secs(
    raw: str, *, anchor_secs: int | None, day_offset: int, format_kind: str | None
) -> tuple[int | None, int, str | None]:
    """Parse a bare-metal step timestamp into monotonic seconds, handling UTC midnight rollover."""
    if STEP_ISO_TIME.fullmatch(raw):
        if format_kind == "time":
            return None, day_offset, format_kind
        try:
            total = int(parse_time(raw).timestamp())
        except ValueError:
            return None, day_offset, format_kind
        if anchor_secs is not None and total < anchor_secs:
            return None, day_offset, "iso"
        return total, day_offset, "iso"
    match = STEP_TIME_ONLY.fullmatch(raw)
    if match is None or format_kind == "iso":
        return None, day_offset, format_kind
    hours, minutes, seconds = (int(part) for part in match.groups())
    if hours > 23 or minutes > 59 or seconds > 59:
        return None, day_offset, format_kind
    total = day_offset + hours * 3600 + minutes * 60 + seconds
    if anchor_secs is not None and total < anchor_secs:
        if anchor_secs - total > MIDNIGHT_ROLLOVER_SECS:
            day_offset += 86400
            total += 86400
        else:
            # Small backward clock step (e.g. NTP slew): skip rather than adding 86,400s.
            return None, day_offset, "time"
    return total, day_offset, "time"


def bare_metal_run(run_id: str, created_at: str, log: str) -> dict:
    """Summarize one bare-metal Canary log as the `flake-feed` branch keeps it.

    Counts nextest's live result lines; a test that passed in any attempt
    flaked, one that never did failed every attempt. `complete` says every
    canary step passed, so the run ran every test; the leaderboard counts such a
    run as seen for every test, since the log keeps no per-test record it could
    publish compactly. Also extracts compact run health telemetry (`sha`,
    `duration_secs`, `step_durations`, `failed_step`) from known Canary step
    headers.
    """
    lines = log.splitlines()
    attempts: dict[str, list[list[str]]] = {}
    passed: set[str] = set()
    steps = {"STEP": 0, "PASS": 0, "FAIL": 0}
    step_starts: dict[str, int] = {}
    step_durations: dict[str, int] = {}
    first_step_ts: int | None = None
    last_terminal_ts: int | None = None
    prev_ts: int | None = None
    day_offset = 0
    ts_format: str | None = None
    failed_step: str | None = None
    in_recap = False
    for index, line in enumerate(lines):
        step = CANARY_STEP.match(line)
        if step is not None and step.group(3).strip() in KNOWN_BARE_METAL_STEPS:
            raw_time, kind, step_name = step.group(1).strip(), step.group(2), step.group(3).strip()
            steps[kind] += 1
            ts, day_offset, ts_format = _step_timestamp_secs(
                raw_time, anchor_secs=prev_ts, day_offset=day_offset, format_kind=ts_format
            )
            if ts is not None:
                prev_ts = ts
            if kind == "STEP":
                if ts is not None:
                    if first_step_ts is None:
                        first_step_ts = ts
                    step_starts[step_name] = ts
            else:
                if ts is not None:
                    last_terminal_ts = ts
                    started_at = step_starts.pop(step_name, None)
                    if started_at is not None and ts >= started_at:
                        step_durations[step_name] = ts - started_at
                else:
                    step_starts.pop(step_name, None)
                if kind == "FAIL" and failed_step is None:
                    failed_step = step_name
            in_recap = False
            continue
        if NEXTEST_START.match(line):
            in_recap = False
            continue
        if NEXTEST_SUMMARY.match(line):
            in_recap = True
            continue
        result = NEXTEST_RESULT.match(line)
        if result is None or in_recap:
            continue
        status, binary_id, name = result.groups()
        test = f"{binary_id}\t{name}"
        if status in NEXTEST_PASSED:
            passed.add(test)
            continue
        if status in NEXTEST_CANCELLED:
            continue
        output = []
        for follow in lines[index + 1:index + 1 + MAX_FAILURE_OUTPUT_LINES]:
            if NEXTEST_EVENT.match(follow) or CANARY_STEP.match(follow):
                break
            output.append(follow)
        attempts.setdefault(test, []).append(panic_sample(output, status))
    outcomes = {}
    for test, samples in sorted(attempts.items())[:MAX_RUN_OUTCOMES]:
        binary_id, _, name = test.partition("\t")
        outcome = Outcome(binary_id, name)
        for sample in samples:
            if test in passed:
                outcome.flaky += 1
            else:
                outcome.failed += 1
            outcome.add_sample(sample)
        outcomes[test] = {"classname": outcome.classname, "name": outcome.name, "flaky": outcome.flaky,
                          "failed": outcome.failed, "samples": outcome.samples}
    complete = steps["STEP"] > 0 and steps["PASS"] == steps["STEP"] and not steps["FAIL"]
    sha_match = BARE_METAL_RUN_ID.fullmatch(run_id)
    duration_secs = (
        last_terminal_ts - first_step_ts
        if not step_starts and first_step_ts is not None and last_terminal_ts is not None and last_terminal_ts >= first_step_ts
        else None
    )
    return {
        "run_id": run_id,
        "created_at": created_at,
        "sha": sha_match.group(1) if sha_match else None,
        "complete": complete,
        "duration_secs": duration_secs,
        "step_durations": step_durations,
        "failed_step": failed_step,
        "outcomes": outcomes,
    }


class GitHub:
    """The few GitHub API calls this report needs, made through `gh`."""

    def __init__(self, repo: str, gh: str = "gh") -> None:
        self.repo = repo
        self.gh = gh

    def _call(self, path: str, params: dict[str, str] | None = None, accept: str | None = None) -> bytes:
        command = [self.gh, "api", "-X", "GET", path]
        if accept:
            command += ["-H", f"Accept: {accept}"]
        for key, value in (params or {}).items():
            command += ["-f", f"{key}={value}"]
        for delay in (*RETRY_DELAYS, None):
            try:
                result = subprocess.run(command, capture_output=True, timeout=600, check=False)
            except (OSError, subprocess.TimeoutExpired) as error:
                raise GhError(f"gh api {path}: {error}") from error
            if result.returncode == 0:
                return result.stdout
            message = result.stderr.decode("utf-8", "replace").strip().splitlines()
            message = message[-1] if message else f"exit {result.returncode}"
            if RATE_LIMITED.search(message):
                raise RateLimited
            # GitHub answers some artifact downloads with a transient 5xx.
            if delay is None or not SERVER_ERROR.search(message):
                raise GhError(f"gh api {path}: {message}")
            time.sleep(delay)
        raise AssertionError("unreachable")

    def _json(self, path: str, params: dict[str, str] | None = None):
        try:
            return json.loads(self._call(path, params))
        except json.JSONDecodeError as error:
            raise GhError(f"gh api {path}: invalid JSON") from error

    def core_remaining(self) -> int:
        # GET /rate_limit does not count against the limit.
        return int(self._json("rate_limit")["resources"]["core"]["remaining"])

    def runs(self, workflow: str, event: str, since: dt.datetime) -> tuple[list[dict], str | None]:
        """Return the runs created since `since`, newest first, and why the list is short, if it is.

        `event` is one event or a comma-separated list; GitHub filters on one
        event, so a list is filtered here. GitHub serves at most 1,000 runs for
        one query. A rate limit hit after the first page keeps the pages already
        listed.
        """
        events = event.split(",")
        params = {"created": f">={since.strftime('%Y-%m-%dT%H:%M:%SZ')}", "per_page": "100"}
        if len(events) == 1:
            params["event"] = event
        runs: list[dict] = []
        for page in range(1, 11):
            try:
                body = self._json(f"repos/{self.repo}/actions/workflows/{workflow}/runs",
                                  {**params, "page": str(page)})
            except RateLimited:
                if not runs:
                    raise
                return runs, "the API rate limit was reached"
            batch = body.get("workflow_runs", [])
            runs += batch if len(events) == 1 else [run for run in batch if run.get("event") in events]
            if len(batch) < 100:
                return runs, None
        return runs, "GitHub lists at most 1,000" if int(body.get("total_count", len(runs))) > len(runs) else None

    def artifacts(self, run_id: int) -> list[dict]:
        artifacts: list[dict] = []
        for page in range(1, 11):
            body = self._json(f"repos/{self.repo}/actions/runs/{run_id}/artifacts",
                              {"per_page": "100", "page": str(page)})
            batch = body.get("artifacts", [])
            artifacts += batch
            if len(batch) < 100:
                break
        return artifacts

    def artifact_zip(self, artifact_id: int) -> bytes:
        return self._call(f"repos/{self.repo}/actions/artifacts/{artifact_id}/zip")

    def file(self, path: str, ref: str) -> bytes:
        return self._call(f"repos/{self.repo}/contents/{path}", {"ref": ref}, accept="application/vnd.github.raw+json")


def empty_summary(run: dict) -> dict:
    return {"version": CACHE_VERSION, "run_id": run["id"], "run_attempt": run.get("run_attempt", 1),
            "created_at": run["created_at"], "conclusion": run.get("conclusion"),
            "reports": 0, "malformed": 0, "expired": 0, "tests": [], "outcomes": {}}


def add_report(summary: dict, data: bytes) -> None:
    try:
        seen, outcomes = parse_report(data)
    except MalformedReport:
        summary["malformed"] += 1
        return
    summary["reports"] += 1
    tests = set(summary["tests"])
    tests.update(seen)
    summary["tests"] = sorted(tests)
    for test, outcome in outcomes.items():
        merged = summary["outcomes"].setdefault(test, {
            "classname": outcome.classname, "name": outcome.name, "flaky": 0, "failed": 0, "samples": []})
        merged["flaky"] += outcome.flaky
        merged["failed"] += outcome.failed
        for sample in outcome.samples:
            if sample not in merged["samples"] and len(merged["samples"]) < MAX_SAMPLES:
                merged["samples"].append(sample)


def add_artifact(summary: dict, archive: bytes) -> None:
    """Read the JUnit reports straight out of one artifact zip, never to disk."""
    try:
        with zipfile.ZipFile(io.BytesIO(archive)) as bundle:
            for member in bundle.infolist():
                if member.is_dir() or not member.filename.endswith(".xml"):
                    continue
                if member.file_size > MAX_REPORT_BYTES:
                    summary["malformed"] += 1
                    continue
                add_report(summary, bundle.read(member))
    except zipfile.BadZipFile:
        summary["malformed"] += 1


class Cache:
    """One gzip JSON summary per completed run."""

    def __init__(self, root: Path) -> None:
        self.root = root

    def path(self, run_id: int) -> Path:
        return self.root / f"run-{int(run_id)}.json.gz"

    def load(self, run_id: int) -> dict | None:
        try:
            with gzip.open(self.path(run_id), "rt", encoding="utf-8") as handle:
                summary = json.load(handle)
        except (OSError, ValueError, EOFError):
            return None
        return summary if summary.get("version") == CACHE_VERSION else None

    def store(self, summary: dict) -> None:
        self.root.mkdir(parents=True, exist_ok=True)
        fd, temp = tempfile.mkstemp(dir=self.root, prefix=".run-", suffix=".tmp")
        try:
            with os.fdopen(fd, "wb") as raw, gzip.open(raw, "wt", encoding="utf-8") as handle:
                json.dump(summary, handle, separators=(",", ":"))
            os.replace(temp, self.path(summary["run_id"]))
        except BaseException:
            Path(temp).unlink(missing_ok=True)
            raise

    def all(self) -> list[dict]:
        summaries = []
        for path in sorted(self.root.glob("run-*.json.gz")):
            summary = self.load(int(path.name.removeprefix("run-").removesuffix(".json.gz")))
            if summary is not None:
                summaries.append(summary)
        return summaries

    def prune(self, since: dt.datetime) -> int:
        removed = 0
        for summary in self.all():
            if parse_time(summary["created_at"]) < since:
                self.path(summary["run_id"]).unlink(missing_ok=True)
                removed += 1
        return removed


def parse_time(value: str) -> dt.datetime:
    return dt.datetime.fromisoformat(value.replace("Z", "+00:00"))


def fetch_run(github: GitHub, run: dict, artifact_name: re.Pattern[str], reserve: int,
              stop: threading.Event) -> dict:
    """Fetch one run's reports, or raise RateLimited once the rate limit is under the reserve.

    Runs other workers already started finish, so the reserve must cover them.
    """
    try:
        if stop.is_set() or github.core_remaining() < reserve:
            raise RateLimited
        matching = [artifact for artifact in github.artifacts(run["id"])
                    if artifact_name.fullmatch(artifact.get("name", ""))]
        selected = [artifact for artifact in matching if not artifact.get("expired")]
        summary = empty_summary(run)
        # An expired artifact never comes back; the summary remembers the gap.
        summary["expired"] = len(matching) - len(selected)
        for artifact in selected:
            add_artifact(summary, github.artifact_zip(artifact["id"]))
    except RateLimited:
        stop.set()
        raise
    return summary


@dataclass
class Collection:
    summaries: list[dict]
    listed: int = 0
    fetched: int = 0
    unfetched: int = 0
    in_progress: int = 0
    listing_failed: bool = False
    notes: list[str] = field(default_factory=list)


def cache_root(args: argparse.Namespace) -> Path:
    """A cache directory per repository, workflow, event and job selection.

    A summary holds only the selected jobs' reports, so another selection
    must not reuse it.
    """
    selection = json.dumps([args.repo, args.workflow, args.event, sorted(set(args.jobs))])
    return args.cache_dir / f"v{CACHE_VERSION}-{hashlib.sha256(selection.encode()).hexdigest()[:16]}"


def collect(args: argparse.Namespace, since: dt.datetime, github: GitHub | None) -> Collection:
    cache = Cache(cache_root(args))
    if args.prune:
        cache.prune(since)
    collection = Collection([])
    # A run whose newer attempt was not fetched is left out, not reported from its older attempt.
    missing: set[int] = set()
    if github is not None:
        try:
            if github.core_remaining() < args.reserve:
                raise RateLimited
            runs, cut = github.runs(args.workflow, args.event, since)
            if cut:
                collection.notes.append(f"Partial data: only the newest {len(runs)} runs of the window "
                                        f"were listed ({cut}).")
        except RateLimited:
            collection.notes.append("The GitHub API rate limit was under the reserve before runs could be listed; "
                                    "this report uses cached runs only.")
            runs = []
        except GhError as error:
            print(f"flake_report: {error}", file=sys.stderr)
            collection.notes.append("Listing runs failed; this report uses cached runs only.")
            collection.listing_failed = True
            runs = []
        collection.listed = len(runs)
        artifact_name = re.compile(
            r"ci-runner-(?:" + "|".join(re.escape(job) for job in args.jobs) + r")-\d+-\d+")
        pending, rerunning = [], 0
        for run in runs:
            if run.get("status") != "completed":
                # A rerun in progress leaves out its older cached attempt too.
                collection.in_progress += 1
                if cache.load(run["id"]) is not None:
                    rerunning += 1
                    missing.add(run["id"])
                continue
            cached = cache.load(run["id"])
            if cached is None or cached.get("run_attempt", 1) < run.get("run_attempt", 1):
                pending.append(run)
        pending.sort(key=lambda run: run["created_at"], reverse=True)
        failed = 0
        stop = threading.Event()
        with concurrent.futures.ThreadPoolExecutor(max_workers=args.parallel) as pool:
            futures = {pool.submit(fetch_run, github, run, artifact_name, args.reserve, stop): run
                       for run in pending}
            for future in concurrent.futures.as_completed(futures):
                try:
                    summary = future.result()
                except RateLimited:
                    collection.unfetched += 1
                    missing.add(futures[future]["id"])
                    continue
                except GhError as error:
                    print(f"flake_report: {error}", file=sys.stderr)
                    failed += 1
                    missing.add(futures[future]["id"])
                    continue
                cache.store(summary)
                collection.fetched += 1
        if collection.unfetched:
            collection.notes.append(
                f"Partial data: the GitHub API rate limit reached the reserve before {collection.unfetched} of "
                f"{len(pending)} new runs were fetched. Run again after the limit resets; "
                "the cache keeps the runs fetched in full.")
        if failed:
            collection.notes.append(f"{failed} runs could not be fetched and are left out; "
                                    "a rerun tries them again.")
        if rerunning:
            collection.notes.append(f"{rerunning} runs are being rerun, so their earlier attempts are left out "
                                    "until the rerun finishes.")
    collection.summaries = [summary for summary in cache.all()
                            if parse_time(summary["created_at"]) >= since and summary["run_id"] not in missing]
    if args.bare_metal_feed:
        if github is None:
            collection.notes.append("Bare-metal Canary runs are left out when the report runs offline.")
        else:
            collection.summaries += bare_metal_summaries(github, args.bare_metal_feed, since, collection.notes)
    return collection


def bare_metal_summaries(github: GitHub, branch: str, since: dt.datetime, notes: list[str]) -> list[dict]:
    """The bare-metal Canary runs on `branch` created since `since`, as run summaries."""
    try:
        feed = json.loads(github.file(FEED_PATH, branch))
        runs = [run for run in feed["runs"] if parse_time(run["created_at"]) >= since]
        summaries = [{"source": BARE_METAL, "run_id": str(run["run_id"]), "created_at": run["created_at"],
                      "complete": run["complete"] is True, "outcomes": dict(run["outcomes"]),
                      "reports": 1, "malformed": 0, "expired": 0} for run in runs]
    except (RateLimited, GhError, ValueError, TypeError, KeyError, AttributeError) as error:
        print(f"flake_report: bare-metal feed: {error!r}", file=sys.stderr)
        notes.append(f"The bare-metal Canary feed (`{branch}` branch) could not be read, so this report "
                     "has hosted runs only.")
        return []
    return summaries


def partition_leaderboard(summaries: list[dict]) -> tuple[list[dict], list[dict]]:
    """Split observed failures into intermittent tests and hard failures.

    A test is intermittent when a retry passed after a failed attempt, or when
    it failed every attempt in two runs with a run between them where it
    passed. A deterministic regression fails in one unbroken stretch of runs,
    and `--retries 0` jobs never retry, so both stay under Hard failures.
    Hosted and bare-metal runs count apart: a test seen failing on both has a
    row for each.
    """
    rows: dict[tuple[str, str], dict] = {}
    for summary in summaries:
        source = summary.get("source", HOSTED)
        for test, outcome in summary["outcomes"].items():
            classname = outcome["classname"]
            row = rows.setdefault((source, test), {
                "test": outcome["name"], "package": classname.partition("::")[0],
                "binary_id": classname, "source": source, "flaky_attempts": 0, "failed_attempts": 0,
                "runs_seen": 0, "failing_runs": [], "first_seen": created_date(summary),
                "last_seen": created_date(summary), "samples": []})
            row["flaky_attempts"] += outcome["flaky"]
            row["failed_attempts"] += outcome["failed"]
            row["failing_runs"].append(summary["run_id"])
            row["first_seen"] = min(row["first_seen"], created_date(summary))
            row["last_seen"] = max(row["last_seen"], created_date(summary))
            for location, message in outcome["samples"]:
                sample = {"location": location, "message": message}
                if sample not in row["samples"] and len(row["samples"]) < MAX_SAMPLES:
                    row["samples"].append(sample)
    # Per row, (created_at, failed every attempt) for each run that ran the test.
    history: dict[tuple[str, str], list[tuple[dt.datetime, bool]]] = {key: [] for key in rows}
    for summary in summaries:
        source = summary.get("source", HOSTED)
        # A bare-metal run records no tests that passed; one whose every step passed ran them all.
        tests = set(summary["tests"]) if "tests" in summary else None
        for (row_source, test), row in rows.items():
            if row_source != source:
                continue
            outcome = summary["outcomes"].get(test)
            ran = test in tests if tests is not None else summary.get("complete") is True
            if outcome is None and not ran:
                continue
            row["runs_seen"] += 1
            failed_every_attempt = outcome is not None and outcome["flaky"] == 0
            history[(row_source, test)].append((parse_time(summary["created_at"]), failed_every_attempt))
    for key, row in rows.items():
        row["failing_runs"] = sorted(set(row["failing_runs"]))
        runs = [failed for _, failed in sorted(history[key])]
        hard = [index for index, failed in enumerate(runs) if failed]
        row["intermittent"] = row["flaky_attempts"] > 0 or (
            len(hard) > 1 and not all(runs[hard[0]:hard[-1] + 1]))
        # nextest names a unit-test binary after its package and an
        # integration binary `<package>::<target>`, as the JUnit classname does.
        features = STRESS_FEATURES.get(row["package"])
        row["stress"] = (f"just flake-stress {row['package']} "
                         f"'binary_id({row['binary_id']}) & test(={row['test']})'"
                         + (f" 40 --features {features}" if features else ""))
    flaky_rows = sorted(
        (row for row in rows.values() if row["intermittent"]),
        key=lambda row: (-row["flaky_attempts"], -row["failed_attempts"], row["binary_id"], row["test"],
                         row["source"]),
    )
    failed_rows = sorted(
        (row for row in rows.values() if not row["intermittent"]),
        key=lambda row: (-row["failed_attempts"], row["binary_id"], row["test"], row["source"]),
    )
    return flaky_rows, failed_rows


def created_date(summary: dict) -> str:
    return parse_time(summary["created_at"]).strftime("%Y-%m-%d")


def code(text: str) -> str:
    """A Markdown code span, widened when the text holds a backtick."""
    return f"`` {text} ``" if "`" in text else f"`{text}`"


def render_markdown(report: dict, top: int, samples: int, failed_top: int | None = None) -> str:
    rows = report["tests"]
    failed_rows = report.get("failed_tests", [])
    if failed_top is None:
        failed_top = top
    runs = report["runs"]
    flaky = sum(row["flaky_attempts"] for row in rows)
    flaky_hard = sum(row["failed_attempts"] for row in rows)
    pure_failed = sum(row["failed_attempts"] for row in failed_rows)
    flaky_summary = f"{flaky} failed attempts that passed on retry"
    if flaky_hard:
        flaky_summary += f" and {flaky_hard} hard-failed attempts"
    lines = [
        "# Flaky test leaderboard",
        "",
        f"Generated {report['generated_at']} from {runs['with_reports']} `{report.get('event', 'schedule')}` "
        f"`{report['workflow']}` runs with test reports and {runs.get('bare_metal', 0)} bare-metal Canary runs, "
        f"created since {report['since']}. "
        f"{len(rows)} flaky tests ({flaky_summary}); "
        f"{len(failed_rows)} non-flaky tests failed every attempt ({pure_failed} attempts, separated below).",
        "",
        "Counts are failed attempts. A test is flaky when a retry passed after a failed attempt, or when it "
        "failed every attempt in two runs with a passing run between them. Other tests that failed every "
        "attempt, such as deterministic regressions and `--retries 0` jobs (such as `relay-runtime`), are "
        "listed separately under Hard failures. Source says which Canary ran the test: hosted (`canary.yml`) "
        "or bare metal (`mdk-ci-1`); a test that failed on both has a row for each. Runs seen counts the hosted "
        "runs whose reports include the test, or the bare-metal runs that passed every step or failed the test.",
    ]
    if runs["malformed_reports"]:
        lines += ["", f"{runs['malformed_reports']} report files could not be parsed and are left out."]
    for note in report["notes"]:
        lines += ["", f"> **Note:** {note}"]
    if not rows:
        lines += ["", "No test passed on retry after failing in this window."]
    else:
        lines += ["", "| # | Test | Package (binary) | Flaky | Failed | Runs seen | First seen | Last seen | Source |",
                  "| ---: | --- | --- | ---: | ---: | ---: | --- | --- | --- |"]
        for rank, row in enumerate(rows[:top], 1):
            lines.append(f"| {rank} | {code(row['test'])} | {code(row['binary_id'])} | {row['flaky_attempts']} | "
                         f"{row['failed_attempts']} | {row['runs_seen']} | {row['first_seen']} | {row['last_seen']} | "
                         f"{row.get('source', HOSTED)} |")
        if len(rows) > top:
            more = len(rows) - top
            lines += ["", f"{more} more flaky {'test is' if more == 1 else 'tests are'} not shown."]
        if samples:
            lines += ["", "## Failure samples"]
            for rank, row in enumerate(rows[:samples], 1):
                lines += ["", f"{rank}. {code(row['test'])} ({row.get('source', HOSTED)})", "",
                          f"   {code(row['stress'])}", ""]
                for sample in row["samples"]:
                    where = code(sample["location"]) + ": " if sample["location"] else ""
                    lines.append(f"   - {where}{code(sample['message'])}" if sample["message"] else f"   - {where}")
    if failed_rows and failed_top > 0:
        lines += [
            "",
            "## Hard failures (failed every attempt)",
            "",
            "| # | Test | Package (binary) | Failed | Runs seen | First seen | Last seen | Source |",
            "| ---: | --- | --- | ---: | ---: | --- | --- | --- |",
        ]
        for rank, row in enumerate(failed_rows[:failed_top], 1):
            lines.append(f"| {rank} | {code(row['test'])} | {code(row['binary_id'])} | {row['failed_attempts']} | "
                         f"{row['runs_seen']} | {row['first_seen']} | {row['last_seen']} | "
                         f"{row.get('source', HOSTED)} |")
        if len(failed_rows) > failed_top:
            more = len(failed_rows) - failed_top
            lines += ["", f"{more} more non-flaky {'test' if more == 1 else 'tests'} failed every attempt."]
    return "\n".join(lines) + "\n"


def fit_markdown(report: dict, top: int, samples: int, max_chars: int) -> str:
    """Drop hard-failure rows, sample sections, then flaky table rows, until the Markdown fits."""
    failed_top = min(top, len(report.get("failed_tests", [])))
    samples = min(samples, len(report["tests"]))
    while True:
        text = render_markdown(report, top, samples, failed_top=failed_top)
        if len(text) <= max_chars or (top <= 1 and samples == 0 and failed_top == 0):
            return text
        if failed_top:
            failed_top -= 1
        elif samples:
            samples -= 1
        else:
            top -= 1


def build_report(args: argparse.Namespace, since: dt.datetime, collection: Collection) -> dict:
    summaries = collection.summaries
    hosted = [s for s in summaries if s.get("source", HOSTED) == HOSTED]
    expired = [s for s in summaries if s["expired"]]
    if expired:
        collection.notes.append(
            f"Partial data: {sum(s['expired'] for s in expired)} test reports in {len(expired)} runs had "
            "expired before they were fetched, so those runs count without them.")
    flaky_rows, failed_rows = partition_leaderboard(summaries)
    return {
        "generated_at": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        "repo": args.repo, "workflow": args.workflow, "event": args.event,
        "since": since.strftime("%Y-%m-%d %H:%M UTC"),
        "runs": {"cached": len(hosted), "with_reports": sum(1 for s in hosted if s["reports"]),
                 "bare_metal": len(summaries) - len(hosted),
                 "listed": collection.listed, "fetched": collection.fetched,
                 "unfetched": collection.unfetched, "in_progress": collection.in_progress,
                 "malformed_reports": sum(s["malformed"] for s in summaries),
                 "expired_reports": sum(s["expired"] for s in summaries)},
        # Every note says what this report is missing.
        "partial": bool(collection.notes),
        "notes": collection.notes,
        "tests": flaky_rows,
        "failed_tests": failed_rows,
    }


def default_cache_dir() -> Path:
    base = os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache"
    return Path(base) / "mdk-flake-report"


def parse_args(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n", 1)[0])
    parser.add_argument("--repo", default=DEFAULT_REPO)
    parser.add_argument("--workflow", default="canary.yml")
    parser.add_argument("--event", default=DEFAULT_EVENTS,
                        help=f"comma-separated run events to rank (default: {DEFAULT_EVENTS})")
    parser.add_argument("--bare-metal-feed", default=FEED_BRANCH, metavar="BRANCH",
                        help=f"branch holding bare-metal Canary runs; empty leaves them out (default: {FEED_BRANCH})")
    parser.add_argument("--days", type=float, default=7.0,
                        help="window of runs to report; CI keeps the artifacts for 7 days (default: 7)")
    parser.add_argument("--jobs", type=lambda value: [job for job in value.split(",") if job],
                        default=list(DEFAULT_JOBS), help="comma-separated CI job ids whose reports count")
    parser.add_argument("--cache-dir", type=Path, default=default_cache_dir())
    parser.add_argument("--offline", action="store_true", help="report from the cache without calling GitHub")
    parser.add_argument("--prune", action="store_true", help="drop cached runs older than the window")
    parser.add_argument("--parallel", type=int, default=8, help="runs fetched at once (default: 8)")
    # A run takes about 20 calls, and runs already started finish past the reserve.
    parser.add_argument("--reserve", type=int, default=300,
                        help="start no run once fewer API calls than this remain in the hourly limit (default: 300)")
    parser.add_argument("--top", type=int, default=50, help="table rows (default: 50)")
    parser.add_argument("--samples", type=int, default=20, help="tests with failure samples (default: 20)")
    parser.add_argument("--max-chars", type=int, default=0,
                        help="shrink the Markdown to fit this many characters (an issue body takes 65536)")
    parser.add_argument("--output", type=Path, help="write the Markdown here instead of stdout")
    parser.add_argument("--json", type=Path, help="also write the full leaderboard as JSON")
    args = parser.parse_args(argv)
    if args.parallel < 1 or args.days <= 0 or args.top < 1 or args.samples < 0 or not args.jobs:
        parser.error("--parallel, --days and --top must be positive, --samples not negative, --jobs not empty")
    return args


def main(argv: list[str] | None = None, github: GitHub | None = None) -> int:
    args = parse_args(argv)
    since = dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=args.days)
    if github is None and not args.offline:
        github = GitHub(args.repo)
    collection = collect(args, since, None if args.offline else github)
    report = build_report(args, since, collection)
    if collection.listing_failed:
        # A board built only from the cache would look current; publish none.
        print("flake_report: listing runs failed; is gh authenticated?", file=sys.stderr)
        return 1
    markdown = (fit_markdown(report, args.top, args.samples, args.max_chars) if args.max_chars
                else render_markdown(report, args.top, args.samples))
    if args.output:
        args.output.write_text(markdown, encoding="utf-8")
    else:
        sys.stdout.write(markdown)
    if args.json:
        args.json.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    if report["partial"]:
        print("flake_report: partial data; see the note in the report", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
