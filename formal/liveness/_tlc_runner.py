"""Shared pinned-TLC runner for formal/liveness/verify_*.py scripts."""

from __future__ import annotations

import argparse
from collections.abc import Callable, Iterable
import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import time

PINNED_JAR_SHA256 = "936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88"
WORKTREE = Path(__file__).resolve().parents[2]
STATE_COUNT_RE = re.compile(r"([\d,]+) states generated, ([\d,]+) distinct states found")


def _resolve_expected_exit(case: tuple, temporal_cases: set[str]) -> tuple[str, str, str, str, int]:
    if len(case) == 6:
        name, source, config, expected, _negative, expected_exit = case
        return name, source, config, expected, expected_exit
    if len(case) == 5:
        name, source, config, expected, negative = case
        expected_exit = (13 if name in temporal_cases else 12) if negative else 0
        return name, source, config, expected, expected_exit
    raise ValueError(f"unexpected case tuple length {len(case)}: {case[0]!r}")


def run_suite(
    model_name: str,
    description: str,
    build_cases: Callable[[Path, str], Iterable[tuple]],
    *,
    default_timeout: int = 300,
    extra_tlc_args: tuple[str, ...] = (),
    temporal_cases: Iterable[str] = (),
) -> None:
    parser = argparse.ArgumentParser(description=description)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--jar", type=Path)
    parser.add_argument("--timeout-seconds", type=int, default=default_timeout)
    parser.add_argument(
        "--case",
        action="append",
        dest="cases",
        help="Run only the named case(s); repeat to select more than one.",
    )
    args = parser.parse_args()
    if args.timeout_seconds <= 0:
        parser.error("timeout must be positive")

    os.umask(0o077)
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%S.%fZ")
    output = args.out.resolve() / stamp
    output.mkdir(parents=True)

    liveness_dir = WORKTREE / "formal/liveness"
    model = (liveness_dir / f"{model_name}.tla").read_text()
    env_jar = os.environ.get("TLA2TOOLS_JAR")
    jar = (
        args.jar
        or (Path(env_jar) if env_jar else WORKTREE / "target/tla/tla2tools-v1.7.4.jar")
    ).resolve()
    jar_sha256 = hashlib.sha256(jar.read_bytes()).hexdigest()
    if jar_sha256 != PINNED_JAR_SHA256:
        raise SystemExit("Use the repository-pinned TLC v1.7.4 jar; run just _tla-tools first")

    version = subprocess.run(["java", "-version"], capture_output=True, text=True, check=True)
    (output / "tool-version.txt").write_text(version.stdout + version.stderr)

    temporal_set = set(temporal_cases)
    all_cases = list(build_cases(WORKTREE, model))
    if args.cases:
        available = {case[0] for case in all_cases}
        unknown = [name for name in args.cases if name not in available]
        if unknown:
            raise SystemExit(f"Unknown case(s) for {model_name}: {', '.join(unknown)}")
        selected = set(args.cases)
        all_cases = [case for case in all_cases if case[0] in selected]
    results = []
    for raw_case in all_cases:
        name, source, config, expected, expected_exit = _resolve_expected_exit(raw_case, temporal_set)
        case_dir = output / name
        case_dir.mkdir(exist_ok=True)
        (case_dir / f"{model_name}.tla").write_text(source)
        (case_dir / f"{model_name}.cfg").write_text(config)
        command = [
            "java",
            "-XX:+UseParallelGC",
            "-Xmx2g",
            f"-Djava.io.tmpdir={case_dir}",
            "-Dtlc2.tool.fp.FPSet.impl=tlc2.tool.fp.MemFPSet",
            "-jar",
            str(jar),
            "-workers",
            "1",
            "-deadlock",
            *extra_tlc_args,
            "-metadir",
            str(case_dir / "states"),
            "-config",
            f"{model_name}.cfg",
            f"{model_name}.tla",
        ]
        started = time.monotonic()
        result = dict(
            case=name,
            command=command,
            expected_exit=expected_exit,
            expected_named_result=expected,
            model_sha256=hashlib.sha256(source.encode()).hexdigest(),
            cfg_sha256=hashlib.sha256(config.encode()).hexdigest(),
            workers=1,
            backend="MemFPSet",
            jar_sha256=jar_sha256,
        )
        try:
            with (case_dir / "run.log").open("w") as stream:
                process = subprocess.run(
                    command,
                    cwd=case_dir,
                    stdout=stream,
                    stderr=subprocess.STDOUT,
                    timeout=args.timeout_seconds,
                )
            log = (case_dir / "run.log").read_text()
            valid = expected in log and process.returncode == expected_exit
            valid = valid and "unexpected exception" not in log and "Parsing or semantic" not in log
            result.update(exit=process.returncode, valid=valid)
        except subprocess.TimeoutExpired:
            result.update(exit=None, valid=False, timeout_seconds=args.timeout_seconds)
        log = (case_dir / "run.log").read_text()
        counts = STATE_COUNT_RE.findall(log)
        result.update(
            seconds=round(time.monotonic() - started, 3),
            generated_states=int(counts[-1][0].replace(",", "")) if counts else None,
            distinct_states=int(counts[-1][1].replace(",", "")) if counts else None,
        )
        results.append(result)
        (output / "RESULTS.json").write_text(json.dumps(results, indent=2) + "\n")
        print(json.dumps(result), flush=True)
        if not result["valid"]:
            print(log[-2000:], flush=True)
            raise SystemExit(1)

    print(json.dumps({"passed": True, "evidence": str(output)}))
