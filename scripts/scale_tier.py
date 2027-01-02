#!/usr/bin/env python3
"""Dedicated bare-metal and weekly scale & process-kill test tier runner.

Runs the heavy `#[ignore]` suites intentionally held out of PR, Canary, and RC
gates so they execute continuously on bare metal (`mdk-ci-1`) and in the
standalone weekly workflow without slowing down merge or release gates.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import datetime as dt
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
import tempfile
import time
from typing import Any
from urllib.parse import urlparse


REPO_ROOT = Path(__file__).resolve().parent.parent
SCHEMA_VERSION = "mdk-scale-tier-summary/v1"
MILESTONE_KEYS = frozenset({"stage", "members", "elapsed_ms"})
MILESTONE_NAME_RE = re.compile(r"^milestone-[A-Za-z0-9._-]+\.json$")
DEFAULT_STRFRY_MEMBERS = (25, 50)
STRFRY_MIN_MEMBERS = 25
STRFRY_MAX_MEMBERS = 200


@dataclass(frozen=True)
class StepSpec:
    name: str
    package: str
    target_args: tuple[str, ...]
    filter_expr: str
    expected_tests: tuple[str, ...]
    release: bool = False
    test_threads: int | None = None
    profile: str = "ci"
    success_output: str | None = None
    # Packages rebuilt with debug assertions inside the optimized profile.
    debug_assertion_packages: tuple[str, ...] = ()


@dataclass(frozen=True)
class LaneSpec:
    name: str
    description: str
    default_included: bool
    steps: tuple[StepSpec, ...]


def _exact_union(tests: tuple[str, ...]) -> str:
    return " | ".join(f"test(={name})" for name in tests)


RECOVERY_PROOF_TESTS = (
    "public_app_runner_stalled_relay_does_not_loop",
    "public_app_runner_stalled_relay_does_not_loop_bob_current",
    "public_app_runner_finishes_five_thousand_owed_events",
    "public_app_runner_opens_multi_epoch_history_while_a_relay_stalls",
    "public_app_runner_orders_six_thousand_backlog_messages_before_live_input",
    "public_app_runner_fences_nonempty_reqs_but_not_empty_ones",
    "public_app_runner_holds_live_input_while_every_relay_stalls_history",
)

CROSS_ROUTE_SOAK_TESTS = (
    "four_party_cross_route_recovery_app_runtime_equivalence_soak",
    "four_party_cross_route_recovery_process_equivalence_soak",
    "four_party_cross_route_process_restart_permutations_match_unified_route",
)

RETAINED_HISTORY_TEST = "startup_scaling::startup_retained_history"
STARTUP_SCALING_TESTS = (
    "startup_scaling::startup_scaling_groups_0",
    "startup_scaling::startup_scaling_groups_10",
    "startup_scaling::startup_scaling_groups_100",
    "startup_scaling::startup_scaling_groups_1000",
    "startup_scaling::startup_scaling_groups_3000",
    "startup_scaling::startup_scaling_roster_8",
    "startup_scaling::startup_scaling_roster_64",
    "startup_scaling::startup_scaling_messages_32",
)

CREATE_DM_SCALING_TESTS = (
    "create_dm_scaling::create_dm_scaling_chats_300",
    "create_dm_scaling::create_dm_scaling_chats_1000",
)

STRFRY_CREATE_TEST = "app_runtime::strfry_process_scale::app_group_through_strfry_processes"
STRFRY_RESUME_TEST = "app_runtime::strfry_process_scale::resumed_group_after_strfry_restart"

LANES: tuple[LaneSpec, ...] = (
    LaneSpec(
        name="pq-wire-sizes",
        description="Regenerate and verify 2/16/64/256-member post-quantum wire-size fixtures",
        default_included=True,
        steps=(
            StepSpec(
                name="pq-wire-sizes-fixture",
                package="marmot-app",
                target_args=("--lib",),
                filter_expr="test(=tests::pq_wire_sizes::pq_wire_sizes_match_the_fixture_at_every_roster)",
                expected_tests=(
                    "tests::pq_wire_sizes::pq_wire_sizes_match_the_fixture_at_every_roster",
                ),
                test_threads=1,
            ),
        ),
    ),
    LaneSpec(
        name="recovery-proofs",
        description="Seven slow public-app recovery-runner proofs (5k owed events, 6k backlog, stalled relays)",
        default_included=True,
        steps=(
            StepSpec(
                name="recovery-runner-proofs",
                package="cgka-conformance-simulator",
                target_args=("--test", "app_runtime_journeys"),
                filter_expr=_exact_union(RECOVERY_PROOF_TESTS),
                expected_tests=RECOVERY_PROOF_TESTS,
                release=True,
                test_threads=1,
            ),
        ),
    ),
    LaneSpec(
        name="large-account",
        description="396-group startup/send acceptance case plus release-mode startup and DM scaling suites",
        default_included=True,
        steps=(
            StepSpec(
                name="large-account-send",
                package="cgka-conformance-simulator",
                target_args=("--test", "app_runtime_journeys"),
                filter_expr="test(=large_account_send::public_app_sends_during_large_account_startup_and_recovery)",
                expected_tests=(
                    "large_account_send::public_app_sends_during_large_account_startup_and_recovery",
                ),
                release=True,
                test_threads=1,
            ),
            StepSpec(
                name="startup-scaling",
                package="marmot-app-tests",
                target_args=("--test", "app"),
                filter_expr=f"test(/^startup_scaling::/) - test(={RETAINED_HISTORY_TEST})",
                expected_tests=STARTUP_SCALING_TESTS,
                release=True,
                test_threads=1,
                success_output="immediate",
            ),
            StepSpec(
                name="create-direct-message-scaling",
                package="marmot-app-tests",
                target_args=("--test", "app"),
                filter_expr="test(/^create_dm_scaling::/)",
                expected_tests=CREATE_DM_SCALING_TESTS,
                release=True,
                test_threads=1,
                success_output="immediate",
            ),
            # Run both scaling suites before the 10,000-message fixture.
            StepSpec(
                name="startup-retained-history",
                package="marmot-app-tests",
                target_args=("--test", "app"),
                filter_expr=f"test(={RETAINED_HISTORY_TEST})",
                expected_tests=(RETAINED_HISTORY_TEST,),
                release=True,
                test_threads=1,
                success_output="immediate",
            ),
        ),
    ),
    LaneSpec(
        name="process-kills",
        description="Real-process kill schedule and 20-trial / 12-permutation cross-route restart soaks",
        default_included=True,
        steps=(
            StepSpec(
                name="seeded-recovery-kills",
                package="cgka-conformance-simulator",
                target_args=("--test", "app_runtime_journeys"),
                filter_expr="test(=app_generated_variance::seeded_recovery_schedule_survives_real_process_kills)",
                expected_tests=(
                    "app_generated_variance::seeded_recovery_schedule_survives_real_process_kills",
                ),
                release=True,
                test_threads=1,
            ),
            StepSpec(
                name="cross-route-process-soaks",
                package="cgka-conformance-simulator",
                target_args=("--test", "process_orchestrator"),
                filter_expr=_exact_union(CROSS_ROUTE_SOAK_TESTS),
                expected_tests=CROSS_ROUTE_SOAK_TESTS,
                release=True,
                test_threads=1,
                # The app-runtime soak compares against the engine's legacy
                # profile, which release builds leave out.
                debug_assertion_packages=("cgka-engine", "cgka-conformance-simulator"),
            ),
        ),
    ),
    LaneSpec(
        name="strfry-scale",
        description="Process-isolated 25-200 member public-app probe against a local loopback strfry relay",
        default_included=False,
        steps=(
            StepSpec(
                name="app-group-through-strfry",
                package="cgka-conformance-simulator",
                target_args=("--lib",),
                filter_expr=f"test(={STRFRY_CREATE_TEST})",
                expected_tests=(STRFRY_CREATE_TEST,),
                release=True,
                test_threads=1,
            ),
            StepSpec(
                name="resumed-group-after-strfry-restart",
                package="cgka-conformance-simulator",
                target_args=("--lib",),
                filter_expr=f"test(={STRFRY_RESUME_TEST})",
                expected_tests=(STRFRY_RESUME_TEST,),
                release=True,
                test_threads=1,
            ),
        ),
    ),
)

LANES_BY_NAME: dict[str, LaneSpec] = {lane.name: lane for lane in LANES}
DEFAULT_LANE_NAMES: tuple[str, ...] = tuple(lane.name for lane in LANES if lane.default_included)
ALL_LANE_NAMES: tuple[str, ...] = tuple(lane.name for lane in LANES)


def resolve_lanes(requested: list[str] | None) -> tuple[LaneSpec, ...]:
    tokens = requested if requested else ["default"]
    ordered: list[LaneSpec] = []
    seen: set[str] = set()
    for token in tokens:
        if token == "default":
            names = DEFAULT_LANE_NAMES
        elif token == "all":
            names = ALL_LANE_NAMES
        elif token in LANES_BY_NAME:
            names = (token,)
        else:
            valid = ", ".join(("default", "all", *ALL_LANE_NAMES))
            raise ValueError(f"unknown lane {token!r}; valid choices: {valid}")
        for name in names:
            if name not in seen:
                seen.add(name)
                ordered.append(LANES_BY_NAME[name])
    return tuple(ordered)


def validate_strfry_url(url: str) -> str:
    parsed = urlparse(url)
    if parsed.scheme != "ws" or parsed.hostname != "127.0.0.1" or parsed.port is None:
        raise ValueError(
            "strfry-url must be a loopback ws://127.0.0.1:<port> URL"
        )
    if parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise ValueError("strfry-url must not include credentials, query, or fragment")
    return url


def parse_strfry_members(raw: str) -> tuple[int, ...]:
    parts = [part.strip() for part in raw.split(",") if part.strip()]
    if not parts:
        raise ValueError("strfry-members must contain at least one member count")
    counts: list[int] = []
    for part in parts:
        try:
            count = int(part)
        except ValueError as exc:
            raise ValueError(f"invalid member count {part!r}") from exc
        if not (STRFRY_MIN_MEMBERS <= count <= STRFRY_MAX_MEMBERS):
            raise ValueError(
                f"strfry member count {count} out of range ({STRFRY_MIN_MEMBERS}..={STRFRY_MAX_MEMBERS})"
            )
        if count not in counts:
            counts.append(count)
    return tuple(counts)


def _validate_strfry_options(args: argparse.Namespace) -> tuple[str, tuple[int, ...], list[str] | None]:
    if not args.dry_run and not args.strfry_url:
        raise ValueError("strfry-scale requires --strfry-url ws://127.0.0.1:<port>")
    strfry_url = (
        validate_strfry_url(args.strfry_url)
        if args.strfry_url
        else "ws://127.0.0.1:7777"
    )
    members_list = parse_strfry_members(args.strfry_members)
    restart_cmd = shlex.split(args.strfry_restart_cmd) if args.strfry_restart_cmd else None
    return strfry_url, members_list, restart_cmd


def _debug_assertion_args(step: StepSpec) -> list[str]:
    return [
        arg
        for name in step.debug_assertion_packages
        for arg in ("--config", f"profile.release.package.{name}.debug-assertions=true")
    ]


def build_nextest_run_cmd(
    step: StepSpec,
    *,
    use_verify_lock: bool = False,
) -> list[str]:
    cmd: list[str] = ["cargo", "nextest", "run"]
    if step.release:
        cmd.append("--release")
    cmd.extend(_debug_assertion_args(step))
    cmd.extend(["-p", step.package])
    cmd.extend(step.target_args)
    cmd.extend([
        "--locked",
        "--profile",
        step.profile,
        "--retries",
        "0",
        "--run-ignored",
        "ignored-only",
        "--no-tests",
        "fail",
    ])
    if step.test_threads is not None:
        cmd.extend(["--test-threads", str(step.test_threads)])
    if step.success_output is not None:
        cmd.extend(["--success-output", step.success_output])
    cmd.extend(["-E", step.filter_expr])
    if use_verify_lock:
        cmd = [
            sys.executable,
            "scripts/with_verify_lock.py",
            "--label",
            f"scale-tier:{step.name}",
            "--",
            *cmd,
        ]
    return cmd


def build_nextest_list_cmd(step: StepSpec) -> list[str]:
    cmd: list[str] = ["cargo", "nextest", "list"]
    if step.release:
        cmd.append("--release")
    cmd.extend(_debug_assertion_args(step))
    cmd.extend(["-p", step.package])
    cmd.extend(step.target_args)
    cmd.extend([
        "--locked",
        "--profile",
        step.profile,
        "--run-ignored",
        "ignored-only",
        "--message-format",
        "json",
        "-E",
        step.filter_expr,
    ])
    return cmd


def build_conformance_node_cmd(*, release: bool = True) -> list[str]:
    cmd = ["cargo", "build"]
    if release:
        cmd.append("--release")
    cmd.extend([
        "--locked",
        "-p",
        "cgka-conformance-simulator",
        "--bin",
        "cgka-conformance-node",
    ])
    return cmd


def conformance_node_binary_path(
    repo_root: Path,
    *,
    cargo_target_dir: Path | None = None,
    env: dict[str, str] | None = None,
    release: bool = True,
) -> Path:
    if cargo_target_dir is not None:
        target_dir = cargo_target_dir
    elif env and env.get("CARGO_TARGET_DIR"):
        target_dir = Path(env["CARGO_TARGET_DIR"])
    else:
        target_dir = repo_root / "target"
    if not target_dir.is_absolute():
        target_dir = repo_root / target_dir
    profile_dir = "release" if release else "debug"
    suffix = ".exe" if os.name == "nt" else ""
    return (target_dir / profile_dir / f"cgka-conformance-node{suffix}").resolve()


def extract_matched_tests(nextest_json: dict[str, Any]) -> set[str]:
    matched: set[str] = set()
    suites = nextest_json.get("rust-suites")
    if not isinstance(suites, dict):
        raise ValueError("nextest list JSON missing rust-suites")
    for suite in suites.values():
        testcases = suite.get("testcases", {})
        for name, meta in testcases.items():
            status = meta.get("filter-match", {}).get("status")
            if status == "matches":
                matched.add(name)
    return matched


def verify_selectors(
    lanes: tuple[LaneSpec, ...],
    repo_root: Path,
    *,
    cargo_target_dir: Path | None = None,
) -> list[str]:
    errors: list[str] = []
    env = {**os.environ, "PAGER": "cat"}
    if cargo_target_dir is not None:
        env["CARGO_TARGET_DIR"] = str(cargo_target_dir)
    for lane in lanes:
        for step in lane.steps:
            cmd = build_nextest_list_cmd(step)
            proc = subprocess.run(
                cmd,
                cwd=repo_root,
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            if proc.returncode != 0:
                errors.append(
                    f"{lane.name}/{step.name}: nextest list exited {proc.returncode}: "
                    f"{proc.stderr.strip()}"
                )
                continue
            try:
                payload = json.loads(proc.stdout)
                actual = extract_matched_tests(payload)
            except (json.JSONDecodeError, ValueError) as exc:
                errors.append(f"{lane.name}/{step.name}: invalid nextest JSON: {exc}")
                continue
            expected = set(step.expected_tests)
            if actual != expected:
                missing = sorted(expected - actual)
                extra = sorted(actual - expected)
                errors.append(
                    f"{lane.name}/{step.name}: selector mismatch "
                    f"(missing={missing}, extra={extra})"
                )
            else:
                print(
                    f"verified {lane.name}/{step.name}: {len(actual)} ignored test(s)",
                    flush=True,
                )
    return errors


def _ensure_private_dir(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(path, 0o700)


def _write_private_json(path: Path, data: Any) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.fchmod(fd, 0o600)
    except Exception:
        os.close(fd)
        raise
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2, sort_keys=True)
        fh.write("\n")


def _open_private_log(path: Path):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.fchmod(fd, 0o600)
    except Exception:
        os.close(fd)
        raise
    return os.fdopen(fd, "w", encoding="utf-8")


def copy_sanitized_strfry_milestones(artifacts_dir: Path, dest_dir: Path) -> list[str]:
    """Copy only validated milestone-*.json files (never account homes or DBs)."""
    copied: list[str] = []
    if not artifacts_dir.is_dir():
        return copied
    _ensure_private_dir(dest_dir)
    for entry in sorted(artifacts_dir.iterdir()):
        if not entry.is_file() or not MILESTONE_NAME_RE.fullmatch(entry.name):
            continue
        payload = json.loads(entry.read_text(encoding="utf-8"))
        if not isinstance(payload, dict) or set(payload.keys()) != MILESTONE_KEYS:
            raise ValueError(f"unexpected milestone schema in {entry.name}")
        _write_private_json(dest_dir / entry.name, payload)
        copied.append(entry.name)
    return copied


def _run_command(
    cmd: list[str],
    *,
    cwd: Path,
    env: dict[str, str],
    log_path: Path | None,
    dry_run: bool,
) -> tuple[int, float]:
    started = time.monotonic()
    if dry_run:
        return 0, 0.0
    if log_path is None:
        proc = subprocess.run(cmd, cwd=cwd, env=env, check=False)
        return proc.returncode, round(time.monotonic() - started, 3)
    with _open_private_log(log_path) as log_fh:
        proc = subprocess.run(
            cmd,
            cwd=cwd,
            env=env,
            stdout=log_fh,
            stderr=subprocess.STDOUT,
            check=False,
        )
    return proc.returncode, round(time.monotonic() - started, 3)


def _run_strfry_lane(
    lane: LaneSpec,
    *,
    args: argparse.Namespace,
    strfry_config: tuple[str, tuple[int, ...], list[str] | None],
    cargo_target_dir: Path | None,
    out_dir: Path | None,
    repo_root: Path,
    base_env: dict[str, str],
) -> list[dict[str, Any]]:
    strfry_url, members_list, restart_cmd = strfry_config
    create_step, resume_step = lane.steps

    results: list[dict[str, Any]] = []
    build_cmd = build_conformance_node_cmd(release=create_step.release)
    build_log = out_dir / f"{lane.name}__build-conformance-node.log" if out_dir else None
    print(f"[{lane.name}] build-conformance-node: {' '.join(build_cmd)}", flush=True)
    rc_build, elapsed_build = _run_command(
        build_cmd, cwd=repo_root, env=base_env, log_path=build_log, dry_run=args.dry_run
    )
    results.append({
        "lane": lane.name,
        "step": "build-conformance-node",
        "status": "dry-run" if args.dry_run else ("passed" if rc_build == 0 else "failed"),
        "exit_code": rc_build,
        "duration_secs": elapsed_build,
        "command": build_cmd,
        "log_file": build_log.name if build_log else None,
    })
    if rc_build != 0:
        return results

    node_exe = conformance_node_binary_path(
        repo_root,
        cargo_target_dir=cargo_target_dir,
        env=base_env,
        release=create_step.release,
    )
    if not args.dry_run and not node_exe.is_file():
        results.append({
            "lane": lane.name,
            "step": "resolve-conformance-node",
            "status": "failed",
            "exit_code": 1,
            "duration_secs": 0.0,
            "command": [],
            "log_file": None,
            "error": f"expected built node binary at {node_exe}",
        })
        return results

    for members in members_list:
        with tempfile.TemporaryDirectory(prefix="mdk-strfry-scale-") as tmp_root:
            # strfry_process_scale.rs requires MDK_STRFRY_APP_ARTIFACTS not to exist yet,
            # and writes member-NNN account homes inside it. Keep it strictly outside
            # `out_dir` so secret.json and SQLCipher DBs are always deleted on exit.
            artifacts_dir = Path(tmp_root) / f"members-{members}"
            if out_dir is not None:
                resolved_out = out_dir.resolve()
                resolved_art = artifacts_dir.resolve()
                if resolved_art == resolved_out or resolved_out in resolved_art.parents:
                    raise RuntimeError("strfry temp artifacts must stay outside --out")
            env = {
                **base_env,
                "MDK_APP_PROCESS_NODE": str(node_exe),
                "MDK_STRFRY_GROUP_MEMBERS": str(members),
                "MDK_STRFRY_URL": strfry_url,
                "MDK_STRFRY_APP_ARTIFACTS": str(artifacts_dir),
            }
            create_cmd = build_nextest_run_cmd(
                create_step, use_verify_lock=args.use_verify_lock
            )
            step_label = f"{create_step.name}-{members}"
            log_path = out_dir / f"{lane.name}__{step_label}.log" if out_dir else None
            print(f"[{lane.name}] {step_label}: {' '.join(create_cmd)}", flush=True)
            rc, elapsed = _run_command(
                create_cmd, cwd=repo_root, env=env, log_path=log_path, dry_run=args.dry_run
            )
            copied: list[str] = []
            if not args.dry_run and out_dir is not None:
                copied = copy_sanitized_strfry_milestones(
                    artifacts_dir, out_dir / f"strfry-milestones-{members}"
                )
            results.append({
                "lane": lane.name,
                "step": step_label,
                "members": members,
                "status": "dry-run" if args.dry_run else ("passed" if rc == 0 else "failed"),
                "exit_code": rc,
                "duration_secs": elapsed,
                "command": create_cmd,
                "log_file": log_path.name if log_path else None,
                "milestones": copied,
            })
            if rc != 0:
                if not args.continue_on_error:
                    return results
                continue

            if restart_cmd is not None:
                restart_label = f"restart-strfry-{members}"
                restart_log = (
                    out_dir / f"{lane.name}__{restart_label}.log" if out_dir else None
                )
                print(
                    f"[{lane.name}] {restart_label}: {' '.join(restart_cmd)}",
                    flush=True,
                )
                rc_restart, elapsed_restart = _run_command(
                    restart_cmd,
                    cwd=repo_root,
                    env=base_env,
                    log_path=restart_log,
                    dry_run=args.dry_run,
                )
                results.append({
                    "lane": lane.name,
                    "step": restart_label,
                    "members": members,
                    "status": "dry-run"
                    if args.dry_run
                    else ("passed" if rc_restart == 0 else "failed"),
                    "exit_code": rc_restart,
                    "duration_secs": elapsed_restart,
                    "command": restart_cmd,
                    "log_file": restart_log.name if restart_log else None,
                })
                if rc_restart != 0:
                    if not args.continue_on_error:
                        return results
                    continue

                resume_cmd = build_nextest_run_cmd(
                    resume_step, use_verify_lock=args.use_verify_lock
                )
                resume_label = f"{resume_step.name}-{members}"
                resume_log = (
                    out_dir / f"{lane.name}__{resume_label}.log" if out_dir else None
                )
                print(
                    f"[{lane.name}] {resume_label}: {' '.join(resume_cmd)}",
                    flush=True,
                )
                rc_resume, elapsed_resume = _run_command(
                    resume_cmd,
                    cwd=repo_root,
                    env=env,
                    log_path=resume_log,
                    dry_run=args.dry_run,
                )
                if not args.dry_run and out_dir is not None:
                    copied = copy_sanitized_strfry_milestones(
                        artifacts_dir, out_dir / f"strfry-milestones-{members}"
                    )
                results.append({
                    "lane": lane.name,
                    "step": resume_label,
                    "members": members,
                    "status": "dry-run"
                    if args.dry_run
                    else ("passed" if rc_resume == 0 else "failed"),
                    "exit_code": rc_resume,
                    "duration_secs": elapsed_resume,
                    "command": resume_cmd,
                    "log_file": resume_log.name if resume_log else None,
                    "milestones": copied,
                })
                if rc_resume != 0 and not args.continue_on_error:
                    return results
    return results


def run_lanes(
    lanes: tuple[LaneSpec, ...],
    *,
    args: argparse.Namespace,
    repo_root: Path = REPO_ROOT,
) -> dict[str, Any]:
    # Pre-validate opt-in lane arguments before running any steps so e.g.
    # `--lane all` without `--strfry-url` fails fast instead of after earlier lanes.
    strfry_config = (
        _validate_strfry_options(args)
        if any(lane.name == "strfry-scale" for lane in lanes)
        else None
    )

    cargo_target_dir = Path(args.cargo_target_dir) if args.cargo_target_dir else None
    base_env = os.environ.copy()
    if cargo_target_dir is not None:
        base_env["CARGO_TARGET_DIR"] = str(cargo_target_dir)
    out_dir = Path(args.out) if args.out else None
    if out_dir is not None:
        _ensure_private_dir(out_dir)

    started_at = dt.datetime.now(dt.timezone.utc).isoformat()
    step_results: list[dict[str, Any]] = []
    aborted = False

    for lane in lanes:
        if aborted:
            break
        if lane.name == "strfry-scale":
            assert strfry_config is not None
            lane_results = _run_strfry_lane(
                lane,
                args=args,
                strfry_config=strfry_config,
                cargo_target_dir=cargo_target_dir,
                out_dir=out_dir,
                repo_root=repo_root,
                base_env=base_env,
            )
            step_results.extend(lane_results)
            if any(row["exit_code"] != 0 for row in lane_results) and not args.continue_on_error:
                aborted = True
            continue

        for step in lane.steps:
            cmd = build_nextest_run_cmd(
                step,
                use_verify_lock=args.use_verify_lock,
            )
            log_path = out_dir / f"{lane.name}__{step.name}.log" if out_dir else None
            print(f"[{lane.name}] {step.name}: {' '.join(cmd)}", flush=True)
            rc, elapsed = _run_command(
                cmd,
                cwd=repo_root,
                env=base_env,
                log_path=log_path,
                dry_run=args.dry_run,
            )
            step_results.append({
                "lane": lane.name,
                "step": step.name,
                "status": "dry-run" if args.dry_run else ("passed" if rc == 0 else "failed"),
                "exit_code": rc,
                "duration_secs": elapsed,
                "command": cmd,
                "log_file": log_path.name if log_path else None,
            })
            if rc != 0 and not args.continue_on_error:
                aborted = True
                break

    all_passed = all(row["exit_code"] == 0 for row in step_results)
    summary: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "started_at": started_at,
        "finished_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "dry_run": args.dry_run,
        "lanes": [lane.name for lane in lanes],
        "status": "dry-run" if args.dry_run else ("passed" if all_passed else "failed"),
        "steps": step_results,
    }
    if out_dir is not None:
        _write_private_json(out_dir / "summary.v1.json", summary)
    return summary


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--list",
        action="store_true",
        help="List available scale and process-kill lanes and exit",
    )
    parser.add_argument(
        "--lane",
        action="append",
        choices=("default", "all", *ALL_LANE_NAMES),
        help="Select one or more lanes to run (repeatable; default: default)",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Print planned commands and write summary without running tests",
    )
    parser.add_argument(
        "--verify-selectors",
        action="store_true",
        help="Verify every step's nextest filter resolves to its exact expected ignored tests",
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=None,
        help="Optional private (0700) output directory for summary.v1.json and per-step logs",
    )
    parser.add_argument(
        "--use-verify-lock",
        action="store_true",
        help="Wrap each nextest invocation in scripts/with_verify_lock.py",
    )
    parser.add_argument(
        "--cargo-target-dir",
        type=Path,
        default=None,
        help="Optional dedicated CARGO_TARGET_DIR for cargo build and nextest",
    )
    parser.add_argument(
        "--continue-on-error",
        action="store_true",
        help="Run remaining steps even if a step fails; exit nonzero if any step failed",
    )
    parser.add_argument(
        "--strfry-url",
        default=None,
        help="Loopback ws://127.0.0.1:<port> URL for strfry-scale lane",
    )
    parser.add_argument(
        "--strfry-members",
        default=",".join(str(count) for count in DEFAULT_STRFRY_MEMBERS),
        help="Comma-separated member counts (25..=200) for strfry-scale lane (default: 25,50)",
    )
    parser.add_argument(
        "--strfry-restart-cmd",
        default=None,
        help="Optional command to restart local strfry between create and resume steps",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    os.umask(0o077)
    args = parse_args(argv)
    if args.list:
        for lane in LANES:
            tag = "default" if lane.default_included else "opt-in"
            print(f"{lane.name:<18} [{tag:<7}] {lane.description}")
        return 0

    try:
        lanes = resolve_lanes(args.lane)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if args.verify_selectors:
        cargo_target_dir = Path(args.cargo_target_dir) if args.cargo_target_dir else None
        errors = verify_selectors(
            lanes,
            REPO_ROOT,
            cargo_target_dir=cargo_target_dir,
        )
        if errors:
            for err in errors:
                print(f"error: {err}", file=sys.stderr)
            return 1
        return 0

    try:
        summary = run_lanes(lanes, args=args, repo_root=REPO_ROOT)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    return 0 if summary["status"] in ("passed", "dry-run") else 1


if __name__ == "__main__":
    raise SystemExit(main())
