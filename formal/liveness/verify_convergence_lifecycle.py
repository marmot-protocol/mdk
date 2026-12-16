#!/usr/bin/env python3
"""Run pinned TLC on ConvergenceLifecycle.tla and require named defects & witnesses."""

import argparse
import datetime
import hashlib
import json
import os
import re
from pathlib import Path
import subprocess
import time

parser = argparse.ArgumentParser(
    description="Check ConvergenceLifecycle safety, liveness, defect mutants, and witnesses."
)
parser.add_argument("--out", type=Path, required=True)
parser.add_argument("--jar", type=Path)
parser.add_argument("--timeout-seconds", type=int, default=600)
args = parser.parse_args()
if args.timeout_seconds <= 0:
    parser.error("timeout must be positive")
os.umask(0o077)
worktree = Path(__file__).resolve().parents[2]
stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%S.%fZ")
output = args.out.resolve() / stamp
output.mkdir(parents=True)
model = (worktree / "formal/liveness/ConvergenceLifecycle.tla").read_text()
jar = (args.jar or worktree / "target/tla/tla2tools-v1.7.4.jar").resolve()
jar_sha256 = hashlib.sha256(jar.read_bytes()).hexdigest()
if jar_sha256 != "936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88":
    raise SystemExit("Use the repository-pinned TLC v1.7.4 jar; run just _tla-tools first")
version = subprocess.run(["java", "-version"], capture_output=True, text=True, check=True)
(output / "tool-version.txt").write_text(version.stdout + version.stderr)

fair_cfg = (worktree / "formal/liveness/ConvergenceLifecycle.fair.cfg").read_text()
reinit_losing_cfg = (worktree / "formal/liveness/ConvergenceLifecycle.reinit-losing.cfg").read_text()
unfair_cfg = (worktree / "formal/liveness/ConvergenceLifecycle.unfair.cfg").read_text()

cases = [
    ("positive", model, fair_cfg, "Model checking completed. No error has been found.", False),
    ("positive-reinit-losing", model, reinit_losing_cfg, "Model checking completed. No error has been found.", False),
    ("unfair", model, unfair_cfg, "Temporal properties were violated.", True),
]

CONSTANTS_BLOCK = (
    "CONSTANTS\n"
    "    FairRun = FALSE\n"
    "    MaxPassFailures = 2\n"
    "    MaxSliceYields = 1\n"
    "    MaxOwnCommitReissues = 2\n"
    "SPECIFICATION Spec\n"
)

REINIT_LOSING_CONSTANTS_BLOCK = (
    "CONSTANTS\n"
    "    FairRun = FALSE\n"
    "    MaxPassFailures = 2\n"
    "    MaxSliceYields = 1\n"
    "    MaxOwnCommitReissues = 0\n"
    "SPECIFICATION Spec\n"
)

FAIR_CONSTANTS_BLOCK = (
    "CONSTANTS\n"
    "    FairRun = TRUE\n"
    "    MaxPassFailures = 2\n"
    "    MaxSliceYields = 1\n"
    "    MaxOwnCommitReissues = 2\n"
    "SPECIFICATION Spec\n"
)

def apply_replacements(source: str, replacements: list[tuple[str, str]], name: str) -> str:
    mutated = source
    for old, new in replacements:
        assert mutated.count(old) == 1, (name, mutated.count(old), old)
        mutated = mutated.replace(old, new, 1)
    return mutated


safety_mutations = [
    (
        "skip-rehydrate-on-restart",
        [
            (
                "    /\\ stagedRevision' = IF phase = \"frozen\" THEN frozenRevision ELSE stagedRevision",
                "    /\\ stagedRevision' = stagedRevision",
            )
        ],
        "FrozenRevisionPartitioned",
    ),
    (
        "settle-without-synced-history",
        [
            (
                "FreezePass ==\n"
                "    /\\ ~crashed /\\ resourceAvailable /\\ ~removed /\\ ~Reinitialized\n"
                "    /\\ historySynced /\\ phase = \"collecting\" /\\ (~inputOpen \\/ cutoffDue)",
                "FreezePass ==\n"
                "    /\\ ~crashed /\\ resourceAvailable /\\ ~removed /\\ ~Reinitialized\n"
                "    /\\ phase = \"collecting\" /\\ (~inputOpen \\/ cutoffDue)",
            ),
            (
                "SettlePass ==\n"
                "    /\\ ~crashed /\\ resourceAvailable /\\ ~removed /\\ ~Reinitialized\n"
                "    /\\ phase = \"frozen\" /\\ ~passParked\n"
                "    /\\ frozenRevision = revision /\\ stagedRevision = frozenRevision /\\ historySynced",
                "SettlePass ==\n"
                "    /\\ ~crashed /\\ resourceAvailable /\\ ~removed /\\ ~Reinitialized\n"
                "    /\\ phase = \"frozen\" /\\ ~passParked\n"
                "    /\\ frozenRevision = revision /\\ stagedRevision = frozenRevision",
            ),
        ],
        "SettledHistoriesEqual",
        CONSTANTS_BLOCK,
    ),
    (
        "park-before-budget",
        [
            (
                "          /\\ passParked' = (nextFailures >= MaxPassFailures)",
                "          /\\ passParked' = (nextFailures >= 1)",
            )
        ],
        "ParkedPassRequiresBudget",
    ),
    (
        "omit-backward-clock-cutoff",
        [
            (
                "RestartWithBackwardClock ==\n"
                "    /\\ crashed /\\ phase = \"collecting\"\n"
                "    /\\ crashed' = FALSE\n"
                "    /\\ cutoffDue' = TRUE",
                "RestartWithBackwardClock ==\n"
                "    /\\ crashed /\\ phase = \"collecting\"\n"
                "    /\\ crashed' = FALSE\n"
                "    /\\ cutoffDue' = cutoffDue",
            )
        ],
        "BackwardClockFailsClosed",
    ),
    (
        "allow-extra-reissue",
        [
            (
                "    /\\ IF reissueAttempts < MaxOwnCommitReissues",
                "    /\\ IF reissueAttempts <= MaxOwnCommitReissues",
            )
        ],
        "OwnCommitReissueBounded",
    ),
    (
        "drop-self-remove-wake-on-settle",
        [
            (
                "SettlePass ==\n"
                "    /\\ ~crashed /\\ resourceAvailable /\\ ~removed /\\ ~Reinitialized\n"
                "    /\\ phase = \"frozen\" /\\ ~passParked\n"
                "    /\\ frozenRevision = revision /\\ stagedRevision = frozenRevision /\\ historySynced\n"
                "    /\\ phase' = \"settled\"\n"
                "    /\\ adminApplied' = (adminApplied \\/ adminPending)\n"
                "    /\\ adminPending' = FALSE\n"
                "    /\\ joiner' = IF joiner = \"pending_losing\" THEN \"stranded\" ELSE joiner\n"
                "    /\\ selfRemoveWakeArmed' = IF leavePending THEN TRUE ELSE selfRemoveWakeArmed",
                "SettlePass ==\n"
                "    /\\ ~crashed /\\ resourceAvailable /\\ ~removed /\\ ~Reinitialized\n"
                "    /\\ phase = \"frozen\" /\\ ~passParked\n"
                "    /\\ frozenRevision = revision /\\ stagedRevision = frozenRevision /\\ historySynced\n"
                "    /\\ phase' = \"settled\"\n"
                "    /\\ adminApplied' = (adminApplied \\/ adminPending)\n"
                "    /\\ adminPending' = FALSE\n"
                "    /\\ joiner' = IF joiner = \"pending_losing\" THEN \"stranded\" ELSE joiner\n"
                "    /\\ selfRemoveWakeArmed' = selfRemoveWakeArmed",
            )
        ],
        "SelfRemoveWakePreserved",
        CONSTANTS_BLOCK,
    ),
    (
        "allow-direct-removal-while-frozen",
        [
            (
                "RealizeDirectRemoval ==\n"
                "    /\\ ~crashed /\\ resourceAvailable /\\ ~removed /\\ ~Reinitialized /\\ ~removalOccurred /\\ phase = \"collecting\"",
                "RealizeDirectRemoval ==\n"
                "    /\\ ~crashed /\\ resourceAvailable /\\ ~removed /\\ ~Reinitialized /\\ ~removalOccurred /\\ phase \\in {\"collecting\", \"frozen\"}",
            )
        ],
        "NoFrozenPassWhileRemoved",
        CONSTANTS_BLOCK,
    ),
    (
        "allow-reinit-reissue",
        [
            (
                "    /\\ IF reissueAttempts < MaxOwnCommitReissues",
                "    /\\ IF reissueAttempts <= MaxOwnCommitReissues",
            )
        ],
        "OwnCommitReissueBounded",
        REINIT_LOSING_CONSTANTS_BLOCK,
    ),
    (
        "keep-frozen-pass-on-reinit",
        [
            (
                "SettleReInitPass ==\n"
                "    /\\ ~crashed /\\ resourceAvailable /\\ ~removed /\\ ~Reinitialized\n"
                "    /\\ phase = \"frozen\" /\\ ~passParked\n"
                "    /\\ frozenRevision = revision /\\ stagedRevision = frozenRevision /\\ historySynced\n"
                "    /\\ adminPending /\\ ~adminApplied\n"
                "    /\\ phase' = \"settled\"\n"
                "    /\\ reinitPhase' = \"tombstone\"",
                "SettleReInitPass ==\n"
                "    /\\ ~crashed /\\ resourceAvailable /\\ ~removed /\\ ~Reinitialized\n"
                "    /\\ phase = \"frozen\" /\\ ~passParked\n"
                "    /\\ frozenRevision = revision /\\ stagedRevision = frozenRevision /\\ historySynced\n"
                "    /\\ adminPending /\\ ~adminApplied\n"
                "    /\\ phase' = phase\n"
                "    /\\ reinitPhase' = \"tombstone\"",
            )
        ],
        "NoFrozenPassWhileReinitialized",
        CONSTANTS_BLOCK,
    ),
    (
        "phase2-before-reinit-terminal",
        [
            (
                "CompleteReInitPhase2 ==\n"
                "    /\\ ~crashed /\\ resourceAvailable /\\ ~removed\n"
                "    /\\ phase = \"settled\" /\\ reinitPhase = \"tombstone\"",
                "CompleteReInitPhase2 ==\n"
                "    /\\ ~crashed /\\ resourceAvailable /\\ ~removed\n"
                "    /\\ phase = \"collecting\" /\\ reinitPhase = \"none\"",
            )
        ],
        "ReInitContinuityRequiresTerminalPredecessor",
        CONSTANTS_BLOCK,
    ),
]
for entry in safety_mutations:
    if len(entry) == 3:
        name, replacements, prop = entry
        constants_block = CONSTANTS_BLOCK
    else:
        name, replacements, prop, constants_block = entry
    config = f"{constants_block}INVARIANT {prop}\n"
    cases.append(
        (
            "mutant-" + name,
            apply_replacements(model, replacements, name),
            config,
            f"Invariant {prop} is violated.",
            True,
        )
    )

liveness_mutations = [
    (
        "drop-self-remove-fairness",
        [
            (
                "    /\\ SF_vars(RepairJoiner)\n    /\\ SF_vars(DriveSelfRemoveWake)",
                "    /\\ SF_vars(RepairJoiner)",
            )
        ],
        "PendingLeaveEventuallyDrives",
    ),
    (
        "drop-reinit-stitch-fairness",
        [
            (
                "    /\\ SF_vars(DriveSelfRemoveWake)\n    /\\ WF_vars(StitchReInitContinuity)",
                "    /\\ SF_vars(DriveSelfRemoveWake)",
            )
        ],
        "ReInitSuccessorEventuallyStitches",
    ),
]
for name, replacements, prop in liveness_mutations:
    config = f"{FAIR_CONSTANTS_BLOCK}PROPERTY {prop}\n"
    cases.append(
        (
            "mutant-" + name,
            apply_replacements(model, replacements, name),
            config,
            "Temporal properties were violated.",
            True,
        )
    )

for name, prop, constants_block in [
    ("fair-settlement", "NoFairSettlement", CONSTANTS_BLOCK),
    ("parked-pass", "NoParkedPass", CONSTANTS_BLOCK),
    ("removal", "NoRemoval", CONSTANTS_BLOCK),
    ("admin-abandoned", "NoAdminAbandoned", CONSTANTS_BLOCK),
    ("reinit-losing-abandoned", "NoReInitImmediateAbandonment", REINIT_LOSING_CONSTANTS_BLOCK),
    ("backward-clock", "NoBackwardClock", CONSTANTS_BLOCK),
    ("slice-yield", "NoSliceYield", CONSTANTS_BLOCK),
    ("superseded-removal", "NoSupersededRemoval", CONSTANTS_BLOCK),
    ("self-remove-wake", "NoSelfRemoveWake", CONSTANTS_BLOCK),
    ("reinit-phase2-stitched", "NoReInitStitched", CONSTANTS_BLOCK),
    ("reinit-crash-before-stitch", "NoReInitCrashBeforeStitch", CONSTANTS_BLOCK),
]:
    cases.append(
        (
            "witness-" + name,
            model,
            f"{constants_block}INVARIANT {prop}\n",
            f"Invariant {prop} is violated.",
            True,
        )
    )

results = []
for name, source, config, expected, negative in cases:
    case = output / name
    case.mkdir(exist_ok=True)
    (case / "ConvergenceLifecycle.tla").write_text(source)
    (case / "ConvergenceLifecycle.cfg").write_text(config)
    command = [
        "java",
        "-XX:+UseParallelGC",
        "-Xmx2g",
        f"-Djava.io.tmpdir={case}",
        "-Dtlc2.tool.fp.FPSet.impl=tlc2.tool.fp.MemFPSet",
        "-jar",
        str(jar),
        "-workers",
        "1",
        "-deadlock",
        "-lncheck",
        "final",
        "-metadir",
        str(case / "states"),
        "-config",
        "ConvergenceLifecycle.cfg",
        "ConvergenceLifecycle.tla",
    ]
    started = time.monotonic()
    expected_exit = (
        13
        if name
        in {
            "unfair",
            "mutant-drop-self-remove-fairness",
            "mutant-drop-reinit-stitch-fairness",
        }
        else 12
    ) if negative else 0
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
        with (case / "run.log").open("w") as stream:
            process = subprocess.run(
                command,
                cwd=case,
                stdout=stream,
                stderr=subprocess.STDOUT,
                timeout=args.timeout_seconds,
            )
        log = (case / "run.log").read_text()
        valid = expected in log and process.returncode == expected_exit
        valid = valid and "unexpected exception" not in log and "Parsing or semantic" not in log
        result.update(exit=process.returncode, valid=valid)
    except subprocess.TimeoutExpired:
        result.update(exit=None, valid=False, timeout_seconds=args.timeout_seconds)
    log = (case / "run.log").read_text()
    counts = re.findall(r"([\d,]+) states generated, ([\d,]+) distinct states found", log)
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
