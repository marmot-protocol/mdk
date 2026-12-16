#!/usr/bin/env python3
"""Run pinned TLC on InboundRecovery.tla and require named defects & witnesses."""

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
    description="Check InboundRecovery safety, liveness, and sensitivity."
)
parser.add_argument("--out", type=Path, required=True)
parser.add_argument("--jar", type=Path)
parser.add_argument("--timeout-seconds", type=int, default=300)
args = parser.parse_args()
if args.timeout_seconds <= 0:
    parser.error("timeout must be positive")
os.umask(0o077)
worktree = Path(__file__).resolve().parents[2]
stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%S.%fZ")
output = args.out.resolve() / stamp
output.mkdir(parents=True)
model = (worktree / "formal/liveness/InboundRecovery.tla").read_text()
jar = (args.jar or worktree / "target/tla/tla2tools-v1.7.4.jar").resolve()
jar_sha256 = hashlib.sha256(jar.read_bytes()).hexdigest()
if jar_sha256 != "936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88":
    raise SystemExit("Use the repository-pinned TLC v1.7.4 jar; run just _tla-tools first")
version = subprocess.run(["java", "-version"], capture_output=True, text=True, check=True)
(output / "tool-version.txt").write_text(version.stdout + version.stderr)

fair_cfg = (worktree / "formal/liveness/InboundRecovery.fair.cfg").read_text()
unfair_cfg = (worktree / "formal/liveness/InboundRecovery.unfair.cfg").read_text()

SAFETY = (
    "INVARIANT TypeOK\n"
    "INVARIANT NoFalseCertification\n"
    "INVARIANT BoundedGapVisits\n"
    "INVARIANT NoVisitAfterTerminal\n"
    "INVARIANT BoundedUnitFailures\n"
    "INVARIANT OpenAttemptImpliesActiveAndLive\n"
    "INVARIANT NoExhaustedParkWithoutFullNonRetiredWindow\n"
    "INVARIANT StrictNoExhaustedParkWithCooldownRelay\n"
)

cases = [
    ("positive", model, fair_cfg, "Model checking completed. No error has been found.", False, 0),
    (
        "rejoin-floor-positive",
        model,
        (
            "SPECIFICATION Spec\n"
            "CONSTANT FairRun = TRUE\n"
            "CONSTANT RelaysEventuallyRespond = TRUE\n"
            "CONSTANT RejoinFloor = TRUE\n"
            "CONSTANT TrackWitnesses = FALSE\n"
            f"{SAFETY}"
            "PROPERTY GapEventuallyResolvesOrParks\n"
            "PROPERTY UnitsEventuallySettleAfterVisit\n"
            "PROPERTY OpenAttemptsEventuallySettleOrCrash\n"
            "PROPERTY CrashEventuallyRecovers\n"
        ),
        "Model checking completed. No error has been found.",
        False,
        0,
    ),
    ("unfair", model, unfair_cfg, "Temporal properties were violated.", True, 13),
    # Persistent-outage check: under local scheduling fairness alone
    # (RelaysEventuallyRespond = FALSE), safety invariants, open-attempt
    # settlement, and crash recovery STILL hold, while GapEventuallyResolvesOrParks
    # and UnitsEventuallySettleAfterVisit fail because persistently Unreachable
    # relays never increment no_progress and keep the visit open.
    (
        "outage-safety-and-local-liveness",
        model,
        (
            "SPECIFICATION Spec\n"
            "CONSTANT FairRun = TRUE\n"
            "CONSTANT RelaysEventuallyRespond = FALSE\n"
            "CONSTANT RejoinFloor = FALSE\n"
            "CONSTANT TrackWitnesses = FALSE\n"
            f"{SAFETY}"
            "PROPERTY OpenAttemptsEventuallySettleOrCrash\n"
            "PROPERTY CrashEventuallyRecovers\n"
            "PROPERTY DeadSiblingDoesNotWedgeAnsweredFinalVisit\n"
        ),
        "Model checking completed. No error has been found.",
        False,
        0,
    ),
    (
        "outage-without-eventual-response-gap",
        model,
        (
            "SPECIFICATION Spec\n"
            "CONSTANT FairRun = TRUE\n"
            "CONSTANT RelaysEventuallyRespond = FALSE\n"
            "CONSTANT RejoinFloor = FALSE\n"
            "CONSTANT TrackWitnesses = FALSE\n"
            f"{SAFETY}"
            "PROPERTY GapEventuallyResolvesOrParks\n"
        ),
        "Temporal properties were violated.",
        True,
        13,
    ),
    (
        "outage-without-eventual-response-units",
        model,
        (
            "SPECIFICATION Spec\n"
            "CONSTANT FairRun = TRUE\n"
            "CONSTANT RelaysEventuallyRespond = FALSE\n"
            "CONSTANT RejoinFloor = FALSE\n"
            "CONSTANT TrackWitnesses = FALSE\n"
            f"{SAFETY}"
            "PROPERTY UnitsEventuallySettleAfterVisit\n"
        ),
        "Temporal properties were violated.",
        True,
        13,
    ),
]

# Safety sensitivity mutants: each relaxes one real protocol guard and MUST
# violate its named safety invariant (exit 12).
safety_mutations = [
    (
        "failed-sweep-certifies",
        "          /\\ unitState' = [unitState EXCEPT ![r] =\n"
        "                IF nextFail >= MaxUnitAttempts THEN \"Broken\" ELSE \"Cooldown\"]\n"
        "          /\\ covered' = covered",
        "          /\\ unitState' = [unitState EXCEPT ![r] =\n"
        "                IF nextFail >= MaxUnitAttempts THEN \"Broken\" ELSE \"Cooldown\"]\n"
        "          /\\ covered' = [covered EXCEPT ![r][attemptBand[r]] = TRUE]",
        "NoFalseCertification",
        False,
    ),
    (
        "refused-sweep-certifies",
        "    /\\ unitState' = [unitState EXCEPT ![r] = \"Broken\"]\n"
        "    /\\ covered' = covered",
        "    /\\ unitState' = [unitState EXCEPT ![r] = \"Broken\"]\n"
        "    /\\ covered' = [covered EXCEPT ![r][attemptBand[r]] = TRUE]",
        "NoFalseCertification",
        False,
    ),
    (
        "unreachable-sweep-certifies",
        "    /\\ unitState' = [unitState EXCEPT ![r] = \"Cooldown\"]\n"
        "    /\\ covered' = covered",
        "    /\\ unitState' = [unitState EXCEPT ![r] = \"Cooldown\"]\n"
        "    /\\ covered' = [covered EXCEPT ![r][attemptBand[r]] = TRUE]",
        "NoFalseCertification",
        False,
    ),
    (
        "stale-sweep-ignores-uncover",
        "             ELSE /\\ covered' = covered\n"
        "                  /\\ provedAtGen' = provedAtGen\n"
        "                  /\\ stagedReady' = stagedReady\n"
        "                  /\\ sawStaleSweepBlockedByUncover' =\n"
        "                        (sawStaleSweepBlockedByUncover \\/ TrackWitnesses)",
        "             ELSE /\\ covered' = [covered EXCEPT ![r][b] = TRUE]\n"
        "                  /\\ provedAtGen' = provedAtGen\n"
        "                  /\\ stagedReady' = stagedReady\n"
        "                  /\\ sawStaleSweepBlockedByUncover' =\n"
        "                        (sawStaleSweepBlockedByUncover \\/ TrackWitnesses)",
        "NoFalseCertification",
        False,
    ),
    (
        "unanswered-sweep-certifies",
        "    /\\ unansweredOccurred' = TRUE\n"
        "    /\\ covered' = covered",
        "    /\\ unansweredOccurred' = TRUE\n"
        "    /\\ covered' = [covered EXCEPT ![r][attemptBand[r]] = TRUE]",
        "NoFalseCertification",
        False,
    ),
    (
        "parked-gap-revisits",
        "BeginGapVisit ==\n"
        "    /\\ Live\n"
        "    /\\ gapState = \"Open\"\n"
        "    /\\ ~gapBackoff\n"
        "    /\\ gapVisits < MaxGapVisits",
        "BeginGapVisit ==\n"
        "    /\\ Live\n"
        "    /\\ gapState \\in {\"Open\", \"Parked\"}\n"
        "    /\\ ~gapBackoff\n"
        "    /\\ gapVisits <= MaxGapVisits",
        "NoVisitAfterTerminal",
        False,
    ),
    (
        "unlimited-unit-retries",
        "          /\\ unitState' = [unitState EXCEPT ![r] =\n"
        "                IF nextFail >= MaxUnitAttempts THEN \"Broken\" ELSE \"Cooldown\"]",
        "          /\\ unitState' = [unitState EXCEPT ![r] = \"Cooldown\"]",
        "BoundedUnitFailures",
        False,
    ),
    (
        "visit-2-fails-to-widen-deep",
        "BandsForVisit(v) ==\n"
        "    IF v <= 1 \\/ RejoinFloor THEN {\"recent\"} ELSE {\"recent\", \"deep\"}",
        "BandsForVisit(v) ==\n"
        "    {\"recent\"}",
        "NoExhaustedParkWithoutFullNonRetiredWindow",
        False,
    ),
    (
        "partial-band-certifies-visit",
        "VisitWindowCovered(r) == \\A b \\in CurrentVisitBands : covered[r][b]",
        "VisitWindowCovered(r) == \\E b \\in CurrentVisitBands : covered[r][b]",
        "NoExhaustedParkWithoutFullNonRetiredWindow",
        False,
    ),
    (
        "rejoin-floor-certifies-deep",
        "SweepableBands == NonRetiredBands",
        "SweepableBands == Bands",
        "NoFalseCertification",
        True,
    ),
    (
        "final-visit-ignores-cooldown-sibling",
        "WaitForSiblings == IsFinalVisit /\\ ~finalWaitExpired",
        "WaitForSiblings == FALSE",
        "StrictNoExhaustedParkWithCooldownRelay",
        False,
    ),
]
for name, old, new, prop, rejoin_floor in safety_mutations:
    assert model.count(old) == 1, (name, model.count(old))
    config = (
        "SPECIFICATION Spec\n"
        "CONSTANT FairRun = FALSE\n"
        "CONSTANT RelaysEventuallyRespond = FALSE\n"
        f"CONSTANT RejoinFloor = {'TRUE' if rejoin_floor else 'FALSE'}\n"
        "CONSTANT TrackWitnesses = FALSE\n"
        f"INVARIANT {prop}\n"
    )
    cases.append(
        (
            "mutant-" + name,
            model.replace(old, new),
            config,
            f"Invariant {prop} is violated.",
            True,
            12,
        )
    )

# Pure liveness sensitivity mutants: safety invariants still hold, while the
# targeted temporal liveness property MUST be violated (exit 13).
liveness_mutations = [
    (
        "all-stopped-wedges-visit",
        "VisitCanFinish ==\n"
        "    /\\ ~stagedReady\n"
        "    /\\ AllFrontierReady\n"
        "    /\\ (~AnyPursuedUncovered \\/ (Answered /\\ ~WaitForSiblings))",
        "VisitCanFinish ==\n"
        "    /\\ ~stagedReady\n"
        "    /\\ AllFrontierReady\n"
        "    /\\ (Answered /\\ (~AnyPursuedUncovered \\/ ~WaitForSiblings))",
        "GapEventuallyResolvesOrParks",
        True,
    ),
    (
        "unbounded-final-visit-wait-wedges-dead-relay",
        "FinalVisitWaitExpires ==\n"
        "    /\\ Live\n"
        "    /\\ gapState = \"Visiting\"\n"
        "    /\\ IsFinalVisit\n"
        "    /\\ ~finalWaitExpired\n"
        "    /\\ finalWaitExpired' = TRUE",
        "FinalVisitWaitExpires ==\n"
        "    /\\ FALSE\n"
        "    /\\ finalWaitExpired' = TRUE",
        "DeadSiblingDoesNotWedgeAnsweredFinalVisit",
        False,
    ),
    (
        "no-cooldown-expiry-liveness",
        "        /\\ WF_vars(CooldownExpires(r))",
        "        /\\ TRUE",
        "UnitsEventuallySettleAfterVisit",
        True,
    ),
    (
        "no-crash-recovery-liveness",
        "    /\\ WF_vars(Restart)",
        "    /\\ TRUE",
        "CrashEventuallyRecovers",
        True,
    ),
]
for name, old, new, prop, relays_respond in liveness_mutations:
    assert model.count(old) == 1, (name, model.count(old))
    config = (
        "SPECIFICATION Spec\n"
        "CONSTANT FairRun = TRUE\n"
        f"CONSTANT RelaysEventuallyRespond = {'TRUE' if relays_respond else 'FALSE'}\n"
        "CONSTANT RejoinFloor = FALSE\n"
        "CONSTANT TrackWitnesses = FALSE\n"
        f"{SAFETY}"
        f"PROPERTY {prop}\n"
    )
    cases.append(
        (
            "mutant-" + name,
            model.replace(old, new),
            config,
            "Temporal properties were violated.",
            True,
            13,
        )
    )

# Reachability witnesses (negated invariants that MUST be violated with exit 12,
# proving key Gen-3 inbound recovery paths are genuinely reachable, including
# that non-final visits still advance while a sibling relay is in Cooldown and
# that an answered final visit parks after the bounded wait expires).
for name, prop, rejoin_floor in [
    ("progressive-uncover-resolve", "NoProgressiveUncoverResolve", False),
    ("all-stopped-park", "NoAllStoppedPark", False),
    ("stale-sweep-blocked-by-uncover", "NoStaleSweepBlockedByUncover", False),
    ("crash-during-visit-recovery", "NoCrashDuringVisitRecovery", False),
    ("refusal-parks-immediately", "NoRefusalPark", False),
    ("deep-band-widen-and-park", "NoDeepBandWidenPark", False),
    ("rejoin-floor-clamps-deep", "NoRejoinFloorPark", True),
    ("non-final-visit-advances-with-cooldown-sibling", "NoNonFinalCooldownAdvance", False),
    ("final-visit-parks-after-dead-sibling-wait-expires", "NoFinalWaitExpiredPark", False),
]:
    cases.append(
        (
            "witness-" + name,
            model,
            (
                "SPECIFICATION Spec\n"
                "CONSTANT FairRun = FALSE\n"
                "CONSTANT RelaysEventuallyRespond = FALSE\n"
                f"CONSTANT RejoinFloor = {'TRUE' if rejoin_floor else 'FALSE'}\n"
                "CONSTANT TrackWitnesses = TRUE\n"
                f"INVARIANT {prop}\n"
            ),
            f"Invariant {prop} is violated.",
            True,
            12,
        )
    )

results = []
for name, source, config, expected, negative, expected_exit in cases:
    case = output / name
    case.mkdir(exist_ok=True)
    (case / "InboundRecovery.tla").write_text(source)
    (case / "InboundRecovery.cfg").write_text(config)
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
        "-metadir",
        str(case / "states"),
        "-config",
        "InboundRecovery.cfg",
        "InboundRecovery.tla",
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
