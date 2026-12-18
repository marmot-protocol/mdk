#!/usr/bin/env python3
"""Run pinned TLC on RecoveryLaneScheduling.tla and require named defects & witnesses."""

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
    description="Check RecoveryLaneScheduling safety, liveness, and sensitivity."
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
model = (worktree / "formal/liveness/RecoveryLaneScheduling.tla").read_text()
env_jar = os.environ.get("TLA2TOOLS_JAR")
jar = (
    args.jar
    or (Path(env_jar) if env_jar else worktree / "target/tla/tla2tools-v1.7.4.jar")
).resolve()
jar_sha256 = hashlib.sha256(jar.read_bytes()).hexdigest()
if jar_sha256 != "936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88":
    raise SystemExit("Use the repository-pinned TLC v1.7.4 jar; run just _tla-tools first")
version = subprocess.run(["java", "-version"], capture_output=True, text=True, check=True)
(output / "tool-version.txt").write_text(version.stdout + version.stderr)

fair_cfg = (worktree / "formal/liveness/RecoveryLaneScheduling.fair.cfg").read_text()
unfair_cfg = (worktree / "formal/liveness/RecoveryLaneScheduling.unfair.cfg").read_text()

SAFETY = (
    "INVARIANT TypeOK\n"
    "INVARIANT AtMostOneLanePerRelay\n"
    "INVARIANT AtMostOneProbePerSpellWithoutConnectivityRefresh\n"
    "INVARIANT NoStaleConnectivityGenClobber\n"
    "INVARIANT NoLostQueuedReconnectWhenIdle\n"
)

cases = [
    ("positive", model, fair_cfg, "Model checking completed. No error has been found.", False, 0),
    # Wider safety check covering fresh second outage spells (MaxSpells = 2) and
    # up to 3 reconnect signals (initial probe + flap + post-refresh / new spell).
    (
        "second-spell-safety",
        model,
        (
            "SPECIFICATION Spec\n"
            "CONSTANT FairRun = FALSE\n"
            "CONSTANT RelaysEventuallyReachable = FALSE\n"
            "CONSTANT RelaysEventuallyAnswer = FALSE\n"
            "CONSTANT MaxSpells = 2\n"
            "CONSTANT MaxReconnectSignals = 3\n"
            "CONSTANT TrackWitnesses = FALSE\n"
            f"{SAFETY}"
        ),
        "Model checking completed. No error has been found.",
        False,
        0,
    ),
    ("unfair", model, unfair_cfg, "Temporal properties were violated.", True, 13),
    # Local-fairness-only check (RelaysEventuallyReachable = FALSE and
    # RelaysEventuallyAnswer = FALSE): under permanent outage AND permanent
    # rate-limiting, all 5 safety invariants plus local scheduling liveness
    # (queued reconnect drain, in-flight lane drain, pass completion) STILL hold.
    (
        "outage-safety-and-local-liveness",
        model,
        (
            "SPECIFICATION Spec\n"
            "CONSTANT FairRun = TRUE\n"
            "CONSTANT RelaysEventuallyReachable = FALSE\n"
            "CONSTANT RelaysEventuallyAnswer = FALSE\n"
            "CONSTANT MaxSpells = 1\n"
            "CONSTANT MaxReconnectSignals = 2\n"
            "CONSTANT TrackWitnesses = FALSE\n"
            f"{SAFETY}"
            "PROPERTY QueuedReconnectEventuallyApplies\n"
            "PROPERTY InFlightLanesEventuallyDrain\n"
            "PROPERTY PassPreemptionEventuallyCompletes\n"
        ),
        "Model checking completed. No error has been found.",
        False,
        0,
    ),
    # With local fairness + EventualAnswer (but without EventualReachability),
    # reachable relays still settle their outage spells while unconditional
    # OutageEventuallySettles fails for permanently unreachable relays.
    (
        "reachable-answer-without-reachability",
        model,
        (
            "SPECIFICATION Spec\n"
            "CONSTANT FairRun = TRUE\n"
            "CONSTANT RelaysEventuallyReachable = FALSE\n"
            "CONSTANT RelaysEventuallyAnswer = TRUE\n"
            "CONSTANT MaxSpells = 1\n"
            "CONSTANT MaxReconnectSignals = 2\n"
            "CONSTANT TrackWitnesses = FALSE\n"
            f"{SAFETY}"
            "PROPERTY ReachableOutageEventuallySettles\n"
        ),
        "Model checking completed. No error has been found.",
        False,
        0,
    ),
    (
        "outage-without-eventual-reachability",
        model,
        (
            "SPECIFICATION Spec\n"
            "CONSTANT FairRun = TRUE\n"
            "CONSTANT RelaysEventuallyReachable = FALSE\n"
            "CONSTANT RelaysEventuallyAnswer = TRUE\n"
            "CONSTANT MaxSpells = 1\n"
            "CONSTANT MaxReconnectSignals = 2\n"
            "CONSTANT TrackWitnesses = FALSE\n"
            f"{SAFETY}"
            "PROPERTY OutageEventuallySettles\n"
        ),
        "Temporal properties were violated.",
        True,
        13,
    ),
    # Persistent-rate-limit negative controls: even when relays become reachable
    # (RelaysEventuallyReachable = TRUE), omitting EventualAnswer allows a
    # reachable relay to rate-limit forever (`FinishLaneRateLimited`), renewing
    # cooldown without clearing `spellSince` and violating BOTH
    # ReachableOutageEventuallySettles and OutageEventuallySettles.
    (
        "rate-limit-without-eventual-answer-reachable",
        model,
        (
            "SPECIFICATION Spec\n"
            "CONSTANT FairRun = TRUE\n"
            "CONSTANT RelaysEventuallyReachable = TRUE\n"
            "CONSTANT RelaysEventuallyAnswer = FALSE\n"
            "CONSTANT MaxSpells = 1\n"
            "CONSTANT MaxReconnectSignals = 2\n"
            "CONSTANT TrackWitnesses = FALSE\n"
            f"{SAFETY}"
            "PROPERTY ReachableOutageEventuallySettles\n"
        ),
        "Temporal properties were violated.",
        True,
        13,
    ),
    (
        "rate-limit-without-eventual-answer-outage",
        model,
        (
            "SPECIFICATION Spec\n"
            "CONSTANT FairRun = TRUE\n"
            "CONSTANT RelaysEventuallyReachable = TRUE\n"
            "CONSTANT RelaysEventuallyAnswer = FALSE\n"
            "CONSTANT MaxSpells = 1\n"
            "CONSTANT MaxReconnectSignals = 2\n"
            "CONSTANT TrackWitnesses = FALSE\n"
            f"{SAFETY}"
            "PROPERTY OutageEventuallySettles\n"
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
        "omit-conn-gen-check-on-spend",
        "    /\\ IF laneProbeSince[r] # 0 /\\ laneConnGen[r] = seenConnGen\n"
        "       THEN /\\ probeSpell' = [probeSpell EXCEPT ![r] = laneProbeSince[r]]\n"
        "            /\\ probeArmed' = [probeArmed EXCEPT ![r] = FALSE]\n"
        "            /\\ probeSpentGen' = [probeSpentGen EXCEPT ![r] = laneConnGen[r]]\n"
        "       ELSE UNCHANGED <<probeSpell, probeArmed, probeSpentGen>>\n"
        "    /\\ midFlightSurvivedRelay' =",
        "    /\\ IF laneProbeSince[r] # 0\n"
        "       THEN /\\ probeSpell' = [probeSpell EXCEPT ![r] = laneProbeSince[r]]\n"
        "            /\\ probeArmed' = [probeArmed EXCEPT ![r] = FALSE]\n"
        "            /\\ probeSpentGen' = [probeSpentGen EXCEPT ![r] = laneConnGen[r]]\n"
        "       ELSE UNCHANGED <<probeSpell, probeArmed, probeSpentGen>>\n"
        "    /\\ midFlightSurvivedRelay' =",
        "NoStaleConnectivityGenClobber",
        1,
        2,
    ),
    (
        "conn-restored-keeps-spent-probe",
        "    /\\ probeSpell' = [r \\in Relays |-> IF probeArmed[r] THEN probeSpell[r] ELSE 0]\n"
        "    /\\ probeArmed' = [r \\in Relays |-> probeArmed[r]]\n"
        "    /\\ probeSpentGen' = [r \\in Relays |-> IF probeArmed[r] THEN probeSpentGen[r] ELSE 0]",
        "    /\\ probeSpell' = probeSpell\n"
        "    /\\ probeArmed' = probeArmed\n"
        "    /\\ probeSpentGen' = probeSpentGen",
        "NoStaleConnectivityGenClobber",
        1,
        2,
    ),
    (
        "rearm-probe-same-spell",
        "    /\\ IF spellSince[r] > 0 /\\ cooldownActive[r]\n"
        "       THEN IF probeSpell[r] = spellSince[r]\n"
        "            THEN UNCHANGED <<probeSpell, probeArmed, probeSpentGen>>\n"
        "            ELSE /\\ probeSpell' = [probeSpell EXCEPT ![r] = spellSince[r]]\n"
        "                 /\\ probeArmed' = [probeArmed EXCEPT ![r] = TRUE]\n"
        "                 /\\ probeSpentGen' = [probeSpentGen EXCEPT ![r] = 0]",
        "    /\\ IF spellSince[r] > 0 /\\ cooldownActive[r]\n"
        "       THEN /\\ probeSpell' = [probeSpell EXCEPT ![r] = spellSince[r]]\n"
        "            /\\ probeArmed' = [probeArmed EXCEPT ![r] = TRUE]\n"
        "            /\\ probeSpentGen' = [probeSpentGen EXCEPT ![r] = 0]",
        "AtMostOneProbePerSpellWithoutConnectivityRefresh",
        1,
        2,
    ),
    (
        "clear-spent-probe-on-expired-cooldown-reconnect",
        "       ELSE IF spellSince[r] > 0 /\\ ~cooldownActive[r]\n"
        "       THEN IF probeSpell[r] # 0 /\\ probeSpell[r] # spellSince[r]\n"
        "            THEN /\\ probeSpell' = [probeSpell EXCEPT ![r] = 0]\n"
        "                 /\\ probeArmed' = [probeArmed EXCEPT ![r] = FALSE]\n"
        "                 /\\ probeSpentGen' = [probeSpentGen EXCEPT ![r] = 0]\n"
        "            ELSE UNCHANGED <<probeSpell, probeArmed, probeSpentGen>>",
        "       ELSE IF spellSince[r] > 0 /\\ ~cooldownActive[r]\n"
        "       THEN /\\ probeSpell' = [probeSpell EXCEPT ![r] = 0]\n"
        "            /\\ probeArmed' = [probeArmed EXCEPT ![r] = FALSE]\n"
        "            /\\ probeSpentGen' = [probeSpentGen EXCEPT ![r] = 0]",
        "AtMostOneProbePerSpellWithoutConnectivityRefresh",
        1,
        3,
    ),
    (
        "drain-cancelled-probe-not-spent",
        "    /\\ IF laneProbeSince[r] # 0 /\\ laneConnGen[r] = seenConnGen\n"
        "       THEN /\\ probeSpell' = [probeSpell EXCEPT ![r] = laneProbeSince[r]]\n"
        "            /\\ probeArmed' = [probeArmed EXCEPT ![r] = FALSE]\n"
        "            /\\ probeSpentGen' = [probeSpentGen EXCEPT ![r] = laneConnGen[r]]\n"
        "       ELSE UNCHANGED <<probeSpell, probeArmed, probeSpentGen>>\n"
        "    /\\ passDrainedRelay' =",
        "    /\\ UNCHANGED <<probeSpell, probeArmed, probeSpentGen>>\n"
        "    /\\ passDrainedRelay' =",
        "AtMostOneProbePerSpellWithoutConnectivityRefresh",
        1,
        2,
    ),
    (
        "spawn-ignores-in-flight",
        "    /\\ TotalInFlight < MaxLanes\n"
        "    /\\ ~InFlight(r)\n"
        "    /\\ ~CooldownBlocks(r)",
        "    /\\ TotalInFlight < MaxLanes\n"
        "    /\\ ~CooldownBlocks(r)",
        "AtMostOneLanePerRelay",
        1,
        2,
    ),
    (
        "pass-skips-drain-lanes",
        "    /\\ passState' = \"Draining\"",
        "    /\\ passState' = \"Serving\"",
        "AtMostOneLanePerRelay",
        1,
        2,
    ),
    (
        "drop-queued-reconnect-when-in-flight",
        "    /\\ queuedReconnect' = [queuedReconnect EXCEPT ![r] = FALSE]",
        "    /\\ queuedReconnect' = [q \\in Relays |->\n"
        "          IF q = r \\/ InFlight(q) THEN FALSE ELSE queuedReconnect[q]]",
        "NoLostQueuedReconnectWhenIdle",
        1,
        2,
    ),
]
for name, old, new, prop, max_spells, max_reconnects in safety_mutations:
    assert model.count(old) == 1, (name, model.count(old))
    config = (
        "SPECIFICATION Spec\n"
        "CONSTANT FairRun = FALSE\n"
        "CONSTANT RelaysEventuallyReachable = FALSE\n"
        "CONSTANT RelaysEventuallyAnswer = FALSE\n"
        f"CONSTANT MaxSpells = {max_spells}\n"
        f"CONSTANT MaxReconnectSignals = {max_reconnects}\n"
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
        "no-cooldown-expiry-liveness",
        "        /\\ WF_vars(CooldownExpires(r))",
        "        /\\ TRUE",
        "OutageEventuallySettles",
    ),
    (
        "no-drain-lanes-liveness",
        "        /\\ WF_vars(DrainLaneCancelled(r) \\/ DrainLaneAnswered(r))",
        "        /\\ TRUE",
        "PassPreemptionEventuallyCompletes",
    ),
]
for name, old, new, prop in liveness_mutations:
    assert model.count(old) == 1, (name, model.count(old))
    config = (
        "SPECIFICATION Spec\n"
        "CONSTANT FairRun = TRUE\n"
        "CONSTANT RelaysEventuallyReachable = TRUE\n"
        "CONSTANT RelaysEventuallyAnswer = TRUE\n"
        "CONSTANT MaxSpells = 1\n"
        "CONSTANT MaxReconnectSignals = 2\n"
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
# proving key multi-lane scheduling, ConnectivityRestored, reconnect deferral,
# and foreground Pass preemption behaviors are genuinely reachable).
for name, prop, max_spells, max_reconnects in [
    ("mid-flight-conn-refresh-survives-old-lane", "NoMidFlightConnRefreshSurvivesOldLane", 1, 2),
    ("conn-restored-refreshes-spent-probe", "NoConnRestoredRefreshesSpentProbe", 1, 2),
    ("deferred-reconnect-executes-after-drain", "NoDeferredReconnectExecuted", 1, 2),
    ("pass-preemption-cancels-and-drains", "NoPassPreemptionDrain", 1, 2),
    ("concurrent-two-relay-lanes", "NoConcurrentTwoLanes", 1, 2),
    ("second-outage-spell-gets-fresh-probe", "NoSecondSpellProbe", 2, 2),
]:
    cases.append(
        (
            "witness-" + name,
            model,
            (
                "SPECIFICATION Spec\n"
                "CONSTANT FairRun = FALSE\n"
                "CONSTANT RelaysEventuallyReachable = FALSE\n"
                "CONSTANT RelaysEventuallyAnswer = FALSE\n"
                f"CONSTANT MaxSpells = {max_spells}\n"
                f"CONSTANT MaxReconnectSignals = {max_reconnects}\n"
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
    (case / "RecoveryLaneScheduling.tla").write_text(source)
    (case / "RecoveryLaneScheduling.cfg").write_text(config)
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
        "RecoveryLaneScheduling.cfg",
        "RecoveryLaneScheduling.tla",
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
