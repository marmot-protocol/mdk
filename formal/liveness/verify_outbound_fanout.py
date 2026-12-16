#!/usr/bin/env python3
"""Run pinned TLC on OutboundFanout.tla and require named defects & witnesses."""

import argparse
import datetime
import hashlib
import json
import os
import re
from pathlib import Path
import subprocess
import time

parser = argparse.ArgumentParser(description="Check OutboundFanout safety, liveness, and sensitivity.")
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
model = (worktree / "formal/liveness/OutboundFanout.tla").read_text()
jar = (args.jar or worktree / "target/tla/tla2tools-v1.7.4.jar").resolve()
jar_sha256 = hashlib.sha256(jar.read_bytes()).hexdigest()
if jar_sha256 != "936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88":
    raise SystemExit("Use the repository-pinned TLC v1.7.4 jar; run just _tla-tools first")
version = subprocess.run(["java", "-version"], capture_output=True, text=True, check=True)
(output / "tool-version.txt").write_text(version.stdout + version.stderr)

fair_cfg = (worktree / "formal/liveness/OutboundFanout.fair.cfg").read_text()
unfair_cfg = (worktree / "formal/liveness/OutboundFanout.unfair.cfg").read_text()

cases = [
    ("positive", model, fair_cfg, "Model checking completed. No error has been found.", False),
    ("unfair", model, unfair_cfg, "Temporal properties were violated.", True),
]

# Safety sensitivity mutants: each relaxes one real protocol guard and MUST
# violate its named safety invariant.
safety_mutations = [
    (
        "rollback-exposed",
        "        /\\ ~exposed[r]\n        /\\ ~tailOwned[r]\n        /\\ inFlight[r] = \"None\"\n        /\\ status[r] = \"TerminalFailed\"",
        "        /\\ ~tailOwned[r]\n        /\\ inFlight[r] = \"None\"\n        /\\ status[r] \\in {\"TerminalFailed\", \"PossiblyExposed\"}",
        "NoRollbackAfterExposure",
    ),
    (
        "concurrent-retry-while-detached",
        "StartForegroundAttempt(r) ==\n    /\\ Live\n    /\\ ~tailOwned[r]\n    /\\ inFlight[r] = \"None\"",
        "StartForegroundAttempt(r) ==\n    /\\ Live\n    /\\ inFlight[r] \\in {\"None\", \"Detached\"}",
        "NoConcurrentRetryWhileDetached",
    ),
    (
        "detach-before-quorum",
        "YieldConfirmedForegroundToDetached ==\n    /\\ Live\n    /\\ mls = \"Confirmed\"\n    /\\ \\E r \\in Relays : inFlight[r] = \"Foreground\"",
        "YieldConfirmedForegroundToDetached ==\n    /\\ Live\n    /\\ mls \\in {\"Pending\", \"Confirmed\"}\n    /\\ \\E r \\in Relays : inFlight[r] = \"Foreground\"",
        "DetachedOnlyAfterQuorum",
    ),
    (
        "expire-pending-commit",
        "ExpireSecondaryTarget(r) ==\n    /\\ Live\n    /\\ mls = \"Confirmed\"",
        "ExpireSecondaryTarget(r) ==\n    /\\ Live\n    /\\ mls \\in {\"Pending\", \"Confirmed\"}",
        "AbandonedOnlyAfterQuorum",
    ),
    (
        "retire-while-tail-owned",
        "        /\\ status[r] \\in {\"Accepted\", \"TerminalFailed\", \"Abandoned\"}\n        /\\ ~tailOwned[r]\n        /\\ inFlight[r] = \"None\"",
        "        /\\ status[r] \\in {\"Accepted\", \"TerminalFailed\", \"Abandoned\", \"Attempting\"}",
        "RetireOnlyWhenSettled",
    ),
]
for name, old, new, prop in safety_mutations:
    assert model.count(old) == 1, (name, model.count(old))
    config = f"SPECIFICATION Spec\nCONSTANT FairRun = FALSE\nINVARIANT {prop}\n"
    cases.append(
        ("mutant-" + name, model.replace(old, new), config, f"Invariant {prop} is violated.", True)
    )

# Safety sensitivity mutant: leaking tailOwned on DetachedTailAck leaves
# tailOwned[r] = TRUE after status[r] transitions to Accepted and MUST violate
# NoConcurrentRetryWhileDetached (exit 12).
leak_old = "    /\\ tailOwned' = [tailOwned EXCEPT ![r] = FALSE]\n    /\\ detachedCompleted' = TRUE"
assert model.count(leak_old) == 1
leaked_model = model.replace(
    leak_old,
    "    /\\ tailOwned' = tailOwned\n    /\\ detachedCompleted' = TRUE",
)
cases.append(
    (
        "mutant-leak-tail-reservation",
        leaked_model,
        fair_cfg,
        "Invariant NoConcurrentRetryWhileDetached is violated.",
        True,
    )
)

# Pure liveness sensitivity mutant: removing fairness from detached tail
# resolution preserves every safety invariant and MUST violate
# DetachedTailEventuallyReleases (exit 13).
tail_fairness_old = (
    "        /\\ WF_vars(DetachedTailAck(r) \\/ DetachedTailFailNothingSent(r) "
    "\\/ DetachedTailFailAmbiguous(r) \\/ DetachedTailFailTerminal(r) \\/ AbandonDetachedTail(r))"
)
assert model.count(tail_fairness_old) == 1
stalled_tail_model = model.replace(tail_fairness_old, "        /\\ TRUE")
stalled_tail_cfg = (
    "SPECIFICATION Spec\n"
    "CONSTANT FairRun = TRUE\n"
    "INVARIANT TypeOK\n"
    "INVARIANT NoRollbackAfterExposure\n"
    "INVARIANT ConfirmRequiresQuorum\n"
    "INVARIANT NoConcurrentRetryWhileDetached\n"
    "INVARIANT DetachedOnlyAfterQuorum\n"
    "INVARIANT AbandonedOnlyAfterQuorum\n"
    "INVARIANT RetireOnlyWhenSettled\n"
    "PROPERTY DetachedTailEventuallyReleases\n"
)
cases.append(
    (
        "mutant-stalled-detached-tail-liveness",
        stalled_tail_model,
        stalled_tail_cfg,
        "Temporal properties were violated.",
        True,
    )
)

# Liveness sensitivity mutant: refusing to retry durable `Attempting` targets
# after abandonment/crash must violate SecondaryEventuallySettlesOrBounds and
# ConfirmedFanoutEventuallyRetires (exit 13, temporal property violation, while
# safety invariants still hold).
recovery_old = '    /\\ status[r] \\in {"NotAttempted", "Attempting", "RetryableUnavailable", "PossiblyExposed"}'
assert model.count(recovery_old) == 2, model.count(recovery_old)
no_recovery_model = model.replace(
    recovery_old,
    '    /\\ status[r] \\in {"NotAttempted", "RetryableUnavailable", "PossiblyExposed"}',
)
cases.append(
    (
        "mutant-no-attempting-recovery",
        no_recovery_model,
        fair_cfg,
        "Temporal properties were violated.",
        True,
    )
)

# Reachability witnesses (negated invariants that MUST be violated, proving
# the desired scenarios are genuinely reachable in the model).
for name, prop in [
    ("single-attempt-detached-completion", "NoSingleAttemptDetachedCompletion"),
    ("crash-during-detached-tail-recovery", "NoCrashDuringDetachedTailRecovery"),
    ("secondary-ttl-expiry-retirement", "NoSecondaryTtlExpiryRetirement"),
]:
    cases.append(
        (
            "witness-" + name,
            model,
            f"SPECIFICATION Spec\nCONSTANT FairRun = FALSE\nINVARIANT {prop}\n",
            f"Invariant {prop} is violated.",
            True,
        )
    )

results = []
for name, source, config, expected, negative in cases:
    case = output / name
    case.mkdir(exist_ok=True)
    (case / "OutboundFanout.tla").write_text(source)
    (case / "OutboundFanout.cfg").write_text(config)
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
        "OutboundFanout.cfg",
        "OutboundFanout.tla",
    ]
    started = time.monotonic()
    expected_exit = (
        13
        if name in {"unfair", "mutant-no-attempting-recovery", "mutant-stalled-detached-tail-liveness"}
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
