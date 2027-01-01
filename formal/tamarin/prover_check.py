"""Bounded single-theory Tamarin checks and negative controls, shared with formal/pairing."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
import re
import signal
import subprocess
import sys
import time

from prove_tamarin import MAX_ATTEMPTS, SUMMARY_MARKER, is_ghc_loop_crash

TERMINATION_GRACE_SECONDS = 2


def replace_once(source, before, after):
    if source.count(before) != 1:
        raise ValueError(f"mutation requires one exact source match: {before!r}")
    return source.replace(before, after, 1)


def check(tamarin, model, folder, name, expected, timeout):
    command = [
        *tamarin,
        str(model),
        "--prove" if name is None else f"--prove={name}",
        "--quit-on-warning",
        "--derivcheck-timeout=60",
    ]
    start = time.monotonic()
    deadline = start + timeout
    timed_out = False
    termination = None
    status = None
    text = ""
    attempt = 0
    log = folder / "prover.log"
    for attempt in range(1, MAX_ATTEMPTS + 1):
        timed_out = False
        termination = None
        remaining = max(0.0, deadline - time.monotonic())
        with log.open("w") as output:
            process = subprocess.Popen(
                command, stdout=output, stderr=subprocess.STDOUT, start_new_session=True
            )
            try:
                status = process.wait(timeout=remaining)
            except subprocess.TimeoutExpired:
                timed_out = True
                termination = "SIGTERM"
                try:
                    os.killpg(process.pid, signal.SIGTERM)
                except ProcessLookupError:
                    pass
                try:
                    status = process.wait(timeout=TERMINATION_GRACE_SECONDS)
                except subprocess.TimeoutExpired:
                    termination = "SIGKILL"
                    try:
                        os.killpg(process.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    try:
                        status = process.wait(timeout=TERMINATION_GRACE_SECONDS)
                    except subprocess.TimeoutExpired:
                        termination = "SIGKILL-unreaped"
                        status = None
        text = log.read_text(errors="replace")
        # Narrow crash-only retry for GHC 9.6.7 RTS <<loop>> abort before any summary
        # (mdk#3033, tamarin-prover#973, GHC#26324), bounded by the check deadline.
        if (
            not timed_out
            and attempt < MAX_ATTEMPTS
            and is_ghc_loop_crash(status, text)
            and deadline - time.monotonic() > 0
        ):
            print(
                "warning: tamarin-prover aborted with GHC RTS <<loop>> before summary; "
                f"retrying once (attempt {attempt}/{MAX_ATTEMPTS}, mdk#3033, tamarin-prover#973, GHC#26324)",
                file=sys.stderr,
                flush=True,
            )
            continue
        break
    summary = text.split(SUMMARY_MARKER, 1)[1] if SUMMARY_MARKER in text else ""
    outcomes = dict(
        re.findall(r"^  (\w+) \((?:all-traces|exists-trace)\): (.+)$", summary, re.M)
    )
    passed = (
        status == 0
        and not timed_out
        and bool(summary)
        and all(outcomes.get(lemma, "").startswith(result) for lemma, result in expected.items())
    )
    if name is None:
        passed = passed and outcomes.keys() == expected.keys()
    result = {
        "command": command,
        "attempts": attempt,
        "exit": status,
        "timed_out": timed_out,
        "termination": termination,
        "termination_grace_seconds": TERMINATION_GRACE_SECONDS,
        "timeout_seconds": timeout,
        "elapsed_seconds": round(time.monotonic() - start, 3),
        "model_sha256": hashlib.sha256(model.read_bytes()).hexdigest(),
        "log_sha256": hashlib.sha256(log.read_bytes()).hexdigest(),
        "expected": expected,
        "outcomes": outcomes,
        "passed": passed,
    }
    (folder / "result.json").write_text(json.dumps(result, indent=2) + "\n")
    return result


def print_receipt(label, result):
    print(
        json.dumps(
            {
                "check": label,
                "exit": result["exit"],
                "timed_out": result["timed_out"],
                "elapsed_seconds": result["elapsed_seconds"],
                "model_sha256": result["model_sha256"],
                "log_sha256": result["log_sha256"],
                "outcomes": {
                    name: result["outcomes"].get(name, "missing")
                    for name in result["expected"]
                },
                "passed": result["passed"],
            }
        ),
        flush=True,
    )


def run_controls(tamarin, controls, output, model_name, timeout, jobs):
    """Yield a check result for each (label, mutant theory, lemma it must falsify)."""

    def run_control(control):
        label, mutant, lemma = control
        folder = output / label
        folder.mkdir()
        variant = folder / model_name
        variant.write_text(mutant)
        return label, check(tamarin, variant, folder, lemma, {lemma: "falsified"}, timeout)

    # map preserves inventory order even when the provers finish out of order.
    with ThreadPoolExecutor(max_workers=jobs) as pool:
        yield from pool.map(run_control, controls)
