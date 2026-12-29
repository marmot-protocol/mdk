"""Run independent TLC verifiers and require their per-case evidence."""

import argparse
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
import json
from pathlib import Path
import subprocess
import sys
from threading import Lock


OUTPUT_LOCK = Lock()
MODELS = (
    "convergence-lifecycle",
    "device-linking",
    "outbound-fanout",
    "inbound-recovery",
    "recovery-lane-scheduling",
    "roster-key-binding",
    "backup-condemnation",
    "sibling-recovery",
)


def verify(model, jar, root):
    script = Path(__file__).with_name(f"verify_{model.replace('-', '_')}.py")
    out = root / model
    command = [sys.executable, script, "--jar", jar, "--out", out]
    lines = []
    with subprocess.Popen(command, stdout=subprocess.PIPE, text=True) as process:
        for line in process.stdout:
            with OUTPUT_LOCK:
                print(line, end="", flush=True)
            lines.append(line)
    if process.returncode:
        raise RuntimeError(f"{model} exited with status {process.returncode}")

    # Each verifier prints one JSON record per case, then the evidence directory.
    if len(lines) < 2:
        raise RuntimeError(f"{model}: missing case results or completion record")
    summary = json.loads(lines.pop())
    evidence = Path(summary["evidence"])
    if summary["passed"] is not True or evidence.parent != out.resolve():
        raise RuntimeError(f"{model}: invalid completion record: {summary}")
    report = evidence / "RESULTS.json"
    cases = [json.loads(line) for line in lines]
    if json.loads(report.read_text()) != cases or not all(case["valid"] is True for case in cases):
        raise RuntimeError(f"{model}: incomplete or invalid report: {report}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--jar", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--jobs", type=int, choices=(1, 2), required=True)
    args = parser.parse_args()
    with ThreadPoolExecutor(max_workers=args.jobs) as pool:
        # Submit only when a slot is free. On failure, drain just the active verifiers.
        active = set()
        for model in MODELS:
            if len(active) == args.jobs:
                done, active = wait(active, return_when=FIRST_COMPLETED)
                for task in done:
                    task.result()
            active.add(pool.submit(verify, model, args.jar, args.out))
        for task in active:
            task.result()


if __name__ == "__main__":
    main()
