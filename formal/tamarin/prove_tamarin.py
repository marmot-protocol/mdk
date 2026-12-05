#!/usr/bin/env python3
"""Run Tamarin batch proofs with a narrow crash-only retry for GHC RTS <<loop>>."""

from __future__ import annotations

from pathlib import Path
import re
import subprocess
import sys

# Tamarin 1.12.0 is built with GHC 9.6.7 (-threaded -feager-blackholing), which
# intermittently aborts right after theory closure with NonTermination before
# proving any lemma (mdk#3033, tamarin-prover#973, GHC#26324). Remove this
# single-retry workaround once CI upgrades to a GHC 9.12.5+ release binary.
MAX_ATTEMPTS = 2
SUMMARY_MARKER = "summary of summaries:"
SUMMARY_LINE_RE = re.compile("^" + re.escape(SUMMARY_MARKER), re.M)
LEMMA_OUTCOME_RE = re.compile(r"^  (\w+) \((?:all-traces|exists-trace)\): (.+)$", re.M)
DECLARED_LEMMA_RE = re.compile(r"^\s*lemma\s+(\w+)(?:\s*\[[^\]]+\])?\s*:", re.M)
LOOP_CRASH_RE = re.compile(r"^tamarin-prover: <<loop>>$", re.M)


def extract_declared_lemmas(model_path: Path) -> list[str]:
    """Return declared lemma names in `model_path` after stripping comments."""
    text = model_path.read_text()
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    text = re.sub(r"//.*", "", text)
    return DECLARED_LEMMA_RE.findall(text)


def find_model_path(command: list[str]) -> Path | None:
    """Return the .spthy model path passed in `command`, if any."""
    for arg in command[1:]:
        if not arg.startswith("-") and arg.endswith(".spthy"):
            return Path(arg)
    return None


def is_ghc_loop_crash(status: int | None, output: str) -> bool:
    """Return True only when tamarin-prover exited non-zero on GHC <<loop>> before any summary."""
    return (
        status is not None
        and status > 0
        and bool(LOOP_CRASH_RE.search(output))
        and SUMMARY_MARKER not in output
    )


def main(argv: list[str] | None = None) -> int:
    command = list(sys.argv[1:] if argv is None else argv)
    if command and command[0] == "--":
        command = command[1:]
    if not command:
        print("usage: prove_tamarin.py -- <tamarin-command> [args...]", file=sys.stderr)
        return 2

    model_path = find_model_path(command)
    whole_theory_prove = "--prove" in command

    status = 0
    output = ""
    for attempt in range(1, MAX_ATTEMPTS + 1):
        completed = subprocess.run(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            errors="replace",
        )
        status = completed.returncode
        output = completed.stdout
        if attempt < MAX_ATTEMPTS and is_ghc_loop_crash(status, output):
            sys.stderr.write(output)
            print(
                "warning: tamarin-prover aborted with GHC RTS <<loop>> before summary; "
                f"retrying once (attempt {attempt}/{MAX_ATTEMPTS}, mdk#3033, tamarin-prover#973, GHC#26324)",
                file=sys.stderr,
                flush=True,
            )
            continue
        break

    if status != 0:
        sys.stdout.write(output)
        return status if status > 0 else 128 - status

    match = SUMMARY_LINE_RE.search(output)
    if match is None:
        print("error: Tamarin completed but no summary block was found")
        sys.stdout.write(output)
        return 1

    summary = output[match.start() :]
    outcomes = LEMMA_OUTCOME_RE.findall(summary)
    if not outcomes:
        print("error: Tamarin summary contained no lemma outcomes")
        sys.stdout.write(output)
        return 1

    if whole_theory_prove and model_path is not None:
        if not model_path.is_file():
            print(f"error: Tamarin model file not found: {model_path}")
            return 1
        declared_lemmas = extract_declared_lemmas(model_path)
        if not declared_lemmas or len(declared_lemmas) != len(set(declared_lemmas)):
            print(f"error: invalid or duplicate lemma declarations in {model_path}")
            return 1
        matched_names = [lemma for lemma, _ in outcomes]
        if (
            len(outcomes) != len(declared_lemmas)
            or len(set(matched_names)) != len(matched_names)
            or set(matched_names) != set(declared_lemmas)
        ):
            missing = [name for name in declared_lemmas if name not in matched_names]
            unexpected = [name for name in matched_names if name not in declared_lemmas]
            print(
                "error: Tamarin summary lemma count/set mismatch "
                f"(matched {len(outcomes)} outcomes for {len(declared_lemmas)} declared lemmas; "
                f"missing={missing or 'none'}, unexpected={unexpected or 'none'})"
            )
            sys.stdout.write(summary)
            return 1

    unverified = [
        f"{lemma} ({outcome})"
        for lemma, outcome in outcomes
        if not outcome.startswith("verified")
    ]
    if unverified:
        print("error: Tamarin did not verify every lemma: " + ", ".join(unverified))
        sys.stdout.write(summary)
        return 1

    sys.stdout.write(summary)
    return 0


if __name__ == "__main__":
    sys.exit(main())
