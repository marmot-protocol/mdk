"""Contract tests for the narrow GHC RTS <<loop>> retry and proof-gate invariants in formal/tamarin."""

from __future__ import annotations

import os
from pathlib import Path
import re
import subprocess
import tempfile
import textwrap
import unittest

from prove_tamarin import is_ghc_loop_crash


TAMARIN_DIR = Path(__file__).resolve().parent

COUNTER_PREAMBLE = """\
#!/usr/bin/env python3
import os, pathlib, sys
calls = pathlib.Path(os.environ["CALLS_FILE"])
count = int(calls.read_text()) + 1 if calls.exists() else 1
calls.write_text(str(count))
"""


def write_fake_prover(root: Path, script_body: str) -> Path:
    prover = root / "fake-tamarin"
    prover.write_text(COUNTER_PREAMBLE + textwrap.dedent(script_body))
    prover.chmod(0o700)
    return prover


def run_make_prove(
    tamarin_arg: str, extra_env: dict[str, str] | None = None
) -> subprocess.CompletedProcess[str]:
    env = None if extra_env is None else {**os.environ, **extra_env}
    return subprocess.run(
        [
            "make",
            "--no-print-directory",
            "-C",
            str(TAMARIN_DIR),
            "prove",
            f"TAMARIN={tamarin_arg}",
            "DERIVCHECK_TIMEOUT=42",
        ],
        capture_output=True,
        text=True,
        env=env,
        timeout=30,
    )


class LoopCrashPredicateTests(unittest.TestCase):
    def test_predicate_matches_only_pre_summary_positive_exit_loop_line(self):
        cases = [
            ("clean loop crash", 1, "[Theory x] Theory closed\ntamarin-prover: <<loop>>\n", True),
            ("prefixed loop line", 1, "  // tamarin-prover: <<loop>>\n", False),
            ("signal exit", -9, "tamarin-prover: <<loop>>\n", False),
            ("zero exit", 0, "tamarin-prover: <<loop>>\n", False),
            ("none status", None, "tamarin-prover: <<loop>>\n", False),
            (
                "summary already printed",
                1,
                "summary of summaries:\ntamarin-prover: <<loop>>\n",
                False,
            ),
            ("ordinary failure", 1, "quit-on-warning mode selected\n", False),
        ]
        for label, status, output, expected in cases:
            with self.subTest(label):
                self.assertEqual(is_ghc_loop_crash(status, output), expected)


class TamarinProveLoopRetryTests(unittest.TestCase):
    def test_retries_once_and_recovers_on_ghc_loop_crash_without_summary(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            calls = root / "calls"
            args_log = root / "args"
            prover = write_fake_prover(
                root,
                """\
                pathlib.Path(os.environ["ARGS_FILE"]).write_text(" ".join(sys.argv[1:]))
                if count == 1:
                    sys.stderr.write("[Theory distributed_convergence_v0] Theory closed\\n")
                    sys.stderr.write("tamarin-prover: <<loop>>\\n")
                    sys.exit(1)
                print("noise before summary")
                print("summary of summaries:")
                print("  demo_lemma (all-traces): verified (2 steps)")
                """,
            )
            result = run_make_prove(
                f"env PROVE_WRAPPER=1 {prover}",
                {"CALLS_FILE": str(calls), "ARGS_FILE": str(args_log)},
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertEqual(calls.read_text(), "2")
            self.assertIn("--derivcheck-timeout=42", args_log.read_text())
            self.assertEqual(
                result.stdout,
                "summary of summaries:\n  demo_lemma (all-traces): verified (2 steps)\n",
            )
            self.assertIn("[Theory distributed_convergence_v0] Theory closed", result.stderr)
            self.assertIn("tamarin-prover: <<loop>>", result.stderr)

    def test_fails_after_single_retry_exhaustion_on_repeated_loop_crash(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            calls = root / "calls"
            prover = write_fake_prover(
                root,
                """\
                sys.stderr.write("[Theory distributed_convergence_v0] Theory closed\\n")
                sys.stderr.write("tamarin-prover: <<loop>>\\n")
                sys.exit(1)
                """,
            )
            result = run_make_prove(str(prover), {"CALLS_FILE": str(calls)})
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(calls.read_text(), "2")
            self.assertIn("tamarin-prover: <<loop>>", result.stdout)

    def test_does_not_retry_when_summary_is_present_or_on_non_loop_outcomes(self):
        for label, body, expect_ok in [
            (
                "summary present with loop",
                """\
                print("summary of summaries:")
                print("  demo_lemma (all-traces): verified (2 steps)")
                sys.stderr.write("tamarin-prover: <<loop>>\\n")
                sys.exit(1)
                """,
                False,
            ),
            (
                "ordinary non-zero failure",
                """\
                sys.stderr.write("quit-on-warning mode selected - aborting\\n")
                sys.exit(1)
                """,
                False,
            ),
            (
                "falsified lemma",
                """\
                print("summary of summaries:")
                print("  demo_lemma (all-traces): falsified - found trace (3 steps)")
                """,
                False,
            ),
            (
                "analysis incomplete lemma",
                """\
                print("summary of summaries:")
                print("  demo_lemma (all-traces): analysis incomplete (12 steps)")
                """,
                False,
            ),
            (
                "missing summary on zero exit",
                """\
                print("no summary block here")
                """,
                False,
            ),
            (
                "empty summary on zero exit",
                """\
                print("summary of summaries:")
                """,
                False,
            ),
        ]:
            with self.subTest(label), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                calls = root / "calls"
                prover = write_fake_prover(root, body)
                result = run_make_prove(str(prover), {"CALLS_FILE": str(calls)})
                self.assertEqual(result.returncode == 0, expect_ok, result.stdout + result.stderr)
                self.assertEqual(calls.read_text(), "1")


def _strip_comments(text: str) -> str:
    return re.sub(r"/\*.*?\*/", "", text, flags=re.S)


def _split_top_level_commas(text: str) -> list[str]:
    parts: list[str] = []
    depth = 0
    start = 0
    for idx, ch in enumerate(text):
        if ch in "(<[":
            depth += 1
        elif ch in ")>]":
            depth -= 1
        elif ch == "," and depth == 0:
            item = text[start:idx].strip()
            if item:
                parts.append(item)
            start = idx + 1
    tail = text[start:].strip()
    if tail:
        parts.append(tail)
    return parts


def _extract_bracket_blocks(text: str) -> list[str]:
    blocks: list[str] = []
    depth = 0
    start = None
    for idx, ch in enumerate(text):
        if ch == "[":
            if depth == 0:
                start = idx + 1
            depth += 1
        elif ch == "]":
            depth -= 1
            if depth == 0 and start is not None:
                blocks.append(text[start:idx])
                start = None
    return blocks


class ConvergenceModelInventoryTests(unittest.TestCase):
    def test_convergence_model_lemmas_match_readme_inventory_and_closed_fixture_rules(self):
        model_source = (TAMARIN_DIR / "distributed_convergence_v0.spthy").read_text()
        readme_source = (TAMARIN_DIR / "README.md").read_text()

        clean = _strip_comments(model_source)
        self.assertIn("theory distributed_convergence_v0", clean)
        self.assertIn("\nbegin\n", clean)
        self.assertTrue(clean.rstrip().endswith("\nend"))

        # Confirm zero network/adversary In/Out rules in this closed-fixture theory.
        arities: dict[str, set[int]] = {}
        rule_bodies = re.findall(
            r"\brule\s+\w+\s*:(.*?)(?=\brule\s+\w+\s*:|\blemma\s+\w+|\brestriction\s+\w+|\bend\b)",
            clean,
            re.S,
        )
        self.assertTrue(rule_bodies)
        for body in rule_bodies:
            for block in _extract_bracket_blocks(body):
                for fact in _split_top_level_commas(block):
                    match = re.match(r"^(!?[A-Za-z_]\w*)\((.*)\)$", fact, re.S)
                    if match:
                        name, args = match.group(1), match.group(2)
                        self.assertNotIn(name, {"In", "Out"})
                        arities.setdefault(name, set()).add(len(_split_top_level_commas(args)))

        for fact_name, observed_arities in arities.items():
            self.assertEqual(
                len(observed_arities),
                1,
                f"inconsistent arity for {fact_name}: {sorted(observed_arities)}",
            )

        lemmas = re.findall(r"^lemma\s+(\w+):", model_source, re.M)
        self.assertEqual(len(lemmas), 73)
        self.assertEqual(len(lemmas), len(set(lemmas)))

        # Every lemma in the model must appear in exactly one Proof Inventory category row.
        inventory_section = readme_source.split("## Proof Inventory", 1)[1].split(
            "## Policy Cases", 1
        )[0]
        table_rows = [
            line for line in inventory_section.splitlines() if line.startswith("| ") and "`" in line
        ]
        self.assertEqual(len(table_rows), 5)
        readme_lemmas: list[str] = []
        for row in table_rows:
            readme_lemmas.extend(re.findall(r"`([a-z0-9_]+)`", row))

        self.assertEqual(len(readme_lemmas), len(set(readme_lemmas)))
        self.assertEqual(set(readme_lemmas), set(lemmas))


if __name__ == "__main__":
    unittest.main()
