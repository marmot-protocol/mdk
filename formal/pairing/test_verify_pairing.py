"""The verifier deadline must remain bounded when a prover ignores SIGTERM."""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import select
import signal
import subprocess
import tempfile
import textwrap
import unittest
from unittest.mock import patch

from verify_pairing import check, mutations


COUNTER_PREAMBLE = """\
#!/usr/bin/env python3
import os, pathlib, sys
calls = pathlib.Path(os.environ["CALLS_FILE"])
count = int(calls.read_text()) + 1 if calls.exists() else 1
calls.write_text(str(count))
"""


def write_fake_prover(root: Path, script_body: str) -> Path:
    prover = root / "fake-prover"
    prover.write_text(COUNTER_PREAMBLE + textwrap.dedent(script_body))
    prover.chmod(0o700)
    return prover


class PairingVerifierDeadline(unittest.TestCase):
    def test_unresponsive_prover_is_killed_reaped_and_never_counted_as_proof(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            prover = root / "unresponsive-prover"
            prover.write_text(
                "#!/usr/bin/env python3\n"
                "import os, signal\n"
                "def ignore_term(signum, frame):\n"
                "    print('IGNORED_SIGTERM', flush=True)\n"
                "signal.signal(signal.SIGTERM, ignore_term)\n"
                "print('READY', os.getpid(), flush=True)\n"
                "os.write(int(os.environ['MDK_TEST_READY_FD']), b'R')\n"
                "while True: signal.pause()\n"
            )
            prover.chmod(0o700)
            model = root / "synthetic.spthy"
            model.write_text("synthetic timeout fixture; no model is evaluated\n")
            folder = root / "result"
            folder.mkdir()
            ready_read, ready_write = os.pipe()
            real_popen = subprocess.Popen

            def launch_ready(*args, **kwargs):
                # Only synchronize fixture startup. All process operations and
                # statuses still come from this real, unmodified Popen object.
                kwargs["pass_fds"] = (ready_write,)
                kwargs["env"] = {**os.environ, "MDK_TEST_READY_FD": str(ready_write)}
                child = real_popen(*args, **kwargs)
                try:
                    readable, _, _ = select.select([ready_read], [], [], 10)
                    self.assertTrue(readable, "fixture did not install its signal handler")
                    self.assertEqual(os.read(ready_read, 1), b"R")
                    return child
                except BaseException:
                    os.killpg(child.pid, signal.SIGKILL)
                    child.wait(timeout=2)
                    raise

            try:
                with patch("verify_pairing.subprocess.Popen", side_effect=launch_ready):
                    result = check(str(prover), model, folder, None, {"claim": "verified"}, 1)
            finally:
                os.close(ready_read)
                os.close(ready_write)
            log = (folder / "prover.log").read_text()
            self.assertIn("IGNORED_SIGTERM", log, "the fixture handled the first signal")
            self.assertTrue(result["timed_out"])
            self.assertEqual(result["termination"], "SIGKILL")
            self.assertEqual(result["exit"], -signal.SIGKILL)
            self.assertFalse(result["passed"])
            self.assertEqual(result["attempts"], 1)
            self.assertEqual(result["outcomes"], {})
            self.assertEqual(json.loads((folder / "result.json").read_text()), result)
            pid = int(log.splitlines()[0].split()[1])
            with self.assertRaises(ProcessLookupError):
                os.kill(pid, 0)


class PairingVerifierLoopRetry(unittest.TestCase):
    def run_check(self, script_body: str, expected: dict[str, str], timeout: int = 10):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            calls = root / "calls"
            prover = write_fake_prover(root, script_body)
            model = root / "synthetic.spthy"
            model.write_text("synthetic loop-retry fixture\n")
            folder = root / "result"
            folder.mkdir()
            with patch.dict(os.environ, {"CALLS_FILE": str(calls)}):
                result = check(str(prover), model, folder, None, expected, timeout)
            return result, int(calls.read_text()), (folder / "prover.log").read_text()

    def test_retries_once_and_recovers_on_ghc_loop_crash_without_summary(self):
        result, attempts, log = self.run_check(
            """\
            if count == 1:
                sys.stderr.write("[Theory DevicePairingV1] Theory closed\\n")
                sys.stderr.write("tamarin-prover: <<loop>>\\n")
                sys.exit(1)
            print("summary of summaries:")
            print("  claim (all-traces): verified (2 steps)")
            """,
            {"claim": "verified"},
        )
        self.assertTrue(result["passed"])
        self.assertEqual(result["exit"], 0)
        self.assertEqual(result["attempts"], 2)
        self.assertEqual(attempts, 2)
        self.assertEqual(result["outcomes"], {"claim": "verified (2 steps)"})
        self.assertNotIn("<<loop>>", log)

    def test_fails_after_retry_exhaustion_on_repeated_loop_crash(self):
        result, attempts, log = self.run_check(
            """\
            sys.stderr.write("[Theory DevicePairingV1] Theory closed\\n")
            sys.stderr.write("tamarin-prover: <<loop>>\\n")
            sys.exit(1)
            """,
            {"claim": "verified"},
        )
        self.assertFalse(result["passed"])
        self.assertEqual(result["exit"], 1)
        self.assertEqual(result["attempts"], 2)
        self.assertEqual(attempts, 2)
        self.assertIn("tamarin-prover: <<loop>>", log)

    def test_retry_shares_single_check_deadline_and_skips_when_exhausted(self):
        script = """\
            if count == 1:
                sys.stderr.write("tamarin-prover: <<loop>>\\n")
                sys.exit(1)
            print("summary of summaries:")
            print("  claim (all-traces): verified (2 steps)")
            """
        # Case 1: first attempt crashes at t=6 under a 10s budget -> retry gets 4s, not 10s.
        wait_timeouts: list[float | None] = []
        real_popen = subprocess.Popen

        class RecordingPopen(real_popen):
            def wait(self, timeout=None):
                wait_timeouts.append(timeout)
                return super().wait(timeout=timeout)

        # monotonic calls: start(0), attempt1 remaining(0), retry check(6), attempt2 remaining(6), elapsed(8)
        with patch("verify_pairing.time.monotonic", side_effect=[0.0, 0.0, 6.0, 6.0, 8.0]), \
             patch("verify_pairing.subprocess.Popen", RecordingPopen):
            result, attempts, _ = self.run_check(script, {"claim": "verified"}, timeout=10)
        self.assertTrue(result["passed"])
        self.assertEqual(attempts, 2)
        self.assertEqual(wait_timeouts, [10.0, 4.0])

        # Case 2: first attempt crashes at t=10 under a 10s budget -> no retry starts.
        with patch("verify_pairing.time.monotonic", side_effect=[0.0, 0.0, 10.0, 10.0]):
            result, attempts, _ = self.run_check(script, {"claim": "verified"}, timeout=10)
        self.assertFalse(result["passed"])
        self.assertEqual(result["attempts"], 1)
        self.assertEqual(attempts, 1)

    def test_does_not_retry_falsified_lemma_or_post_summary_failure(self):
        for label, body, expected_exit in [
            (
                "summary present with loop",
                """\
                print("summary of summaries:")
                print("  claim (all-traces): verified (2 steps)")
                sys.stderr.write("tamarin-prover: <<loop>>\\n")
                sys.exit(1)
                """,
                1,
            ),
            (
                "falsified lemma",
                """\
                print("summary of summaries:")
                print("  claim (all-traces): falsified - found trace (4 steps)")
                """,
                0,
            ),
        ]:
            with self.subTest(label):
                result, attempts, _ = self.run_check(body, {"claim": "verified"})
                self.assertFalse(result["passed"])
                self.assertEqual(result["exit"], expected_exit)
                self.assertEqual(result["attempts"], 1)
                self.assertEqual(attempts, 1)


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


def _extract_rule_fact_arities(source: str) -> dict[str, set[int]]:
    clean = _strip_comments(source)
    arities: dict[str, set[int]] = {}
    rule_bodies = re.findall(r"\brule\s+\w+\s*:(.*?)(?=\brule\s+\w+\s*:|\blemma\s+\w+|\brestriction\s+\w+|\bend\b)", clean, re.S)
    for body in rule_bodies:
        # Remove `let ... in` preamble before scanning fact blocks.
        if re.search(r"\blet\b", body) and re.search(r"\bin\b", body):
            body = body.split("in", 1)[1]
        for block in _extract_bracket_blocks(body):
            for fact in _split_top_level_commas(block):
                match = re.match(r"^(!?[A-Za-z_]\w*)\((.*)\)$", fact, re.S)
                if match:
                    name, args = match.group(1), match.group(2)
                    arities.setdefault(name, set()).add(len(_split_top_level_commas(args)))
    return arities


class PairingModelAndMutationsContract(unittest.TestCase):
    def test_pairing_model_mutations_and_readme_inventory_are_consistent(self):
        pairing_dir = Path(__file__).resolve().parent
        model_source = (pairing_dir / "device_pairing_v1.spthy").read_text()
        readme_source = (pairing_dir / "README.md").read_text()

        # Balanced theory/begin/end and zero partial-deconstruction symmetric/asymmetric ciphers.
        clean = _strip_comments(model_source)
        self.assertIn("theory device_pairing_v1", clean)
        self.assertIn("\nbegin\n", clean)
        self.assertTrue(clean.rstrip().endswith("\nend"))
        for forbidden in ("senc", "sdec", "aenc", "adec"):
            self.assertNotIn(forbidden, clean)

        # Consistent fact arities across every rule LHS/action/RHS.
        arities = _extract_rule_fact_arities(model_source)
        self.assertTrue(arities, "expected modeled rules with facts")
        for fact_name, observed_arities in arities.items():
            self.assertEqual(
                len(observed_arities),
                1,
                f"inconsistent arity for {fact_name}: {sorted(observed_arities)}",
            )

        # Every declared lemma is uniquely named and documented in README.md.
        lemmas = re.findall(r"^lemma\s+(\w+)(?:\s*\[[^\]]+\])?:", model_source, re.M)
        self.assertEqual(len(lemmas), 16)
        self.assertEqual(len(lemmas), len(set(lemmas)))
        readme_lemmas = re.findall(r"^\| `(pairing_\w+)` \|", readme_source, re.M)
        self.assertEqual(set(readme_lemmas), set(lemmas))

        # Every mutation in verify_pairing.py matches once, changes the source, and targets a real lemma.
        controls = mutations(model_source)
        self.assertEqual(len(controls), 8)
        for label, mutant, target_lemma in controls:
            with self.subTest(label):
                self.assertIn(target_lemma, lemmas)
                self.assertNotEqual(mutant, model_source)
                mutant_arities = _extract_rule_fact_arities(mutant)
                for fact_name, observed_arities in mutant_arities.items():
                    self.assertEqual(
                        len(observed_arities),
                        1,
                        f"mutant {label} broke arity for {fact_name}: {sorted(observed_arities)}",
                    )


if __name__ == "__main__":
    unittest.main()
