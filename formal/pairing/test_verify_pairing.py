"""Contract tests for the pairing mutations and the gate that runs them."""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import re
import tempfile
import threading
import unittest
from unittest.mock import patch

from verify_pairing import check, main, mutations


class PairingModelAndMutationsContract(unittest.TestCase):
    def test_pairing_model_mutations_and_readme_inventory_are_consistent(self):
        pairing_dir = Path(__file__).resolve().parent
        model_source = (pairing_dir / "device_pairing_v1.spthy").read_text()
        readme_source = (pairing_dir / "README.md").read_text()

        # Every declared lemma is uniquely named and documented in README.md.
        lemmas = re.findall(r"^lemma\s+(\w+)(?:\s*\[[^\]]+\])?:", model_source, re.M)
        self.assertTrue(lemmas)
        self.assertEqual(len(lemmas), len(set(lemmas)))
        readme_lemmas = re.findall(r"^\| `(pairing_\w+)` \|", readme_source, re.M)
        self.assertEqual(len(readme_lemmas), len(set(readme_lemmas)))
        self.assertEqual(set(readme_lemmas), set(lemmas))

        # Every mutation in verify_pairing.py matches once, modifies the source, and targets a declared lemma.
        controls = mutations(model_source)
        self.assertTrue(controls)
        for label, mutant, target_lemma in controls:
            with self.subTest(label):
                self.assertIn(target_lemma, lemmas)
                self.assertNotEqual(mutant, model_source)

    def test_main_verifies_baseline_then_runs_two_controls_at_a_time(self):
        lock = threading.Lock()
        first_pair = threading.Barrier(2, timeout=5)
        active = peak = started = 0

        def observe(tool, model, folder, name, expected, timeout):
            nonlocal active, peak, started
            with lock:
                active += 1
                peak = max(active, peak)
                started += 1
                index = started
            if index <= 2:
                first_pair.wait()
            result = check(tool, model, folder, name, expected, timeout)
            with lock:
                active -= 1
            return result

        with patch("prover_check.check", observe):
            self.run_controls()
        self.assertEqual(peak, 2)

    def test_missing_verified_or_timed_out_control_fails_report(self):
        for failure in ("missing", "verified", "timeout"):
            with self.subTest(failure):
                self.run_controls(failure)

    def run_controls(self, failure=""):
        pairing_dir = Path(__file__).resolve().parent
        model_source = (pairing_dir / "device_pairing_v1.spthy").read_text()
        lemmas = re.findall(r"^lemma\s+(\w+)(?:\s*\[[^\]]+\])?:", model_source, re.M)
        controls = mutations(model_source)

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            invocations = root / "invocations.jsonl"
            prover = root / "fake-tamarin"
            prover.write_text(
                "#!/usr/bin/env python3\n"
                "import json, os, pathlib, re, sys\n"
                "args = sys.argv[1:]\n"
                "if args == ['--version']:\n"
                "    print('tamarin-prover 1.12.0')\n"
                "    sys.exit(0)\n"
                "with pathlib.Path(os.environ['INVOCATIONS_FILE']).open('a') as f:\n"
                "    f.write(json.dumps(args) + '\\n')\n"
                "model = pathlib.Path(args[0]).read_text()\n"
                "prove_arg = next(a for a in args if a.startswith('--prove'))\n"
                "print('summary of summaries:')\n"
                "if prove_arg == '--prove':\n"
                "    for name in re.findall(r'^lemma\\s+(\\w+)', model, re.M):\n"
                "        print(f'  {name} (all-traces): verified (2 steps)')\n"
                "else:\n"
                "    if pathlib.Path(args[0]).parent.name == os.environ['BAD_CONTROL']:\n"
                "        mode = os.environ['FAILURE']\n"
                "        if mode == 'missing': sys.exit(0)\n"
                "        if mode == 'timeout': import time; time.sleep(10)\n"
                "        if mode == 'verified':\n"
                "            print('  ' + prove_arg.split('=', 1)[1] + ' (all-traces): verified (2 steps)')\n"
                "            sys.exit(0)\n"
                "    target = prove_arg.split('=', 1)[1]\n"
                "    print(f'  {target} (all-traces): falsified - found trace (4 steps)')\n"
            )
            prover.chmod(0o700)
            out_dir = root / "out"
            first = controls[0][0]
            args = ["verify_pairing.py", "--out", str(out_dir), "--tamarin", str(prover)]
            if failure == "timeout":
                args.extend(["--control-timeout-seconds", "1"])
            with (
                patch.dict(os.environ, {"INVOCATIONS_FILE": str(invocations),
                                        "BAD_CONTROL": first, "FAILURE": failure}),
                patch("sys.argv", args),
                contextlib.redirect_stdout(io.StringIO()),
            ):
                rc = main()

            self.assertEqual(rc, int(bool(failure)))
            recorded = [json.loads(line) for line in invocations.read_text().splitlines()]
            # One single-pass --prove for baseline plus one targeted --prove=<lemma> per control.
            self.assertEqual(len(recorded), 1 + len(controls))
            self.assertIn("--prove", recorded[0])
            calls = {Path(args[0]).parent.name: args for args in recorded[1:]}
            for label, _, target in controls:
                self.assertIn(f"--prove={target}", calls[label])

            reports = list(out_dir.glob("*/report.json"))
            self.assertEqual(len(reports), 1)
            report = json.loads(reports[0].read_text())
            self.assertEqual(report["passed"], not failure)
            for label, receipt in report["results"].items():
                self.assertEqual(receipt["passed"], not (failure and label == first))
                self.assertEqual(receipt["timed_out"], failure == "timeout" and label == first)
            self.assertEqual(set(report["results"]["baseline"]["outcomes"].keys()), set(lemmas))
            self.assertEqual(list(report["results"]), ["baseline", *(c[0] for c in controls)])
            for label, _, target in controls:
                receipt = report["results"][label]
                log = reports[0].parent / label / "prover.log"
                self.assertEqual(receipt["expected"], {target: "falsified"})
                self.assertEqual(receipt["log_sha256"], hashlib.sha256(log.read_bytes()).hexdigest())

    def test_main_fails_closed_when_single_pass_baseline_omits_a_lemma(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            invocations = root / "invocations.jsonl"
            prover = root / "fake-tamarin"
            prover.write_text(
                "#!/usr/bin/env python3\n"
                "import json, os, pathlib, re, sys\n"
                "args = sys.argv[1:]\n"
                "if args == ['--version']:\n"
                "    print('tamarin-prover 1.12.0')\n"
                "    sys.exit(0)\n"
                "with pathlib.Path(os.environ['INVOCATIONS_FILE']).open('a') as f:\n"
                "    f.write(json.dumps(args) + '\\n')\n"
                "model = pathlib.Path(args[0]).read_text()\n"
                "names = re.findall(r'^lemma\\s+(\\w+)', model, re.M)\n"
                "print('summary of summaries:')\n"
                "for name in names[:-1]:\n"
                "    print(f'  {name} (all-traces): verified (2 steps)')\n"
            )
            prover.chmod(0o700)
            out_dir = root / "out"
            with (
                patch.dict(os.environ, {"INVOCATIONS_FILE": str(invocations)}),
                patch("sys.argv", ["verify_pairing.py", "--out", str(out_dir), "--tamarin", str(prover)]),
                contextlib.redirect_stdout(io.StringIO()),
            ):
                rc = main()

            self.assertEqual(rc, 1)
            recorded = [json.loads(line) for line in invocations.read_text().splitlines()]
            # Controls must not run when baseline fails.
            self.assertEqual(len(recorded), 1)


if __name__ == "__main__":
    unittest.main()
