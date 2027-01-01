"""Contract tests for the convergence model's negative controls."""

from __future__ import annotations

from pathlib import Path
import re
import subprocess
import tempfile
import unittest

from verify_convergence import CONTROLS, MODEL, definitions, mutant


class ConvergenceMutants(unittest.TestCase):
    def test_slice_only_removes_rules_besides_the_one_weakened(self):
        # A counterexample in the slice stands for the full mutant only while this holds.
        source = MODEL.read_text()
        _, original = definitions(source)
        for control in CONTROLS:
            with self.subTest(control.label):
                _, kept = definitions(mutant(source, control))
                changed = {name for name, text in kept.items() if text != original[name]}
                self.assertEqual(changed, {f"rule {control.rule}"})
                self.assertIn(f"rule {control.scenario}", kept)
                self.assertEqual(
                    [name for name in kept if name.startswith("lemma ")], [f"lemma {control.lemma}"]
                )
                self.assertNotIn("exists-trace", kept[f"lemma {control.lemma}"])

    def test_control_fails_closed_when_its_guard_is_gone_or_repeated(self):
        source = MODEL.read_text()
        _, original = definitions(source)
        for control in CONTROLS:
            rule = original[f"rule {control.rule}"]
            for count in (0, 2):
                drifted = source.replace(rule, rule.replace(control.before, control.before * count))
                with self.subTest(control.label, count=count):
                    self.assertNotEqual(drifted, source)
                    with self.assertRaisesRegex(ValueError, "exact source match"):
                        mutant(drifted, control)


    def test_readme_table_lists_every_control(self):
        rows = re.findall(r"^\| `([a-z-]+)` \| .+ \| `(\w+)` \|$", MODEL.with_name("README.md").read_text(), re.M)
        self.assertEqual(rows, [(control.label, control.lemma) for control in CONTROLS])


class ConvergenceControlGate(unittest.TestCase):
    def make(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["make", "--no-print-directory", "-C", str(MODEL.parent), *args],
            capture_output=True,
            text=True,
            timeout=60,
        )

    def test_gate_requires_every_control_to_falsify_its_lemma(self):
        survivor = CONTROLS[3].lemma
        with tempfile.TemporaryDirectory() as temporary:
            prover = Path(temporary) / "fake-tamarin"
            prover.write_text(
                "#!/usr/bin/env python3\n"
                "import os, sys\n"
                "lemma = next(a for a in sys.argv if a.startswith('--prove=')).split('=', 1)[1]\n"
                "assert '--quit-on-warning' in sys.argv\n"
                "verdict = 'verified' if lemma == os.environ['SURVIVOR'] else 'falsified'\n"
                "print('prover detail for', lemma)\n"
                "print('summary of summaries:')\n"
                "print(f'  {lemma} (all-traces): {verdict} (2 steps)')\n"
            )
            prover.chmod(0o700)
            killed = self.make("prove-controls", f"TAMARIN=env SURVIVOR= {prover}")
            survived = self.make("prove-controls", f"TAMARIN=env SURVIVOR={survivor} {prover}")
        self.assertEqual(killed.returncode, 0, killed.stdout + killed.stderr)
        self.assertNotEqual(survived.returncode, 0)
        self.assertIn(f"did not falsify their lemma: {CONTROLS[3].label}\n", survived.stdout)
        self.assertIn(f"prover detail for {survivor}", survived.stdout)

    def test_make_prove_runs_the_lemmas_and_the_controls(self):
        planned = self.make("--dry-run", "prove").stdout
        self.assertIn("prove_tamarin.py", planned)
        self.assertIn("verify_convergence.py", planned)


if __name__ == "__main__":
    unittest.main()
