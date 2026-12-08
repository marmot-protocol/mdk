#!/usr/bin/env python3
"""Regression tests for the agent-rules driver and its baseline."""

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from check_agent_rules import main

RULE = '''
from pathlib import Path


def check(root: Path) -> list[str]:
    return (root / "violations.txt").read_text().splitlines()
'''


class AgentRulesDriver(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.rules = self.root / "rules"
        self.rules.mkdir()
        (self.rules / "demo.py").write_text(RULE)
        (self.rules / "test_demo.py").write_text("raise SystemExit('test modules are not rules')\n")
        self.baseline = self.root / "baseline.json"
        self.baseline.write_text(json.dumps({"version": 1, "violations": {"doc-link docs/a.md": 2}}))

    def violations(self, *lines):
        (self.root / "violations.txt").write_text("\n".join(lines) + "\n")

    def gate(self, *argv):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            code = main(list(argv), root=self.root, baseline_path=self.baseline, rules_dir=self.rules)
        return code, out.getvalue()

    def test_baselined_violations_pass_and_moved_lines_stay_baselined(self):
        self.violations("docs/a.md:3: broken [doc-link]", "docs/a.md:90: broken [doc-link]")
        self.assertEqual(self.gate()[0], 0)

    def test_windows_separators_match_the_posix_baseline(self):
        self.violations("docs\\a.md:3: broken [doc-link]", "docs\\a.md:90: broken [doc-link]")
        self.assertEqual(self.gate()[0], 0)

    def test_a_new_violation_fails_and_names_only_the_grown_group(self):
        self.violations("docs/a.md:3: broken [doc-link]", "docs/b.md:1: broken [doc-link]",
                        "docs/a.md:5: front matter [g9-front-matter]")
        code, output = self.gate()
        self.assertEqual(code, 1)
        self.assertIn("docs/b.md:1:", output)
        self.assertIn("docs/a.md:5:", output)
        self.assertNotIn("docs/a.md:3:", output)
        self.assertIn("2 new violation(s)", output)

    def test_a_fix_passes_and_update_locks_it_in_but_refuses_growth(self):
        self.violations("docs/a.md:3: broken [doc-link]")
        code, output = self.gate()
        self.assertEqual(code, 0)
        self.assertIn("shrank", output)
        self.assertEqual(self.gate("--update")[0], 0)
        self.assertEqual(json.loads(self.baseline.read_text())["violations"], {"doc-link docs/a.md": 1})

        self.violations("docs/a.md:3: broken [doc-link]", "docs/c.md:1: broken [doc-link]")
        self.assertEqual(self.gate("--update")[0], 1)
        self.assertEqual(self.gate("--update", "--allow-increase")[0], 0)
        self.assertEqual(json.loads(self.baseline.read_text())["violations"]["doc-link docs/c.md"], 1)

    def test_malformed_rule_output_is_an_error(self):
        self.violations("no location here")
        with self.assertRaises(ValueError):
            self.gate()


if __name__ == "__main__":
    unittest.main()
