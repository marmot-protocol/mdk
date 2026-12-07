#!/usr/bin/env python3
"""Regression tests for the lint escape gate."""

import contextlib
import io
import json
import subprocess
import tempfile
import unittest
from pathlib import Path

from check_lint_escapes import main

WORKSPACE = """\
[workspace]
members = ["crates/app", "crates/app/tests", "crates/engine"]

[workspace.lints.clippy]
allow_attributes = "warn"
allow_attributes_without_reason = "warn"
"""
INHERIT = '[package]\nname = "x"\n\n[lints]\nworkspace = true\n'


class LintEscapes(unittest.TestCase):
    def setUp(self):
        scratch = self.enterContext(tempfile.TemporaryDirectory())
        self.root = Path(scratch)
        subprocess.run(["git", "init", "-q", scratch], check=True)
        self.write("Cargo.toml", WORKSPACE)
        for member in ("crates/app", "crates/app/tests", "crates/engine"):
            self.write(f"{member}/Cargo.toml", INHERIT)
        self.baseline = self.root / "baseline.json"
        self.set_baseline({"crates/engine": 2})

    def write(self, name, content):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")

    def set_baseline(self, crates):
        self.baseline.write_text(json.dumps({"version": 1, "crates": crates}), encoding="utf-8")

    def run_gate(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(list(argv), root=self.root, baseline_path=self.baseline)
        return code, out.getvalue() + err.getvalue()

    def test_counts_each_spelling_of_a_ban_escape_and_ignores_text(self):
        self.write("crates/engine/src/lib.rs", """\
#[expect(clippy::disallowed_methods, reason = "the system clock")]
fn now() {}
#[cfg_attr(not(test), expect(clippy::too_many_arguments, clippy::disallowed_types, reason = "x"))]
fn wide() {}
#[expect(clippy::too_many_arguments, reason = "not a ban")]
fn other() {}
// #[expect(clippy::disallowed_methods)]
const DOC: &str = "#[allow(clippy::disallowed_methods)]";
""")
        self.assertEqual(self.run_gate()[0], 0)

        self.write("crates/engine/src/extra.rs", "#![allow(clippy::disallowed_methods)]\n")
        code, output = self.run_gate()
        self.assertEqual(code, 1)
        self.assertIn("crates/engine: 2 -> 3", output)

    def test_attributes_escapes_to_the_innermost_member(self):
        self.write("crates/app/tests/src/lib.rs", "#[expect(clippy::disallowed_methods, reason = \"r\")]\nfn f() {}\n")
        code, output = self.run_gate()
        self.assertEqual(code, 1)
        self.assertIn("crates/app/tests: 0 -> 1", output)
        self.assertNotIn("crates/app:", output)

    def test_decrease_passes_and_update_locks_it_in(self):
        self.write("crates/engine/src/lib.rs", "#[expect(clippy::disallowed_methods, reason = \"r\")]\nfn f() {}\n")
        code, output = self.run_gate()
        self.assertEqual(code, 0)
        self.assertIn("dropped below the baseline", output)
        self.assertEqual(self.run_gate("--update")[0], 0)
        self.assertEqual(json.loads(self.baseline.read_text())["crates"], {"crates/engine": 1})

    def test_update_refuses_an_increase_unless_allowed(self):
        self.set_baseline({})
        self.write("crates/app/src/lib.rs", "#[expect(clippy::disallowed_methods, reason = \"r\")]\nfn f() {}\n")
        self.assertEqual(self.run_gate("--update")[0], 1)
        self.assertEqual(json.loads(self.baseline.read_text())["crates"], {})
        self.assertEqual(self.run_gate("--update", "--allow-increase")[0], 0)
        self.assertEqual(json.loads(self.baseline.read_text())["crates"], {"crates/app": 1})

    def test_every_member_inherits_the_policy(self):
        self.write("crates/engine/Cargo.toml", '[package]\nname = "engine"\n')
        code, output = self.run_gate()
        self.assertEqual(code, 1)
        self.assertIn("crates/engine/Cargo.toml: add `[lints]`", output)

        self.write("crates/engine/Cargo.toml", """\
[lints.rust]
unsafe_code = "forbid"

[lints.clippy]
allow_attributes = { level = "deny", priority = 1 }
allow_attributes_without_reason = "warn"
""")
        self.assertEqual(self.run_gate()[0], 0)

        self.write("crates/engine/Cargo.toml", '[lints.clippy]\nallow_attributes = "allow"\n')
        self.assertEqual(self.run_gate()[0], 1)

    def test_workspace_must_define_the_policy(self):
        self.write("Cargo.toml", WORKSPACE.replace('allow_attributes = "warn"\n', ""))
        code, output = self.run_gate()
        self.assertEqual(code, 1)
        self.assertIn("[workspace.lints.clippy] must set", output)


if __name__ == "__main__":
    unittest.main()
