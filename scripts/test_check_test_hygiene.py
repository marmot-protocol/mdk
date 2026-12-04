#!/usr/bin/env python3
"""Regression tests for the CI test hygiene check."""

import subprocess
import tempfile
import unittest
from pathlib import Path

from check_test_hygiene import check


class TestHygiene(unittest.TestCase):
    def setUp(self):
        scratch = self.enterContext(tempfile.TemporaryDirectory())
        self.root = Path(scratch)
        subprocess.run(["git", "init", "-q", scratch], check=True)

    def write(self, name, content):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")

    def test_requires_an_expected_panic_and_an_ignore_reason(self):
        self.write("crates/example/src/lib.rs", """\
#[test]
#[should_panic]
fn panics() {}
#[test]
#[ignore]
fn expensive() {}
#[test]
#[should_panic(expected = "bad key")]
#[ignore = "requires a local relay"]
fn guarded() {}
// #[ignore]
/*
#[should_panic]
*/
const EXAMPLE: &str = r#"
#[ignore]
"#;
""")
        errors = check(self.root)
        self.assertEqual(len(errors), 2)
        self.assertIn("lib.rs:2: add an expected message", errors[0])
        self.assertIn("lib.rs:5: add a reason", errors[1])

    def test_renamed_function_leaves_an_exact_filter_stale(self):
        self.write("crates/example/tests/sample.rs", "#[test]\nfn old_name() {}\n")
        self.write(".github/workflows/ci.yml", 'run: cargo nextest run -E \'test(= "sample::old_name")\'\n')
        self.write("Justfile", "run:\n    cargo nextest run -E 'test(=old_name)'\n# Example: test(=example_name)\n")
        self.write(".config/nextest.toml", "filter = 'test(=old_name)'\n")
        self.write("README.md", "An example: test(=example_name)\n")
        self.assertEqual(check(self.root), [])

        self.write("crates/example/tests/sample.rs", "#[test]\nfn new_name() { let old_name = (); }\n")
        self.assertEqual([error.split(":", 2)[:2] for error in check(self.root)], [
            [".config/nextest.toml", "1"], [".github/workflows/ci.yml", "1"], ["Justfile", "2"],
        ])


if __name__ == "__main__":
    unittest.main()
