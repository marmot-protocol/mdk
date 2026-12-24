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

    def test_rejects_a_named_temp_file_outside_a_temp_directory(self):
        self.write("crates/example/tests/sample.rs", """\
let database = tempfile::NamedTempFile::new().unwrap().into_temp_path();
let seeded = tempfile::NamedTempFile::new_in(directory.path()).unwrap();
// NamedTempFile::new()
""")
        errors = check(self.root)
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("sample.rs:1: use a new path in a tempfile::tempdir()", errors[0])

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

    def test_rejects_white_noise_with_loopback_blob_without_deployment_override(self):
        self.write("crates/example/src/lib.rs", """\
#[cfg(test)]
mod fixture;

pub fn prod() {
    let _ = MarmotAppConfig::white_noise().with_allow_loopback_blob_endpoints(true);
}

#[test]
fn inline_test_ok() {
    let _ = MarmotAppConfig::white_noise();
    let _ = MarmotAppConfig::default().with_allow_loopback_blob_endpoints(true);
    let _ = MarmotAppConfig::white_noise()
        .with_deployment(MarmotDeployment::neutral())
        .with_allow_loopback_blob_endpoints(true);
    let _ = MarmotAppConfig {
        allow_loopback_blob_endpoints: true,
        deployment: MarmotDeployment::neutral(),
        ..MarmotAppConfig::white_noise()
    };
    let mut ok_mut = crate::MarmotAppConfig::white_noise();
    ok_mut.allow_loopback_blob_endpoints = true;
    ok_mut.deployment.new_group_media_endpoints = vec!["http://127.0.0.1:9".into()];
    // allow-white-noise-loopback-blob: verifies White Noise default wiring
    let _ = MarmotAppConfig::white_noise().with_allow_loopback_blob_endpoints(true);
}
""")
        self.write("crates/example/src/fixture.rs", """\
fn chain() {
    let _ = crate::MarmotAppConfig::white_noise()
        .with_allow_loopback_relay_endpoints(true)
        .with_allow_loopback_blob_endpoints(true);
}

fn bare_override() {
    let _ = MarmotAppConfig::white_noise()
        .with_deployment(crate::MarmotDeployment::white_noise())
        .with_allow_loopback_blob_endpoints(true);
}

fn struct_update() {
    let _ = MarmotAppConfig {
        allow_loopback_blob_endpoints: true,
        ..MarmotAppConfig::white_noise()
    };
}

fn mut_binding() {
    let mut cfg = crate::MarmotAppConfig::white_noise();
    cfg.allow_loopback_blob_endpoints = true;
}
""")
        errors = check(self.root)
        self.assertEqual(
            [error.split(":", 2)[:2] for error in errors],
            [
                ["crates/example/src/fixture.rs", "2"],
                ["crates/example/src/fixture.rs", "8"],
                ["crates/example/src/fixture.rs", "16"],
                ["crates/example/src/fixture.rs", "21"],
            ],
            errors,
        )


if __name__ == "__main__":
    unittest.main()
