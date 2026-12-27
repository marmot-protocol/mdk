#!/usr/bin/env python3
"""Regression tests for the standalone tracing audit gate."""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

SOURCE = Path(__file__).resolve().parents[1]
AUDIT = "crates/cgka-conformance-simulator/tests/tracing_audit.rs"
GATE = "scripts/check_tracing_audit.sh"
DEFAULT_MANIFEST = '[workspace]\nmembers = ["crates/probe"]\n\n[workspace.package]\nedition = "2024"\n'


def _prepare_checkout(root: Path, manifest: str = DEFAULT_MANIFEST) -> None:
    for name in (AUDIT, GATE):
        target = root / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(SOURCE / name, target)
    (root / "Cargo.toml").write_text(manifest)
    (root / "crates/probe/src").mkdir(parents=True, exist_ok=True)


class TracingAuditGateTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._shared_dir = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls._shared_dir.cleanup)
        cls.shared_root = Path(cls._shared_dir.name)
        _prepare_checkout(cls.shared_root)

    def run_shared_probe(self, library: str, build_script: str | None = None) -> subprocess.CompletedProcess[str]:
        probe_crate = self.shared_root / "crates/probe"
        (probe_crate / "src/lib.rs").write_text(library)
        cargo_toml = probe_crate / "Cargo.toml"
        build_rs = probe_crate / "build.rs"
        if build_script is not None:
            cargo_toml.write_text('[package]\nname = "probe"\nversion = "0.0.0"\n')
            build_rs.write_text(build_script)
        else:
            cargo_toml.unlink(missing_ok=True)
            build_rs.unlink(missing_ok=True)
        return subprocess.run([str(self.shared_root / GATE)], capture_output=True, text=True, timeout=300)

    def test_fails_on_a_tracing_call_without_a_method_field_and_passes_once_it_has_one(self):
        call = 'pub fn probe() {{\n    tracing::info!(target: "probe", {fields}"probed");\n}}\n'
        missing = self.run_shared_probe(call.format(fields=""))
        self.assertNotEqual(missing.returncode, 0)
        self.assertIn("tracing call is missing a method field", missing.stdout)
        present = self.run_shared_probe(call.format(fields='method = "probe", '))
        self.assertEqual(present.returncode, 0, present.stdout + present.stderr)

    def test_refuses_a_root_manifest_without_exactly_one_edition(self):
        for manifest in ('[workspace]\nmembers = []\n',
                         '[workspace.package]\nedition = "2021"\n\n[package]\nedition = "2024"\n'):
            with self.subTest(manifest=manifest), tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                _prepare_checkout(root, manifest=manifest)
                (root / "crates/probe/src/lib.rs").write_text("pub fn probe() {}\n")
                result = subprocess.run([str(root / GATE)], capture_output=True, text=True, timeout=300)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("one edition", result.stderr)

    def test_allows_build_instructions_but_rejects_library_stdout(self):
        build = 'fn main() { println!("cargo:rerun-if-changed=src"); }\n'
        allowed = self.run_shared_probe("pub fn probe() {}\n", build)
        self.assertEqual(allowed.returncode, 0, allowed.stdout + allowed.stderr)
        rejected = self.run_shared_probe('pub fn probe() { println!("leak"); }\n', build)
        self.assertNotEqual(rejected.returncode, 0)
        self.assertIn("src/lib.rs", rejected.stdout)
        self.assertIn("production library source writes direct output", rejected.stdout)

    def test_shared_cargo_target_dir_isolates_checkouts_and_rebuilds_on_source_edit(self):
        with (
            tempfile.TemporaryDirectory() as temp_a,
            tempfile.TemporaryDirectory() as temp_b,
            tempfile.TemporaryDirectory() as target_dir,
        ):
            root_a, root_b = Path(temp_a), Path(temp_b)
            _prepare_checkout(root_a)
            _prepare_checkout(root_b)
            (root_a / "crates/probe/src/lib.rs").write_text("pub fn probe() {}\n")
            (root_b / "crates/probe/src/lib.rs").write_text(
                'pub fn probe() {\n    tracing::info!(target: "probe", "missing method");\n}\n'
            )
            env = {**os.environ, "CARGO_TARGET_DIR": target_dir}

            # Checkout A compiles into target_dir (never repo target/) and passes.
            first_a = subprocess.run([str(root_a / GATE)], env=env, capture_output=True, text=True, timeout=300)
            self.assertEqual(first_a.returncode, 0, first_a.stdout + first_a.stderr)
            self.assertFalse((root_a / "target").exists(), "should not write under repo target/ when CARGO_TARGET_DIR is set")
            cache_dir = Path(target_dir) / "tracing-audit"
            bins_after_a = sorted(cache_dir.glob("tracing_audit-*"))
            self.assertEqual(len(bins_after_a), 1)
            inode_a = bins_after_a[0].stat().st_ino

            # Second run in checkout A reuses its cached binary without recompiling.
            second_a = subprocess.run([str(root_a / GATE)], env=env, capture_output=True, text=True, timeout=300)
            self.assertEqual(second_a.returncode, 0, second_a.stdout + second_a.stderr)
            self.assertEqual(bins_after_a[0].stat().st_ino, inode_a)

            # Checkout B sharing the same CARGO_TARGET_DIR gets its own binary and catches its own violation.
            first_b = subprocess.run([str(root_b / GATE)], env=env, capture_output=True, text=True, timeout=300)
            self.assertNotEqual(first_b.returncode, 0)
            self.assertIn("tracing call is missing a method field", first_b.stdout)
            bins_after_b = sorted(cache_dir.glob("tracing_audit-*"))
            self.assertEqual(len(bins_after_b), 2)

            # Editing tracing_audit.rs in checkout A invalidates its key and compiles a distinct binary.
            audit_a = root_a / AUDIT
            audit_a.write_text(audit_a.read_text() + "\n// cache-invalidation-marker\n")
            third_a = subprocess.run([str(root_a / GATE)], env=env, capture_output=True, text=True, timeout=300)
            self.assertEqual(third_a.returncode, 0, third_a.stdout + third_a.stderr)
            bins_after_edit = sorted(cache_dir.glob("tracing_audit-*"))
            self.assertEqual(len(bins_after_edit), 3)


if __name__ == "__main__":
    unittest.main()
