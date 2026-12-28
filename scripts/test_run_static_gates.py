#!/usr/bin/env python3
"""Unit tests for scripts/run_static_gates.py."""

from __future__ import annotations

import io
import os
import stat
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

import run_static_gates
from bisect_agent.classifier import evaluate_command_result
from bisect_agent.models import RunVerdict


class RunStaticGatesTests(unittest.TestCase):
    def _write_fake_just(self, bin_dir: Path) -> None:
        # Stub `just <recipe>` using bash so tests run even in environments without `just` on PATH.
        fake_just = bin_dir / "just"
        fake_just.write_text(
            "#!/usr/bin/env bash\n"
            "set -euo pipefail\n"
            'recipe="$1"\n'
            'exec bash "./recipe_${recipe}.sh"\n',
            encoding="utf-8",
        )
        fake_just.chmod(fake_just.stat().st_mode | stat.S_IXUSR)

    def test_runs_recipes_concurrently_preserves_order_and_passing_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bin_dir = root / "bin"
            bin_dir.mkdir()
            self._write_fake_just(bin_dir)

            # `alpha` and `gamma` rendezvous via files with a bounded timeout:
            # serial execution would time out and fail the test.
            (root / "recipe_alpha.sh").write_text(
                "touch alpha.ready\n"
                "for _ in $(seq 1 50); do [ -f gamma.ready ] && break; sleep 0.05; done\n"
                "[ -f gamma.ready ] || { echo 'alpha timed out waiting for gamma'; exit 1; }\n"
                "echo alpha-notice\n",
                encoding="utf-8",
            )
            (root / "recipe_beta.sh").write_text(
                "echo beta-boom >&2\nexit 3\n",
                encoding="utf-8",
            )
            (root / "recipe_gamma.sh").write_text(
                "touch gamma.ready\n"
                "for _ in $(seq 1 50); do [ -f alpha.ready ] && break; sleep 0.05; done\n"
                "[ -f alpha.ready ] || { echo 'gamma timed out waiting for alpha'; exit 1; }\n"
                "echo gamma-notice\n",
                encoding="utf-8",
            )

            out = io.StringIO()
            env = {**os.environ, "PATH": f"{bin_dir}:{os.environ.get('PATH', '')}"}
            with patch.dict(os.environ, env, clear=True), redirect_stdout(out):
                rc = run_static_gates.main(["--cwd", str(root), "--jobs", "3", "alpha", "beta", "gamma"])

            text = out.getvalue()
            self.assertEqual(rc, 1, text)
            self.assertIn("alpha-notice", text)
            self.assertIn("beta-boom", text)
            self.assertIn("gamma-notice", text)
            self.assertIn("static-gates: 1/3 failed (beta)", text)
            # Passing gates stay in argument order, and failing gates come after them so
            # tail-bounded log consumers never lose failure diagnostics to passing output.
            pos_alpha = text.index("=== ok: just alpha")
            pos_gamma = text.index("=== ok: just gamma")
            pos_beta = text.index("=== FAILED: just beta (exit 3")
            self.assertLess(pos_alpha, pos_gamma)
            self.assertLess(pos_gamma, pos_beta)

    def test_failed_gates_appear_after_passing_gates_in_argument_order(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bin_dir = root / "bin"
            bin_dir.mkdir()
            self._write_fake_just(bin_dir)

            (root / "recipe_early_fail.sh").write_text(
                "echo 'OSError: [Errno 28] No space left on device' >&2\nexit 1\n",
                encoding="utf-8",
            )
            (root / "recipe_noisy_pass.sh").write_text(
                "for i in $(seq 1 100); do echo \"ok line $i\"; done\n",
                encoding="utf-8",
            )
            (root / "recipe_late_fail.sh").write_text(
                "echo 'late-gate assertion failed' >&2\nexit 2\n",
                encoding="utf-8",
            )

            out = io.StringIO()
            env = {**os.environ, "PATH": f"{bin_dir}:{os.environ.get('PATH', '')}"}
            with patch.dict(os.environ, env, clear=True), redirect_stdout(out):
                rc = run_static_gates.main(
                    ["--cwd", str(root), "--jobs", "3", "early_fail", "noisy_pass", "late_fail"]
                )

            text = out.getvalue()
            self.assertEqual(rc, 1, text)
            pos_pass = text.index("=== ok: just noisy_pass")
            pos_early = text.index("=== FAILED: just early_fail (exit 1")
            pos_late = text.index("=== FAILED: just late_fail (exit 2")
            self.assertLess(pos_pass, pos_early)
            self.assertLess(pos_early, pos_late)
            self.assertIn("static-gates: 2/3 failed (early_fail, late_fail)", text)

    def test_classifier_preserves_early_disk_full_and_keeps_assertion_failure_as_fail(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bin_dir = root / "bin"
            bin_dir.mkdir()
            self._write_fake_just(bin_dir)

            (root / "recipe_tracing_audit.sh").write_text(
                "echo 'OSError: [Errno 28] No space left on device' >&2\nexit 1\n",
                encoding="utf-8",
            )
            (root / "recipe_noisy_pass.sh").write_text(
                "for i in $(seq 1 100); do echo \"ok line $i\"; done\n",
                encoding="utf-8",
            )
            (root / "recipe_assertion_fail.sh").write_text(
                "echo 'tracing-audit: 1 violation in crates/marmot-app/src/lib.rs' >&2\nexit 1\n",
                encoding="utf-8",
            )

            env = {**os.environ, "PATH": f"{bin_dir}:{os.environ.get('PATH', '')}"}
            out_infra = io.StringIO()
            with patch.dict(os.environ, env, clear=True), redirect_stdout(out_infra):
                rc_infra = run_static_gates.main(
                    ["--cwd", str(root), "--jobs", "2", "tracing_audit", "noisy_pass"]
                )
            self.assertEqual(rc_infra, 1)
            self.assertEqual(
                evaluate_command_result(rc_infra, out_infra.getvalue(), ("just", "fast-ci"))[0],
                RunVerdict.INCONCLUSIVE,
            )

            out_ctrl = io.StringIO()
            with patch.dict(os.environ, env, clear=True), redirect_stdout(out_ctrl):
                rc_ctrl = run_static_gates.main(
                    ["--cwd", str(root), "--jobs", "2", "assertion_fail", "noisy_pass"]
                )
            self.assertEqual(rc_ctrl, 1)
            self.assertEqual(
                evaluate_command_result(rc_ctrl, out_ctrl.getvalue(), ("just", "fast-ci"))[0],
                RunVerdict.FAIL,
            )

    def test_returns_zero_when_all_recipes_pass(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bin_dir = root / "bin"
            bin_dir.mkdir()
            self._write_fake_just(bin_dir)
            (root / "recipe_one.sh").write_text("echo one-ok\n", encoding="utf-8")
            (root / "recipe_two.sh").write_text("echo two-ok\n", encoding="utf-8")

            out = io.StringIO()
            env = {**os.environ, "PATH": f"{bin_dir}:{os.environ.get('PATH', '')}"}
            with patch.dict(os.environ, env, clear=True), redirect_stdout(out):
                rc = run_static_gates.main(["--cwd", str(root), "--jobs", "2", "one", "two"])

            text = out.getvalue()
            self.assertEqual(rc, 0, text)
            self.assertIn("one-ok", text)
            self.assertIn("two-ok", text)
            self.assertLess(text.index("=== ok: just one"), text.index("=== ok: just two"))


if __name__ == "__main__":
    unittest.main()
