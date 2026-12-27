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
            # Deterministic argument order regardless of completion order.
            pos_alpha = text.index("=== ok: just alpha")
            pos_beta = text.index("=== FAILED: just beta (exit 3")
            pos_gamma = text.index("=== ok: just gamma")
            self.assertLess(pos_alpha, pos_beta)
            self.assertLess(pos_beta, pos_gamma)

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
