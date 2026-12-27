#!/usr/bin/env python3
"""Unit tests for scripts/run_static_gates.py."""

from __future__ import annotations

import io
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

import run_static_gates


class RunStaticGatesTests(unittest.TestCase):
    def test_runs_recipes_in_parallel_and_reports_failures_without_short_circuiting(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "Justfile").write_text(
                "alpha:\n"
                "    @echo alpha-ok\n"
                "beta:\n"
                "    @echo beta-boom >&2; exit 3\n"
                "gamma:\n"
                "    @echo gamma-ok\n",
                encoding="utf-8",
            )
            out, err = io.StringIO(), io.StringIO()
            with redirect_stdout(out), redirect_stderr(err):
                rc = run_static_gates.main(["--cwd", str(root), "--jobs", "3", "alpha", "beta", "gamma"])
            self.assertEqual(rc, 1)
            self.assertIn("ok: just alpha", out.getvalue())
            self.assertIn("ok: just gamma", out.getvalue())
            self.assertIn("FAILED: just beta (exit 3", err.getvalue())
            self.assertIn("beta-boom", err.getvalue())
            self.assertIn("1/3 failed (beta)", err.getvalue())

    def test_returns_zero_when_all_recipes_pass(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "Justfile").write_text(
                "one:\n"
                "    @echo one\n"
                "two:\n"
                "    @echo two\n",
                encoding="utf-8",
            )
            out, err = io.StringIO(), io.StringIO()
            with redirect_stdout(out), redirect_stderr(err):
                rc = run_static_gates.main(["--cwd", str(root), "--jobs", "2", "one", "two"])
            self.assertEqual(rc, 0, err.getvalue())
            self.assertEqual(err.getvalue(), "")
            self.assertIn("ok: just one", out.getvalue())
            self.assertIn("ok: just two", out.getvalue())


if __name__ == "__main__":
    unittest.main()
