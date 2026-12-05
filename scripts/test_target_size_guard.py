#!/usr/bin/env python3
"""Unit tests for `scripts/target_size_guard.py`, the dev shell's target/ size limit."""

from __future__ import annotations

import contextlib
import fcntl
import io
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))

import target_size_guard  # noqa: E402


def cargo_target(path: Path) -> Path:
    """A dir shaped like one cargo built: its marker, a profile lock and 1 MiB of output."""
    (path / "debug").mkdir(parents=True)
    (path / ".rustc_info.json").write_text("{}")
    (path / "debug" / ".cargo-lock").touch()
    (path / "debug" / "artifact").write_bytes(b"x" * (1 << 20))
    return path


class TargetSizeGuardTests(unittest.TestCase):
    def setUp(self):
        self.repo = Path(tempfile.mkdtemp()).resolve()
        self.addCleanup(subprocess.run, ["rm", "-rf", str(self.repo)])
        subprocess.run(["git", "init", "-q", str(self.repo)], check=True)
        (self.repo / "Cargo.toml").write_text("[workspace]\n")
        self.target = cargo_target(self.repo / "target")
        self.cwd(self.repo)

    def cwd(self, path: Path) -> None:
        previous = os.getcwd()
        os.chdir(path)
        self.addCleanup(os.chdir, previous)

    def guard(self, *args: str, env: dict[str, str] | None = None) -> str:
        err = io.StringIO()
        environ = {k: v for k, v in os.environ.items() if k != "CARGO_TARGET_DIR"} | (env or {})
        with mock.patch.dict(os.environ, environ, clear=True), contextlib.redirect_stderr(err):
            self.assertEqual(target_size_guard.main(list(args)), 0)
        return err.getvalue()

    def test_a_target_under_the_limit_is_kept(self):
        self.guard("--limit-gb", "1")
        self.assertTrue(self.target.is_dir())

    def test_a_target_over_the_limit_is_removed(self):
        self.assertIn("removing", self.guard("--limit-gb", "0"))
        self.assertFalse(self.target.exists())

    def test_dry_run_keeps_it(self):
        self.assertIn("would remove", self.guard("--limit-gb", "0", "--dry-run"))
        self.assertTrue(self.target.is_dir())

    def test_the_shell_throttle_skips_a_recent_check_but_not_a_manual_run(self):
        self.guard("--limit-gb", "1")
        self.guard("--limit-gb", "0", "--throttle")
        self.assertTrue(self.target.is_dir())
        self.guard("--limit-gb", "0")
        self.assertFalse(self.target.exists())

    def test_a_running_build_keeps_it(self):
        with open(self.target / "debug" / ".cargo-lock", "rb") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            self.assertIn("cargo build holds it", self.guard("--limit-gb", "0"))
        self.assertTrue(self.target.is_dir())

    def test_without_proc_ps_decides_whether_a_binary_in_it_runs(self):
        binary = self.target / "debug" / "deps" / "suite-abc"
        for ps, kept in {
            ("echo", str(binary)): "a process runs from it",
            ("false",): "cannot tell whether a process runs from it",
            ("mdk-no-such-ps",): "cannot tell whether a process runs from it",
            ("echo", "/bin/zsh"): None,
        }.items():
            with self.subTest(ps=ps), \
                    mock.patch.object(target_size_guard, "PROC", str(self.repo / "no-proc")), \
                    mock.patch.object(target_size_guard, "PS", ps):
                out = self.guard("--limit-gb", "0", "--dry-run")
                if kept:
                    self.assertIn(f"{kept}, leaving it for now", out)
                else:
                    self.assertIn("would remove", out)

    def test_from_a_crate_dir_the_workspace_target_is_measured(self):
        crate = self.repo / "crates" / "x"
        crate.mkdir(parents=True)
        self.cwd(crate)
        self.guard("--limit-gb", "0")
        self.assertFalse(self.target.exists())

    def test_a_relative_cargo_target_dir_is_relative_to_the_working_dir(self):
        crate = self.repo / "crates" / "x"
        other = cargo_target(crate / "target")
        self.cwd(crate)
        self.guard("--limit-gb", "0", env={"CARGO_TARGET_DIR": "target"})
        self.assertFalse(other.exists())
        self.assertTrue(self.target.is_dir())

    def test_the_repository_itself_is_never_removed(self):
        (self.repo / ".rustc_info.json").write_text("{}")
        for configured in (".", ".."):
            with self.subTest(configured=configured):
                self.guard("--limit-gb", "0", env={"CARGO_TARGET_DIR": configured})
                self.assertTrue((self.repo / "Cargo.toml").is_file())

    def test_from_a_crate_dir_its_sources_are_never_removed(self):
        crates = self.repo / "crates"
        for name in ("x", "y"):
            (crates / name / "src").mkdir(parents=True)
            (crates / name / "src" / "lib.rs").write_text("")
            (crates / name / ".rustc_info.json").write_text("{}")
        (crates / ".rustc_info.json").write_text("{}")
        subprocess.run(["git", "add", "crates"], cwd=self.repo, check=True)
        self.cwd(crates / "x")
        # The crate itself, its parent, and a sibling crate that only holds tracked sources.
        for configured in (".", "..", "../y"):
            with self.subTest(configured=configured):
                self.guard("--limit-gb", "0", env={"CARGO_TARGET_DIR": configured})
                for name in ("x", "y"):
                    self.assertTrue((crates / name / "src" / "lib.rs").is_file())

    def test_a_dir_cargo_did_not_mark_is_kept(self):
        (self.target / ".rustc_info.json").unlink()
        self.guard("--limit-gb", "0")
        self.assertTrue(self.target.is_dir())

    def test_a_bad_limit_is_refused_and_keeps_it(self):
        for value in ("nan", "inf", "-1", "fifty"):
            with self.subTest(value=value), \
                    mock.patch.dict(os.environ, {"MDK_TARGET_LIMIT_GB": value}), \
                    contextlib.redirect_stderr(io.StringIO()), \
                    self.assertRaises(SystemExit):
                target_size_guard.main([])
            self.assertTrue(self.target.is_dir())
        # Empty means unset: the 50 GB default keeps this small target.
        self.guard(env={"MDK_TARGET_LIMIT_GB": ""})
        self.assertTrue(self.target.is_dir())

    def test_an_external_target_dir_is_removed_only_when_it_holds_no_tracked_file(self):
        other = Path(tempfile.mkdtemp()).resolve()
        self.addCleanup(subprocess.run, ["rm", "-rf", str(other)])
        subprocess.run(["git", "init", "-q", str(other)], check=True)
        (other / "src.rs").write_text("")
        (other / "sub").mkdir()
        (other / "sub" / "lib.rs").write_text("")
        subprocess.run(["git", "add", "src.rs", "sub"], cwd=other, check=True)
        (other / ".rustc_info.json").write_text("{}")
        (other / "sub" / ".rustc_info.json").write_text("{}")
        # Another checkout's root, and a dir in it with tracked sources.
        for kept in (other, other / "sub"):
            with self.subTest(kept=kept):
                self.guard("--limit-gb", "0", env={"CARGO_TARGET_DIR": str(kept)})
                self.assertTrue((other / "sub" / "lib.rs").is_file())
        # A dedicated Cargo cache outside any repository still goes.
        cache = cargo_target(Path(tempfile.mkdtemp()).resolve() / "cache")
        self.addCleanup(subprocess.run, ["rm", "-rf", str(cache.parent)])
        self.guard("--limit-gb", "0", env={"CARGO_TARGET_DIR": str(cache)})
        self.assertFalse(cache.exists())

    def test_tracked_files_stay_when_repository_discovery_fails(self):
        crate = self.repo / "crates" / "x"
        (crate / "src").mkdir(parents=True)
        (crate / "src" / "lib.rs").write_text("")
        (crate / ".rustc_info.json").write_text("{}")
        subprocess.run(["git", "add", "crates"], cwd=self.repo, check=True)
        ceiling = {"GIT_CEILING_DIRECTORIES": str(self.repo)}
        # Discovery from inside the repository stops at its root, as an inherited ceiling would make it.
        with mock.patch.dict(target_size_guard.GIT_ENV, ceiling), \
                mock.patch.dict(target_size_guard.DISCOVERY_ENV, ceiling):
            self.guard("--limit-gb", "0", env={"CARGO_TARGET_DIR": "crates/x"})
        self.assertTrue((crate / "src" / "lib.rs").is_file())
        # Outside it, a repository git cannot read is not proof that there is none.
        broken = Path(tempfile.mkdtemp()).resolve()
        self.addCleanup(subprocess.run, ["rm", "-rf", str(broken)])
        (broken / ".git").write_text("not a gitfile")
        sub = cargo_target(broken / "sub")
        self.guard("--limit-gb", "0", env={"CARGO_TARGET_DIR": str(sub)})
        self.assertTrue(sub.is_dir())


if __name__ == "__main__":
    unittest.main()
