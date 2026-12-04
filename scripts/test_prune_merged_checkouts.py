#!/usr/bin/env python3
"""Unit tests for `scripts/prune_merged_checkouts.py`: which checkouts may be removed, and how."""

from __future__ import annotations

import contextlib
from dataclasses import replace
import io
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))

import prune_merged_checkouts as prune  # noqa: E402

CLEAN = prune.State(branch="fix", head="aaaa", held="", stashed=False, unpublished="")


def git(repo: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false", *args],
        cwd=repo, check=True, capture_output=True, text=True, env=prune.GIT_ENV,
    ).stdout.strip()


class VerdictTests(unittest.TestCase):
    def test_a_clean_checkout_at_its_merged_head_is_removed(self):
        self.assertIsNone(prune.verdict(CLEAN, {"aaaa"}))

    def test_anything_left_in_it_keeps_it(self):
        cases = {
            "detached HEAD": replace(CLEAN, branch=None),
            "files only this checkout holds (notes.md, ...)": replace(CLEAN, held="notes.md"),
            "stashed changes": replace(CLEAN, stashed=True),
            "local commits outside the merged head": replace(CLEAN, unpublished="bbbb\n"),
            "no merged PR at this head": replace(CLEAN, head="cccc"),
        }
        for reason, state in cases.items():
            with self.subTest(reason=reason):
                self.assertEqual(prune.verdict(state, {"aaaa"}), reason)

    def test_a_failed_query_keeps_it(self):
        for field in ("head", "held", "stashed", "unpublished"):
            with self.subTest(field=field):
                failed = replace(CLEAN, **{field: None})
                self.assertEqual(prune.verdict(failed, {"aaaa"}), "git could not report its state")
        self.assertEqual(prune.verdict(CLEAN, None), "cannot query GitHub")


class InspectTests(unittest.TestCase):
    def setUp(self):
        self.repo = Path(tempfile.mkdtemp())
        self.source = Path(tempfile.mkdtemp())
        for path in (self.repo, self.source):
            self.addCleanup(subprocess.run, ["rm", "-rf", str(path)])
        git(self.repo, "init", "-q", "-b", "fix")
        (self.repo / ".gitignore").write_text("target/\n.env\n__pycache__/\n")
        (self.repo / "a").write_text("1")
        git(self.repo, "add", "a", ".gitignore")
        git(self.repo, "commit", "-q", "-m", "a")

    def verdict(self, merged: set[str] | None = None) -> str | None:
        state = prune.inspect(self.repo, self.source)
        return prune.verdict(state, {state.head} if merged is None else merged)

    def test_a_merged_branch_with_nothing_else_is_clean(self):
        self.assertIsNone(self.verdict())

    def test_build_output_and_python_caches_do_not_count(self):
        (self.repo / "target" / "debug").mkdir(parents=True)
        (self.repo / "target" / "debug" / "x").write_text("x")
        (self.repo / "__pycache__").mkdir()
        (self.repo / "__pycache__" / "m.pyc").write_text("x")
        self.assertIsNone(self.verdict())

    def test_an_ignored_file_the_source_folder_lacks_keeps_it(self):
        (self.repo / ".env").write_text("SECRET=1")
        self.assertEqual(self.verdict(), "files only this checkout holds (.env, ...)")

    def test_an_ignored_file_inherited_from_the_source_folder_does_not_count(self):
        (self.repo / ".env").write_text("SECRET=1")
        (self.source / ".env").write_text("SECRET=1")
        stamp = (self.source / ".env").stat()
        os.utime(self.repo / ".env", ns=(stamp.st_atime_ns, stamp.st_mtime_ns))
        self.assertIsNone(self.verdict())
        # Same length and timestamps, different bytes: only the contents decide.
        (self.repo / ".env").write_text("SECRET=2")
        os.utime(self.repo / ".env", ns=(stamp.st_atime_ns, stamp.st_mtime_ns))
        self.assertEqual(self.verdict(), "files only this checkout holds (.env, ...)")

    def test_untracked_files_count_even_when_git_is_told_to_hide_them(self):
        git(self.repo, "config", "status.showUntrackedFiles", "no")
        (self.repo / "notes").mkdir()
        (self.repo / "notes" / "evidence.md").write_text("x")
        self.assertEqual(self.verdict(), "files only this checkout holds (notes/evidence.md, ...)")

    def test_a_stash_is_seen(self):
        (self.repo / "a").write_text("2")
        git(self.repo, "stash", "-q")
        self.assertEqual(self.verdict(), "stashed changes")

    def test_commits_on_another_local_branch_are_seen(self):
        head = git(self.repo, "rev-parse", "HEAD")
        git(self.repo, "checkout", "-q", "-b", "other")
        git(self.repo, "commit", "-q", "--allow-empty", "-m", "unpublished")
        git(self.repo, "checkout", "-q", "fix")
        self.assertEqual(self.verdict({head}), "local commits outside the merged head")

    def test_a_dir_git_cannot_read_is_kept(self):
        with tempfile.TemporaryDirectory() as plain:
            state = prune.inspect(Path(plain), self.source)
        self.assertIsNotNone(prune.verdict(state, set()))


class WorktreeTests(unittest.TestCase):
    """Linked git worktrees, as `git worktree add` or worktrunk's `wt switch --create` make them."""

    def setUp(self):
        self.root = Path(tempfile.mkdtemp()).resolve()
        self.addCleanup(subprocess.run, ["rm", "-rf", str(self.root)])
        self.main = self.root / "main"
        self.main.mkdir()
        git(self.main, "init", "-q", "-b", "master")
        (self.main / ".gitignore").write_text("target/\n")
        (self.main / "a").write_text("1")
        git(self.main, "add", "a", ".gitignore")
        git(self.main, "commit", "-q", "-m", "a")
        self.tree = self.root / "fix"
        git(self.main, "worktree", "add", "-q", "-b", "fix", str(self.tree))
        git(self.tree, "commit", "-q", "--allow-empty", "-m", "fix")
        self.head = git(self.tree, "rev-parse", "HEAD")

    @staticmethod
    def build(tree: Path) -> Path:
        """Give `tree` a target/ as cargo leaves it."""
        target = tree / "target"
        (target / "debug").mkdir(parents=True)
        (target / ".rustc_info.json").write_text("{}")
        (target / "debug" / "x").write_text("x")
        return target

    def verdict(self) -> str | None:
        return prune.verdict(prune.inspect(self.tree, self.main, worktree=True), {self.head})

    def prune(self, cwd: Path | None = None) -> str:
        old = os.getcwd()
        os.chdir(cwd or self.main)
        self.addCleanup(os.chdir, old)
        no_wt = lambda tool: None if tool in ("wt", "ovnfs") else f"/bin/{tool}"  # noqa: E731
        out = io.StringIO()
        with mock.patch.object(prune.shutil, "which", no_wt), \
                mock.patch.object(prune, "merged_heads", return_value={self.head}), \
                contextlib.redirect_stdout(out):
            prune.main([])
        return out.getvalue()

    def test_the_main_worktree_is_found_from_a_linked_one_and_a_lock_is_seen(self):
        git(self.main, "worktree", "lock", str(self.tree))
        self.assertEqual(
            prune.worktrees(self.tree),
            (self.main, [prune.Checkout(str(self.tree), self.tree, self.main, locked=True)]),
        )

    def test_run_from_another_worktree_it_clears_the_merged_one_and_keeps_its_own(self):
        other = self.root / "other"
        git(self.main, "worktree", "add", "-q", "-b", "other", str(other))
        git(other, "commit", "-q", "--allow-empty", "-m", "other")
        fix_target, other_target = self.build(self.tree), self.build(other)
        self.prune(cwd=other)
        self.assertFalse(fix_target.exists())
        self.assertTrue(other_target.is_dir())

    def test_the_source_folders_branches_and_stashes_do_not_keep_it(self):
        git(self.main, "commit", "-q", "--allow-empty", "-m", "unpublished on master")
        (self.main / "a").write_text("2")
        git(self.main, "stash", "-q")
        self.assertIsNone(self.verdict())

    def test_a_stash_made_on_its_branch_keeps_it(self):
        (self.tree / "a").write_text("2")
        git(self.tree, "stash", "-q")
        self.assertEqual(self.verdict(), "stashed changes")

    def test_a_merged_worktree_loses_only_its_target_and_gets_a_removal_command(self):
        target = self.build(self.tree)
        out = self.prune()
        self.assertFalse(target.exists())
        self.assertEqual((self.tree / "a").read_text(), "1")
        self.assertEqual(git(self.main, "rev-parse", "fix"), self.head)
        self.assertIn(f"git worktree remove {self.tree} && git branch -D fix", out)


class RemovalTests(unittest.TestCase):
    def removals(self, merged: set[str] | None, after_query: prune.State = CLEAN) -> list[tuple[str, ...]]:
        """The `ovnfs rm` calls `main` makes for one clean checkout, given GitHub's merged heads and its state after."""
        listed = prune.Checkout("fix", Path("/co/fix"), Path("/src"), "ID1", "2026-01-01T00:00:00Z")
        calls = []

        def fake_run(*args, cwd=None):
            calls.append(args)
            out = "/src\n" if args[:2] == ("git", "rev-parse") else ""
            return subprocess.CompletedProcess(args, 0, out, "")

        with mock.patch.object(prune, "run", fake_run), \
                mock.patch.object(prune.shutil, "which", return_value="/bin/ovnfs"), \
                mock.patch.object(prune, "checkouts", return_value=[listed]), \
                mock.patch.object(prune, "inspect", side_effect=[CLEAN, after_query]), \
                mock.patch.object(prune, "merged_heads", return_value=merged), \
                mock.patch.object(Path, "is_dir", return_value=True), \
                contextlib.redirect_stdout(io.StringIO()):
            prune.main([])
        return [c for c in calls if c[:2] == ("ovnfs", "rm")]

    def test_removal_is_pinned_to_the_listed_instance_and_its_touched_time(self):
        self.assertEqual(
            self.removals({"aaaa"}),
            [("ovnfs", "rm", "fix", "--force", "--if-id=ID1", "--if-touched=2026-01-01T00:00:00Z")],
        )

    def test_a_clean_checkout_stays_unless_github_reports_its_head_merged(self):
        for merged in (None, set(), {"bbbb"}):
            with self.subTest(merged=merged):
                self.assertEqual(self.removals(merged), [])

    def test_a_change_during_the_github_query_keeps_it(self):
        self.assertEqual(self.removals({"aaaa"}, after_query=replace(CLEAN, held=".env")), [])


if __name__ == "__main__":
    unittest.main()
