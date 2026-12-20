#!/usr/bin/env python3
"""Unit tests for scripts/check_pr_trailers.py."""

from __future__ import annotations

import io
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import check_pr_trailers as trailers  # noqa: E402


def git(repo: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(repo), *args],
        check=True,
        capture_output=True,
        text=True,
        encoding="utf-8",
    ).stdout.strip()


class PrTrailerTests(unittest.TestCase):
    def make_repo(self) -> tuple[tempfile.TemporaryDirectory[str], Path, str]:
        tmp = tempfile.TemporaryDirectory()
        repo = Path(tmp.name)
        git(repo, "init", "-b", "master")
        git(repo, "config", "user.name", "Test Author")
        git(repo, "config", "user.email", "test@example.com")
        git(repo, "config", "commit.gpgsign", "false")
        (repo / "CHANGELOG.md").write_text("# Changelog\n", encoding="utf-8")
        git(repo, "add", "CHANGELOG.md")
        git(repo, "commit", "-m", "Initial commit")
        base = git(repo, "rev-parse", "HEAD")
        return tmp, repo, base

    def commit_file(self, repo: Path, rel_path: str, content: str, message: str) -> str:
        path = repo / rel_path
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        git(repo, "add", rel_path)
        git(repo, "commit", "-m", message)
        return git(repo, "rev-parse", "HEAD")

    def test_master_update_cannot_borrow_evidence_from_base(self) -> None:
        tmp, repo, _ = self.make_repo()
        self.addCleanup(tmp.cleanup)
        first = self.commit_file(repo, "file", "base", "Base\n\nRelease-Impact: minor")
        self.commit_file(repo, "file", "newer", "Advance master")
        git(repo, "switch", "-c", "topic", first)
        git(repo, "merge", "--no-ff", "master", "-m", "Merge branch 'master' into topic")
        impact, errors = trailers.validate_range(repo, "master", "HEAD")
        self.assertIsNone(impact)
        self.assertTrue(any("missing required trailer 'Release-Impact:'" in e for e in errors))

    def test_master_update_requires_clean_merge_and_pr_side_trailers(self) -> None:
        subject = "Merge branch 'master' into topic"
        evidence = "\n\nLocal-Checks: cargo test\nLocal-Review: human\nRelease-Impact: patch"
        for case in ("unrelated", "conflict", "missing", "duplicate", "ordinary"):
            with self.subTest(case=case):
                tmp, repo, base = self.make_repo()
                self.addCleanup(tmp.cleanup)
                git(repo, "switch", "-c", "topic")
                message = "Change" + ("" if case == "missing" else evidence)
                if case == "duplicate":
                    message += "\nRelease-Impact: none"
                self.commit_file(repo, "work", "topic", message)
                git(repo, "switch", "master")
                path = "work" if case == "conflict" else "other"
                upstream = self.commit_file(repo, path, "upstream", "Base" + evidence)
                git(repo, "switch", "topic")
                if case == "ordinary":
                    git(repo, "commit", "--allow-empty", "-m", subject)
                elif case == "conflict":
                    with self.assertRaises(subprocess.CalledProcessError):
                        git(repo, "merge", "master", "-m", subject)
                    self.commit_file(repo, "work", "resolution", subject)
                else:
                    git(repo, "merge", "master", "-m", subject)
                _, errors = trailers.validate_range(repo, base if case == "unrelated" else upstream, "HEAD")
                if case == "duplicate":
                    self.assertIn("duplicate trailer 'Release-Impact'", errors)
                else:
                    self.assertIn("missing required trailer 'Local-Checks:' on PR commit", errors)

    def test_clean_master_merge_uses_pr_parent_evidence(self) -> None:
        tmp, repo, _ = self.make_repo()
        self.addCleanup(tmp.cleanup)
        self.commit_file(repo, "Cargo.toml", '[workspace]\nmembers = ["crates/app"]\n', "Workspace")
        git(repo, "switch", "-c", "topic")
        evidence = "Local-Checks: just dependents-nextest\nLocal-Review: human\nRelease-Impact: patch"
        self.commit_file(repo, "crates/app/src/lib.rs", "pub fn f() {}", "Change\n\n" + evidence)
        git(repo, "switch", "master")
        self.commit_file(repo, "other", "upstream", "Base\n\nRelease-Impact: minor")
        git(repo, "switch", "topic")
        subject = "Merge branch 'master' into topic"
        git(repo, "merge", "master", "-m", subject)
        self.assertEqual(trailers.validate_range(repo, "master", "HEAD"), ("patch", []))
        self.assertEqual(trailers.validate_dependents_tests(repo, "master", "HEAD"), [])

        git(repo, "switch", "master")
        self.commit_file(repo, "other", "again", "Advance master")
        git(repo, "switch", "topic")
        git(repo, "merge", "master", "-m", subject)
        self.assertEqual(trailers.validate_range(repo, "master", "HEAD"), ("patch", []))
        self.assertEqual(trailers.validate_dependents_tests(repo, "master", "HEAD"), [])

        git(repo, "commit", "--amend", "-m", subject + "\n\nRelease-Impact: minor")
        impact, errors = trailers.validate_range(repo, "master", "HEAD")
        self.assertEqual(impact, "minor")
        self.assertIn("missing required trailer 'Local-Checks:' on PR commit", errors)
        self.assertIn("just dependents-nextest", trailers.validate_dependents_tests(repo, "master", "HEAD")[0])

        (repo / "other").write_text("unreviewed", encoding="utf-8")
        git(repo, "commit", "-a", "--amend", "-m", subject)
        self.assertIn("missing required trailer 'Local-Review:' on PR commit",
                      trailers.validate_range(repo, "master", "HEAD")[1])

    def test_landed_squash_with_master_update_keeps_release_impact(self) -> None:
        message = ("Feature (#1)\n\n* Change\n\nLocal-Checks: cargo test\nLocal-Review: human\n"
                   "Release-Impact: patch\n\n* Merge branch 'master' into topic\n\n"
                   "---------\n\nCo-authored-by: Author <a@example.org>\n")
        self.assertEqual(trailers.extract_landed_trailers(message)[0].get("release-impact"), "patch")
        without_footer = message.split("---------")[0]
        repeated = without_footer + "* Merge branch 'master' into topic"
        self.assertEqual(trailers.extract_landed_trailers(repeated)[0].get("release-impact"), "patch")

    def test_valid_cross_model_human_exempt_folded_and_coauthored_trailers(self) -> None:
        cases = [
            (
                "Add feature\n\n"
                "Local-Checks: cargo fmt, clippy -p marmot-app, nextest\n"
                "Local-Review: claude + codex merge @ 37a9067\n"
                "Release-Impact: patch\n",
                "patch",
            ),
            (
                "Doc tweak\n\n"
                "Local-Checks: docs-only\n"
                "Local-Review: human (@reviewer)\n"
                "Release-Impact: none\n",
                "none",
            ),
            (
                'Revert "bad commit"\n\n'
                "This reverts commit abcdef1.\n\n"
                "Local-Checks: bisect verified on mdk-ci-1\n"
                "Local-Review: exempt (revert)\n"
                "Release-Impact: patch\n",
                "patch",
            ),
            (
                "Folded trailer value, custom seat, and multiple Co-authored-by lines\n\n"
                "Local-Checks: cargo fmt --all --check,\n"
                "  cargo clippy -p marmot-app --all-targets,\n"
                "  cargo nextest run -p marmot-app\n"
                "Local-Review: gemini-pro + codex merge @ 0123456789abcdef\n"
                "Release-Impact: minor\n"
                "Co-authored-by: Alice <alice@example.com>\n"
                "Co-authored-by: Bob <bob@example.com>\n",
                "minor",
            ),
            (
                "Staff Arbiter single-seat override merge\n\n"
                "Local-Checks: just dependents-nextest\n"
                "Local-Review: claude + codex + arbiter(antigravity) override-merge @ 37a9067\n"
                "Release-Impact: patch\n",
                "patch",
            ),
            (
                "Staff Arbiter dual-seat override merge\n\n"
                "Local-Checks: just dependents-nextest\n"
                "Local-Review: claude + codex + arbiter(codex-max + gemini-carbon) override-merge @ 37a9067\n"
                "Release-Impact: none\n",
                "none",
            ),
            (
                "Markdown horizontal rule before valid trailer block\n\n"
                "Section 1\n\n"
                "---\n\n"
                "Section 2\n\n"
                "Local-Checks: cargo fmt\n"
                "Local-Review: human\n"
                "Release-Impact: none\n",
                "none",
            ),
        ]
        for message, expected_impact in cases:
            with self.subTest(first_line=message.splitlines()[0]):
                tmp, repo, base = self.make_repo()
                try:
                    head = self.commit_file(repo, "note.txt", expected_impact, message)
                    impact, errors = trailers.validate_range(repo, base, head)
                    self.assertEqual(errors, [])
                    self.assertEqual(impact, expected_impact)
                finally:
                    tmp.cleanup()

    def test_rejects_missing_placeholder_duplicate_and_same_seat_trailers(self) -> None:
        bad_messages = [
            ("No trailers at all", ["Local-Checks", "Local-Review", "Release-Impact"]),
            (
                "Placeholder values\n\n"
                "Local-Checks: todo\n"
                "Local-Review: tbd\n"
                "Release-Impact: major\n",
                ["invalid 'Local-Checks:'", "invalid 'Local-Review:'", "invalid 'Release-Impact:'"],
            ),
            (
                "Same seat twice\n\n"
                "Local-Checks: cargo fmt\n"
                "Local-Review: claude + claude merge @ 37a9067\n"
                "Release-Impact: none\n",
                ["two distinct seats"],
            ),
            (
                "Placeholder seat name\n\n"
                "Local-Checks: cargo fmt\n"
                "Local-Review: tbd + codex merge @ 37a9067\n"
                "Release-Impact: none\n",
                ["placeholder seat name"],
            ),
            (
                "Duplicate arbiter seat\n\n"
                "Local-Checks: cargo fmt\n"
                "Local-Review: claude + codex + arbiter(carbon + carbon) override-merge @ 37a9067\n"
                "Release-Impact: none\n",
                ["arbiter seats must differ"],
            ),
            (
                "Placeholder arbiter seat\n\n"
                "Local-Checks: cargo fmt\n"
                "Local-Review: claude + codex + arbiter(tbd) override-merge @ 37a9067\n"
                "Release-Impact: none\n",
                ["placeholder seat name"],
            ),
            (
                "Duplicate MDK trailer\n\n"
                "Local-Checks: cargo fmt\n"
                "Local-Review: human\n"
                "Release-Impact: patch\n"
                "Release-Impact: minor\n",
                ["duplicate trailer"],
            ),
            (
                "Trailer-shaped example before --- divider followed by trailing prose\n\n"
                "Local-Checks: cargo fmt\n"
                "Local-Review: human\n"
                "Release-Impact: none\n\n"
                "---\n\n"
                "Trailing prose after a Markdown rule.\n",
                ["Local-Checks", "Local-Review", "Release-Impact"],
            ),
        ]
        for message, expected_substrings in bad_messages:
            with self.subTest(first_line=message.splitlines()[0]):
                tmp, repo, base = self.make_repo()
                try:
                    head = self.commit_file(repo, "note.txt", "x", message)
                    _, errors = trailers.validate_range(repo, base, head)
                    joined = "\n".join(errors)
                    for sub in expected_substrings:
                        self.assertIn(sub, joined)
                finally:
                    tmp.cleanup()

    def test_changelog_fragment_cross_checks_and_advancing_base(self) -> None:
        # Breaking fragment with patch fails; breaking fragment with minor passes.
        tmp, repo, base = self.make_repo()
        try:
            head = self.commit_file(
                repo,
                "changelog.d/rename-api.md",
                "### Breaking changes\n\n- Renamed public API.\n",
                "Rename API\n\n"
                "Local-Checks: cargo fmt\n"
                "Local-Review: human\n"
                "Release-Impact: patch\n",
            )
            _, errors = trailers.validate_range(repo, base, head)
            self.assertTrue(any("Breaking changes" in e and "minor" in e for e in errors), errors)
        finally:
            tmp.cleanup()

        tmp, repo, base = self.make_repo()
        try:
            head = self.commit_file(
                repo,
                "changelog.d/rename-api.md",
                "### Breaking changes\n\n- Renamed public API.\n",
                "Rename API\n\n"
                "Local-Checks: cargo fmt\n"
                "Local-Review: human\n"
                "Release-Impact: minor\n",
            )
            impact, errors = trailers.validate_range(repo, base, head)
            self.assertEqual(errors, [])
            self.assertEqual(impact, "minor")
        finally:
            tmp.cleanup()

        # Non-breaking fragment forbids none and accepts patch.
        tmp, repo, base = self.make_repo()
        try:
            head = self.commit_file(
                repo,
                "changelog.d/fix-bug.md",
                "### Fixed\n\n- Fixed a crash.\n",
                "Fix crash\n\n"
                "Local-Checks: cargo fmt\n"
                "Local-Review: human\n"
                "Release-Impact: none\n",
            )
            _, errors = trailers.validate_range(repo, base, head)
            self.assertTrue(any("cannot be 'none'" in e for e in errors), errors)
        finally:
            tmp.cleanup()

        # Non-ASCII directory paths must not be Git-quoted and skipped.
        tmp, repo, base = self.make_repo()
        try:
            head = self.commit_file(
                repo,
                "crates/café/changelog.d/rename-api.md",
                "### Breaking changes\n\n- Renamed public API.\n",
                "Rename API\n\n"
                "Local-Checks: cargo fmt\n"
                "Local-Review: human\n"
                "Release-Impact: patch\n",
            )
            _, errors = trailers.validate_range(repo, base, head)
            self.assertTrue(any("Breaking changes" in e and "minor" in e for e in errors), errors)
        finally:
            tmp.cleanup()

        # Advancing master (e.g. a release PR folding and deleting a breaking fragment)
        # must not cause an open docs-only branch to inherit that fragment's impact.
        tmp, repo, _ = self.make_repo()
        try:
            self.commit_file(
                repo,
                "changelog.d/already-on-master.md",
                "### Breaking changes\n\n- Prior breaking change.\n",
                "Prior breaking PR on master",
            )
            git(repo, "checkout", "-b", "docs-pr")
            pr_head = self.commit_file(
                repo,
                "README.md",
                "# Updated docs\n",
                "Update README\n\n"
                "Local-Checks: docs-only\n"
                "Local-Review: human\n"
                "Release-Impact: none\n",
            )
            git(repo, "checkout", "master")
            git(repo, "rm", "changelog.d/already-on-master.md")
            git(repo, "commit", "-m", "Release 0.21.0 (fold changelog fragments)")
            advanced_master = git(repo, "rev-parse", "master")

            impact, errors = trailers.validate_range(repo, advanced_master, pr_head)
            self.assertEqual(errors, [])
            self.assertEqual(impact, "none")
        finally:
            tmp.cleanup()

    def test_extract_landed_trailers_handles_github_squash_formats(self) -> None:
        single_commit_squash = (
            "Enforce device roster key binding (#3767)\n\n"
            "Summary body.\n\n"
            "Local-Checks: cargo fmt, nextest\n"
            "Local-Review: claude + codex merge @ 37a9067\n"
            "Release-Impact: patch\n"
            "Co-authored-by: Claude Opus 5.5 <noreply@anthropic.com>\n"
        )
        parsed, errors = trailers.extract_landed_trailers(single_commit_squash)
        self.assertEqual(errors, [])
        self.assertEqual(parsed["release-impact"], "patch")
        self.assertEqual(parsed["local-review"], "claude + codex merge @ 37a9067")

        # Multi-commit COMMIT_MESSAGES squash with trailers only on tip, no footer.
        multi_no_footer = (
            "Add feature (#3800)\n\n"
            "* WIP commit\n\n"
            "Earlier body.\n\n"
            "* Final reviewed commit\n\n"
            "Local-Checks: cargo fmt,\n"
            "  cargo nextest run -p marmot-app\n"
            "Local-Review: claude + codex merge @ 1234567\n"
            "Release-Impact: minor\n"
        )
        parsed, errors = trailers.extract_landed_trailers(multi_no_footer)
        self.assertEqual(errors, [])
        self.assertEqual(parsed["release-impact"], "minor")
        self.assertEqual(parsed["local-checks"], "cargo fmt, cargo nextest run -p marmot-app")

        # Multi-commit COMMIT_MESSAGES squash with GitHub's hoisted `---------`
        # Co-authored-by footer (modeled on landed master commit bfa559b46).
        multi_with_footer = (
            "Answer an unreadable control request (#3668)\n\n"
            "* Earlier commit with old note\n\n"
            "Release-Impact: minor\n\n"
            "* Tip commit\n\n"
            "Final summary.\n\n"
            "Local-Checks: cargo test -p agent-control\n"
            "Local-Review: claude + codex merge @ abcdef1\n"
            "Release-Impact: patch\n\n"
            "---------\n\n"
            "Co-authored-by: Claude Opus 5.5 <noreply@anthropic.com>\n"
            "Co-authored-by: Second Author <second@example.com>\n"
        )
        parsed, errors = trailers.extract_landed_trailers(multi_with_footer)
        self.assertEqual(errors, [])
        self.assertEqual(parsed["release-impact"], "patch")
        self.assertEqual(parsed["local-checks"], "cargo test -p agent-control")
        self.assertEqual(parsed["local-review"], "claude + codex merge @ abcdef1")

        # Multi-commit squash where trailers were only on an earlier commit
        # (modeled on landed master commit 19d0a3092) does not fabricate a tip attestation.
        earlier_only = (
            "Stop automatic packaging (#3768)\n\n"
            "* First commit\n\n"
            "Release-Impact: none\n\n"
            "* Second commit without trailers\n"
        )
        parsed, errors = trailers.extract_landed_trailers(earlier_only)
        self.assertEqual(errors, [])
        self.assertNotIn("release-impact", parsed)

        # A `---------` divider followed by non-footer prose (even alongside a
        # Signed-off-by line) is never stripped as a GitHub squash footer.
        for suffix in (
            "This is prose after a horizontal rule, not a trailer footer.\n",
            "Example: cargo fmt\n",
            "This is an example: cargo fmt\nSigned-off-by: Alice <alice@example.com>\n",
        ):
            with self.subTest(suffix=suffix.splitlines()[0]):
                prose_after_divider = (
                    "Explain layout (#3801)\n\n"
                    "Local-Checks: cargo fmt\n"
                    "Local-Review: human\n"
                    "Release-Impact: minor\n\n"
                    "---------\n\n"
                    + suffix
                )
                parsed, errors = trailers.extract_landed_trailers(prose_after_divider)
                self.assertEqual(errors, [])
                self.assertNotIn("release-impact", parsed)

    def test_cli_enforces_required_trailers_and_fails_closed(self) -> None:
        tmp, repo, base = self.make_repo()
        try:
            head = self.commit_file(repo, "a.txt", "1", "Missing trailers")
            for in_gha in (True, False):
                env = {k: v for k, v in os.environ.items() if k != "GITHUB_ACTIONS"}
                if in_gha:
                    env["GITHUB_ACTIONS"] = "true"
                with mock.patch.dict(os.environ, env, clear=True):
                    for extra in ([], ["--advisory-dependents"]):
                        with self.subTest(case="missing-trailers", in_gha=in_gha, extra=extra):
                            stdout, stderr = io.StringIO(), io.StringIO()
                            with redirect_stdout(stdout), redirect_stderr(stderr):
                                code = trailers.main(["--root", str(repo), "--base", base, "--head", head, *extra])
                            self.assertEqual(code, 1)
                            if in_gha:
                                self.assertIn("::error title=PR trailers::", stdout.getvalue())
                            else:
                                self.assertEqual(stdout.getvalue(), "")
                            self.assertIn("missing required trailer", stderr.getvalue())

                        with self.subTest(case="invalid-range", in_gha=in_gha, extra=extra):
                            stdout, stderr = io.StringIO(), io.StringIO()
                            with redirect_stdout(stdout), redirect_stderr(stderr):
                                code = trailers.main(
                                    ["--root", str(repo), "--base", base, "--head", "refs/heads/does-not-exist", *extra]
                                )
                            self.assertEqual(code, 1)
                            if in_gha:
                                self.assertIn("::error title=PR trailers::", stdout.getvalue())
                            else:
                                self.assertEqual(stdout.getvalue(), "")
                            self.assertIn("failed to inspect", stderr.getvalue())
        finally:
            tmp.cleanup()

    def test_bisect_revert_keeps_release_impact_none_across_changelog_fragments(self) -> None:
        tmp, repo, base = self.make_repo()
        try:
            for slug, body in (
                ("fix-bug.md", "### Fixed\n\n- Fixed a crash.\n"),
                ("rename-api.md", "### Breaking changes\n\n- Renamed public API.\n"),
            ):
                with self.subTest(slug=slug, kind="bisect-revert"):
                    git(repo, "checkout", "-q", "-B", f"bisect-{slug}", base)
                    head = self.commit_file(
                        repo,
                        f"changelog.d/{slug}",
                        body,
                        'Revert "Add change"\n\n'
                        "This reverts commit 0123456789abcdef.\n\n"
                        "Local-Checks: just fast-ci\n"
                        "Local-Review: exempt (automated bisect revert of 0123456789ab)\n"
                        "Release-Impact: none\n",
                    )
                    impact, errors = trailers.validate_range(repo, base, head)
                    self.assertEqual(errors, [])
                    self.assertEqual(impact, "none")
                    for extra in ([], ["--advisory-dependents"]):
                        out, err = io.StringIO(), io.StringIO()
                        with redirect_stdout(out), redirect_stderr(err):
                            code = trailers.main(["--root", str(repo), "--base", base, "--head", head, *extra])
                        self.assertEqual(code, 0, err.getvalue())
                        self.assertIn("pr-trailers: OK (Release-Impact: none)", out.getvalue())

            # Malformed fragments must still fail even on automated bisect reverts.
            git(repo, "checkout", "-q", "-B", "bisect-bad-frag", base)
            bad_frag = self.commit_file(
                repo,
                "changelog.d/bad.md",
                "### NotASection\n\n- Bad.\n",
                'Revert "Bad fragment"\n\n'
                "Local-Checks: just fast-ci\n"
                "Local-Review: exempt (automated bisect revert of 0123456789ab)\n"
                "Release-Impact: none\n",
            )
            _, errors = trailers.validate_range(repo, base, bad_frag)
            self.assertTrue(any("invalid changelog fragment" in e for e in errors), errors)

            # Manual reverts or human reviews still cannot label user-facing fragments as none.
            for review in ("exempt (revert)", "human"):
                with self.subTest(review=review):
                    git(repo, "checkout", "-q", "-B", "manual-revert", base)
                    manual = self.commit_file(
                        repo,
                        "changelog.d/manual.md",
                        "### Fixed\n\n- Fixed a crash.\n",
                        'Revert "Add fix"\n\n'
                        "Local-Checks: just fast-ci\n"
                        f"Local-Review: {review}\n"
                        "Release-Impact: none\n",
                    )
                    _, errors = trailers.validate_range(repo, base, manual)
                    self.assertTrue(any("cannot be 'none'" in e for e in errors), errors)
        finally:
            tmp.cleanup()

    def test_crate_changes_must_record_dependents_nextest(self) -> None:
        # #3819 changed `marmot-app` with targeted tests only and broke `wn-cli`'s CLI suite
        # on `master`; land-change requires `just dependents-nextest` for any crate change.
        tmp, repo, base = self.make_repo()
        try:
            self.commit_file(repo, "Cargo.toml", '[workspace]\nmembers = ["crates/app"]\n', "Add workspace")
            base = self.commit_file(repo, "crates/app/Cargo.toml", '[package]\nname = "app"\n', "Add crate")
            review = "Local-Review: claude + codex merge @ 1234567\nRelease-Impact: none\n"
            cases = (
                ("crates/app/src/lib.rs", "cargo fmt; cargo clippy -p app", review, False),
                ("crates/app/src/lib.rs", "cargo fmt; just dependents-nextest", review, True),
                ("crates/app/README.md", "cargo fmt", review, True),
                ("scripts/tool.py", "python3 scripts/test_tool.py", review, True),
                # Release metadata PRs run with `ci:full`, where CI runs the tests itself and
                # this check only warns; naming the preflight is no evidence on a team PR.
                ("Cargo.toml", "just release-pr-preflight 1.2.3", review, False),
                (
                    "crates/app/src/lib.rs",
                    "cargo nextest run -p app -E test(=x)",
                    "Local-Review: exempt (automated bisect revert of 0123456789ab)\nRelease-Impact: none\n",
                    True,
                ),
                (
                    "Cargo.toml",
                    "check_binding_docs --release-version 0.24.0, changelog check",
                    "Local-Review: exempt (automated promotion from verified RC 0.24.0-rc.5)\nRelease-Impact: none\n",
                    False,
                ),
                (
                    "crates/app/src/lib.rs",
                    "check_binding_docs --release-version 0.24.0, changelog check",
                    "Local-Review: exempt (automated promotion from verified RC 0.24.0-rc.5)\nRelease-Impact: none\n",
                    False,
                ),
            )
            for in_gha in (True, False):
                env = {k: v for k, v in os.environ.items() if k != "GITHUB_ACTIONS"}
                if in_gha:
                    env["GITHUB_ACTIONS"] = "true"
                with mock.patch.dict(os.environ, env, clear=True):
                    for path, checks, rest, recorded in cases:
                        with self.subTest(in_gha=in_gha, path=path, checks=checks):
                            git(repo, "checkout", "-q", "-B", "case", base)
                            if path == "Cargo.toml":
                                content = '[workspace]\nmembers = ["crates/app"]\n# 1.2.3\n'
                            else:
                                content = "changed\n"
                            head = self.commit_file(repo, path, content, f"Change\n\nLocal-Checks: {checks}\n{rest}")
                            args = ["--root", str(repo), "--base", base, "--head", head]
                            strict_out, strict_err = io.StringIO(), io.StringIO()
                            with redirect_stdout(strict_out), redirect_stderr(strict_err):
                                strict = trailers.main(args)
                            adv_out, adv_err = io.StringIO(), io.StringIO()
                            with redirect_stdout(adv_out), redirect_stderr(adv_err):
                                advisory_deps = trailers.main([*args, "--advisory-dependents"])
                            if recorded:
                                self.assertEqual((strict, advisory_deps), (0, 0), strict_err.getvalue() + adv_err.getvalue())
                                self.assertIn("pr-trailers: OK", strict_out.getvalue())
                                self.assertIn("pr-trailers: OK", adv_out.getvalue())
                                self.assertNotIn("::warning", strict_out.getvalue())
                                self.assertNotIn("::error", strict_out.getvalue())
                                self.assertNotIn("::warning", adv_out.getvalue())
                                self.assertNotIn("::error", adv_out.getvalue())
                            else:
                                self.assertEqual((strict, advisory_deps), (1, 0))
                                self.assertIn("just dependents-nextest", strict_err.getvalue())
                                self.assertIn("pr-trailers: warning:", adv_err.getvalue())
                                self.assertIn("just dependents-nextest", adv_err.getvalue())
                                self.assertIn("pr-trailers: OK", adv_out.getvalue())
                                if in_gha:
                                    self.assertIn("::error title=PR trailers::", strict_out.getvalue())
                                    self.assertIn("::warning title=PR trailers::", adv_out.getvalue())
                                    self.assertIn("just dependents-nextest", adv_out.getvalue())
                                else:
                                    self.assertEqual(strict_out.getvalue(), "")
                                    self.assertNotIn("::warning", adv_out.getvalue())

                    # A crate change missing Local-Review or Release-Impact still fails under
                    # --advisory-dependents while warning about the missing dependents-nextest record.
                    for missing_key, rest in (
                        ("Local-Review:", "Release-Impact: none\n"),
                        ("Release-Impact:", "Local-Review: human\n"),
                    ):
                        with self.subTest(in_gha=in_gha, missing_key=missing_key):
                            git(repo, "checkout", "-q", "-B", "missing-trailer-crate", base)
                            head = self.commit_file(
                                repo,
                                "crates/app/src/lib.rs",
                                "missing trailer\n",
                                f"Change\n\nLocal-Checks: cargo fmt\n{rest}",
                            )
                            out, err = io.StringIO(), io.StringIO()
                            with redirect_stdout(out), redirect_stderr(err):
                                code = trailers.main(
                                    ["--root", str(repo), "--base", base, "--head", head, "--advisory-dependents"]
                                )
                            self.assertEqual(code, 1)
                            self.assertIn("pr-trailers: warning:", err.getvalue())
                            self.assertIn("just dependents-nextest", err.getvalue())
                            self.assertIn(missing_key, err.getvalue())
                            if in_gha:
                                self.assertIn("::warning title=PR trailers::", out.getvalue())
                                self.assertIn("just dependents-nextest", out.getvalue())
                                self.assertIn("::error title=PR trailers::", out.getvalue())
                                self.assertIn(missing_key, out.getvalue())
                            else:
                                self.assertEqual(out.getvalue(), "")
        finally:
            tmp.cleanup()


    def test_is_allowed_metadata_path_accepts_nested_changelog_fragments(self) -> None:
        self.assertTrue(trailers.is_allowed_metadata_path("changelog.d/a.md"))
        self.assertTrue(trailers.is_allowed_metadata_path("crates/traits/changelog.d/nested.md"))
        self.assertFalse(trailers.is_allowed_metadata_path("crates/traits/changelog.d/sub/nested.md"))
        self.assertFalse(trailers.is_allowed_metadata_path("crates/traits/src/lib.rs"))

    def test_promotion_sync_exemption_requires_version_only_build_inputs(self) -> None:
        tmp, repo, _ = self.make_repo()
        try:
            base_cargo = (
                '[workspace]\nmembers = ["crates/app"]\n\n'
                '[workspace.package]\nversion = "0.24.0-dev"\n\n'
                '[profile.release]\nlto = true\n'
            )
            base_lock = (
                'version = 4\n\n'
                '[[package]]\nname = "app"\nversion = "0.24.0-dev"\n\n'
                '[[package]]\nname = "serde"\nversion = "1.0.0"\n'
            )
            base_vec = '{"conformance_version": "0.24.0-dev", "steps": []}\n'
            self.commit_file(repo, "Cargo.toml", base_cargo, "Add workspace")
            self.commit_file(repo, "crates/app/Cargo.toml", '[package]\nname = "app"\nversion.workspace = true\n', "Add crate")
            self.commit_file(repo, "Cargo.lock", base_lock, "Add lock")
            base = self.commit_file(repo, "crates/cgka-conformance-simulator/vectors/v1.json", base_vec, "Add vector")

            msg = (
                "Sync release metadata for v0.24.0 and advance to 0.25.0-dev\n\n"
                "Local-Checks: check_binding_docs --release-version 0.24.0, changelog check\n"
                "Local-Review: exempt (automated promotion from verified RC 0.24.0-rc.5)\n"
                "Release-Impact: none\n"
            )
            stamped_cargo = base_cargo.replace('version = "0.24.0-dev"', 'version = "0.25.0-dev"')
            stamped_lock = base_lock.replace('name = "app"\nversion = "0.24.0-dev"', 'name = "app"\nversion = "0.25.0-dev"')
            stamped_vec = base_vec.replace("0.24.0-dev", "0.25.0-dev")

            cases = (
                ("valid-stamp", stamped_cargo, stamped_lock, stamped_vec, None, True),
                ("lto-edit", stamped_cargo.replace("lto = true", "lto = false"), stamped_lock, stamped_vec, None, False),
                ("external-dep-bump", stamped_cargo, stamped_lock.replace('version = "1.0.0"', 'version = "1.0.1"'), stamped_vec, None, False),
                ("vector-payload-edit", stamped_cargo, stamped_lock, stamped_vec.replace("[]", "[1]"), None, False),
                ("rust-source-edit", stamped_cargo, stamped_lock, stamped_vec, ("crates/app/src/lib.rs", "pub fn x() {}\n"), False),
                ("deleted-lock", stamped_cargo, None, stamped_vec, None, False),
            )
            for name, cargo, lock, vec, extra, expected_ok in cases:
                with self.subTest(case=name):
                    git(repo, "checkout", "-q", "-B", f"sync-{name}", base)
                    (repo / "Cargo.toml").write_text(cargo, encoding="utf-8")
                    if lock is None:
                        (repo / "Cargo.lock").unlink()
                    else:
                        (repo / "Cargo.lock").write_text(lock, encoding="utf-8")
                    (repo / "crates/cgka-conformance-simulator/vectors/v1.json").write_text(vec, encoding="utf-8")
                    (repo / "CHANGELOG.md").write_text("# Changelog\n\n## 0.24.0\n", encoding="utf-8")
                    if extra is not None:
                        ep = repo / extra[0]
                        ep.parent.mkdir(parents=True, exist_ok=True)
                        ep.write_text(extra[1], encoding="utf-8")
                    git(repo, "add", "-A")
                    git(repo, "commit", "-q", "-m", msg)
                    head = git(repo, "rev-parse", "HEAD").strip()
                    errors = trailers.validate_dependents_tests(repo, base, head)
                    if expected_ok:
                        self.assertEqual(errors, [], errors)
                    else:
                        self.assertTrue(any("just dependents-nextest" in e for e in errors), errors)
        finally:
            tmp.cleanup()

    def test_review_local_arbiter_mode_and_round_cap(self) -> None:
        prepare = ROOT / ".agents/skills/review-local/scripts/prepare-round.sh"
        check_seat = ROOT / ".agents/skills/review-local/scripts/check-seat.sh"
        cleanup = ROOT / ".agents/skills/review-local/scripts/cleanup-round.sh"
        tmp, repo, _base = self.make_repo()
        self.addCleanup(tmp.cleanup)
        notes_tmp = tempfile.TemporaryDirectory()
        self.addCleanup(notes_tmp.cleanup)
        git(repo, "remote", "add", "origin", str(repo))
        git(repo, "fetch", "origin")
        git(repo, "switch", "-c", "topic")
        self.commit_file(repo, "work.txt", "hello\n", "Change")
        ext_notes = Path(notes_tmp.name) / "notes.md"
        ext_notes.write_text("Grouped findings from rounds 1-3\n", encoding="utf-8")

        # Round 4 without approval is refused; round 5 with --arbiter-approved is also refused.
        r4_denied = subprocess.run(
            ["bash", str(prepare), "claude", "codex", "--round", "4", "--notes", str(ext_notes), "--base", "origin/master"],
            cwd=repo, capture_output=True, text=True,
        )
        self.assertEqual(r4_denied.returncode, 3)
        r5_denied = subprocess.run(
            ["bash", str(prepare), "claude", "codex", "--round", "5", "--arbiter-approved", "--notes", str(ext_notes), "--base", "origin/master"],
            cwd=repo, capture_output=True, text=True,
        )
        self.assertEqual(r5_denied.returncode, 3)

        # Round 1 includes blast-radius proportionality but no re-review scope lock;
        # Round 2+ enforces the re-review scope lock.
        r1_ok = subprocess.run(
            ["bash", str(prepare), "claude", "--round", "1", "--base", "origin/master"],
            cwd=repo, capture_output=True, text=True,
        )
        self.assertEqual(r1_ok.returncode, 0, r1_ok.stderr)
        r1_kv = dict(line.split("=", 1) for line in r1_ok.stdout.strip().splitlines())
        try:
            r1_prompt = (Path(r1_kv["REVIEW_DIR"]) / "claude-input" / "prompt.md").read_text(encoding="utf-8")
            self.assertIn("Match scrutiny to blast radius", r1_prompt)
            self.assertNotIn("re-review scope lock", r1_prompt)
        finally:
            subprocess.run(["bash", str(cleanup), r1_kv["REVIEW_DIR"]], cwd=repo, check=True)
            Path(r1_kv["OUT_DIR"]).rmdir()

        # Round 4 with --arbiter-approved succeeds and includes the re-review scope lock.
        r4_ok = subprocess.run(
            ["bash", str(prepare), "claude", "--round", "4", "--arbiter-approved", "--notes", str(ext_notes), "--base", "origin/master"],
            cwd=repo, capture_output=True, text=True,
        )
        self.assertEqual(r4_ok.returncode, 0, r4_ok.stderr)
        kv = dict(line.split("=", 1) for line in r4_ok.stdout.strip().splitlines())
        try:
            r4_prompt = (Path(kv["REVIEW_DIR"]) / "claude-input" / "prompt.md").read_text(encoding="utf-8")
            self.assertIn("Round 4 re-review scope lock", r4_prompt)
            self.assertIn("Do NOT open new should-fix findings", r4_prompt)
        finally:
            subprocess.run(["bash", str(cleanup), kv["REVIEW_DIR"]], cwd=repo, check=True)
            Path(kv["OUT_DIR"]).rmdir()

        # --arbiter prepares an arbiter prompt and check-seat validates all 4 ARBITER_VERDICT values.
        arb = subprocess.run(
            ["bash", str(prepare), "codex", "--round", "3", "--arbiter", "--notes", str(ext_notes), "--base", "origin/master"],
            cwd=repo, capture_output=True, text=True,
        )
        self.assertEqual(arb.returncode, 0, arb.stderr)
        arb_kv = dict(line.split("=", 1) for line in arb.stdout.strip().splitlines())
        review_dir = Path(arb_kv["REVIEW_DIR"])
        out_dir = Path(arb_kv["OUT_DIR"])
        try:
            self.assertEqual((review_dir / ".mode").read_text(encoding="utf-8").strip(), "arbiter")
            prompt_text = (review_dir / "codex-input" / "prompt.md").read_text(encoding="utf-8")
            self.assertIn("ARBITER_VERDICT: override-merge", prompt_text)
            for verdict in ("override-merge", "one-more-round", "redesign", "escalate-human"):
                (out_dir / "codex.md").write_text(f"Reasoning\n\nARBITER_VERDICT: {verdict}\n", encoding="utf-8")
                chk = subprocess.run(
                    ["bash", str(check_seat), "codex", str(review_dir), str(out_dir), "0"],
                    cwd=repo, capture_output=True, text=True,
                )
                self.assertEqual(chk.returncode, 0, chk.stdout + chk.stderr)
                self.assertIn(f"ARBITER_VERDICT: {verdict}", chk.stdout)
            # Ordinary VERDICT is rejected in arbiter mode.
            (out_dir / "codex.md").write_text("Reasoning\n\nVERDICT: merge\n", encoding="utf-8")
            bad = subprocess.run(
                ["bash", str(check_seat), "codex", str(review_dir), str(out_dir), "0"],
                cwd=repo, capture_output=True, text=True,
            )
            self.assertEqual(bad.returncode, 1)
        finally:
            subprocess.run(["bash", str(cleanup), str(review_dir)], cwd=repo, check=False)
            for child in out_dir.iterdir():
                child.unlink()
            out_dir.rmdir()


if __name__ == "__main__":
    unittest.main()
