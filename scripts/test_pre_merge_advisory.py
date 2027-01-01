#!/usr/bin/env python3
"""Self-contained regression tests for `scripts/pre_merge_advisory.py` using real Git fixtures."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import pre_merge_advisory  # noqa: E402
import verify_plan  # noqa: E402


def _git(repo: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(repo), *args],
        check=True,
        capture_output=True,
        text=True,
        encoding="utf-8",
    ).stdout.strip()


def _commit(repo: Path, files: dict[str, str], message: str) -> str:
    for rel, content in files.items():
        path = repo / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", message)
    return _git(repo, "rev-parse", "HEAD")


def _init_workspace_repo(root: Path) -> tuple[Path, str]:
    repo = root / "repo"
    repo.mkdir()
    _git(repo, "init", "-b", "master")
    _git(repo, "config", "user.name", "Test User")
    _git(repo, "config", "user.email", "test@example.com")
    _git(repo, "config", "commit.gpgsign", "false")
    base_files = {
        ".gitignore": "/target/\n",
        "Justfile": 'test-features := "demo-cli/test-policy-overrides,demo-engine/test-crash-hooks"\n',
        "Cargo.toml": (
            '[workspace]\n'
            'resolver = "2"\n'
            'members = ["crates/engine", "crates/cli", "crates/app-tests"]\n'
        ),
        "Cargo.lock": (
            'version = 4\n\n'
            '[[package]]\nname = "demo-engine"\nversion = "0.1.0"\n\n'
            '[[package]]\nname = "demo-cli"\nversion = "0.1.0"\n'
            'dependencies = ["demo-engine"]\n\n'
            '[[package]]\nname = "demo-app-tests"\nversion = "0.1.0"\n'
            'dependencies = ["demo-engine"]\n'
        ),
        "crates/engine/Cargo.toml": (
            '[package]\nname = "demo-engine"\nversion = "0.1.0"\nedition = "2021"\n\n'
            '[features]\ntest-crash-hooks = []\nbench-extra = []\n\n'
            '[[bench]]\nname = "perf"\npath = "benches/perf.rs"\nrequired-features = ["bench-extra"]\n'
        ),
        "crates/engine/benches/perf.rs": (
            "pub fn bench_helper(n: usize) -> usize { n }\n"
            "// sep 1\n// sep 2\n// sep 3\n// sep 4\n// sep 5\n"
            "fn main() { let _ = bench_helper(1); }\n"
        ),
        "crates/engine/src/lib.rs": (
            "pub mod decl;\npub mod other;\n"
        ),
        "crates/engine/src/decl.rs": (
            "pub struct Foo;\n"
            "impl Foo {\n"
            "    pub fn new(x: u32) -> Self { let _ = x; Self }\n"
            "}\n\n"
            "pub fn check_origin(\n"
            "    a: u32,\n"
            "    b: u32,\n"
            ") -> bool {\n"
            "    a == b\n"
            "}\n\n"
            "pub const SQL: &str = r#\"\n"
            "-- sql comment line\n"
            "SELECT 1;\n"
            "\"#;\n\n"
            "pub fn check_array_sig(\n"
            "    key: &[u8; 32],\n"
            "    a: u32,\n"
            ") -> bool {\n"
            "    key[0] as u32 == a\n"
            "}\n\n"
            "pub fn untouched_body(v: u32) -> u32 {\n"
            "    v + 1\n"
            "}\n"
        ),
        "crates/engine/src/other.rs": (
            "use crate::decl::check_origin;\n"
            "pub fn existing_call() -> bool {\n"
            "    check_origin(1, 1)\n"
            "}\n"
        ),
        "crates/cli/Cargo.toml": (
            '[package]\nname = "demo-cli"\nversion = "0.1.0"\nedition = "2021"\n\n'
            '[features]\ntest-policy-overrides = []\n\n'
            '[dependencies]\ndemo-engine = { path = "../engine" }\n'
        ),
        "crates/cli/src/lib.rs": (
            "pub fn groups_helper(flag: bool) -> bool { flag }\n"
            "pub fn cli_entry() -> bool { groups_helper(true) }\n"
            "// sep 1\n// sep 2\n// sep 3\n// sep 4\n// sep 5\n\n"
            "#[cfg(test)]\n"
            "mod tests {\n"
            "    use super::*;\n"
            "    #[test]\n"
            "    fn base_test() { assert!(groups_helper(true)); }\n"
            "    // test sep 1\n    // test sep 2\n    // test sep 3\n    // test sep 4\n"
            "}\n"
        ),
        "crates/cli/src/main.rs": "fn main() { let _ = demo_cli::cli_entry(); }\n",
        "crates/cli/tests/cli.rs": (
            "fn run_json_with_stdin(input: &str) -> usize { input.len() }\n"
            "// sep 1\n// sep 2\n// sep 3\n// sep 4\n// sep 5\n\n"
            "#[test]\n"
            "fn smoke_cli() { assert_eq!(run_json_with_stdin(\"a\"), 1); }\n"
            "// tail 1\n// tail 2\n// tail 3\n// tail 4\n// tail 5\n"
        ),
        "crates/app-tests/Cargo.toml": (
            '[package]\nname = "demo-app-tests"\nversion = "0.1.0"\nedition = "2021"\n'
            'autotests = false\nautobins = false\n\n'
            '[features]\ntest-policy-overrides = []\n\n'
            '[dependencies]\ndemo-engine = { path = "../engine" }\n\n'
            '[[test]]\nname = "app"\npath = "app/main.rs"\n'
        ),
        "crates/app-tests/app/main.rs": "mod sub;\n",
        "crates/app-tests/app/sub.rs": (
            '#[cfg(marmot_app_feature = "test-policy-overrides")]\n'
            "pub fn helper_app(x: u32) -> u32 { x }\n"
            "// sep 1\n// sep 2\n// sep 3\n// sep 4\n// sep 5\n"
        ),
    }
    base_sha = _commit(repo, base_files, "initial workspace")
    return repo, base_sha


def _write_verify_plan_state(
    repo: Path,
    state_dir: Path,
    *,
    merge_base_oid: str,
    head_oid: str,
    head_tree_oid: str,
    include_dependents_step: bool = True,
    dependents_succeeded: bool = True,
    working_tree_dirty: bool = False,
    raw_changed_crates: list[str] | None = None,
) -> None:
    task_id, _, _ = verify_plan._resolve_task_context(repo, state_dir=state_dir)
    (state_dir / "steps").mkdir(parents=True, exist_ok=True)
    (state_dir / "logs").mkdir(parents=True, exist_ok=True)

    steps = [
        {"step_id": "fmt-check", "phase": "check", "rule": "t", "reason": "fmt", "command": ["cargo", "fmt", "--check"]},
    ]
    if include_dependents_step:
        steps.append(
            {"step_id": "dependents-nextest", "phase": "test", "rule": "t", "reason": "dep", "command": ["just", "dependents-nextest"]}
        )
    fps = {s["step_id"]: f"fp-{s['step_id']}" for s in steps}
    plan_doc = {
        "schema_version": verify_plan.SCHEMA_VERSION,
        "task_id": task_id,
        "raw_changed_crates": ["demo-engine"] if raw_changed_crates is None else raw_changed_crates,
        "steps": steps,
        "step_fingerprints": fps,
        "snapshot": {
            "base_ref": "master",
            "merge_base_oid": merge_base_oid,
            "head_oid": head_oid,
            "head_tree_oid": head_tree_oid,
            "working_tree_dirty": working_tree_dirty,
        },
    }
    (state_dir / "plan.json").write_text(json.dumps(plan_doc), encoding="utf-8")

    def _record_step(step_id: str, succeeded: bool) -> None:
        log_rel = f"logs/{step_id}.log"
        log_path = state_dir / log_rel
        log_bytes = b"ok\n"
        log_path.write_bytes(log_bytes)
        rec = {
            "schema_version": verify_plan.SCHEMA_VERSION,
            "task_id": task_id,
            "step_id": step_id,
            "status": "succeeded" if succeeded else "failed",
            "exit_code": 0 if succeeded else 1,
            "signal": None,
            "cleanup_confirmed": True,
            "drift_detected": False,
            "working_tree_dirty": working_tree_dirty,
            "merge_base_oid": merge_base_oid,
            "head_oid": head_oid,
            "head_tree_oid": head_tree_oid,
            "input_fingerprint": fps[step_id],
            "log_path": log_rel,
            "log_sha256": hashlib.sha256(log_bytes).hexdigest(),
        }
        (state_dir / "steps" / f"{step_id}.json").write_text(json.dumps(rec), encoding="utf-8")

    _record_step("fmt-check", True)
    if include_dependents_step:
        _record_step("dependents-nextest", dependents_succeeded)


class PreMergeAdvisoryTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="test-pre-merge-advisory-")
        self.tmp = Path(self._tmp.name)
        self.repo, self.base_sha = _init_workspace_repo(self.tmp)
        self.state_dir = self.tmp / "verify-state"

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_no_drift_and_same_tree_amend_are_cheap_noops(self) -> None:
        """Confirmed verify_plan dependents-nextest with no master advance (even after same-tree amend) is `no_drift`."""
        _git(self.repo, "checkout", "-b", "feat/no-drift")
        pr_sha = _commit(
            self.repo,
            {"crates/engine/src/other.rs": "use crate::decl::check_origin;\npub fn existing_call() -> bool { check_origin(2, 2) }\n"},
            "pr edit",
        )
        pr_tree = _git(self.repo, "rev-parse", f"{pr_sha}^{{tree}}")
        _write_verify_plan_state(self.repo, self.state_dir, merge_base_oid=self.base_sha, head_oid=pr_sha, head_tree_oid=pr_tree)
        # Same-tree amend (simulating adding Local-Checks/Local-Review trailers).
        _git(self.repo, "commit", "--amend", "-m", "pr edit\n\nLocal-Checks: just dependents-nextest\nRelease-Impact: none")

        report, rc = pre_merge_advisory.evaluate_pre_merge(self.repo, target="master", state_dir=self.state_dir)
        self.assertEqual(rc, 0)
        self.assertEqual(report["status"], "no_drift")
        self.assertEqual(report["provenance"]["kind"], "verify_plan_exact_tree")

    def test_non_rust_pr_is_cheap_noop_without_verify_plan(self) -> None:
        """Docs/scripts-only PR returns `no_rust_changes` without requiring verify_plan compilation provenance."""
        _git(self.repo, "checkout", "-b", "feat/docs")
        _commit(self.repo, {"README.md": "docs update\n"}, "docs only")

        report, rc = pre_merge_advisory.evaluate_pre_merge(self.repo, target="master", state_dir=self.state_dir)
        self.assertEqual(rc, 0)
        self.assertEqual(report["status"], "no_rust_changes")

    def test_fmt_only_or_missing_or_dirty_or_stale_provenance_fails_incomplete(self) -> None:
        """Never treat fmt-check alone, missing state, dirty snapshot, or post-verify edits as verified."""
        _git(self.repo, "checkout", "-b", "feat/prov")
        pr_sha = _commit(
            self.repo,
            {"crates/engine/src/other.rs": "use crate::decl::check_origin;\npub fn existing_call() -> bool { check_origin(3, 3) }\n"},
            "pr edit",
        )
        pr_tree = _git(self.repo, "rev-parse", f"{pr_sha}^{{tree}}")

        # 1. Missing verify_plan state -> incomplete (never falsely `no_drift`).
        report, rc = pre_merge_advisory.evaluate_pre_merge(self.repo, target="master", state_dir=self.state_dir)
        self.assertEqual(rc, 0)
        self.assertEqual(report["status"], "incomplete")
        self.assertEqual(report["provenance"]["status"], "unavailable")

        # 2. Only fmt-check confirmed (no dependents-nextest) -> incomplete.
        _write_verify_plan_state(
            self.repo, self.state_dir, merge_base_oid=self.base_sha, head_oid=pr_sha, head_tree_oid=pr_tree,
            include_dependents_step=False,
        )
        report, rc = pre_merge_advisory.evaluate_pre_merge(self.repo, target="master", state_dir=self.state_dir)
        self.assertEqual(rc, 0)
        self.assertEqual(report["status"], "incomplete")
        self.assertIn("dependents-nextest", report["provenance"]["reason"])

        # 3. Failed dependents-nextest (even with fmt-check succeeded) -> incomplete.
        _write_verify_plan_state(
            self.repo, self.state_dir, merge_base_oid=self.base_sha, head_oid=pr_sha, head_tree_oid=pr_tree,
            dependents_succeeded=False,
        )
        report, rc = pre_merge_advisory.evaluate_pre_merge(self.repo, target="master", state_dir=self.state_dir)
        self.assertEqual(rc, 0)
        self.assertEqual(report["status"], "incomplete")

        # 4. Dirty snapshot -> incomplete.
        _write_verify_plan_state(
            self.repo, self.state_dir, merge_base_oid=self.base_sha, head_oid=pr_sha, head_tree_oid=pr_tree,
            working_tree_dirty=True,
        )
        report, rc = pre_merge_advisory.evaluate_pre_merge(self.repo, target="master", state_dir=self.state_dir)
        self.assertEqual(rc, 0)
        self.assertEqual(report["status"], "incomplete")

        # 5. Valid snapshot, then HEAD edited -> stale tree -> incomplete.
        _write_verify_plan_state(self.repo, self.state_dir, merge_base_oid=self.base_sha, head_oid=pr_sha, head_tree_oid=pr_tree)
        _commit(
            self.repo,
            {"crates/engine/src/other.rs": "use crate::decl::check_origin;\npub fn existing_call() -> bool { check_origin(4, 4) }\n"},
            "unverified follow-up edit",
        )
        report, rc = pre_merge_advisory.evaluate_pre_merge(self.repo, target="master", state_dir=self.state_dir)
        self.assertEqual(rc, 0)
        self.assertEqual(report["status"], "incomplete")
        self.assertIn("changed after verified tree", report["provenance"]["reason"])

    def test_pr_decl_master_call_cross_file_and_real_cargo_check_e0061(self) -> None:
        """#5332 + #5335 pattern: PR changes fn decl in overlapping file; master adds caller in another file -> E0061."""
        # PR branch changes check_origin signature in crates/engine/src/decl.rs.
        _git(self.repo, "checkout", "-b", "feat/sig-change")
        pr_decl = (
            "pub struct Foo;\n"
            "impl Foo {\n"
            "    pub fn new(x: u32) -> Self { let _ = x; Self }\n"
            "}\n\n"
            "pub fn check_origin(\n"
            "    a: u32,\n"
            "    b: u32,\n"
            "    persist: bool,\n"
            ") -> bool {\n"
            "    a == b && persist\n"
            "}\n\n"
            "pub fn untouched_body(v: u32) -> u32 {\n"
            "    v + 1\n"
            "}\n"
        )
        pr_other = "use crate::decl::check_origin;\npub fn existing_call() -> bool {\n    check_origin(1, 1, true)\n}\n"
        pr_sha = _commit(self.repo, {"crates/engine/src/decl.rs": pr_decl, "crates/engine/src/other.rs": pr_other}, "pr changes signature")
        pr_tree = _git(self.repo, "rev-parse", f"{pr_sha}^{{tree}}")
        _write_verify_plan_state(self.repo, self.state_dir, merge_base_oid=self.base_sha, head_oid=pr_sha, head_tree_oid=pr_tree)

        # Master touches decl.rs elsewhere (non-conflicting) AND adds a new caller in other.rs.
        _git(self.repo, "checkout", "master")
        master_decl = (self.repo / "crates/engine/src/decl.rs").read_text(encoding="utf-8").replace("v + 1", "v + 2")
        master_other = (self.repo / "crates/engine/src/other.rs").read_text(encoding="utf-8") + "\npub fn master_caller() -> bool { check_origin(2, 3) }\n"
        _commit(self.repo, {"crates/engine/src/decl.rs": master_decl, "crates/engine/src/other.rs": master_other}, "master adds caller")
        _git(self.repo, "checkout", "feat/sig-change")

        # Screen-only catches the cross-file hit even with user Git config diff.noprefix=true and color.diff=always.
        _git(self.repo, "config", "diff.noprefix", "true")
        _git(self.repo, "config", "color.diff", "always")
        screen, rc = pre_merge_advisory.evaluate_pre_merge(self.repo, target="master", state_dir=self.state_dir)
        self.assertEqual(rc, 0)
        self.assertEqual(screen["status"], "advisory_hit")
        self.assertTrue(
            any(
                h["direction"] == "pr_decl_master_call"
                and h["crate"] == "demo-engine"
                and h["symbol"] == "check_origin"
                and h["declaration_path"] == "crates/engine/src/decl.rs"
                and h["caller_path"] == "crates/engine/src/other.rs"
                and not h["common_name"]
                for h in screen["hits"]
            ),
            screen["hits"],
        )

        # Real `cargo check --locked` on the prospective merge tree reproduces E0061 and preserves caller worktree/target.
        if shutil.which("cargo"):
            caller_target = self.repo / "target"
            caller_target.mkdir()
            sentinel = caller_target / "sentinel.txt"
            sentinel.write_text("keep", encoding="utf-8")
            no_ci = {k: v for k, v in os.environ.items() if k not in ("CI", "GITHUB_ACTIONS")}
            with mock.patch.dict(os.environ, no_ci, clear=True):
                checked, check_rc = pre_merge_advisory.evaluate_pre_merge(
                    self.repo, target="master", state_dir=self.state_dir, run_check=True
                )
            self.assertEqual(check_rc, 1)
            self.assertEqual(checked["status"], "check_failed")
            self.assertIn("E0061", checked["check_results"][0]["output_excerpt"])
            self.assertEqual(sentinel.read_text(encoding="utf-8"), "keep")
            self.assertEqual(list(caller_target.iterdir()), [sentinel])
            self.assertEqual(_git(self.repo, "status", "--porcelain"), "")

    def test_master_decl_pr_unit_test_call_includes_tests_even_with_line_shift(self) -> None:
        """#5107 + #5100 pattern: master removes helper, PR adds unit-test call after master inserts lines above #[cfg(test)]."""
        _git(self.repo, "checkout", "-b", "feat/cli-test")
        pr_cli = (self.repo / "crates/cli/src/lib.rs").read_text(encoding="utf-8").replace(
            "    // test sep 4\n}",
            "    // test sep 4\n    #[test]\n    fn extra_test() { assert!(groups_helper(false)); }\n}",
        )
        pr_sha = _commit(self.repo, {"crates/cli/src/lib.rs": pr_cli}, "pr adds unit test caller")
        pr_tree = _git(self.repo, "rev-parse", f"{pr_sha}^{{tree}}")
        _write_verify_plan_state(self.repo, self.state_dir, merge_base_oid=self.base_sha, head_oid=pr_sha, head_tree_oid=pr_tree)

        # Master inserts 20 comment lines at the top (shifting #[cfg(test)] down) and renames groups_helper -> groups_v2.
        _git(self.repo, "checkout", "master")
        padding = "".join(f"// pad {i}\n" for i in range(20))
        master_cli = padding + (self.repo / "crates/cli/src/lib.rs").read_text(encoding="utf-8").replace("groups_helper", "groups_v2")
        _commit(self.repo, {"crates/cli/src/lib.rs": master_cli}, "master renames groups_helper")
        _git(self.repo, "checkout", "feat/cli-test")

        report, rc = pre_merge_advisory.evaluate_pre_merge(self.repo, target="master", state_dir=self.state_dir)
        self.assertEqual(rc, 0)
        self.assertEqual(report["status"], "advisory_hit")
        self.assertEqual(len(report["check_plans"]), 1)
        plan = report["check_plans"][0]
        self.assertEqual(plan["crate"], "demo-cli")
        self.assertIn("--tests", plan["command"])
        self.assertIn("--features", plan["command"])

        if shutil.which("cargo"):
            no_ci = {k: v for k, v in os.environ.items() if k not in ("CI", "GITHUB_ACTIONS")}
            with mock.patch.dict(os.environ, no_ci, clear=True):
                checked, check_rc = pre_merge_advisory.evaluate_pre_merge(
                    self.repo, target="master", state_dir=self.state_dir, run_check=True
                )
            self.assertEqual(check_rc, 1)
            self.assertEqual(checked["status"], "check_failed")
            self.assertIn("E0425", checked["check_results"][0]["output_excerpt"])

    def test_clean_rebase_exposes_hidden_drift_and_edited_rebase_is_incomplete(self) -> None:
        """#4545/#4634 pattern: clean rebase keeps pre-rebase verified base; edited rebase fails closed as incomplete."""
        _git(self.repo, "checkout", "-b", "feat/rebased-cli")
        pr_test = (self.repo / "crates/cli/tests/cli.rs").read_text(encoding="utf-8") + (
            '\n#[test]\nfn second_cli() { assert_eq!(run_json_with_stdin("hi"), 2); }\n'
        )
        old_pr_sha = _commit(self.repo, {"crates/cli/tests/cli.rs": pr_test}, "pr adds test caller")
        old_pr_tree = _git(self.repo, "rev-parse", f"{old_pr_sha}^{{tree}}")
        _write_verify_plan_state(
            self.repo, self.state_dir, merge_base_oid=self.base_sha, head_oid=old_pr_sha, head_tree_oid=old_pr_tree
        )

        # Master renames run_json_with_stdin (non-conflicting with PR's appended test).
        _git(self.repo, "checkout", "master")
        master_test = (self.repo / "crates/cli/tests/cli.rs").read_text(encoding="utf-8").replace("run_json_with_stdin", "run_json_v2")
        _commit(self.repo, {"crates/cli/tests/cli.rs": master_test}, "master renames test helper")

        # Clean rebase of PR onto master: git merge-base == master now!
        _git(self.repo, "checkout", "feat/rebased-cli")
        _git(self.repo, "rebase", "master")

        # 1. Auto-discovered via verify_plan clean-rebase proof: recovers pre-rebase base and catches hit.
        report, rc = pre_merge_advisory.evaluate_pre_merge(self.repo, target="master", state_dir=self.state_dir)
        self.assertEqual(rc, 0)
        self.assertEqual(report["status"], "advisory_hit")
        self.assertEqual(report["provenance"]["kind"], "verify_plan_clean_rebase")
        self.assertEqual(report["provenance"]["verified_base_oid"], self.base_sha)
        self.assertTrue(any(h["symbol"] == "run_json_with_stdin" for h in report["hits"]))
        self.assertIn("--test", report["check_plans"][0]["command"])
        self.assertIn("cli", report["check_plans"][0]["command"])

        # 2. Manual --verified-base without verify_plan state also catches the rebase-hidden hit.
        empty_state = self.tmp / "empty-state"
        manual, rc_m = pre_merge_advisory.evaluate_pre_merge(
            self.repo, target="master", verified_base=self.base_sha, state_dir=empty_state
        )
        self.assertEqual(rc_m, 0)
        self.assertEqual(manual["status"], "advisory_hit")
        self.assertTrue(any(h["symbol"] == "run_json_with_stdin" for h in manual["hits"]))

        # 3. Without verify_plan or --verified-base: never silently use the rebased tip as proof.
        missing, rc_miss = pre_merge_advisory.evaluate_pre_merge(self.repo, target="master", state_dir=empty_state)
        self.assertEqual(rc_miss, 0)
        self.assertEqual(missing["status"], "incomplete")

        # 4. If HEAD was modified after rebase, auto-discovery rejects clean-rebase proof as incomplete.
        _commit(self.repo, {"crates/cli/tests/cli.rs": (self.repo / "crates/cli/tests/cli.rs").read_text(encoding="utf-8") + "// extra\n"}, "post-rebase edit")
        dirty_rebase, _ = pre_merge_advisory.evaluate_pre_merge(self.repo, target="master", state_dir=self.state_dir)
        self.assertEqual(dirty_rebase["status"], "incomplete")
        self.assertIn("differs from a clean rebase", dirty_rebase["provenance"]["reason"])

    def test_rebased_shared_inputs_distinguishes_reverify_from_new_rebase(self) -> None:
        """Shared inputs absorbed before current merge-base never instruct a redundant rebase loop (#4545)."""
        _git(self.repo, "checkout", "-b", "feat/rebased-shared")
        pr_test = (self.repo / "crates/cli/tests/cli.rs").read_text(encoding="utf-8") + (
            '\n#[test]\nfn extra_cli() { assert_eq!(run_json_with_stdin("ok"), 2); }\n'
        )
        _commit(self.repo, {"crates/cli/tests/cli.rs": pr_test}, "pr adds test caller")

        # Master changes BOTH Cargo.toml (shared build input) and cli.rs helper.
        _git(self.repo, "checkout", "master")
        _commit(
            self.repo,
            {
                "Cargo.toml": (self.repo / "Cargo.toml").read_text(encoding="utf-8") + "\n# shared drift\n",
                "crates/cli/tests/cli.rs": (self.repo / "crates/cli/tests/cli.rs").read_text(encoding="utf-8").replace(
                    "run_json_with_stdin", "run_json_v3"
                ),
            },
            "master shared input + helper rename",
        )
        # Branch cleanly rebases onto master so git merge-base == master.
        _git(self.repo, "checkout", "feat/rebased-shared")
        _git(self.repo, "rebase", "master")

        # With hit: surfaces advisory_hit (not shared_inputs_changed) + shared_inputs_rebased without asking to rebase again.
        with_hit, rc = pre_merge_advisory.evaluate_pre_merge(self.repo, target="master", verified_base=self.base_sha)
        self.assertEqual(rc, 0)
        self.assertEqual(with_hit["status"], "advisory_hit")
        self.assertEqual(with_hit["shared_inputs_changed"], [])
        self.assertEqual(with_hit["shared_inputs_rebased"], ["Cargo.toml"])
        self.assertIn("without rebasing again", with_hit["next_action"])
        self.assertTrue(any(h["symbol"] == "run_json_with_stdin" for h in with_hit["hits"]))

        # Without hit (disjoint file PR rebased onto shared-input master): returns shared_inputs_reverify (no rebase loop).
        _git(self.repo, "checkout", "-b", "feat/rebased-shared-no-hit", self.base_sha)
        _commit(self.repo, {"crates/engine/src/other.rs": (self.repo / "crates/engine/src/other.rs").read_text(encoding="utf-8") + "\n// note\n"}, "benign")
        _git(self.repo, "rebase", "master")
        no_hit, rc_nh = pre_merge_advisory.evaluate_pre_merge(self.repo, target="master", verified_base=self.base_sha)
        self.assertEqual(rc_nh, 0)
        self.assertEqual(no_hit["status"], "shared_inputs_reverify")
        self.assertEqual(no_hit["shared_inputs_changed"], [])
        self.assertEqual(no_hit["shared_inputs_rebased"], ["Cargo.toml"])
        self.assertIn("without rebasing again", no_hit["next_action"])

    def test_common_name_collision_and_harmless_overlap_and_test_only_pkg(self) -> None:
        """#5152 common-name annotation, harmless body-only overlap (`no_hits`), and test-only crate target flags."""
        # A. Common-name collision (`new`) is flagged without asserting proof.
        _git(self.repo, "checkout", "-b", "feat/common-new")
        pr_decl = (self.repo / "crates/engine/src/decl.rs").read_text(encoding="utf-8").replace(
            "pub fn new(x: u32) -> Self", "pub fn new(x: u32, y: u32) -> Self"
        ).replace("let _ = x;", "let _ = (x, y);")
        pr_sha = _commit(self.repo, {"crates/engine/src/decl.rs": pr_decl}, "pr changes Foo::new")
        _write_verify_plan_state(
            self.repo, self.state_dir, merge_base_oid=self.base_sha, head_oid=pr_sha,
            head_tree_oid=_git(self.repo, "rev-parse", f"{pr_sha}^{{tree}}"),
        )
        _git(self.repo, "checkout", "master")
        master_decl = (self.repo / "crates/engine/src/decl.rs").read_text(encoding="utf-8").replace("v + 1", "v + 9")
        master_other = (self.repo / "crates/engine/src/other.rs").read_text(encoding="utf-8") + "\npub fn mk() -> Vec<u8> { Vec::new() }\n"
        _commit(self.repo, {"crates/engine/src/decl.rs": master_decl, "crates/engine/src/other.rs": master_other}, "master adds Vec::new")
        _git(self.repo, "checkout", "feat/common-new")

        report, rc = pre_merge_advisory.evaluate_pre_merge(self.repo, target="master", state_dir=self.state_dir)
        self.assertEqual(rc, 0)
        self.assertEqual(report["status"], "advisory_hit")
        self.assertTrue(all(h["common_name"] for h in report["hits"]))
        self.assertTrue(report["check_plans"][0]["common_name_only"])
        self.assertIn("common-name collision risk", pre_merge_advisory.format_report(report))

        # B. Harmless same-file body overlap (no fn signature touched) -> no_hits.
        _git(self.repo, "checkout", "-b", "feat/harmless", self.base_sha)
        body_edit = (self.repo / "crates/engine/src/decl.rs").read_text(encoding="utf-8").replace("a == b", "a <= b")
        _commit(self.repo, {"crates/engine/src/decl.rs": body_edit}, "body-only edit")
        harmless, rc_h = pre_merge_advisory.evaluate_pre_merge(self.repo, target="master", verified_base=self.base_sha)
        self.assertEqual(rc_h, 0)
        self.assertEqual(harmless["status"], "no_hits")

        # C. Test-only package (`demo-app-tests`, no lib/bins, [[test]] app/main.rs + sub.rs) omits --lib/--bins and detects feature.
        _git(self.repo, "checkout", "-b", "feat/app-tests", self.base_sha)
        pr_sub = (self.repo / "crates/app-tests/app/sub.rs").read_text(encoding="utf-8").replace(
            "pub fn helper_app(x: u32) -> u32 { x }",
            "pub fn helper_app(x: u32, y: u32) -> u32 { x + y }",
        )
        _commit(self.repo, {"crates/app-tests/app/sub.rs": pr_sub}, "pr edits app-tests decl")
        _git(self.repo, "checkout", "master")
        _commit(
            self.repo,
            {"crates/app-tests/app/sub.rs": (self.repo / "crates/app-tests/app/sub.rs").read_text(encoding="utf-8") + "\n#[test]\nfn t() { let _ = helper_app(1); }\n"},
            "master adds app-tests caller",
        )
        _git(self.repo, "checkout", "feat/app-tests")
        app_rep, rc_a = pre_merge_advisory.evaluate_pre_merge(self.repo, target="master", verified_base=self.base_sha)
        self.assertEqual(rc_a, 0)
        self.assertEqual(app_rep["status"], "advisory_hit")
        cmd = app_rep["check_plans"][0]["command"]
        self.assertNotIn("--lib", cmd)
        self.assertNotIn("--bins", cmd)
        self.assertIn("--test", cmd)
        self.assertIn("app", cmd)
        self.assertIn("demo-app-tests/test-policy-overrides", ",".join(cmd))

    def test_conflict_shared_inputs_and_git_error_never_become_no_hits(self) -> None:
        """Conflicts exit 1, shared-input drift preserves existing rule, and git errors return `error` (exit 2)."""
        _git(self.repo, "checkout", "-b", "feat/conflict")
        _commit(self.repo, {"crates/engine/src/other.rs": "pub fn existing_call() -> bool { false }\n"}, "pr conflict edit")
        _git(self.repo, "checkout", "master")
        _commit(self.repo, {"crates/engine/src/other.rs": "pub fn existing_call() -> bool { true }\n"}, "master conflict edit")
        _git(self.repo, "checkout", "feat/conflict")

        conflict_rep, rc = pre_merge_advisory.evaluate_pre_merge(self.repo, target="master", verified_base=self.base_sha)
        self.assertEqual(rc, 1)
        self.assertEqual(conflict_rep["status"], "conflict")
        self.assertIn("crates/engine/src/other.rs", conflict_rep["conflicts"])

        # Shared build-input drift on master returns shared_inputs_changed.
        _git(self.repo, "checkout", "-b", "feat/shared", self.base_sha)
        _commit(self.repo, {"crates/engine/src/decl.rs": (self.repo / "crates/engine/src/decl.rs").read_text(encoding="utf-8") + "\n// benign\n"}, "pr")
        _git(self.repo, "checkout", "master")
        _commit(self.repo, {"Cargo.toml": (self.repo / "Cargo.toml").read_text(encoding="utf-8") + "\n# bump\n"}, "master shared input")
        _git(self.repo, "checkout", "feat/shared")
        shared_rep, rc_s = pre_merge_advisory.evaluate_pre_merge(self.repo, target="master", verified_base=self.base_sha)
        self.assertEqual(rc_s, 0)
        self.assertEqual(shared_rep["status"], "shared_inputs_changed")
        self.assertIn("Cargo.toml", shared_rep["shared_inputs_changed"])

        # Git scanning failure MUST return `error` (rc=2), NEVER `no_hits` (real git show failure on missing blob).
        _git(self.repo, "checkout", "master")
        _commit(self.repo, {"crates/engine/src/decl.rs": (self.repo / "crates/engine/src/decl.rs").read_text(encoding="utf-8").replace("v + 1", "v + 3")}, "master overlap")
        _git(self.repo, "checkout", "feat/shared")
        real_git = pre_merge_advisory._git

        def _failing_show(root: Path, *args: str, **kwargs):
            if args and args[0] == "show" and args[1].endswith(":crates/engine/src/decl.rs"):
                raise pre_merge_advisory.AdvisoryError("git show failed (exit 128): fatal: bad object")
            return real_git(root, *args, **kwargs)

        with mock.patch.object(pre_merge_advisory, "_git", side_effect=_failing_show):
            err_rep, rc_e = pre_merge_advisory.evaluate_pre_merge(self.repo, target="master", verified_base=self.base_sha)
        self.assertEqual(rc_e, 2)
        self.assertEqual(err_rep["status"], "error")
        self.assertIn("bad object", err_rep["error"])

        # `.config/nextest.toml`-only master change does NOT trigger shared_inputs_changed (matches land-change.md §2).
        _git(self.repo, "checkout", "-b", "feat/nextest-only", self.base_sha)
        _commit(self.repo, {"crates/engine/src/other.rs": (self.repo / "crates/engine/src/other.rs").read_text(encoding="utf-8") + "\n// ok\n"}, "pr")
        _git(self.repo, "checkout", "-b", "nextest-target", self.base_sha)
        _commit(self.repo, {".config/nextest.toml": "[profile.ci]\nretries = 0\n"}, "nextest config")
        _git(self.repo, "checkout", "feat/nextest-only")
        nxt_rep, nxt_rc = pre_merge_advisory.evaluate_pre_merge(self.repo, target="nextest-target", verified_base=self.base_sha)
        self.assertEqual(nxt_rc, 0)
        self.assertEqual(nxt_rep["status"], "no_hits")
        self.assertEqual(nxt_rep["shared_inputs_changed"], [])

        # Invalid --verified-base returns error (rc=2).
        bad_vb, rc_vb = pre_merge_advisory.evaluate_pre_merge(self.repo, target="nextest-target", verified_base="deadbeefdeadbeef")
        self.assertEqual(rc_vb, 2)
        self.assertEqual(bad_vb["status"], "error")

    def test_array_param_sql_diff_line_rename_and_required_features(self) -> None:
        """Covers `[u8; 32]` fn params, removed `-- ` lines in diffs, cleanly merged file moves, and `required-features`."""
        # A. Parameter added after `[u8; 32]` AND a removed `-- sql comment line` in an earlier hunk of the same file.
        _git(self.repo, "checkout", "-b", "feat/array-sql")
        pr_decl = (
            (self.repo / "crates/engine/src/decl.rs").read_text(encoding="utf-8")
            .replace("-- sql comment line\n", "")
            .replace("    a: u32,\n) -> bool {\n    key[0] as u32 == a", "    a: u32,\n    b: bool,\n) -> bool {\n    (key[0] as u32 == a) && b")
        )
        _commit(self.repo, {"crates/engine/src/decl.rs": pr_decl}, "remove sql comment and add param after [u8; 32]")
        _git(self.repo, "checkout", "master")
        master_decl = (self.repo / "crates/engine/src/decl.rs").read_text(encoding="utf-8").replace("v + 1", "v + 7")
        master_other = (self.repo / "crates/engine/src/other.rs").read_text(encoding="utf-8") + "\npub fn call_arr(k: &[u8; 32]) -> bool { crate::decl::check_array_sig(k, 1) }\n"
        _commit(self.repo, {"crates/engine/src/decl.rs": master_decl, "crates/engine/src/other.rs": master_other}, "master adds array caller")
        _git(self.repo, "checkout", "feat/array-sql")

        arr_rep, arr_rc = pre_merge_advisory.evaluate_pre_merge(self.repo, target="master", verified_base=self.base_sha)
        self.assertEqual(arr_rc, 0)
        self.assertEqual(arr_rep["status"], "advisory_hit")
        self.assertTrue(any(h["symbol"] == "check_array_sig" for h in arr_rep["hits"]), arr_rep["hits"])

        # B. Cleanly merged file move (`decl.rs` -> `moved_decl.rs`): surfaces advisory_hit instead of AdvisoryError.
        _git(self.repo, "checkout", "-b", "feat/move-file", self.base_sha)
        _git(self.repo, "mv", "crates/engine/src/decl.rs", "crates/engine/src/moved_decl.rs")
        (self.repo / "crates/engine/src/lib.rs").write_text("pub mod moved_decl;\npub mod other;\n", encoding="utf-8")
        _git(self.repo, "add", "-A")
        _git(self.repo, "commit", "-m", "move decl.rs")
        move_rep, move_rc = pre_merge_advisory.evaluate_pre_merge(self.repo, target="master", verified_base=self.base_sha)
        self.assertEqual(move_rc, 0)
        self.assertEqual(move_rep["status"], "advisory_hit")
        self.assertTrue(any(h["symbol"] == "check_array_sig" for h in move_rep["hits"]), move_rep["hits"])

        # C. Bench target with `required-features = ["bench-extra"]` includes `demo-engine/bench-extra`.
        _git(self.repo, "checkout", "-b", "feat/bench-req", self.base_sha)
        _commit(
            self.repo,
            {"crates/engine/benches/perf.rs": (self.repo / "crates/engine/benches/perf.rs").read_text(encoding="utf-8").replace("n: usize", "n: usize, m: usize").replace("{ n }", "{ n + m }")},
            "pr changes bench_helper",
        )
        _git(self.repo, "checkout", "-b", "bench-target", self.base_sha)
        _commit(
            self.repo,
            {"crates/engine/benches/perf.rs": (self.repo / "crates/engine/benches/perf.rs").read_text(encoding="utf-8") + "fn extra() { let _ = bench_helper(2); }\n"},
            "master adds bench caller",
        )
        _git(self.repo, "checkout", "feat/bench-req")
        b_rep, b_rc = pre_merge_advisory.evaluate_pre_merge(self.repo, target="bench-target", verified_base=self.base_sha)
        self.assertEqual(b_rc, 0)
        self.assertEqual(b_rep["status"], "advisory_hit")
        self.assertIn("demo-engine/bench-extra", ",".join(b_rep["check_plans"][0]["command"]))

    def test_run_check_isolation_ci_refusal_cleanup_and_stale_ref_detection(self) -> None:
        """`--run-check` refuses CI, isolates CARGO_TARGET_DIR/CARGO_BUILD_BUILD_DIR on same volume, cleans up, and flags stale refs."""
        # Set up a real hit.
        _git(self.repo, "checkout", "-b", "feat/isolated")
        pr_decl = (self.repo / "crates/engine/src/decl.rs").read_text(encoding="utf-8").replace("b: u32,\n)", "b: u32,\n    c: bool,\n)").replace("a == b", "a == b && c")
        _commit(self.repo, {"crates/engine/src/decl.rs": pr_decl}, "pr sig")
        _git(self.repo, "checkout", "master")
        master_decl = (self.repo / "crates/engine/src/decl.rs").read_text(encoding="utf-8").replace("v + 1", "v + 5")
        master_other = (self.repo / "crates/engine/src/other.rs").read_text(encoding="utf-8") + "\npub fn m2() -> bool { check_origin(1, 2) }\n"
        _commit(self.repo, {"crates/engine/src/decl.rs": master_decl, "crates/engine/src/other.rs": master_other}, "master caller")
        _git(self.repo, "checkout", "feat/isolated")

        # 1. Refused under CI/GITHUB_ACTIONS.
        with mock.patch.dict(os.environ, {"GITHUB_ACTIONS": "true"}, clear=False):
            ci_rep, ci_rc = pre_merge_advisory.evaluate_pre_merge(
                self.repo, target="master", verified_base=self.base_sha, run_check=True
            )
        self.assertEqual(ci_rc, 2)
        self.assertEqual(ci_rep["status"], "error")
        self.assertIn("CI/GITHUB_ACTIONS", ci_rep["error"])

        # 2. Fake cargo captures isolation env, permissions, same-volume location, and cleanup.
        fake_bin = self.tmp / "fake-bin"
        fake_bin.mkdir()
        capture_file = self.tmp / "cargo-env.json"
        fake_cargo = fake_bin / "cargo"
        fake_cargo.write_text(
            f"#!{sys.executable}\n"
            "import json, os, stat, sys\n"
            "from pathlib import Path\n"
            f"out = Path({str(capture_file)!r})\n"
            "cwd = Path.cwd().resolve()\n"
            "work = cwd.parent\n"
            "payload = {\n"
            "  'argv': sys.argv[1:],\n"
            "  'cwd': str(cwd),\n"
            "  'work_root': str(work),\n"
            "  'work_mode': stat.S_IMODE(os.stat(work).st_mode),\n"
            "  'work_dev': os.stat(work).st_dev,\n"
            "  'CARGO_TARGET_DIR': os.environ.get('CARGO_TARGET_DIR'),\n"
            "  'CARGO_BUILD_BUILD_DIR': os.environ.get('CARGO_BUILD_BUILD_DIR'),\n"
            "  'MARMOT_C_PREBUILT_GENERATED_DIR': os.environ.get('MARMOT_C_PREBUILT_GENERATED_DIR'),\n"
            "  'RUSTC_WRAPPER': os.environ.get('RUSTC_WRAPPER'),\n"
            "}\n"
            "out.write_text(json.dumps(payload), encoding='utf-8')\n",
            encoding="utf-8",
        )
        os.chmod(fake_cargo, 0o755)

        clean_env = {
            **os.environ,
            "PATH": f"{fake_bin}{os.pathsep}{os.environ.get('PATH', '')}",
            "MARMOT_C_PREBUILT_GENERATED_DIR": "/stale/pre-merge/dir",
            "RUSTC_WRAPPER": "sccache",
        }
        clean_env.pop("CI", None)
        clean_env.pop("GITHUB_ACTIONS", None)
        clean_env.pop("MDK_ADVISORY_TMPDIR", None)
        with mock.patch.dict(os.environ, clean_env, clear=True):
            ok_rep, ok_rc = pre_merge_advisory.evaluate_pre_merge(
                self.repo, target="master", verified_base=self.base_sha, run_check=True
            )
        self.assertEqual(ok_rc, 0)
        self.assertEqual(ok_rep["status"], "check_passed")
        captured = json.loads(capture_file.read_text(encoding="utf-8"))
        self.assertEqual(captured["work_mode"], 0o700)
        self.assertEqual(captured["work_dev"], os.stat(self.repo.resolve()).st_dev)
        self.assertTrue(Path(captured["CARGO_TARGET_DIR"]).is_absolute())
        self.assertTrue(Path(captured["CARGO_BUILD_BUILD_DIR"]).is_absolute())
        self.assertTrue(captured["CARGO_TARGET_DIR"].startswith(captured["work_root"]))
        self.assertTrue(captured["CARGO_BUILD_BUILD_DIR"].startswith(captured["work_root"]))
        self.assertIsNone(captured["MARMOT_C_PREBUILT_GENERATED_DIR"])
        self.assertEqual(captured["RUSTC_WRAPPER"], "sccache")
        self.assertFalse(Path(captured["work_root"]).exists(), "ephemeral work_root must be deleted after check")

        # 3. Master advancing during `--run-check` marks result `stale` (rc=2).
        stale_cargo = fake_bin / "cargo"
        stale_cargo.write_text(
            f"#!{sys.executable}\n"
            "import subprocess, sys\n"
            f"repo = {str(self.repo)!r}\n"
            "master = subprocess.check_output(['git', '-C', repo, 'rev-parse', 'master'], text=True).strip()\n"
            "tree = subprocess.check_output(['git', '-C', repo, 'rev-parse', 'master^{tree}'], text=True).strip()\n"
            "new_c = subprocess.check_output(['git', '-C', repo, 'commit-tree', tree, '-p', master, '-m', 'advance master'], text=True).strip()\n"
            "subprocess.check_call(['git', '-C', repo, 'update-ref', 'refs/heads/master', new_c])\n",
            encoding="utf-8",
        )
        os.chmod(stale_cargo, 0o755)
        with mock.patch.dict(os.environ, clean_env, clear=True):
            stale_rep, stale_rc = pre_merge_advisory.evaluate_pre_merge(
                self.repo, target="master", verified_base=self.base_sha, run_check=True
            )
        self.assertEqual(stale_rc, 2)
        self.assertEqual(stale_rep["status"], "stale")
        self.assertTrue(stale_rep["stale"])

        # 4. Timeout returns `error` (rc=2) and tears down sleeping child process group cleanly.
        slow_cargo = fake_bin / "cargo"
        slow_cargo.write_text(f"#!{sys.executable}\nimport time\ntime.sleep(30)\n", encoding="utf-8")
        os.chmod(slow_cargo, 0o755)
        with mock.patch.dict(os.environ, clean_env, clear=True), mock.patch.object(pre_merge_advisory, "CHECK_TIMEOUT_SECS", 0.1):
            to_rep, to_rc = pre_merge_advisory.evaluate_pre_merge(
                self.repo, target="master", verified_base=self.base_sha, run_check=True
            )
        self.assertEqual(to_rc, 2)
        self.assertEqual(to_rep["status"], "error")
        self.assertIn("timed out", to_rep["error"])

    def test_same_volume_tmp_fallback_fetch_and_crate_subset_reporting(self) -> None:
        """Validates same-volume temp fallback/error, bare-remote `--fetch`, and `--crate` unchecked-crate reporting."""
        # A. Same-volume fallback: when gettempdir() has a different st_dev, falls back to root.parent; if neither matches, raises AdvisoryError.
        real_stat = os.stat
        root_resolved = self.repo.resolve()
        fake_other_tmp = self.tmp / "other-fs-tmp"
        fake_other_tmp.mkdir()

        def _fake_stat(path, *args, **kwargs):
            st = real_stat(path, *args, **kwargs)
            if Path(path).resolve() == fake_other_tmp.resolve():
                return mock.Mock(st_dev=st.st_dev + 999, st_mode=st.st_mode)
            return st

        clean_env = {k: v for k, v in os.environ.items() if k != "MDK_ADVISORY_TMPDIR"}
        with mock.patch.dict(os.environ, clean_env, clear=True), mock.patch("tempfile.gettempdir", return_value=str(fake_other_tmp)), mock.patch("os.stat", side_effect=_fake_stat):
            self.assertEqual(pre_merge_advisory._pick_same_volume_tmp(self.repo), root_resolved.parent)

        with mock.patch.dict(os.environ, {**clean_env, "MDK_ADVISORY_TMPDIR": str(fake_other_tmp)}, clear=True), mock.patch("os.stat", side_effect=_fake_stat):
            with self.assertRaises(pre_merge_advisory.AdvisoryError):
                pre_merge_advisory._pick_same_volume_tmp(self.repo)

        # B. Local bare remote `--fetch` + multi-crate `--crate` subset names unchecked hit crates.
        bare = self.tmp / "origin.git"
        _git(self.tmp, "init", "--bare", str(bare))
        _git(self.repo, "remote", "add", "origin", str(bare))
        _git(self.repo, "push", "origin", "master")

        # Create hits in BOTH demo-engine and demo-cli.
        _git(self.repo, "checkout", "-b", "feat/two-crates")
        pr_decl = (self.repo / "crates/engine/src/decl.rs").read_text(encoding="utf-8").replace("b: u32,\n)", "b: u32,\n    c: bool,\n)").replace("a == b", "a == b && c")
        pr_cli = (self.repo / "crates/cli/src/lib.rs").read_text(encoding="utf-8").replace("    // test sep 4\n}", "    // test sep 4\n    #[test]\n    fn extra_t() { assert!(groups_helper(false)); }\n}")
        _commit(self.repo, {"crates/engine/src/decl.rs": pr_decl, "crates/cli/src/lib.rs": pr_cli}, "pr edits two crates")

        _git(self.repo, "checkout", "master")
        m_decl = (self.repo / "crates/engine/src/decl.rs").read_text(encoding="utf-8").replace("v + 1", "v + 4")
        m_other = (self.repo / "crates/engine/src/other.rs").read_text(encoding="utf-8") + "\npub fn m3() -> bool { check_origin(1, 2) }\n"
        m_cli = (self.repo / "crates/cli/src/lib.rs").read_text(encoding="utf-8").replace("groups_helper", "groups_v9")
        _commit(self.repo, {"crates/engine/src/decl.rs": m_decl, "crates/engine/src/other.rs": m_other, "crates/cli/src/lib.rs": m_cli}, "master touches two crates")
        _git(self.repo, "push", "origin", "master")
        _git(self.repo, "checkout", "feat/two-crates")

        fake_bin = self.tmp / "fake-bin-2"
        fake_bin.mkdir()
        (fake_bin / "cargo").write_text(f"#!{sys.executable}\nimport sys\nsys.exit(0)\n", encoding="utf-8")
        os.chmod(fake_bin / "cargo", 0o755)
        run_env = {**os.environ, "PATH": f"{fake_bin}{os.pathsep}{os.environ.get('PATH', '')}"}
        run_env.pop("CI", None)
        run_env.pop("GITHUB_ACTIONS", None)
        with mock.patch.dict(os.environ, run_env, clear=True):
            sub_rep, sub_rc = pre_merge_advisory.evaluate_pre_merge(
                self.repo, target="origin/master", verified_base=self.base_sha, fetch=True, run_check=True, crates=["demo-engine"]
            )
        self.assertEqual(sub_rc, 0)
        self.assertEqual(sub_rep["status"], "check_passed")
        self.assertEqual(sub_rep.get("unchecked_crates"), ["demo-cli"])
        self.assertIn("demo-cli", sub_rep["next_action"])


if __name__ == "__main__":
    unittest.main()
