#!/usr/bin/env python3
"""Self-contained unit and process tests for `scripts/verify_plan.py`.

Uses only Python stdlib and `git` (no Rust builds or local `cargo`/`just` tools required on CI).
"""

from __future__ import annotations

from contextlib import nullcontext
import io
import json
import os
from pathlib import Path
import signal
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parent
sys.path.insert(0, str(SCRIPT_DIR))

import dependents_nextest  # noqa: E402
import morning_digest  # noqa: E402
import verify_plan  # noqa: E402

FEATURES = [
    "wn-cli/test-policy-overrides",
    "marmot-app/test-policy-overrides",
    "marmot-app-tests/test-policy-overrides",
    "marmot-session/test-policy-overrides",
    "cgka-engine/test-policy-overrides",
    "cgka-engine/test-crash-hooks",
]


def _metadata(packages: dict[str, tuple[str, list[str]]], root: str = "/ws") -> dict:
    return {
        "workspace_root": root,
        "packages": [
            {
                "name": name,
                "manifest_path": f"{root}/{rel}/Cargo.toml",
                "dependencies": [{"name": dep} for dep in [*deps, "external-dep"]],
            }
            for name, (rel, deps) in packages.items()
        ],
    }


WORKSPACE = _metadata(
    {
        "cgka-traits": ("crates/traits", []),
        "cgka-engine": ("crates/cgka-engine", ["cgka-traits"]),
        "storage-sqlite": ("crates/storage-sqlite", ["cgka-traits"]),
        "transport-nostr": ("crates/transport-nostr", []),
        "marmot-session": ("crates/marmot-session", ["cgka-engine", "storage-sqlite"]),
        "marmot-app": ("crates/marmot-app", ["marmot-session", "transport-nostr"]),
        "marmot-app-tests": ("crates/marmot-app/tests", ["marmot-app"]),
        "marmot-uniffi": ("crates/marmot-uniffi", ["marmot-app"]),
        "marmot-c": ("crates/marmot-c", ["marmot-uniffi"]),
        "wn-cli": ("crates/cli", ["marmot-app"]),
        "marmot-markdown": ("crates/marmot-markdown", []),
        "cgka-conformance-simulator": ("crates/cgka-conformance-simulator", ["marmot-app"]),
    }
)


def _git(repo: Path, *args: str) -> str:
    return subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, text=True).stdout


def _init_temp_repo(root: Path, *, create_target: bool = True) -> Path:
    repo = root / "repo"
    repo.mkdir()
    _git(repo, "init", "-b", "master")
    _git(repo, "config", "user.name", "Test User")
    _git(repo, "config", "user.email", "test@example.com")
    _git(repo, "config", "commit.gpgsign", "false")
    (repo / ".gitignore").write_text("/target/\n", encoding="utf-8")
    (repo / "Justfile").write_text(f'test-features := "{",".join(FEATURES)}"\n', encoding="utf-8")
    (repo / "crates" / "marmot-app" / "src").mkdir(parents=True)
    (repo / "crates" / "marmot-app" / "src" / "external_signer.rs").write_text(
        "pub fn f() -> u32 { 1 }\n#[cfg(test)]\nmod tests {}\n", encoding="utf-8"
    )
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "base commit")
    _git(repo, "branch", "base-ref")
    (repo / "crates" / "marmot-app" / "src" / "external_signer.rs").write_text(
        "pub fn f() -> u32 { 2 }\n#[cfg(test)]\nmod tests {}\n", encoding="utf-8"
    )
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "app change")
    if create_target:
        (repo / "target").mkdir()
    return repo


def _fake_steps(counter_file: Path, *, step2_code: str | None = None) -> list[dict]:
    def py(step_id: str, extra: str = "") -> list[str]:
        return [sys.executable, "-c", f"open({str(counter_file)!r}, 'a').write({step_id + chr(10)!r})\n{extra}"]

    return [
        {"step_id": "fmt-check", "phase": "check", "rule": "t", "reason": "fmt", "command": py("fmt-check")},
        {
            "step_id": "clippy-default:marmot-app",
            "phase": "build",
            "rule": "t",
            "reason": "clippy",
            "command": [sys.executable, "-c", step2_code] if step2_code is not None else py("clippy-default:marmot-app"),
        },
        {
            "step_id": "dependents-nextest",
            "phase": "test",
            "rule": "t",
            "reason": "tests",
            "command": py("dependents-nextest", "print('Summary [0.1s] 4246 tests run: 4246 passed')\n"),
        },
    ]


class PlannerContractTests(unittest.TestCase):
    def test_common_app_edit_uses_authoritative_whole_commands_and_matches_dependents_nextest(self) -> None:
        files = ["crates/marmot-app/src/external_signer.rs"]
        plan = verify_plan.build_plan(
            root=REPO_ROOT, files=files, metadata=WORKSPACE, features=FEATURES, full=False, base="origin/master"
        )
        self.assertEqual(
            [s["step_id"] for s in plan["steps"]],
            [
                "fmt-check",
                "clippy-default:marmot-app",
                "clippy-all-features:marmot-app",
                "dependents-nextest",
                "smoke-simulator",
                "smoke-cli",
            ],
        )
        by_id = {s["step_id"]: s for s in plan["steps"]}
        self.assertEqual(by_id["dependents-nextest"]["command"], ["just", "dependents-nextest", "--base", "origin/master"])
        preview = by_id["dependents-nextest"]["preview_subcommands"]
        self.assertEqual(preview["check_commands"], dependents_nextest.check_commands(files, WORKSPACE, FEATURES, full=False))
        self.assertEqual(preview["nextest_commands"], dependents_nextest.nextest_commands(files, WORKSPACE, FEATURES, full=False))
        self.assertTrue(preview["needs_c_host_tools"])

        # Both Clippy profiles and both distinct smoke feature sets stay intact.
        self.assertNotIn("--all-features", by_id["clippy-default:marmot-app"]["command"])
        self.assertIn("--all-features", by_id["clippy-all-features:marmot-app"]["command"])
        self.assertNotIn("--features", by_id["smoke-simulator"]["command"])
        self.assertIn("test-policy-overrides", by_id["smoke-cli"]["command"])
        self.assertEqual(plan["additional_gates_not_run"], [])
        self.assertTrue(any(o["owner"] == "external_signer::" for o in plan["indicated_test_owners"]))

        full_plan = verify_plan.build_plan(
            root=REPO_ROOT, files=files, metadata=WORKSPACE, features=FEATURES, full=True, base="origin/canary"
        )
        dep_full = next(s for s in full_plan["steps"] if s["step_id"] == "dependents-nextest")
        self.assertEqual(dep_full["command"], ["just", "dependents-nextest", "--base", "origin/canary", "--full"])

    def test_leaf_and_non_protocol_storage_skip_smokes_and_out_of_scope_gates_are_explicit(self) -> None:
        leaf = verify_plan.build_plan(
            root=REPO_ROOT, files=["crates/marmot-markdown/src/lib.rs"], metadata=WORKSPACE, features=FEATURES, full=False, base="origin/master"
        )
        self.assertNotIn("smoke-simulator", [s["step_id"] for s in leaf["steps"]])

        app_sql = verify_plan.build_plan(
            root=REPO_ROOT, files=["crates/storage-sqlite/src/app/mod.rs"], metadata=WORKSPACE, features=FEATURES, full=False, base="origin/master"
        )
        self.assertNotIn("smoke-simulator", [s["step_id"] for s in app_sql["steps"]])

        proto_sql = verify_plan.build_plan(
            root=REPO_ROOT, files=["crates/storage-sqlite/src/protocol/mod.rs"], metadata=WORKSPACE, features=FEATURES, full=False, base="origin/master"
        )
        self.assertIn("smoke-simulator", [s["step_id"] for s in proto_sql["steps"]])
        self.assertIn("smoke-cli", [s["step_id"] for s in proto_sql["steps"]])

        wide = verify_plan.build_plan(
            root=REPO_ROOT,
            files=[
                "Cargo.lock", "changelog.d/x.md", "formal/liveness/m.tla", "crates/marmot-c/src/lib.rs",
                "crates/cgka-conformance-simulator/src/bin/cgka-policy-casegen.rs",
            ],
            metadata=WORKSPACE,
            features=FEATURES,
            full=False,
            base="origin/master",
        )
        not_run = {g["gate"] for g in wide["additional_gates_not_run"]}
        self.assertTrue({
            "just fast-ci", "just changelog-gate", "just c-parity-gate", "just binding-docs-gate",
            "just tla-liveness tla-liveness-counterexample", "just simulator-smoke", "just tamarin",
        } <= not_run)

        agent_docs = verify_plan.build_plan(
            root=REPO_ROOT,
            files=[".agents/land-change.md", "crates/marmot-app/AGENTS.md"],
            metadata=WORKSPACE,
            features=FEATURES,
            full=False,
            base="origin/master",
        )
        self.assertIn("just agent-rules-gate", {g["gate"] for g in agent_docs["additional_gates_not_run"]})

        sim_only = verify_plan.build_plan(
            root=REPO_ROOT,
            files=["crates/cgka-conformance-simulator/src/lib.rs"],
            metadata=WORKSPACE,
            features=FEATURES,
            full=False,
            base="origin/master",
        )
        self.assertIn("just simulator-smoke", {g["gate"] for g in sim_only["additional_gates_not_run"]})
        self.assertIn("protocol-convergence", {j["id"] for j in sim_only["judgments"]})

    def test_intended_paths_recompute_against_actual_diff_and_read_justfile_features(self) -> None:
        plan = verify_plan.build_plan(
            root=REPO_ROOT,
            files=["crates/marmot-app/src/external_signer.rs", "crates/marmot-markdown/src/lib.rs"],
            metadata=WORKSPACE,
            features=FEATURES,
            full=False,
            base="origin/master",
            intended_paths=["crates/marmot-app/src/external_signer.rs", "crates/marmot-app/src/config.rs"],
        )
        self.assertTrue(plan["path_drift"]["drifted"])
        self.assertEqual(plan["path_drift"]["intended_only"], ["crates/marmot-app/src/config.rs"])
        self.assertEqual(plan["path_drift"]["unexpected_in_diff"], ["crates/marmot-markdown/src/lib.rs"])
        self.assertIn("clippy-default:marmot-markdown", [s["step_id"] for s in plan["steps"]])
        self.assertIn("marmot-app/test-policy-overrides", verify_plan.read_justfile_test_features(REPO_ROOT))


class RunnerRecoveryAndInvalidationTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.repo = _init_temp_repo(self.tmp)
        self.state_dir = self.tmp / "private-state"
        self.counter = self.tmp / "runs.log"

    def _run(
        self,
        *,
        steps: list[dict],
        repo: Path | None = None,
        resume: bool = False,
        require_clean: bool = False,
        wait_running: bool = False,
        task_id: str = "task-1",
        full: bool = False,
        base: str = "base-ref",
        tools_fp: str = "tools-v1",
        env_override: dict[str, str] | None = None,
        additional_gates: list[dict] | None = None,
    ) -> tuple[int, dict]:
        target_repo = repo or self.repo
        fake_plan = {
            "schema_version": verify_plan.SCHEMA_VERSION,
            "base_ref": base,
            "full": full,
            "files": verify_plan.git_changed_files(target_repo, base),
            "raw_changed_crates": ["marmot-app"],
            "direct_test_crates": ["marmot-app"],
            "reverse_dependent_check_crates": [],
            "needs_c_host_tools": False,
            "touches_core_stack": True,
            "indicated_test_owners": [],
            "path_drift": None,
            "steps": steps,
            "additional_gates_not_run": list(additional_gates or []),
            "judgments": [{"id": "final-commit-and-review", "topic": "t", "question": "q", "if_yes": "y", "applies_reason": "r"}],
        }
        buf = io.StringIO()
        env_ctx = mock.patch.dict(os.environ, env_override, clear=False) if env_override is not None else nullcontext()
        with (
            env_ctx,
            mock.patch.object(verify_plan, "cargo_metadata_no_deps", return_value=WORKSPACE),
            mock.patch.object(verify_plan, "build_plan", return_value=fake_plan),
            mock.patch.object(verify_plan, "compute_tools_fingerprint", return_value=tools_fp),
            mock.patch("sys.stdout", buf),
        ):
            rc = verify_plan.execute_plan(
                root=target_repo,
                base=base,
                full=full,
                task_id=task_id,
                state_dir=self.state_dir,
                resume=resume,
                require_clean=require_clean,
                wait_running=wait_running,
                emit_json=True,
            )
        out = buf.getvalue().strip()
        return rc, (json.loads(out) if out else {})

    def test_private_permissions_no_secrets_and_never_attests_final_approval(self) -> None:
        secret = "ghp_SUPER_SECRET_DO_NOT_STORE"
        secret_flag = "--cfg=secret_rustflag_sentinel"
        rc, summary = self._run(
            steps=_fake_steps(self.counter),
            require_clean=True,
            env_override={"GITHUB_TOKEN": secret, "RUSTFLAGS": secret_flag},
            additional_gates=[{"gate": "just fast-ci", "rule": "AGENTS.md", "reason": "test"}],
        )
        self.assertEqual(rc, 0)
        self.assertTrue(summary["all_planned_steps_succeeded"])
        self.assertFalse(summary["final_approval_attested"])
        self.assertEqual(summary["unresolved_judgments"], ["final-commit-and-review"])
        self.assertEqual(len(summary["additional_gates_not_run"]), 1)

        self.assertEqual(stat.S_IMODE(self.state_dir.stat().st_mode), 0o700)
        for path in (
            *self.state_dir.glob("*.json"),
            *self.state_dir.glob("*.jsonl"),
            *(self.state_dir / "steps").glob("*.json"),
            *(self.state_dir / "logs").glob("*.log"),
        ):
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600, str(path))
            text = path.read_text(encoding="utf-8")
            self.assertNotIn(secret, text)
            self.assertNotIn(secret_flag, text)

        parsed = morning_digest.parse_mdk_metrics(summary["metrics"]["mdk_metrics_comment"])
        self.assertIsNotNone(parsed)

        with self.assertRaises(ValueError):
            verify_plan._validate_state_dir_not_tracked(self.repo, self.repo / "unignored-dir")
        verify_plan._validate_state_dir_not_tracked(self.repo, self.repo / "target" / "verify-plan" / "t1")

    def test_resume_binds_exact_commit_and_fails_closed_on_every_invalidation(self) -> None:
        steps = _fake_steps(self.counter)
        self.assertEqual(self._run(steps=steps, resume=False)[0], 0)

        # Identical inputs + unrelated env var -> all 3 skipped.
        self.counter.write_text("")
        rc, summary = self._run(steps=steps, resume=True, env_override={"UNRELATED_VAR": "x"})
        self.assertEqual(rc, 0)
        self.assertEqual(self.counter.read_text().splitlines(), [])
        self.assertTrue(all(r["action"] == "resumed" for r in summary["results"]))

        # Same-tree commit amend changes head_oid -> MUST invalidate (never claim exact commit verified),
        # and running only step 1 on the new commit must not count stale step 2/3 records in metrics.
        _git(self.repo, "commit", "--amend", "-m", "app change amended")
        buf = io.StringIO()
        with (
            mock.patch.object(verify_plan, "cargo_metadata_no_deps", return_value=WORKSPACE),
            mock.patch.object(verify_plan, "build_plan", return_value={
                "schema_version": verify_plan.SCHEMA_VERSION, "base_ref": "base-ref", "full": False,
                "files": verify_plan.git_changed_files(self.repo, "base-ref"), "raw_changed_crates": ["marmot-app"],
                "direct_test_crates": ["marmot-app"], "reverse_dependent_check_crates": [], "needs_c_host_tools": False,
                "touches_core_stack": True, "indicated_test_owners": [], "path_drift": None, "steps": steps,
                "additional_gates_not_run": [], "judgments": [],
            }),
            mock.patch.object(verify_plan, "compute_tools_fingerprint", return_value="tools-v1"),
            mock.patch("sys.stdout", buf),
        ):
            rc_only = verify_plan.execute_plan(
                root=self.repo, base="base-ref", full=False, task_id="task-1", state_dir=self.state_dir,
                resume=True, require_clean=True, wait_running=False, only_steps=["fmt-check"], emit_json=True,
            )
        self.assertEqual(rc_only, 0)
        only_summary = json.loads(buf.getvalue())
        self.assertEqual(only_summary["metrics"]["completed_planned_steps"], 1)
        self.assertFalse(only_summary["metrics"]["all_planned_steps_succeeded"])

        self.counter.write_text("")
        self.assertEqual(self._run(steps=steps, resume=True, require_clean=True)[0], 0)
        self.assertEqual(self.counter.read_text().splitlines(), ["clippy-default:marmot-app", "dependents-nextest"])

        # Relevant env vars (including MDK_*), task_id, --full, tools_fp -> all invalidate.
        for label, kwargs in (
            ("env_rustflags", {"env_override": {"RUSTFLAGS": "-C debuginfo=1"}}),
            ("env_mdk_parallelism", {"env_override": {"MDK_APP_CATCH_UP_PARALLELISM": "2"}}),
            ("task_id", {"task_id": "other-task"}),
            ("full", {"full": True}),
            ("tools", {"tools_fp": "tools-v2"}),
        ):
            with self.subTest(invalidation=label):
                self._run(steps=steps, resume=False)
                self.counter.write_text("")
                self.assertEqual(self._run(steps=steps, resume=True, **kwargs)[0], 0)
                self.assertEqual(len(self.counter.read_text().splitlines()), 3)

        # Missing log, tampered log, symlinked log, corrupt JSON, stale running record -> fail closed.
        self._run(steps=steps, resume=False)
        (self.state_dir / "logs" / "dependents-nextest.log").unlink()
        self.counter.write_text("")
        self.assertEqual(self._run(steps=steps, resume=True)[0], 0)
        self.assertEqual(self.counter.read_text().splitlines(), ["dependents-nextest"])

        (self.state_dir / "logs" / "fmt-check.log").write_text("tampered\n", encoding="utf-8")
        self.counter.write_text("")
        self.assertEqual(self._run(steps=steps, resume=True)[0], 0)
        self.assertEqual(self.counter.read_text().splitlines(), ["fmt-check"])

        fmt_log = self.state_dir / "logs" / "fmt-check.log"
        decoy = self.tmp / "decoy.log"
        decoy.write_bytes(fmt_log.read_bytes())
        fmt_log.unlink()
        fmt_log.symlink_to(decoy)
        fp = json.loads((self.state_dir / "steps" / "fmt-check.json").read_text())["input_fingerprint"]
        self.assertFalse(verify_plan.can_resume_step(state_dir=self.state_dir, task_id="task-1", step=steps[0], expected_fingerprint=fp)[0])
        fmt_log.unlink()

        (self.state_dir / "steps" / "fmt-check.json").write_text("{corrupt", encoding="utf-8")
        self.assertEqual(verify_plan.inspect_step_state(self.state_dir, "fmt-check")["effective_status"], "uncertain")
        self.counter.write_text("")
        self.assertEqual(self._run(steps=steps, resume=True)[0], 0)
        self.assertEqual(self.counter.read_text().splitlines(), ["fmt-check"])

        # Stale `running` (simulated SIGKILL even with nextest summary in log) -> interrupted, re-run.
        nx_rec_path = self.state_dir / "steps" / "dependents-nextest.json"
        rec = json.loads(nx_rec_path.read_text())
        rec["status"] = "running"
        rec["cleanup_confirmed"] = False
        verify_plan._atomic_write_json(nx_rec_path, rec)
        self.assertEqual(verify_plan.inspect_step_state(self.state_dir, "dependents-nextest")["effective_status"], "interrupted")
        self.counter.write_text("")
        self.assertEqual(self._run(steps=steps, resume=True)[0], 0)
        self.assertEqual(self.counter.read_text().splitlines(), ["dependents-nextest"])

        # Untracked file, tracked edit, and moved base ref -> invalidate all steps.
        untracked = self.repo / "crates" / "marmot-app" / "src" / "extra.rs"
        untracked.write_text("// extra\n", encoding="utf-8")
        self.assertEqual(self._run(steps=steps, resume=True, require_clean=True)[0], 2)
        self.counter.write_text("")
        self.assertEqual(self._run(steps=steps, resume=True)[0], 0)
        self.assertEqual(len(self.counter.read_text().splitlines()), 3)
        untracked.unlink()

        self._run(steps=steps, resume=False)
        tracked = self.repo / "crates" / "marmot-app" / "src" / "external_signer.rs"
        tracked.write_text("pub fn f() -> u32 { 99 }\n", encoding="utf-8")
        self.counter.write_text("")
        self.assertEqual(self._run(steps=steps, resume=True)[0], 0)
        self.assertEqual(len(self.counter.read_text().splitlines()), 3)
        _git(self.repo, "checkout", "--", "crates/marmot-app/src/external_signer.rs")

        # Advancing base-ref tip (e.g. sibling worktree `git fetch`) without changing merge-base MUST preserve reuse;
        # rebasing HEAD onto the moved base (new merge-base) MUST invalidate!
        self._run(steps=steps, resume=False)
        _git(self.repo, "checkout", "base-ref")
        (self.repo / "README.md").write_text("moved base\n", encoding="utf-8")
        _git(self.repo, "add", "README.md")
        _git(self.repo, "commit", "-m", "advance base")
        _git(self.repo, "checkout", "master")
        self.counter.write_text("")
        self.assertEqual(self._run(steps=steps, resume=True)[0], 0)
        self.assertEqual(self.counter.read_text().splitlines(), [])

        _git(self.repo, "rebase", "base-ref")
        self.counter.write_text("")
        self.assertEqual(self._run(steps=steps, resume=True)[0], 0)
        self.assertEqual(len(self.counter.read_text().splitlines()), 3)

    def test_reverted_mid_step_edit_is_caught_and_never_leaves_resumable_record(self) -> None:
        tracked = self.repo / "crates" / "marmot-app" / "src" / "external_signer.rs"
        # Edit tracked file AND revert to exact original bytes while step 2 is running!
        revert_tracked_code = (
            "import pathlib\n"
            f"p = pathlib.Path({str(tracked)!r})\n"
            "orig = p.read_bytes()\n"
            "p.write_bytes(orig + b'// transient\\n')\n"
            "p.write_bytes(orig)\n"
        )
        rc, summary = self._run(steps=_fake_steps(self.counter, step2_code=revert_tracked_code), require_clean=True)
        self.assertEqual(rc, 1)
        self.assertTrue(summary["drift_aborted"])
        self.assertEqual(verify_plan.inspect_step_state(self.state_dir, "clippy-default:marmot-app")["effective_status"], "uncertain")

        # Subsequent clean resume MUST re-run step 2 (not trust the drifted record) and run step 3.
        self.counter.write_text("")
        rc2, summary2 = self._run(steps=_fake_steps(self.counter), resume=True, require_clean=True)
        self.assertEqual(rc2, 0)
        self.assertTrue(summary2["all_planned_steps_succeeded"])
        self.assertEqual(self.counter.read_text().splitlines(), ["clippy-default:marmot-app", "dependents-nextest"])

        # Create + delete transient untracked file in subdir during step 2 -> also caught!
        transient_untracked = self.repo / "crates" / "marmot-app" / "src" / "transient_probe.rs"
        revert_untracked_code = (
            "import pathlib\n"
            f"p = pathlib.Path({str(transient_untracked)!r})\n"
            "p.write_text('// transient\\n')\n"
            "p.unlink()\n"
        )
        rc3, summary3 = self._run(steps=_fake_steps(self.counter, step2_code=revert_untracked_code), resume=False, require_clean=True)
        self.assertEqual(rc3, 1)
        self.assertTrue(summary3["drift_aborted"])
        self.assertEqual(verify_plan.inspect_step_state(self.state_dir, "clippy-default:marmot-app")["effective_status"], "uncertain")

    def test_first_target_dir_creation_does_not_trigger_false_drift(self) -> None:
        cold_root = self.tmp / "cold"
        cold_root.mkdir()
        cold_repo = _init_temp_repo(cold_root, create_target=False)
        mkdir_target_code = f"import pathlib; pathlib.Path({str(cold_repo / 'target')!r}).mkdir()\n"
        rc, summary = self._run(repo=cold_repo, steps=_fake_steps(self.counter, step2_code=mkdir_target_code), require_clean=True)
        self.assertEqual(rc, 0)
        self.assertFalse(summary["drift_aborted"])
        self.assertTrue(summary["all_planned_steps_succeeded"])

    def test_interruption_cleanup_resume_and_live_reattach(self) -> None:
        ready = self.tmp / "ready.pid"
        pausing = (
            "import os, pathlib, signal\n"
            f"open({str(self.counter)!r}, 'a').write('clippy-default:marmot-app\\n')\n"
            f"pathlib.Path({str(ready)!r}).write_text(str(os.getpid()))\n"
            "signal.pause()\n"
        )
        steps_pause = _fake_steps(self.counter, step2_code=pausing)
        steps_ok = _fake_steps(self.counter)
        harness = (
            "import pathlib, sys\nfrom unittest import mock\n"
            f"sys.path.insert(0, {str(SCRIPT_DIR)!r})\nimport verify_plan\n"
            f"repo, state_dir, steps = pathlib.Path({str(self.repo)!r}), pathlib.Path({str(self.state_dir)!r}), {steps_pause!r}\n"
            "fake_plan = {'schema_version': verify_plan.SCHEMA_VERSION, 'base_ref': 'base-ref', 'full': False, "
            "'files': verify_plan.git_changed_files(repo, 'base-ref'), 'raw_changed_crates': ['marmot-app'], "
            "'direct_test_crates': ['marmot-app'], 'reverse_dependent_check_crates': [], 'needs_c_host_tools': False, "
            "'touches_core_stack': True, 'indicated_test_owners': [], 'path_drift': None, 'steps': steps, "
            "'additional_gates_not_run': [], 'judgments': []}\n"
            "with mock.patch.object(verify_plan, 'cargo_metadata_no_deps', return_value={}), "
            "mock.patch.object(verify_plan, 'build_plan', return_value=fake_plan), "
            "mock.patch.object(verify_plan, 'compute_tools_fingerprint', return_value='tools-v1'):\n"
            "  sys.exit(verify_plan.execute_plan(root=repo, base='base-ref', full=False, task_id='t-int', "
            "state_dir=state_dir, resume=False, require_clean=True, wait_running=False, emit_json=False))\n"
        )
        with subprocess.Popen([sys.executable, "-c", harness], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as proc:
            try:
                deadline = time.monotonic() + 10.0
                while not ready.is_file() or not ready.read_text().strip():
                    self.assertLess(time.monotonic(), deadline)
                    time.sleep(0.05)
                child_pid = int(ready.read_text().strip())
                self.assertEqual(verify_plan.inspect_step_state(self.state_dir, "clippy-default:marmot-app")["effective_status"], "running")
                self.assertEqual(self._run(steps=steps_ok, resume=True, task_id="t-int", wait_running=False)[0], 2)
                os.kill(proc.pid, signal.SIGTERM)
                proc.communicate(timeout=10)
                self.assertNotEqual(proc.returncode, 0)
                with self.assertRaises(ProcessLookupError):
                    os.kill(child_pid, 0)
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=5)

        self.assertEqual(verify_plan.inspect_step_state(self.state_dir, "fmt-check")["effective_status"], "succeeded")
        self.assertEqual(verify_plan.inspect_step_state(self.state_dir, "clippy-default:marmot-app")["effective_status"], "interrupted")
        self.assertEqual(verify_plan.inspect_step_state(self.state_dir, "dependents-nextest")["effective_status"], "missing")

        self.counter.write_text("")
        rc_res, sum_res = self._run(steps=steps_ok, resume=True, require_clean=True, task_id="t-int")
        self.assertEqual(rc_res, 0)
        self.assertEqual(self.counter.read_text().splitlines(), ["clippy-default:marmot-app", "dependents-nextest"])
        # Interrupted attempt must be preserved in spent totals & retry/interruption counts,
        # while excluded from confirmed passing build_secs!
        self.assertEqual(sum_res["metrics"]["spent"]["interrupted_attempts"], 1)
        self.assertEqual(sum_res["metrics"]["spent"]["retries"], 1)
        self.assertEqual(sum_res["metrics"]["spent"]["resumed_steps"], 1)
        self.assertGreater(sum_res["metrics"]["spent"]["non_passing_wall_secs"], 0.0)
        self.assertGreater(
            sum_res["metrics"]["spent"]["spent_wall_secs"],
            sum_res["metrics"]["spent"]["passing_wall_secs"],
        )

        # Live reattach with `--wait-running` ALONE (resume=False!) waits for live runner and reuses confirmed steps.
        live_state = self.tmp / "live-state"
        live_counter = self.tmp / "live-runs.log"
        live_ready = self.tmp / "live-ready"
        live_go = self.tmp / "live-go"
        gated_steps = _fake_steps(
            live_counter,
            step2_code=(
                "import pathlib, time\n"
                f"open({str(live_counter)!r}, 'a').write('clippy-default:marmot-app\\n')\n"
                f"pathlib.Path({str(live_ready)!r}).write_text('1')\n"
                f"while not pathlib.Path({str(live_go)!r}).exists(): time.sleep(0.05)\n"
            ),
        )
        h_live = harness.replace(repr(str(self.state_dir)), repr(str(live_state))).replace(repr(steps_pause), repr(gated_steps)).replace("'t-int'", "'t-live'")
        # Pass wait_running=True with resume=False (exact flag recommended to users).
        h_wait = h_live.replace("wait_running=False", "wait_running=True").replace("emit_json=False", "emit_json=True")
        with subprocess.Popen([sys.executable, "-c", h_live], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as first:
            try:
                deadline = time.monotonic() + 10.0
                while not live_ready.is_file():
                    self.assertLess(time.monotonic(), deadline)
                    time.sleep(0.05)
                with subprocess.Popen([sys.executable, "-c", h_wait], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as waiter:
                    assert waiter.stderr is not None
                    wait_line = waiter.stderr.readline()
                    self.assertIn("waiting to reattach", wait_line)
                    self.assertIsNone(waiter.poll())
                    live_go.write_text("go")
                    first.communicate(timeout=10)
                    self.assertEqual(first.returncode, 0)
                    w_out, w_err = waiter.communicate(timeout=10)
                    self.assertEqual(waiter.returncode, 0, w_err)
                    w_summary = json.loads(w_out)
                    self.assertTrue(all(r["action"] == "resumed" for r in w_summary["results"]))
            finally:
                if first.poll() is None:
                    first.kill()
                    first.wait(timeout=5)
        self.assertEqual(live_counter.read_text().splitlines(), ["fmt-check", "clippy-default:marmot-app", "dependents-nextest"])

    def test_sigkill_of_runner_keeps_locks_held_until_surviving_child_exits(self) -> None:
        state = self.tmp / "sigkill-state"
        counter = self.tmp / "sigkill-runs.log"
        ready = self.tmp / "sigkill-ready.pid"
        release = self.tmp / "sigkill-release"
        child_code = (
            "import os, pathlib, time\n"
            f"open({str(counter)!r}, 'a').write('clippy-default:marmot-app\\n')\n"
            "print('child-started', flush=True)\n"
            f"pathlib.Path({str(ready)!r}).write_text(str(os.getpid()))\n"
            f"while not pathlib.Path({str(release)!r}).exists(): time.sleep(0.05)\n"
            "print('child-finished', flush=True)\n"
        )
        steps_live = _fake_steps(counter, step2_code=child_code)
        steps_ok = _fake_steps(counter)
        harness = (
            "import pathlib, sys\nfrom unittest import mock\n"
            f"sys.path.insert(0, {str(SCRIPT_DIR)!r})\nimport verify_plan\n"
            f"repo, state_dir, steps = pathlib.Path({str(self.repo)!r}), pathlib.Path({str(state)!r}), {steps_live!r}\n"
            "fake_plan = {'schema_version': verify_plan.SCHEMA_VERSION, 'base_ref': 'base-ref', 'full': False, "
            "'files': verify_plan.git_changed_files(repo, 'base-ref'), 'raw_changed_crates': ['marmot-app'], "
            "'direct_test_crates': ['marmot-app'], 'reverse_dependent_check_crates': [], 'needs_c_host_tools': False, "
            "'touches_core_stack': True, 'indicated_test_owners': [], 'path_drift': None, 'steps': steps, "
            "'additional_gates_not_run': [], 'judgments': []}\n"
            "with mock.patch.object(verify_plan, 'cargo_metadata_no_deps', return_value={}), "
            "mock.patch.object(verify_plan, 'build_plan', return_value=fake_plan), "
            "mock.patch.object(verify_plan, 'compute_tools_fingerprint', return_value='tools-v1'):\n"
            "  sys.exit(verify_plan.execute_plan(root=repo, base='base-ref', full=False, task_id='t-kill', "
            "state_dir=state_dir, resume=False, require_clean=True, wait_running=False, emit_json=False))\n"
        )
        child_pid = None
        with subprocess.Popen([sys.executable, "-c", harness], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as proc:
            try:
                deadline = time.monotonic() + 10.0
                while not ready.is_file() or not ready.read_text().strip():
                    self.assertLess(time.monotonic(), deadline)
                    time.sleep(0.05)
                child_pid = int(ready.read_text().strip())
                # Hard-kill ONLY the runner with SIGKILL while child stays alive!
                os.kill(proc.pid, signal.SIGKILL)
                proc.wait(timeout=10)

                # Locks MUST remain held by the surviving child; no duplicate run or log truncation allowed!
                self.assertEqual(verify_plan.inspect_step_state(state, "clippy-default:marmot-app")["effective_status"], "running")
                self.assertTrue(verify_plan._is_lock_held(state / "run.lock"))
                with (
                    mock.patch.object(verify_plan, "cargo_metadata_no_deps", return_value=WORKSPACE),
                    mock.patch.object(verify_plan, "build_plan", return_value={
                        "schema_version": verify_plan.SCHEMA_VERSION, "base_ref": "base-ref", "full": False,
                        "files": verify_plan.git_changed_files(self.repo, "base-ref"), "raw_changed_crates": ["marmot-app"],
                        "direct_test_crates": ["marmot-app"], "reverse_dependent_check_crates": [], "needs_c_host_tools": False,
                        "touches_core_stack": True, "indicated_test_owners": [], "path_drift": None, "steps": steps_ok,
                        "additional_gates_not_run": [], "judgments": [],
                    }),
                    mock.patch.object(verify_plan, "compute_tools_fingerprint", return_value="tools-v1"),
                    mock.patch("sys.stderr", io.StringIO()),
                ):
                    rc_dup = verify_plan.execute_plan(
                        root=self.repo, base="base-ref", full=False, task_id="t-kill", state_dir=state,
                        resume=True, require_clean=True, wait_running=False, emit_json=True,
                    )
                self.assertEqual(rc_dup, 2)
                self.assertIn("child-started", (state / "logs" / "clippy-default__marmot-app.log").read_text())

                # Releasing the orphan frees locks; step is now classified `interrupted` and re-runs cleanly.
                release.write_text("done")
                deadline2 = time.monotonic() + 10.0
                while verify_plan._is_lock_held(state / "run.lock"):
                    self.assertLess(time.monotonic(), deadline2)
                    time.sleep(0.05)
                self.assertEqual(verify_plan.inspect_step_state(state, "clippy-default:marmot-app")["effective_status"], "interrupted")

                # Before rerun (`_load_all_attempts` path), SIGKILLed step must fail closed on queue & active time too!
                buf_pre_kill = io.StringIO()
                with (
                    mock.patch.object(verify_plan, "compute_tools_fingerprint", return_value="tools-v1"),
                    mock.patch("sys.stdout", buf_pre_kill),
                ):
                    self.assertEqual(
                        verify_plan.main(["metrics", "--root", str(self.repo), "--task", "t-kill", "--state-dir", str(state), "--json"]),
                        0,
                    )
                pre_kill_sum = json.loads(buf_pre_kill.getvalue())
                self.assertIsNone(pre_kill_sum["timing"]["queue_secs"])
                self.assertIsNone(pre_kill_sum["timing"]["active_secs"])

                # Rerunning WITHOUT `--resume` (so step 1 gets a new attempt_id before step 2 is reached!)
                # must still reconcile & preserve step 2's SIGKILLed attempt AND omit incomplete spent totals!
                buf_after = io.StringIO()
                with (
                    mock.patch.object(verify_plan, "cargo_metadata_no_deps", return_value=WORKSPACE),
                    mock.patch.object(verify_plan, "build_plan", return_value={
                        "schema_version": verify_plan.SCHEMA_VERSION, "base_ref": "base-ref", "full": False,
                        "files": verify_plan.git_changed_files(self.repo, "base-ref"), "raw_changed_crates": ["marmot-app"],
                        "direct_test_crates": ["marmot-app"], "reverse_dependent_check_crates": [], "needs_c_host_tools": False,
                        "touches_core_stack": True, "indicated_test_owners": [], "path_drift": None, "steps": steps_ok,
                        "additional_gates_not_run": [], "judgments": [],
                    }),
                    mock.patch.object(verify_plan, "compute_tools_fingerprint", return_value="tools-v1"),
                    mock.patch("sys.stdout", buf_after),
                ):
                    rc_after = verify_plan.execute_plan(
                        root=self.repo, base="base-ref", full=False, task_id="t-kill", state_dir=state,
                        resume=False, require_clean=True, wait_running=False, emit_json=True,
                    )
                self.assertEqual(rc_after, 0)
                after_summary = json.loads(buf_after.getvalue())
                self.assertEqual(after_summary["metrics"]["spent"]["interrupted_attempts"], 1)
                self.assertEqual(after_summary["metrics"]["spent"]["retries"], 1)
                self.assertEqual(after_summary["metrics"]["spent"]["missing_wall_attempts"], 1)
                self.assertFalse(after_summary["metrics"]["spent"]["spent_wall_complete"])
                self.assertIsNone(after_summary["metrics"]["timing"]["queue_secs"])
                self.assertIsNone(after_summary["metrics"]["timing"]["active_secs"])
                self.assertNotIn("queue_secs", after_summary["metrics"]["mdk_metrics"])
                self.assertNotIn("spent_wall_secs", after_summary["metrics"]["mdk_metrics"])
                self.assertNotIn("spent_cpu_secs", after_summary["metrics"]["mdk_metrics"])
            finally:
                if child_pid is not None:
                    try:
                        os.kill(child_pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass

    def test_surviving_nested_session_grandchild_marks_cleanup_unconfirmed(self) -> None:
        orphan_pid_file = self.tmp / "orphan.pid"
        grandchild = (
            "import os, pathlib, signal\n"
            "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
            f"pathlib.Path({str(orphan_pid_file)!r}).write_text(str(os.getpid()))\n"
            "signal.pause()\n"
        )
        spawner = (
            "import subprocess, sys, time, pathlib\n"
            f"subprocess.Popen([sys.executable, '-c', {grandchild!r}], start_new_session=True, close_fds=False)\n"
            f"while not pathlib.Path({str(orphan_pid_file)!r}).is_file(): time.sleep(0.02)\n"
        )
        orphan_pid = None
        try:
            rc, summary = self._run(steps=_fake_steps(self.counter, step2_code=spawner), require_clean=True)
            orphan_pid = int(orphan_pid_file.read_text().strip())
            self.assertEqual(rc, 1)
            rec = json.loads((self.state_dir / "steps" / "clippy-default__marmot-app.json").read_text())
            self.assertFalse(rec["cleanup_confirmed"])
            self.assertEqual(rec["status"], "uncertain")
            self.assertFalse(summary["all_planned_steps_succeeded"])
        finally:
            if orphan_pid is not None:
                try:
                    os.kill(orphan_pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass

    def test_standalone_status_and_metrics_reject_stale_and_mode_mismatched_records(self) -> None:
        steps = _fake_steps(self.counter)
        self.assertEqual(self._run(steps=steps, resume=False, full=False)[0], 0)

        def call_cmd(fn, extra_args: list[str] | None = None) -> dict:
            buf = io.StringIO()
            args = verify_plan.build_parser().parse_args(
                [fn, "--root", str(self.repo), "--task", "task-1", "--state-dir", str(self.state_dir), "--json", *(extra_args or [])]
            )
            with (
                mock.patch.object(verify_plan, "compute_tools_fingerprint", return_value="tools-v1"),
                mock.patch("sys.stdout", buf),
            ):
                args.func(args)
            return json.loads(buf.getvalue())

        # Fresh green fast run -> metrics reports 3/3 succeeded.
        m_ok = call_cmd("metrics")
        self.assertTrue(m_ok["all_planned_steps_succeeded"])
        self.assertEqual(m_ok["completed_planned_steps"], 3)

        # Running `--full --only fmt-check` on the SAME commit must NOT count stale fast-mode records!
        buf = io.StringIO()
        with (
            mock.patch.object(verify_plan, "cargo_metadata_no_deps", return_value=WORKSPACE),
            mock.patch.object(verify_plan, "build_plan", return_value={
                "schema_version": verify_plan.SCHEMA_VERSION, "base_ref": "base-ref", "full": True,
                "files": verify_plan.git_changed_files(self.repo, "base-ref"), "raw_changed_crates": ["marmot-app"],
                "direct_test_crates": ["marmot-app"], "reverse_dependent_check_crates": [], "needs_c_host_tools": False,
                "touches_core_stack": True, "indicated_test_owners": [], "path_drift": None, "steps": steps,
                "additional_gates_not_run": [], "judgments": [],
            }),
            mock.patch.object(verify_plan, "compute_tools_fingerprint", return_value="tools-v1"),
            mock.patch("sys.stdout", buf),
        ):
            self.assertEqual(verify_plan.execute_plan(
                root=self.repo, base="base-ref", full=True, task_id="task-1", state_dir=self.state_dir,
                resume=True, require_clean=True, wait_running=False, only_steps=["fmt-check"], emit_json=True,
            ), 0)
        m_full_partial = call_cmd("metrics")
        self.assertFalse(m_full_partial["all_planned_steps_succeeded"])
        self.assertEqual(m_full_partial["completed_planned_steps"], 1)
        s_full_partial = call_cmd("status")
        fresh_map = {row["step_id"]: row["fresh_for_current_inputs"] for row in s_full_partial["steps"]}
        self.assertEqual(fresh_map, {"fmt-check": True, "clippy-default:marmot-app": False, "dependents-nextest": False})

        # Uncommitted edit after a green run immediately invalidates standalone status & metrics.
        self.assertEqual(self._run(steps=steps, resume=False, full=False)[0], 0)
        self.assertTrue(call_cmd("metrics")["all_planned_steps_succeeded"])
        tracked = self.repo / "crates" / "marmot-app" / "src" / "external_signer.rs"
        tracked.write_text("pub fn f() -> u32 { 1234 }\n", encoding="utf-8")
        m_dirty = call_cmd("metrics")
        self.assertFalse(m_dirty["all_planned_steps_succeeded"])
        self.assertEqual(m_dirty["completed_planned_steps"], 0)
        s_dirty = call_cmd("status")
        self.assertTrue(all(not row["fresh_for_current_inputs"] for row in s_dirty["steps"]))
        _git(self.repo, "checkout", "--", "crates/marmot-app/src/external_signer.rs")

        # Deleting a private log immediately invalidates that step in standalone metrics.
        (self.state_dir / "logs" / "dependents-nextest.log").unlink()
        m_nolog = call_cmd("metrics")
        self.assertFalse(m_nolog["all_planned_steps_succeeded"])
        self.assertEqual(m_nolog["completed_planned_steps"], 2)

    def test_on_spawn_exception_tears_down_child_process_group(self) -> None:
        child_pid_holder: list[int] = []

        def boom(pid: int, _pgid: int) -> None:
            child_pid_holder.append(pid)
            raise RuntimeError("simulated disk full")

        with self.assertRaises(RuntimeError):
            verify_plan._run_process(
                [sys.executable, "-c", "import signal; signal.pause()"],
                cwd=self.repo,
                log_path=self.tmp / "boom.log",
                env=os.environ.copy(),
                on_spawn=boom,
                grace_secs=1.0,
            )
        self.assertEqual(len(child_pid_holder), 1)
        with self.assertRaises(ProcessLookupError):
            os.kill(child_pid_holder[0], 0)

    def test_sighup_nested_with_verify_lock_teardown_nohup_and_abnormal_wrapper_exit(self) -> None:
        # 1. SIGHUP translates to SIGTERM so real `with_verify_lock.run_command` (default close_fds=True)
        #    tears down its nested-session child cleanly before cleanup_confirmed=True is written.
        nested_pid_file = self.tmp / "nested-sighup.pid"
        wrapper_pid_file = self.tmp / "wrapper-sighup.pid"
        nested_child = (
            "import os, pathlib, signal\n"
            f"pathlib.Path({str(nested_pid_file)!r}).write_text(str(os.getpid()))\n"
            "signal.pause()\n"
        )
        wrapper_cmd = [
            sys.executable, "-c",
            (
                "import os, pathlib, sys\n"
                f"sys.path.insert(0, {str(SCRIPT_DIR)!r})\n"
                "import with_verify_lock\n"
                f"pathlib.Path({str(wrapper_pid_file)!r}).write_text(str(os.getpid()))\n"
                f"rc, _ = with_verify_lock.run_command([sys.executable, '-c', {nested_child!r}])\n"
                "sys.exit(rc)\n"
            ),
        ]
        state_hup = self.tmp / "sighup-state"
        steps_hup = [{"step_id": "dependents-nextest", "phase": "test", "rule": "t", "reason": "r", "command": wrapper_cmd}]
        harness_base = (
            "import pathlib, sys\nfrom unittest import mock\n"
            f"sys.path.insert(0, {str(SCRIPT_DIR)!r})\nimport verify_plan\n"
            f"repo, state_dir, steps = pathlib.Path({str(self.repo)!r}), pathlib.Path({str(state_hup)!r}), {steps_hup!r}\n"
            "fake_plan = {'schema_version': verify_plan.SCHEMA_VERSION, 'base_ref': 'base-ref', 'full': False, "
            "'files': verify_plan.git_changed_files(repo, 'base-ref'), 'raw_changed_crates': ['marmot-app'], "
            "'direct_test_crates': ['marmot-app'], 'reverse_dependent_check_crates': [], 'needs_c_host_tools': False, "
            "'touches_core_stack': True, 'indicated_test_owners': [], 'path_drift': None, 'steps': steps, "
            "'additional_gates_not_run': [], 'judgments': []}\n"
            "with mock.patch.object(verify_plan, 'cargo_metadata_no_deps', return_value={}), "
            "mock.patch.object(verify_plan, 'build_plan', return_value=fake_plan), "
            "mock.patch.object(verify_plan, 'compute_tools_fingerprint', return_value='tools-v1'):\n"
            "  sys.exit(verify_plan.execute_plan(root=repo, base='base-ref', full=False, task_id='t-hup', "
            "state_dir=state_dir, resume=False, require_clean=True, wait_running=False, emit_json=False))\n"
        )
        harness = "import signal\nsignal.signal(signal.SIGHUP, signal.SIG_DFL)\n" + harness_base
        nested_pid = None
        with subprocess.Popen([sys.executable, "-c", harness], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as proc:
            try:
                deadline = time.monotonic() + 10.0
                while not nested_pid_file.is_file() or not nested_pid_file.read_text().strip():
                    self.assertLess(time.monotonic(), deadline)
                    time.sleep(0.05)
                nested_pid = int(nested_pid_file.read_text().strip())
                os.kill(proc.pid, signal.SIGHUP)
                proc.communicate(timeout=15)
                self.assertNotEqual(proc.returncode, 0)
                with self.assertRaises(ProcessLookupError):
                    os.kill(nested_pid, 0)
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=5)
                if nested_pid is not None:
                    try:
                        os.kill(nested_pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
        rec_hup = json.loads((state_hup / "steps" / "dependents-nextest.json").read_text())
        self.assertEqual(rec_hup["status"], "interrupted")
        self.assertEqual(rec_hup["signal"], int(signal.SIGHUP))
        self.assertTrue(rec_hup["cleanup_confirmed"])

        # 2. Inherited SIG_IGN for SIGHUP (`nohup`) is preserved: SIGHUP does NOT interrupt the step.
        nohup_ready = self.tmp / "nohup.ready"
        nohup_go = self.tmp / "nohup.go"
        state_nohup = self.tmp / "nohup-state"
        steps_nohup = [{
            "step_id": "dependents-nextest", "phase": "test", "rule": "t", "reason": "r",
            "command": [sys.executable, "-c", (
                f"import pathlib, time\npathlib.Path({str(nohup_ready)!r}).write_text('1')\n"
                f"while not pathlib.Path({str(nohup_go)!r}).exists(): time.sleep(0.05)\n"
            )],
        }]
        h_nohup = (
            "import signal\nsignal.signal(signal.SIGHUP, signal.SIG_IGN)\n"
            + harness_base.replace(repr(str(state_hup)), repr(str(state_nohup))).replace(repr(steps_hup), repr(steps_nohup))
        )
        with subprocess.Popen([sys.executable, "-c", h_nohup], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as proc:
            try:
                deadline = time.monotonic() + 10.0
                while not nohup_ready.is_file():
                    self.assertLess(time.monotonic(), deadline)
                    time.sleep(0.05)
                os.kill(proc.pid, signal.SIGHUP)
                time.sleep(0.2)
                self.assertIsNone(proc.poll())
                nohup_go.write_text("go")
                proc.communicate(timeout=10)
                self.assertEqual(proc.returncode, 0)
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=5)
        self.assertEqual(json.loads((state_nohup / "steps" / "dependents-nextest.json").read_text())["status"], "succeeded")

        # 3. Abnormal outer wrapper termination (SIGKILL of `with_verify_lock.run_command` wrapper)
        #    leaves nested close_fds=True child unverifiable -> runner conservatively sets cleanup_confirmed=False.
        nested_pid_file.unlink()
        wrapper_pid_file.unlink()
        state_abn = self.tmp / "abn-state"
        h_abn = harness.replace(repr(str(state_hup)), repr(str(state_abn)))
        abn_nested_pid = None
        with subprocess.Popen([sys.executable, "-c", h_abn], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as proc:
            try:
                deadline = time.monotonic() + 10.0
                while not (nested_pid_file.is_file() and nested_pid_file.read_text().strip() and wrapper_pid_file.is_file() and wrapper_pid_file.read_text().strip()):
                    self.assertLess(time.monotonic(), deadline)
                    time.sleep(0.05)
                abn_nested_pid = int(nested_pid_file.read_text().strip())
                wrapper_pid = int(wrapper_pid_file.read_text().strip())
                os.kill(wrapper_pid, signal.SIGKILL)
                proc.communicate(timeout=15)
                self.assertNotEqual(proc.returncode, 0)
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=5)
                if abn_nested_pid is not None:
                    try:
                        os.kill(abn_nested_pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
        rec_abn = json.loads((state_abn / "steps" / "dependents-nextest.json").read_text())
        self.assertEqual(rec_abn["status"], "interrupted")
        self.assertFalse(rec_abn["cleanup_confirmed"])

    def test_canceled_retry_queue_and_lifecycle_events_derive_sanitized_v2_metrics(self) -> None:
        # Step 1: run a failing/canceled step 2, then resume with a passing step 2 + step 3 that logs verify-lock wait.
        fail_steps = _fake_steps(self.counter, step2_code="import sys, time; time.sleep(0.05); sys.exit(1)")
        rc_fail, sum_fail = self._run(steps=fail_steps, resume=False, task_id="t-m2")
        self.assertEqual(rc_fail, 1)
        self.assertIsNone(sum_fail["metrics"]["build_secs"])
        self.assertEqual(sum_fail["metrics"]["spent"]["failed_attempts"], 1)
        self.assertGreater(sum_fail["metrics"]["spent"]["non_passing_wall_secs"], 0.0)

        # Resume with passing steps where dependents-nextest prints a verify-lock wait line.
        pass_steps = _fake_steps(self.counter)
        pass_steps[2]["command"] = [
            sys.executable, "-c",
            "import sys, time; print('verify-lock (dependents-nextest): acquired slot 1/4 after 0.03s', file=sys.stderr); time.sleep(0.1)",
        ]
        rc_ok, _ = self._run(steps=pass_steps, resume=True, task_id="t-m2")
        self.assertEqual(rc_ok, 0)

        # Record lifecycle boundaries (plan, concurrent review seats in round 1, merge, cleanup).
        for argv in (
            ["record", "--root", str(self.repo), "--task", "t-m2", "--state-dir", str(self.state_dir),
             "--phase", "plan", "--started-at", "2026-12-31T10:00:00Z", "--finished-at", "2026-12-31T10:01:00Z", "--target-mib", "10"],
            ["record", "--root", str(self.repo), "--task", "t-m2", "--state-dir", str(self.state_dir),
             "--phase", "review", "--round", "1", "--started-at", "2026-12-31T10:02:00Z", "--finished-at", "2026-12-31T10:04:00Z"],
            ["record", "--root", str(self.repo), "--task", "t-m2", "--state-dir", str(self.state_dir),
             "--phase", "review", "--round", "1", "--started-at", "2026-12-31T10:02:30Z", "--finished-at", "2026-12-31T10:04:30Z"],
            ["record", "--root", str(self.repo), "--task", "t-m2", "--state-dir", str(self.state_dir),
             "--phase", "merge", "--started-at", "2026-12-31T10:05:00Z", "--finished-at", "2026-12-31T10:05:20Z", "--target-mib", "250"],
            ["record", "--root", str(self.repo), "--task", "t-m2", "--state-dir", str(self.state_dir),
             "--phase", "cleanup", "--started-at", "2026-12-31T10:05:20Z", "--finished-at", "2026-12-31T10:05:30Z", "--target-mib", "0"],
        ):
            buf_rec = io.StringIO()
            with mock.patch("sys.stdout", buf_rec):
                self.assertEqual(verify_plan.main(argv), 0)

        buf_m = io.StringIO()
        with mock.patch.object(verify_plan, "compute_tools_fingerprint", return_value="tools-v1"), mock.patch("sys.stdout", buf_m):
            self.assertEqual(
                verify_plan.main(["metrics", "--root", str(self.repo), "--task", "t-m2", "--state-dir", str(self.state_dir), "--concurrency", "2", "--json"]),
                0,
            )
        summary = json.loads(buf_m.getvalue())
        self.assertTrue(summary["all_planned_steps_succeeded"])
        self.assertEqual(summary["spent"]["failed_attempts"], 1)
        self.assertEqual(summary["spent"]["retries"], 1)
        self.assertEqual(summary["spent"]["resumed_steps"], 1)
        self.assertEqual(summary["timing"]["review_rounds"], 1)
        # Concurrent review seats [10:02:00..10:04:00] and [10:02:30..10:04:30] merge to 150s (not 240s).
        self.assertEqual(summary["timing"]["review_secs"], 150.0)
        self.assertGreaterEqual(summary["timing"]["overlap_secs"], 90.0)
        self.assertIsNotNone(summary["timing"]["total_secs"])
        self.assertAlmostEqual(summary["timing"]["queue_secs"], 0.03, places=2)
        self.assertEqual(summary["mdk_metrics"]["concurrency"], 2)
        self.assertEqual(summary["mdk_metrics"]["review_rounds"], 1)
        self.assertEqual(summary["mdk_metrics"]["review_secs"], 150)

        # Published comment parses cleanly via morning_digest and leaks no private path or task id.
        comment = summary["mdk_metrics_comment"]
        self.assertNotIn("t-m2", comment)
        self.assertNotIn(str(self.state_dir), comment)
        parsed = morning_digest.parse_mdk_metrics(comment)
        self.assertIsNotNone(parsed)
        assert parsed is not None
        self.assertEqual(parsed["schema"], 2)
        self.assertEqual(parsed["retries"], 1)
        self.assertEqual(parsed["failed_attempts"], 1)

    def test_concurrency_probe_is_read_only_and_never_mutates_parent_permissions(self) -> None:
        cache_dir = self.tmp / "cache-0755"
        cache_dir.mkdir(mode=0o755)
        os.chmod(cache_dir, 0o755)
        lock_file = cache_dir / "mdk-verify.lock"
        lock_file.write_bytes(b"")
        symlink_dir = self.tmp / "cache-symlink"
        symlink_dir.symlink_to(cache_dir)

        with mock.patch.dict(os.environ, {"MDK_VERIFY_LOCK": "1", "MDK_VERIFY_LOCK_PATH": str(lock_file), "MDK_VERIFY_SLOTS": "2"}):
            self.assertIsNone(verify_plan._observe_verify_concurrency())
        self.assertEqual(stat.S_IMODE(cache_dir.stat().st_mode), 0o755)

        # Symlinked parent directory must never raise or mutate permissions.
        with mock.patch.dict(os.environ, {"MDK_VERIFY_LOCK": "1", "MDK_VERIFY_LOCK_PATH": str(symlink_dir / "mdk-verify.lock"), "MDK_VERIFY_SLOTS": "2"}):
            self.assertIsNone(verify_plan._observe_verify_concurrency())
        self.assertEqual(stat.S_IMODE(cache_dir.stat().st_mode), 0o755)

        if sys.platform == "linux" and Path("/proc/locks").is_file() and verify_plan.fcntl is not None:
            fd = os.open(lock_file, os.O_RDWR)
            try:
                verify_plan.fcntl.flock(fd, verify_plan.fcntl.LOCK_EX | verify_plan.fcntl.LOCK_NB)
                st = os.stat(lock_file)
                dev_key = f"{os.major(st.st_dev):02x}:{os.minor(st.st_dev):02x}:{st.st_ino}"
                locks_txt = Path("/proc/locks").read_text(encoding="utf-8", errors="replace")
                if dev_key in locks_txt:  # Skip on filesystems (e.g., btrfs subvolumes) where /proc/locks dev differs from stat().
                    with mock.patch.dict(os.environ, {"MDK_VERIFY_LOCK": "1", "MDK_VERIFY_LOCK_PATH": str(lock_file), "MDK_VERIFY_SLOTS": "2"}):
                        self.assertEqual(verify_plan._observe_verify_concurrency(), 1)
            finally:
                os.close(fd)
            self.assertEqual(stat.S_IMODE(cache_dir.stat().st_mode), 0o755)

    @unittest.skipUnless(sys.platform == "linux", "Linux /proc PSS tree sampling test")
    def test_linux_proc_tree_pss_sampling_measures_child_and_grandchild(self) -> None:
        # Root Python process holds minimal memory while grandchild holds 48 MiB touched private RAM,
        # proving tree traversal actually measures descendants rather than just the root process.
        alloc_code = (
            "import subprocess, sys\n"
            "child = subprocess.Popen([sys.executable, '-c', "
            "'b=bytearray(48*1024*1024); b[::4096]=bytes([2]*(len(b)//4096)); import time; time.sleep(1.2)'])\n"
            "child.wait()\n"
        )
        steps = [{"step_id": "mem-step", "phase": "build", "rule": "t", "reason": "r", "command": [sys.executable, "-c", alloc_code]}]
        rc, summary = self._run(steps=steps, resume=False, task_id="t-pss")
        self.assertEqual(rc, 0)
        res = summary["metrics"]["resources"]
        self.assertEqual(res["mem_metric"], "pss")
        self.assertIsNotNone(res["peak_mem_mib"])
        self.assertGreaterEqual(res["peak_mem_mib"], 40)

    def test_cmd_plan_does_not_fabricate_start_boundary_and_metrics_survives_amend_and_worktree_removal(self) -> None:
        import shutil

        # 1. `cmd_plan` + `record --phase merge` MUST keep `total_secs = None`.
        plan_state = self.tmp / "plan-only-state"
        with (
            mock.patch.object(verify_plan, "cargo_metadata_no_deps", return_value=WORKSPACE),
            mock.patch.object(verify_plan, "compute_tools_fingerprint", return_value="tools-v1"),
            mock.patch("sys.stdout", io.StringIO()),
        ):
            self.assertEqual(
                verify_plan.main(["plan", "--root", str(self.repo), "--base", "base-ref", "--task", "t-plan", "--state-dir", str(plan_state), "--json"]),
                0,
            )
            self.assertEqual(
                verify_plan.main(["record", "--root", str(self.repo), "--task", "t-plan", "--state-dir", str(plan_state),
                                  "--phase", "merge", "--finished-at", "2026-12-31T12:00:00Z"]),
                0,
            )
        buf_p = io.StringIO()
        with mock.patch.object(verify_plan, "compute_tools_fingerprint", return_value="tools-v1"), mock.patch("sys.stdout", buf_p):
            self.assertEqual(
                verify_plan.main(["metrics", "--root", str(self.repo), "--task", "t-plan", "--state-dir", str(plan_state), "--json"]),
                0,
            )
        self.assertIsNone(json.loads(buf_p.getvalue())["timing"]["total_secs"])

        # 2. Run verification in a disposable repo, then:
        #    (a) same-tree trailer amend preserves confirmed metrics in `cmd_metrics` (while `status` stays strict),
        #    (b) `--post-merge` fails closed before a terminal boundary is recorded,
        #    (c) after recording `merge` and deleting the original worktree, `cmd_metrics --post-merge` from
        #        another checkout preserves all confirmed metrics and backfills `total_secs` without changing `local_elapsed_secs`!
        wt_root = self.tmp / "disposable-wt"
        wt_root.mkdir()
        wt_repo = _init_temp_repo(wt_root)
        ext_state = self.tmp / "external-state"
        steps = _fake_steps(self.counter)
        buf_run = io.StringIO()
        with (
            mock.patch.object(verify_plan, "cargo_metadata_no_deps", return_value=WORKSPACE),
            mock.patch.object(verify_plan, "build_plan", return_value={
                "schema_version": verify_plan.SCHEMA_VERSION, "base_ref": "base-ref", "full": False, "workload": "app",
                "files": verify_plan.git_changed_files(wt_repo, "base-ref"), "raw_changed_crates": ["marmot-app"],
                "direct_test_crates": ["marmot-app"], "reverse_dependent_check_crates": [], "needs_c_host_tools": False,
                "touches_core_stack": True, "indicated_test_owners": [], "path_drift": None, "steps": steps,
                "additional_gates_not_run": [], "judgments": [],
            }),
            mock.patch.object(verify_plan, "compute_tools_fingerprint", return_value="tools-v1"),
            mock.patch("sys.stdout", buf_run),
        ):
            self.assertEqual(
                verify_plan.execute_plan(
                    root=wt_repo, base="base-ref", full=False, task_id="t-life", state_dir=ext_state,
                    resume=False, require_clean=True, wait_running=False, emit_json=True,
                ),
                0,
            )

        with mock.patch("sys.stdout", io.StringIO()):
            self.assertEqual(
                verify_plan.main(["record", "--root", str(wt_repo), "--task", "t-life", "--state-dir", str(ext_state),
                                  "--phase", "plan", "--started-at", "2020-01-01T00:00:00Z"]),
                0,
            )
            self.assertEqual(
                verify_plan.main(["record", "--root", str(wt_repo), "--task", "t-life", "--state-dir", str(ext_state),
                                  "--phase", "review", "--round", "1", "--started-at", "2020-01-01T00:10:00Z", "--finished-at", "2020-01-01T00:12:00Z"]),
                0,
            )

        # (a) Same-tree message-only amend (simulating `.agents/land-change.md` §3 trailer amend).
        _git(wt_repo, "commit", "--amend", "-m", "app change\n\nLocal-Checks: test\nRelease-Impact: none")
        buf_am = io.StringIO()
        buf_st = io.StringIO()
        with mock.patch.object(verify_plan, "compute_tools_fingerprint", return_value="tools-v1"):
            with mock.patch("sys.stdout", buf_am):
                self.assertEqual(
                    verify_plan.main(["metrics", "--root", str(wt_repo), "--task", "t-life", "--state-dir", str(ext_state), "--json"]),
                    0,
                )
            with mock.patch("sys.stdout", buf_st):
                self.assertEqual(
                    verify_plan.main(["status", "--root", str(wt_repo), "--task", "t-life", "--state-dir", str(ext_state), "--json"]),
                    0,
                )
        am_metrics = json.loads(buf_am.getvalue())
        self.assertTrue(am_metrics["all_planned_steps_succeeded"])
        self.assertEqual(am_metrics["completed_planned_steps"], 3)
        self.assertIsNotNone(am_metrics["build_secs"])
        self.assertIsNotNone(am_metrics["test_secs"])
        self.assertIsNone(am_metrics["timing"]["total_secs"])
        local_before_merge = am_metrics["timing"]["local_elapsed_secs"]
        self.assertIsNotNone(local_before_merge)
        # `status` stays strictly bound to `head_oid`.
        self.assertTrue(all(not row["fresh_for_current_inputs"] for row in json.loads(buf_st.getvalue())["steps"]))

        # Negative same-tree amend guards:
        # (1) An uncommitted dirty edit on the amended commit MUST invalidate `cmd_metrics`.
        dirty_file = wt_repo / "crates" / "marmot-app" / "src" / "external_signer.rs"
        orig_bytes = dirty_file.read_bytes()
        dirty_file.write_bytes(orig_bytes + b"// dirty\n")
        buf_dirty = io.StringIO()
        with mock.patch.object(verify_plan, "compute_tools_fingerprint", return_value="tools-v1"), mock.patch("sys.stdout", buf_dirty):
            self.assertEqual(
                verify_plan.main(["metrics", "--root", str(wt_repo), "--task", "t-life", "--state-dir", str(ext_state), "--json"]),
                0,
            )
        self.assertEqual(json.loads(buf_dirty.getvalue())["completed_planned_steps"], 0)

        # (2) A content-changing commit (new `head_tree_oid`) MUST invalidate `cmd_metrics`.
        _git(wt_repo, "add", "crates/marmot-app/src/external_signer.rs")
        _git(wt_repo, "commit", "-m", "unverified content edit")
        buf_changed = io.StringIO()
        with mock.patch.object(verify_plan, "compute_tools_fingerprint", return_value="tools-v1"), mock.patch("sys.stdout", buf_changed):
            self.assertEqual(
                verify_plan.main(["metrics", "--root", str(wt_repo), "--task", "t-life", "--state-dir", str(ext_state), "--json"]),
                0,
            )
        self.assertEqual(json.loads(buf_changed.getvalue())["completed_planned_steps"], 0)
        _git(wt_repo, "reset", "--hard", "HEAD~1")

        # (b) `--post-merge` fails closed before any `merge`/`cleanup` event is recorded.
        with mock.patch("sys.stderr", io.StringIO()):
            self.assertEqual(
                verify_plan.main(["metrics", "--root", str(wt_repo), "--task", "t-life", "--state-dir", str(ext_state), "--post-merge"]),
                2,
            )

        # (c) Record `merge` and delete the original worktree, then run `--post-merge` from a different checkout (`self.repo`).
        with mock.patch("sys.stdout", io.StringIO()):
            self.assertEqual(
                verify_plan.main(["record", "--root", str(wt_repo), "--task", "t-life", "--state-dir", str(ext_state),
                                  "--phase", "merge", "--finished-at", "2099-01-01T00:00:00Z"]),
                0,
            )
        shutil.rmtree(wt_repo)
        self.assertFalse(wt_repo.exists())

        buf_pm = io.StringIO()
        with mock.patch("sys.stdout", buf_pm):
            self.assertEqual(
                verify_plan.main(["metrics", "--root", str(self.repo), "--task", "t-life", "--state-dir", str(ext_state), "--post-merge", "--json"]),
                0,
            )
        pm_metrics = json.loads(buf_pm.getvalue())
        self.assertTrue(pm_metrics["all_planned_steps_succeeded"])
        self.assertEqual(pm_metrics["completed_planned_steps"], 3)
        self.assertEqual(pm_metrics["build_secs"], am_metrics["build_secs"])
        self.assertEqual(pm_metrics["test_secs"], am_metrics["test_secs"])
        self.assertIsNotNone(pm_metrics["timing"]["total_secs"])
        self.assertEqual(pm_metrics["timing"]["local_elapsed_secs"], local_before_merge)

        # (d) `--post-merge` MUST reject a saved dirty-tree `plan.json`.
        dirty_plan_path = ext_state / "plan.json"
        dirty_plan = json.loads(dirty_plan_path.read_text(encoding="utf-8"))
        dirty_plan["snapshot"]["working_tree_dirty"] = True
        verify_plan._atomic_write_json(dirty_plan_path, dirty_plan)
        buf_pm_dirty = io.StringIO()
        with mock.patch("sys.stdout", buf_pm_dirty):
            self.assertEqual(
                verify_plan.main(["metrics", "--root", str(self.repo), "--task", "t-life", "--state-dir", str(ext_state), "--post-merge", "--json"]),
                0,
            )
        self.assertEqual(json.loads(buf_pm_dirty.getvalue())["completed_planned_steps"], 0)

    def test_cmd_record_enforces_phase_specific_timestamp_contract(self) -> None:
        rec_state = self.tmp / "record-contract-state"
        base_argv = ["record", "--root", str(self.repo), "--task", "t-rec", "--state-dir", str(rec_state)]

        # Reject bare and one-sided non-boundary phases, plus reversed boundary endpoints,
        # WITHOUT mutating `task_meta.json` or creating `events.jsonl`!
        for bad_args in (
            ["--phase", "review", "--round", "1", "--concurrency", "7", "--tier", "1"],
            ["--phase", "review", "--round", "1", "--finished-at", "2026-12-31T10:30:00Z"],
            ["--phase", "review", "--round", "1", "--started-at", "2026-12-31T10:00:00Z"],
            ["--phase", "verify"],
            ["--phase", "ci"],
            ["--phase", "queue"],
            ["--phase", "plan", "--finished-at", "2026-12-31T10:00:00Z"],
            ["--phase", "edit", "--finished-at", "2026-12-31T10:00:00Z"],
            ["--phase", "merge", "--started-at", "2026-12-31T10:00:00Z"],
            ["--phase", "cleanup", "--started-at", "2026-12-31T10:00:00Z"],
        ):
            with self.subTest(bad_args=bad_args), mock.patch("sys.stderr", io.StringIO()):
                self.assertEqual(verify_plan.main(base_argv + bad_args), 2)
        self.assertFalse((rec_state / "task_meta.json").exists())
        self.assertFalse((rec_state / "events.jsonl").exists())

        # Bare start boundary (`plan`) records start-only marker (no invented 0s duration) with clean metadata.
        buf_plan = io.StringIO()
        with mock.patch("sys.stdout", buf_plan):
            self.assertEqual(verify_plan.main(base_argv + ["--phase", "plan", "--concurrency", "2", "--tier", "0a", "--json"]), 0)
        ev_plan = json.loads(buf_plan.getvalue())
        self.assertIsNotNone(ev_plan["started_epoch"])
        self.assertIsNone(ev_plan["finished_epoch"])
        self.assertIsNone(ev_plan["duration_secs"])

        # Subsequent invalid timestamp call MUST leave existing `task_meta.json` concurrency/tier untouched!
        with mock.patch("sys.stderr", io.StringIO()):
            self.assertEqual(
                verify_plan.main(base_argv + ["--phase", "review", "--started-at", "not-a-ts", "--concurrency", "7", "--tier", "1"]),
                2,
            )
        meta = json.loads((rec_state / "task_meta.json").read_text(encoding="utf-8"))
        self.assertEqual(meta["concurrency"], 2)
        self.assertEqual(meta["tier"], "0a")

        # Bare terminal boundary (`merge`) records finish-only marker (no invented 0s duration) and prints `point marker`.
        buf_merge_txt = io.StringIO()
        with mock.patch("sys.stdout", buf_merge_txt):
            self.assertEqual(verify_plan.main(base_argv + ["--phase", "merge"]), 0)
        self.assertIn("point marker", buf_merge_txt.getvalue())
        self.assertNotIn("Nones", buf_merge_txt.getvalue())

        buf_merge = io.StringIO()
        with mock.patch("sys.stdout", buf_merge):
            self.assertEqual(verify_plan.main(base_argv + ["--phase", "merge", "--json"]), 0)
        ev_merge = json.loads(buf_merge.getvalue())
        self.assertIsNone(ev_merge["started_epoch"])
        self.assertIsNotNone(ev_merge["finished_epoch"])
        self.assertIsNone(ev_merge["duration_secs"])

        # Torn-tail JSONL regression: a partial unterminated line must not corrupt the next appended record.
        torn_path = rec_state / "torn.jsonl"
        torn_path.write_bytes(b'{"truncated": 1')
        os.chmod(torn_path, 0o600)
        verify_plan._append_private_jsonl(torn_path, {"ok": True, "attempt_id": 9})
        self.assertEqual(verify_plan._read_jsonl(torn_path), [{"ok": True, "attempt_id": 9}])

        # Canceled mid-slot-wait log (`waiting...` without `acquired slot`) must return `(None, True)`.
        wait_log = rec_state / "wait.log"
        wait_log.write_text("verify-lock (dependents-nextest): all 4 slot(s) at /tmp/l busy; waiting...\n", encoding="utf-8")
        self.assertEqual(verify_plan._scan_log_queue_secs(wait_log), (None, True))

        # Single `record --phase merge --target-mib 250` followed by `metrics` MUST keep growth/lifetime/GiB-hours None.
        single_t_state = self.tmp / "single-target-state"
        with mock.patch("sys.stdout", io.StringIO()):
            self.assertEqual(
                verify_plan.main(["record", "--root", str(self.repo), "--task", "t-1s", "--state-dir", str(single_t_state),
                                  "--phase", "merge", "--target-mib", "250"]),
                0,
            )
        buf_1s = io.StringIO()
        with mock.patch("sys.stdout", buf_1s):
            self.assertEqual(
                verify_plan.main(["metrics", "--root", str(self.repo), "--task", "t-1s", "--state-dir", str(single_t_state), "--json"]),
                0,
            )
        res_1s = json.loads(buf_1s.getvalue())["resources"]
        self.assertEqual(res_1s["target_peak_mib"], 250.0)
        self.assertIsNone(res_1s["target_growth_mib"])
        self.assertIsNone(res_1s["target_lifetime_secs"])
        self.assertIsNone(res_1s["target_gib_hours"])

        # Real runner cancellation mid-slot-wait (`waiting...` + SIGTERM before `acquired slot`)
        # MUST propagate `queue_unmeasured=True` so `queue_secs` and `active_secs` stay omitted.
        wait_state = self.tmp / "mid-wait-state"
        wait_ready = self.tmp / "mid-wait.ready"
        wait_step_code = (
            "import pathlib, signal, sys\n"
            "print('verify-lock (dependents-nextest): all 4 slot(s) at /tmp/l busy; waiting...', file=sys.stderr, flush=True)\n"
            f"pathlib.Path({str(wait_ready)!r}).write_text('1')\n"
            "signal.pause()\n"
        )
        wait_steps = [{"step_id": "dependents-nextest", "phase": "test", "rule": "t", "reason": "r",
                       "command": [sys.executable, "-c", wait_step_code]}]
        harness_wait = (
            "import pathlib, sys\nfrom unittest import mock\n"
            f"sys.path.insert(0, {str(SCRIPT_DIR)!r})\nimport verify_plan\n"
            f"repo, state_dir, steps = pathlib.Path({str(self.repo)!r}), pathlib.Path({str(wait_state)!r}), {wait_steps!r}\n"
            "fake_plan = {'schema_version': verify_plan.SCHEMA_VERSION, 'base_ref': 'base-ref', 'full': False, 'workload': 'app', "
            "'files': verify_plan.git_changed_files(repo, 'base-ref'), 'raw_changed_crates': ['marmot-app'], "
            "'direct_test_crates': ['marmot-app'], 'reverse_dependent_check_crates': [], 'needs_c_host_tools': False, "
            "'touches_core_stack': True, 'indicated_test_owners': [], 'path_drift': None, 'steps': steps, "
            "'additional_gates_not_run': [], 'judgments': []}\n"
            "with mock.patch.object(verify_plan, 'cargo_metadata_no_deps', return_value={}), "
            "mock.patch.object(verify_plan, 'build_plan', return_value=fake_plan), "
            "mock.patch.object(verify_plan, 'compute_tools_fingerprint', return_value='tools-v1'):\n"
            "  sys.exit(verify_plan.execute_plan(root=repo, base='base-ref', full=False, task_id='t-mw', "
            "state_dir=state_dir, resume=False, require_clean=True, wait_running=False, emit_json=False))\n"
        )
        with subprocess.Popen([sys.executable, "-c", harness_wait], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as proc:
            try:
                deadline = time.monotonic() + 10.0
                while not wait_ready.is_file():
                    self.assertLess(time.monotonic(), deadline)
                    time.sleep(0.05)
                os.kill(proc.pid, signal.SIGTERM)
                proc.communicate(timeout=10)
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=5)
        buf_mw = io.StringIO()
        with mock.patch.object(verify_plan, "compute_tools_fingerprint", return_value="tools-v1"), mock.patch("sys.stdout", buf_mw):
            self.assertEqual(
                verify_plan.main(["metrics", "--root", str(self.repo), "--task", "t-mw", "--state-dir", str(wait_state), "--json"]),
                0,
            )
        mw_sum = json.loads(buf_mw.getvalue())
        self.assertEqual(mw_sum["spent"]["interrupted_attempts"], 1)
        self.assertEqual(mw_sum["spent"]["missing_wall_attempts"], 0)
        self.assertIsNone(mw_sum["timing"]["queue_secs"])
        self.assertIsNone(mw_sum["timing"]["active_secs"])
        self.assertNotIn("queue_secs", mw_sum["mdk_metrics"])
        self.assertNotIn("active_secs", mw_sum["mdk_metrics"])

        # Non-boundary `review` with duration succeeds and records a complete interval.
        buf_rev = io.StringIO()
        with mock.patch("sys.stdout", buf_rev):
            self.assertEqual(verify_plan.main(base_argv + ["--phase", "review", "--round", "1", "--duration-secs", "45", "--json"]), 0)
        ev_rev = json.loads(buf_rev.getvalue())
        self.assertEqual(ev_rev["duration_secs"], 45.0)
        self.assertIsNotNone(ev_rev["started_epoch"])
        self.assertIsNotNone(ev_rev["finished_epoch"])

    def test_crash_between_terminal_step_write_and_attempts_journal_recovers_exactly_once(self) -> None:
        steps = _fake_steps(self.counter)
        real_append = verify_plan._append_private_jsonl
        tripped = {"done": False}

        def fail_first_attempt_append(path: Path, payload: dict) -> None:
            if path.name == "attempts.jsonl" and not tripped["done"]:
                tripped["done"] = True
                raise OSError("simulated crash right after writing steps/<safe>.json")
            real_append(path, payload)

        with mock.patch.object(verify_plan, "_append_private_jsonl", side_effect=fail_first_attempt_append):
            with self.assertRaises(OSError):
                self._run(steps=steps, resume=False, task_id="t-crash-win")

        # `steps/fmt-check.json` has `status == "succeeded"` with attempt_id=1, while `attempts.jsonl` is absent/empty!
        self.assertEqual(verify_plan._read_jsonl(self.state_dir / "attempts.jsonl"), [])
        self.assertEqual(verify_plan.inspect_step_state(self.state_dir, "fmt-check")["effective_status"], "succeeded")

        # If recovery's own journal append fails, the OSError MUST propagate instead of being
        # silently suppressed and overwriting the only surviving step record.
        def fail_recovery_append(path: Path, payload: dict) -> None:
            if path.name == "attempts.jsonl":
                raise OSError("disk full during recovery")
            real_append(path, payload)

        with mock.patch.object(verify_plan, "_append_private_jsonl", side_effect=fail_recovery_append):
            with self.assertRaisesRegex(OSError, "disk full during recovery"):
                self._run(steps=steps, resume=False, task_id="t-crash-win")
        self.assertEqual(verify_plan.inspect_step_state(self.state_dir, "fmt-check")["record"]["attempt_id"], 1)

        # Subsequent non-resume rerun MUST reconcile attempt_id=1 into `attempts.jsonl` exactly once
        # BEFORE allocating new IDs, so total attempts = 1 (reconciled) + 3 (new run) = 4 with unique IDs!
        rc2, summary2 = self._run(steps=steps, resume=False, task_id="t-crash-win")
        self.assertEqual(rc2, 0)
        journal = verify_plan._read_jsonl(self.state_dir / "attempts.jsonl")
        aids = [a["attempt_id"] for a in journal]
        self.assertEqual(len(journal), 4)
        self.assertEqual(len(set(aids)), 4)
        self.assertEqual(summary2["metrics"]["spent"]["total_attempts"], 4)
        self.assertEqual(summary2["metrics"]["spent"]["superseded_attempts"], 1)

    def test_end_to_end_worktree_lifecycle_retries_cancellation_concurrency_and_post_merge(self) -> None:
        """Exercise full #5364 lifecycle with temporary fixtures:
        - Auto branch-scoped external XDG state (no manual --task / --state-dir flags)
        - Concurrent linked git worktrees isolated with zero collision
        - Idempotent `plan --start`, `record --begin/--end/--cancel`, and bare boundary retries
        - Interruption/cancellation + `--resume`, signed same-tree trailer amend, and non-clobbering `plan`
        - Missing evidence preserving `null` unknowns and refusing blind PR edits
        - Local `--body-file` update, worktree removal, and opt-in post-merge `--pr --apply` backfill
          with ownership/state/tree guards, privacy preservation, and idempotent retry (no duplicate edits)
        """
        xdg_home = self.tmp / "xdg-state"
        main_fixture = self.tmp / "main-fixture"
        main_fixture.mkdir()
        main_repo = _init_temp_repo(main_fixture, create_target=False)
        wt_a = self.tmp / "wt-alpha"
        wt_b = self.tmp / "wt-beta"
        _git(main_repo, "worktree", "add", "-b", "fix/app-alpha", str(wt_a), "base-ref")
        _git(main_repo, "worktree", "add", "-b", "fix/app-beta", str(wt_b), "base-ref")

        def _fake_plan_for(repo_dir: Path, steps: list[dict]) -> dict:
            return {
                "schema_version": verify_plan.SCHEMA_VERSION,
                "base_ref": "base-ref",
                "full": False,
                "workload": "app",
                "files": verify_plan.git_changed_files(repo_dir, "base-ref"),
                "raw_changed_crates": ["marmot-app"],
                "direct_test_crates": ["marmot-app"],
                "reverse_dependent_check_crates": [],
                "needs_c_host_tools": False,
                "touches_core_stack": True,
                "indicated_test_owners": [],
                "path_drift": None,
                "steps": steps,
                "additional_gates_not_run": [],
                "judgments": [],
            }

        with (
            mock.patch.dict(os.environ, {"XDG_STATE_HOME": str(xdg_home), "GITHUB_TOKEN": "ghp_DO_NOT_LEAK"}, clear=False),
            mock.patch.object(verify_plan, "cargo_metadata_no_deps", return_value=WORKSPACE),
            mock.patch.object(verify_plan, "compute_tools_fingerprint", return_value="tools-v1"),
        ):
            # 1. Start work in BOTH concurrent worktrees without passing --task or --state-dir.
            buf_pa1, buf_pa2, buf_pb = io.StringIO(), io.StringIO(), io.StringIO()
            with mock.patch("sys.stdout", buf_pa1):
                self.assertEqual(
                    verify_plan.main(["plan", "--root", str(wt_a), "--base", "base-ref", "--start",
                                      "--intended-path", "crates/marmot-app/src/external_signer.rs", "--json"]),
                    0,
                )
            with mock.patch("sys.stdout", buf_pa2):
                self.assertEqual(
                    verify_plan.main(["plan", "--root", str(wt_a), "--base", "base-ref", "--start",
                                      "--intended-path", "crates/marmot-app/src/external_signer.rs", "--json"]),
                    0,
                )
            with mock.patch("sys.stdout", buf_pb):
                self.assertEqual(
                    verify_plan.main(["plan", "--root", str(wt_b), "--base", "base-ref", "--start",
                                      "--intended-path", "crates/marmot-app/src/external_signer.rs", "--json"]),
                    0,
                )
            pa1 = json.loads(buf_pa1.getvalue())
            pa2 = json.loads(buf_pa2.getvalue())
            pb = json.loads(buf_pb.getvalue())
            self.assertTrue(pa1["start_recorded"])
            self.assertFalse(pa2["start_recorded"])  # idempotent retry!
            self.assertEqual(pa1["task_id"], pa2["task_id"])
            self.assertEqual(pa1["state_dir"], pa2["state_dir"])
            self.assertNotEqual(pa1["state_dir"], pb["state_dir"])  # concurrent worktrees isolated!
            state_a = Path(pa1["state_dir"])
            state_b = Path(pb["state_dir"])
            self.assertTrue(state_a.is_relative_to(xdg_home))
            self.assertEqual(stat.S_IMODE(state_a.stat().st_mode), 0o700)
            self.assertEqual(len(verify_plan._read_jsonl(state_a / "events.jsonl")), 1)  # no duplicate plan start!

            # 2. Edit & commit in wt_a (create target/ to verify target growth & post-cleanup lifetime).
            (wt_a / "target").mkdir()
            (wt_a / "target" / "blob.bin").write_bytes(b"x" * (2 * 1024 * 1024))
            (wt_a / "crates" / "marmot-app" / "src" / "external_signer.rs").write_text(
                "pub fn f() -> u32 { 42 }\n#[cfg(test)]\nmod tests {}\n", encoding="utf-8"
            )
            _git(wt_a, "add", ".")
            _git(wt_a, "commit", "-m", "fix(marmot-app): alpha change")

            # Run step 1 + fail step 2, then fix step 2 and `--resume` (no --task / --state-dir needed!).
            counter_a = self.tmp / "counter-a.log"
            fail_steps = _fake_steps(counter_a, step2_code="import sys; sys.exit(1)")
            pass_steps = _fake_steps(counter_a)
            with mock.patch.object(verify_plan, "build_plan", return_value=_fake_plan_for(wt_a, fail_steps)), mock.patch("sys.stdout", io.StringIO()):
                self.assertEqual(verify_plan.main(["run", "--root", str(wt_a), "--base", "base-ref", "--require-clean", "--json"]), 1)
            counter_a.write_text("", encoding="utf-8")
            with mock.patch.object(verify_plan, "build_plan", return_value=_fake_plan_for(wt_a, pass_steps)), mock.patch("sys.stdout", io.StringIO()):
                self.assertEqual(verify_plan.main(["run", "--root", str(wt_a), "--base", "base-ref", "--resume", "--require-clean", "--json"]), 0)
            # Step 1 (`fmt-check`) was resumed, only steps 2 & 3 executed.
            self.assertEqual(counter_a.read_text(encoding="utf-8").splitlines(), ["clippy-default:marmot-app", "dependents-nextest"])

            # 3. Review timing with `--begin` / `--end` / `--cancel` and retry idempotency:
            #    - Cancelled open timer leaves events.jsonl untouched (preserves unknown if never finished).
            #    - Parallel seats (`--key codex`, `--key claude`) in round 1 merge overlap without double-counting.
            #    - Retrying `--begin` or `--end` produces ZERO duplicate records in events.jsonl.
            with mock.patch("sys.stdout", io.StringIO()):
                self.assertEqual(verify_plan.main(["record", "--root", str(wt_a), "--phase", "review", "--round", "9", "--begin"]), 0)
                self.assertEqual(verify_plan.main(["record", "--root", str(wt_a), "--phase", "review", "--round", "9", "--cancel"]), 0)
            with mock.patch("sys.stderr", io.StringIO()):
                self.assertEqual(verify_plan.main(["record", "--root", str(wt_a), "--phase", "review", "--round", "9", "--end"]), 2)

            with mock.patch("sys.stdout", io.StringIO()):
                self.assertEqual(
                    verify_plan.main(["record", "--root", str(wt_a), "--phase", "review", "--round", "1", "--key", "codex",
                                      "--begin", "--started-at", "2026-12-31T10:00:00Z"]),
                    0,
                )
                # Retry `--begin` preserves original start timestamp and does not duplicate.
                self.assertEqual(
                    verify_plan.main(["record", "--root", str(wt_a), "--phase", "review", "--round", "1", "--key", "codex",
                                      "--begin", "--started-at", "2026-12-31T10:00:30Z"]),
                    0,
                )
                self.assertEqual(
                    verify_plan.main(["record", "--root", str(wt_a), "--phase", "review", "--round", "1", "--key", "claude",
                                      "--begin", "--started-at", "2026-12-31T10:00:20Z"]),
                    0,
                )
                self.assertEqual(
                    verify_plan.main(["record", "--root", str(wt_a), "--phase", "review", "--round", "1", "--key", "codex",
                                      "--end", "--finished-at", "2026-12-31T10:01:00Z"]),
                    0,
                )
                # Retry `--end` is idempotent (no duplicate event, exit 0).
                self.assertEqual(
                    verify_plan.main(["record", "--root", str(wt_a), "--phase", "review", "--round", "1", "--key", "codex",
                                      "--end", "--finished-at", "2026-12-31T10:02:00Z"]),
                    0,
                )
                self.assertEqual(
                    verify_plan.main(["record", "--root", str(wt_a), "--phase", "review", "--round", "1", "--key", "claude",
                                      "--end", "--finished-at", "2026-12-31T10:01:20Z"]),
                    0,
                )
            review_evs = [e for e in verify_plan._read_jsonl(state_a / "events.jsonl") if e.get("phase") == "review"]
            self.assertEqual(len(review_evs), 2)

            # 4. Dirty-tree `plan` preview AND signed same-tree trailer amend + `plan --start`
            #    MUST NOT clobber confirmed clean `plan.json` metrics!
            src_a = wt_a / "crates" / "marmot-app" / "src" / "external_signer.rs"
            orig_src_a = src_a.read_bytes()
            src_a.write_bytes(orig_src_a + b"// temporary dirty preview\n")
            with mock.patch("sys.stdout", io.StringIO()):
                self.assertEqual(verify_plan.main(["plan", "--root", str(wt_a), "--base", "base-ref", "--start"]), 0)
            src_a.write_bytes(orig_src_a)
            buf_after_dirty = io.StringIO()
            with mock.patch("sys.stdout", buf_after_dirty):
                self.assertEqual(verify_plan.main(["metrics", "--root", str(wt_a), "--json"]), 0)
            self.assertEqual(json.loads(buf_after_dirty.getvalue())["completed_planned_steps"], 3)

            _git(wt_a, "commit", "--amend", "-m", "fix(marmot-app): alpha change\n\nLocal-Checks: verify_plan\nRelease-Impact: none")
            amended_oid = _git(wt_a, "rev-parse", "HEAD").strip()
            amended_tree_oid = _git(wt_a, "rev-parse", "HEAD^{tree}").strip()
            with mock.patch("sys.stdout", io.StringIO()):
                self.assertEqual(verify_plan.main(["plan", "--root", str(wt_a), "--base", "base-ref", "--start"]), 0)

            # Update a local CRLF PR body file via `--body-file` (preserving CRLF bytes, prose & code fence; idempotent on retry).
            body_file = self.tmp / "pr-body.md"
            body_file.write_bytes(b"## Problem\r\nFixes alpha.\r\n\r\n```md\r\n<!-- mdk-metrics: {\"tier\":\"1\"} -->\r\n```\r\n")
            buf_bf1, buf_bf2 = io.StringIO(), io.StringIO()
            with mock.patch("sys.stdout", buf_bf1):
                self.assertEqual(verify_plan.main(["metrics", "--root", str(wt_a), "--body-file", str(body_file), "--json"]), 0)
            with mock.patch("sys.stdout", buf_bf2):
                self.assertEqual(verify_plan.main(["metrics", "--root", str(wt_a), "--body-file", str(body_file), "--json"]), 0)
            m_pre = json.loads(buf_bf1.getvalue())
            m_pre_retry = json.loads(buf_bf2.getvalue())
            self.assertTrue(m_pre["all_planned_steps_succeeded"])
            self.assertEqual(m_pre["completed_planned_steps"], 3)
            self.assertEqual(m_pre["timing"]["review_rounds"], 1)
            self.assertEqual(m_pre["timing"]["review_secs"], 80.0)  # union of [0..60] & [20..80], not 60+60=120!
            self.assertIsNone(m_pre["timing"]["total_secs"])
            self.assertTrue(m_pre["body_file_update"]["changed"])
            self.assertFalse(m_pre_retry["body_file_update"]["changed"])
            self.assertIsNotNone(m_pre["local_checks"])
            # Byte-level CRLF preservation through CLI `--body-file`.
            body_raw = body_file.read_bytes()
            self.assertIn(b"\r\n", body_raw)
            self.assertNotIn(b"\n", body_raw.replace(b"\r\n", b""))
            # Privacy: neither task_id, branch, state_dir, nor GITHUB_TOKEN ever enters published mdk_metrics or PR body.
            body_text = body_raw.decode("utf-8")
            for forbidden in ("ghp_DO_NOT_LEAK", "fix/app-alpha", str(xdg_home), pa1["task_id"]):
                self.assertNotIn(forbidden, body_text)
                self.assertNotIn(forbidden, m_pre["mdk_metrics_comment"])

            # 5. Record merge before removing worktree (idempotent retry), remove wt_a completely, then finish from main_repo!
            with mock.patch("sys.stdout", io.StringIO()):
                self.assertEqual(verify_plan.main(["record", "--root", str(wt_a), "--phase", "merge", "--measure-target"]), 0)
                self.assertEqual(verify_plan.main(["record", "--root", str(wt_a), "--phase", "merge", "--measure-target"]), 0)
            merge_evs = [e for e in verify_plan._read_jsonl(state_a / "events.jsonl") if e.get("phase") == "merge"]
            self.assertEqual(len(merge_evs), 1)

            _git(main_repo, "worktree", "remove", "--force", str(wt_a))
            self.assertFalse(wt_a.exists())

            # Record cleanup from main_repo using ONLY `--branch fix/app-alpha` (zero manual state-dir!).
            with mock.patch("sys.stdout", io.StringIO()):
                self.assertEqual(
                    verify_plan.main(["record", "--root", str(main_repo), "--branch", "fix/app-alpha", "--phase", "cleanup", "--target-mib", "0"]),
                    0,
                )
                self.assertEqual(
                    verify_plan.main(["record", "--root", str(main_repo), "--branch", "fix/app-alpha", "--phase", "cleanup", "--target-mib", "0"]),
                    0,
                )
            cleanup_evs = [e for e in verify_plan._read_jsonl(state_a / "events.jsonl") if e.get("phase") == "cleanup"]
            self.assertEqual(len(cleanup_evs), 1)

            # 6. Post-merge `--pr` backfill safety & idempotency checks (real fake `gh` executable on PATH!):
            pr_state_file = self.tmp / "fake-pr.json"
            gh_log_file = self.tmp / "fake-gh-calls.jsonl"
            pr_store = {
                "number": 777,
                "url": "https://github.com/marmot-protocol/mdk/pull/777",
                "state": "MERGED",
                "body": body_text,
                "headRefName": "fix/app-alpha",
                "headRefOid": amended_oid,
                "headTreeOid": amended_tree_oid,
                "viewerDidAuthor": True,
            }
            pr_state_file.write_text(json.dumps(pr_store), encoding="utf-8")
            fake_bin = self.tmp / "fake-bin"
            fake_bin.mkdir()
            fake_gh = fake_bin / "gh"
            fake_gh.write_text(
                f"#!{sys.executable}\n"
                "import json, pathlib, stat, sys\n"
                f"state_path = pathlib.Path({str(pr_state_file)!r})\n"
                f"log_path = pathlib.Path({str(gh_log_file)!r})\n"
                "argv = sys.argv[1:]\n"
                "with log_path.open('a', encoding='utf-8') as f: f.write(json.dumps(argv) + '\\n')\n"
                "pr = json.loads(state_path.read_text(encoding='utf-8'))\n"
                "if argv[:2] == ['api', 'graphql']:\n"
                "  assert '-F' in argv and 'owner={owner}' in argv and 'repo={repo}' in argv\n"
                "  tree_oid = pr.get('headTreeOid')\n"
                "  nodes = [{'commit': {'oid': pr['headRefOid'], 'tree': {'oid': tree_oid}}}] if tree_oid else []\n"
                "  resp = {'data': {'repository': {'pullRequest': {\n"
                "    'number': pr['number'], 'url': pr['url'], 'state': pr['state'], 'body': pr['body'],\n"
                "    'headRefName': pr['headRefName'], 'headRefOid': pr['headRefOid'],\n"
                "    'viewerDidAuthor': pr['viewerDidAuthor'], 'commits': {'nodes': nodes}\n"
                "  }}}}\n"
                "  print(json.dumps(resp))\n"
                "  sys.exit(0)\n"
                "if argv[:2] == ['pr', 'edit']:\n"
                "  idx = argv.index('--body-file')\n"
                "  bf = pathlib.Path(argv[idx + 1])\n"
                "  assert stat.S_IMODE(bf.stat().st_mode) == 0o600\n"
                "  pr['body'] = bf.read_bytes().decode('utf-8')\n"
                "  state_path.write_text(json.dumps(pr), encoding='utf-8')\n"
                "  sys.exit(0)\n"
                "sys.stderr.write(f'unexpected gh argv: {argv!r}\\n')\n"
                "sys.exit(2)\n",
                encoding="utf-8",
            )
            fake_gh.chmod(0o700)
            fake_path = f"{fake_bin}{os.pathsep}{os.environ.get('PATH', '')}"

            def _edit_count() -> int:
                if not gh_log_file.is_file():
                    return 0
                return sum(1 for ln in gh_log_file.read_text(encoding="utf-8").splitlines() if json.loads(ln)[:2] == ["pr", "edit"])

            with mock.patch.dict(os.environ, {"PATH": fake_path}, clear=False):
                # (a) Refuse someone else's PR (`viewerDidAuthor=False`).
                pr_state_file.write_text(json.dumps({**pr_store, "viewerDidAuthor": False}), encoding="utf-8")
                with mock.patch("sys.stderr", io.StringIO()), mock.patch("sys.stdout", io.StringIO()):
                    self.assertEqual(
                        verify_plan.main(["metrics", "--root", str(main_repo), "--branch", "fix/app-alpha", "--post-merge", "--pr", "777", "--apply"]),
                        2,
                    )
                self.assertEqual(_edit_count(), 0)

                # (b) Refuse mismatched branch PR.
                pr_state_file.write_text(json.dumps({**pr_store, "headRefName": "fix/other-pr"}), encoding="utf-8")
                with mock.patch("sys.stderr", io.StringIO()), mock.patch("sys.stdout", io.StringIO()):
                    self.assertEqual(
                        verify_plan.main(["metrics", "--root", str(main_repo), "--branch", "fix/app-alpha", "--post-merge", "--pr", "777", "--apply"]),
                        2,
                    )
                self.assertEqual(_edit_count(), 0)

                # (c) Refuse `--post-merge` on an unmerged OPEN PR.
                pr_state_file.write_text(json.dumps({**pr_store, "state": "OPEN"}), encoding="utf-8")
                with mock.patch("sys.stderr", io.StringIO()), mock.patch("sys.stdout", io.StringIO()):
                    self.assertEqual(
                        verify_plan.main(["metrics", "--root", str(main_repo), "--branch", "fix/app-alpha", "--post-merge", "--pr", "777", "--apply"]),
                        2,
                    )
                self.assertEqual(_edit_count(), 0)

                # (c2) Refuse when PR head tree differs from verified plan tree while confirmed steps > 0.
                base_tree = _git(main_repo, "rev-parse", "base-ref^{tree}").strip()
                pr_state_file.write_text(json.dumps({**pr_store, "headTreeOid": base_tree}), encoding="utf-8")
                with mock.patch("sys.stderr", io.StringIO()), mock.patch("sys.stdout", io.StringIO()):
                    self.assertEqual(
                        verify_plan.main(["metrics", "--root", str(main_repo), "--branch", "fix/app-alpha", "--post-merge", "--pr", "777", "--apply"]),
                        2,
                    )
                self.assertEqual(_edit_count(), 0)

                # (c3) Fail CLOSED when PR head commit is missing locally AND GitHub returns no tree OID!
                pr_state_file.write_text(
                    json.dumps({**pr_store, "headRefOid": "0" * 40, "headTreeOid": None}), encoding="utf-8"
                )
                with mock.patch("sys.stderr", io.StringIO()), mock.patch("sys.stdout", io.StringIO()):
                    self.assertEqual(
                        verify_plan.main(["metrics", "--root", str(main_repo), "--branch", "fix/app-alpha", "--post-merge", "--pr", "777", "--apply"]),
                        2,
                    )
                self.assertEqual(_edit_count(), 0)

                # (d) Default `--pr` WITHOUT `--apply` is dry-run:
                #     (d1) When headRefOid is absent locally, GraphQL `headTreeOid` verifies the tree cleanly.
                pr_state_file.write_text(
                    json.dumps({**pr_store, "headRefOid": "f" * 40, "headTreeOid": amended_tree_oid}), encoding="utf-8"
                )
                buf_dry = io.StringIO()
                with mock.patch("sys.stdout", buf_dry):
                    self.assertEqual(
                        verify_plan.main(["metrics", "--root", str(main_repo), "--branch", "fix/app-alpha", "--post-merge", "--pr", "777", "--json"]),
                        0,
                    )
                self.assertEqual(json.loads(buf_dry.getvalue())["pr_update"]["reason"], "dry_run_pass_apply")
                self.assertEqual(_edit_count(), 0)

                #     (d2) When GraphQL omits `headTreeOid`, local `git rev-parse <headRefOid>^{tree}` fallback succeeds.
                pr_state_file.write_text(
                    json.dumps({**pr_store, "headRefOid": amended_oid, "headTreeOid": None}), encoding="utf-8"
                )
                buf_dry_local = io.StringIO()
                with mock.patch("sys.stdout", buf_dry_local):
                    self.assertEqual(
                        verify_plan.main(["metrics", "--root", str(main_repo), "--branch", "fix/app-alpha", "--post-merge", "--pr", "777", "--json"]),
                        0,
                    )
                self.assertEqual(json.loads(buf_dry_local.getvalue())["pr_update"]["reason"], "dry_run_pass_apply")
                self.assertEqual(_edit_count(), 0)

                #     Restore GraphQL `headTreeOid` for authorized `--apply`.
                pr_state_file.write_text(
                    json.dumps({**pr_store, "headRefOid": "f" * 40, "headTreeOid": amended_tree_oid}), encoding="utf-8"
                )

                # (e) Authorized `--apply` updates PR body ONCE via real `gh pr edit --body-file`;
                #     retry sees identical body and makes ZERO external edit calls!
                buf_ap1, buf_ap2 = io.StringIO(), io.StringIO()
                with mock.patch("sys.stdout", buf_ap1):
                    self.assertEqual(
                        verify_plan.main(["metrics", "--root", str(main_repo), "--branch", "fix/app-alpha", "--post-merge", "--pr", "777", "--apply", "--json"]),
                        0,
                    )
                with mock.patch("sys.stdout", buf_ap2):
                    self.assertEqual(
                        verify_plan.main(["metrics", "--root", str(main_repo), "--branch", "fix/app-alpha", "--post-merge", "--pr", "777", "--apply", "--json"]),
                        0,
                    )
                res_ap1 = json.loads(buf_ap1.getvalue())
                res_ap2 = json.loads(buf_ap2.getvalue())
                self.assertEqual(_edit_count(), 1)
                self.assertTrue(res_ap1["pr_update"]["applied"])
                self.assertEqual(res_ap2["pr_update"]["reason"], "already_up_to_date")
                self.assertTrue(res_ap1["all_planned_steps_succeeded"])
                self.assertIsNotNone(res_ap1["timing"]["total_secs"])
                self.assertEqual(res_ap1["timing"]["local_elapsed_secs"], m_pre["timing"]["local_elapsed_secs"])
                updated_pr_body = json.loads(pr_state_file.read_text(encoding="utf-8"))["body"]
                # PR prose, CRLF endings, and code fence preserved verbatim; only one live metrics comment exists.
                self.assertIn("## Problem\r\nFixes alpha.\r\n\r\n```md\r\n<!-- mdk-metrics: {\"tier\":\"1\"} -->\r\n```", updated_pr_body)
                self.assertEqual(updated_pr_body.count("<!-- mdk-metrics:"), 2)  # 1 fence example + 1 live comment

                # (f) Partial evidence loss after PR creation (delete `dependents-nextest.log` while
                #     `fmt-check` and `clippy` remain confirmed) MUST refuse to erase measured `test_secs`!
                nx_log = state_a / "logs" / "dependents-nextest.log"
                nx_log_bytes = nx_log.read_bytes()
                nx_log.unlink()
                try:
                    buf_partial = io.StringIO()
                    with mock.patch("sys.stderr", io.StringIO()), mock.patch("sys.stdout", buf_partial):
                        self.assertEqual(
                            verify_plan.main(["metrics", "--root", str(main_repo), "--branch", "fix/app-alpha", "--post-merge", "--pr", "777", "--apply", "--json"]),
                            2,
                        )
                    partial_res = json.loads(buf_partial.getvalue())
                    self.assertEqual(partial_res["pr_update"]["reason"], "would_erase_measured_metrics")
                    self.assertIn("test_secs", partial_res["pr_update"]["erased_fields"])
                    self.assertEqual(_edit_count(), 1)
                finally:
                    nx_log.write_bytes(nx_log_bytes)
                    nx_log.chmod(0o600)

                # 7. Missing evidence on sibling branch `fix/app-beta` (started, never ran `verify_plan.py run`)
                #    preserves `null` unknowns, never inherits anything from `fix/app-alpha`, and refuses to
                #    erase existing measured `build_secs`/`test_secs` on a PR with `null`, while allowing
                #    append when the PR only mentions a metrics example inside a code fence!
                buf_b = io.StringIO()
                with mock.patch("sys.stdout", buf_b):
                    self.assertEqual(verify_plan.main(["metrics", "--root", str(wt_b), "--json"]), 0)
                m_b = json.loads(buf_b.getvalue())
                self.assertEqual(m_b["completed_planned_steps"], 0)
                self.assertIsNone(m_b["build_secs"])
                self.assertIsNone(m_b["test_secs"])
                self.assertIsNone(m_b["timing"]["review_secs"])
                self.assertIsNone(m_b["timing"]["total_secs"])
                pr_state_file.write_text(
                    json.dumps({
                        **pr_store,
                        "number": 778,
                        "state": "OPEN",
                        "headRefName": "fix/app-beta",
                        "body": '## Beta\n\n<!-- mdk-metrics: {"tier":"0a","build_secs":42,"test_secs":99,"review_rounds":1,"review_secs":null,"total_secs":null} -->\n',
                    }),
                    encoding="utf-8",
                )
                with mock.patch("sys.stderr", io.StringIO()), mock.patch("sys.stdout", io.StringIO()):
                    self.assertEqual(
                        verify_plan.main(["metrics", "--root", str(wt_b), "--pr", "778", "--apply"]),
                        2,
                    )
                self.assertEqual(_edit_count(), 1)
                # PR with ONLY a fenced example (no live standalone comment) MUST NOT trip the overwrite guard!
                pr_state_file.write_text(
                    json.dumps({
                        **pr_store,
                        "number": 779,
                        "state": "OPEN",
                        "headRefName": "fix/app-beta",
                        "body": '## Beta docs\n\n```md\n<!-- mdk-metrics: {"tier":"0a","build_secs":42,"test_secs":99,"review_rounds":1,"review_secs":null,"total_secs":null} -->\n```\n',
                    }),
                    encoding="utf-8",
                )
                buf_fenced_only = io.StringIO()
                with mock.patch("sys.stdout", buf_fenced_only):
                    self.assertEqual(
                        verify_plan.main(["metrics", "--root", str(wt_b), "--pr", "779", "--json"]),
                        0,
                    )
                self.assertEqual(json.loads(buf_fenced_only.getvalue())["pr_update"]["reason"], "dry_run_pass_apply")
                # And completely missing task state refuses `--pr --apply` rather than touching any PR.
                with mock.patch("sys.stderr", io.StringIO()), mock.patch("sys.stdout", io.StringIO()):
                    self.assertEqual(
                        verify_plan.main(["metrics", "--root", str(main_repo), "--branch", "fix/never-started", "--pr", "777", "--apply"]),
                        2,
                    )

            # 8. Duration-only retry at different clock times MUST deduplicate and NOT inflate `review_secs`.
            with mock.patch("time.time", return_value=1_700_000_100.0), mock.patch("sys.stdout", io.StringIO()):
                self.assertEqual(verify_plan.main(["record", "--root", str(wt_b), "--phase", "review", "--round", "1", "--duration-secs", "60"]), 0)
            with mock.patch("time.time", return_value=1_700_000_115.0), mock.patch("sys.stdout", io.StringIO()):
                self.assertEqual(verify_plan.main(["record", "--root", str(wt_b), "--phase", "review", "--round", "1", "--duration-secs", "60"]), 0)
            b_rev_evs = [e for e in verify_plan._read_jsonl(state_b / "events.jsonl") if e.get("phase") == "review"]
            self.assertEqual(len(b_rev_evs), 1)
            buf_b2 = io.StringIO()
            with mock.patch("sys.stdout", buf_b2):
                self.assertEqual(verify_plan.main(["metrics", "--root", str(wt_b), "--json"]), 0)
            self.assertEqual(json.loads(buf_b2.getvalue())["timing"]["review_secs"], 60.0)

            # 9. Reusing a previously merged/cleaned-up branch name for a new commit fails closed on `plan --start`
            #    until `--start --reset` is explicitly passed; `--reset` refuses active `run.lock`, refuses
            #    unowned directories, and never deletes unrelated files!
            wt_reuse = self.tmp / "wt-alpha-reuse"
            _git(main_repo, "worktree", "add", str(wt_reuse), "fix/app-alpha")
            (wt_reuse / "crates" / "marmot-app" / "src" / "external_signer.rs").write_text(
                "pub fn f() -> u32 { 99 }\n#[cfg(test)]\nmod tests {}\n", encoding="utf-8"
            )
            _git(wt_reuse, "add", ".")
            _git(wt_reuse, "commit", "-m", "new task on reused branch")
            with mock.patch("sys.stderr", io.StringIO()), mock.patch("sys.stdout", io.StringIO()):
                self.assertEqual(verify_plan.main(["plan", "--root", str(wt_reuse), "--base", "base-ref", "--start"]), 2)

            # (9a) `--reset` refuses an arbitrary private directory that has unrelated files and no task_meta.json!
            foreign_dir = self.tmp / "foreign-private"
            (foreign_dir / "logs").mkdir(parents=True)
            foreign_dir.chmod(0o700)
            (foreign_dir / "logs" / "unrelated.txt").write_text("do not delete\n", encoding="utf-8")
            with mock.patch("sys.stderr", io.StringIO()), mock.patch("sys.stdout", io.StringIO()):
                self.assertEqual(
                    verify_plan.main(["plan", "--root", str(wt_reuse), "--base", "base-ref", "--state-dir", str(foreign_dir), "--start", "--reset"]),
                    2,
                )
            self.assertTrue((foreign_dir / "logs" / "unrelated.txt").is_file())

            # (9b) `--reset` refuses while `run.lock` is held by an active runner!
            held_fd = verify_plan._open_private_lock(state_a / "run.lock")
            self.assertTrue(verify_plan._try_flock_nb(held_fd))
            try:
                with mock.patch("sys.stderr", io.StringIO()), mock.patch("sys.stdout", io.StringIO()):
                    self.assertEqual(verify_plan.main(["plan", "--root", str(wt_reuse), "--base", "base-ref", "--start", "--reset"]), 2)
                self.assertTrue((state_a / "plan.json").is_file())
            finally:
                verify_plan._release_lock_fd(held_fd)

            # (9c) Authorized `--start --reset` on owned state_a clears verify-plan files while keeping any non-log file!
            keep_file = state_a / "logs" / "user-note.txt"
            keep_file.write_text("keep me\n", encoding="utf-8")
            buf_reset = io.StringIO()
            with mock.patch("sys.stdout", buf_reset):
                self.assertEqual(verify_plan.main(["plan", "--root", str(wt_reuse), "--base", "base-ref", "--start", "--reset", "--json"]), 0)
            self.assertTrue(json.loads(buf_reset.getvalue())["start_recorded"])
            self.assertEqual(len(verify_plan._read_jsonl(state_a / "events.jsonl")), 1)
            self.assertTrue(keep_file.is_file())
            self.assertEqual(list((state_a / "logs").glob("*.log")), [])
            _git(main_repo, "worktree", "remove", "--force", str(wt_reuse))

            # 10. Remote URL normalization agrees across SCP SSH, `ssh://`, and HTTPS forms.
            norm_urls = {
                verify_plan._normalize_remote_url(u)
                for u in (
                    "git@github.com:marmot-protocol/mdk.git",
                    "ssh://git@github.com/marmot-protocol/mdk.git",
                    "ssh://git@github.com:22/marmot-protocol/mdk",
                    "https://github.com/marmot-protocol/mdk.git",
                    "https://token@github.com/marmot-protocol/mdk/",
                )
            }
            self.assertEqual(norm_urls, {"github.com/marmot-protocol/mdk"})

            _git(main_repo, "worktree", "remove", "--force", str(wt_b))


if __name__ == "__main__":
    unittest.main()
