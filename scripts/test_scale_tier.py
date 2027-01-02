#!/usr/bin/env python3
"""Unit tests for scripts/scale_tier.py."""

from __future__ import annotations

import io
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
import unittest
from unittest import mock

SCRIPTS_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPTS_DIR))

import scale_tier  # noqa: E402


class ScaleTierLaneSelectionTests(unittest.TestCase):
    def test_default_lanes_exclude_strfry_and_cover_all_self_contained_tiers(self) -> None:
        lanes = scale_tier.resolve_lanes(None)
        self.assertEqual(
            tuple(lane.name for lane in lanes),
            ("pq-wire-sizes", "recovery-proofs", "large-account", "process-kills"),
        )
        self.assertEqual(lanes, scale_tier.resolve_lanes(["default"]))

    def test_all_and_deduplication_and_unknown_lane(self) -> None:
        all_lanes = scale_tier.resolve_lanes(["all"])
        self.assertEqual(
            tuple(lane.name for lane in all_lanes),
            (
                "pq-wire-sizes",
                "recovery-proofs",
                "large-account",
                "process-kills",
                "strfry-scale",
            ),
        )
        deduped = scale_tier.resolve_lanes(["pq-wire-sizes", "process-kills", "pq-wire-sizes"])
        self.assertEqual(tuple(lane.name for lane in deduped), ("pq-wire-sizes", "process-kills"))
        with self.assertRaisesRegex(ValueError, "unknown lane"):
            scale_tier.resolve_lanes(["does-not-exist"])


class ScaleTierCommandAndValidationTests(unittest.TestCase):
    def test_nextest_commands_fail_closed_and_support_verify_lock(self) -> None:
        large_account = scale_tier.LANES_BY_NAME["large-account"]
        startup_step = large_account.steps[1]
        cmd = scale_tier.build_nextest_run_cmd(
            startup_step,
            use_verify_lock=True,
        )
        self.assertIn("scripts/with_verify_lock.py", cmd)
        self.assertIn("--release", cmd)
        self.assertIn("--locked", cmd)
        self.assertIn("--retries", cmd)
        self.assertEqual(cmd[cmd.index("--retries") + 1], "0")
        self.assertIn("--run-ignored", cmd)
        self.assertIn("ignored-only", cmd)
        self.assertIn("--no-tests", cmd)
        self.assertIn("fail", cmd)
        self.assertIn("--test-threads", cmd)
        self.assertEqual(cmd[cmd.index("--test-threads") + 1], "1")
        self.assertIn("--success-output", cmd)
        self.assertEqual(cmd[cmd.index("--success-output") + 1], "immediate")
        history = "test(=startup_scaling::startup_retained_history)"
        self.assertEqual(cmd[cmd.index("-E") + 1], f"test(/^startup_scaling::/) - {history}")
        self.assertEqual(large_account.steps[-1].filter_expr, history)

    def test_heavy_proof_kill_and_strfry_lanes_use_release_single_thread_no_retries(self) -> None:
        for lane_name in ("recovery-proofs", "large-account", "process-kills", "strfry-scale"):
            lane = scale_tier.LANES_BY_NAME[lane_name]
            for step in lane.steps:
                with self.subTest(lane=lane_name, step=step.name):
                    self.assertTrue(step.release)
                    self.assertEqual(step.test_threads, 1)
                    cmd = scale_tier.build_nextest_run_cmd(step)
                    self.assertIn("--release", cmd)
                    self.assertIn("--retries", cmd)
                    self.assertEqual(cmd[cmd.index("--retries") + 1], "0")
                    self.assertEqual(cmd[cmd.index("--test-threads") + 1], "1")
        build_cmd = scale_tier.build_conformance_node_cmd(release=True)
        self.assertIn("--release", build_cmd)
        self.assertEqual(
            scale_tier.conformance_node_binary_path(Path("/tmp/repo"), release=True).parent.name,
            "release",
        )

    def test_only_the_legacy_comparison_step_enables_debug_assertions(self) -> None:
        for lane in scale_tier.LANES:
            for step in lane.steps:
                with self.subTest(lane=lane.name, step=step.name):
                    overrides = [
                        f"profile.release.package.{name}.debug-assertions=true"
                        for name in ("cgka-engine", "cgka-conformance-simulator")
                        if step.name == "cross-route-process-soaks"
                    ]
                    for cmd in (
                        scale_tier.build_nextest_run_cmd(step),
                        scale_tier.build_nextest_list_cmd(step),
                    ):
                        self.assertEqual(
                            [cmd[i + 1] for i, arg in enumerate(cmd) if arg == "--config"],
                            overrides,
                        )

    def test_strfry_url_and_member_count_validation(self) -> None:
        self.assertEqual(
            scale_tier.validate_strfry_url("ws://127.0.0.1:7777"),
            "ws://127.0.0.1:7777",
        )
        for bad in (
            "wss://127.0.0.1:7777",
            "ws://localhost:7777",
            "ws://example.com:7777",
            "ws://127.0.0.1",
            "ws://user:pass@127.0.0.1:7777",
            "ws://127.0.0.1:7777?token=1",
        ):
            with self.subTest(url=bad), self.assertRaises(ValueError):
                scale_tier.validate_strfry_url(bad)

        self.assertEqual(scale_tier.parse_strfry_members("25, 50, 25, 200"), (25, 50, 200))
        for bad in ("", "24", "201", "abc"):
            with self.subTest(members=bad), self.assertRaises(ValueError):
                scale_tier.parse_strfry_members(bad)

    def test_extract_matched_tests_filters_only_matching_entries(self) -> None:
        sample = {
            "rust-suites": {
                "marmot-app": {
                    "testcases": {
                        "tests::pq_wire_sizes::pq_wire_sizes_match_the_fixture_at_every_roster": {
                            "filter-match": {"status": "matches"},
                        },
                        "tests::other": {
                            "filter-match": {"status": "mismatch"},
                        },
                    }
                }
            }
        }
        self.assertEqual(
            scale_tier.extract_matched_tests(sample),
            {"tests::pq_wire_sizes::pq_wire_sizes_match_the_fixture_at_every_roster"},
        )


class ScaleTierExecutionAndPrivacyTests(unittest.TestCase):
    def test_dry_run_writes_private_summary_and_zero_test_invocations(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "summary-out"
            args = scale_tier.parse_args(["--dry-run", "--out", str(out_dir)])
            with mock.patch("sys.stdout", new=io.StringIO()):
                summary = scale_tier.run_lanes(scale_tier.resolve_lanes(args.lane), args=args)
            self.assertEqual(summary["status"], "dry-run")
            self.assertEqual(summary["schema_version"], scale_tier.SCHEMA_VERSION)
            self.assertEqual(
                summary["lanes"],
                ["pq-wire-sizes", "recovery-proofs", "large-account", "process-kills"],
            )
            self.assertEqual(len(summary["steps"]), 8)
            summary_path = out_dir / "summary.v1.json"
            self.assertTrue(summary_path.is_file())
            self.assertEqual(stat.S_IMODE(out_dir.stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(summary_path.stat().st_mode), 0o600)
            # Overwriting a looser pre-existing file still enforces 0600 even under a permissive umask.
            os.chmod(summary_path, 0o644)
            with mock.patch("sys.stdout", new=io.StringIO()):
                scale_tier.run_lanes(scale_tier.resolve_lanes(args.lane), args=args)
            self.assertEqual(stat.S_IMODE(summary_path.stat().st_mode), 0o600)
            disk = json.loads(summary_path.read_text(encoding="utf-8"))
            self.assertEqual(disk["status"], "dry-run")

    def test_all_lanes_prevalidates_strfry_url_before_running_earlier_lanes(self) -> None:
        args = scale_tier.parse_args(["--lane", "all"])
        with (
            mock.patch.object(scale_tier, "_run_command") as run_mock,
            self.assertRaisesRegex(ValueError, "strfry-scale requires --strfry-url"),
        ):
            scale_tier.run_lanes(scale_tier.resolve_lanes(args.lane), args=args)
        run_mock.assert_not_called()

    def test_continue_on_error_vs_fail_fast(self) -> None:
        lanes = scale_tier.resolve_lanes(["large-account"])
        call_count = 0

        def fake_run(cmd, *, cwd, env, log_path, dry_run):
            nonlocal call_count
            call_count += 1
            return (1 if call_count == 1 else 0), 0.1

        with (
            mock.patch.object(scale_tier, "_run_command", side_effect=fake_run),
            mock.patch("sys.stdout", new=io.StringIO()),
        ):
            args_fast = scale_tier.parse_args(["--lane", "large-account"])
            summary_fast = scale_tier.run_lanes(lanes, args=args_fast)
            self.assertEqual(summary_fast["status"], "failed")
            self.assertEqual(len(summary_fast["steps"]), 1)

            call_count = 0
            args_cont = scale_tier.parse_args(["--lane", "large-account", "--continue-on-error"])
            summary_cont = scale_tier.run_lanes(lanes, args=args_cont)
            self.assertEqual(summary_cont["status"], "failed")
            self.assertEqual(
                [row["step"] for row in summary_cont["steps"]],
                [
                    "large-account-send",
                    "startup-scaling",
                    "create-direct-message-scaling",
                    "startup-retained-history",
                ],
            )
            self.assertEqual(
                [row["status"] for row in summary_cont["steps"]],
                ["failed", "passed", "passed", "passed"],
            )

    def test_verify_selectors_forwards_cargo_target_dir_and_pager(self) -> None:
        step = scale_tier.LANES_BY_NAME["pq-wire-sizes"].steps[0]
        fake_stdout = json.dumps({
            "rust-suites": {
                "marmot-app": {
                    "testcases": {
                        step.expected_tests[0]: {"filter-match": {"status": "matches"}},
                    }
                }
            }
        })
        completed = mock.Mock(returncode=0, stdout=fake_stdout, stderr="")
        with (
            mock.patch.object(scale_tier.subprocess, "run", return_value=completed) as run_mock,
            mock.patch("sys.stdout", new=io.StringIO()),
        ):
            errors = scale_tier.verify_selectors(
                scale_tier.resolve_lanes(["pq-wire-sizes"]),
                scale_tier.REPO_ROOT,
                cargo_target_dir=Path("/var/cache/mdk-scale-tier"),
            )
        self.assertEqual(errors, [])
        called_env = run_mock.call_args.kwargs["env"]
        self.assertEqual(called_env["CARGO_TARGET_DIR"], "/var/cache/mdk-scale-tier")
        self.assertEqual(called_env["PAGER"], "cat")

    def test_strfry_scale_isolates_account_homes_and_copies_only_validated_milestones(self) -> None:
        observed_artifact_dirs: list[Path] = []
        observed_node_bins: list[str] = []
        seen_cmds: list[list[str]] = []

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target_dir = root / "target"
            node_bin = scale_tier.conformance_node_binary_path(root, cargo_target_dir=target_dir)

            def fake_run(cmd, *, cwd, env, log_path, dry_run):
                seen_cmds.append(cmd)
                if cmd == scale_tier.build_conformance_node_cmd(release=True):
                    node_bin.parent.mkdir(parents=True, exist_ok=True)
                    node_bin.write_bytes(b"fake-bin")
                    return 0, 0.1
                if "MDK_STRFRY_APP_ARTIFACTS" in env:
                    observed_node_bins.append(env["MDK_APP_PROCESS_NODE"])
                    art = Path(env["MDK_STRFRY_APP_ARTIFACTS"])
                    observed_artifact_dirs.append(art)
                    art.mkdir(parents=True, exist_ok=True)
                    secret = art / "member-000" / "secret.json"
                    secret.parent.mkdir(parents=True, exist_ok=True)
                    secret.write_text('{"nsec":"secret"}', encoding="utf-8")
                    (art / "milestone-complete.json").write_text(
                        json.dumps({"stage": "complete", "members": 25, "elapsed_ms": 123}),
                        encoding="utf-8",
                    )
                return 0, 0.2

            out_dir = root / "out"
            args = scale_tier.parse_args([
                "--lane", "strfry-scale",
                "--strfry-url", "ws://127.0.0.1:7777",
                "--strfry-members", "25",
                "--strfry-restart-cmd", "echo restarted",
                "--cargo-target-dir", str(target_dir),
                "--out", str(out_dir),
            ])
            with (
                mock.patch.object(scale_tier, "_run_command", side_effect=fake_run),
                mock.patch("sys.stdout", new=io.StringIO()),
            ):
                summary = scale_tier.run_lanes(
                    scale_tier.resolve_lanes(args.lane), args=args, repo_root=root
                )

            self.assertEqual(summary["status"], "passed")
            # build-conformance-node + create + restart + resume
            self.assertEqual(len(summary["steps"]), 4)
            self.assertEqual(seen_cmds[0], scale_tier.build_conformance_node_cmd(release=True))
            self.assertEqual(node_bin.parent.name, "release")
            self.assertEqual(observed_node_bins, [str(node_bin), str(node_bin)])
            self.assertEqual(len(observed_artifact_dirs), 2)
            # Both create and resume shared the same temp dir, which was removed after completion.
            self.assertEqual(observed_artifact_dirs[0], observed_artifact_dirs[1])
            self.assertFalse(observed_artifact_dirs[0].exists())
            self.assertNotIn(out_dir.resolve(), observed_artifact_dirs[0].resolve().parents)

            # Only sanitized milestone JSON entered out_dir; never secret.json.
            self.assertTrue((out_dir / "strfry-milestones-25" / "milestone-complete.json").is_file())
            self.assertEqual(list(out_dir.rglob("secret.json")), [])


if __name__ == "__main__":
    unittest.main()
