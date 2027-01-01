#!/usr/bin/env python3
"""Unit tests for `scripts/dependents_nextest.py`, the land-change dependent-suite selection."""

from __future__ import annotations

from contextlib import contextmanager
import fcntl
import io
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR))

import dependents_nextest  # noqa: E402
from dependents_nextest import TEST_FILTER, nextest_commands  # noqa: E402


def nextest_command(files: list[str], metadata: dict, features: list[str], *, full: bool = True) -> list[str] | None:
    """The workspace-suite command (the first one), or `None` when nothing is selected."""
    commands = nextest_commands(files, metadata, features, full=full)
    return commands[0] if commands else None

FEATURES = ["wn-cli/test-policy-overrides", "cgka-engine/test-policy-overrides", "cgka-engine/test-crash-hooks"]


def metadata(packages: dict[str, tuple[str, list[str]]]) -> dict:
    """Build minimal `cargo metadata --no-deps` output: name -> (directory, workspace dependencies)."""
    root = "/ws"
    return {
        "workspace_root": root,
        "packages": [
            {
                "name": name,
                "manifest_path": f"{root}/{d}/Cargo.toml",
                "dependencies": [{"name": dep} for dep in [*deps, "a-crate-from-the-registry"]],
            }
            for name, (d, deps) in packages.items()
        ],
    }


# A slice of the real graph. The regressions that broke master on 2026-11-26/27 all failed
# in `marmot-session` or `marmot-app` suites that the authors' local checks never ran.
WORKSPACE = metadata(
    {
        "cgka-engine": ("crates/cgka-engine", []),
        "transport-nostr": ("crates/transport-nostr", []),
        "marmot-session": ("crates/marmot-session", ["cgka-engine"]),
        "marmot-app": ("crates/marmot-app", ["marmot-session", "transport-nostr"]),
        "wn-cli": ("crates/cli", ["marmot-app"]),
        "cgka-conformance-simulator": ("crates/cgka-conformance-simulator", ["marmot-app"]),
        "convergence-campaign-runner": ("crates/convergence-campaign-runner", ["cgka-conformance-simulator"]),
        "marmot-fuzz": ("fuzz", ["transport-nostr", "marmot-app"]),
        "marmot-markdown": ("crates/marmot-markdown", []),
        "marmot-app-tests": ("crates/marmot-app/tests", []),
    }
)


def packages(command: list[str]) -> list[str]:
    return [command[i + 1] for i, arg in enumerate(command) if arg == "-p"]


def features(command: list[str]) -> list[str]:
    listed = command[command.index("--features") + 1] if "--features" in command else ""
    return [feature for feature in listed.split(",") if feature]


def justfile_test_features() -> list[str]:
    justfile = (SCRIPT_DIR.parent / "Justfile").read_text(encoding="utf-8")
    line = next(l for l in justfile.splitlines() if l.startswith("test-features :="))
    return line.split('"', 2)[1].split(",")


@contextmanager
def fake_test_tmpdir(_label: str):
    yield {"env": {"TMPDIR": "/in-memory"}}


class DependentsNextestTests(unittest.TestCase):
    def test_c_build_inputs_run_workspace_c_tests(self):
        graph = metadata({
            "marmot-c-bindgen": ("crates/marmot-c-bindgen", []),
            "marmot-c": ("crates/marmot-c", []),
        })
        for path, expected in (
            ("crates/marmot-c-bindgen/src/main.rs", ["marmot-c", "marmot-c-bindgen"]),
            ("scripts/check_c_binding_parity.py", ["marmot-c"]),
            ("scripts/c_record_parity.py", ["marmot-c"]),
            ("crates/marmot-c/tests/c_abi/main.rs", ["marmot-c"]),
        ):
            with self.subTest(path=path):
                command, = nextest_commands([path], graph, FEATURES, full=True)
                self.assertEqual(packages(command), expected)

    def test_a_lower_crate_change_runs_every_crate_that_depends_on_it(self):
        # #3814 changed `transport-nostr` and broke `marmot-app` tests; local checks ran
        # only `transport-nostr`.
        command = nextest_command(["crates/transport-nostr/src/lib.rs"], WORKSPACE, FEATURES, full=True)
        self.assertEqual(
            packages(command),
            ["convergence-campaign-runner", "marmot-app", "marmot-fuzz", "transport-nostr", "wn-cli"],
        )
        self.assertEqual(command[-2:], ["-E", TEST_FILTER])

    def test_a_change_reaching_wn_cli_also_runs_its_cli_journeys(self):
        # #3819 changed `marmot-app` and broke `wn-cli`'s CLI e2e suite, which the workspace
        # run leaves out (CI runs it as its own job so it cannot starve the unit tests).
        commands = nextest_commands(["crates/marmot-session/src/runtime.rs"], WORKSPACE, FEATURES, full=True)
        self.assertEqual(len(commands), 2)
        self.assertEqual(
            commands[1],
            ["cargo", "nextest", "run", "--locked", "--profile", "ci", "--no-fail-fast", "-p", "wn-cli",
             "--features", "wn-cli/test-policy-overrides", "--test", "cli"],
        )
        self.assertEqual(len(nextest_commands(["crates/cgka-engine/src/lib.rs"], metadata(
            {"cgka-engine": ("crates/cgka-engine", [])}), FEATURES, full=True)), 1)

    def test_canary_features_are_kept_only_where_cargo_accepts_them(self):
        # Cargo rejects `pkg/feature` unless `pkg` is selected or a direct dependency of one.
        session = nextest_command(["crates/marmot-session/src/runtime.rs"], WORKSPACE, FEATURES, full=True)
        self.assertEqual(
            packages(session),
            ["convergence-campaign-runner", "marmot-app", "marmot-fuzz", "marmot-session", "wn-cli"],
        )
        self.assertEqual(features(session), FEATURES)
        nostr = nextest_command(["crates/transport-nostr/src/lib.rs"], WORKSPACE, FEATURES, full=True)
        self.assertEqual(features(nostr), ["wn-cli/test-policy-overrides"])
        markdown = nextest_command(["crates/marmot-markdown/src/lib.rs"], WORKSPACE, FEATURES, full=True)
        self.assertNotIn("--features", markdown)

    def test_public_configuration_runs_for_production_and_test_edits(self):
        graph = metadata({
            "marmot-app": ("crates/marmot-app", []),
            "marmot-app-tests": ("crates/marmot-app/tests", ["marmot-app"]),
        })
        integration = "crates/marmot-app/tests/app/configuration.rs"
        for owner in ("config", "deployment", "notifications"):
            source = f"crates/marmot-app/src/{owner}.rs"
            for files in ([source], [integration], [source, integration]):
                for full in (False, True):
                    with self.subTest(files=files, full=full):
                        commands = nextest_commands(files, graph, justfile_test_features(), full=full)
                        runs = [cmd for cmd in commands if "marmot-app-tests" in packages(cmd)]
                        self.assertEqual(len(runs), 1)
                        self.assertIn("marmot-app-tests/test-policy-overrides", features(runs[0]))
                        if files == [source] and not full:
                            self.assertEqual(packages(commands[0]), ["marmot-app"])
                            self.assertEqual(runs[0][-4:], ["--test", "app", "-E", "test(/^configuration::/)"])
                        else:
                            self.assertNotIn("--test", runs[0])
                            self.assertEqual(packages(runs[0]), sorted(
                                ["marmot-app-tests"] + (["marmot-app"] if source in files else [])
                            ))

    def test_a_nested_crate_change_belongs_to_the_innermost_crate(self):
        command = nextest_command(["crates/marmot-app/tests/app/main.rs"], WORKSPACE, FEATURES, full=True)
        self.assertEqual(packages(command), ["marmot-app-tests"])

    def test_shared_build_inputs_select_the_whole_workspace_except_the_simulator(self):
        for shared in ("Cargo.lock", "Cargo.toml", ".cargo/config.toml", "rust-toolchain.toml", ".config/nextest.toml"):
            with self.subTest(shared=shared):
                command = nextest_command([shared], WORKSPACE, FEATURES, full=True)
                self.assertNotIn("cgka-conformance-simulator", packages(command))
                self.assertEqual(len(packages(command)), 9)

    def test_docs_and_non_crate_changes_select_nothing(self):
        for files in (["crates/marmot-app/AGENTS.md"], ["scripts/dependents_nextest.py"], ["docs/x.md"]):
            with self.subTest(files=files):
                self.assertIsNone(nextest_command(files, WORKSPACE, FEATURES, full=True))

    def test_executable_markdown_fixtures_select_their_crate(self):
        # `marmot-markdown`'s golden tests parse these `.md` files; skipping them as docs
        # would let a broken fixture through.
        command = nextest_command(["crates/marmot-markdown/tests/golden/kitchen_sink.md"], WORKSPACE, FEATURES, full=True)
        self.assertEqual(packages(command), ["marmot-markdown"])

    def test_a_simulator_only_change_checks_its_reverse_dependents(self):
        # `convergence-campaign-runner` depends on `cgka-conformance-simulator`: fast mode
        # still cargo-checks the runner, and full mode runs its nextest suite.
        checks = dependents_nextest.check_commands(
            ["crates/cgka-conformance-simulator/src/lib.rs"], WORKSPACE, FEATURES, full=False
        )
        self.assertEqual(len(checks), 1)
        self.assertEqual(packages(checks[0]), ["convergence-campaign-runner"])
        self.assertIsNone(nextest_command(["crates/cgka-conformance-simulator/src/lib.rs"], WORKSPACE, FEATURES, full=False))
        full_cmd = nextest_command(["crates/cgka-conformance-simulator/src/lib.rs"], WORKSPACE, FEATURES, full=True)
        self.assertEqual(packages(full_cmd), ["convergence-campaign-runner"])
        # A simulator with no reverse dependents selects nothing.
        solo = metadata({"cgka-conformance-simulator": ("crates/cgka-conformance-simulator", [])})
        self.assertEqual(dependents_nextest.check_commands(["crates/cgka-conformance-simulator/src/lib.rs"], solo, FEATURES), [])
        self.assertIsNone(nextest_command(["crates/cgka-conformance-simulator/src/lib.rs"], solo, FEATURES, full=True))

    def test_main_does_not_acquire_verify_lock_when_printing_or_empty(self):
        events: list[str] = []

        @contextmanager
        def fake_lock(label: str):
            events.append(f"lock:{label}")
            yield

        with (
            mock.patch.dict(sys.modules, {"with_verify_lock": mock.Mock(acquire_verify_lock=fake_lock)}),
            mock.patch("dependents_nextest.git_changed_files", return_value=["docs/x.md"]),
            mock.patch("dependents_nextest.subprocess.run") as run_mock,
            mock.patch("sys.stdout", new_callable=io.StringIO),
        ):
            run_mock.return_value = mock.Mock(stdout=json.dumps(WORKSPACE), returncode=0)
            self.assertEqual(dependents_nextest.main(["--base", "origin/master"]), 0)
            self.assertEqual(events, [])
            self.assertEqual(run_mock.call_count, 1)

        with (
            mock.patch.dict(sys.modules, {"with_verify_lock": mock.Mock(acquire_verify_lock=fake_lock)}),
            mock.patch("dependents_nextest.git_changed_files", return_value=["crates/transport-nostr/src/lib.rs"]),
            mock.patch("dependents_nextest.subprocess.run") as run_mock,
            mock.patch("sys.stdout", new_callable=io.StringIO),
        ):
            run_mock.return_value = mock.Mock(stdout=json.dumps(WORKSPACE), returncode=0)
            self.assertEqual(dependents_nextest.main(["--base", "origin/master", "--print"]), 0)
            self.assertEqual(events, [])
            self.assertEqual(run_mock.call_count, 1)

    def test_build_command_compiles_the_same_targets_without_running(self):
        command = nextest_commands(["crates/cli/src/main.rs"], WORKSPACE, FEATURES, full=True)[-1]
        build = dependents_nextest.build_command(command)
        self.assertEqual(build[:7], ["nice", "-n", "10", "cargo", "nextest", "run", "--no-run"])
        self.assertNotIn("-E", build)
        self.assertNotIn("--no-fail-fast", build)
        self.assertEqual(build[7:], [arg for arg in command[3:] if arg != "--no-fail-fast"])

        filtered = nextest_command(["crates/marmot-session/src/runtime.rs"], WORKSPACE, FEATURES, full=True)
        self.assertNotIn(TEST_FILTER, dependents_nextest.build_command(filtered))

    def test_main_builds_before_taking_the_verify_lock(self):
        events: list[str] = []

        @contextmanager
        def fake_lock(label: str):
            events.append(f"enter:{label}")
            try:
                yield
            finally:
                events.append(f"exit:{label}")

        def fake_run_command(cmd, cwd=None, env=None):
            if "check" in cmd:
                events.append("check:dependents")
            else:
                events.append(("build:" if "--no-run" in cmd else "run:") + cmd[cmd.index("nextest") + 2])
            if env is not None:
                events[-1] += " in " + env["TMPDIR"]
            return 0, None

        with (
            mock.patch.dict(
                sys.modules,
                {
                    "with_verify_lock": mock.Mock(
                        acquire_verify_lock=fake_lock, run_command=fake_run_command, test_tmpdir=fake_test_tmpdir
                    )
                },
            ),
            mock.patch("dependents_nextest.git_changed_files", return_value=["crates/marmot-session/src/runtime.rs"]),
            mock.patch(
                "dependents_nextest.subprocess.run",
                return_value=mock.Mock(stdout=json.dumps(WORKSPACE), returncode=0),
            ),
            mock.patch("sys.stdout", new_callable=io.StringIO),
        ):
            self.assertEqual(
                dependents_nextest.main(["--base", "origin/master", "--features", ",".join(FEATURES), "--full"]),
                0,
            )

        self.assertEqual(
            events,
            [
                "build:--no-run",
                "build:--no-run",
                "enter:dependents-nextest",
                "run:--locked in /in-memory",
                "run:--locked in /in-memory",
                "exit:dependents-nextest",
            ],
        )

        # Fast mode (default): checks reverse dependents before building & running only direct crate tests.
        events.clear()
        with (
            mock.patch.dict(
                sys.modules,
                {
                    "with_verify_lock": mock.Mock(
                        acquire_verify_lock=fake_lock, run_command=fake_run_command, test_tmpdir=fake_test_tmpdir
                    )
                },
            ),
            mock.patch("dependents_nextest.git_changed_files", return_value=["crates/marmot-session/src/runtime.rs"]),
            mock.patch(
                "dependents_nextest.subprocess.run",
                return_value=mock.Mock(stdout=json.dumps(WORKSPACE), returncode=0),
            ),
            mock.patch("sys.stdout", new_callable=io.StringIO),
        ):
            self.assertEqual(
                dependents_nextest.main(["origin/canary", "--features", ",".join(FEATURES)]),
                0,
            )

        self.assertEqual(
            events,
            [
                "check:dependents",
                "build:--no-run",
                "enter:dependents-nextest",
                "run:--locked in /in-memory",
                "exit:dependents-nextest",
            ],
        )

    def test_fast_mode_checks_dependents_and_tests_only_direct_crates(self):
        checks = dependents_nextest.check_commands(
            ["crates/transport-nostr/src/lib.rs"], WORKSPACE, FEATURES, full=False
        )
        self.assertEqual(len(checks), 1)
        self.assertEqual(
            checks[0][:9],
            ["nice", "-n", "10", "cargo", "check", "--locked", "--lib", "--bins", "--tests"],
        )
        # Fast-mode reverse-dependent checks exclude offline fuzz/campaign harnesses
        # and stay on default features so Cargo reuses clippy's warmed artifacts.
        self.assertEqual(packages(checks[0]), ["marmot-app", "wn-cli"])
        self.assertEqual(features(checks[0]), [])

        commands = nextest_commands(["crates/transport-nostr/src/lib.rs"], WORKSPACE, FEATURES, full=False)
        self.assertEqual(len(commands), 1)
        self.assertEqual(packages(commands[0]), ["transport-nostr"])
        self.assertEqual(features(commands[0]), [])

        # Directly editing a harness still runs its own nextest suite in fast mode.
        fuzz_cmds = nextest_commands(["fuzz/src/lib.rs"], WORKSPACE, FEATURES, full=False)
        self.assertEqual(packages(fuzz_cmds[0]), ["marmot-fuzz"])
        runner_cmds = nextest_commands(["crates/convergence-campaign-runner/src/lib.rs"], WORKSPACE, FEATURES, full=False)
        self.assertEqual(packages(runner_cmds[0]), ["convergence-campaign-runner"])

        # Shared build inputs select all workspace crates directly, so fast mode still tests the whole workspace.
        self.assertEqual(dependents_nextest.check_commands(["Cargo.lock"], WORKSPACE, FEATURES, full=False), [])
        shared_cmds = nextest_commands(["Cargo.lock"], WORKSPACE, FEATURES, full=False)
        self.assertEqual(len(packages(shared_cmds[0])), 9)
        self.assertEqual(len(shared_cmds), 2)
        self.assertEqual(shared_cmds[0][-2:], ["-E", TEST_FILTER])

    def test_fast_mode_skips_unrelated_slow_marmot_app_tests_and_reenables_on_owning_paths(self):
        # Unrelated `marmot-app` edit skips all 6 slow timer/serialized/num-cpus groups in fast mode.
        unrelated = nextest_command(["crates/marmot-app/src/external_signer.rs"], WORKSPACE, FEATURES, full=False)
        self.assertIsNotNone(unrelated)
        assert unrelated is not None
        self.assertEqual(unrelated[-2], "-E")
        expr = unrelated[-1]
        self.assertTrue(expr.startswith(f"{TEST_FILTER} & not (package(marmot-app) & ("))
        self.assertIn("selective_history_tests::late_commit", expr)
        self.assertIn("three_linked_devices_converge_after_competing_edits_and_a_durable_reopen", expr)
        self.assertIn("blossom_upload_allows_continuous_slow_body_ingest", expr)

        # Touching `media/` or `account_worker/attachments.rs` re-enables the attachment/media slow group
        # while keeping unrelated slow groups excluded.
        for path in (
            "crates/marmot-app/src/media/blossom.rs",
            "crates/marmot-app/src/runtime/account_worker/attachments.rs",
        ):
            with self.subTest(path=path):
                cmd = nextest_command([path], WORKSPACE, FEATURES, full=False)
                assert cmd is not None
                cmd_expr = cmd[-1]
                self.assertNotIn("blossom_upload_allows_continuous_slow_body_ingest", cmd_expr)
                self.assertNotIn("attachment_body_idle_deadline_releases_global_capacity_and_retries", cmd_expr)
                self.assertIn("three_linked_devices_converge_after_competing_edits_and_a_durable_reopen", cmd_expr)

        # Touching `account_worker.rs` re-enables all account-worker/sync/recovery slow groups, leaving only
        # device-pairing and media excluded.
        worker_cmd = nextest_command(["crates/marmot-app/src/runtime/account_worker.rs"], WORKSPACE, FEATURES, full=False)
        assert worker_cmd is not None
        worker_expr = worker_cmd[-1]
        self.assertNotIn("selective_history_tests::late_commit", worker_expr)
        self.assertNotIn("overdue_secondary_groups_", worker_expr)
        self.assertNotIn("auto_rejoin_keeps_history", worker_expr)
        self.assertNotIn("a_refused_delivery_stays_fetchable_through_the_catch_up_drain", worker_expr)
        self.assertIn("three_linked_devices_converge_after_competing_edits_and_a_durable_reopen", worker_expr)
        self.assertIn("blossom_upload_allows_continuous_slow_body_ingest", worker_expr)

        # `--full` never skips slow `marmot-app` tests.
        full_cmd = nextest_command(["crates/marmot-app/src/external_signer.rs"], WORKSPACE, FEATURES, full=True)
        assert full_cmd is not None
        self.assertEqual(full_cmd[-2:], ["-E", TEST_FILTER])

        # Non-`marmot-app` crates keep the plain `TEST_FILTER`.
        other_cmd = nextest_command(["crates/transport-nostr/src/lib.rs"], WORKSPACE, FEATURES, full=False)
        assert other_cmd is not None
        self.assertEqual(other_cmd[-2:], ["-E", TEST_FILTER])

        # Every owning path prefix referenced by `FAST_MODE_SLOW_APP_TESTS` must exist in the repo.
        repo_root = SCRIPT_DIR.parent
        for _predicate, prefixes in dependents_nextest.FAST_MODE_SLOW_APP_TESTS:
            for prefix in prefixes:
                self.assertTrue((repo_root / prefix).exists(), f"stale owning path prefix: {prefix}")

    def test_fast_mode_promotes_immediate_dependents_for_testless_crates(self):
        graph = metadata({
            "marmot-uniffi-macros": ("crates/marmot-uniffi-macros", []),
            "marmot-ffi-runtime": ("crates/marmot-ffi-runtime", []),
            "marmot-uniffi": ("crates/marmot-uniffi", ["marmot-uniffi-macros"]),
            "marmot-c": ("crates/marmot-c", ["marmot-ffi-runtime", "marmot-uniffi"]),
        })
        macro_cmds = nextest_commands(["crates/marmot-uniffi-macros/src/lib.rs"], graph, FEATURES, full=False)
        self.assertEqual(packages(macro_cmds[0]), ["marmot-uniffi", "marmot-uniffi-macros"])
        macro_checks = dependents_nextest.check_commands(["crates/marmot-uniffi-macros/src/lib.rs"], graph, FEATURES, full=False)
        self.assertEqual(packages(macro_checks[0]), ["marmot-c"])

        ffi_cmds = nextest_commands(["crates/marmot-ffi-runtime/src/lib.rs"], graph, FEATURES, full=False)
        self.assertEqual(packages(ffi_cmds[0]), ["marmot-c", "marmot-ffi-runtime"])
        self.assertEqual(dependents_nextest.check_commands(["crates/marmot-ffi-runtime/src/lib.rs"], graph, FEATURES, full=False), [])

    def test_justfile_test_features_preserve_policy_overrides_in_fast_mode(self):
        for path, expected_feature in (
            ("crates/marmot-app/src/lib.rs", "marmot-app/test-policy-overrides"),
            ("crates/marmot-session/src/lib.rs", "marmot-session/test-policy-overrides"),
            ("crates/marmot-app/tests/relay_runtime.rs", "marmot-app-tests/test-policy-overrides"),
        ):
            with self.subTest(path=path):
                cmd = nextest_commands([path], WORKSPACE, justfile_test_features(), full=False)[0]
                self.assertIn(expected_feature, features(cmd))

    def test_fast_marmot_app_only_omits_crash_hooks_while_preserving_other_modes_and_features(self):
        # Mirror real `crates/marmot-app/Cargo.toml`, where `cgka-engine` is a direct dev-dependency.
        graph = metadata({
            "cgka-engine": ("crates/cgka-engine", []),
            "marmot-session": ("crates/marmot-session", ["cgka-engine"]),
            "marmot-app": ("crates/marmot-app", ["marmot-session", "cgka-engine"]),
            "wn-cli": ("crates/cli", ["marmot-app"]),
            "marmot-markdown": ("crates/marmot-markdown", []),
        })
        solo_app_graph = metadata({
            "cgka-engine": ("crates/cgka-engine", []),
            "marmot-session": ("crates/marmot-session", ["cgka-engine"]),
            "marmot-app": ("crates/marmot-app", ["marmot-session", "cgka-engine"]),
        })
        requested = [*justfile_test_features(), "marmot-app/otlp-export"]

        # Fast `marmot-app`-only drops only `cgka-engine/test-crash-hooks` and preserves all other features.
        fast_app = nextest_command(["crates/marmot-app/src/external_signer.rs"], graph, requested, full=False)
        assert fast_app is not None
        self.assertEqual(packages(fast_app), ["marmot-app"])
        self.assertNotIn("cgka-engine/test-crash-hooks", features(fast_app))
        for kept in (
            "marmot-app/test-policy-overrides",
            "marmot-session/test-policy-overrides",
            "cgka-engine/test-policy-overrides",
            "marmot-app/otlp-export",
        ):
            self.assertIn(kept, features(fast_app))

        # Full vs fast must still differ even when both select the exact same `["marmot-app"]` package list.
        solo_fast = nextest_command(["crates/marmot-app/src/external_signer.rs"], solo_app_graph, requested, full=False)
        solo_full = nextest_command(["crates/marmot-app/src/external_signer.rs"], solo_app_graph, requested, full=True)
        assert solo_fast is not None and solo_full is not None
        self.assertEqual(packages(solo_fast), ["marmot-app"])
        self.assertEqual(packages(solo_full), ["marmot-app"])
        self.assertNotIn("cgka-engine/test-crash-hooks", features(solo_fast))
        self.assertIn("cgka-engine/test-crash-hooks", features(solo_full))

        # Full mode with dependents, shared inputs, engine/session, and mixed packages all keep crash hooks.
        full_with_rdeps = nextest_command(["crates/marmot-app/src/external_signer.rs"], graph, requested, full=True)
        assert full_with_rdeps is not None
        self.assertIn("cgka-engine/test-crash-hooks", features(full_with_rdeps))

        for label, files, full in (
            ("shared-input", ["Cargo.lock"], False),
            ("cgka-engine", ["crates/cgka-engine/src/lib.rs"], False),
            ("marmot-session", ["crates/marmot-session/src/lib.rs"], False),
            ("mixed-app-session", ["crates/marmot-app/src/lib.rs", "crates/marmot-session/src/lib.rs"], False),
            ("mixed-app-markdown", ["crates/marmot-app/src/lib.rs", "crates/marmot-markdown/src/lib.rs"], False),
        ):
            with self.subTest(case=label):
                cmd = nextest_command(files, graph, requested, full=full)
                assert cmd is not None
                self.assertIn("cgka-engine/test-crash-hooks", features(cmd))

        # `stress_features` matches fast `marmot-app`-only and keeps crash hooks for engine/session.
        self.assertEqual(dependents_nextest.stress_features("marmot-app", graph, requested), features(fast_app))
        self.assertIn("cgka-engine/test-crash-hooks", dependents_nextest.stress_features("cgka-engine", graph, requested))
        self.assertIn("cgka-engine/test-crash-hooks", dependents_nextest.stress_features("marmot-session", graph, requested))

    def test_main_propagates_failed_reverse_dependent_check(self):
        events: list[str] = []

        @contextmanager
        def fake_lock(label: str):
            events.append(f"lock:{label}")
            yield

        def fake_run_command(cmd, cwd=None, **_kwargs):
            if "check" in cmd:
                events.append("check:fail")
                return 1, None
            events.append("other")
            return 0, None

        with (
            mock.patch.dict(
                sys.modules,
                {"with_verify_lock": mock.Mock(acquire_verify_lock=fake_lock, run_command=fake_run_command)},
            ),
            mock.patch("dependents_nextest.git_changed_files", return_value=["crates/cgka-conformance-simulator/src/lib.rs"]),
            mock.patch(
                "dependents_nextest.subprocess.run",
                return_value=mock.Mock(stdout=json.dumps(WORKSPACE), returncode=0),
            ),
            mock.patch("sys.stdout", new_callable=io.StringIO),
        ):
            self.assertEqual(dependents_nextest.main(["--base", "origin/master"]), 1)

        self.assertEqual(events, ["check:fail"])

    def test_main_skips_the_run_of_a_command_whose_build_failed(self):
        events: list[str] = []

        @contextmanager
        def fake_lock(label: str):
            events.append("enter")
            yield

        def fake_run_command(cmd, cwd=None, **_kwargs):
            wn_cli_only = "--test" in cmd
            events.append(("build" if "--no-run" in cmd else "run") + (":cli" if wn_cli_only else ":suite"))
            return (1 if "--no-run" in cmd and not wn_cli_only else 0), None

        with (
            mock.patch.dict(
                sys.modules,
                {
                    "with_verify_lock": mock.Mock(
                        acquire_verify_lock=fake_lock, run_command=fake_run_command, test_tmpdir=fake_test_tmpdir
                    )
                },
            ),
            mock.patch("dependents_nextest.git_changed_files", return_value=["crates/marmot-session/src/runtime.rs"]),
            mock.patch(
                "dependents_nextest.subprocess.run",
                return_value=mock.Mock(stdout=json.dumps(WORKSPACE), returncode=0),
            ),
            mock.patch("sys.stdout", new_callable=io.StringIO),
        ):
            self.assertEqual(dependents_nextest.main(["--base", "origin/master", "--full"]), 1)

        self.assertEqual(events, ["build:suite", "build:cli", "enter", "run:cli"])

    def test_main_prebuilds_c_host_tools_and_propagates_env_when_marmot_c_is_in_scope(self):
        graph = metadata({
            "marmot-app": ("crates/marmot-app", []),
            "marmot-uniffi": ("crates/marmot-uniffi", ["marmot-app"]),
            "marmot-c": ("crates/marmot-c", ["marmot-uniffi"]),
        })
        events: list[tuple[str, dict[str, str] | None]] = []
        snapshot_paths: list[Path] = []

        @contextmanager
        def fake_lock(label: str):
            events.append((f"enter:{label}", None))
            try:
                yield
            finally:
                events.append((f"exit:{label}", None))

        with tempfile.TemporaryDirectory() as snap_root:
            snap_dir = Path(snap_root) / "generated"
            snap_dir.mkdir()
            snapshot_paths.append(snap_dir)

            def fake_run_command(cmd, cwd=None, env=None):
                if "--prepare-generated" in cmd:
                    tools_json = Path(cmd[cmd.index("--prepare-generated") + 1])
                    tools_json.write_text(
                        json.dumps({
                            "MARMOT_C_PREBUILT_GENERATED_DIR": str(snap_dir),
                        })
                    )
                    events.append(("prepare", env))
                    return 0, None
                if env is not None and "MARMOT_C_PREBUILT_GENERATED_DIR" in env:
                    self.assertTrue(Path(env["MARMOT_C_PREBUILT_GENERATED_DIR"]).is_dir())
                if "check" in cmd:
                    events.append(("check", env))
                elif "--no-run" in cmd:
                    events.append(("build", env))
                else:
                    events.append(("run", env))
                return 0, None

            with (
                mock.patch.dict(
                    sys.modules,
                    {
                        "with_verify_lock": mock.Mock(
                            acquire_verify_lock=fake_lock, run_command=fake_run_command, test_tmpdir=fake_test_tmpdir
                        )
                    },
                ),
                mock.patch("dependents_nextest.git_changed_files", return_value=["crates/marmot-app/src/lib.rs"]),
                mock.patch(
                    "dependents_nextest.subprocess.run",
                    return_value=mock.Mock(stdout=json.dumps(graph), returncode=0),
                ),
                mock.patch("sys.stdout", new_callable=io.StringIO),
            ):
                self.assertEqual(dependents_nextest.main(["--base", "origin/master"]), 0)

        self.assertEqual([kind for kind, _ in events], ["prepare", "check", "build", "enter:dependents-nextest", "run", "exit:dependents-nextest"])
        for kind, env in events:
            if kind in ("check", "build", "run"):
                assert env is not None
                self.assertEqual(env["MARMOT_C_PREBUILT_GENERATED_DIR"], str(snapshot_paths[0]))
                if kind == "run":
                    self.assertEqual(env["TMPDIR"], "/in-memory")

        # Print mode lists the prebuild without running anything or taking the lock.
        with (
            mock.patch.dict(sys.modules, {"with_verify_lock": mock.Mock(acquire_verify_lock=fake_lock)}),
            mock.patch("dependents_nextest.git_changed_files", return_value=["crates/marmot-app/src/lib.rs"]),
            mock.patch(
                "dependents_nextest.subprocess.run",
                return_value=mock.Mock(stdout=json.dumps(graph), returncode=0),
            ),
            mock.patch("sys.stdout", new_callable=io.StringIO) as out,
        ):
            self.assertEqual(dependents_nextest.main(["--base", "origin/master", "--print"]), 0)
        self.assertIn("--prepare-generated", out.getvalue())

        # Fallback exit code (3: unusable host cdylib/metadata) clears any stale
        # MARMOT_C_PREBUILT_GENERATED_DIR from child envs and lets marmot-c fall
        # back to its isolated `marmot-c-host` build.
        events.clear()
        seen_cmds: list[list[str]] = []

        def fallback_succeeds(cmd, cwd=None, env=None):
            seen_cmds.append(cmd)
            if "--prepare-generated" in cmd:
                events.append(("prepare:fallback", env))
                return 3, None
            assert env is not None
            self.assertNotIn("MARMOT_C_PREBUILT_GENERATED_DIR", env)
            if "check" in cmd:
                events.append(("check", env))
            elif "--no-run" in cmd:
                events.append(("build", env))
            else:
                events.append(("run", env))
            return 0, None

        with (
            mock.patch.dict(os.environ, {"MARMOT_C_PREBUILT_GENERATED_DIR": "/stale/generated"}),
            mock.patch.dict(
                sys.modules,
                {
                    "with_verify_lock": mock.Mock(
                        acquire_verify_lock=fake_lock, run_command=fallback_succeeds, test_tmpdir=fake_test_tmpdir
                    )
                },
            ),
            mock.patch("dependents_nextest.git_changed_files", return_value=["crates/marmot-app/src/lib.rs"]),
            mock.patch(
                "dependents_nextest.subprocess.run",
                return_value=mock.Mock(stdout=json.dumps(graph), returncode=0),
            ),
            mock.patch("sys.stdout", new_callable=io.StringIO),
        ):
            self.assertEqual(dependents_nextest.main(["--base", "origin/master"]), 0)
        self.assertEqual(
            [kind for kind, _ in events],
            ["prepare:fallback", "check", "build", "enter:dependents-nextest", "run", "exit:dependents-nextest"],
        )
        check_cmd = next(cmd for cmd in seen_cmds if "check" in cmd)
        self.assertEqual(packages(check_cmd), ["marmot-c", "marmot-uniffi"])

        # Ordinary Cargo compile error (exit 1) returns immediately without falling back
        # to marmot-c's isolated 500-crate build.
        events.clear()

        def compile_error(cmd, cwd=None, env=None):
            if "--prepare-generated" in cmd:
                events.append(("prepare:compile-error", env))
                return 1, None
            events.append(("unexpected", env))
            return 0, None

        with (
            mock.patch.dict(
                sys.modules,
                {
                    "with_verify_lock": mock.Mock(
                        acquire_verify_lock=fake_lock, run_command=compile_error, test_tmpdir=fake_test_tmpdir
                    )
                },
            ),
            mock.patch("dependents_nextest.git_changed_files", return_value=["crates/marmot-app/src/lib.rs"]),
            mock.patch(
                "dependents_nextest.subprocess.run",
                return_value=mock.Mock(stdout=json.dumps(graph), returncode=0),
            ),
            mock.patch("sys.stdout", new_callable=io.StringIO),
        ):
            self.assertEqual(dependents_nextest.main(["--base", "origin/master"]), 1)
        self.assertEqual([kind for kind, _ in events], ["prepare:compile-error"])

        # When fallback (exit 3) runs and the isolated build itself fails, main() returns nonzero.
        events.clear()

        def fallback_fails(cmd, cwd=None, env=None):
            if "--prepare-generated" in cmd:
                events.append(("prepare:fallback", env))
                return 3, None
            if "--no-run" in cmd:
                events.append(("build:fail", env))
                return 1, None
            events.append(("unexpected", env))
            return 0, None

        with (
            mock.patch.dict(
                sys.modules,
                {
                    "with_verify_lock": mock.Mock(
                        acquire_verify_lock=fake_lock, run_command=fallback_fails, test_tmpdir=fake_test_tmpdir
                    )
                },
            ),
            mock.patch("dependents_nextest.git_changed_files", return_value=["crates/marmot-c/src/lib.rs"]),
            mock.patch(
                "dependents_nextest.subprocess.run",
                return_value=mock.Mock(stdout=json.dumps(graph), returncode=0),
            ),
            mock.patch("sys.stdout", new_callable=io.StringIO),
        ):
            self.assertEqual(dependents_nextest.main(["--base", "origin/master"]), 1)
        self.assertEqual([kind for kind, _ in events], ["prepare:fallback", "build:fail"])

    def test_main_cancellation_stops_grandchild_and_skips_remaining_commands(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            lock_path = root / "verify.lock"
            still_locked = root / "still-locked"
            skipped = root / "skipped-second-command"

            grandchild_code = (
                "import fcntl, os, pathlib, signal, sys, time; "
                "got_sig = False\n"
                "def handler(_sig, _frame):\n"
                "  global got_sig\n"
                "  got_sig = True\n"
                "signal.signal(signal.SIGTERM, handler)\n"
                "sys.stdout.write(f'READY:{os.getpid()}\\n'); sys.stdout.flush()\n"
                "while not got_sig:\n"
                "  signal.pause()\n"
                "time.sleep(0.15)\n"
                "probe = os.open(sys.argv[2], os.O_RDWR)\n"
                "try:\n"
                "  fcntl.flock(probe, fcntl.LOCK_EX | fcntl.LOCK_NB)\n"
                "  pathlib.Path(sys.argv[1]).write_text('unlocked-early')\n"
                "except BlockingIOError:\n"
                "  pathlib.Path(sys.argv[1]).write_text('still-locked')\n"
                "finally:\n"
                "  os.close(probe)\n"
            )
            harness_code = (
                "import sys\n"
                "from unittest import mock\n"
                "sys.path.insert(0, sys.argv[1])\n"
                "import dependents_nextest\n"
                "cmd1 = [\n"
                "    'bash', '-euo', 'pipefail', '-c',\n"
                "    '\"$1\" -c \"$2\" \"$3\" \"$4\"; true', '_',\n"
                "    sys.executable, sys.argv[2], sys.argv[3], sys.argv[4],\n"
                "]\n"
                "cmd2 = [sys.executable, '-c', 'import pathlib, sys; pathlib.Path(sys.argv[1]).write_text(\"ran\")', sys.argv[5]]\n"
                "with (\n"
                "    mock.patch('dependents_nextest.subprocess.run', return_value=mock.Mock(stdout='{}', returncode=0)),\n"
                "    mock.patch('dependents_nextest.git_changed_files', return_value=['crates/a/src/lib.rs']),\n"
                "    mock.patch('dependents_nextest.nextest_commands', return_value=[cmd1, cmd2]),\n"
                "    mock.patch('dependents_nextest.check_commands', return_value=[]),\n"
                "    mock.patch('dependents_nextest.build_command', return_value=[sys.executable, '-c', '']),\n"
                "):\n"
                "    sys.exit(dependents_nextest.main(['--base', 'origin/master']))\n"
            )

            env = os.environ.copy()
            env["MDK_VERIFY_LOCK_PATH"] = str(lock_path)
            env["MDK_TEST_TMPDIR"] = "0"
            env.pop("MDK_VERIFY_LOCK", None)

            with subprocess.Popen(
                [
                    sys.executable,
                    "-c",
                    harness_code,
                    str(SCRIPT_DIR),
                    grandchild_code,
                    str(still_locked),
                    str(lock_path),
                    str(skipped),
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                env=env,
            ) as proc:
                try:
                    assert proc.stdout is not None
                    grandchild_pid = None
                    for line in proc.stdout:
                        if line.startswith("READY:"):
                            grandchild_pid = int(line.split(":", 1)[1].strip())
                            break
                    self.assertIsNotNone(grandchild_pid)
                    assert grandchild_pid is not None
                    os.kill(proc.pid, signal.SIGTERM)
                    _out, err = proc.communicate(timeout=10)
                    self.assertNotEqual(proc.returncode, 0, err)
                    self.assertEqual(still_locked.read_text(), "still-locked")
                    self.assertFalse(skipped.exists())
                    with self.assertRaises(ProcessLookupError):
                        os.kill(grandchild_pid, 0)
                finally:
                    if proc.poll() is None:
                        proc.kill()
                        proc.wait(timeout=5)

            probe = os.open(lock_path, os.O_RDWR)
            try:
                fcntl.flock(probe, fcntl.LOCK_EX | fcntl.LOCK_NB)
                fcntl.flock(probe, fcntl.LOCK_UN)
            finally:
                os.close(probe)


@unittest.skipUnless(shutil.which("just"), "needs just to run the recipe")
class FlakeStressRecipeTests(unittest.TestCase):
    """Runs `just flake-stress` with a `cargo` that records its arguments instead of building."""

    FAKE_CARGO = """#!/usr/bin/env python3
import json, os, sys
if sys.argv[1] == "metadata":
    if "--no-deps" not in sys.argv:
        sys.exit("would update a stale Cargo.lock, also when the caller passes --locked")
    print(os.environ["FAKE_METADATA"])
    sys.exit()
with open(os.environ["FAKE_LOG"], "a") as log:
    print(json.dumps(sys.argv[1:]), file=log)
sys.exit(0 if "--no-run" in sys.argv else int(os.environ["FAKE_EXIT_CODE"]))
"""

    def stress(self, *args: str, exit_code: int = 0, **env: str) -> tuple[list[str], list[str], str]:
        """The arguments of the recipe's build and of its test run, and what it printed to stderr."""
        with tempfile.TemporaryDirectory() as tmp:
            cargo, log = Path(tmp) / "cargo", Path(tmp) / "log"
            cargo.write_text(self.FAKE_CARGO)
            cargo.chmod(0o755)
            fakes = {
                "PATH": f"{tmp}:{os.environ['PATH']}",
                "FAKE_LOG": str(log),
                "FAKE_METADATA": json.dumps(WORKSPACE),
                "FAKE_EXIT_CODE": str(exit_code),
                "FLAKE_STRESS_THREADS": "",
                "MDK_TEST_TMPDIR": "0",
            }
            run = subprocess.run(
                ["just", "flake-stress", *args],
                cwd=SCRIPT_DIR.parent,
                env=os.environ | fakes | env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(run.returncode, exit_code, run.stderr)
            build, test_run = (json.loads(line) for line in log.read_text().splitlines())
            return build, test_run, run.stderr

    def test_a_crate_gets_the_features_dependents_nextest_tests_it_with(self):
        # With other features Cargo compiles the crate again, which takes minutes for `marmot-app`.
        for crate, path in (
            ("marmot-app", "crates/marmot-app/src/lib.rs"),
            ("wn-cli", "crates/cli/src/main.rs"),
            ("marmot-markdown", "crates/marmot-markdown/src/lib.rs"),
        ):
            with self.subTest(crate=crate):
                suite = nextest_command([path], WORKSPACE, justfile_test_features(), full=False)
                assert suite is not None
                build, test_run, _ = self.stress(crate, "test(=a)")
                self.assertEqual(features(build), features(suite))
                self.assertEqual(features(test_run), features(suite))

    def test_flake_stress_omits_crash_hooks_for_marmot_app_only_and_preserves_explicit_features(self):
        graph = metadata({
            "cgka-engine": ("crates/cgka-engine", []),
            "marmot-session": ("crates/marmot-session", ["cgka-engine"]),
            "marmot-app": ("crates/marmot-app", ["marmot-session", "cgka-engine"]),
        })
        meta_json = json.dumps(graph)

        app_suite = nextest_command(["crates/marmot-app/src/lib.rs"], graph, justfile_test_features(), full=False)
        assert app_suite is not None
        build, test_run, _ = self.stress("marmot-app", "test(=a)", FAKE_METADATA=meta_json)
        self.assertEqual(features(build), features(app_suite))
        self.assertEqual(features(test_run), features(app_suite))
        self.assertNotIn("cgka-engine/test-crash-hooks", features(build))
        self.assertIn("marmot-app/test-policy-overrides", features(build))

        for crate in ("cgka-engine", "marmot-session"):
            with self.subTest(crate=crate):
                build, test_run, _ = self.stress(crate, "test(=a)", FAKE_METADATA=meta_json)
                self.assertIn("cgka-engine/test-crash-hooks", features(build))
                self.assertIn("cgka-engine/test-crash-hooks", features(test_run))

        # Caller-supplied `--features cgka-engine/test-crash-hooks` still reaches both build and run.
        explicit = ["--features", "cgka-engine/test-crash-hooks"]
        build, test_run, _ = self.stress("marmot-app", "test(=a)", "5", *explicit, FAKE_METADATA=meta_json)
        self.assertNotIn("cgka-engine/test-crash-hooks", features(build))
        self.assertEqual(build[-2:], explicit)
        self.assertEqual(test_run[-2:], explicit)

    def test_the_simulator_keeps_the_default_features_of_simulator_smoke(self):
        # `marmot-app` is a direct dependency, so Cargo would accept its test features here.
        build, test_run, _ = self.stress("cgka-conformance-simulator", "test(=a)")
        self.assertEqual((features(build), features(test_run)), ([], []))

    def test_caller_arguments_reach_both_commands(self):
        build, test_run, _ = self.stress("marmot-app", "test(=a) | test(=b)")
        self.assertEqual(build[-1], "--no-run")
        for option, value in (("-E", "test(=a) | test(=b)"), ("--stress-count", "40"), ("--test-threads", "num-cpus")):
            self.assertEqual(test_run[test_run.index(option) + 1], value)

        extra = ["--features", "otlp-export", "--lib"]
        build, test_run, _ = self.stress("marmot-app", "test(=a)", "5", *extra, FLAKE_STRESS_THREADS="3")
        self.assertEqual((build[-3:], test_run[-3:]), (extra, extra))
        self.assertIn("marmot-app/test-policy-overrides", features(build))
        for option, value in (("--stress-count", "5"), ("--test-threads", "3")):
            self.assertEqual(test_run[test_run.index(option) + 1], value)

    def test_a_filter_without_a_match_fails_and_names_the_features(self):
        # nextest reports every empty iteration as passed before it exits with 4.
        message = "no test in marmot-app matches the filter"
        *_, stderr = self.stress("marmot-app", "test(=absent)", exit_code=4)
        self.assertIn(message, stderr)
        self.assertIn("marmot-app/test-policy-overrides", stderr.split(message, 1)[1])
        *_, stderr = self.stress("marmot-app", "test(=failing)", exit_code=100)
        self.assertNotIn(message, stderr)


if __name__ == "__main__":
    unittest.main()
