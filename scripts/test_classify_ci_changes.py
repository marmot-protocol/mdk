#!/usr/bin/env python3
"""Regression tests for conservative CI path classification."""

from __future__ import annotations

import re
import subprocess
import unittest
from pathlib import Path

from classify_ci_changes import classify


REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
LITERAL_INCLUDE = re.compile(
    r'\binclude_(?:str|bytes)!\s*\(\s*"([^"\r\n]+)"\s*\)', re.MULTILINE
)


class ClassifyCiChangesTests(unittest.TestCase):
    def test_documentation_only_change_uses_short_lane(self) -> None:
        self.assertEqual(
            classify(["README.md", "docs/marmot-architecture/index.md"]),
            {
                "run_full": False,
                "run_c": False,
                "run_conformance": False,
                "run_ios": False,
                "run_formal": False,
                "run_binaries": False,
                "run_hermes": False,
                "run_openclaw": False,
                "run_installers": False,
            },
        )

    def test_shared_agent_skill_markdown_uses_short_lane(self) -> None:
        result = classify([".agents/skills/land-change/SKILL.md", ".claude/skills"])
        self.assertFalse(any(result.values()))

    def test_c_api_guide_selects_only_c_lane(self) -> None:
        result = classify(["crates/marmot-c/API-GUIDE.md", "README.md"])
        self.assertEqual({lane for lane, enabled in result.items() if enabled}, {"run_c"})

    def test_c_precheck_scope(self) -> None:
        storage = "crates/storage-sqlite/src/shared.rs"
        for flags, path, enabled in (
            (["--c-precheck"], storage, False),
            (["--c-precheck"], "", False),
            (["--all"], storage, True),
            (["--c-precheck"], ".cargo/config", True),
            (["--c-precheck"], "crates/marmot-c/src/commands.rs", True),
            (["--c-precheck"], "crates/marmot-uniffi/API-GUIDE.md", True),
            (["--c-precheck"], "scripts/check_binding_docs.py", True),
        ):
            with self.subTest(flags=flags, path=path):
                result = subprocess.run(
                    ["python3", "scripts/classify_ci_changes.py", *flags],
                    cwd=REPOSITORY_ROOT, input=f"{path}\0", text=True, check=True, capture_output=True,
                )
                self.assertIn(f"run_c={str(enabled).lower()}", result.stdout.splitlines())

    def test_non_markdown_agent_skill_file_fails_open_to_every_lane(self) -> None:
        result = classify([".agents/skills/review-local/scripts/launch.sh"])
        self.assertTrue(all(result.values()))

    def test_unknown_non_documentation_change_fails_open_to_every_lane(self) -> None:
        result = classify(["integrations/codex/marmot/src/main.rs"])
        self.assertTrue(all(result.values()))

    def test_known_independent_crate_keeps_specialist_jobs_filtered(self) -> None:
        result = classify(["crates/cli/src/main.rs"])
        self.assertTrue(result["run_full"])
        self.assertFalse(result["run_c"])
        self.assertFalse(result["run_conformance"])
        self.assertFalse(result["run_ios"])
        self.assertFalse(result["run_formal"])

    def test_new_workspace_crate_fails_open_until_classified(self) -> None:
        result = classify(["crates/new-workspace-member/src/lib.rs"])
        self.assertTrue(all(result.values()))

    def test_engine_change_runs_all_compiled_specialists_except_formal_model(self) -> None:
        result = classify(["crates/cgka-engine/src/lib.rs"])
        self.assertTrue(result["run_full"])
        self.assertTrue(result["run_c"])
        self.assertTrue(result["run_conformance"])
        self.assertTrue(result["run_ios"])
        self.assertFalse(result["run_formal"])

    def test_executable_markdown_runs_its_simulator_gate(self) -> None:
        result = classify(
            ["crates/cgka-conformance-simulator/PROTOCOL_DECISIONS.md"]
        )
        self.assertTrue(result["run_full"])
        self.assertTrue(result["run_conformance"])

    def test_markdown_golden_fixture_runs_compiled_consumers(self) -> None:
        result = classify(["crates/marmot-markdown/tests/golden/kitchen_sink.md"])
        self.assertTrue(result["run_full"])
        self.assertTrue(result["run_c"])
        self.assertTrue(result["run_conformance"])

    def test_non_markdown_assurance_inventory_is_not_treated_as_docs(self) -> None:
        result = classify(
            ["docs/marmot-architecture/convergence-constant-inventory.txt"]
        )
        self.assertTrue(result["run_full"])
        self.assertTrue(result["run_conformance"])

    def test_formal_model_change_runs_proofs(self) -> None:
        result = classify(["formal/tamarin/convergence.spthy"])
        self.assertTrue(result["run_full"])
        self.assertTrue(result["run_formal"])
        self.assertTrue(result["run_conformance"])
        self.assertFalse(result["run_c"])

    def test_shared_tamarin_policy_input_runs_formal_and_conformance(self) -> None:
        result = classify(["formal/tamarin/policy_cases.json"])
        self.assertTrue(result["run_full"])
        self.assertTrue(result["run_formal"])
        self.assertTrue(result["run_conformance"])

    def test_formal_pairing_runs_only_formal_specialist(self) -> None:
        for path in [
            "formal/pairing/device_pairing_v1.spthy",
            "formal/pairing/verify_pairing.py",
            "formal/pairing/test_verify_pairing.py",
        ]:
            with self.subTest(path=path):
                result = classify([path])
                self.assertTrue(result["run_full"])
                self.assertTrue(result["run_binaries"])
                self.assertTrue(result["run_formal"])
                self.assertFalse(result["run_c"])
                self.assertFalse(result["run_conformance"])
                self.assertFalse(result["run_ios"])
                self.assertFalse(result["run_hermes"])
                self.assertFalse(result["run_openclaw"])
                self.assertFalse(result["run_installers"])

    def test_marmot_pairing_crate_runs_formal_and_its_compiled_consumers(self) -> None:
        for path in [
            "crates/marmot-pairing/src/sas.rs",
            "crates/marmot-pairing/testdata/pairing-v1.json",
        ]:
            with self.subTest(path=path):
                result = classify([path])
                self.assertTrue(result["run_full"])
                self.assertTrue(result["run_binaries"])
                self.assertTrue(result["run_c"])
                self.assertTrue(result["run_conformance"])
                self.assertTrue(result["run_formal"])
                self.assertFalse(result["run_ios"])
                self.assertFalse(result["run_hermes"])
                self.assertFalse(result["run_openclaw"])
                self.assertFalse(result["run_installers"])

    def test_tla_liveness_inputs_run_only_the_conformance_specialist(self) -> None:
        for path in [
            "formal/liveness/ConvergenceLifecycle.tla",
            "formal/liveness/ConvergenceLifecycle.fair.cfg",
            "formal/liveness/counterexamples/admin-starvation.scenario.json",
        ]:
            with self.subTest(path=path):
                result = classify([path])
                self.assertTrue(result["run_full"])
                self.assertTrue(result["run_conformance"])
                self.assertFalse(result["run_c"])
                self.assertFalse(result["run_ios"])
                self.assertFalse(result["run_formal"])

    def test_literal_rust_includes_preserve_their_consumers_lanes(self) -> None:
        tracked_rust = subprocess.run(
            ["git", "ls-files", "-z", "--", "*.rs"],
            cwd=REPOSITORY_ROOT,
            check=True,
            capture_output=True,
        ).stdout.split(b"\0")
        failures = []

        for encoded_source in tracked_rust:
            if not encoded_source:
                continue
            source = REPOSITORY_ROOT / encoded_source.decode("utf-8")
            source_path = source.relative_to(REPOSITORY_ROOT).as_posix()
            source_lanes = {
                lane for lane, selected in classify([source_path]).items() if selected
            }
            source_text = source.read_text(encoding="utf-8")

            for included_path in LITERAL_INCLUDE.findall(source_text):
                included = (source.parent / included_path).resolve()
                if not included.is_file():
                    continue
                try:
                    included_path = included.relative_to(REPOSITORY_ROOT).as_posix()
                except ValueError:
                    continue
                included_lanes = {
                    lane
                    for lane, selected in classify([included_path]).items()
                    if selected
                }
                missing_lanes = sorted(source_lanes - included_lanes)
                if missing_lanes:
                    failures.append(
                        f"{included_path}, included by {source_path}, misses "
                        f"{', '.join(missing_lanes)}"
                    )

        self.assertFalse(
            failures,
            "literal Rust includes must select every lane used by their consumers:\n"
            + "\n".join(failures),
        )

    def test_ci_workflow_change_runs_every_lane(self) -> None:
        result = classify([".github/workflows/ci.yml"])
        self.assertTrue(all(result.values()))

    def test_bindings_profile_workflow_is_an_ios_specialist_path(self) -> None:
        for path in (
            ".github/workflows/bindings.yaml",
            ".github/workflows/bindings-profile.yml",
            ".github/workflows/bindings-profile-measurement.yml",
        ):
            with self.subTest(path=path):
                result = classify([path])
                self.assertTrue(result["run_full"])
                self.assertTrue(result["run_ios"])
                self.assertFalse(result["run_c"])
                self.assertFalse(result["run_conformance"])
                self.assertFalse(result["run_formal"])

    def test_plugin_only_changes_skip_native_binary_builds(self) -> None:
        paths = [
            "integrations/hermes/marmot/plugin.py",
            "integrations/openclaw/marmot/src/index.ts",
            "scripts/install-hermes-marmot.sh",
        ]
        self.assertFalse(classify(paths)["run_binaries"])
        for native_input in [
            "Cargo.lock",
            "crates/agent-connector/src/main.rs",
            "integrations/terminal-harness/src/lib.rs",
            "scripts/package-binary-bundle.sh",
            "scripts/classify_ci_changes.py",
        ]:
            with self.subTest(path=native_input):
                self.assertTrue(classify(paths + [native_input])["run_binaries"])

    def test_plugins_select_only_their_integration_jobs(self) -> None:
        for path, lane in [
            ("integrations/hermes/marmot/adapter.py", "run_hermes"),
            ("scripts/hermes_marmot_deterministic_e2e.sh", "run_hermes"),
            ("Dockerfile.hermes-marmot", "run_hermes"),
            ("scripts/hermes_marmot_container_entrypoint.sh", "run_hermes"),
            ("integrations/openclaw/marmot/src/index.ts", "run_openclaw"),
            ("integrations/openclaw/marmot/README.md", "run_openclaw"),
            ("Dockerfile.openclaw-marmot", "run_openclaw"),
            ("scripts/openclaw_marmot_container_entrypoint.sh", "run_openclaw"),
        ]:
            with self.subTest(path=path):
                selected = {key for key, run in classify([path]).items() if run}
                self.assertEqual(selected, {lane})

    def test_docker_compose_selects_both_plugin_lanes_without_binary_rebuild(self) -> None:
        result = classify(["docker-compose.yml"])
        self.assertEqual(
            {lane for lane, run in result.items() if run},
            {"run_hermes", "run_openclaw"},
        )

    def test_sanitizers_nightly_workflow_skips_specialist_and_plugin_lanes(self) -> None:
        result = classify([".github/workflows/sanitizers-nightly.yml"])
        self.assertEqual(
            {lane for lane, run in result.items() if run},
            {"run_full", "run_binaries"},
        )

    def test_shared_control_contract_preserves_plugin_checks(self) -> None:
        for path in [
            "crates/agent-control/src/lib.rs",
            "crates/agent-connector/src/main.rs",
            "Cargo.toml",
            ".github/workflows/wn-agent-binaries.yml",
        ]:
            with self.subTest(path=path):
                lanes = classify([path])
                self.assertTrue(lanes["run_binaries"])
                self.assertTrue(lanes["run_hermes"])
                self.assertTrue(lanes["run_openclaw"])

    def test_engine_change_skips_unrelated_installer_and_plugin_jobs(self) -> None:
        lanes = classify(["crates/cgka-engine/src/lib.rs"])
        self.assertTrue(lanes["run_full"])
        self.assertFalse(lanes["run_hermes"])
        self.assertFalse(lanes["run_openclaw"])
        self.assertFalse(lanes["run_installers"])

    def test_fuzz_paths_run_full_and_skip_unrelated_specialist_lanes(self) -> None:
        for path in [
            "fuzz/src/lib.rs",
            "fuzz/corpus/nostr_peeler/seeds/01_valid_group_event.bin",
            ".github/workflows/fuzz-nightly.yml",
        ]:
            with self.subTest(path=path):
                lanes = classify([path])
                self.assertTrue(lanes["run_full"])
                self.assertTrue(lanes["run_binaries"])
                self.assertFalse(lanes["run_c"])
                self.assertFalse(lanes["run_conformance"])
                self.assertFalse(lanes["run_ios"])
                self.assertFalse(lanes["run_formal"])
                self.assertFalse(lanes["run_hermes"])
                self.assertFalse(lanes["run_openclaw"])
                self.assertFalse(lanes["run_installers"])

    def test_empty_or_manual_classification_fails_open_to_full_ci(self) -> None:
        self.assertTrue(all(classify([]).values()))
        self.assertTrue(all(classify(["README.md"], force_all=True).values()))


if __name__ == "__main__":
    unittest.main()
