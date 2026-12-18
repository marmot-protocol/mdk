"""Each g5_sim_formal rule flags a violation and passes the clean tree."""

from __future__ import annotations

import hashlib
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import g5_sim_formal as rules  # noqa: E402

SIM = rules.SIM


def clean_tree(root: Path) -> None:
    files = {
        "Cargo.toml": (
            "[workspace]\n\n[workspace.dependencies]\n"
            'fs-private = { path = "crates/fs-private" }\n'
            'cgka-engine = { path = "crates/cgka-engine" }\n'
            'cgka-traits = { path = "crates/traits" }\n'
            'marmot-forensics = { path = "crates/marmot-forensics" }\n'
            'marmot-observability = { path = "crates/marmot-observability" }\n'
            'marmot-app = { path = "crates/marmot-app" }\n'
            'serde = "1"\n'
        ),
        f"{SIM}/vectors/AGENTS.md": "",
        f"{SIM}/vectors/manifest.v1.json": "{}",
        f"{SIM}/vectors/invite-member.v1.json": '{"scenario_name": "invite-member"}',
        f"{SIM}/vectors/incidents/fork-incident.v1.json": '{"scenario_name": "fork-incident"}',
        f"{SIM}/vectors/byte-fixtures/schema.v1.json": "{}",
        f"{SIM}/vectors/generated-inputs/route.generated-input.json": "{}",
        f"{SIM}/SCENARIOS.md": "### `invite-member/v1`\n### `fork-incident/v1`\n### `send-leave/v1`\n",
        f"{SIM}/APP_SCENARIO_INVENTORY.md": "`public-app-late-join/v1`\n",
        f"{SIM}/src/stateful_generator.rs": 'pub const PUBLIC_APP_LATE_JOIN_FAMILY: &str = "public-app-late-join/v1";\n',
        f"{SIM}/src/family.rs": (
            "pub fn generate_family_case(family: &str) -> u8 {\n"
            "    match family {\n"
            '        "send-leave/v1" => 1,\n'
            "        crate::PUBLIC_APP_LATE_JOIN_FAMILY => 2,\n"
            "        _ => 0,\n"
            "    }\n"
            "}\n"
        ),
        f"{SIM}/PROPERTY_TESTS.md": "### `prop_order_invariant`\n",
        f"{SIM}/tests/proptest_invariants.rs": (
            "proptest! {\n    #[test]\n    fn prop_order_invariant(x in 0u8..2) {\n        let _ = { x };\n    }\n}\n"
        ),
        f"{SIM}/src/reference_convergence.rs": "use std::cmp::Ordering;\n// not cgka_engine::convergence\n",
        f"{SIM}/Cargo.toml": "[features]\nconformance-slow = []\n",
        "formal/tamarin/model.spthy": "lemma quorum_override_executable:\n  exists-trace\nlemma safe:\n  all-traces\n",
        "formal/tamarin/README.md": "## Proof Inventory\n\n| Category | Lemmas |\n| --- | --- |\n| A | `safe` |\n| B | `quorum_override_executable` |\n",
        "formal/tamarin/policy_cases.json": "[]",
        "crates/cgka-engine/tests/selector.rs": "fn quorum_override_selects_online() {}\n",
        "crates/marmot-forensics/Cargo.toml": "[dependencies]\nfs-private.workspace = true\nserde.workspace = true\n",
        "crates/marmot-observability/Cargo.toml": (
            "[package]\nversion.workspace = true\n\n[dependencies]\ncgka-traits.workspace = true\nmarmot-forensics.workspace = true\n"
        ),
        "crates/marmot-observability/src/lib.rs": "mod app_telemetry;\npub mod wiring;\n",
        "crates/marmot-observability/src/app_telemetry.rs": 'tracing::info!(target: "marmot_observability::app_telemetry", method = "x");\n',
        "crates/marmot-app/Cargo.toml": (
            "[dependencies]\nmarmot-observability.workspace = true\n\n"
            '[dev-dependencies]\nmarmot-observability = { workspace = true, features = ["test-support"] }\n'
        ),
        f"{rules.RUNNER}/src/plan.rs": (
            "fn network_exec() -> Vec<String> {\n"
            '    vec!["--cap-add".into(), "NET_ADMIN".into()]\n'
            "}\n"
            "fn participant() -> Vec<String> {\n"
            '    vec!["--user".into()]\n'
            "}\n"
        ),
    }
    for name in rules.FROZEN_AUDIT_SCHEMAS:
        files[f"{rules.FORENSICS}/schema/{name}"] = name
    for rel, content in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    pins = {name: hashlib.sha256(name.encode()).hexdigest() for name in rules.FROZEN_AUDIT_SCHEMAS}
    return pins


class G5RulesTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        pins = clean_tree(self.root)
        self._saved = (rules.FROZEN_AUDIT_SCHEMAS, rules.LEGACY_UNGREPPABLE_SCENARIOS)
        rules.FROZEN_AUDIT_SCHEMAS = pins
        rules.LEGACY_UNGREPPABLE_SCENARIOS = frozenset()

    def tearDown(self):
        rules.FROZEN_AUDIT_SCHEMAS, rules.LEGACY_UNGREPPABLE_SCENARIOS = self._saved
        self._tmp.cleanup()

    def write(self, rel: str, content: str) -> None:
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")

    def assert_flags(self, rule_id: str) -> None:
        violations = rules.check(self.root)
        self.assertTrue(any(f"[{rule_id}]" in v for v in violations), violations)

    def test_clean_tree_passes(self):
        self.assertEqual(rules.check(self.root), [])

    def test_vector_layout(self):
        self.write(f"{SIM}/vectors/Invite_Member.json", "{}")
        self.assert_flags("sim-vector-layout")

    def test_vector_v2_is_skipped_by_the_sweep(self):
        self.write(f"{SIM}/vectors/invite-member.v2.json", "{}")
        self.assert_flags("sim-vector-layout")

    def test_generated_input_suffix(self):
        self.write(f"{SIM}/vectors/generated-inputs/route.v1.json", "{}")
        self.assert_flags("sim-vector-layout")

    def test_vector_private_artifact(self):
        self.write(f"{SIM}/vectors/incidents/alice.sqlite", "")
        self.assert_flags("sim-vector-private-artifact")

    def test_sensitive_capsule(self):
        self.write("crates/x/fixtures/capsule.json", '{"sensitivity": "sensitive_local"}')
        self.assert_flags("sim-sensitive-capsule")

    def test_scenario_registry(self):
        self.write(f"{SIM}/vectors/new-thing.v1.json", '{"scenario_name": "new-thing"}')
        self.assert_flags("sim-scenario-registry")

    def test_family_registry(self):
        text = (self.root / SIM / "src/family.rs").read_text()
        self.write(f"{SIM}/src/family.rs", text.replace('"send-leave/v1" => 1,', '"send-leave/v1"\n        | "unlisted/v1" => 1,'))
        self.assert_flags("sim-family-registry")

    def test_property_registry_missing_heading(self):
        self.write(f"{SIM}/tests/extra.rs", "proptest! {\n    #[test]\n    fn prop_new(x in 0u8..2) { let _ = x; }\n}\n")
        self.assert_flags("sim-property-registry")

    def test_property_registry_stale_heading(self):
        self.write(f"{SIM}/PROPERTY_TESTS.md", "### `prop_order_invariant`\n### `prop_gone`\n")
        self.assert_flags("sim-property-registry")

    def test_reference_independent(self):
        self.write(f"{SIM}/src/reference_convergence.rs", "use cgka_engine::convergence::select;\n")
        self.assert_flags("sim-reference-independent")

    def test_no_mutation_feature(self):
        self.write("crates/cgka-engine/Cargo.toml", "[features]\nsemantic-mutants = []\n")
        self.assert_flags("sim-no-mutation-feature")

    def test_tamarin_inventory_missing(self):
        self.write("formal/tamarin/model.spthy", "lemma safe:\nlemma quorum_override_executable:\nlemma new_lemma:\n")
        self.assert_flags("tamarin-proof-inventory")

    def test_tamarin_inventory_duplicate(self):
        readme = (self.root / "formal/tamarin/README.md").read_text()
        self.write("formal/tamarin/README.md", readme + "| C | `safe` |\n")
        self.assert_flags("tamarin-proof-inventory")

    def test_tamarin_scenario_grep(self):
        self.write("crates/cgka-engine/tests/selector.rs", "fn unrelated() {}\n")
        self.assert_flags("tamarin-scenario-grep")

    def test_tamarin_stale_baseline(self):
        rules.LEGACY_UNGREPPABLE_SCENARIOS = frozenset({"quorum_override"})
        self.assert_flags("tamarin-scenario-grep")

    def test_forensics_deps(self):
        self.write("crates/marmot-forensics/Cargo.toml", "[dependencies]\ncgka-engine.workspace = true\n")
        self.assert_flags("forensics-deps")

    def test_forensics_frozen_schema(self):
        self.write(f"{rules.FORENSICS}/schema/audit-log-event.v4.schema.json", "changed")
        self.assert_flags("forensics-frozen-schema")

    def test_observability_deps(self):
        self.write("crates/marmot-observability/Cargo.toml", "[package]\nversion.workspace = true\n[dependencies]\nfs-private.workspace = true\n")
        self.assert_flags("obs-deps")

    def test_observability_dependents(self):
        self.write("crates/cgka-engine/Cargo.toml", "[dependencies]\nmarmot-observability.workspace = true\n")
        self.assert_flags("obs-dependents")

    def test_observability_test_support_dev_only(self):
        self.write("crates/marmot-app/Cargo.toml", '[dependencies]\nmarmot-observability = { workspace = true, features = ["test-support"] }\n')
        self.assert_flags("obs-test-support-dev-only")

    def test_observability_pub_modules(self):
        self.write("crates/marmot-observability/src/lib.rs", "pub mod app_telemetry;\npub mod wiring;\n")
        self.assert_flags("obs-pub-modules")

    def test_observability_tracing_target(self):
        self.write("crates/marmot-observability/src/app_telemetry.rs", 'tracing::info!(target: "marmot_observability::wiring");\n')
        self.assert_flags("obs-tracing-target")

    def test_observability_workspace_version(self):
        self.write("crates/marmot-observability/Cargo.toml", '[package]\nversion = "1.0.0"\n')
        self.assert_flags("obs-workspace-version")

    def test_runner_no_shell(self):
        self.write(f"{rules.RUNNER}/src/runner.rs", 'fn run() { Command::new("sh").arg("-c"); }\n')
        self.assert_flags("runner-no-shell")

    def test_runner_net_admin(self):
        plan = (self.root / rules.RUNNER / "src/plan.rs").read_text()
        self.write(f"{rules.RUNNER}/src/plan.rs", plan.replace('"--user"', '"--cap-add", "NET_ADMIN"'))
        self.assert_flags("runner-net-admin")


if __name__ == "__main__":
    unittest.main()
