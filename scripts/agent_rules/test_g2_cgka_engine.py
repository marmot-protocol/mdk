import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))

import g2_cgka_engine  # noqa: E402

ROOT_MANIFEST = """[workspace]
members = ["crates/cgka-engine", "crates/traits", "crates/marmot-session"]

[workspace.dependencies]
openmls = { git = "https://example.invalid/openmls", rev = "aaa" }
openmls_traits = { git = "https://example.invalid/openmls", rev = "aaa" }
"""

ENGINE_MANIFEST = """[package]
name = "cgka-engine"

[features]
test-policy-overrides = []

[dependencies]
cgka-traits.workspace = true
openmls.workspace = true
nostr.workspace = true

[dev-dependencies]
storage-sqlite.workspace = true
"""

SESSION_MANIFEST = """[package]
name = "marmot-session"

[features]
test-policy-overrides = ["cgka-engine/test-policy-overrides"]

[dependencies]
cgka-engine.workspace = true
"""

SIM_MANIFEST = """[package]
name = "cgka-conformance-simulator"

[dependencies]
cgka-engine = { workspace = true, features = ["test-conformance-snapshot"] }
"""

AUDIT_LIST = """fn safe_failure_category(input: &str) -> String {
    match input {
        "storage" | "unclassified" => input.to_owned(),
        "unknown group" => "unknown_group".to_owned(),
        _ => "unclassified".to_owned(),
    }
}
"""

ERROR_KINDS = """impl EngineError {
    pub fn privacy_safe_kind(&self) -> &'static str {
        match self {
            // "unknown_pending" is gone.
            Self::Storage(_) => "storage",
            Self::UnknownGroup(_) => "unknown_group",
        }
    }

    pub fn label(&self) -> &'static str {
        "not_a_failure_name"
    }
}
"""


class G2CgkaEngineTest(unittest.TestCase):
    def tree(self, overrides: dict[str, str] | None = None) -> Path:
        files = {
            "Cargo.toml": ROOT_MANIFEST,
            "crates/cgka-engine/Cargo.toml": ENGINE_MANIFEST,
            "crates/traits/Cargo.toml": '[package]\nname = "cgka-traits"\n',
            "crates/marmot-session/Cargo.toml": SESSION_MANIFEST,
            "crates/cgka-conformance-simulator/Cargo.toml": SIM_MANIFEST,
            "crates/cgka-engine/src/lib.rs": "//! Uses `nostr::Event` only in docs.\npub mod account_identity_proof;\n",
            "crates/cgka-engine/src/account_identity_proof.rs": "use nostr::prelude::Keys;\n",
            "crates/cgka-engine/tests/engine/clock.rs": "// no sleep(…) here\nclock.advance(1);\n",
        }
        files.update(overrides or {})
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        for name, body in files.items():
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(body)
        return root

    def rule_ids(self, root: Path) -> list[str]:
        return [v.rsplit("[", 1)[1].rstrip("]") for v in g2_cgka_engine.check(root)]

    def test_clean_tree_passes(self):
        self.assertEqual(g2_cgka_engine.check(self.tree()), [])

    def test_engine_depending_on_a_higher_workspace_crate_is_flagged(self):
        manifest = ENGINE_MANIFEST.replace("nostr.workspace = true", "marmot-session.workspace = true")
        root = self.tree({"crates/cgka-engine/Cargo.toml": manifest})
        [violation] = g2_cgka_engine.check(root)
        self.assertIn("crates/cgka-engine/Cargo.toml:10:", violation)
        self.assertIn("`marmot-session`", violation)
        self.assertTrue(violation.endswith("[cgka-engine-deps]"))

    def test_engine_depending_on_a_storage_backend_target_dep_is_flagged(self):
        manifest = ENGINE_MANIFEST + "\n[target.'cfg(unix)'.dependencies]\nrusqlite = \"0.31\"\n"
        root = self.tree({"crates/cgka-engine/Cargo.toml": manifest})
        self.assertEqual(self.rule_ids(root), ["cgka-engine-deps"])

    def test_nostr_use_outside_the_identity_proof_is_flagged(self):
        root = self.tree({"crates/cgka-engine/src/send.rs": "fn f() {\n    let k = nostr::Keys::generate();\n}\n"})
        [violation] = g2_cgka_engine.check(root)
        self.assertIn("crates/cgka-engine/src/send.rs:2:", violation)
        self.assertTrue(violation.endswith("[cgka-engine-nostr-confined]"))

    def test_nostr_use_statement_is_flagged_but_routing_ids_are_not(self):
        root = self.tree({
            "crates/cgka-engine/src/a.rs": "use nostr::prelude::*;\n",
            "crates/cgka-engine/src/b.rs": "const ID: u16 = NOSTR_ROUTING_COMPONENT_ID;\nfn nostr_routing_of_group() {}\n",
        })
        self.assertEqual(self.rule_ids(root), ["cgka-engine-nostr-confined"])

    def test_nostr_use_in_an_inline_test_module_is_allowed_past_other_attributes(self):
        source = ('fn f() {}\n#[cfg(test)]\n#[expect(\n    clippy::disallowed_methods,\n    reason = "r"\n)]\n'
                  "mod tests {\n    use nostr::Keys;\n}\nfn g() { nostr::Keys::generate(); }\n")
        [violation] = g2_cgka_engine.check(self.tree({"crates/cgka-engine/src/send.rs": source}))
        self.assertIn("crates/cgka-engine/src/send.rs:10:", violation)

    def test_a_module_that_also_ships_behind_a_feature_stays_production(self):
        source = '#[cfg(any(test, feature = "test-support"))]\nmod helpers {\n    use nostr::Keys;\n}\n'
        [violation] = g2_cgka_engine.check(self.tree({"crates/cgka-engine/src/send.rs": source}))
        self.assertIn("crates/cgka-engine/src/send.rs:3:", violation)

    def test_a_module_behind_a_hyphenated_feature_name_stays_production(self):
        source = '#[cfg(all(feature = "foo-test", unix))]\nmod helpers {\n    use nostr::Keys;\n}\n'
        [violation] = g2_cgka_engine.check(self.tree({"crates/cgka-engine/src/send.rs": source}))
        self.assertIn("crates/cgka-engine/src/send.rs:3:", violation)

    def test_production_dependency_enabling_a_test_feature_is_flagged(self):
        manifest = SESSION_MANIFEST.replace(
            "cgka-engine.workspace = true", 'cgka-engine = { workspace = true, features = ["test-crash-hooks"] }'
        )
        root = self.tree({"crates/marmot-session/Cargo.toml": manifest})
        [violation] = g2_cgka_engine.check(root)
        self.assertIn("crates/marmot-session/Cargo.toml:", violation)
        self.assertIn("test-crash-hooks", violation)

    def test_non_test_feature_forwarding_or_default_enabling_a_test_feature_is_flagged(self):
        manifest = SESSION_MANIFEST.replace(
            "test-policy-overrides = [", 'default = ["overrides"]\noverrides = ['
        )
        root = self.tree({"crates/marmot-session/Cargo.toml": manifest})
        self.assertEqual(self.rule_ids(root), ["cgka-engine-test-features", "cgka-engine-test-features"])

    def test_engine_defaults_cannot_reach_test_hooks_indirectly(self):
        manifest = ENGINE_MANIFEST.replace(
            "[features]", '[features]\ndefault = ["normal"]\nnormal = ["test-policy-overrides"]'
        )
        root = self.tree({"crates/cgka-engine/Cargo.toml": manifest})
        self.assertEqual(self.rule_ids(root), ["cgka-engine-test-features"] * 2)

    def test_openmls_crates_on_different_revisions_are_flagged(self):
        manifest = ROOT_MANIFEST.replace('openmls_traits = { git = "https://example.invalid/openmls", rev = "aaa" }',
                                         'openmls_traits = { git = "https://example.invalid/openmls", rev = "bbb" }')
        root = self.tree({"Cargo.toml": manifest})
        self.assertEqual(self.rule_ids(root), ["openmls-single-rev", "openmls-single-rev"])

    def test_crate_pinning_openmls_itself_is_flagged(self):
        for header in ("", "[target.'cfg(unix)'.build-dependencies]\n"):
            with self.subTest(header=header):
                manifest = SESSION_MANIFEST + header + 'openmls = { git = "https://example.invalid/openmls", rev = "ccc" }\n'
                root = self.tree({"crates/marmot-session/Cargo.toml": manifest})
                self.assertEqual(self.rule_ids(root), ["openmls-single-rev"])

    def test_hakari_workspace_hack_may_name_openmls_directly(self):
        manifest = '[package]\nname = "workspace-hack"\n[dependencies]\nopenmls = { git = "https://example.invalid/openmls", rev = "aaa" }\n'
        self.assertEqual(g2_cgka_engine.check(self.tree({"crates/workspace-hack/Cargo.toml": manifest})), [])

    def test_pairwise_fork_recovery_identifiers_are_flagged_outside_comments(self):
        root = self.tree({
            "crates/marmot-app/src/events.rs": "// GroupEvent::ForkRecovered was deleted\nGroupEvent::ForkRecovered { .. } => {}\n",
        })
        [violation] = g2_cgka_engine.check(root)
        self.assertIn("crates/marmot-app/src/events.rs:2:", violation)
        self.assertTrue(violation.endswith("[cgka-engine-no-pairwise-fork-recovery]"))

    def audit_name_violations(self, function: str) -> list[str]:
        source = "crates/traits/src/error.rs"
        root = self.tree({g2_cgka_engine.AUDIT_NAME_LIST[0]: AUDIT_LIST, source: ERROR_KINDS})
        with mock.patch.object(g2_cgka_engine, "AUDIT_NAME_SOURCES", ((source, function),)):
            return g2_cgka_engine.check(root)

    def test_a_failure_name_the_audit_log_does_not_list_is_flagged(self):
        [violation] = self.audit_name_violations("privacy_safe_kind")
        self.assertTrue(violation.startswith("crates/traits/src/error.rs:6: the audit log writes `unknown_group`"))
        self.assertTrue(violation.endswith("[audit-failure-names]"))

    def test_a_source_of_failure_names_that_moved_is_flagged(self):
        [violation] = self.audit_name_violations("renamed_kind")
        self.assertIn("`renamed_kind` names no failures any more", violation)


if __name__ == "__main__":
    unittest.main()
