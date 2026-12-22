import hashlib
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))

import g3_transport  # noqa: E402

SAFETY = 'const RETIRED_RELAY_HOSTS: &[&str] = &["retired.example"];\n'
ADAPTER_MANIFEST = """[package]
name = "transport-nostr-adapter"

[features]
sdk = ["dep:nostr-sdk"]
test-support = []

[dependencies]
nostr-sdk = { workspace = true, optional = true }
"""
DIRECTORY_ERROR = """pub enum DirectoryError {
    InvalidPublicKey,
    Resource(ResourceError),
}
"""
APP_ERROR = """mod directory_error_tests {
    fn cases() { (DirectoryError::InvalidPublicKey, 1); (DirectoryError::Resource(x), 2); }
}
"""
V1 = "CREATE TABLE t (a INTEGER);\n"


class G3TransportTest(unittest.TestCase):
    def tree(self, files: dict[str, str]) -> Path:
        root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, root)
        base = {
            "crates/transport-nostr/src/safety.rs": SAFETY,
            "crates/transport-nostr-adapter/Cargo.toml": ADAPTER_MANIFEST,
            "crates/nostr-directory/src/error.rs": DIRECTORY_ERROR,
            "crates/marmot-app/src/error.rs": APP_ERROR,
            "crates/nostr-directory/src/cache/v1.sql": V1,
        }
        base.update(files)
        for name, body in base.items():
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(body.encode("utf-8"))
        return root

    def violations(self, files: dict[str, str]) -> list[str]:
        root = self.tree(files)
        pins = {"v1.sql": hashlib.sha256(V1.encode()).hexdigest()}
        with mock.patch.object(g3_transport, "FROZEN_DIRECTORY_SCHEMAS", pins):
            return g3_transport.check(root)

    def run_rule(self, files: dict[str, str], rule: str) -> list[str]:
        return [v for v in self.violations(files) if f"[{rule}]" in v]

    def test_clean_tree_passes(self):
        self.assertEqual(self.violations({}), [])

    def test_retired_relay_literal(self):
        allowed = {
            "crates/marmot-app/tests/relay.rs": 'let r = "wss://retired.example";\n',
            "crates/marmot-app/src/lib.rs": 'fn a() {}\n#[cfg(test)]\nmod tests {\n    const R: &str = "wss://retired.example";\n}\n',
            "crates/cli/CHANGELOG.md": "retired.example retired\n",
            "docs/release/0.1.0.md": "retired.example\n",
        }
        self.assertEqual(self.run_rule(allowed, "g3-retired-relay-literal"), [])
        [violation] = self.run_rule(
            {"docs/quickstart.md": "Use wss://Retired.Example for bootstrap.\n"}, "g3-retired-relay-literal"
        )
        self.assertIn("docs/quickstart.md:1: retired relay host retired.example", violation)
        [violation] = self.run_rule(
            {"crates/marmot-app/src/seeds.rs": 'const SEED: &str = "wss://retired.example";\n'},
            "g3-retired-relay-literal",
        )
        self.assertIn("crates/marmot-app/src/seeds.rs:1:", violation)

    def test_client_default(self):
        self.assertEqual(
            self.run_rule(
                {
                    "crates/nostr-directory/src/a.rs": "let c = RecordingRelayClient::default();\n"
                    '#[cfg(test)]\nmod tests {\n    let c = Client::default();\n}\n'
                },
                "g3-client-default",
            ),
            [],
        )
        [violation] = self.run_rule(
            {"crates/nostr-directory/src/a.rs": "let c = reqwest::Client::default();\n"}, "g3-client-default"
        )
        self.assertIn("crates/nostr-directory/src/a.rs:1:", violation)

    def test_crate_deps(self):
        [violation] = self.run_rule(
            {"crates/transport-nostr/Cargo.toml": "[dependencies]\nstorage-sqlite.workspace = true\n"},
            "g3-crate-deps",
        )
        self.assertIn("crates/transport-nostr/Cargo.toml:2: transport-nostr must not depend on storage-sqlite", violation)
        [violation] = self.run_rule(
            {"crates/nostr-directory/Cargo.toml": "[dev-dependencies]\nmarmot-app.workspace = true\n"},
            "g3-crate-deps",
        )
        self.assertIn("must not depend on marmot-app", violation)
        [violation] = self.run_rule(
            {"crates/transport-nostr-adapter/Cargo.toml": "[dependencies]\nnostr-sdk.workspace = true\n"},
            "g3-crate-deps",
        )
        self.assertIn("nostr-sdk must stay optional", violation)

    def test_test_support_dev_only(self):
        dev_only = {
            "crates/marmot-app/Cargo.toml": '[features]\ntest-support = ["transport-nostr/test-support"]\n'
            '[dev-dependencies]\nnostr-directory = { workspace = true, features = ["test-support"] }\n'
        }
        self.assertEqual(self.run_rule(dev_only, "g3-test-support-dev-only"), [])
        violations = self.run_rule(
            {
                "crates/marmot-app/Cargo.toml": '[features]\ndefault = ["transport-nostr/test-support"]\n'
                '[dependencies]\nnostr-directory = { workspace = true, features = ["test-support"] }\n'
            },
            "g3-test-support-dev-only",
        )
        self.assertEqual(len(violations), 2)
        harness = {"fuzz/Cargo.toml": '[dependencies]\nnostr-directory = { workspace = true, features = ["test-support"] }\n'}
        self.assertEqual(self.run_rule(harness, "g3-test-support-dev-only"), [])

    def test_transport_defaults_cannot_reach_own_test_support(self):
        manifest = (
            '[package]\nname = "transport-nostr"\n'
            '[features]\ndefault = ["extras"]\nextras = ["test-support"]\ntest-support = []\n'
        )
        found = self.run_rule({"crates/transport-nostr/Cargo.toml": manifest}, "g3-test-support-dev-only")
        self.assertEqual(len(found), 2)
        self.assertTrue(any("feature `extras` reaches" in f for f in found))
        self.assertTrue(any("default features reach test-only test-support" in f for f in found))

    def test_test_hook_gated(self):
        gated = {
            "crates/transport-nostr/src/lib.rs": '#[cfg(any(test, feature = "test-support"))]\npub mod test_support;\n'
            '    #[cfg(any(test, feature = "test-support"))]\n    #[doc(hidden)]\n    pub fn poke_for_test() {}\n',
            "crates/transport-nostr/src/test_support.rs": "pub fn free_for_test() {}\n",
        }
        self.assertEqual(self.run_rule(gated, "g3-test-hook-gated"), [])
        spaced = {
            "crates/transport-nostr/src/lib.rs": '#[cfg(any(test, feature = "test-support"))]\n#[doc(hidden)]\n'
            "pub mod test_support;\n    #[cfg(any(\n        test,\n        feature = \"test-support\",\n    ))]\n"
            "    #[doc(hidden)]\n    pub fn poke_for_test() {}\n",
        }
        self.assertEqual(self.run_rule(spaced, "g3-test-hook-gated"), [])
        violations = self.run_rule(
            {
                "crates/transport-nostr/src/lib.rs": "pub mod test_support;\n    #[doc(hidden)]\n"
                "    pub fn poke_for_test() {}\n"
            },
            "g3-test-hook-gated",
        )
        self.assertEqual(len(violations), 2)

    def test_directory_tracing_target(self):
        ok = {"crates/nostr-directory/src/sync/worker.rs": 'tracing::debug!(target: "nostr_directory::sync", method = "x");\n'}
        self.assertEqual(self.run_rule(ok, "g3-directory-tracing-target"), [])
        [violation] = self.run_rule(
            {"crates/nostr-directory/src/store.rs": 'tracing::debug!(target: "nostr_directory::cache", method = "x");\n'},
            "g3-directory-tracing-target",
        )
        self.assertIn("should be 'nostr_directory::store'", violation)

    def test_directory_public_modules(self):
        ok = {"crates/nostr-directory/src/lib.rs": "pub mod config;\npub mod error;\nmod store;\npub(crate) mod x;\n"}
        self.assertEqual(self.run_rule(ok, "g3-directory-public-modules"), [])
        [violation] = self.run_rule(
            {"crates/nostr-directory/src/lib.rs": "pub mod store;\n"}, "g3-directory-public-modules"
        )
        self.assertIn("public module store", violation)

    def test_directory_error_row(self):
        [violation] = self.run_rule(
            {
                "crates/nostr-directory/src/error.rs": DIRECTORY_ERROR.replace(
                    "    Resource", "    TransportClosed,\n    Resource"
                )
            },
            "g3-directory-error-row",
        )
        self.assertIn("DirectoryError::TransportClosed has no row", violation)

    def test_directory_frozen_schema(self):
        [changed] = self.run_rule(
            {"crates/nostr-directory/src/cache/v1.sql": V1 + "ALTER TABLE t ADD b;\n"}, "g3-directory-frozen-schema"
        )
        self.assertIn("frozen schema changed", changed)
        [unpinned] = self.run_rule(
            {"crates/nostr-directory/src/cache/v2.sql": "CREATE TABLE u (a);\n"}, "g3-directory-frozen-schema"
        )
        self.assertIn("new schema file; pin sha256", unpinned)

    def test_nip59_single_wrap(self):
        ok = {
            "crates/transport-nostr-peeler/src/nip59.rs": "use nostr::nips::nip59::GiftWrapBuilder;\n",
            "crates/transport-nostr-peeler/src/lib.rs": "pub use nip59::gift_wrap_rumor;\n",
            "crates/marmot-app/src/x.rs": "fn a() {}\n#[cfg(test)]\nmod tests {\n    use nostr::nips::nip59::GiftWrapBuilder;\n}\n",
        }
        self.assertEqual(self.run_rule(ok, "g3-nip59-single-wrap"), [])
        [violation] = self.run_rule(
            {"crates/marmot-app/src/notifications.rs": "let wrap = GiftWrapBuilder::new(server, rumor);\n"},
            "g3-nip59-single-wrap",
        )
        self.assertIn("crates/marmot-app/src/notifications.rs:1:", violation)

    def test_routing_tag_single(self):
        ok = {"crates/nostr-directory/src/a.rs": 'let slot = event.tag_value("d");\nlet g = event.single_tag_value("h")?;\n'}
        self.assertEqual(self.run_rule(ok, "g3-routing-tag-single"), [])
        violations = self.run_rule(
            {"crates/transport-nostr-peeler/src/event.rs": 'let g = self.tag_value("h");\nlet p = self.tag_values(RECIPIENT_TAG);\n'},
            "g3-routing-tag-single",
        )
        self.assertEqual(len(violations), 2)

    def test_nip104_kind(self):
        ok = {"crates/marmot-c/examples/smoke.rs": "let k = Kind::MlsKeyPackageRelays;\n"}
        self.assertEqual(self.run_rule(ok, "g3-nip104-kind"), [])
        violations = self.run_rule(
            {"crates/marmot-app/src/kp.rs": "let a = Kind::MlsKeyPackage;\nlet b = Kind::Custom(443);\n"},
            "g3-nip104-kind",
        )
        self.assertEqual(len(violations), 2)


if __name__ == "__main__":
    unittest.main()
