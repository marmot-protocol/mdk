import tempfile
import textwrap
import unittest
from pathlib import Path

import g1_marmot_app as rules


def write(root: Path, rel: str, text: str) -> None:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(textwrap.dedent(text), encoding="utf-8")


class TreeTest(unittest.TestCase):
    def setUp(self):
        self._dir = tempfile.TemporaryDirectory()
        self.root = Path(self._dir.name)

    def tearDown(self):
        self._dir.cleanup()


class TokioTestFlavor(TreeTest):
    def test_two_workers_and_paused_clocks_pass(self):
        write(self.root, "crates/marmot-app/src/a.rs", """
            #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
            async fn two() {}
            #[tokio::test(start_paused = true)]
            async fn paused() {}
            // The waiter must run on the test's own thread.
            #[tokio::test(flavor = "current_thread")]
            async fn reasoned() {}
        """)
        self.assertEqual(rules.check_tokio_test_flavor(self.root), [])

    def test_one_thread_test_without_reason_is_flagged(self):
        write(self.root, "crates/marmot-app/src/a.rs", """
            /// Doc comments describe the test, not the flavor.
            #[tokio::test]
            async fn bare() {}
            #[tokio::test(flavor = "multi_thread")]
            async fn unbounded() {}
        """)
        found = rules.check_tokio_test_flavor(self.root)
        self.assertEqual(len(found), 1, found)  # `///` counts as a comment line above
        self.assertIn("a.rs:5:", found[0])
        self.assertIn("[marmot-app-tokio-test-flavor]", found[0])

    def test_onboarding_unbounded_worker_exemption_is_per_test(self):
        path = "crates/marmot-app/src/runtime/onboarding/tests.rs"
        write(self.root, path, """\
            #[tokio::test(flavor = "multi_thread")]
            async fn late_publish_does_not_overwrite_a_newer_attempt() {}
            #[tokio::test(flavor = "multi_thread")]
            async fn another_onboarding_test() {}
        """)
        found = rules.check_tokio_test_flavor(self.root)
        self.assertEqual(len(found), 1, found)
        self.assertIn(f"{path}:3: multi_thread test without worker_threads", found[0])

    def test_reason_above_a_multiline_attribute_counts(self):
        write(self.root, "crates/marmot-app/src/a.rs", """
            // The waiter must run on the test's own thread.
            #[expect(
                clippy::disallowed_methods,
                reason = "the fixture writes a scratch file"
            )]
            #[tokio::test]
            async fn reasoned() {}
        """)
        self.assertEqual(rules.check_tokio_test_flavor(self.root), [])

    def test_current_thread_builder_in_tests_needs_reason(self):
        write(self.root, "crates/marmot-app/tests/b.rs", """
            fn run() {
                let rt = tokio::runtime::Builder::new_current_thread().build();
            }
            fn ok() {
                // A paused clock needs the current-thread runtime.
                let rt = tokio::runtime::Builder::new_current_thread().build();
            }
        """)
        found = rules.check_tokio_test_flavor(self.root)
        self.assertEqual([f.split(":")[1] for f in found], ["3"], found)

    def test_production_builder_is_not_a_test(self):
        write(self.root, "crates/marmot-app/src/nip46.rs", """
            fn wait() {
                let rt = tokio::runtime::Builder::new_current_thread().build();
            }
        """)
        self.assertEqual(rules.check_tokio_test_flavor(self.root), [])


class RustMinStack(TreeTest):
    def test_raised_stack_is_flagged(self):
        write(self.root, ".cargo/config.toml", '[env]\nRUST_MIN_STACK = "8388608"\n')
        write(self.root, "crates/marmot-app/src/lib.rs", 'fn f() { std::env::set_var("RUST_MIN_STACK", "1"); }\n')
        found = rules.check_rust_min_stack(self.root)
        self.assertEqual(len(found), 2, found)

    def test_four_mib_passes(self):
        write(self.root, ".cargo/config.toml", '[env]\nRUST_MIN_STACK = "4194304"\n')
        self.assertEqual(rules.check_rust_min_stack(self.root), [])


class TestFeatures(TreeTest):
    def test_dev_dependency_and_opt_in_feature_pass(self):
        write(self.root, "crates/host/Cargo.toml", """
            [package]
            name = "host"
            [features]
            default = []
            test-policy-overrides = ["marmot-app/test-policy-overrides"]
            [dependencies]
            marmot-app = { workspace = true }
            [dev-dependencies]
            marmot-app = { workspace = true, features = ["test-support"] }
        """)
        self.assertEqual(rules.check_test_features(self.root), [])

    def test_normal_dependency_and_default_reach_are_flagged(self):
        write(self.root, "crates/host/Cargo.toml", """
            [package]
            name = "host"
            [features]
            default = ["fast"]
            fast = ["marmot-app/test-policy-overrides"]
            [dependencies]
            marmot-app = { workspace = true, features = ["test-support"] }
        """)
        found = rules.check_test_features(self.root)
        self.assertEqual(len(found), 3, found)
        self.assertTrue(all("[marmot-app-test-features]" in f for f in found))
        self.assertTrue(any("feature `fast` reaches" in f for f in found))

    def test_marmot_app_defaults_reaching_its_own_test_features_are_flagged(self):
        write(self.root, "crates/marmot-app/Cargo.toml", """
            [package]
            name = "marmot-app"
            [features]
            default = ["test-support"]
            test-support = []
        """)
        [found] = rules.check_test_features(self.root)
        self.assertIn("default features reach test-only test-support", found)

    def test_renamed_dependency_and_own_non_test_forwarder_are_flagged(self):
        write(self.root, "crates/host/Cargo.toml", """
            [package]
            name = "host"
            [features]
            default = ["app/test-policy-overrides"]
            [dependencies]
            app = { package = "marmot-app", workspace = true }
        """)
        write(self.root, "crates/marmot-app/Cargo.toml", """
            [package]
            name = "marmot-app"
            [features]
            fast = ["test-policy-overrides"]
            test-policy-overrides = []
        """)
        found = rules.check_test_features(self.root)
        self.assertEqual(len(found), 2, found)
        self.assertTrue(any("host/Cargo.toml" in f and "app/test-policy-overrides" in f for f in found))
        self.assertTrue(any("marmot-app/Cargo.toml" in f and "feature `fast` reaches" in f for f in found))


class CursorSeal(TreeTest):
    def test_write_outside_the_seal_is_flagged(self):
        write(self.root, "crates/marmot-app/src/client/sync.rs", """
            impl AppClient {
                pub(crate) fn seal_transport_cursor(&mut self) {
                    self.checkpointed_transport_timestamp = Some(1);
                }
                fn shortcut(&mut self) {
                    self.checkpointed_transport_timestamp = Some(2);
                    if self.checkpointed_transport_timestamp == Some(2) {}
                }
                fn finish_transport_cursor(&mut self) {
                    self.checkpointed_transport_timestamp = None;
                }
            }
        """)
        found = rules.check_cursor_seal(self.root)
        self.assertEqual(len(found), 1, found)
        self.assertIn("sync.rs:7:", found[0])

    def test_test_fixtures_may_set_a_baseline(self):
        write(self.root, "crates/marmot-app/src/client/sync/x_tests.rs", """
            fn fixture(c: &mut AppClient) { c.checkpointed_transport_timestamp = Some(3); }
        """)
        self.assertEqual(rules.check_cursor_seal(self.root), [])


COMMANDS = """
impl AccountManager {
    pub async fn listed(&self) {
        self.read_from_state(
            lane,
            ReadClass::R3,
        )
    }
    pub async fn via_helper(&self) { self.helper().await }
    async fn helper(&self) {
        self.read_group_from_state(lane, ReadClass::R4, f)
    }
    pub async fn worker_read(&self) {
        let (command, respond, response) = self.read_command(account_ref, ReadClass::R6).await?;
    }
    pub async fn diagnostic_via_helper(&self) { self.helper().await }
}
"""


class ReadClassesDoc(TreeTest):
    def doc(self, rows: str) -> None:
        write(self.root, "docs/marmot-architecture/runtime-latency-telemetry.md",
              "### Host read classes\n\n| Class | Reads |\n| --- | --- |\n" + rows + "\n### Next\n")

    def test_matching_table_passes(self):
        write(self.root, "crates/marmot-app/src/runtime/commands.rs", COMMANDS)
        self.doc("| R3, x | from A: `listed` |\n| R4, y | from A: `via_helper` and its diagnostic form |\n"
                 "| R6, z | `worker_read` |")
        self.assertEqual(rules.check_read_classes_doc(self.root), [])

    def test_moved_or_unlisted_read_is_flagged(self):
        write(self.root, "crates/marmot-app/src/runtime/commands.rs", COMMANDS)
        # `listed` is documented as a worker read, `worker_read` as from A.
        self.doc("| R3, x | `listed` |\n| R4, y | from A: `via_helper` |\n| R6, z | from A: `worker_read` |")
        found = rules.check_read_classes_doc(self.root)
        self.assertEqual(len(found), 3, found)
        self.assertTrue(any("`listed`" in f and "R3 from A" in f for f in found))
        self.assertTrue(any("`worker_read` is listed from A" in f for f in found))

    def test_a_read_in_a_feature_file_is_checked(self):
        write(self.root, "crates/marmot-app/src/runtime/devices.rs", """
impl MarmotAppRuntime {
    pub async fn listed(&self) {
        self.accounts
            .read_from_state(account_ref, ReadClass::R2, f)
    }
    pub async fn unlisted(&self) {
        self.accounts
            .read_command(account_ref, ReadClass::R6, f)
    }
}
""")
        self.doc("| R2, x | from A: `listed` |")
        found = rules.check_read_classes_doc(self.root)
        self.assertEqual(len(found), 1, found)
        self.assertIn("`unlisted`", found[0])


class AgentsRouting(TreeTest):
    def test_bidirectional_links_pass(self):
        write(self.root, "crates/marmot-app/AGENTS.md", """
            # AGENTS.md - crates/marmot-app
            See [`src/media/AGENTS.md`](src/media/AGENTS.md) and [`tests/AGENTS.md`](tests/AGENTS.md#rules).
        """)
        write(self.root, "crates/marmot-app/src/media/AGENTS.md", """
            # AGENTS.md - media
            See [`../../AGENTS.md`](../../AGENTS.md).
        """)
        write(self.root, "crates/marmot-app/tests/AGENTS.md", """
            # AGENTS.md - tests
            See [`../AGENTS.md`](../AGENTS.md#verification).
        """)
        self.assertEqual(rules.check_agents_routing(self.root), [])

    def test_unlinked_nested_and_missing_backlink_are_flagged(self):
        write(self.root, "crates/marmot-app/AGENTS.md", """
            # AGENTS.md - crates/marmot-app
            See [`src/media/AGENTS.md`](src/media/AGENTS.md).
        """)
        write(self.root, "crates/marmot-app/src/media/AGENTS.md", """
            # AGENTS.md - media
            No link back to the crate entry point.
        """)
        write(self.root, "crates/marmot-app/src/runtime/AGENTS.md", """
            # AGENTS.md - runtime
            See [`../../AGENTS.md`](../../AGENTS.md).
        """)
        found = rules.check_agents_routing(self.root)
        self.assertEqual(len(found), 2, found)
        self.assertEqual(rules.check(self.root), found)
        self.assertTrue(
            any("crates/marmot-app/AGENTS.md:1:" in f and "src/runtime/AGENTS.md" in f and "[marmot-app-agents-routing]" in f for f in found),
            found,
        )
        self.assertTrue(
            any("crates/marmot-app/src/media/AGENTS.md:1:" in f and "does not link back" in f and "[marmot-app-agents-routing]" in f for f in found),
            found,
        )

    def test_monolithic_crate_without_nested_agents_passes(self):
        write(self.root, "crates/marmot-app/AGENTS.md", "# AGENTS.md - crates/marmot-app\n")
        self.assertEqual(rules.check_agents_routing(self.root), [])


if __name__ == "__main__":
    unittest.main()
