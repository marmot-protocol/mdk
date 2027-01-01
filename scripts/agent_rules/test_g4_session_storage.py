import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import g4_session_storage as g4  # noqa: E402


class Tree:
    def __init__(self):
        self._dir = tempfile.TemporaryDirectory()
        self.root = Path(self._dir.name)

    def write(self, rel: str, text: str) -> "Tree":
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        return self

    def close(self):
        self._dir.cleanup()


def rule_ids(violations):
    return [v.rsplit("[", 1)[1].rstrip("]") for v in violations]


class G4Case(unittest.TestCase):
    def setUp(self):
        self.tree = Tree()
        self.addCleanup(self.tree.close)

    def write(self, rel, text):
        self.tree.write(rel, text)


class CrateDeps(G4Case):
    def test_clean_manifests_pass(self):
        self.write("crates/traits/Cargo.toml", '[package]\nname = "cgka-traits"\n[dependencies]\nopenmls_traits.workspace = true\n')
        self.write("crates/fs-private/Cargo.toml", '[package]\nname = "fs-private"\n[dependencies]\nlibc.workspace = true\n')
        self.write(
            "crates/marmot-session/Cargo.toml",
            '[package]\nname = "marmot-session"\n[dependencies]\ncgka-engine.workspace = true\n'
            "[dev-dependencies]\nnostr.workspace = true\ntransport-nostr-adapter.workspace = true\n",
        )
        self.assertEqual(g4.check_crate_deps(self.tree.root), [])

    def test_forbidden_and_unlisted_dependencies_fail(self):
        self.write("crates/traits/Cargo.toml", '[package]\nname = "cgka-traits"\n[dependencies]\nopenmls.workspace = true\n')
        self.write("crates/fs-private/Cargo.toml", '[package]\nname = "fs-private"\n[dependencies]\nlibc.workspace = true\nserde = "1"\n')
        self.write("crates/media-store/Cargo.toml", '[package]\nname = "media-store"\n[dev-dependencies]\nrusqlite = "0.3"\n')
        self.write(
            "crates/marmot-account/Cargo.toml",
            '[package]\nname = "marmot-account"\n[target.\'cfg(unix)\'.dependencies]\ncgka-traits.workspace = true\n',
        )
        self.write("crates/marmot-pairing/Cargo.toml", '[package]\nname = "marmot-pairing"\n[dependencies]\ntokio = "1"\n')
        self.write("crates/marmot-session/Cargo.toml", '[package]\nname = "marmot-session"\n[dependencies]\nnostr-sdk = "1"\n')
        violations = g4.check_crate_deps(self.tree.root)
        self.assertEqual(len(violations), 6, violations)
        self.assertTrue(any("crates/fs-private/Cargo.toml:5:" in v and "`serde`" in v for v in violations), violations)


SESSION = '[package]\nname = "marmot-session"\n[features]\ntest-support = []\n'


class TestFeatures(G4Case):
    def test_dev_dependency_and_named_forwarding_pass(self):
        self.write("crates/marmot-session/Cargo.toml", SESSION)
        self.write(
            "crates/marmot-app/Cargo.toml",
            '[package]\nname = "marmot-app"\n[features]\ntest-policy-overrides = ["marmot-session/test-policy-overrides"]\n'
            "[dependencies]\nmarmot-session.workspace = true\n"
            '[dev-dependencies]\nmarmot-session = { workspace = true, features = ["test-support"] }\n',
        )
        self.write(
            "crates/cgka-conformance-simulator/Cargo.toml",
            '[package]\nname = "sim"\n[dependencies]\nstorage-sqlite = { workspace = true, features = ["test-support"] }\n',
        )
        self.assertEqual(g4.check_test_features(self.tree.root), [])

    def test_normal_dependency_misnamed_forwarder_and_default_fail(self):
        self.write(
            "crates/host/Cargo.toml",
            '[package]\nname = "host"\n[features]\ndefault = ["fast"]\nfast = ["marmot-pairing/test-support"]\n'
            '[dependencies]\nstorage-sqlite = { workspace = true, features = ["test-support"] }\n',
        )
        violations = g4.check_test_features(self.tree.root)
        self.assertEqual(rule_ids(violations), ["g4-test-features"] * 3, violations)

    def test_guarded_crate_defaults_reaching_its_own_test_features_fail(self):
        self.write(
            "crates/storage-sqlite/Cargo.toml",
            '[package]\nname = "storage-sqlite"\n[features]\ndefault = ["test-support", "replay"]\n'
            'replay = ["test-conformance-replay"]\ntest-support = []\ntest-conformance-replay = []\n',
        )
        violations = g4.check_test_features(self.tree.root)
        self.assertEqual(len(violations), 2, violations)
        self.assertTrue(any("feature `replay` reaches" in v for v in violations))
        self.assertTrue(any("default features reach test-only test-conformance-replay, test-support" in v
                            for v in violations))
        self.write(
            "crates/storage-sqlite/Cargo.toml",
            '[package]\nname = "storage-sqlite"\n[features]\ndefault = ["replay"]\nreplay = []\ntest-support = []\n',
        )
        self.assertEqual(g4.check_test_features(self.tree.root), [])


class SessionHostsNoEngine(G4Case):
    def test_host_with_both_fails_and_dev_engine_passes(self):
        self.write(
            "crates/ok/Cargo.toml",
            '[package]\nname = "ok"\n[dependencies]\nmarmot-session.workspace = true\n[dev-dependencies]\ncgka-engine.workspace = true\n',
        )
        self.assertEqual(g4.check_session_hosts_no_engine(self.tree.root), [])
        self.write(
            "crates/bad/Cargo.toml",
            '[package]\nname = "bad"\n[dependencies]\nmarmot-session.workspace = true\ncgka-engine.workspace = true\n',
        )
        self.assertEqual(
            rule_ids(g4.check_session_hosts_no_engine(self.tree.root)), ["g4-session-hosts-no-engine"]
        )


REGISTRY = """register_migrations! {
    #[path = "migrations/0001_initial_schema.rs"]
    mod migration_0001_initial_schema;
    #[path = "migrations/0002_more.rs"]
    mod migration_0002_more;
}
"""


class MigrationRegistry(G4Case):
    def setUp(self):
        super().setUp()
        self.write("crates/storage-sqlite/src/base/migrations/0001_initial_schema.rs", "")
        self.write("crates/storage-sqlite/src/base/migrations/0002_more.rs", "")
        self.write("crates/storage-sqlite/src/base/migrations/baseline.rs", "")

    def registry(self, text):
        self.write("crates/storage-sqlite/src/base/migrations.rs", text)
        return g4.check_migration_registry(self.tree.root)

    def test_consistent_registry_passes(self):
        self.assertEqual(self.registry(REGISTRY), [])

    def test_wrong_version_fails(self):
        violations = self.registry(REGISTRY.replace("migration_0002_more", "migration_0003_more"))
        self.assertEqual(rule_ids(violations), ["g4-migration-registry"], violations)
        self.assertIn("must be `migration_0002_more`", violations[0])

    def test_unpadded_or_unregistered_file_fails(self):
        self.write("crates/storage-sqlite/src/base/migrations/3_short.rs", "")
        self.write("crates/storage-sqlite/src/base/migrations/0003_orphan.rs", "")
        violations = self.registry(REGISTRY)
        self.assertEqual(len(violations), 2, violations)
        self.assertIn("3_short.rs", violations[0])
        self.assertIn("0003_orphan.rs", violations[1])

    def test_duplicate_or_reversed_versions_fail(self):
        first = '#[path = "migrations/0001_initial_schema.rs"] mod migration_0001_initial_schema;'
        second = '#[path = "migrations/0002_more.rs"] mod migration_0002_more;'
        for entries in (first + second + second, second + first):
            with self.subTest(entries=entries):
                violations = self.registry("register_migrations! {" + entries + "}")
                self.assertEqual(len(violations), 1, violations)
                self.assertIn("versions must increase", violations[0])

    def test_only_active_declarations_inside_the_registry_count(self):
        extra = '#[path = "migrations/0003_orphan.rs"] mod migration_0003_orphan;'
        self.write("crates/storage-sqlite/src/base/migrations/0003_orphan.rs", "")
        violations = self.registry(REGISTRY.replace("}", "// " + extra + "\n}") + extra)
        self.assertEqual(len(violations), 1, violations)
        self.assertIn("0003_orphan.rs:1: migration file is not in", violations[0])

    def test_gaps_and_foreign_key_scopes(self):
        extra = '#[path = "migrations/0005_rebuild.rs"] #[suspend_foreign_keys] mod migration_0005_rebuild;'
        registry = REGISTRY.replace("}", extra + "\n}")
        self.assertIn("missing `0005_rebuild.rs`", self.registry(registry)[0])
        self.write("crates/storage-sqlite/src/base/migrations/0005_rebuild.rs",
                   'pub(crate) const SUSPEND_FOREIGN_KEYS: &[&str] = &["children"];')
        self.assertEqual(self.registry(registry), [])
        violations = self.registry(registry.replace("#[suspend_foreign_keys]", ""))
        self.assertEqual(len(violations), 1, violations)
        self.assertIn("must match `SUSPEND_FOREIGN_KEYS`", violations[0])


class DbOpenSite(G4Case):
    def test_prepared_and_read_only_opens_pass(self):
        self.write(
            "crates/storage-sqlite/src/shared.rs",
            "fn open(path: &Path) {\n    ensure_private_db_files(path)?;\n    let c = open_sqlite(path);\n}\n"
            "fn ro(path: &Path) {\n    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY;\n"
            "    let c = open_sqlite_with_flags(path, flags);\n}\n"
            "#[cfg(test)]\nmod tests {\n    fn t() { open_sqlite(p); }\n}\n",
        )
        self.assertEqual(g4.check_db_open_site(self.tree.root), [])

    def test_unprepared_open_fails(self):
        self.write("crates/storage-sqlite/src/app/x.rs", "fn open(path: &Path) {\n    let c = open_sqlite(path);\n}\n")
        violations = g4.check_db_open_site(self.tree.root)
        self.assertEqual(violations[0].split(": ")[0], "crates/storage-sqlite/src/app/x.rs:2", violations)


class SqliteProcessSetup(G4Case):
    def test_only_the_setup_and_tests_open_raw_connections(self):
        self.write("crates/storage-sqlite/src/base/process_setup.rs", "fn f() {\n    Connection::open(path);\n}\n")
        self.write(
            "crates/a/src/lib.rs",
            "/// See [`Connection::open`].\nfn f() {\n    storage_sqlite::open_sqlite(path);\n}\n"
            "#[cfg(test)]\nmod tests {\n    fn t() { Connection::open_in_memory(); }\n}\n",
        )
        self.write("crates/a/src/tests.rs", "fn t() {\n    Connection::open(path);\n}\n")
        self.assertEqual(g4.check_sqlite_process_setup(self.tree.root), [])

    def test_raw_opens_fail(self):
        self.write(
            "crates/a/src/lib.rs",
            "fn f() {\n    Connection::open(path);\n    rusqlite::Connection::open_in_memory();\n"
            "    Connection::open_with_flags(path, flags);\n}\n",
        )
        violations = g4.check_sqlite_process_setup(self.tree.root)
        self.assertEqual([violation.split(": ")[0] for violation in violations],
                         [f"crates/a/src/lib.rs:{line}" for line in (2, 3, 4)], violations)


class OctalModeParser(G4Case):
    def test_only_fs_private_parses_octal(self):
        self.write("crates/fs-private/src/lib.rs", "let m = u32::from_str_radix(d, 8);\n")
        self.write("crates/a/src/lib.rs", "let m = u32::from_str_radix(d, 16);\n")
        self.assertEqual(g4.check_octal_mode_parser(self.tree.root), [])
        self.write("crates/b/src/lib.rs", "fn f() {\n    let m = u32::from_str_radix(\n        d,\n        8,\n    );\n}\n")
        violations = g4.check_octal_mode_parser(self.tree.root)
        self.assertEqual([v.split(": ")[0] for v in violations], ["crates/b/src/lib.rs:2"])

    def test_comments_and_strings_naming_the_call_pass(self):
        self.write("crates/a/src/lib.rs", "// never u32::from_str_radix(value, 8);\n"
                   'const HINT: &str = "u32::from_str_radix(value, 8)";\n')
        self.assertEqual(g4.check_octal_mode_parser(self.tree.root), [])


class OpenMlsLabels(G4Case):
    PATH = "crates/storage-sqlite/src/protocol/openmls_storage/provider.rs"

    def test_test_module_byte_strings_pass_and_production_ones_fail(self):
        self.write(self.PATH, 'fn f() { read(LABEL) }\n#[cfg(test)]\nmod tests {\n    fn t() { write(b"x") }\n}\n')
        self.assertEqual(g4.check_openmls_labels(self.tree.root), [])
        self.write(self.PATH, 'fn f() { read(b"Tree") }\n')
        self.assertEqual(rule_ids(g4.check_openmls_labels(self.tree.root)), ["g4-openmls-labels"])


class MessageDerivedColumns(G4Case):
    def test_other_modules_can_read_but_not_write_derived_columns(self):
        self.write("crates/storage-sqlite/src/protocol/storage/messages.rs", '"UPDATE cgka_messages SET openmls_content = ?1"\n')
        self.write("crates/storage-sqlite/src/base/migrations/0111_x.rs", '"ALTER TABLE cgka_messages ADD openmls_epoch"\n')
        self.write("crates/storage-sqlite/src/base/connection.rs", "let foreign_openmls_epoch = 1;\n")
        self.write("crates/storage-sqlite/src/protocol/storage/epochs.rs", '"SELECT openmls_epoch FROM cgka_messages"\n')
        self.assertEqual(g4.check_message_derived_columns(self.tree.root), [])
        for statement in (
            '"INSERT INTO cgka_messages (openmls_epoch) VALUES (?1)"',
            'r#"UPDATE cgka_messages\nSET openmls_content = ?1"#',
            '"UPDATE cgka_messages SET (openmls_content, openmls_epoch) = (?1, ?2) WHERE id = ?3"',
        ):
            with self.subTest(statement=statement):
                self.write("crates/storage-sqlite/src/protocol/storage/snapshots.rs", statement + "\n")
                self.assertEqual(rule_ids(g4.check_message_derived_columns(self.tree.root)), ["g4-message-derived-columns"])


class AccountHomeWrites(G4Case):
    def test_writes_outside_io_fail(self):
        self.write("crates/marmot-account/src/io.rs", "fn w() { fs::write(p, b) }\n")
        self.write(
            "crates/marmot-account/src/home.rs",
            "fn r() { fs::rename(a, b) }\n#[cfg(test)]\nmod tests {\n    fn t() { fs::write(p, b) }\n}\n",
        )
        self.assertEqual(g4.check_account_home_writes(self.tree.root), [])
        self.write("crates/marmot-account/src/home.rs", "fn w() { std::fs::write(p, b) }\n")
        self.assertEqual(rule_ids(g4.check_account_home_writes(self.tree.root)), ["g4-account-home-writes"])


class SessionTraceTarget(G4Case):
    def test_targets_name_their_top_level_module(self):
        self.write("crates/marmot-session/src/runtime.rs", 'const TRACE_TARGET: &str = "marmot_session::runtime";\n')
        self.write("crates/marmot-session/src/runtime/welcome.rs", 'tracing::info!(target: "marmot_session::runtime", method = "x");\n')
        self.assertEqual(g4.check_session_trace_target(self.tree.root), [])
        self.write("crates/marmot-session/src/session.rs", 'const TRACE_TARGET: &str = "marmot_session::runtime";\n')
        self.assertEqual(rule_ids(g4.check_session_trace_target(self.tree.root)), ["g4-session-trace-target"])


class NoShippedOpenSsl(G4Case):
    def test_forbids_openssl_in_shipped_crates_and_allows_dev_only(self):
        self.write(
            "Cargo.toml",
            '[workspace]\nmembers = ["crates/storage-sqlite", "crates/transport-nostr-adapter"]\n'
            '[workspace.dependencies]\nrusqlite = { version = "0.41.0", features = ["bundled-sqlcipher"] }\n',
        )
        self.write(
            "crates/storage-sqlite/Cargo.toml",
            '[package]\nname = "storage-sqlite"\n[dependencies]\nrusqlite.workspace = true\n',
        )
        self.write(
            "crates/transport-nostr-adapter/Cargo.toml",
            '[package]\nname = "transport-nostr-adapter"\n[dev-dependencies]\nopenssl.workspace = true\n',
        )
        self.assertEqual(g4.check_no_shipped_openssl(self.tree.root), [])

        self.write(
            "crates/storage-sqlite/Cargo.toml",
            '[package]\nname = "storage-sqlite"\n[dependencies]\nopenssl.workspace = true\n'
            'rusqlite = { workspace = true, features = ["bundled-sqlcipher-vendored-openssl"] }\n',
        )
        self.assertEqual(
            rule_ids(g4.check_no_shipped_openssl(self.tree.root)),
            ["g4-no-shipped-openssl", "g4-no-shipped-openssl"],
        )

        self.write(
            "Cargo.toml",
            '[workspace]\nmembers = ["crates/transport-nostr-adapter"]\n'
            '[workspace.dependencies]\nrusqlite = { version = "0.41.0", features = ["bundled-sqlcipher-vendored-openssl"] }\n',
        )
        self.assertEqual(rule_ids(g4.check_no_shipped_openssl(self.tree.root)), ["g4-no-shipped-openssl"])

    def test_catches_feature_and_transitive_lockfile_openssl(self):
        self.write(
            "Cargo.toml",
            '[workspace]\nmembers = ["crates/marmot-uniffi", "crates/transport-nostr-adapter"]\n',
        )
        self.write(
            "crates/marmot-uniffi/Cargo.toml",
            '[package]\nname = "marmot-uniffi"\n[dependencies]\ntransport-nostr-adapter.workspace = true\n',
        )
        self.write(
            "crates/transport-nostr-adapter/Cargo.toml",
            '[package]\nname = "transport-nostr-adapter"\n[dev-dependencies]\nopenssl.workspace = true\n',
        )
        self.write(
            "Cargo.lock",
            'version = 4\n'
            '[[package]]\nname = "marmot-uniffi"\ndependencies = ["transport-nostr-adapter"]\n'
            '[[package]]\nname = "transport-nostr-adapter"\ndependencies = ["openssl"]\n'
            '[[package]]\nname = "openssl"\ndependencies = ["openssl-sys"]\n',
        )
        # Dev-only openssl on transport-nostr-adapter is excluded from shipped normal graph.
        self.assertEqual(g4.check_no_shipped_openssl(self.tree.root), [])

        # Transitive third-party dependency reaching openssl-sys fails.
        self.write(
            "crates/marmot-uniffi/Cargo.toml",
            '[package]\nname = "marmot-uniffi"\n[dependencies]\nthird-party = "1"\n'
            '[features]\nbad = ["rusqlite/bundled-sqlcipher-vendored-openssl"]\n',
        )
        self.write(
            "Cargo.lock",
            'version = 4\n'
            '[[package]]\nname = "marmot-uniffi"\ndependencies = ["third-party"]\n'
            '[[package]]\nname = "third-party"\ndependencies = ["native-tls"]\n'
            '[[package]]\nname = "native-tls"\ndependencies = ["openssl-sys 0.9.111"]\n',
        )
        violations = g4.check_no_shipped_openssl(self.tree.root)
        self.assertEqual(rule_ids(violations), ["g4-no-shipped-openssl", "g4-no-shipped-openssl"])
        self.assertTrue(any("Cargo.lock:1:" in v and "native-tls -> openssl-sys" in v for v in violations), violations)

    def test_preserves_package_versions_when_walking_lockfile_edges(self):
        self.write(
            "Cargo.toml",
            '[workspace]\nmembers = ["crates/marmot-uniffi"]\n',
        )
        self.write(
            "crates/marmot-uniffi/Cargo.toml",
            '[package]\nname = "marmot-uniffi"\n[dependencies]\nshared-dep = "2"\n[dev-dependencies]\ndev-only = "1"\n',
        )
        self.write(
            "Cargo.lock",
            'version = 4\n'
            '[[package]]\nname = "marmot-uniffi"\nversion = "0.1.0"\ndependencies = ["shared-dep 2.0.0", "dev-only 1.0.0"]\n'
            '[[package]]\nname = "shared-dep"\nversion = "2.0.0"\ndependencies = []\n'
            '[[package]]\nname = "shared-dep"\nversion = "1.0.0"\ndependencies = ["openssl-sys 0.9.111"]\n'
            '[[package]]\nname = "dev-only"\nversion = "1.0.0"\ndependencies = ["shared-dep 1.0.0"]\n',
        )
        self.assertEqual(g4.check_no_shipped_openssl(self.tree.root), [])


if __name__ == "__main__":
    unittest.main()
