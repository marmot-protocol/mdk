"""Each g6_bindings_cli rule flags a violation and passes the clean tree."""

from __future__ import annotations

import tempfile
import textwrap
import unittest
from pathlib import Path

import g6_bindings_cli as rules

C_LIB = """
use crate::ffi_guard;

c_enum! {
    /// Mode.
    MarmotMode from ModeFfi { A, B, }
}

pub struct MarmotInput {
    pub automatic: u8,
    pub mode: u32,
}

/// Exported.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn marmot_ok(client: *const MarmotClient, input: *const MarmotInput, flag: u8) -> MarmotStatus {
    ffi_guard(|| MarmotStatus::Ok)
}

#[unsafe(no_mangle)]
pub extern "C" fn marmot_limit() -> u64 {
    let mut limit = 0;
    let _ = ffi_guard(|| { limit = 1; MarmotStatus::Ok });
    limit
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn marmot_alias(client: *const MarmotClient) -> MarmotStatus {
    unsafe { marmot_ok(client, std::ptr::null(), 0) }
}
"""

CLEAN = {
    "crates/marmot-c/src/lib.rs": C_LIB,
    "crates/marmot-c/Cargo.toml": '[package]\nname = "marmot-c"\n[dependencies]\nmarmot-uniffi.workspace = true\n'
    '[dev-dependencies]\nmarmot-app.workspace = true\n',
    "crates/marmot-c/c-bindings.sh": "cargo build -p marmot-c --features otlp-export\n",
    "crates/marmot-uniffi/Cargo.toml": '[package]\nname = "marmot-uniffi"\n[dependencies]\nmarmot-app.workspace = true\n',
    "crates/marmot-uniffi/xcframework.sh": "cargo build -p marmot-uniffi\n",
    "crates/agent-control/Cargo.toml": '[package]\nname = "agent-control"\n[dependencies]\nserde.workspace = true\n'
    'tokio = { workspace = true, features = ["io-util"] }\n',
    "crates/marmot-markdown/Cargo.toml": '[package]\nname = "marmot-markdown"\n[dependencies]\nmarmot-markdown-ast.workspace = true\n'
    '[dev-dependencies]\nserde_json.workspace = true\n',
    "crates/marmot-markdown-ast/Cargo.toml": '[package]\nname = "marmot-markdown-ast"\n[dependencies]\nserde.workspace = true\n',
    "crates/marmot-markdown/src/lib.rs": "pub use marmot_markdown_ast as ast;\n#[expect(\n    unsafe_code,\n    reason = \"r\"\n)]\nmod native;\n",
    "crates/marmot-markdown/odin/maps.odin": "package md\n// no map[string]int here\nRefMap :: struct { entries: []Entry }\n",
    "crates/marmot-markdown/odin/maps_test.odin": "package md\nm: map[string]int\n",
    "crates/marmot-uniffi/README.md": "# K\n\n## Contents\n\n- [Kotlin / Android](#kotlin--android)\n\n"
    "## Kotlin / Android\n\nThe call returns rows.\n\n```sh\n## not a heading\n```\n",
    "crates/marmot-c/README.md": "# C\n\n## Contents\n\n- [Build](#build)\n\n## Build\n\nBuild it.\n",
    "crates/cli/src/args.rs": textwrap.dedent("""
        pub(crate) enum DaemonCommand {
            Start {
                #[arg(long, value_name = "PATH")]
                data_dir: Option<PathBuf>,
            },
        }
        pub(crate) struct Args {
            #[serde(default)]
            #[arg(long, help = "Read an nsec from stdin")]
            pub(crate) nsec_stdin: bool,
            #[arg(long = "hidden-thing", hide = true)]
            hidden_thing: bool,
            #[arg(long, env = "WN_HOME")]
            home: Option<PathBuf>,
        }
    """),
    "crates/cli/src/daemon/lifecycle.rs": textwrap.dedent("""
        pub(crate) struct DaemonArgs {
            #[arg(long, value_name = "PATH")]
            data_dir: Option<PathBuf>,
        }
    """),
    "crates/cli/README.md": "wn daemon start --data-dir <dir>\nprintf nsec | wn login --nsec-stdin --home x\nWN_HOME\n",
}


class G6RulesTest(unittest.TestCase):
    def tree(self, overrides: dict[str, str] | None = None) -> Path:
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        for rel, text in {**CLEAN, **(overrides or {})}.items():
            path = root / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
        return root

    def assert_rule(self, overrides: dict[str, str], rule: str) -> list[str]:
        problems = rules.check(self.tree(overrides))
        self.assertTrue(problems, f"{rule} not reported")
        self.assertTrue(all(f"[{rule}]" in p for p in problems), problems)
        return problems

    def test_clean_tree_passes(self):
        self.assertEqual(rules.check(self.tree()), [])

    def test_unguarded_export(self):
        lib = C_LIB + '\n#[unsafe(no_mangle)]\npub extern "C" fn marmot_bad() -> u32 {\n    compute()\n}\n'
        problems = self.assert_rule({"crates/marmot-c/src/lib.rs": lib}, "c-ffi-guard")
        self.assertIn("marmot_bad", problems[0])

    def test_bool_or_enum_parameter(self):
        lib = C_LIB.replace("flag: u8", "flag: bool").replace("client: *const MarmotClient, input", "client: *const MarmotClient, mode: MarmotMode, input")
        problems = self.assert_rule({"crates/marmot-c/src/lib.rs": lib}, "c-abi-integer-inputs")
        self.assertEqual(len(problems), 2, problems)

    def test_borrowed_input_struct_fields(self):
        lib = C_LIB.replace("pub automatic: u8", "pub automatic: bool").replace("pub mode: u32", "pub mode: MarmotMode")
        self.assertEqual(len(self.assert_rule({"crates/marmot-c/src/lib.rs": lib}, "c-abi-integer-inputs")), 2)
        mirror = C_LIB.replace(
            "pub struct MarmotInput {\n    pub automatic: u8,\n    pub mode: u32,\n}",
            "c_mirror! {\n    MarmotInput from InputFfi {\n        opt_copy has_limit/limit: u64,\n    }\n}",
        )
        self.assert_rule({"crates/marmot-c/src/lib.rs": mirror}, "c-abi-integer-inputs")

    def test_dependency_direction(self):
        self.assert_rule({"crates/marmot-uniffi/Cargo.toml": CLEAN["crates/marmot-uniffi/Cargo.toml"] + "cgka-engine.workspace = true\n"},
                         "binding-dependency-direction")
        for dep in ("marmot-app.workspace = true", "tracing.workspace = true"):
            self.assert_rule({"crates/marmot-c/Cargo.toml": f'[package]\nname = "marmot-c"\n[dependencies]\n{dep}\n'},
                             "binding-dependency-direction")

    def test_dependency_allowlists(self):
        self.assert_rule({"crates/agent-control/Cargo.toml": CLEAN["crates/agent-control/Cargo.toml"] + "marmot-app.workspace = true\n"},
                         "agent-control-deps")
        self.assert_rule({"crates/marmot-markdown/Cargo.toml": '[package]\nname = "m"\n[dependencies]\nmarmot-markdown-ast.workspace = true\n'
                          'serde_json.workspace = true\n'}, "markdown-deps")
        self.assert_rule({"crates/marmot-markdown-ast/Cargo.toml": '[package]\nname = "a"\n[target.\'cfg(unix)\'.dependencies]\nlibc = "1"\n'},
                         "markdown-deps")

    def test_packager_test_policy(self):
        self.assert_rule({"crates/marmot-uniffi/xcframework.sh": "cargo build --features marmot-app/test-policy-overrides\n"},
                         "packager-no-test-policy")

    def test_binding_readme_contents_and_narration(self):
        readme = CLEAN["crates/marmot-c/README.md"] + "\n## Linked devices\n\nText.\n"
        self.assertIn("Linked devices", self.assert_rule({"crates/marmot-c/README.md": readme}, "binding-readme-contents")[0])
        readme = CLEAN["crates/marmot-uniffi/README.md"] + "\nThe open is now the same as before.\n"
        self.assert_rule({"crates/marmot-uniffi/README.md": readme}, "binding-readme-narration")

    def test_undocumented_cli_flag(self):
        args = CLEAN["crates/cli/src/args.rs"].replace("home: Option<PathBuf>,", "home: Option<PathBuf>,\n    #[arg(long)]\n    picture: Option<String>,")
        self.assertIn("--picture", self.assert_rule({"crates/cli/src/args.rs": args}, "readme-cli-flags")[0])
        self.assertIn("WN_HOME", self.assert_rule({"crates/cli/README.md": CLEAN["crates/cli/README.md"].replace("WN_HOME", "")},
                                                  "readme-cli-flags")[0])

    def test_daemon_start_flag_without_wnd_flag(self):
        args = CLEAN["crates/cli/src/args.rs"].replace("data_dir: Option<PathBuf>,\n    },",
                                                       "data_dir: Option<PathBuf>,\n        #[arg(long)]\n        logs_dir: Option<PathBuf>,\n    },")
        readme = CLEAN["crates/cli/README.md"] + "--logs-dir\n"
        self.assert_rule({"crates/cli/src/args.rs": args, "crates/cli/README.md": readme}, "cli-daemon-start-flags")

    def test_secret_argument(self):
        args = CLEAN["crates/cli/src/args.rs"].replace("pub(crate) nsec_stdin: bool,", "pub(crate) nsec: Option<String>,")
        readme = CLEAN["crates/cli/README.md"] + "--nsec\n"
        self.assert_rule({"crates/cli/src/args.rs": args, "crates/cli/README.md": readme}, "cli-secret-not-argv")

    def test_markdown_unsafe_scope(self):
        self.assert_rule({"crates/marmot-markdown/src/lib.rs": "#[allow(unsafe_code)]\nmod parser;\nmod native;\n"},
                         "markdown-unsafe-scope")
        self.assert_rule({"crates/marmot-markdown/src/lib.rs": "#[expect(unsafe_code, reason = \"r\")]\nmod parser;\n"},
                         "markdown-unsafe-scope")
        self.assert_rule({"crates/marmot-markdown/src/lib.rs": "#[expect(\n    unsafe_code,\n    reason = \"r\"\n)]\nmod parser;\n"},
                         "markdown-unsafe-scope")
        self.assert_rule({"crates/marmot-markdown/src/lib.rs": "#[expect(dead_code, unsafe_code, reason = \"r (x)\")]\nmod parser;\n"},
                         "markdown-unsafe-scope")
        self.assert_rule({"crates/marmot-markdown/src/lib.rs": "#![expect(unsafe_code, reason = \"r\")]\nmod native;\n"},
                         "markdown-unsafe-scope")

    def test_markdown_odin_bans(self):
        for code in ("m: map[string]int", 'import "core:math/rand"', "info := type_info_of(T)"):
            self.assert_rule({"crates/marmot-markdown/odin/maps.odin": f"package md\n{code}\n"}, "markdown-odin-bans")


if __name__ == "__main__":
    unittest.main()
