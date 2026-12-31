#!/usr/bin/env python3
"""Command and record drift at the C boundary."""
import errno
import io
import json
import os
import subprocess
import sys
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import Mock, call, patch

import check_c_binding_parity as parity
from c_record_parity import parity_errors, record_fields


class Publication(unittest.TestCase):
    def test_interrupted_generation_exposes_only_published_modules(self):
        out = Path(self.enterContext(TemporaryDirectory())) / "src"
        published = out / parity.OUTPUTS[0]
        published.parent.mkdir(parents=True)
        published.write_text("fn previous() {}")

        def interrupted():
            yield b"fn pending() {}"
            self.assertEqual(list(parity.sources(out)), [(published, "fn previous() {}")])
            raise InterruptedError

        with self.assertRaises(InterruptedError):
            parity._publish(out, interrupted())
        self.assertEqual(published.read_text(), "fn previous() {}")


class HostToolReuse(unittest.TestCase):
    def test_clean_cargo_env_preserves_main_target_and_host_rustflags(self):
        tmp = Path(self.enterContext(TemporaryDirectory()))
        repo = tmp / "repo"
        repo.mkdir()
        (repo / "Cargo.toml").write_text("[profile.dev]\n")
        cargo_home = tmp / "cargo-home"
        cargo_home.mkdir()
        base_env = {
            "PATH": "/usr/bin",
            "CARGO_HOME": str(cargo_home),
            "CARGO_TARGET_DIR": "/custom/target",
            "CARGO_BUILD_BUILD_DIR": "/custom/build",
            "CARGO_BUILD_TARGET": "aarch64-linux-android",
            "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS": "-Clink-arg=-Wl,--compress-debug-sections=zlib",
            "CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER": "aarch64-clang",
            "RUSTFLAGS": "-D warnings",
            "RUSTC_BOOTSTRAP": "1",
            "RUSTC_WORKSPACE_WRAPPER": "clippy-driver",
            "CARGO_FEATURE_ALLOC_AUDIT": "1",
        }
        with (
            patch.object(parity, "REPO", repo),
            patch.dict(os.environ, base_env, clear=True),
        ):
            main_env = parity._clean_cargo_env(
                isolated_cache=None,
                host="x86_64-unknown-linux-gnu",
                private_target_dir=Path("/private/target"),
                shared_build_dir=Path("/shared/build"),
            )
            self.assertEqual(main_env["CARGO_TARGET_DIR"], "/private/target")
            self.assertEqual(main_env["CARGO_BUILD_BUILD_DIR"], "/shared/build")
            self.assertEqual(
                main_env["CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS"],
                "-Clink-arg=-Wl,--compress-debug-sections=zlib",
            )
            # Preserves Cargo's effective strip setting when symbols are not stripped
            # (important so `CARGO_PROFILE_DEV_DEBUG=0` keeps warmed fingerprints).
            self.assertNotIn("CARGO_PROFILE_DEV_STRIP", main_env)
            for stripped in (
                "CARGO_BUILD_TARGET",
                "CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER",
                "RUSTFLAGS",
                "RUSTC_BOOTSTRAP",
                "RUSTC_WORKSPACE_WRAPPER",
                "CARGO_FEATURE_ALLOC_AUDIT",
            ):
                self.assertNotIn(stripped, main_env)

            iso = Path("/tmp/isolated-cache")
            iso_env = parity._clean_cargo_env(isolated_cache=iso, host="x86_64-unknown-linux-gnu")
            self.assertEqual(iso_env["CARGO_TARGET_DIR"], str(iso))
            self.assertEqual(iso_env["CARGO_BUILD_BUILD_DIR"], str(iso))
            self.assertEqual(iso_env["CARGO_PROFILE_DEV_STRIP"], "none")
            self.assertNotIn("CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS", iso_env)

    def test_clean_cargo_env_overrides_strip_only_when_symbols_would_be_stripped(self):
        tmp = Path(self.enterContext(TemporaryDirectory()))
        repo = tmp / "repo"
        (repo / ".cargo").mkdir(parents=True)
        (repo / "Cargo.toml").write_text("[profile.dev]\ndebug = 0\n")
        cargo_home = tmp / "cargo-home"
        cargo_home.mkdir()

        # Unset, "none", "debuginfo", "false": preserved without injecting explicit override.
        for strip_val in (None, "none", "debuginfo", "false"):
            base_env = {"CARGO_HOME": str(cargo_home), "CARGO_PROFILE_DEV_DEBUG": "0"}
            if strip_val is not None:
                base_env["CARGO_PROFILE_DEV_STRIP"] = strip_val
            with (
                patch.object(parity, "REPO", repo),
                patch.dict(os.environ, base_env, clear=True),
            ):
                env = parity._clean_cargo_env(isolated_cache=None, host="x86_64-unknown-linux-gnu")
                if strip_val is None:
                    self.assertNotIn("CARGO_PROFILE_DEV_STRIP", env)
                else:
                    self.assertEqual(env["CARGO_PROFILE_DEV_STRIP"], strip_val)

        # Env "symbols" / "true" -> forced to "none".
        for strip_val in ("symbols", "true"):
            with (
                patch.object(parity, "REPO", repo),
                patch.dict(
                    os.environ,
                    {"CARGO_HOME": str(cargo_home), "CARGO_PROFILE_DEV_STRIP": strip_val},
                    clear=True,
                ),
            ):
                env = parity._clean_cargo_env(isolated_cache=None, host="x86_64-unknown-linux-gnu")
                self.assertEqual(env["CARGO_PROFILE_DEV_STRIP"], "none")

        # Cargo config `profile.dev.strip = "symbols"` -> forced to "none"; `"debuginfo"` -> preserved.
        (cargo_home / "config.toml").write_text('[profile.dev]\nstrip = "symbols"\n')
        with (
            patch.object(parity, "REPO", repo),
            patch.dict(os.environ, {"CARGO_HOME": str(cargo_home)}, clear=True),
        ):
            env = parity._clean_cargo_env(isolated_cache=None, host="x86_64-unknown-linux-gnu")
            self.assertEqual(env["CARGO_PROFILE_DEV_STRIP"], "none")

        (cargo_home / "config.toml").write_text('[profile.dev]\nstrip = "debuginfo"\n')
        with (
            patch.object(parity, "REPO", repo),
            patch.dict(os.environ, {"CARGO_HOME": str(cargo_home)}, clear=True),
        ):
            env = parity._clean_cargo_env(isolated_cache=None, host="x86_64-unknown-linux-gnu")
            self.assertNotIn("CARGO_PROFILE_DEV_STRIP", env)

        # Workspace Cargo.toml `profile.dev.strip = true` -> forced to "none".
        (cargo_home / "config.toml").unlink()
        (repo / "Cargo.toml").write_text("[profile.dev]\nstrip = true\n")
        with (
            patch.object(parity, "REPO", repo),
            patch.dict(os.environ, {"CARGO_HOME": str(cargo_home)}, clear=True),
        ):
            env = parity._clean_cargo_env(isolated_cache=None, host="x86_64-unknown-linux-gnu")
            self.assertEqual(env["CARGO_PROFILE_DEV_STRIP"], "none")

    def test_build_host_tools_main_vs_isolated_invocation(self):
        fake_stdout = "\n".join([
            json.dumps({
                "reason": "compiler-artifact",
                "target": {"name": "marmot_uniffi"},
                "filenames": ["/ws/target/debug/libmarmot_uniffi.rlib", "/ws/target/debug/libmarmot_uniffi.so"],
            }),
            json.dumps({
                "reason": "compiler-artifact",
                "target": {"name": "marmot-c-bindgen"},
                "executable": "/ws/target/debug/marmot-c-bindgen",
            }),
        ])
        with (
            patch.object(parity, "_host_triple", return_value="x86_64-unknown-linux-gnu"),
            patch.object(parity, "_configured_build_target", return_value=None),
            patch.object(
                parity.subprocess,
                "run",
                return_value=subprocess.CompletedProcess([], 0, stdout=fake_stdout),
            ) as run_mock,
        ):
            lib, bin_ = parity.build_host_tools(isolated_cache=None)
            self.assertEqual((lib, bin_), ("/ws/target/debug/libmarmot_uniffi.so", "/ws/target/debug/marmot-c-bindgen"))
            main_cmd = run_mock.call_args.args[0]
            self.assertNotIn("--target", main_cmd)
            self.assertIn("marmot-uniffi", main_cmd)
            self.assertIn("marmot-c-bindgen", main_cmd)
            self.assertIn("workspace-hack", main_cmd)

            cache = Path("/ws/target/marmot-c-host")
            parity.build_host_tools(isolated_cache=cache, host="x86_64-unknown-linux-gnu")
            iso_cmd = run_mock.call_args.args[0]
            self.assertIn("--target", iso_cmd)
            self.assertNotIn("workspace-hack", iso_cmd)
            self.assertEqual(run_mock.call_args.kwargs["env"]["CARGO_TARGET_DIR"], str(cache))

    def test_build_host_tools_selects_host_when_cargo_config_sets_foreign_target(self):
        tmp = Path(self.enterContext(TemporaryDirectory()))
        repo = tmp / "repo"
        (repo / ".cargo").mkdir(parents=True)
        (repo / ".cargo" / "config.toml").write_text('[build]\ntarget = "aarch64-linux-android"\n')
        (repo / "crates" / "workspace-hack").mkdir(parents=True)
        (repo / "crates" / "workspace-hack" / "Cargo.toml").write_text('[package]\nname = "workspace-hack"\n')

        fake_stdout = "\n".join([
            json.dumps({
                "reason": "compiler-artifact",
                "target": {"name": "marmot_uniffi"},
                "filenames": ["/ws/target/x86_64-unknown-linux-gnu/debug/libmarmot_uniffi.so"],
            }),
            json.dumps({
                "reason": "compiler-artifact",
                "target": {"name": "marmot-c-bindgen"},
                "executable": "/ws/target/x86_64-unknown-linux-gnu/debug/marmot-c-bindgen",
            }),
        ])
        with (
            patch.object(parity, "REPO", repo),
            patch.dict(os.environ, {"CARGO_HOME": str(tmp / "cargo-home")}, clear=True),
            patch.object(parity, "_host_triple", return_value="x86_64-unknown-linux-gnu"),
            patch.object(
                parity.subprocess,
                "run",
                return_value=subprocess.CompletedProcess([], 0, stdout=fake_stdout),
            ) as run_mock,
        ):
            parity.build_host_tools(isolated_cache=None)
            cmd = run_mock.call_args.args[0]
            self.assertEqual(cmd[cmd.index("--target") + 1], "x86_64-unknown-linux-gnu")

        # Also detects `build.target` from CARGO_HOME/config.toml when the repo config omits it.
        (repo / ".cargo" / "config.toml").write_text("[env]\nRUST_MIN_STACK = \"4194304\"\n")
        (tmp / "cargo-home").mkdir()
        (tmp / "cargo-home" / "config.toml").write_text('[build]\ntarget = ["wasm32-unknown-unknown"]\n')
        with (
            patch.object(parity, "REPO", repo),
            patch.dict(os.environ, {"CARGO_HOME": str(tmp / "cargo-home")}, clear=True),
        ):
            self.assertEqual(parity._configured_build_target(repo, os.environ), ["wasm32-unknown-unknown"])

        # Cargo prefers extensionless `config` over `config.toml` in the same directory
        # and ignores a malformed `config.toml` when `config` is present.
        (tmp / "cargo-home" / "config").write_text('[build]\ntarget = "aarch64-apple-ios"\n')
        (tmp / "cargo-home" / "config.toml").write_text("not = valid = toml [[[\n")
        with (
            patch.object(parity, "REPO", repo),
            patch.dict(os.environ, {"CARGO_HOME": str(tmp / "cargo-home")}, clear=True),
        ):
            self.assertEqual(parity._configured_build_target(repo, os.environ), "aarch64-apple-ios")

        # Relative CARGO_HOME resolves against Cargo's cwd (`repo`), not Python's cwd.
        rel_home = repo / "rel-cargo-home"
        rel_home.mkdir()
        (rel_home / "config.toml").write_text('[build]\ntarget = "riscv64gc-unknown-none-elf"\n')
        with (
            patch.object(parity, "REPO", repo),
            patch.dict(os.environ, {"CARGO_HOME": "rel-cargo-home"}, clear=True),
        ):
            self.assertEqual(parity._configured_build_target(repo, os.environ), "riscv64gc-unknown-none-elf")

        # Uses env["HOME"] (not Path.home()), survives missing HOME / RuntimeError,
        # PermissionError on ancestor .cargo, and malformed TOML without crashing.
        custom_home = tmp / "custom-home"
        (custom_home / ".cargo").mkdir(parents=True)
        (custom_home / ".cargo" / "config.toml").write_text('[build]\ntarget = "wasm32-wasip1"\n')
        with patch.object(parity, "REPO", repo):
            self.assertEqual(
                parity._configured_build_target(repo, {"HOME": str(custom_home)}),
                "wasm32-wasip1",
            )
        with (
            patch.object(parity, "REPO", repo),
            patch.object(Path, "home", side_effect=RuntimeError("no home")),
        ):
            self.assertIsNone(parity._configured_build_target(repo, {}))
        (custom_home / ".cargo" / "config.toml").write_text("not = valid = toml [[[\n")
        with patch.object(parity, "REPO", repo):
            self.assertEqual(
                parity._configured_build_target(repo, {"HOME": str(custom_home)}),
                "<unknown>",
            )
        real_is_file = Path.is_file

        def denying_is_file(self_path: Path) -> bool:
            if self_path.parent == custom_home / ".cargo":
                raise PermissionError("EACCES")
            return real_is_file(self_path)

        with (
            patch.object(parity, "REPO", repo),
            patch.object(Path, "is_file", denying_is_file),
        ):
            self.assertIsNone(parity._configured_build_target(repo, {"HOME": str(custom_home)}))

        # Python 3.10 lacks stdlib `tomllib`: fall back to passing `--target <host>` conservatively.
        with (
            patch.dict(sys.modules, {"tomllib": None}),
            patch.object(parity, "_host_triple", return_value="x86_64-unknown-linux-gnu"),
            patch.object(
                parity.subprocess,
                "run",
                return_value=subprocess.CompletedProcess([], 0, stdout=fake_stdout),
            ) as run_mock,
        ):
            parity.build_host_tools(isolated_cache=None)
            cmd = run_mock.call_args.args[0]
            self.assertEqual(cmd[cmd.index("--target") + 1], "x86_64-unknown-linux-gnu")

    def test_shell_helper_exports_prebuilt_generated_dir_to_child_commands(self):
        tmp = Path(self.enterContext(TemporaryDirectory()))
        fake_ws = tmp / "ws"
        (fake_ws / "scripts").mkdir(parents=True)
        (fake_ws / "scripts" / "check_c_binding_parity.py").write_text(
            "import json, pathlib, sys\n"
            "assert sys.argv[1] == '--prepare-generated'\n"
            "pathlib.Path(sys.argv[2]).write_text(json.dumps({\n"
            "    'MARMOT_C_PREBUILT_GENERATED_DIR': '/fake/generated/digest',\n"
            "}))\n"
        )
        work = tmp / "work"
        work.mkdir()
        helper = parity.REPO / "crates" / "marmot-c" / "c-host-tools.sh"
        env = {k: v for k, v in os.environ.items() if not k.startswith("MARMOT_C_PREBUILT_")}
        out = subprocess.check_output(
            [
                "bash",
                "-euo",
                "pipefail",
                "-c",
                'source "$1"; export_marmot_c_host_tools "$2" "$3"; '
                'python3 -c "import os; print(os.environ[\'MARMOT_C_PREBUILT_GENERATED_DIR\'])"',
                "_",
                str(helper),
                str(fake_ws),
                str(work),
            ],
            env=env,
            text=True,
        )
        self.assertEqual(out.splitlines(), ["/fake/generated/digest"])

        # Fallback exit code (3: unusable host cdylib/metadata) warns and returns 0
        # without exporting so marmot-c/build.rs falls back to isolated marmot-c-host.
        (fake_ws / "scripts" / "check_c_binding_parity.py").write_text(
            f"import sys; sys.exit({parity.FALLBACK_EXIT_CODE})\n"
        )
        res = subprocess.run(
            [
                "bash",
                "-euo",
                "pipefail",
                "-c",
                'source "$1"; export_marmot_c_host_tools "$2" "$3"; '
                'python3 -c "import os; print(os.environ.get(\'MARMOT_C_PREBUILT_GENERATED_DIR\', \'UNSET\'))"',
                "_",
                str(helper),
                str(fake_ws),
                str(work),
            ],
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertEqual(res.stdout.splitlines(), ["UNSET"])
        self.assertIn("falling back", res.stderr)

        # Ordinary Rust compile error (exit 1) fails immediately instead of falling back
        # to a 500-crate isolated marmot-c-host rebuild.
        (fake_ws / "scripts" / "check_c_binding_parity.py").write_text("import sys; sys.exit(1)\n")
        fail = subprocess.run(
            [
                "bash",
                "-euo",
                "pipefail",
                "-c",
                'source "$1"; export_marmot_c_host_tools "$2" "$3"',
                "_",
                str(helper),
                str(fake_ws),
                str(work),
            ],
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertEqual(fail.returncode, 1)
        self.assertNotIn("falling back", fail.stderr)

    def test_prebuilt_generated_dir_validation_and_cross_compile_fallback(self):
        tmp = Path(self.enterContext(TemporaryDirectory()))
        gen_dir = tmp / "generated"
        for i, name in enumerate(parity.OUTPUTS):
            p = gen_dir / name
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(f"pub fn m{i}() {{}}\n")

        # Unset -> None (fallback).
        with patch.dict(os.environ, {"HOST": "x86_64-unknown-linux-gnu", "TARGET": "x86_64-unknown-linux-gnu"}, clear=True):
            self.assertIsNone(parity._prebuilt_generated_dir())

        # Native with complete module set -> returns resolved Path.
        native_env = {
            "HOST": "x86_64-unknown-linux-gnu",
            "TARGET": "x86_64-unknown-linux-gnu",
            parity.PREBUILT_GENERATED_DIR_ENV: str(gen_dir),
        }
        with patch.dict(os.environ, native_env, clear=True):
            self.assertEqual(parity._prebuilt_generated_dir(), gen_dir.resolve())

        # Cross-compilation ignores prebuilt env var and falls back cleanly.
        cross_env = {**native_env, "TARGET": "aarch64-unknown-linux-gnu"}
        with patch.dict(os.environ, cross_env, clear=True):
            self.assertIsNone(parity._prebuilt_generated_dir())

        # Relative path, missing dir, incomplete dir, or symlink escaping root fail closed.
        incomplete = tmp / "incomplete"
        (incomplete / parity.OUTPUTS[0]).parent.mkdir(parents=True)
        (incomplete / parity.OUTPUTS[0]).write_text("pub fn only_one() {}\n")

        escaped = tmp / "escaped"
        outside = tmp / "outside.rs"
        outside.write_text("pub fn outside() {}\n")
        for name in parity.OUTPUTS:
            p = escaped / name
            p.parent.mkdir(parents=True, exist_ok=True)
            if name == parity.OUTPUTS[0]:
                p.symlink_to(outside)
            else:
                p.write_text("pub fn ok() {}\n")

        for bad_env, pattern in [
            ({parity.PREBUILT_GENERATED_DIR_ENV: "relative/generated"}, "must be an absolute path"),
            ({parity.PREBUILT_GENERATED_DIR_ENV: str(tmp / "missing")}, "does not exist"),
            ({parity.PREBUILT_GENERATED_DIR_ENV: str(incomplete)}, "missing generated module"),
            ({parity.PREBUILT_GENERATED_DIR_ENV: str(escaped)}, "missing generated module"),
        ]:
            with self.subTest(bad_env=bad_env), patch.dict(os.environ, bad_env, clear=True):
                with self.assertRaisesRegex(ValueError, pattern):
                    parity._prebuilt_generated_dir()

    def test_generated_src_build_uses_prebuilt_modules_without_spawning_cargo_or_bindgen(self):
        tmp = Path(self.enterContext(TemporaryDirectory()))
        out_dir = tmp / "out"
        gen_dir = tmp / "prebuilt-gen"
        for i, name in enumerate(parity.OUTPUTS):
            p = gen_dir / name
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(f"pub fn m{i}() {{}}\n")

        env = {
            "OUT_DIR": str(out_dir),
            "HOST": "x86_64-unknown-linux-gnu",
            "TARGET": "x86_64-unknown-linux-gnu",
            parity.PREBUILT_GENERATED_DIR_ENV: str(gen_dir),
        }
        stdout = io.StringIO()
        with (
            patch.dict(os.environ, env, clear=True),
            patch.object(parity, "build_host_tools", side_effect=AssertionError("must not spawn cargo")),
            patch.object(parity, "_run_bindgen", side_effect=AssertionError("must not spawn bindgen")),
            patch.object(parity, "_format_modules", side_effect=AssertionError("must not spawn rustfmt")),
            redirect_stdout(stdout),
        ):
            result = parity.generated_src(build=True)
        self.assertEqual(result, out_dir / "src")
        self.assertEqual((result / parity.OUTPUTS[0]).read_text(), "pub fn m0() {}\n")
        rerun_lines = stdout.getvalue().splitlines()
        self.assertEqual(len(rerun_lines), len(parity.OUTPUTS))
        for name in parity.OUTPUTS:
            self.assertIn(f"cargo::rerun-if-changed={(gen_dir.resolve() / name)}", rerun_lines)

    def test_expand_c_sources_inlines_includes_and_fails_closed(self):
        tmp = Path(self.enterContext(TemporaryDirectory()))
        c_src = tmp / "src"
        gen = tmp / "gen"
        c_src.mkdir()
        (gen / "nested").mkdir(parents=True)
        (c_src / "lib.rs").write_text(
            '/// Doc example: include!(concat!(env!("OUT_DIR"), "/src/nonexistent.rs"));\n'
            '/* Outer /* nested block comment: include!(concat!(env!("OUT_DIR"), "/src/nope.rs")); */ */\n'
            'const EXAMPLE_STR: &str = "include!(concat!(env!(\\"OUT_DIR\\"), \\"/src/nope.rs\\"));";\n'
            'const EXAMPLE_RAW: &str = r#"include!(concat!(env!("OUT_DIR"), "/src/nope.rs"));"#;\n'
            'const QUOTE_CHAR: char = \'"\';\n'
            'const BACKSLASH_CHAR: char = \'\\\\\';\n'
            'const ESCAPED_QUOTE_CHAR: char = \'\\\'\';\n'
            'fn lifetime_check<\'a>(x: &\'a str) -> &\'a str { x }\n'
            'include!(concat!(env!("OUT_DIR"), "/src/generated.rs"));\n'
            '#[cfg(test)]\n#[path = "tests/client.rs"]\nmod client_tests;\n'
            '#[cfg(test)]\nmod tests {}\n'
        )
        (gen / "generated.rs").write_text(
            'pub mod inner {\n    include!(concat!(env!("OUT_DIR"), "/src/nested/part.rs"));\n}\n'
        )
        (gen / "nested" / "part.rs").write_text("pub const X: u32 = 1;\n")

        with patch.object(parity, "C_SRC", c_src):
            expanded = parity.expand_c_sources(gen)
            self.assertIn("pub const X: u32 = 1;", expanded)
            self.assertIn('Doc example: include!(concat!(env!("OUT_DIR"), "/src/nonexistent.rs"));', expanded)
            self.assertIn('r#"include!(concat!(env!("OUT_DIR"), "/src/nope.rs"));"#', expanded)
            self.assertNotIn("include!(", parity._strip_rust_non_code(expanded))
            # Verify escaped char literals individually so a broken scanner cannot pass by pairing across lines.
            self.assertEqual(parity._strip_rust_non_code("const A: char = '\\\\'; fn after() {}").strip(), "const A: char =  ; fn after() {}")
            self.assertEqual(parity._strip_rust_non_code("const B: char = '\\''; fn after() {}").strip(), "const B: char =  ; fn after() {}")

            # Production macro_rules! (including raw identifiers and comments before `!`) fails closed.
            for macro_src in (
                "macro_rules! gen_it { () => {}; }\n",
                "macro_rules! r#gen { () => {}; }\n",
                "macro_rules /* comment */ ! gen_it { () => {}; }\n",
            ):
                (gen / "nested" / "part.rs").write_text(macro_src)
                with self.assertRaisesRegex(ValueError, "macro_rules"):
                    parity.expand_c_sources(gen)

            # Unresolved include! (parens, brackets, braces, comment before `!`) fails closed.
            for inc_src in (
                'include!("other.rs");\n',
                'include!["other.rs"];\n',
                'include! { "other.rs" };\n',
                'include /* comment */ !("other.rs");\n',
            ):
                (gen / "nested" / "part.rs").write_text(inc_src)
                with self.assertRaisesRegex(ValueError, "unresolved include"):
                    parity.expand_c_sources(gen)

            # Out-of-line mod declaration fails closed (cbindgen would silently drop it).
            (gen / "nested" / "part.rs").write_text("pub mod orphan;\n")
            with self.assertRaisesRegex(ValueError, "out-of-line mod"):
                parity.expand_c_sources(gen)

            # Path traversal outside generated dir fails closed.
            (gen / "nested" / "part.rs").write_text('include!(concat!(env!("OUT_DIR"), "/src/../outside.rs"));\n')
            with self.assertRaisesRegex(ValueError, "does not exist inside"):
                parity.expand_c_sources(gen)

            # Unexpected handwritten production file in C_SRC fails closed.
            (gen / "nested" / "part.rs").write_text("pub const X: u32 = 1;\n")
            (c_src / "extra.rs").write_text("pub fn handwritten() {}\n")
            with self.assertRaisesRegex(ValueError, "unexpected non-test source files"):
                parity.expand_c_sources(gen)

    def test_main_target_build_isolates_private_target_dir_from_shared_overwrite(self):
        tmp = Path(self.enterContext(TemporaryDirectory()))
        shared_target = tmp / "shared-target"
        shared_build = tmp / "shared-build"
        (shared_target / "debug").mkdir(parents=True)
        shared_build.mkdir(parents=True)
        shared_lib = shared_target / "debug" / "libmarmot_uniffi.so"
        shared_bin = shared_target / "debug" / "marmot-c-bindgen"
        shared_lib.write_bytes(b"initial-shared-lib")
        shared_bin.write_bytes(b"initial-shared-bin")

        seen_priv_dirs: list[Path] = []

        def fake_cargo_run(cmd, *, env, **_kwargs):
            self.assertEqual(env["CARGO_BUILD_BUILD_DIR"], str(shared_build))
            priv_target = Path(env["CARGO_TARGET_DIR"])
            self.assertNotEqual(priv_target.resolve(), shared_target.resolve())
            self.assertTrue(priv_target.is_dir())
            seen_priv_dirs.append(priv_target)

            priv_debug = priv_target / "debug"
            priv_debug.mkdir(parents=True, exist_ok=True)
            priv_lib = priv_debug / "libmarmot_uniffi.so"
            priv_bin = priv_debug / "marmot-c-bindgen"
            priv_lib.write_bytes(b"checkout-A-lib")
            priv_bin.write_bytes(b"checkout-A-bin")

            # Simulate checkout B winning Cargo's lock the instant A's build finishes
            # and overwriting the shared target/debug artifacts before A reads them.
            shared_lib.write_bytes(b"checkout-B-lib")
            shared_bin.write_bytes(b"checkout-B-bin")

            stdout = "\n".join([
                json.dumps({
                    "reason": "compiler-artifact",
                    "target": {"name": "marmot_uniffi"},
                    "filenames": [str(priv_lib)],
                }),
                json.dumps({
                    "reason": "compiler-artifact",
                    "target": {"name": "marmot-c-bindgen"},
                    "executable": str(priv_bin),
                }),
            ])
            return subprocess.CompletedProcess(cmd, 0, stdout=stdout)

        def fake_bindgen(library: str, binary: str, *, abi=None):
            self.assertEqual(Path(library).read_bytes(), b"checkout-A-lib")
            self.assertEqual(Path(binary).read_bytes(), b"checkout-A-bin")
            return [f"pub fn from_checkout_a_{i}() {{}}\n" for i in range(len(parity.OUTPUTS))]

        out_json = tmp / "work" / "generated-bindings.json"
        with (
            patch.object(parity, "_cargo_dirs", return_value=(shared_target, shared_build)),
            patch.object(parity, "_host_triple", return_value="x86_64-unknown-linux-gnu"),
            patch.object(parity, "_configured_build_target", return_value=None),
            patch.object(parity, "_build_and_generate_via_surface_stub", return_value=None),
            patch.object(parity, "published_abi", return_value="abi"),
            patch.object(parity.subprocess, "run", side_effect=fake_cargo_run),
            patch.object(parity, "_run_bindgen", side_effect=fake_bindgen),
            patch.object(parity, "_format_modules", side_effect=lambda mods: [m.encode() for m in mods]),
            patch.object(parity.sys, "argv", ["check_c_binding_parity.py", "--prepare-generated", str(out_json)]),
        ):
            self.assertEqual(parity.main(), 0)

        self.assertEqual(len(seen_priv_dirs), 1)
        # Private CARGO_TARGET_DIR is removed immediately once bindgen finishes.
        self.assertFalse(seen_priv_dirs[0].exists())
        payload = json.loads(out_json.read_text())
        gen_dir = Path(payload[parity.PREBUILT_GENERATED_DIR_ENV])
        self.assertTrue(gen_dir.is_relative_to(shared_target / "marmot-c-host" / "generated"))
        self.assertEqual((gen_dir / parity.OUTPUTS[0]).read_text(), "pub fn from_checkout_a_0() {}\n")
        # Only the ten small Rust modules are stored — no shared libraries or executables.
        stored_files = [p for p in gen_dir.rglob("*") if p.is_file()]
        self.assertEqual(len(stored_files), len(parity.OUTPUTS))
        self.assertTrue(all(p.suffix == ".rs" for p in stored_files))

    def test_prepare_generated_cli_snapshots_modules_and_distinguishes_exit_codes(self):
        tmp = Path(self.enterContext(TemporaryDirectory()))
        target_dir = tmp / "target"
        modules_a = [f"pub fn version_a_{i}() {{}}\n".encode() for i in range(len(parity.OUTPUTS))]
        modules_b = [f"pub fn version_b_{i}() {{}}\n".encode() for i in range(len(parity.OUTPUTS))]

        out_json = tmp / "work" / "generated.json"
        with (
            patch.object(parity, "_build_and_generate_main_target", return_value=(modules_a, target_dir)),
            patch.object(parity.sys, "argv", ["check_c_binding_parity.py", "--prepare-generated", str(out_json)]),
        ):
            self.assertEqual(parity.main(), 0)

        payload = json.loads(out_json.read_text())
        snap_dir = Path(payload[parity.PREBUILT_GENERATED_DIR_ENV])
        self.assertTrue(snap_dir.is_relative_to(target_dir / "marmot-c-host" / "generated"))
        first_mtime = (snap_dir / parity.OUTPUTS[0]).stat().st_mtime_ns

        # Consecutive run with unchanged generated modules reuses the exact same snapshot path
        # and keeps every `.rs` file's timestamp untouched.
        out_json_2 = tmp / "work2" / "generated.json"
        with (
            patch.object(parity, "_build_and_generate_main_target", return_value=(modules_a, target_dir)),
            patch.object(parity.sys, "argv", ["check_c_binding_parity.py", "--prepare-generated", str(out_json_2)]),
        ):
            self.assertEqual(parity.main(), 0)
        self.assertEqual(json.loads(out_json_2.read_text()), payload)
        self.assertEqual((snap_dir / parity.OUTPUTS[0]).stat().st_mtime_ns, first_mtime)

        # Changed bindings publish a distinct content-addressed snapshot without mutating the first.
        out_json_3 = tmp / "work3" / "generated.json"
        with (
            patch.object(parity, "_build_and_generate_main_target", return_value=(modules_b, target_dir)),
            patch.object(parity.sys, "argv", ["check_c_binding_parity.py", "--prepare-generated", str(out_json_3)]),
        ):
            self.assertEqual(parity.main(), 0)
        payload3 = json.loads(out_json_3.read_text())
        self.assertNotEqual(payload3[parity.PREBUILT_GENERATED_DIR_ENV], payload[parity.PREBUILT_GENERATED_DIR_ENV])
        self.assertEqual((snap_dir / parity.OUTPUTS[0]).read_bytes(), modules_a[0])
        self.assertEqual((Path(payload3[parity.PREBUILT_GENERATED_DIR_ENV]) / parity.OUTPUTS[0]).read_bytes(), modules_b[0])

        # Unusable host artifact (missing cdylib / stripped metadata) exits with FALLBACK_EXIT_CODE (3).
        out_json_4 = tmp / "work4" / "generated.json"
        with (
            patch.object(
                parity,
                "_build_and_generate_main_target",
                side_effect=parity.HostArtifactUnusableError("stripped symbols"),
            ),
            patch.object(parity.sys, "argv", ["check_c_binding_parity.py", "--prepare-generated", str(out_json_4)]),
            redirect_stderr(io.StringIO()) as err,
        ):
            self.assertEqual(parity.main(), parity.FALLBACK_EXIT_CODE)
        self.assertFalse(out_json_4.exists())
        self.assertIn("stripped symbols", err.getvalue())

        # Ordinary Rust compile error exits 1 (NOT fallback code 3).
        out_json_5 = tmp / "work5" / "generated.json"
        with (
            patch.object(
                parity,
                "_build_and_generate_main_target",
                side_effect=subprocess.CalledProcessError(101, ["cargo"]),
            ),
            patch.object(parity.sys, "argv", ["check_c_binding_parity.py", "--prepare-generated", str(out_json_5)]),
        ):
            self.assertEqual(parity.main(), 1)
        self.assertFalse(out_json_5.exists())

        # Ordinary generator failure (e.g. unmapped MarmotKitError -> bindgen exit 1)
        # exits 1 (NOT fallback code 3).
        out_json_6 = tmp / "work6" / "generated.json"
        with (
            patch.object(
                parity,
                "_build_and_generate_main_target",
                side_effect=subprocess.CalledProcessError(1, ["marmot-c-bindgen"]),
            ),
            patch.object(parity.sys, "argv", ["check_c_binding_parity.py", "--prepare-generated", str(out_json_6)]),
        ):
            self.assertEqual(parity.main(), 1)
        self.assertFalse(out_json_6.exists())

    def test_incomplete_cached_snapshot_is_repaired_for_reuse(self):
        root = Path(self.enterContext(TemporaryDirectory())) / "generated"
        modules = [f"pub fn module_{i}() {{}}\n".encode() for i in range(len(parity.OUTPUTS))]
        snapshot = root / parity._generated_modules_digest(modules)
        kept = snapshot / parity.OUTPUTS[0]
        kept.parent.mkdir(parents=True)
        kept.write_bytes(modules[0])
        os.utime(kept, (1_000_000, 1_000_000))
        kept_mtime = kept.stat().st_mtime_ns
        os.utime(snapshot, (1_000_000, 1_000_000))
        old_snapshot_mtime = snapshot.stat().st_mtime_ns

        published = parity._snapshot_generated_modules(modules, root)

        self.assertEqual(published, snapshot.resolve())
        self.assertEqual([(published / name).read_bytes() for name in parity.OUTPUTS], modules)
        self.assertEqual(kept.stat().st_mtime_ns, kept_mtime)
        self.assertGreater(snapshot.stat().st_mtime_ns, old_snapshot_mtime)
        self.assertEqual(list(root.glob(".stage-*")), [])
        self.assertEqual(parity._snapshot_generated_modules(modules, root), published)

    def test_nested_snapshot_repair_is_locked_and_survives_the_next_prune(self):
        root = Path(self.enterContext(TemporaryDirectory())) / "generated"
        modules = [f"pub fn module_{i}() {{}}\n".encode() for i in range(len(parity.OUTPUTS))]
        other_modules = [data.replace(b"module_", b"other_") for data in modules]
        snapshot = root / parity._generated_modules_digest(modules)
        missing_module = snapshot / parity.OUTPUTS[-1]
        for name, data in zip(parity.OUTPUTS[:-1], modules[:-1], strict=True):
            target = snapshot / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
        old_time = 1_000_000
        os.utime(snapshot, (old_time, old_time))
        for index in range(parity._SNAPSHOT_RETENTION):
            other = root / f"old-{index}"
            other.mkdir()
            os.utime(other, (old_time + 100, old_time + 100))

        real_replace = os.replace
        real_prune = parity._prune_old_snapshots

        def assert_cache_lock_is_held():
            with (root / ".snapshot.lock").open("a+b") as candidate:
                with self.assertRaises(OSError) as raised:
                    if parity.fcntl is None:
                        import msvcrt

                        candidate.seek(0)
                        msvcrt.locking(candidate.fileno(), msvcrt.LK_NBLCK, 1)
                    else:
                        parity.fcntl.flock(candidate.fileno(), parity.fcntl.LOCK_EX | parity.fcntl.LOCK_NB)
                self.assertIn(raised.exception.errno, (errno.EACCES, errno.EAGAIN))

        def replace_while_locked(source, target):
            assert_cache_lock_is_held()
            real_replace(source, target)

        def prune_while_locked(*args, **kwargs):
            assert_cache_lock_is_held()
            real_prune(*args, **kwargs)

        with (
            patch.object(parity.os, "replace", side_effect=replace_while_locked),
            patch.object(parity, "_prune_old_snapshots", side_effect=prune_while_locked),
        ):
            self.assertEqual(parity._snapshot_generated_modules(modules, root), snapshot.resolve())
            # Publish a different digest before any cache hit can refresh the
            # repaired snapshot. A nested-only repair leaves its root mtime old.
            parity._snapshot_generated_modules(other_modules, root)

        self.assertEqual([(snapshot / name).read_bytes() for name in parity.OUTPUTS], modules)
        os.utime(missing_module, (old_time, old_time))
        module_mtime = missing_module.stat().st_mtime_ns
        self.assertEqual(parity._snapshot_generated_modules(modules, root), snapshot.resolve())
        self.assertEqual(missing_module.stat().st_mtime_ns, module_mtime)

    def test_windows_host_cache_lock_retries_only_lock_contention(self):
        lock_path = Path(self.enterContext(TemporaryDirectory())) / "cache.lock"
        windows_lock = Mock(side_effect=[OSError(errno.EACCES, "contention"), None, None])
        runtime = SimpleNamespace(locking=windows_lock, LK_NBLCK=2, LK_UNLCK=0)
        with (
            patch.object(parity, "fcntl", None),
            patch.dict(sys.modules, {"msvcrt": runtime}),
            patch.object(parity.time, "sleep") as pause,
        ):
            with parity._host_cache_lock(lock_path):
                self.assertEqual(windows_lock.call_count, 2)
            fd = windows_lock.call_args.args[0]
            self.assertEqual(windows_lock.call_args_list, [call(fd, 2, 1), call(fd, 2, 1), call(fd, 0, 1)])
            pause.assert_called_once_with(0.1)

            windows_lock.reset_mock(side_effect=True)
            windows_lock.side_effect = OSError(errno.EINVAL, "invalid acquisition")
            with self.assertRaisesRegex(OSError, "invalid acquisition"):
                with parity._host_cache_lock(lock_path):
                    self.fail("a failed acquisition cannot enter the lock")
            windows_lock.assert_called_once()

    def test_snapshot_pruning_and_concurrent_publish_collision(self):
        tmp = Path(self.enterContext(TemporaryDirectory()))
        host_root = tmp / "marmot-c-host"
        snapshots_root = host_root / "generated"
        snapshots_root.mkdir(parents=True)

        # Create 5 old snapshots (keep aged + 3 newest retained aged + 2 evicted aged),
        # 1 old orphaned `.stage-*`, 1 recent `.stage-*`, 1 old orphaned `.target-*`, 1 recent `.target-*`.
        old_time = 1_000_000.0
        for idx, name in enumerate(("old1", "old2", "old3", "old4", "old5", "keep", ".stage-old")):
            d = snapshots_root / name
            d.mkdir()
            os.utime(d, (old_time + idx * 10, old_time + idx * 10))
        stage_recent = snapshots_root / ".stage-recent"
        stage_recent.mkdir()
        target_old = host_root / ".target-old"
        target_old.mkdir()
        os.utime(target_old, (old_time, old_time))
        target_recent = host_root / ".target-recent"
        target_recent.mkdir()

        parity._prune_old_snapshots(snapshots_root, keep="keep", host_root=host_root)
        remaining = {p.name for p in snapshots_root.iterdir()}
        # Keeps `keep` (even when aged), the 3 newest non-keep snapshots (`old5`, `old4`, `old3`,
        # matching _SNAPSHOT_RETENTION = 4), and `.stage-recent`; prunes `old1`, `old2`, `.stage-old`.
        self.assertEqual(remaining, {"keep", "old3", "old4", "old5", ".stage-recent"})
        self.assertEqual({p.name for p in host_root.iterdir()}, {"generated", ".target-recent"})

        # Concurrent publish collision: `os.replace` raises EEXIST because another process
        # published the exact same digest first; `_snapshot_generated_modules` cleans up staging
        # and returns the existing immutable snapshot.
        modules = [f"pub fn race_{i}() {{}}\n".encode() for i in range(len(parity.OUTPUTS))]
        digest = parity._generated_modules_digest(modules)
        winner = snapshots_root / digest

        def racing_replace(_src, _dst):
            for name, data in zip(parity.OUTPUTS, modules, strict=True):
                p = winner / name
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_bytes(data)
            raise OSError(errno.EEXIST, "File exists")

        with patch.object(parity.os, "replace", side_effect=racing_replace):
            snap_dir = parity._snapshot_generated_modules(modules, snapshots_root)
        self.assertEqual(snap_dir, winner.resolve())
        self.assertEqual(
            [p for p in snapshots_root.iterdir() if p.name.startswith(".stage-") and p.name != ".stage-recent"],
            [],
        )

    def test_standalone_generate_retries_only_on_unusable_host_artifacts(self):
        tmp = Path(self.enterContext(TemporaryDirectory()))
        target_dir = tmp / "target"
        build_dir = tmp / "build"
        iso_lib = tmp / "iso" / "libmarmot_uniffi.so"
        iso_bin = tmp / "iso" / "marmot-c-bindgen"
        iso_lib.parent.mkdir()
        iso_lib.write_bytes(b"iso-lib")
        iso_bin.write_bytes(b"iso-bin")

        main_lib = tmp / "main" / "libmarmot_uniffi.so"
        main_bin = tmp / "main" / "marmot-c-bindgen"
        main_lib.parent.mkdir()
        main_lib.write_bytes(b"stripped-lib")
        main_bin.write_bytes(b"main-bin")

        fake_modules = [f"pub fn m{i}() {{}}" for i in range(len(parity.OUTPUTS))]

        # Case 1: Ordinary Cargo compile error fails immediately WITHOUT retrying isolated cache.
        calls: list[Path | None] = []

        def fake_build_compile_error(*, cargo="cargo", isolated_cache=None, **_kw):
            calls.append(isolated_cache)
            raise subprocess.CalledProcessError(101, [cargo, "build"])

        with (
            patch.dict(os.environ, {}, clear=True),
            patch.object(parity, "published_abi", return_value="abi"),
            patch.object(parity, "_cargo_dirs", return_value=(target_dir, build_dir)),
            patch.object(parity, "_build_and_generate_via_surface_stub", return_value=None),
            patch.object(parity, "build_host_tools", side_effect=fake_build_compile_error),
            redirect_stderr(io.StringIO()) as err,
        ):
            with self.assertRaises(subprocess.CalledProcessError):
                parity._generate_modules(build=False)
        self.assertEqual(calls, [None])
        self.assertNotIn("retrying with isolated", err.getvalue())

        # Case 2: Cargo exits 0 without a cdylib (e.g. `+crt-static`) -> retries isolated cache.
        calls.clear()

        def fake_build_missing_cdylib(*, cargo="cargo", isolated_cache=None, **_kw):
            calls.append(isolated_cache)
            if isolated_cache is None:
                raise parity.HostArtifactUnusableError("missing cdylib")
            return str(iso_lib), str(iso_bin)

        with (
            patch.dict(os.environ, {}, clear=True),
            patch.object(parity, "published_abi", return_value="abi"),
            patch.object(parity, "_cargo_dirs", return_value=(target_dir, build_dir)),
            patch.object(parity, "_host_triple", return_value="x86_64-unknown-linux-gnu"),
            patch.object(parity, "_build_and_generate_via_surface_stub", return_value=None),
            patch.object(parity, "build_host_tools", side_effect=fake_build_missing_cdylib),
            patch.object(parity, "_run_bindgen", return_value=fake_modules),
            patch.object(parity, "_format_modules", side_effect=lambda mods: [m.encode() for m in mods]),
            redirect_stderr(io.StringIO()) as err,
        ):
            modules = parity._generate_modules(build=False)
        self.assertEqual(len(modules), len(parity.OUTPUTS))
        self.assertEqual(calls, [None, target_dir / "marmot-c-host"])
        self.assertIn("retrying with isolated marmot-c-host cache", err.getvalue())

        # Case 3: Cargo exits 0 with stripped symbols (`marmot-c-bindgen` exits
        # FALLBACK_EXIT_CODE = 3 for unreadable UniFFI metadata) -> retries isolated cache.
        calls.clear()

        def fake_build_stripped(*, cargo="cargo", isolated_cache=None, **_kw):
            calls.append(isolated_cache)
            if isolated_cache is None:
                return str(main_lib), str(main_bin)
            return str(iso_lib), str(iso_bin)

        def fake_bindgen(lib, _bin, *, abi=None):
            if Path(lib).read_bytes() == b"stripped-lib":
                raise subprocess.CalledProcessError(parity.FALLBACK_EXIT_CODE, ["bindgen"])
            return fake_modules

        with (
            patch.dict(os.environ, {}, clear=True),
            patch.object(parity, "published_abi", return_value="abi"),
            patch.object(parity, "_cargo_dirs", return_value=(target_dir, build_dir)),
            patch.object(parity, "_host_triple", return_value="x86_64-unknown-linux-gnu"),
            patch.object(parity, "_build_and_generate_via_surface_stub", return_value=None),
            patch.object(parity, "build_host_tools", side_effect=fake_build_stripped),
            patch.object(parity, "_run_bindgen", side_effect=fake_bindgen),
            patch.object(parity, "_format_modules", side_effect=lambda mods: [m.encode() for m in mods]),
            redirect_stderr(io.StringIO()) as err,
        ):
            modules = parity._generate_modules(build=False)
        self.assertEqual(len(modules), len(parity.OUTPUTS))
        self.assertEqual(calls, [None, target_dir / "marmot-c-host"])
        self.assertIn("retrying with isolated marmot-c-host cache", err.getvalue())

        # Case 4: Ordinary generator error (e.g. unsupported argument type or unmapped
        # MarmotKitError -> bindgen exits 1) fails immediately WITHOUT retrying isolated cache.
        calls.clear()
        with (
            patch.dict(os.environ, {}, clear=True),
            patch.object(parity, "published_abi", return_value="abi"),
            patch.object(parity, "_cargo_dirs", return_value=(target_dir, build_dir)),
            patch.object(parity, "_build_and_generate_via_surface_stub", return_value=None),
            patch.object(parity, "build_host_tools", side_effect=fake_build_stripped),
            patch.object(
                parity,
                "_run_bindgen",
                side_effect=subprocess.CalledProcessError(1, ["marmot-c-bindgen"]),
            ),
            redirect_stderr(io.StringIO()) as err,
        ):
            with self.assertRaises(subprocess.CalledProcessError) as ctx:
                parity._generate_modules(build=False)
        self.assertEqual(ctx.exception.returncode, 1)
        self.assertEqual(calls, [None])
        self.assertNotIn("retrying with isolated", err.getvalue())

        # Also verify `--prepare-generated` returns exit 1 (not 3) on an ordinary bindgen error.
        out_json = tmp / "gen-err.json"
        with (
            patch.dict(os.environ, {}, clear=True),
            patch.object(parity, "published_abi", return_value="abi"),
            patch.object(parity, "_cargo_dirs", return_value=(target_dir, build_dir)),
            patch.object(parity, "_build_and_generate_via_surface_stub", return_value=None),
            patch.object(parity, "build_host_tools", return_value=(str(main_lib), str(main_bin))),
            patch.object(
                parity,
                "_run_bindgen",
                side_effect=subprocess.CalledProcessError(1, ["marmot-c-bindgen"]),
            ),
            patch.object(parity.sys, "argv", ["check_c_binding_parity.py", "--prepare-generated", str(out_json)]),
        ):
            self.assertEqual(parity.main(), 1)
        self.assertFalse(out_json.exists())

        # Case 5: Broken abi.json fails immediately before running Cargo (no fallback).
        with (
            patch.dict(os.environ, {}, clear=True),
            patch.object(parity, "published_abi", side_effect=ValueError("bad abi.json")),
            patch.object(parity, "build_host_tools", side_effect=AssertionError("must not run cargo")),
        ):
            with self.assertRaisesRegex(ValueError, "bad abi.json"):
                parity._generate_modules(build=False)

    def test_write_expanded_uses_invocation_local_staging_not_shared_output(self):
        tmp = Path(self.enterContext(TemporaryDirectory()))
        c_src = tmp / "src"
        c_src.mkdir()
        (c_src / "lib.rs").write_text(
            'include!(concat!(env!("OUT_DIR"), "/src/generated.rs"));\n'
        )
        shared_dir = tmp / "shared" / "marmot-c-host" / "src"
        shared_dir.mkdir(parents=True)
        (shared_dir / "generated.rs").write_text("pub const STALE_SHARED: u32 = 999;\n")

        modules = [
            b"pub const INVOCATION_LOCAL: u32 = 42;\n" if name == "generated.rs" else b""
            for name in parity.OUTPUTS
        ]
        out_rs = tmp / "expanded.rs"
        with (
            patch.object(parity, "C_SRC", c_src),
            patch.object(parity, "_generate_modules", return_value=modules),
            patch.object(parity, "_publish", side_effect=AssertionError("must not publish to shared dir")),
            patch.object(parity.sys, "argv", ["check_c_binding_parity.py", "--write-expanded", str(out_rs)]),
        ):
            self.assertEqual(parity.main(), 0)
        expanded = out_rs.read_text(encoding="utf-8")
        self.assertIn("pub const INVOCATION_LOCAL: u32 = 42;", expanded)
        self.assertNotIn("STALE_SHARED", expanded)

    def _make_surface_workspace(self, root: Path, *, with_audit: bool = True) -> Path:
        (root / "crates" / "marmot-uniffi" / "src").mkdir(parents=True)
        (root / "crates" / "marmot-uniffi-macros" / "src").mkdir(parents=True)
        (root / "crates" / "marmot-c-bindgen" / "src").mkdir(parents=True)
        (root / "crates" / "marmot-c").mkdir(parents=True)
        (root / "Cargo.toml").write_text(
            '[workspace.package]\nversion = "0.26.0-dev"\nedition = "2024"\n\n'
            '[workspace.dependencies]\nuniffi = "0.29.4"\n'
            'marmot-uniffi-macros = { path = "crates/marmot-uniffi-macros" }\n'
        )
        (root / "crates" / "marmot-uniffi" / "Cargo.toml").write_text(
            '[package]\nname = "marmot-uniffi"\nversion.workspace = true\nedition.workspace = true\n\n'
            '[lib]\nname = "marmot_uniffi"\ncrate-type = ["lib", "cdylib"]\n\n'
            '[features]\ndefault = []\n\n'
            '[dependencies]\nuniffi.workspace = true\nmarmot-uniffi-macros.workspace = true\n'
        )
        (root / "crates" / "marmot-uniffi" / "src" / "lib.rs").write_text(
            "uniffi::setup_scaffolding!();\n"
        )
        (root / "crates" / "marmot-uniffi-macros" / "Cargo.toml").write_text(
            '[package]\nname = "marmot-uniffi-macros"\nversion.workspace = true\nedition.workspace = true\n\n'
            '[dependencies]\nsyn = "2"\n\n[dev-dependencies]\nworkspace-hack = { path = "../workspace-hack" }\n'
        )
        (root / "crates" / "marmot-uniffi-macros" / "src" / "lib.rs").write_text(
            "// proc-macro stub\n"
        )
        (root / "crates" / "marmot-c-bindgen" / "src" / "surface.rs").write_text(
            "// surface extractor stub\n"
        )
        (root / "Cargo.lock").write_text(
            'version = 4\n\n'
            '[[package]]\nname = "marmot-uniffi"\nversion = "0.26.0-dev"\n'
            'dependencies = ["marmot-app", "marmot-uniffi-macros", "uniffi"]\n\n'
            '[[package]]\nname = "marmot-app"\nversion = "0.26.0-dev"\n\n'
            '[[package]]\nname = "marmot-uniffi-macros"\nversion = "0.26.0-dev"\n'
            'dependencies = ["syn", "workspace-hack"]\n\n'
            '[[package]]\nname = "workspace-hack"\nversion = "0.26.0-dev"\n'
            'dependencies = ["git-only-dep"]\n\n'
            '[[package]]\nname = "git-only-dep"\nversion = "0.1.0"\n'
            'source = "git+https://example.com/repo.git#abc"\n\n'
            '[[package]]\nname = "syn"\nversion = "2.0.117"\n'
            'source = "registry+https://github.com/rust-lang/crates.io-index"\n\n'
            '[[package]]\nname = "uniffi"\nversion = "0.29.4"\n'
            'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
            'dependencies = ["uniffi_bindgen"]\n\n'
            '[[package]]\nname = "uniffi_bindgen"\nversion = "0.29.4"\n'
            'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
        )
        if with_audit:
            files = parity._collect_surface_audit_files(root)
            assert files is not None
            payload = {
                "schema_version": 1,
                "active": True,
                "uniffi_version": "0.29.4",
                "files": files,
            }
            (root / parity.SURFACE_AUDIT_REL).write_text(
                json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8"
            )
        return root

    def test_surface_crate_spec_validates_manifests_lockfile_and_disable_env(self):
        tmp = Path(self.enterContext(TemporaryDirectory()))
        ws = self._make_surface_workspace(tmp / "ws")

        with patch.dict(os.environ, {}, clear=True):
            self.assertEqual(parity._surface_crate_spec(ws), ("0.26.0-dev", "2024", "0.29.4"))

        # Explicit opt-out env disables surface stub.
        with patch.dict(os.environ, {parity.DISABLE_SURFACE_STUB_ENV: "1"}, clear=True):
            self.assertIsNone(parity._surface_crate_spec(ws))

        # Python 3.10 lacking tomllib falls back cleanly.
        with patch.dict(sys.modules, {"tomllib": None}), patch.dict(os.environ, {}, clear=True):
            self.assertIsNone(parity._surface_crate_spec(ws))

        # Non-empty default feature in marmot-uniffi fails closed.
        u_toml = ws / "crates" / "marmot-uniffi" / "Cargo.toml"
        orig_u = u_toml.read_text()
        u_toml.write_text(orig_u.replace("default = []", 'default = ["extra"]'))
        with patch.dict(os.environ, {}, clear=True):
            self.assertIsNone(parity._surface_crate_spec(ws))
        u_toml.write_text(orig_u)

        # build.rs present in marmot-uniffi fails closed.
        build_rs = ws / "crates" / "marmot-uniffi" / "build.rs"
        build_rs.write_text("fn main() {}\n")
        with patch.dict(os.environ, {}, clear=True):
            self.assertIsNone(parity._surface_crate_spec(ws))
        build_rs.unlink()

        # Any non-uniffi transitive dep depending on uniffi* fails closed.
        lock = ws / "Cargo.lock"
        orig_lock = lock.read_text()
        lock.write_text(
            orig_lock.replace(
                '[[package]]\nname = "marmot-app"\nversion = "0.26.0-dev"\n',
                '[[package]]\nname = "marmot-app"\nversion = "0.26.0-dev"\ndependencies = ["uniffi"]\n',
            )
        )
        with patch.dict(os.environ, {}, clear=True):
            self.assertIsNone(parity._surface_crate_spec(ws))

        # A git/patched transitive dep of uniffi or marmot-uniffi-macros fails closed.
        lock.write_text(
            orig_lock.replace(
                'name = "syn"\nversion = "2.0.117"\nsource = "registry+https://github.com/rust-lang/crates.io-index"',
                'name = "syn"\nversion = "2.0.117"\nsource = "git+https://example.com/syn.git#123"',
            )
        )
        with patch.dict(os.environ, {}, clear=True):
            self.assertIsNone(parity._surface_crate_spec(ws))

    def test_surface_stub_fast_path_reuses_unchanged_files_and_falls_back_cleanly(self):
        tmp = Path(self.enterContext(TemporaryDirectory()))
        ws = self._make_surface_workspace(tmp / "ws")
        target_dir = tmp / "target"
        build_dir = tmp / "build"
        fake_rlib = target_dir / "marmot-c-host" / "surface" / "target" / "debug" / "libmarmot_uniffi.rlib"
        fake_mods = [f"pub fn stub_{i}() {{}}" for i in range(len(parity.OUTPUTS))]

        def make_run(extract_rc: int = 0, stub_rc: int = 0):
            def fake_run(cmd, **_kwargs):
                if "--extract-surface" in cmd:
                    return subprocess.CompletedProcess(cmd, extract_rc, stdout=b"uniffi::setup_scaffolding!();\n", stderr=b"")
                if "--manifest-path" in cmd:
                    stdout = json.dumps({
                        "reason": "compiler-artifact",
                        "target": {"name": "marmot_uniffi"},
                        "filenames": [str(fake_rlib)],
                    }) + "\n"
                    return subprocess.CompletedProcess(cmd, stub_rc, stdout=stdout if stub_rc == 0 else "", stderr="")
                raise AssertionError(f"unexpected subprocess.run: {cmd}")

            return fake_run

        # 1. Happy path: runs surface stub without calling full build_host_tools,
        #    and preserves file mtime across unchanged consecutive runs.
        with (
            patch.object(parity, "REPO", ws),
            patch.dict(os.environ, {}, clear=True),
            patch.object(parity, "_cargo_dirs", return_value=(target_dir, build_dir)),
            patch.object(parity, "_host_triple", return_value="x86_64-unknown-linux-gnu"),
            patch.object(parity, "_configured_build_target", return_value=None),
            patch.object(parity, "published_abi", return_value="abi"),
            patch.object(parity, "_build_bindgen_tool", return_value="/fake/marmot-c-bindgen"),
            patch.object(parity, "build_host_tools", side_effect=AssertionError("must not run full build")),
            patch.object(parity.subprocess, "run", side_effect=make_run()),
            patch.object(parity, "_run_bindgen", return_value=fake_mods) as bg_mock,
            patch.object(parity, "_format_modules", side_effect=lambda mods: [m.encode() for m in mods]),
        ):
            mods1, td1 = parity._build_and_generate_main_target()
            self.assertEqual(td1, target_dir)
            self.assertEqual(len(mods1), len(parity.OUTPUTS))
            self.assertEqual(bg_mock.call_args.args[0], str(fake_rlib))
            lib_rs = target_dir / "marmot-c-host" / "surface" / "crate" / "src" / "lib.rs"
            mtime1 = lib_rs.stat().st_mtime_ns
            mods2, _ = parity._build_and_generate_main_target()
            self.assertEqual(mods2, mods1)
            self.assertEqual(lib_rs.stat().st_mtime_ns, mtime1)

        # 2. Extractor exit 4 (SurfaceFallback) or stub compile failure falls back to full build_host_tools.
        for extract_rc, stub_rc in ((parity.SURFACE_FALLBACK_EXIT_CODE, 0), (0, 101)):
            with (
                self.subTest(extract_rc=extract_rc, stub_rc=stub_rc),
                patch.object(parity, "REPO", ws),
                patch.dict(os.environ, {}, clear=True),
                patch.object(parity, "_cargo_dirs", return_value=(target_dir, build_dir)),
                patch.object(parity, "_host_triple", return_value="x86_64-unknown-linux-gnu"),
                patch.object(parity, "_configured_build_target", return_value=None),
                patch.object(parity, "published_abi", return_value="abi"),
                patch.object(parity, "_build_bindgen_tool", return_value="/fake/marmot-c-bindgen"),
                patch.object(parity.subprocess, "run", side_effect=make_run(extract_rc=extract_rc, stub_rc=stub_rc)),
                patch.object(parity, "build_host_tools", return_value=("/full/lib.so", "/full/bindgen")) as full_mock,
                patch.object(parity, "_run_bindgen", return_value=fake_mods),
                patch.object(parity, "_format_modules", side_effect=lambda mods: [m.encode() for m in mods]),
            ):
                mods, _ = parity._build_and_generate_main_target()
                self.assertEqual(len(mods), len(parity.OUTPUTS))
                full_mock.assert_called_once()

        # 3. Ordinary generator failure (bindgen exit 1) propagates immediately WITHOUT falling back.
        with (
            patch.object(parity, "REPO", ws),
            patch.dict(os.environ, {}, clear=True),
            patch.object(parity, "_cargo_dirs", return_value=(target_dir, build_dir)),
            patch.object(parity, "_host_triple", return_value="x86_64-unknown-linux-gnu"),
            patch.object(parity, "_configured_build_target", return_value=None),
            patch.object(parity, "published_abi", return_value="abi"),
            patch.object(parity, "_build_bindgen_tool", return_value="/fake/marmot-c-bindgen"),
            patch.object(parity.subprocess, "run", side_effect=make_run()),
            patch.object(parity, "build_host_tools", side_effect=AssertionError("must not fall back on exit 1")),
            patch.object(parity, "_run_bindgen", side_effect=subprocess.CalledProcessError(1, ["marmot-c-bindgen"])),
        ):
            with self.assertRaises(subprocess.CalledProcessError) as ctx:
                parity._build_and_generate_main_target()
            self.assertEqual(ctx.exception.returncode, 1)

        # 4. Unusable stub metadata (bindgen exit 3) falls back cleanly to full build_host_tools.
        def bindgen_stub_unusable(lib, _bin, *, abi=None):
            if lib == str(fake_rlib):
                raise subprocess.CalledProcessError(parity.FALLBACK_EXIT_CODE, ["marmot-c-bindgen"])
            return fake_mods

        with (
            patch.object(parity, "REPO", ws),
            patch.dict(os.environ, {}, clear=True),
            patch.object(parity, "_cargo_dirs", return_value=(target_dir, build_dir)),
            patch.object(parity, "_host_triple", return_value="x86_64-unknown-linux-gnu"),
            patch.object(parity, "_configured_build_target", return_value=None),
            patch.object(parity, "published_abi", return_value="abi"),
            patch.object(parity, "_build_bindgen_tool", return_value="/fake/marmot-c-bindgen"),
            patch.object(parity.subprocess, "run", side_effect=make_run()),
            patch.object(parity, "build_host_tools", return_value=("/full/lib.so", "/full/bindgen")) as full_mock,
            patch.object(parity, "_run_bindgen", side_effect=bindgen_stub_unusable),
            patch.object(parity, "_format_modules", side_effect=lambda mods: [m.encode() for m in mods]),
        ):
            mods, _ = parity._build_and_generate_main_target()
            self.assertEqual(len(mods), len(parity.OUTPUTS))
            full_mock.assert_called_once()

        # 5. Direct `cargo build -p marmot-c` (`build=True`, no prebuilt dir) stays
        #    authoritative, validates `abi.json` before invoking Cargo, and builds the
        #    full isolated host library without invoking the stub.
        build_env = {"CARGO": "cargo", "HOST": "x86_64-unknown-linux-gnu", "TARGET": "x86_64-unknown-linux-gnu"}
        with (
            patch.dict(os.environ, build_env, clear=True),
            patch.object(parity, "published_abi", side_effect=ValueError("bad abi.json")),
            patch.object(parity, "build_host_tools", side_effect=AssertionError("must validate abi before cargo")),
        ):
            with self.assertRaisesRegex(ValueError, "bad abi.json"):
                parity._generate_modules(build=True)

        with (
            patch.dict(os.environ, build_env, clear=True),
            patch.object(parity, "published_abi", return_value="abi"),
            patch.object(parity, "_cargo_dirs", return_value=(target_dir, build_dir)),
            patch.object(
                parity,
                "_build_and_generate_via_surface_stub",
                side_effect=AssertionError("direct --build must remain authoritative"),
            ),
            patch.object(parity, "build_host_tools", return_value=("/iso/lib.so", "/iso/bindgen")) as iso_mock,
            patch.object(parity, "_run_bindgen", return_value=fake_mods) as bg_mock,
            patch.object(parity, "_format_modules", side_effect=lambda mods: [m.encode() for m in mods]),
        ):
            mods = parity._generate_modules(build=True)
            self.assertEqual(len(mods), len(parity.OUTPUTS))
            iso_mock.assert_called_once()
            self.assertEqual(iso_mock.call_args.kwargs["isolated_cache"], target_dir / "marmot-c-host")
            self.assertEqual(bg_mock.call_args.kwargs["abi"], "abi")

        # 6. Without fcntl locking (e.g. Windows), surface stub logs a note and returns None.
        with (
            patch.object(parity, "REPO", ws),
            patch.object(parity, "fcntl", None),
            patch.object(parity, "_build_bindgen_tool", side_effect=AssertionError("must skip when fcntl is None")),
            redirect_stderr(io.StringIO()) as err,
        ):
            self.assertIsNone(
                parity._build_and_generate_via_surface_stub(
                    cargo="cargo", abi="abi", target_dir=target_dir, build_dir=build_dir
                )
            )
        self.assertIn("fcntl file locking unavailable", err.getvalue())

        # 7. OSError launching `--extract-surface` falls back cleanly (preserving isolated recovery).
        with (
            patch.object(parity, "REPO", ws),
            patch.dict(os.environ, {}, clear=True),
            patch.object(parity, "_cargo_dirs", return_value=(target_dir, build_dir)),
            patch.object(parity, "_host_triple", return_value="x86_64-unknown-linux-gnu"),
            patch.object(parity, "_configured_build_target", return_value=None),
            patch.object(parity, "published_abi", return_value="abi"),
            patch.object(parity, "_build_bindgen_tool", return_value="/missing/marmot-c-bindgen"),
            patch.object(parity.subprocess, "run", side_effect=OSError(errno.ENOENT, "exec failed")),
            patch.object(parity, "build_host_tools", return_value=("/full/lib.so", "/full/bindgen")) as full_mock,
            patch.object(parity, "_run_bindgen", return_value=fake_mods),
            patch.object(parity, "_format_modules", side_effect=lambda mods: [m.encode() for m in mods]),
            redirect_stderr(io.StringIO()) as err,
        ):
            mods, _ = parity._build_and_generate_main_target()
            self.assertEqual(len(mods), len(parity.OUTPUTS))
            full_mock.assert_called_once()
            self.assertIn("could not be executed", err.getvalue())

        # 8. Lockfile stamp is invalidated BEFORE rewriting Cargo.lock so an
        #    interrupted update from A -> B followed by rollback to A restores A's lockfile.
        events: list[str] = []
        real_write = parity._write_if_changed

        def tracking_write(path: Path, data: bytes) -> bool:
            events.append(f"write:{path.name}")
            return real_write(path, data)

        fresh_target = tmp / "target-order"
        with (
            patch.object(parity, "REPO", ws),
            patch.dict(os.environ, {}, clear=True),
            patch.object(parity, "_host_triple", return_value="x86_64-unknown-linux-gnu"),
            patch.object(parity, "_configured_build_target", return_value=None),
            patch.object(parity, "_build_bindgen_tool", return_value="/fake/marmot-c-bindgen"),
            patch.object(parity, "_write_if_changed", side_effect=tracking_write),
            patch.object(parity.subprocess, "run", side_effect=make_run()),
            patch.object(parity, "_run_bindgen", return_value=fake_mods),
            patch.object(parity, "_format_modules", side_effect=lambda mods: [m.encode() for m in mods]),
        ):
            parity._build_and_generate_via_surface_stub(
                cargo="cargo", abi="abi", target_dir=fresh_target, build_dir=build_dir
            )
        self.assertLess(events.index("write:Cargo.lock"), events.index("write:cargo.lock.sha256"))

        # Simulate switching workspace Cargo.lock from A to B, failing right after
        # writing B's Cargo.lock (before writing B's stamp), then rolling back to A.
        lock_a = (ws / "Cargo.lock").read_bytes()
        lock_b = lock_a + b"\n# workspace B\n"
        (ws / "Cargo.lock").write_bytes(lock_b)

        def fail_on_stamp(path: Path, data: bytes) -> bool:
            if path.name == "cargo.lock.sha256":
                raise RuntimeError("interrupted before stamp write")
            return real_write(path, data)

        with (
            patch.object(parity, "REPO", ws),
            patch.dict(os.environ, {}, clear=True),
            patch.object(parity, "_host_triple", return_value="x86_64-unknown-linux-gnu"),
            patch.object(parity, "_configured_build_target", return_value=None),
            patch.object(parity, "_build_bindgen_tool", return_value="/fake/marmot-c-bindgen"),
            patch.object(parity, "_write_if_changed", side_effect=fail_on_stamp),
            patch.object(parity.subprocess, "run", side_effect=make_run()),
        ):
            with self.assertRaisesRegex(RuntimeError, "interrupted"):
                parity._build_and_generate_via_surface_stub(
                    cargo="cargo", abi="abi", target_dir=fresh_target, build_dir=build_dir
                )
        stub_lock = fresh_target / "marmot-c-host" / "surface" / "crate" / "Cargo.lock"
        stub_stamp = fresh_target / "marmot-c-host" / "surface" / "cargo.lock.sha256"
        self.assertEqual(stub_lock.read_bytes(), lock_b)
        self.assertFalse(stub_stamp.exists())

        # Rolling workspace back to A must restore A's lockfile because A's old stamp was unlinked.
        (ws / "Cargo.lock").write_bytes(lock_a)
        with (
            patch.object(parity, "REPO", ws),
            patch.dict(os.environ, {}, clear=True),
            patch.object(parity, "_host_triple", return_value="x86_64-unknown-linux-gnu"),
            patch.object(parity, "_configured_build_target", return_value=None),
            patch.object(parity, "_build_bindgen_tool", return_value="/fake/marmot-c-bindgen"),
            patch.object(parity.subprocess, "run", side_effect=make_run()),
            patch.object(parity, "_run_bindgen", return_value=fake_mods),
            patch.object(parity, "_format_modules", side_effect=lambda mods: [m.encode() for m in mods]),
        ):
            parity._build_and_generate_via_surface_stub(
                cargo="cargo", abi="abi", target_dir=fresh_target, build_dir=build_dir
            )
        self.assertEqual(stub_lock.read_bytes(), lock_a)
        self.assertTrue(stub_stamp.is_file())

        # 9. Stub build failure surfaces stderr tail in fallback diagnostic.
        def failing_stub_run(cmd, **_kwargs):
            if "--extract-surface" in cmd:
                return subprocess.CompletedProcess(cmd, 0, stdout=b"uniffi::setup_scaffolding!();\n", stderr=b"")
            return subprocess.CompletedProcess(cmd, 101, stdout="", stderr="error: no matching package named `uniffi_macros` found\n")

        with (
            patch.object(parity, "REPO", ws),
            patch.dict(os.environ, {}, clear=True),
            patch.object(parity, "_host_triple", return_value="x86_64-unknown-linux-gnu"),
            patch.object(parity, "_configured_build_target", return_value=None),
            patch.object(parity, "_build_bindgen_tool", return_value="/fake/marmot-c-bindgen"),
            patch.object(parity.subprocess, "run", side_effect=failing_stub_run),
            redirect_stderr(io.StringIO()) as err,
        ):
            self.assertIsNone(
                parity._build_and_generate_via_surface_stub(
                    cargo="cargo", abi="abi", target_dir=fresh_target, build_dir=build_dir
                )
            )
        self.assertIn("uniffi_macros", err.getvalue())

    def test_surface_audit_content_verification_and_host_cfg_fallback(self):
        tmp = Path(self.enterContext(TemporaryDirectory()))
        ws = self._make_surface_workspace(tmp / "ws", with_audit=True)
        target_dir = tmp / "target"
        build_dir = tmp / "build"

        # Matching audited input tree passes content verification.
        self.assertIsNone(parity._check_surface_audit(ws, "0.29.4"))

        # Indirect Rust edits outside the audited set (e.g. crates/marmot-app) still match.
        (ws / "crates" / "marmot-app" / "src").mkdir(parents=True)
        (ws / "crates" / "marmot-app" / "src" / "external_signer.rs").write_text("fn private_edit() {}\n")
        self.assertIsNone(parity._check_surface_audit(ws, "0.29.4"))

        # Changed uniffi version mismatches immediately.
        self.assertIn("uniffi version", parity._check_surface_audit(ws, "0.29.5"))

        # Arbiter regression 1 at the trust boundary: adding an extra module file or editing
        # lib.rs with macro_rules! commands!(extra) immediately falls back WITHOUT invoking bindgen.
        lib_rs = ws / "crates" / "marmot-uniffi" / "src" / "lib.rs"
        orig_lib = lib_rs.read_text()
        extra_rs = ws / "crates" / "marmot-uniffi" / "src" / "extra.rs"
        extra_rs.write_text("use uniffi::export;\n#[export] impl Marmot { pub fn hidden(&self) {} }\n")
        self.assertIn("extra.rs is not in", parity._check_surface_audit(ws, "0.29.4"))
        with (
            patch.object(parity, "REPO", ws),
            patch.dict(os.environ, {}, clear=True),
            patch.object(parity, "_host_triple", return_value="x86_64-unknown-linux-gnu"),
            patch.object(parity, "_build_bindgen_tool", side_effect=AssertionError("must fall back before bindgen")),
            redirect_stderr(io.StringIO()) as err,
        ):
            self.assertIsNone(
                parity._build_and_generate_via_surface_stub(
                    cargo="cargo", abi="abi", target_dir=target_dir, build_dir=build_dir
                )
            )
        self.assertIn("extra.rs is not in", err.getvalue())
        extra_rs.unlink()

        # Arbiter regression 2 & 3 at the trust boundary: editing lib.rs (e.g. `pub use
        # std::primitive::u64 as u32;` or `#![cfg(...)]`) immediately mismatches and falls back.
        lib_rs.write_text("#![cfg(feature = \"extra\")]\n" + orig_lib)
        self.assertIn("lib.rs differs from", parity._check_surface_audit(ws, "0.29.4"))
        lib_rs.write_text(orig_lib)
        self.assertIsNone(parity._check_surface_audit(ws, "0.29.4"))

        # Editing surface.rs or marmot-uniffi-macros also invalidates the audit manifest.
        surf_rs = ws / "crates" / "marmot-c-bindgen" / "src" / "surface.rs"
        orig_surf = surf_rs.read_text()
        surf_rs.write_text(orig_surf + "// tweaked\n")
        self.assertIn("surface.rs differs from", parity._check_surface_audit(ws, "0.29.4"))
        surf_rs.write_text(orig_surf)

        # Adding a `.udl` file or `marmot-uniffi-macros/build.rs` fails `_surface_crate_spec`.
        udl = ws / "crates" / "marmot-uniffi" / "src" / "api.udl"
        udl.write_text("namespace api {};\n")
        with patch.dict(os.environ, {}, clear=True):
            self.assertIsNone(parity._surface_crate_spec(ws))
        udl.unlink()
        macros_build = ws / "crates" / "marmot-uniffi-macros" / "build.rs"
        macros_build.write_text("fn main() {}\n")
        with patch.dict(os.environ, {}, clear=True):
            self.assertIsNone(parity._surface_crate_spec(ws))
        macros_build.unlink()

        # Host target rustflags passing `--cfg` (via env or .cargo/config.toml) force fallback.
        with (
            patch.object(parity, "REPO", ws),
            patch.dict(
                os.environ,
                {"CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS": "--cfg custom_flag"},
                clear=True,
            ),
            patch.object(parity, "_host_triple", return_value="x86_64-unknown-linux-gnu"),
            patch.object(parity, "_build_bindgen_tool", side_effect=AssertionError("must fall back on --cfg")),
            redirect_stderr(io.StringIO()) as err,
        ):
            self.assertIsNone(
                parity._build_and_generate_via_surface_stub(
                    cargo="cargo", abi="abi", target_dir=target_dir, build_dir=build_dir
                )
            )
        self.assertIn("--cfg", err.getvalue())

        # Non-cfg host flags (such as flake.nix debug compression) remain allowed.
        self.assertFalse(
            parity._host_rustflags_have_cfg(
                ws,
                {"CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS": "-C split-debuginfo=unpacked"},
                "x86_64-unknown-linux-gnu",
            )
        )

        # Conditional Cargo target table (`[target.'cfg(unix)']`) passing `--cfg` in
        # `.cargo/config.toml` also forces fallback.
        cargo_cfg_dir = ws / ".cargo"
        cargo_cfg_dir.mkdir(exist_ok=True)
        cargo_cfg_file = cargo_cfg_dir / "config.toml"
        cargo_cfg_file.write_text(
            '[target.\'cfg(unix)\']\nrustflags = ["--cfg", "custom_flag"]\n',
            encoding="utf-8",
        )
        self.assertTrue(parity._host_rustflags_have_cfg(ws, {}, "x86_64-unknown-linux-gnu"))
        with (
            patch.object(parity, "REPO", ws),
            patch.dict(os.environ, {}, clear=True),
            patch.object(parity, "_host_triple", return_value="x86_64-unknown-linux-gnu"),
            patch.object(parity, "_build_bindgen_tool", side_effect=AssertionError("must fall back on cfg(unix) rustflags")),
            redirect_stderr(io.StringIO()) as err,
        ):
            self.assertIsNone(
                parity._build_and_generate_via_surface_stub(
                    cargo="cargo", abi="abi", target_dir=target_dir, build_dir=build_dir
                )
            )
        self.assertIn("--cfg", err.getvalue())
        cargo_cfg_file.unlink()

        # Static inputs() checks schema AND freshness of an active manifest, while
        # accepting an explicitly disabled manifest (`active: false`).
        (ws / "crates" / "marmot-c" / "src").mkdir(exist_ok=True)
        with (
            patch.object(parity, "REPO", ws),
            patch.object(parity, "C_SRC", ws / "crates" / "marmot-c" / "src"),
            patch.object(parity, "published_abi", return_value="abi"),
        ):
            parity.inputs()

            # Active manifest fails `--static` when manifests/Cargo.lock break self-containment.
            uniffi_toml = ws / "crates" / "marmot-uniffi" / "Cargo.toml"
            orig_ut = uniffi_toml.read_text()
            uniffi_toml.write_text(orig_ut.replace("default = []", 'default = ["extra"]'))
            with patch.dict(os.environ, {}, clear=True):
                with self.assertRaisesRegex(ValueError, "c-surface-audit-disable"):
                    parity.inputs()
            uniffi_toml.write_text(orig_ut)

            # Stale audited file fails `--static` with the refresh command.
            lib_rs.write_text(orig_lib + "// stale\n")
            with self.assertRaisesRegex(ValueError, "c-surface-audit-write"):
                parity.inputs()

            # Explicitly disabling the manifest via `--disable-surface-audit` lets
            # `--static` pass while runtime declines the stub.
            with (
                patch.object(parity.sys, "argv", ["check_c_binding_parity.py", "--disable-surface-audit", "uses android cfg"]),
                redirect_stdout(io.StringIO()) as out,
            ):
                self.assertEqual(parity.main(), 0)
            self.assertIn("disabled crates/marmot-c/surface-audit.json", out.getvalue())
            parity.inputs()
            self.assertIn("disabled (uses android cfg)", parity._check_surface_audit(ws, "0.29.4"))
            lib_rs.write_text(orig_lib)

            # Malformed schema still fails `--static`.
            audit_path = ws / parity.SURFACE_AUDIT_REL
            audit_path.write_text('{"schema_version": 99, "active": true, "uniffi_version": "0.29.4", "files": {}}\n')
            with self.assertRaisesRegex(ValueError, "schema_version"):
                parity.inputs()

    def test_verify_surface_equivalence_and_write_surface_audit_cli(self):
        tmp = Path(self.enterContext(TemporaryDirectory()))
        ws = self._make_surface_workspace(tmp / "ws", with_audit=True)
        target_dir = tmp / "target"
        build_dir = tmp / "build"
        mods_a = [f"pub fn m_{i}() {{}}\n".encode() for i in range(len(parity.OUTPUTS))]
        mods_b = [b"pub fn diverged() {}\n", *mods_a[1:]]

        # 1. Exact byte-for-byte match with active audit -> exit 0 (full built before stub).
        verify_order: list[str] = []
        with (
            patch.object(parity, "REPO", ws),
            patch.dict(os.environ, {}, clear=True),
            patch.object(parity, "published_abi", return_value="abi"),
            patch.object(parity, "_cargo_dirs", return_value=(target_dir, build_dir)),
            patch.object(
                parity,
                "_build_and_generate_full_host_target",
                side_effect=lambda **_kw: (verify_order.append("full"), mods_a)[1],
            ),
            patch.object(
                parity,
                "_build_and_generate_via_surface_stub",
                side_effect=lambda **_kw: (verify_order.append("stub"), mods_a)[1],
            ),
            patch.object(parity.sys, "argv", ["check_c_binding_parity.py", "--verify-surface-equivalence", "--require-active"]),
            redirect_stdout(io.StringIO()) as out,
        ):
            self.assertEqual(parity.main(), 0)
        self.assertEqual(verify_order, ["full", "stub"])
        self.assertIn("byte-for-byte identical", out.getvalue())

        # 2. Any single byte divergence -> exit 1 naming the module.
        with (
            patch.object(parity, "REPO", ws),
            patch.dict(os.environ, {}, clear=True),
            patch.object(parity, "published_abi", return_value="abi"),
            patch.object(parity, "_cargo_dirs", return_value=(target_dir, build_dir)),
            patch.object(parity, "_build_and_generate_via_surface_stub", return_value=mods_b),
            patch.object(parity, "_build_and_generate_full_host_target", return_value=mods_a),
            patch.object(parity.sys, "argv", ["check_c_binding_parity.py", "--verify-surface-equivalence"]),
            redirect_stderr(io.StringIO()) as err,
        ):
            self.assertEqual(parity.main(), 1)
        self.assertIn("diverged from full host library", err.getvalue())
        self.assertIn(parity.OUTPUTS[0], err.getvalue())

        # 3. Unexpected fallback despite matching audit -> exit 1.
        with (
            patch.object(parity, "REPO", ws),
            patch.dict(os.environ, {}, clear=True),
            patch.object(parity, "published_abi", return_value="abi"),
            patch.object(parity, "_cargo_dirs", return_value=(target_dir, build_dir)),
            patch.object(parity, "_build_and_generate_full_host_target", return_value=mods_a),
            patch.object(parity, "_build_and_generate_via_surface_stub", return_value=None),
            patch.object(parity.sys, "argv", ["check_c_binding_parity.py", "--verify-surface-equivalence"]),
            redirect_stderr(io.StringIO()) as err,
        ):
            self.assertEqual(parity.main(), 1)
        self.assertIn("surface stub fell back despite matching", err.getvalue())

        # 4. Stale audit after un-audited marmot-uniffi edit:
        #    default `--verify-surface-equivalence` verifies fallback and exits 0;
        #    `--require-active` fails with exit 1.
        lib_rs = ws / "crates" / "marmot-uniffi" / "src" / "lib.rs"
        lib_rs.write_text("uniffi::setup_scaffolding!();\n// new edit\n")
        with (
            patch.object(parity, "REPO", ws),
            patch.dict(os.environ, {}, clear=True),
            patch.object(parity, "published_abi", return_value="abi"),
            patch.object(parity, "_cargo_dirs", return_value=(target_dir, build_dir)),
            patch.object(parity, "_host_triple", return_value="x86_64-unknown-linux-gnu"),
            patch.object(parity, "_build_bindgen_tool", side_effect=AssertionError("must fall back on stale audit")),
            patch.object(parity.sys, "argv", ["check_c_binding_parity.py", "--verify-surface-equivalence"]),
            redirect_stdout(io.StringIO()) as out,
            redirect_stderr(io.StringIO()),
        ):
            self.assertEqual(parity.main(), 0)
        self.assertIn("verified surface stub declined (full-host fallback selected)", out.getvalue())

        with (
            patch.object(parity, "REPO", ws),
            patch.dict(os.environ, {}, clear=True),
            patch.object(parity, "published_abi", return_value="abi"),
            patch.object(parity, "_cargo_dirs", return_value=(target_dir, build_dir)),
            patch.object(parity, "_host_triple", return_value="x86_64-unknown-linux-gnu"),
            patch.object(parity.sys, "argv", ["check_c_binding_parity.py", "--verify-surface-equivalence", "--require-active"]),
            redirect_stderr(io.StringIO()) as err,
        ):
            self.assertEqual(parity.main(), 1)
        self.assertIn("audited surface manifest is inactive", err.getvalue())

        # 5. `--write-surface-audit` refuses to write when stub diverges from full host library.
        old_audit = (ws / parity.SURFACE_AUDIT_REL).read_text()
        with (
            patch.object(parity, "REPO", ws),
            patch.dict(os.environ, {}, clear=True),
            patch.object(parity, "published_abi", return_value="abi"),
            patch.object(parity, "_cargo_dirs", return_value=(target_dir, build_dir)),
            patch.object(parity, "_build_and_generate_via_surface_stub", return_value=mods_b),
            patch.object(parity, "_build_and_generate_full_host_target", return_value=mods_a),
            patch.object(parity.sys, "argv", ["check_c_binding_parity.py", "--write-surface-audit"]),
            redirect_stderr(io.StringIO()) as err,
        ):
            self.assertEqual(parity.main(), 1)
        self.assertIn("refusing to write surface-audit.json", err.getvalue())
        self.assertEqual((ws / parity.SURFACE_AUDIT_REL).read_text(), old_audit)

        # 6. `--write-surface-audit` builds full host first (populating CARGO_HOME)
        #    and writes an updated valid active manifest once stub == full host.
        call_order: list[str] = []

        def fake_full(**_kw):
            call_order.append("full")
            return mods_a

        def fake_stub(**kw):
            call_order.append(f"stub:{kw.get('require_audit')}")
            return mods_a

        with (
            patch.object(parity, "REPO", ws),
            patch.dict(os.environ, {}, clear=True),
            patch.object(parity, "published_abi", return_value="abi"),
            patch.object(parity, "_cargo_dirs", return_value=(target_dir, build_dir)),
            patch.object(parity, "_build_and_generate_via_surface_stub", side_effect=fake_stub),
            patch.object(parity, "_build_and_generate_full_host_target", side_effect=fake_full),
            patch.object(parity.sys, "argv", ["check_c_binding_parity.py", "--write-surface-audit"]),
            redirect_stdout(io.StringIO()) as out,
        ):
            self.assertEqual(parity.main(), 0)
        self.assertEqual(call_order, ["full", "stub:False"])
        self.assertIn("wrote crates/marmot-c/surface-audit.json", out.getvalue())
        self.assertIsNone(parity._check_surface_audit(ws, "0.29.4"))

    def test_release_script_and_ci_workflow_guard_surface_audit_boundaries(self):
        c_bindings = (parity.REPO / "crates" / "marmot-c" / "c-bindings.sh").read_text(encoding="utf-8")
        unset_pos = c_bindings.index("unset MARMOT_C_PREBUILT_GENERATED_DIR")
        disable_pos = c_bindings.index("export MARMOT_C_DISABLE_SURFACE_STUB=1")
        prebuild_pos = c_bindings.index("export_marmot_c_host_tools")
        self.assertLess(unset_pos, prebuild_pos)
        self.assertLess(disable_pos, prebuild_pos)

        ci_yml = (parity.REPO / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        marker = "Verify UniFFI surface stub matches full host library"
        start = ci_yml.index(marker)
        snippet = ci_yml[start : start + 700]
        for required_path in (
            "crates/marmot-c/surface-audit.json",
            "crates/marmot-uniffi/Cargo.toml",
            "crates/marmot-uniffi/src",
            "crates/marmot-uniffi-macros",
            "crates/marmot-c-bindgen/src/surface.rs",
        ):
            self.assertIn(required_path, snippet)


class HandleCoverage(unittest.TestCase):
    def test_test_only_reads_do_not_cover_a_handle_method(self):
        with TemporaryDirectory() as directory, patch.object(parity, "C_SRC", Path(directory)):
            (Path(directory) / "generated.rs").write_text("fn review() { session.review_permissions(); }")
            (Path(directory) / "tests.rs").write_text("fn inspect() { session.permissions(); }")
            covered = parity.subscription_coverage()
        self.assertIn("review_permissions", covered)
        self.assertNotIn("permissions", covered)

    def test_generated_command_and_handwritten_helpers_share_coverage(self):
        root = Path(self.enterContext(TemporaryDirectory()))
        generated = root / "out" / "src"
        generated.mkdir(parents=True)
        (generated / "generated.rs").write_text('pub unsafe extern "C" fn marmot_refresh() { client.marmot.refresh(); }')
        (root / "src").mkdir()
        (root / "src/lib.rs").write_text('pub unsafe extern "C" fn marmot_close() { client.marmot.close(); }')
        with patch.object(parity, "C_SRC", root / "src"):
            self.assertEqual(parity.c_coverage(generated), {"refresh", "close"})

    def test_other_instance_constructor_cannot_cover_missing_handle(self):
        with (
            patch.object(parity, "uniffi_exports", return_value={
                "MissingHandle::new": "media.rs",
            }),
            patch.object(parity, "c_coverage", return_value=set()),
            patch.object(parity, "_c_source", return_value="other.new();OtherHandle::new();"),
            patch.object(parity, "DELIBERATELY_UNEXPORTED", {}),
            redirect_stderr(io.StringIO()) as errors,
        ):
            self.assertEqual(parity.check(Path(self.enterContext(TemporaryDirectory())), False), 1)
        self.assertIn("MissingHandle::new", errors.getvalue())


class RecordParity(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.ffi = Path(directory.name) / "uniffi"
        self.c = Path(directory.name) / "c"
        self.ffi.mkdir()
        (self.c / "commands").mkdir(parents=True)

    def errors(self, rust, c):
        (self.ffi / "types.rs").write_text(rust)
        (self.c / "commands" / "generated.rs").write_text(c)
        return "\n".join(parity_errors(record_fields(self.ffi), self.c))

    def test_record_named_list_is_not_an_owned_sequence(self):
        (self.ffi / "emoji.rs").write_text("pub struct EmojiFfi {} pub struct EmojiListFfi {}")
        (self.c.parent / "abi.json").write_text(json.dumps({
            "types": {
                "MarmotState": "typedef enum MarmotState { MARMOT_STATE_READY } MarmotState;",
                "MarmotEmoji": "typedef struct MarmotEmoji { char *name; } MarmotEmoji;",
                "MarmotEmojiList": "typedef struct MarmotEmojiList { char *id; } MarmotEmojiList;",
            },
            "functions": {"marmot_emoji_list_free": "void marmot_emoji_list_free(struct MarmotEmojiList *ptr);"},
        }))
        with patch.object(parity, "C_SRC", self.c), patch.object(parity, "UNIFFI_SRC", self.ffi):
            rows = {name: (root, items) for _, _, name, root, items, *_ in (
                line.split() for line in parity.published_abi().split("\n\n")[1].splitlines()
            )}
        self.assertEqual(rows["marmot_uniffi::EmojiFfi"], ("-", "-"))
        self.assertEqual(rows["marmot_uniffi::EmojiListFfi"], ("marmot_emoji_list_free", "-"))

    def test_internal_calls_do_not_own_exports(self):
        (self.c / "lib.rs").write_text('''
            pub unsafe extern "C" fn marmot_refresh() {
                client.marmot.clear();
                client.marmot.refresh();
            }
            pub unsafe extern "C" fn marmot_start_direct_chat() {
                client.block_on(client.marmot.start_direct_conversation());
            }
            pub unsafe extern "C" fn marmot_unreact_matching() {
                client.marmot.unreact_from_message();
            }
        ''')
        with patch.object(parity, "C_SRC", self.c):
            self.assertEqual(parity.c_coverage(), {"refresh", "start_direct_conversation"})

    def test_listing_includes_unwrapped_methods_with_unsupported_results(self):
        (self.c / "types.rs").write_text("""#[repr(C)] pub struct MarmotRow { pub label: *mut c_char }
            impl From<RowFfi> for MarmotRow { fn from(v: RowFfi) -> Self { Self { label: owned_c_string(v.label) } } }""")
        (self.ffi / "api.rs").write_text("""
            #[derive(uniffi::Record)]
            pub struct RowFfi { pub label: String }
            #[uniffi::export]
            impl Marmot {
                pub async fn refresh(&self) -> Result<(), MarmotKitError> {}
            }
        """)
        with (
            patch.multiple(parity, UNIFFI_SRC=self.ffi, C_SRC=self.c),
            patch.object(parity, "_generate_modules", return_value=[b"" for _ in parity.OUTPUTS]),
            patch.object(parity.sys, "argv", ["check_c_binding_parity.py", "--list"]),
            redirect_stdout(io.StringIO()) as listing,
        ):
            self.assertEqual(parity.main(), 0)
        self.assertIn("    refresh", listing.getvalue().splitlines())

    def test_record_order_types_and_attributes_survive_extraction(self):
        (self.ffi / "types.rs").write_text("""
            #[derive(uniffi::Object)] pub struct HandleFfi { inner: String }
            #[derive(Clone, uniffi::Record)]
            pub struct PageFfi {
                /// Nested list with punctuation: } , {
                #[uniffi(default = [])]
                pub tags: Vec< Vec<String> >,
                pub count: Option<
                    u64
                >,
                pub child: super::NestedFfi,
            }
        """)
        fields = record_fields(self.ffi)
        self.assertEqual(list(fields), ["PageFfi"])
        self.assertEqual(list(fields["PageFfi"].items()), [
            ("tags", "Vec<Vec<String>>"), ("count", "Option<u64>"), ("child", "super::NestedFfi"),
        ])

    def test_empty_or_unparseable_record_source_fails_closed(self):
        for rust, diagnostic in [
            ("", "no .*records"),
            ("#[derive(uniffi::Object)] pub struct HandleFfi {}", "no .*records"),
            ("#[derive(uniffi::Record)] pub struct PageFfi(pub String);", "PageFfi"),
            ("#[derive(uniffi::Record)] pub struct PageFfi { pub tags: String, other: u64 }",
             "PageFfi.*other"),
        ]:
            with self.subTest(rust=rust), self.assertRaisesRegex(ValueError, diagnostic):
                (self.ffi / "types.rs").write_text(rust)
                record_fields(self.ffi)

    def test_c_only_presence_and_length_members_cannot_cover_new_fields(self):
        rust = """#[derive(uniffi::Record)]
            pub struct PageFfi { pub rows: Vec<String>, pub count: Option<u64>, %s }"""
        c = """
            #[repr(C)] pub struct MarmotPage {
                pub rows: *mut *mut c_char, pub rows_len: usize,
                pub has_count: bool, pub count: u64,
            }
            impl From<marmot_uniffi::PageFfi> for MarmotPage {
                fn from(v: marmot_uniffi::PageFfi) -> Self {
                    let (rows, rows_len) = owned_vec(v.rows);
                    Self { rows, rows_len, has_count: v.count.is_some(), count: v.count.unwrap_or_default() }
                }
            }
        """
        self.assertEqual(self.errors(rust % "", c), "")
        required = rust.replace("Option<u64>", "u64") % ""
        self.assertIn("PageFfi.has_count: unknown C member", self.errors(required, c))
        removed = rust.replace("pub count: Option<u64>,", "") % ""
        self.assertIn("PageFfi.count: unknown C member", self.errors(removed, c))
        for wrong, field in [("count: u32", "count"), ("rows_len: u32", "rows")]:
            original = "count: u64" if field == "count" else "rows_len: usize"
            self.assertIn(f"PageFfi.{field}", self.errors(rust % "", c.replace(original, wrong)))
        errors = self.errors(rust % "pub has_count: bool, pub rows_len: u64,", c)
        self.assertIn("PageFfi.has_count", errors)
        self.assertIn("PageFfi.rows_len", errors)

    def test_flattened_attachment_target_requires_its_own_reads_and_widths(self):
        rust = """#[derive(uniffi::Record)]
            pub struct AttachmentLocalTargetFfi { pub index: u32 }
            #[derive(uniffi::Record)]
            pub struct RetainedAttachmentSummaryFfi { pub target: AttachmentLocalTargetFfi, pub size: u64 }"""
        c = """#[repr(C)] pub struct MarmotAttachmentLocalTarget { pub index: u32 }
            impl MarmotAttachmentLocalTarget { fn read(&self) -> AttachmentLocalTargetFfi { AttachmentLocalTargetFfi { index: self.index } } }
            #[repr(C)] pub struct MarmotRetainedAttachmentSummary { pub index: u32, pub size: u64 }
            impl From<RetainedAttachmentSummaryFfi> for MarmotRetainedAttachmentSummary {
                fn from(v: RetainedAttachmentSummaryFfi) -> Self { Self { index: v.target.index, size: v.size } }
            }"""
        self.assertEqual(self.errors(rust, c), "")
        self.assertIn("RetainedAttachmentSummaryFfi.index: expected u32, found u64",
                      self.errors(rust, c.replace("index: u32,", "index: u64,")))
        self.assertIn("RetainedAttachmentSummaryFfi.target: missing",
                      self.errors(rust, c.replace("v.target.index", "v.size as u32")))
        collision = rust.replace("pub size: u64", "pub index: u64, pub size: u64")
        both_reads = c.replace("size: v.size", "size: v.size + v.index")
        self.assertIn("RetainedAttachmentSummaryFfi.target: missing", self.errors(collision, both_reads))
        presence = rust.replace("index: u32", "has_size: bool").replace("size: u64", "size: Option<u64>")
        shared_flag = c.replace("index: u32", "has_size: bool").replace("index", "has_size").replace(
            "v.target.has_size, size: v.size", "v.target.has_size || v.size.is_some(), size: v.size.unwrap_or_default()"
        )
        self.assertIn("RetainedAttachmentSummaryFfi.target: missing", self.errors(presence, shared_flag))

    def test_conversion_drift_with_unchanged_member_widths(self):
        rust = """#[derive(uniffi::Record)] pub struct PageFfi {
            pub bytes: Vec<u8>, pub mode: ModeFfi, pub radius: u8, pub enabled: bool,
        }"""
        c = """
            #[repr(C)] pub struct MarmotPage {
                pub bytes: *mut u8, pub bytes_len: usize, pub mode: u32, pub radius: u8, pub enabled: u8,
            }
            impl From<PageFfi> for MarmotPage {
                fn from(v: PageFfi) -> Self {
                    let (bytes, bytes_len) = crate::memory::owned_vec(v.bytes);
                    Self { bytes, bytes_len, mode: MarmotMode::from(v.mode) as u32,
                           radius: v.radius, enabled: u8::from(v.enabled) }
                }
            }
        """
        self.assertEqual(self.errors(rust, c), "")
        wrapped = c.replace("u8::from(v.enabled)", "u8::from(\n v.enabled,\n)")
        self.assertEqual(self.errors(rust, wrapped), "")
        for field, old, new in [("bytes", "Vec<u8>", "Option<Vec<u8>>"), ("mode", "ModeFfi", "u32"),
                                ("radius", "u8", "bool"), ("enabled", "bool", "u8")]:
            with self.subTest(field=field):
                changed = rust.replace(f"{field}: {old}", f"{field}: {new}")
                self.assertIn(f"PageFfi.{field}", self.errors(changed, c))

    def test_same_pointer_layout_does_not_hide_handle_optionality_changes(self):
        rust = """#[derive(uniffi::Record)] pub struct PageFfi {
            pub version: Arc<Version>, pub cursor: Option<Arc<Cursor>>,
        }"""
        c = """
            #[repr(C)] pub struct MarmotPage {
                pub version: *mut MarmotVersion, pub cursor: *mut MarmotCursor,
            }
            impl From<PageFfi> for MarmotPage {
                fn from(page: PageFfi) -> Self {
                    Self {
                        version: crate::memory::boxed(page.version.into()),
                        cursor: crate::memory::boxed_opt(page.cursor.map(MarmotCursor::from)),
                    }
                }
            }
        """
        self.assertEqual(self.errors(rust, c), "")
        optional = rust.replace("Arc<Version>", "Option<Arc<Version>>")
        required = rust.replace("Option<Arc<Cursor>>", "Arc<Cursor>")
        self.assertIn("PageFfi.version: wrong handle optionality", self.errors(optional, c))
        self.assertIn("PageFfi.cursor: wrong handle optionality", self.errors(required, c))

    def test_other_records_comments_and_test_fixtures_do_not_cover_missing_mirror(self):
        rust = """#[derive(uniffi::Record)] pub struct NewFfi { pub name: String }
                  #[derive(uniffi::Record)] pub struct OldFfi { pub name: String }"""
        c = """
            #[repr(C)] pub struct MarmotOld { pub name: *mut c_char }
            impl From<OldFfi> for MarmotOld { fn from(v: OldFfi) -> Self { Self { name: owned_c_string(v.name) } } }
            /* #[repr(C)] pub struct MarmotNew { pub name: *mut c_char }
            impl From<NewFfi> for MarmotNew { fn from(v: NewFfi) -> Self { Self { name: owned_c_string(v.name) } } } */
            const EXAMPLE: &str = r#"#[repr(C)] pub struct MarmotNew { pub name: *mut c_char }
            impl From<NewFfi> for MarmotNew { fn from(v: NewFfi) -> Self { Self { name: owned_c_string(v.name) } } }"#;
            #[cfg(test)] mod tests {
                fn fixture() { let example = NewFfi { name: String::new() }; }
            }
        """
        self.assertIn("NewFfi.name", self.errors(rust, c))

    def test_input_needs_both_borrowed_layout_and_conversion(self):
        rust = """#[derive(uniffi::Record)] pub struct QueryFfi { pub limit: Option<u32> }"""
        c = """
            #[repr(C)] pub struct MarmotQuery { pub has_limit: u8, pub limit: u32 }
            impl MarmotQuery {
                fn to_ffi(&self) -> QueryFfi {
                    QueryFfi { limit: c_bool(self.has_limit).then_some(self.limit) }
                }
            }
        """
        self.assertEqual(self.errors(rust, c), "")
        self.assertIn("QueryFfi.limit", self.errors(rust, c.replace("pub has_limit: u8,", "")))
        incomplete = c.replace("limit: c_bool(self.has_limit).then_some(self.limit)", "..Default::default()")
        self.assertIn("QueryFfi.limit", self.errors(rust, incomplete))

    def test_only_the_legacy_initial_admins_default_is_explained(self):
        rust = """#[derive(uniffi::Record)]
            pub struct CreateGroupOptionsFfi { pub initial_admins: Vec<String> }"""
        c = """
            impl MarmotCreateGroupOptions {
                fn to_ffi(&self) -> CreateGroupOptionsFfi {
                    CreateGroupOptionsFfi { initial_admins: Vec::new() }
                }
            }
        """
        self.assertEqual(self.errors(rust, c), "")
        for source, conversion in [
            (rust.replace("String", "u64"), c),
            (rust, c.replace("Vec::new()", "Default::default()")),
        ]:
            with self.subTest(source=source, conversion=conversion):
                self.assertIn("CreateGroupOptionsFfi.initial_admins", self.errors(source, conversion))

    def test_output_only_display_name_still_needs_a_mirror(self):
        rust = """#[derive(uniffi::Record)] pub struct MediaAttachmentReferenceFfi { pub display_name: String }"""
        mirror = """#[repr(C)] pub struct MarmotMediaAttachmentReference { pub display_name: *mut c_char }
            impl From<MediaAttachmentReferenceFfi> for MarmotMediaAttachmentReference { fn from(v: MediaAttachmentReferenceFfi) -> Self { Self { display_name: owned_c_string(v.display_name) } } }"""
        conversion = """fn to_ffi(&self) -> MediaAttachmentReferenceFfi {
            MediaAttachmentReferenceFfi { display_name: String::new() }
        }"""
        self.assertEqual(self.errors(rust, mirror + conversion), "")
        self.assertIn("MediaAttachmentReferenceFfi.display_name", self.errors(rust, conversion))

    def test_opaque_deployment_presets_do_not_cover_another_key_field(self):
        rust = """#[derive(uniffi::Record)]
            pub struct MarmotDeploymentFfi { pub push_server_kems: Vec<PushServerKemFfi> }
            #[derive(uniffi::Record)]
            pub struct PushServerKemFfi {
                pub server_pubkey_hex: String, pub server_kem_pk_hex: String, pub server_key_id_hex: String,
            }"""
        c = "".join(
            f"fn marmot_deployment_{preset}() {{ out.write(boxed(MarmotDeployment {{ inner: marmot_uniffi::marmot_deployment_{preset}() }})) }}"
            for preset in ("neutral", "white_noise")
        )
        self.assertEqual(self.errors(rust, c), "")
        self.assertEqual(self.errors(rust, c.replace("() }", "(),\n}")), "")
        wrong = c.replace("::marmot_deployment_neutral()", "::marmot_deployment_white_noise()")
        self.assertIn("MarmotDeploymentFfi.push_server_kems", self.errors(rust, wrong))
        changed = rust.replace("pub server_pubkey_hex", "pub expires: u64, pub server_pubkey_hex")
        self.assertIn("PushServerKemFfi.expires", self.errors(changed, c))
        self.assertIn("MarmotDeploymentFfi.push_server_kems", self.errors(rust, c.replace("neutral", "other")))

    def test_deployment_assignment_must_use_a_setter_argument(self):
        rust = """#[derive(uniffi::Record)] pub struct MarmotDeploymentFfi { pub timeout: u32 }"""
        c = """
            #[unsafe(no_mangle)]
            pub unsafe extern "C" fn marmot_deployment_set_timeout(deployment: *mut MarmotDeployment, ms: u32) {
                ffi_guard(|| { deployment.inner.timeout = ms; })
            }
        """
        self.assertEqual(self.errors(rust, c), "")
        self.assertIn("MarmotDeploymentFfi.timeout", self.errors(rust, c.replace("= ms;", "= 500;")))
        unrelated = c.replace("set_timeout", "set_mode").replace("= ms;", "= if ms == 0 { 0 } else { 500 };")
        self.assertIn("MarmotDeploymentFfi.timeout", self.errors(rust, unrelated))

    def test_input_initializer_cannot_borrow_an_unrelated_read(self):
        rust = """#[derive(uniffi::Record)] pub struct QueryFfi { pub filter: bool, pub active: bool }"""
        c = """
            #[repr(C)] pub struct MarmotQuery { pub filter: u8, pub active: u8 }
            impl MarmotQuery {
                fn to_ffi(&self) -> QueryFfi {
                    QueryFfi { filter: self.filter != 0 && self.active != 0, active: false }
                }
            }
        """
        self.assertIn("QueryFfi.active", self.errors(rust, c))

    def test_input_shorthand_needs_its_own_binding(self):
        rust = """#[derive(uniffi::Record)] pub struct QueryFfi { pub active: bool }"""
        c = """
            #[repr(C)] pub struct MarmotQuery { pub active: u8 }
            impl MarmotQuery {
                fn to_ffi(&self, active: bool) -> QueryFfi {
                    let _checked = self.active != 0;
                    let active = self.active != 0;
                    QueryFfi { active }
                }
            }
        """
        self.assertEqual(self.errors(rust, c), "")
        binding = "let active = self.active != 0;"
        for replacement in [
            "let active = false;",
            "",
            "{ let active = self.active != 0; }",
            "let active = self.active != 0; let active = false;",
            "let active = { let _ = self.active; false };",
        ]:
            with self.subTest(binding=replacement):
                self.assertIn("QueryFfi.active", self.errors(rust, c.replace(binding, replacement)))

    def test_input_shorthand_cannot_borrow_a_length_check(self):
        rust = """#[derive(uniffi::Record)] pub struct QueryFfi { pub ids: Vec<u8> }"""
        c = """
            #[repr(C)] pub struct MarmotQuery { pub ids: *const u8, pub ids_len: usize }
            impl MarmotQuery {
                unsafe fn to_ffi(&self) -> Result<QueryFfi, Error> {
                    if self.ids_len > 100 { return Err(Error); }
                    let ids = unsafe { borrowed_slice(self.ids, self.ids_len) }?.to_vec();
                    Ok(QueryFfi { ids })
                }
            }
        """
        self.assertEqual(self.errors(rust, c), "")
        self.assertIn("QueryFfi.ids", self.errors(rust, c.replace("self.ids_len)", "0)")))

    def test_manual_output_requires_read_in_the_right_from_impl(self):
        rust = """#[derive(uniffi::Record)] pub struct PageFfi { pub count: u32 }"""
        c = """
            #[repr(C)] pub struct MarmotPage { pub count: u32 }
            impl From<PageFfi> for MarmotPage {
                fn from(page: PageFfi) -> Self { Self { count: page.count } }
            }
            fn unrelated(page: PageFfi) -> u32 { page.count }
        """
        self.assertEqual(self.errors(rust, c), "")
        self.assertIn("PageFfi.count", self.errors(rust, c.replace("count: page.count", "count: 0")))

    def test_borrowed_dual_record_u8_presence_and_u32_enum_fields(self):
        rust = """
            #[derive(uniffi::Record)]
            pub struct ProposalFfi {
                pub scope: ScopeFfi,
                pub created_at: Option<u64>,
                pub reason: Option<ReasonFfi>,
                pub roles: Vec<RoleFfi>,
            }
        """
        c = """
            #[repr(C)]
            pub struct MarmotProposal {
                pub scope: u32,
                pub has_created_at: u8,
                pub created_at: u64,
                pub has_reason: u8,
                pub reason: u32,
                pub roles: *mut u32,
                pub roles_len: usize,
            }
            impl From<ProposalFfi> for MarmotProposal {
                fn from(value: ProposalFfi) -> Self {
                    let (ptr_roles, len_roles) = owned_vec(
                        value.roles.into_iter().map(|v| MarmotRole::from(v) as u32).collect()
                    );
                    Self {
                        scope: MarmotScope::from(value.scope) as u32,
                        has_created_at: u8::from(value.created_at.is_some()),
                        created_at: value.created_at.unwrap_or_default(),
                        has_reason: u8::from(value.reason.is_some()),
                        reason: value.reason.map(|v| MarmotReason::from(v) as u32).unwrap_or(0),
                        roles: ptr_roles,
                        roles_len: len_roles,
                    }
                }
            }
        """
        self.assertEqual(self.errors(rust, c), "")
        self.assertIn(
            "ProposalFfi.created_at",
            self.errors(rust, c.replace("pub has_created_at: u8", "pub has_created_at: bool")),
        )
        self.assertIn(
            "ProposalFfi.reason",
            self.errors(rust, c.replace("pub has_reason: u8", "pub has_reason: bool")),
        )
        self.assertIn(
            "ProposalFfi.roles",
            self.errors(rust, c.replace("pub roles: *mut u32", "pub roles: *mut MarmotRole")),
        )


if __name__ == "__main__":
    unittest.main()
