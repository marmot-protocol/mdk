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
from unittest.mock import patch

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
