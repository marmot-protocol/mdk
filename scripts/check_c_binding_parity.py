#!/usr/bin/env python3
"""Gate `marmot-c` against the `marmot-uniffi` command surface.

`crates/marmot-c` promises raw-FFI hosts the same runtime surface UniFFI
gives Swift/Kotlin. Nothing enforced that, so a command added upstream
could sit unexported indefinitely and nobody would notice.

This compares every method exported from a `#[uniffi::export]` block —
`impl Marmot` and the subscription handles — against the methods
`marmot-c` actually calls, and fails on any difference the allowlist below
does not explain. Subscription methods are matched by name, not per
handle type: a new method whose name another handle already mirrors slips
through, everything else is caught. `new` constructors require a type-qualified
call, so another handle's constructor cannot cover them.

Usage:
    scripts/check_c_binding_parity.py                        # check the host metadata and C sources
    scripts/check_c_binding_parity.py --static               # source-only checks in CI's format job
    scripts/check_c_binding_parity.py --list                 # print the current gap
    scripts/check_c_binding_parity.py --print-dir            # print the generated Rust directory
    scripts/check_c_binding_parity.py --prepare-generated FILE  # prebuild generated Rust modules and write env JSON
    scripts/check_c_binding_parity.py --write-expanded FILE  # write expanded marmot-c source for cbindgen
"""

from __future__ import annotations

import argparse
import bisect
from contextlib import contextmanager
import errno
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from collections.abc import Iterable, Iterator, Sequence
from pathlib import Path

try:
    import fcntl
except ImportError:  # pragma: no cover - Windows fallback
    fcntl = None

from c_record_parity import _end, parity_errors, record_fields, sources

REPO = Path(__file__).resolve().parent.parent
UNIFFI_SRC = REPO / "crates" / "marmot-uniffi" / "src"
C_SRC = REPO / "crates" / "marmot-c" / "src"
PREBUILT_GENERATED_DIR_ENV = "MARMOT_C_PREBUILT_GENERATED_DIR"
FALLBACK_EXIT_CODE = 3
_INCLUDE_RE = re.compile(r'include!\(\s*concat!\(\s*env!\(\s*"OUT_DIR"\s*\)\s*,\s*"/src/([^"]+)"\s*\)\s*\)\s*;')


class HostArtifactUnusableError(Exception):
    """Main-target Cargo build succeeded, but produced no usable host cdylib or metadata.

    Raised when Cargo exits 0 yet omits the host cdylib (e.g. `+crt-static`),
    omits `marmot-c-bindgen`, or produces a library whose UniFFI metadata cannot
    be read (e.g. stripped symbols). Ordinary Rust compilation errors propagate
    as `subprocess.CalledProcessError` and fail immediately without triggering
    an isolated `marmot-c-host` rebuild.
    """

# Commands deliberately absent from the C ABI, each with the reason it is
# not drift. Removing an entry here is how you turn it back into a gap.
DELIBERATELY_UNEXPORTED = {
    "Nip46SessionFfi::permissions": (
        "C exposes review_permissions as marmot_nip46_review_grants, not the read-only query."
    ),
    "begin_external_signer_onboarding": ("Same host-implemented signer trait as register_external_signer."),
    "register_external_signer": (
        "Takes a host-implemented ExternalAccountSignerFfi trait. A C mapping "
        "needs a callback vtable (function pointers + user_data) invoked from "
        "runtime worker threads, with owned-string returns and error "
        "signalling. Deserves its own design + tests; see AGENTS.md."
    ),
    "login_external_signer": (
        "Same host-implemented signer trait as register_external_signer."
    ),
}


def uniffi_exports() -> dict[str, str]:
    """Exported name -> file for the source-only parity and guide checks.

    `impl Marmot` methods key on the bare name; a subscription handle's
    methods key as `Handle::method`, since names repeat across handles.
    """
    exports = {}
    for path in sorted(UNIFFI_SRC.rglob("*.rs")):
        src = path.read_text()
        for match in re.finditer(r"(?m)^\s*#\[uniffi::export[^\]]*\]\s*impl\s+(\w+)\s*\{", src):
            impl = match.group(1)
            body = _braced_block(src, src.index("{", match.end() - 1))
            for fn in re.finditer(r"(?m)^\s*pub\s+(?:async\s+)?fn\s+(\w+)\s*\(", body):
                name = fn[1] if impl == "Marmot" else f"{impl}::{fn[1]}"
                exports[name] = path.name
    return exports


def _braced_block(src: str, start: int) -> str:
    depth = 0
    for i in range(start, len(src)):
        if src[i] == "{":
            depth += 1
        elif src[i] == "}":
            depth -= 1
            if depth == 0:
                return src[start:i]
    raise ValueError("unbalanced braces")


def _c_source(generated: Path | None = None) -> str:
    """Only production handle calls count toward C coverage."""
    src = "\n".join(text for _, text in sources(C_SRC, generated))
    # Whitespace is stripped wholesale so rustfmt's multi-line call chains
    # (`client\n    .marmot\n    .method(...)`) collapse to one token.
    return re.sub(r"\s+", "", src)


def c_coverage(generated: Path | None = None) -> set[str]:
    """Only a command's own method counts, including the published C aliases."""
    aliases = {
        "start_direct_chat": "start_direct_conversation",
        "start_direct_chat_with_options": "start_direct_conversation_with_options",
        "unreact_matching": "unreact_from_message_matching",
    }
    covered = set()
    for _, text in sources(C_SRC, generated):
        src = re.sub(r"\s+", "", text)
        for export in re.finditer(r'extern"C"fnmarmot_(\w+)\([^{}]*\{', src):
            body = src[export.end():_end(src, export.end())]
            for method in re.findall(r"\.marmot\.(\w+)\(|Marmot::(\w+)[(,]", body):
                name = method[0] or method[1]
                if export[1] in (name, "client_" + name) or aliases.get(export[1]) == name:
                    covered.add(name)
    return covered


def subscription_coverage(generated: Path | None = None) -> set[str]:
    """Subscription-handle methods `marmot-c` mirrors.

    Looser than `c_coverage`: a handle method is called on an inner handle
    whose type is not in the token stream, so any method call counts. The
    strict form would need per-handle typing for no added drift signal.
    """
    src = _c_source(generated)
    return (set(re.findall(r"\.(\w+)\(", src))
            # Handle constructors are static calls, not .new() methods.
            # Keep the type qualifier so another type's new cannot hide drift.
            | {f"{handle}::{method}" for handle, method in
               re.findall(r"\b(\w+)::(\w+)\(", src)})


def published_abi() -> str:
    """Preserve published tags, Rust module paths and independently owned roots."""
    abi = json.loads((C_SRC.parent / "abi.json").read_text())
    types = abi["types"]
    lines = []
    for name, decl in types.items():
        if name.startswith("Marmot") and decl.startswith("typedef enum "):
            tags = re.findall(r"\bMARMOT_\w+", decl)
            if not tags or "=" in decl:
                raise ValueError(f"cannot read published C discriminants for {name}")
            lines.append(" ".join([name.removesuffix("_Tag"), *tags]))
    if not lines:
        raise ValueError("no C discriminants in ABI inventory")
    # Other parameter names belong to command-specific frees, not the standard record or list generator.
    roots, lists = {}, {}
    for symbol, decl in abi["functions"].items():
        if m := re.fullmatch(r"void (marmot_\w+_free)\(struct (Marmot\w+) \*(ptr|list)\);", decl):
            if m[1] != symbol or m[2] in roots or m[2] in lists:
                raise ValueError(f"ambiguous C free for {m[2]}")
            owner = roots if m[3] == "ptr" else lists
            owner[m[2]] = symbol

    # Stable UniFFI metadata gives the crate name, not the declaring module.
    # Use source only for routing. Field and variant definitions come from the library.
    lines.append("")
    for path, src in sources(UNIFFI_SRC):
        root = "marmot_uniffi::conversions" if path.parent.name == "conversions" else "marmot_uniffi"
        for kind, stem in re.findall(r"\bpub\s+(struct|enum)\s+(\w+)Ffi\b", src):
            mirror = stem if stem == "MarmotEvent" else "Marmot" + stem
            if mirror not in types:
                continue
            columns = []
            if kind == "struct":
                # Preserve published order. A pointer and an inline enum have different ownership.
                _, brace, body = types[mirror].partition("{")
                if not brace or "}" not in body:
                    raise ValueError(f"cannot read published layout for {mirror}")
                for member in body.lstrip("{").partition("}")[0].split(";"):
                    if not member.strip():
                        continue
                    match = re.fullmatch(r"(.+?[ *])(\w+)", member.strip())
                    if not match:
                        raise ValueError(f"cannot read published field for {mirror}: {member}")
                    ty = match[1].strip()
                    storage = ty.removeprefix("enum ") if ty.startswith("enum ") and "*" not in ty else ty.split()[0]
                    columns.append(f"{match[2]}:{storage}")
            lines.append(" ".join((kind, path.stem, f"{root}::{stem}Ffi",
                                   roots.get(mirror, "-"), lists.get(mirror + "List", "-"), *columns)))
    return "\n".join(lines)


# Ordered like the NUL-separated modules from marmot-c-bindgen.
OUTPUTS = (
    "commands/generated.rs", "status/generated.rs",
    "subscriptions/generated.rs", "secret_store/generated.rs", "handles.rs", "generated.rs",
    "deployment/generated.rs", "nip46/generated.rs", "types/layouts.rs", "types/mod.rs",
)


def _host_triple() -> str:
    return subprocess.check_output(["rustc", "--print", "host-tuple"], cwd=REPO, encoding="utf-8").strip()


def _cargo_dirs(cargo: str) -> tuple[Path, Path]:
    metadata = json.loads(
        subprocess.check_output(
            [cargo, "metadata", "--format-version=1", "--locked", "--no-deps"], cwd=REPO,
        )
    )
    target_dir = Path(metadata["target_directory"])
    build_dir = Path(metadata.get("build_directory") or metadata["target_directory"])
    return target_dir, build_dir


def _atomic_write_text(path: Path, text: str) -> None:
    """Write `text` to `path` atomically, removing the temp file on any error."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", dir=path.parent, delete=False
        ) as tmp:
            tmp_path = Path(tmp.name)
            tmp.write(text)
        tmp_path.replace(path)
        tmp_path = None
    finally:
        if tmp_path is not None:
            try:
                tmp_path.unlink()
            except OSError:
                pass


def _cargo_config_dicts(cwd: Path, env: dict[str, str]) -> list[dict] | None:
    """Load Cargo config files in Cargo's precedence order, or None if unavailable/unparseable.

    In each searched directory Cargo reads extensionless `config` when present
    and ignores `config.toml`; it only reads `config.toml` when `config` does
    not exist. Relative `CARGO_HOME` values resolve against `cwd`.
    """
    try:
        import tomllib
    except ModuleNotFoundError:
        return None

    directories: list[Path] = [directory / ".cargo" for directory in (cwd, *cwd.parents)]
    raw_cargo_home = env.get("CARGO_HOME")
    cargo_home: Path | None = None
    if raw_cargo_home:
        cargo_home = Path(raw_cargo_home).expanduser()
        if not cargo_home.is_absolute():
            cargo_home = cwd / cargo_home
    else:
        raw_home = env.get("HOME")
        if raw_home:
            cargo_home = Path(raw_home) / ".cargo"
        else:
            try:
                cargo_home = Path.home() / ".cargo"
            except (RuntimeError, KeyError):
                cargo_home = None
    if cargo_home is not None:
        directories.append(cargo_home)

    configs: list[dict] = []
    seen: set[Path] = set()
    for directory in directories:
        # Cargo prefers extensionless `config` over `config.toml` in the same directory.
        # Ignore EACCES/OSError on ancestor directories just like Rust's `Path::is_file()`.
        selected: Path | None = None
        for filename in ("config", "config.toml"):
            candidate = directory / filename
            try:
                if candidate.is_file():
                    selected = candidate
                    break
            except OSError:
                selected = None
                break
        if selected is None:
            continue
        try:
            resolved = selected.resolve()
        except OSError:
            continue
        if resolved in seen:
            continue
        seen.add(resolved)
        try:
            configs.append(tomllib.loads(selected.read_text(encoding="utf-8")))
        except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError):
            return None
    return configs


def _strip_removes_symbols(value: object) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return value.strip().lower() in ("symbols", "true")
    return False


def _dev_strip_removes_symbols(cwd: Path, env: dict[str, str]) -> bool:
    """True when the effective Cargo dev profile strip setting would strip UniFFI symbols."""
    if "CARGO_PROFILE_DEV_STRIP" in env:
        return _strip_removes_symbols(env["CARGO_PROFILE_DEV_STRIP"])
    configs = _cargo_config_dicts(cwd, env)
    if configs is None:
        # Python 3.10 lacks stdlib `tomllib` (or config was unreadable); keep
        # Cargo's effective setting unless env explicitly requested stripping.
        # `prepare_host_tools` also probes UniFFI metadata so any stripped cdylib
        # falls back cleanly to `marmot-c-host`.
        return False
    for config in configs:
        profile = config.get("profile")
        if isinstance(profile, dict):
            dev = profile.get("dev")
            if isinstance(dev, dict) and "strip" in dev:
                return _strip_removes_symbols(dev["strip"])
    manifest = cwd / "Cargo.toml"
    try:
        if manifest.is_file():
            import tomllib

            data = tomllib.loads(manifest.read_text(encoding="utf-8"))
            profile = data.get("profile")
            if isinstance(profile, dict):
                dev = profile.get("dev")
                if isinstance(dev, dict) and "strip" in dev:
                    return _strip_removes_symbols(dev["strip"])
    except (OSError, UnicodeDecodeError, ValueError):
        return False
    return False


def _clean_cargo_env(
    *,
    isolated_cache: Path | None,
    host: str | None = None,
    private_target_dir: Path | None = None,
    shared_build_dir: Path | None = None,
) -> dict[str, str]:
    """Sanitize Cargo's environment for building the host marmot-uniffi library and generator.

    When `isolated_cache` is set (nested inside `marmot-c/build.rs`), isolate the
    target and build directories and strip all target flags to avoid deadlocking
    the outer Cargo lock or leaking cross-target settings. When `isolated_cache`
    is None (outside `build.rs`), point `CARGO_TARGET_DIR` at an invocation-private
    directory while setting `CARGO_BUILD_BUILD_DIR` to the main build directory
    and keeping the host triple's `CARGO_TARGET_<HOST>_*` flags (such as
    `flake.nix` debug compression) so Cargo reuses warmed intermediates without
    racing concurrent checkouts that share the main target directory.
    """
    host_prefix = (
        f"CARGO_TARGET_{host.upper().replace('-', '_')}_"
        if host and isolated_cache is None
        else None
    )
    env = {
        key: value
        for key, value in os.environ.items()
        if not key.startswith(("CARGO_CFG_", "CARGO_FEATURE_", "CARGO_MANIFEST_", "CARGO_PKG_", "DEP_"))
        and not (
            key.startswith("CARGO_TARGET_")
            and key.endswith(("_RUSTFLAGS", "_LINKER"))
            and (host_prefix is None or not key.startswith(host_prefix))
        )
    }
    for key in (
        "RUSTFLAGS",
        "CARGO_ENCODED_RUSTFLAGS",
        "RUSTC_WORKSPACE_WRAPPER",
        "CLIPPY_ARGS",
        "CARGO_BUILD_TARGET",
        "CARGO_BUILD_RUSTFLAGS",
        "RUSTC_BOOTSTRAP",
        "RUSTC_LINKER",
        "OUT_DIR",
        "TARGET",
        "HOST",
        "OPT_LEVEL",
        "DEBUG",
        "PROFILE",
        "NUM_JOBS",
    ):
        env.pop(key, None)
    if isolated_cache is not None:
        env.update(
            CARGO_TARGET_DIR=str(isolated_cache),
            CARGO_BUILD_BUILD_DIR=str(isolated_cache),
            CARGO_PROFILE_DEV_STRIP="none",
        )
    else:
        if private_target_dir is not None:
            env["CARGO_TARGET_DIR"] = str(private_target_dir)
        if shared_build_dir is not None:
            env["CARGO_BUILD_BUILD_DIR"] = str(shared_build_dir)
        if _dev_strip_removes_symbols(REPO, env):
            # UniFFI metadata lives in exported symbols of the host cdylib. Only
            # override dev stripping when the effective setting would actually
            # strip symbols; forcing `none` unconditionally alters Cargo unit
            # hashes when `CARGO_PROFILE_DEV_DEBUG=0` is set (such as CI).
            env["CARGO_PROFILE_DEV_STRIP"] = "none"
    return env


def _prebuilt_generated_dir() -> Path | None:
    """Return validated absolute prebuilt generated-modules directory when supplied for a native build."""
    host = os.environ.get("HOST", "").strip()
    target = os.environ.get("TARGET", "").strip()
    if host and target and host != target:
        return None
    raw = os.environ.get(PREBUILT_GENERATED_DIR_ENV, "").strip()
    if not raw:
        return None
    path = Path(raw)
    if not path.is_absolute():
        raise ValueError(f"{PREBUILT_GENERATED_DIR_ENV} must be an absolute path: {raw}")
    if not path.is_dir():
        raise ValueError(f"{PREBUILT_GENERATED_DIR_ENV} does not exist: {raw}")
    resolved_root = path.resolve()
    for name in OUTPUTS:
        mod_path = resolved_root / name
        if not mod_path.is_file() or not mod_path.resolve().is_relative_to(resolved_root):
            raise ValueError(f"{PREBUILT_GENERATED_DIR_ENV} is missing generated module {name}: {raw}")
    return resolved_root


def _configured_build_target(cwd: Path, env: dict[str, str]) -> str | list[str] | None:
    """Return the highest-precedence Cargo `build.target` from config files, if any."""
    configs = _cargo_config_dicts(cwd, env)
    if configs is None:
        # Python 3.10 lacks stdlib `tomllib`; conservatively select `--target <host>`
        # rather than risking a foreign default `build.target` from Cargo config.
        return "<unknown>"
    for data in configs:
        build = data.get("build")
        if isinstance(build, dict) and "target" in build:
            return build["target"]
    return None


_SNAPSHOT_RETENTION = 4
_SNAPSHOT_PRUNE_MIN_AGE_SECS = 86400


def _generated_modules_digest(modules: Sequence[bytes]) -> str:
    """Compute a content digest for the ordered formatted Rust modules."""
    digest = hashlib.sha256()
    for name, data in zip(OUTPUTS, modules, strict=True):
        digest.update(name.encode("utf-8"))
        digest.update(b"\0")
        digest.update(str(len(data)).encode("ascii"))
        digest.update(b"\0")
        digest.update(data)
        digest.update(b"\0")
    return digest.hexdigest()


def _prune_old_snapshots(
    snapshots_root: Path, keep: str, *, host_root: Path | None = None
) -> None:
    """Prune stale content-addressed snapshot dirs, orphaned `.stage-*` dirs, and orphaned `.target-*` dirs."""
    cutoff = time.time() - _SNAPSHOT_PRUNE_MIN_AGE_SECS
    entries: list[tuple[float, Path]] = []
    for entry in snapshots_root.iterdir():
        if entry.name == keep or not entry.is_dir():
            continue
        try:
            mtime = entry.stat().st_mtime
        except OSError:
            continue
        if entry.name.startswith(".stage-"):
            if mtime < cutoff:
                shutil.rmtree(entry, ignore_errors=True)
            continue
        if entry.name.startswith("."):
            continue
        entries.append((mtime, entry))
    entries.sort(key=lambda item: item[0], reverse=True)
    for mtime, entry in entries[_SNAPSHOT_RETENTION - 1 :]:
        if mtime < cutoff:
            shutil.rmtree(entry, ignore_errors=True)
    if host_root is not None and host_root.is_dir():
        for entry in host_root.iterdir():
            if not entry.name.startswith(".target-") or not entry.is_dir():
                continue
            try:
                if entry.stat().st_mtime < cutoff:
                    shutil.rmtree(entry, ignore_errors=True)
            except OSError:
                continue


def _snapshot_generated_modules(modules: Sequence[bytes], snapshots_root: Path) -> Path:
    """Publish an immutable content-addressed snapshot of the formatted Rust modules.

    Storing the ten formatted `.rs` files (about 1 MB total) instead of the
    compiled host shared library (~350-400 MB) keeps disk usage negligible across
    edits while content-addressing keeps `MARMOT_C_PREBUILT_GENERATED_DIR` and
    every module file's timestamp identical across consecutive unchanged runs
    (avoiding spurious `build.rs` reruns and duplicate thin-LTO relinks in
    `c-bindings.yml`).
    """
    snapshots_root.mkdir(parents=True, exist_ok=True)
    digest = _generated_modules_digest(modules)
    final_dir = snapshots_root / digest

    # Fast path: unchanged generated modules reuse the existing immutable snapshot.
    # Touch only the snapshot directory (never the individual `.rs` files) so
    # Cargo's per-file `rerun-if-changed` timestamps stay untouched.
    if final_dir.is_dir() and all((final_dir / name).is_file() for name in OUTPUTS):
        try:
            os.utime(final_dir, None)
        except OSError:
            pass
        return final_dir.resolve()

    # Cache miss: stage all ten modules in a private dir before atomic publish.
    stage: Path | None = Path(tempfile.mkdtemp(prefix=".stage-", dir=snapshots_root))
    try:
        for name, data in zip(OUTPUTS, modules, strict=True):
            target = stage / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
        try:
            os.replace(stage, final_dir)
            stage = None
        except OSError as err:
            if err.errno not in (errno.EEXIST, errno.ENOTEMPTY, errno.EACCES):
                raise
            if not all((final_dir / name).is_file() for name in OUTPUTS):
                raise
    finally:
        if stage is not None:
            shutil.rmtree(stage, ignore_errors=True)

    _prune_old_snapshots(snapshots_root, keep=digest, host_root=snapshots_root.parent)
    return final_dir.resolve()


def _run_bindgen(library: str, binary: str, *, abi: str | None = None) -> list[str]:
    if abi is None:
        abi = published_abi()
    raw = subprocess.check_output(
        [binary, library, *DELIBERATELY_UNEXPORTED], cwd=REPO, encoding="utf-8", input=abi,
    )
    modules = raw.split("\0")
    if len(modules) != len(OUTPUTS):
        raise ValueError(f"expected {len(OUTPUTS)} generated modules, got {len(modules)}")
    return modules


def _format_modules(modules: Sequence[str]) -> list[bytes]:
    return [
        subprocess.check_output(
            ["rustfmt", "--edition", "2024", "--emit", "stdout"],
            cwd=REPO,
            input=source,
            encoding="utf-8",
        ).encode()
        for source in modules
    ]


def build_host_tools(
    *,
    cargo: str = "cargo",
    isolated_cache: Path | None = None,
    host: str | None = None,
    private_target_dir: Path | None = None,
    shared_build_dir: Path | None = None,
) -> tuple[str, str]:
    """Build the host `marmot-uniffi` library and `marmot-c-bindgen` executable."""
    if host is None:
        host = _host_triple()
    env = _clean_cargo_env(
        isolated_cache=isolated_cache,
        host=host,
        private_target_dir=private_target_dir,
        shared_build_dir=shared_build_dir,
    )
    cmd = [cargo, "build", "--locked", "--message-format=json-render-diagnostics"]
    if isolated_cache is not None:
        cmd.extend(["--target", host, "-p", "marmot-uniffi", "-p", "marmot-c-bindgen"])
    else:
        # Omit `--target <host>` on the default native fast path so Cargo reuses
        # intermediates in `build_dir/debug/` instead of `build_dir/<host>/debug/`.
        # When Cargo config sets `build.target` (e.g. a foreign default target),
        # explicitly select `--target <host>` so we still build a runnable host tool.
        if _configured_build_target(REPO, env) is not None:
            cmd.extend(["--target", host])
        # Include `workspace-hack` when present so third-party dependency
        # features match `nextest` / `clippy --all-targets`.
        cmd.extend(["-p", "marmot-uniffi", "-p", "marmot-c-bindgen"])
        if (REPO / "crates" / "workspace-hack" / "Cargo.toml").is_file():
            cmd.extend(["-p", "workspace-hack"])
    result = subprocess.run(
        cmd,
        cwd=REPO,
        check=True,
        stdout=subprocess.PIPE,
        encoding="utf-8",
        env=env,
        close_fds=False,
    )
    library = binary = None
    for line in result.stdout.splitlines():
        artifact = json.loads(line)
        if artifact.get("reason") != "compiler-artifact":
            continue
        if artifact["target"]["name"] == "marmot_uniffi":
            library = next((p for p in artifact["filenames"] if p.endswith((".so", ".dll", ".dylib"))), None)
        elif artifact["target"]["name"] == "marmot-c-bindgen":
            binary = artifact["executable"]
    if not library or not binary:
        raise HostArtifactUnusableError(
            "Cargo succeeded but did not produce the host marmot-uniffi cdylib and marmot-c-bindgen"
        )
    return library, binary


def _build_and_generate_main_target(*, cargo: str = "cargo") -> tuple[list[bytes], Path]:
    """Build host tools into a private target dir sharing the main build dir, run bindgen, and format.

    Keeping `CARGO_TARGET_DIR` private to this invocation while pointing
    `CARGO_BUILD_BUILD_DIR` at Cargo's main build directory reuses warmed
    dependencies without letting a concurrent checkout overwrite the finished
    library or generator between Cargo releasing its lock and `marmot-c-bindgen`
    reading them.
    """
    abi = published_abi()
    target_dir, build_dir = _cargo_dirs(cargo)
    host_root = target_dir / "marmot-c-host"
    host_root.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".target-", dir=host_root) as priv_dir:
        library, binary = build_host_tools(
            cargo=cargo,
            isolated_cache=None,
            private_target_dir=Path(priv_dir),
            shared_build_dir=build_dir,
        )
        try:
            raw_modules = _run_bindgen(library, binary, abi=abi)
        except subprocess.CalledProcessError as exc:
            # `marmot-c-bindgen` exits with `FALLBACK_EXIT_CODE` (3) strictly when
            # UniFFI metadata extraction fails (for example, stripped symbols).
            # Ordinary generator rejections (exit 1, such as an unmapped
            # MarmotKitError or unsupported argument type) must fail immediately
            # without triggering an isolated ~500-crate rebuild.
            if exc.returncode == FALLBACK_EXIT_CODE:
                raise HostArtifactUnusableError(
                    f"main-target host UniFFI metadata probe failed ({exc})"
                ) from exc
            raise
        except OSError as exc:
            raise HostArtifactUnusableError(
                f"main-target host marmot-c-bindgen could not be executed ({exc})"
            ) from exc
    return _format_modules(raw_modules), target_dir


def prepare_generated(output_path: Path) -> dict[str, str]:
    """Prebuild and snapshot the formatted generated Rust modules and write env JSON."""
    modules, target_dir = _build_and_generate_main_target()
    snapshot_dir = _snapshot_generated_modules(modules, target_dir / "marmot-c-host" / "generated")
    payload = {PREBUILT_GENERATED_DIR_ENV: str(snapshot_dir)}
    _atomic_write_text(output_path, json.dumps(payload, indent=2, sort_keys=True) + "\n")
    return payload


def _generate_modules(*, build: bool = False) -> list[bytes]:
    """Return the ordered formatted Rust modules from prebuilt snapshots or host generation."""
    prebuilt_dir = _prebuilt_generated_dir()
    if prebuilt_dir is not None:
        if build:
            for name in OUTPUTS:
                print(f"cargo::rerun-if-changed={prebuilt_dir / name}")
        return [(prebuilt_dir / name).read_bytes() for name in OUTPUTS]
    if build:
        cargo, host = os.environ["CARGO"], os.environ["HOST"]
        target_dir, _ = _cargo_dirs(cargo)
        cache = target_dir / "marmot-c-host"
        abi = published_abi()
        library, binary = build_host_tools(cargo=cargo, isolated_cache=cache, host=host)
        return _format_modules(_run_bindgen(library, binary, abi=abi))
    try:
        modules, _ = _build_and_generate_main_target(cargo="cargo")
        return modules
    except HostArtifactUnusableError as exc:
        print(
            f"warning: {exc}; retrying with isolated marmot-c-host cache",
            file=sys.stderr,
        )
        target_dir, _ = _cargo_dirs("cargo")
        cache = target_dir / "marmot-c-host"
        abi = published_abi()
        library, binary = build_host_tools(
            cargo="cargo", isolated_cache=cache, host=_host_triple()
        )
        return _format_modules(_run_bindgen(library, binary, abi=abi))


@contextmanager
def _staged_modules(modules: Sequence[bytes]) -> Iterator[Path]:
    """Write a complete module set into a private invocation-local directory."""
    with tempfile.TemporaryDirectory(prefix="marmot-c-staged-") as staging:
        root = Path(staging)
        for name, data in zip(OUTPUTS, modules, strict=True):
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        yield root


def generated_src(*, build: bool = False) -> Path:
    """Generate for Cargo's OUT_DIR or for inspection without building marmot-c."""
    if build:
        out = Path(os.environ["OUT_DIR"]) / "src"
    else:
        target_dir, _ = _cargo_dirs("cargo")
        out = target_dir / "marmot-c-host" / "src"
    return _publish(out, _generate_modules(build=build))


def _rust_code_spans(src: str) -> list[tuple[int, int]]:
    """Return `(start, end)` spans of active Rust code, skipping comments and literals.

    Handles line comments, arbitrarily nested block comments, normal/byte/C
    strings, raw/raw-byte/raw-C strings, and char/byte literals (without
    confusing Rust lifetimes for char literals).
    """
    spans: list[tuple[int, int]] = []
    n = len(src)
    i = 0
    code_start = 0

    def flush(end: int) -> None:
        if end > code_start:
            spans.append((code_start, end))

    while i < n:
        ch = src[i]
        # Line comment: // ... \n
        if ch == "/" and i + 1 < n and src[i + 1] == "/":
            flush(i)
            nl = src.find("\n", i + 2)
            i = n if nl == -1 else nl + 1
            code_start = i
            continue
        # Nested block comment: /* ... */
        if ch == "/" and i + 1 < n and src[i + 1] == "*":
            flush(i)
            depth = 1
            i += 2
            while i < n and depth > 0:
                if src[i] == "/" and i + 1 < n and src[i + 1] == "*":
                    depth += 1
                    i += 2
                elif src[i] == "*" and i + 1 < n and src[i + 1] == "/":
                    depth -= 1
                    i += 2
                else:
                    i += 1
            if depth != 0:
                raise ValueError("unclosed block comment while expanding marmot-c sources")
            code_start = i
            continue
        # Raw string literal: r#"..."#, br#"..."#, cr#"..."#
        if ch in ("r", "b", "c") and (i == 0 or not (src[i - 1].isalnum() or src[i - 1] == "_")):
            j = i
            if ch in ("b", "c") and i + 1 < n and src[i + 1] == "r":
                j = i + 2
            elif ch == "r":
                j = i + 1
            else:
                j = -1
            if j != -1:
                k = j
                while k < n and src[k] == "#":
                    k += 1
                if k < n and src[k] == '"':
                    hashes = k - j
                    flush(i)
                    close = '"' + ("#" * hashes)
                    end_idx = src.find(close, k + 1)
                    if end_idx == -1:
                        raise ValueError("unclosed raw string literal while expanding marmot-c sources")
                    i = end_idx + len(close)
                    code_start = i
                    continue
            # Byte or C string literal: b"...", c"..."
            if ch in ("b", "c") and i + 1 < n and src[i + 1] == '"':
                flush(i)
                i += 2
                while i < n:
                    if src[i] == "\\":
                        i += 2
                    elif src[i] == '"':
                        i += 1
                        break
                    else:
                        i += 1
                else:
                    raise ValueError("unclosed string literal while expanding marmot-c sources")
                code_start = i
                continue
            # Byte char literal: b'...'
            if ch == "b" and i + 1 < n and src[i + 1] == "'":
                flush(i)
                i += 2
                while i < n:
                    if src[i] == "\\":
                        i += 2
                    elif src[i] == "'":
                        i += 1
                        break
                    else:
                        i += 1
                else:
                    raise ValueError("unclosed byte literal while expanding marmot-c sources")
                code_start = i
                continue
        # Normal string literal: "..."
        if ch == '"':
            flush(i)
            i += 1
            while i < n:
                if src[i] == "\\":
                    i += 2
                elif src[i] == '"':
                    i += 1
                    break
                else:
                    i += 1
            else:
                raise ValueError("unclosed string literal while expanding marmot-c sources")
            code_start = i
            continue
        # Char literal (distinguished from Rust lifetimes `'a` / `'static`):
        if ch == "'" and i + 1 < n:
            if src[i + 1] == "\\":
                flush(i)
                i += 1
                while i < n:
                    if src[i] == "\\":
                        i += 2
                    elif src[i] == "'":
                        i += 1
                        break
                    else:
                        i += 1
                else:
                    raise ValueError("unclosed char literal while expanding marmot-c sources")
                code_start = i
                continue
            if src[i + 1] not in ("'", "\n") and i + 2 < n and src[i + 2] == "'":
                flush(i)
                i += 3
                code_start = i
                continue
        i += 1

    flush(n)
    return spans


def _strip_rust_non_code(src: str) -> str:
    """Replace comments and literals with spaces while keeping active Rust code intact."""
    parts: list[str] = []
    pos = 0
    for start, end in _rust_code_spans(src):
        if start > pos:
            parts.append(" ")
        parts.append(src[start:end])
        pos = end
    if pos < len(src):
        parts.append(" ")
    return "".join(parts)


def expand_c_sources(generated: Path) -> str:
    """Inline `OUT_DIR` includes from `crates/marmot-c/src/lib.rs` for cbindgen.

    Only substitutes `include!()` invocations inside active Rust code (ignoring
    comments and string literals) and fails closed if `crates/marmot-c/src`
    gains handwritten production modules, production `macro_rules!`, or
    unresolved `include!` invocations so header generation can never silently
    drop declarations.
    """
    lib_rs = (C_SRC / "lib.rs").resolve()
    prod_files = [path.resolve() for path, _ in sources(C_SRC)]
    unexpected = [path for path in prod_files if path != lib_rs]
    if unexpected:
        raise ValueError(
            f"unexpected non-test source files in {C_SRC} cannot be expanded without rustc: {unexpected}"
        )
    gen_root = generated.resolve()

    def inline(text: str, active: tuple[Path, ...] = ()) -> str:
        spans = _rust_code_spans(text)
        starts = [start for start, _ in spans]

        def in_code(pos: int) -> bool:
            idx = bisect.bisect_right(starts, pos) - 1
            return idx >= 0 and spans[idx][0] <= pos < spans[idx][1]

        def replace(match: re.Match[str]) -> str:
            if not in_code(match.start()):
                return match.group(0)
            target = (gen_root / match.group(1)).resolve()
            if not target.is_relative_to(gen_root) or not target.is_file():
                raise ValueError(f"generated include does not exist inside {gen_root}: {match.group(1)}")
            if target in active:
                raise ValueError(f"cyclic generated include: {match.group(1)}")
            return inline(target.read_text(encoding="utf-8"), (*active, target))

        return _INCLUDE_RE.sub(replace, text)

    expanded = inline(lib_rs.read_text(encoding="utf-8"))
    stripped = _strip_rust_non_code(expanded)
    if re.search(r"\binclude\s*!\s*[({[]", stripped):
        raise ValueError("unresolved include!() remained after expanding marmot-c sources")
    if re.search(r"\bmacro_rules\s*!", stripped):
        raise ValueError("production macro_rules! in expanded marmot-c sources requires rustc macro expansion")
    cfg_test_out_of_line_mod = re.compile(
        r"#\[\s*cfg\(\s*(?:all\(\s*)?test\b[^]]*\)\s*\]\s*"
        r"(?:#\[[^]]*\]\s*)*(?:pub(?:\([^)]*\))?\s+)?mod\s+(?:r#)?\w+\s*;"
    )
    for path, src in sources(C_SRC, generated):
        if re.search(r"\bmacro_rules\s*!", src):
            raise ValueError(f"production macro_rules! in {path} requires rustc macro expansion")
        non_test_src = cfg_test_out_of_line_mod.sub(" ", src)
        if re.search(r"\bmod\s+(?:r#)?\w+\s*;", non_test_src):
            raise ValueError(f"out-of-line mod declaration in {path} cannot be expanded in single-file cbindgen mode")
    return expanded


def _publish(out: Path, modules: Iterable[bytes]) -> Path:
    # Prepare the complete set before replacing any module. An unchanged file
    # keeps its timestamp even when Cargo reruns the build script. Serialize
    # concurrent writers to the same output tree with a sibling lockfile so
    # two runs cannot interleave partial replacements.
    out.mkdir(parents=True, exist_ok=True)

    def _write_staged() -> None:
        with tempfile.TemporaryDirectory(dir=out.parent) as staging:
            changed = []
            for name, data in zip(OUTPUTS, modules, strict=True):
                path = out / name
                if path.exists() and path.read_bytes() == data:
                    continue
                temp = Path(staging) / name
                temp.parent.mkdir(parents=True, exist_ok=True)
                temp.write_bytes(data)
                changed.append((temp, path))
            for temp, path in changed:
                path.parent.mkdir(parents=True, exist_ok=True)
                temp.replace(path)

    if fcntl is not None:
        with open(out.parent / f".{out.name}.publish.lock", "a+", encoding="utf-8") as lock_file:
            locked = False
            try:
                fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX)
                locked = True
                _write_staged()
            finally:
                if locked:
                    fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)
    else:
        _write_staged()
    return out


def inputs() -> None:
    stale = [name for name in OUTPUTS if (C_SRC / name).exists()]
    if stale:
        raise ValueError(f"generated C modules belong in OUT_DIR, not src: {stale}")
    published_abi()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--static", action="store_true", help="validate source inputs without running Cargo")
    mode.add_argument("--list", action="store_true")
    mode.add_argument("--print-dir", action="store_true")
    mode.add_argument(
        "--prepare-generated",
        metavar="JSON_PATH",
        type=Path,
        help="prebuild and snapshot generated marmot-c Rust modules and write env JSON",
    )
    mode.add_argument(
        "--write-expanded",
        metavar="RS_PATH",
        type=Path,
        help="generate bindings and write expanded marmot-c Rust source for cbindgen",
    )
    mode.add_argument("--build", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    try:
        if args.build:
            generated_src(build=True)
            return 0
        if args.static:
            inputs()
            return 0
        if args.prepare_generated is not None:
            prepare_generated(args.prepare_generated)
            return 0
        if args.print_dir:
            print(generated_src())
            return 0
        if args.write_expanded is not None:
            modules = _generate_modules(build=False)
            with _staged_modules(modules) as staged:
                expanded = expand_c_sources(staged)
            _atomic_write_text(args.write_expanded, expanded)
            return 0
        modules = _generate_modules(build=False)
        with _staged_modules(modules) as staged:
            if not args.list:
                inputs()
                sys.path.insert(0, str(REPO / "scripts/agent_rules"))
                from g6_bindings_cli import check_c_exports
                problems = check_c_exports(REPO, staged)
                if problems:
                    raise ValueError("\n".join(problems))
            return check(staged, args.list)
    except HostArtifactUnusableError as error:
        if args.prepare_generated is not None:
            print(f"warning: {error}", file=sys.stderr)
            return FALLBACK_EXIT_CODE
        print(f"error: {error}", file=sys.stderr)
        return 1
    except subprocess.CalledProcessError:
        return 1
    except ValueError as error:
        print(f"error: {error}", file=sys.stderr)
        return 1


def check(generated: Path, listing: bool) -> int:
    exports = uniffi_exports()
    covered = c_coverage(generated)
    sub_covered = subscription_coverage(generated)
    records = record_fields(UNIFFI_SRC)
    field_errors = parity_errors(records, C_SRC, generated)

    def mirrored(name: str) -> bool:
        handle, sep, method = name.rpartition("::")
        if not sep:
            return name in covered
        if method == "new":
            return name in sub_covered
        return name in sub_covered or method in sub_covered

    missing = sorted(n for n in exports if not mirrored(n))

    stale = sorted(n for n in DELIBERATELY_UNEXPORTED if n not in missing)
    gaps = [n for n in missing if n not in DELIBERATELY_UNEXPORTED]

    if listing:
        print(f"exported={len(exports)} covered={len(exports) - len(missing)} gaps={len(gaps)}")
        by_file: dict[str, list[str]] = {}
        for name in gaps:
            by_file.setdefault(exports[name], []).append(name)
        for file in sorted(by_file):
            print(f"\n{file}:")
            for name in by_file[file]:
                print(f"    {name}")
        for error in field_errors:
            print(error)
        return 0

    ok = True
    for error in field_errors:
        ok = False
        print(f"error: {error}", file=sys.stderr)
    if gaps:
        ok = False
        print(
            f"error: {len(gaps)} marmot-uniffi command(s) have no marmot-c wrapper.\n"
            "Export them, or add an entry to DELIBERATELY_UNEXPORTED explaining why not:",
            file=sys.stderr,
        )
        for name in gaps:
            print(f"    {name}  ({exports[name]})", file=sys.stderr)

    if stale:
        ok = False
        print(
            "\nerror: DELIBERATELY_UNEXPORTED names commands no longer missing from C:",
            file=sys.stderr,
        )
        for name in stale:
            print(f"    {name}", file=sys.stderr)

    if ok:
        print(f"c-binding parity: {len(exports)} exports, {len(records)} records, all mirrored or explained")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
