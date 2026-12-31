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
    scripts/check_c_binding_parity.py --verify-surface-equivalence  # prove audited surface stub matches full host library byte-for-byte
    scripts/check_c_binding_parity.py --write-surface-audit  # verify equivalence against full host library and write surface-audit.json
    scripts/check_c_binding_parity.py --disable-surface-audit REASON  # mark surface-audit.json inactive when sources require full host build
    scripts/check_c_binding_parity.py --write-expanded FILE  # write expanded marmot-c source for cbindgen
"""

from __future__ import annotations

import argparse
import bisect
from concurrent.futures import ThreadPoolExecutor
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
DISABLE_SURFACE_STUB_ENV = "MARMOT_C_DISABLE_SURFACE_STUB"
SURFACE_AUDIT_REL = Path("crates/marmot-c/surface-audit.json")
_SURFACE_AUDIT_SCHEMA_VERSION = 1
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
FALLBACK_EXIT_CODE = 3
SURFACE_FALLBACK_EXIT_CODE = 4
_CRATES_IO_SOURCE = "registry+https://github.com/rust-lang/crates.io-index"
_UNIFFI_FAMILY_CRATES = frozenset({
    "uniffi",
    "uniffi_bindgen",
    "uniffi_build",
    "uniffi_checksum_derive",
    "uniffi_core",
    "uniffi_internal_macros",
    "uniffi_macros",
    "uniffi_meta",
    "uniffi_pipeline",
    "uniffi_udl",
})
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

    # A publisher can prune snapshots for other digests. Hold the same lock
    # while reusing, repairing, and pruning, and refresh the directory age
    # before releasing it. Cargo tracks individual module timestamps.
    with _host_cache_lock(snapshots_root / ".snapshot.lock"):
        if all((final_dir / name).is_file() for name in OUTPUTS):
            try:
                os.utime(final_dir, None)
            except OSError:
                pass
            return final_dir.resolve()

        _publish_generated_snapshot(modules, snapshots_root, final_dir)
        _prune_old_snapshots(snapshots_root, keep=digest, host_root=snapshots_root.parent)
        return final_dir.resolve()


def _publish_generated_snapshot(
    modules: Sequence[bytes], snapshots_root: Path, final_dir: Path
) -> None:
    # Stage the entire result under the cache lock before touching the destination.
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
            if err.errno not in (errno.EEXIST, errno.ENOTEMPTY, errno.EACCES) or not final_dir.is_dir():
                raise
            # A cache restore can leave only part of this snapshot. Install
            # missing modules atomically and retain existing file timestamps.
            for name in OUTPUTS:
                target = final_dir / name
                if not target.is_file():
                    target.parent.mkdir(parents=True, exist_ok=True)
                    os.replace(stage / name, target)
            if not all((final_dir / name).is_file() for name in OUTPUTS):
                raise
            os.utime(final_dir, None)
    finally:
        if stage is not None:
            shutil.rmtree(stage, ignore_errors=True)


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


def _format_one_module(source: str) -> bytes:
    return subprocess.check_output(
        ["rustfmt", "--edition", "2024", "--emit", "stdout"],
        cwd=REPO,
        input=source,
        encoding="utf-8",
    ).encode()


def _format_modules(modules: Sequence[str]) -> list[bytes]:
    if len(modules) <= 1:
        return [_format_one_module(source) for source in modules]
    workers = min(4, len(modules))
    with ThreadPoolExecutor(max_workers=workers) as executor:
        return list(executor.map(_format_one_module, modules))


def _write_if_changed(path: Path, data: bytes) -> bool:
    """Write `data` to `path` atomically only when its contents differ."""
    try:
        if path.is_file() and path.read_bytes() == data:
            return False
    except OSError:
        pass
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as tmp:
            tmp_path = Path(tmp.name)
            tmp.write(data)
        tmp_path.replace(path)
        tmp_path = None
    finally:
        if tmp_path is not None:
            try:
                tmp_path.unlink()
            except OSError:
                pass
    return True


def _dep_is_plain_default(spec: object) -> bool:
    """True when a Cargo dependency spec adds no custom features, git, path, or default-features=false."""
    if isinstance(spec, str):
        return True
    if not isinstance(spec, dict):
        return False
    if spec.get("default-features") is False or spec.get("default_features") is False:
        return False
    if spec.get("features") or spec.get("git") or spec.get("path") or spec.get("package"):
        return False
    return True


def _lock_dep_name_version(entry: str) -> tuple[str, str | None]:
    parts = entry.split()
    if len(parts) >= 2:
        return parts[0], parts[1]
    return parts[0], None


def _surface_crate_spec(repo: Path) -> tuple[str, str, str] | None:
    """Verify Cargo manifests and Cargo.lock allow compiling the UniFFI surface stub.

    Returns `(pkg_version, edition, uniffi_version)` only when:
    - `MARMOT_C_DISABLE_SURFACE_STUB` is not enabled,
    - `crates/marmot-uniffi` has `[lib].name == "marmot_uniffi"`, empty default features,
      no `build.rs` or `.udl` files, plain `uniffi` and `marmot-uniffi-macros` dependencies,
    - `crates/marmot-uniffi-macros` has no `build.rs`,
    - in `Cargo.lock`, no transitive dependency of `marmot-uniffi` outside the `uniffi*`
      family itself depends on any `uniffi*` crate (proving no dependency crate emits
      `UNIFFI_META_*` symbols), and
    - `uniffi` and every transitive dependency of `uniffi` and `marmot-uniffi-macros`
      comes from crates.io (so `[patch.crates-io]` or git overrides never diverge).
    Returns `None` on any uncertainty so callers fall back to the full host build.
    """
    if os.environ.get(DISABLE_SURFACE_STUB_ENV, "").strip().lower() in ("1", "true", "yes"):
        return None
    try:
        import tomllib
    except ModuleNotFoundError:
        return None

    uniffi_dir = repo / "crates" / "marmot-uniffi"
    uniffi_toml = uniffi_dir / "Cargo.toml"
    ws_toml = repo / "Cargo.toml"
    ws_lock = repo / "Cargo.lock"
    macros_dir = repo / "crates" / "marmot-uniffi-macros"
    macros_toml = macros_dir / "Cargo.toml"
    if (
        (uniffi_dir / "build.rs").exists()
        or (macros_dir / "build.rs").exists()
        or not uniffi_toml.is_file()
        or not ws_toml.is_file()
        or not ws_lock.is_file()
        or not macros_toml.is_file()
    ):
        return None
    for root, dirs, filenames in os.walk(uniffi_dir):
        dirs[:] = [d for d in dirs if d != "target"]
        if any(name.endswith(".udl") for name in filenames):
            return None

    try:
        uniffi_manifest = tomllib.loads(uniffi_toml.read_text(encoding="utf-8"))
        macros_manifest = tomllib.loads(macros_toml.read_text(encoding="utf-8"))
        ws_manifest = tomllib.loads(ws_toml.read_text(encoding="utf-8"))
        lock_data = tomllib.loads(ws_lock.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError):
        return None

    pkg = uniffi_manifest.get("package", {})
    ws_pkg = ws_manifest.get("workspace", {}).get("package", {})
    if pkg.get("name") != "marmot-uniffi":
        return None
    lib = uniffi_manifest.get("lib", {})
    if lib.get("name", "marmot_uniffi") != "marmot_uniffi":
        return None

    features = uniffi_manifest.get("features", {})
    if isinstance(features, dict) and features.get("default"):
        return None

    deps = uniffi_manifest.get("dependencies", {})
    ws_deps = ws_manifest.get("workspace", {}).get("dependencies", {})
    if not isinstance(deps, dict):
        return None

    uniffi_dep = deps.get("uniffi")
    if not _dep_is_plain_default(uniffi_dep):
        return None
    if isinstance(uniffi_dep, dict) and uniffi_dep.get("workspace") is True:
        if not _dep_is_plain_default(ws_deps.get("uniffi")):
            return None

    macros_dep = deps.get("marmot-uniffi-macros")
    if not isinstance(macros_dep, dict) or macros_dep.get("workspace") is not True:
        return None
    if macros_dep.get("features") or macros_dep.get("default-features") is False:
        return None
    ws_macros_dep = ws_deps.get("marmot-uniffi-macros")
    if not isinstance(ws_macros_dep, dict) or ws_macros_dep.get("path") != "crates/marmot-uniffi-macros":
        return None

    version = pkg.get("version")
    if isinstance(version, dict) and version.get("workspace") is True:
        version = ws_pkg.get("version")
    edition = pkg.get("edition")
    if isinstance(edition, dict) and edition.get("workspace") is True:
        edition = ws_pkg.get("edition")
    if not isinstance(version, str) or not isinstance(edition, str):
        return None

    packages = lock_data.get("package")
    if not isinstance(packages, list):
        return None
    by_name: dict[str, list[dict]] = {}
    for entry in packages:
        name = entry.get("name")
        if isinstance(name, str):
            by_name.setdefault(name, []).append(entry)

    def resolve_pkg(name: str, ver: str | None) -> dict | None:
        cands = by_name.get(name, [])
        if ver is not None:
            for c in cands:
                if c.get("version") == ver:
                    return c
            return None
        if len(cands) == 1:
            return cands[0]
        return None

    root_pkgs = [p for p in by_name.get("marmot-uniffi", []) if "source" not in p]
    if len(root_pkgs) != 1:
        return None
    root_pkg = root_pkgs[0]

    def walk_deps(start: dict) -> list[dict] | None:
        visited: dict[tuple[str, str], dict] = {}
        stack = [start]
        while stack:
            cur = stack.pop()
            key = (cur["name"], cur.get("version", ""))
            if key in visited:
                continue
            visited[key] = cur
            for dep_str in cur.get("dependencies", []):
                dname, dver = _lock_dep_name_version(dep_str)
                dep_pkg = resolve_pkg(dname, dver)
                if dep_pkg is None:
                    return None
                stack.append(dep_pkg)
        return list(visited.values())

    all_uniffi_deps = walk_deps(root_pkg)
    if all_uniffi_deps is None:
        return None

    uniffi_pkg: dict | None = None
    macros_pkg: dict | None = None
    for p in all_uniffi_deps:
        pname = p["name"]
        if pname == "marmot-uniffi":
            continue
        if pname == "uniffi":
            if uniffi_pkg is not None:
                return None
            uniffi_pkg = p
            continue
        if pname == "marmot-uniffi-macros":
            macros_pkg = p
        if pname in _UNIFFI_FAMILY_CRATES:
            if p.get("source") != _CRATES_IO_SOURCE:
                return None
            continue
        # No non-uniffi dependency of marmot-uniffi may depend on any uniffi* crate.
        for dep_str in p.get("dependencies", []):
            dname, _ = _lock_dep_name_version(dep_str)
            if dname in _UNIFFI_FAMILY_CRATES:
                return None

    if uniffi_pkg is None or macros_pkg is None:
        return None
    if uniffi_pkg.get("source") != _CRATES_IO_SOURCE:
        return None
    uniffi_version = uniffi_pkg.get("version")
    if not isinstance(uniffi_version, str):
        return None

    # Every transitive normal/build dependency of `uniffi` and `marmot-uniffi-macros` must
    # come from crates.io (skipping `marmot-uniffi-macros` dev-dependencies such as
    # `workspace-hack`, which Cargo does not compile when building a path dependency),
    # so no workspace `[patch.crates-io]` or git override is silently bypassed.
    macros_direct_deps = set()
    for section in ("dependencies", "build-dependencies"):
        sec = macros_manifest.get(section)
        if isinstance(sec, dict):
            for dep_key, dep_spec in sec.items():
                pkg_name = dep_spec.get("package", dep_key) if isinstance(dep_spec, dict) else dep_key
                macros_direct_deps.add(pkg_name)

    seeds: list[dict] = [uniffi_pkg]
    for dep_str in macros_pkg.get("dependencies", []):
        dname, dver = _lock_dep_name_version(dep_str)
        if dname in macros_direct_deps:
            dep_pkg = resolve_pkg(dname, dver)
            if dep_pkg is None:
                return None
            seeds.append(dep_pkg)

    for seed in seeds:
        transitive = walk_deps(seed)
        if transitive is None:
            return None
        for p in transitive:
            if p.get("source") != _CRATES_IO_SOURCE:
                return None

    return version, edition, uniffi_version


def _collect_surface_audit_files(repo: Path) -> dict[str, str] | None:
    """Hash every file in the audited UniFFI surface input set, or return None on uncertainty.

    Covers:
    - `crates/marmot-uniffi/Cargo.toml` and every file under `crates/marmot-uniffi/src/`
    - `crates/marmot-uniffi-macros/Cargo.toml` and every file under `crates/marmot-uniffi-macros/src/`
    - `crates/marmot-c-bindgen/src/surface.rs`
    Rejects symlinks, missing inputs, `build.rs`, or `.udl` files.
    """
    if (
        (repo / "crates" / "marmot-uniffi" / "build.rs").exists()
        or (repo / "crates" / "marmot-uniffi-macros" / "build.rs").exists()
    ):
        return None
    single_files = (
        Path("crates/marmot-uniffi/Cargo.toml"),
        Path("crates/marmot-uniffi-macros/Cargo.toml"),
        Path("crates/marmot-c-bindgen/src/surface.rs"),
    )
    walk_dirs = (
        Path("crates/marmot-uniffi/src"),
        Path("crates/marmot-uniffi-macros/src"),
    )
    digests: dict[str, str] = {}
    for rel in single_files:
        full = repo / rel
        if full.is_symlink() or not full.is_file():
            return None
        try:
            digests[rel.as_posix()] = hashlib.sha256(full.read_bytes()).hexdigest()
        except OSError:
            return None
    for rel_dir in walk_dirs:
        base = repo / rel_dir
        if base.is_symlink() or not base.is_dir():
            return None
        for root, dirs, filenames in os.walk(base, followlinks=False):
            root_path = Path(root)
            for dname in dirs:
                if (root_path / dname).is_symlink():
                    return None
            dirs.sort()
            for fname in sorted(filenames):
                fpath = root_path / fname
                if fpath.is_symlink() or not fpath.is_file():
                    return None
                rel = fpath.relative_to(repo).as_posix()
                try:
                    digests[rel] = hashlib.sha256(fpath.read_bytes()).hexdigest()
                except OSError:
                    return None
    return dict(sorted(digests.items()))


def _validate_surface_audit_data(data: object) -> tuple[bool, str, dict[str, str]]:
    """Validate parsed `crates/marmot-c/surface-audit.json` schema.

    Returns `(active, detail, files)`:
    - When `active` is True: `detail` is `uniffi_version` and `files` is the
      verified `{posix_rel_path: sha256}` map.
    - When `active` is False: `detail` is the human-readable `reason` why the
      surface stub is intentionally disabled, and `files` is empty.
    """
    if not isinstance(data, dict):
        raise ValueError("surface-audit.json must be a JSON object")
    schema = data.get("schema_version")
    if isinstance(schema, bool) or schema != _SURFACE_AUDIT_SCHEMA_VERSION:
        raise ValueError(
            f"unsupported surface-audit.json schema_version {schema!r} "
            f"(expected {_SURFACE_AUDIT_SCHEMA_VERSION})"
        )
    active = data.get("active")
    if not isinstance(active, bool):
        raise ValueError("surface-audit.json active must be a boolean")
    if not active:
        expected_keys = {"schema_version", "active", "reason"}
        if set(data.keys()) != expected_keys:
            raise ValueError(
                f"inactive surface-audit.json keys must be {sorted(expected_keys)}, got {sorted(data.keys())}"
            )
        reason = data["reason"]
        if not isinstance(reason, str) or not reason.strip():
            raise ValueError("inactive surface-audit.json reason must be a non-empty string")
        return False, reason.strip(), {}

    expected_keys = {"schema_version", "active", "uniffi_version", "files"}
    if set(data.keys()) != expected_keys:
        raise ValueError(
            f"active surface-audit.json keys must be {sorted(expected_keys)}, got {sorted(data.keys())}"
        )
    uniffi_version = data["uniffi_version"]
    if not isinstance(uniffi_version, str) or not uniffi_version.strip():
        raise ValueError("surface-audit.json uniffi_version must be a non-empty string")
    files = data["files"]
    if not isinstance(files, dict) or not files:
        raise ValueError("surface-audit.json files must be a non-empty object")
    validated: dict[str, str] = {}
    for rel, digest in files.items():
        if (
            not isinstance(rel, str)
            or not rel
            or rel.startswith("/")
            or ".." in Path(rel).parts
        ):
            raise ValueError(f"invalid relative path in surface-audit.json: {rel!r}")
        if not isinstance(digest, str) or not _HEX64_RE.fullmatch(digest):
            raise ValueError(f"invalid sha256 digest for {rel} in surface-audit.json")
        validated[rel] = digest
    return True, uniffi_version, validated


def _check_surface_audit(repo: Path, uniffi_version: str | None) -> str | None:
    """Return None when every audited surface input matches `surface-audit.json` byte-for-byte.

    Returns a short diagnostic string describing the first mismatch (or disabled
    reason) otherwise. When `uniffi_version` is None (for example, static checks
    on Python 3.10 without `tomllib`), file hashes are still verified.
    """
    audit_path = repo / SURFACE_AUDIT_REL
    if not audit_path.is_file():
        return f"{SURFACE_AUDIT_REL.as_posix()} is missing"
    try:
        raw = json.loads(audit_path.read_text(encoding="utf-8"))
        active, detail, audited_files = _validate_surface_audit_data(raw)
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        return f"{SURFACE_AUDIT_REL.as_posix()} is unreadable or invalid ({exc})"
    if not active:
        return f"{SURFACE_AUDIT_REL.as_posix()} is disabled ({detail})"
    if uniffi_version is not None and detail != uniffi_version:
        return f"uniffi version {uniffi_version} differs from audited {detail}"
    actual_files = _collect_surface_audit_files(repo)
    if actual_files is None:
        return "surface input tree could not be content-verified"
    extra = sorted(actual_files.keys() - audited_files.keys())
    if extra:
        return f"{extra[0]} is not in {SURFACE_AUDIT_REL.as_posix()}"
    missing = sorted(audited_files.keys() - actual_files.keys())
    if missing:
        return f"{missing[0]} is missing from workspace compared to {SURFACE_AUDIT_REL.as_posix()}"
    for rel, actual_sha in actual_files.items():
        if audited_files[rel] != actual_sha:
            return f"{rel} differs from {SURFACE_AUDIT_REL.as_posix()}"
    return None


def _rustflags_contain_cfg(flags: object) -> bool:
    if isinstance(flags, str):
        tokens = flags.split()
    elif isinstance(flags, list) and all(isinstance(item, str) for item in flags):
        tokens = flags
    else:
        return False
    return any(tok == "--cfg" or tok.startswith("--cfg=") for tok in tokens)


def _host_rustflags_have_cfg(cwd: Path, env: dict[str, str], host: str) -> bool:
    """True when host or conditional target rustflags or Cargo config rustflags pass `--cfg`."""
    host_key = f"CARGO_TARGET_{host.upper().replace('-', '_')}_RUSTFLAGS"
    if _rustflags_contain_cfg(env.get(host_key, "")):
        return True
    configs = _cargo_config_dicts(cwd, env)
    if configs is None:
        return True
    for cfg in configs:
        build = cfg.get("build")
        if isinstance(build, dict) and _rustflags_contain_cfg(build.get("rustflags")):
            return True
        targets = cfg.get("target")
        if isinstance(targets, dict):
            for spec, tbl in targets.items():
                if not isinstance(tbl, dict):
                    continue
                if (spec == host or spec.startswith("cfg(")) and _rustflags_contain_cfg(
                    tbl.get("rustflags")
                ):
                    return True
    return False


def _build_bindgen_tool(
    *,
    cargo: str = "cargo",
    isolated_cache: Path | None = None,
    host: str | None = None,
    private_target_dir: Path | None = None,
    shared_build_dir: Path | None = None,
) -> str:
    """Build only the host `marmot-c-bindgen` executable.

    Intentionally omits `-p workspace-hack` (unlike `build_host_tools`):
    `workspace-hack` pulls `openmls`, `nostr`, `tokio`, and other runtime crates
    into the build (~85 extra CPU-s cold), whereas `marmot-c-bindgen` alone is
    ~15 small crates. The fallback path (`build_host_tools`) still includes
    `workspace-hack` because it already builds `marmot-uniffi`'s full graph.
    """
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
        cmd.extend(["--target", host, "-p", "marmot-c-bindgen"])
    else:
        if _configured_build_target(REPO, env) is not None:
            cmd.extend(["--target", host])
        cmd.extend(["-p", "marmot-c-bindgen"])
    result = subprocess.run(
        cmd,
        cwd=REPO,
        check=True,
        stdout=subprocess.PIPE,
        encoding="utf-8",
        env=env,
        close_fds=False,
    )
    binary = None
    for line in result.stdout.splitlines():
        artifact = json.loads(line)
        if artifact.get("reason") != "compiler-artifact":
            continue
        if artifact["target"]["name"] == "marmot-c-bindgen":
            binary = artifact["executable"]
    if not binary:
        raise HostArtifactUnusableError(
            "Cargo succeeded but did not produce the host marmot-c-bindgen executable"
        )
    return binary


@contextmanager
def _host_cache_lock(lock_path: Path) -> Iterator[None]:
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    with lock_path.open("a+b") as lock_file:
        fd = lock_file.fileno()
        if fcntl is None:
            import msvcrt

            lock_file.seek(0)
            # Match flock's wait for ordinary contention. The CRT's blocking
            # mode gives up while another process may still be pruning.
            while True:
                try:
                    msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                    break
                except OSError as err:
                    if err.errno != errno.EACCES:
                        raise
                    time.sleep(0.1)
            try:
                yield
            finally:
                msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
        else:
            fcntl.flock(fd, fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(fd, fcntl.LOCK_UN)


def _build_and_generate_via_surface_stub(
    *,
    cargo: str,
    abi: str,
    target_dir: Path,
    build_dir: Path,
    isolated_cache: Path | None = None,
    host: str | None = None,
    require_audit: bool = True,
) -> list[bytes] | None:
    """Compile the audited UniFFI surface stub `.rlib` and generate C modules.

    Eligibility requires:
    - POSIX `fcntl` locking,
    - `_surface_crate_spec(REPO)` proving no `build.rs`/`.udl`, empty default
      features, crates.io-only `uniffi` & `marmot-uniffi-macros` dependency
      trees, and zero non-`uniffi*` transitive deps depending on `uniffi*`,
    - no host `--cfg` rustflags, and
    - when `require_audit` is True (all normal runs), an exact byte-for-byte
      content match against `crates/marmot-c/surface-audit.json` covering
      `crates/marmot-uniffi/{Cargo.toml,src/**}`,
      `crates/marmot-uniffi-macros/{Cargo.toml,src/**}`, and
      `crates/marmot-c-bindgen/src/surface.rs`.

    Returns formatted modules on success, or `None` on any mismatch or stub
    extraction/build/probe failure so callers fall back to the full host
    `marmot-uniffi` build. Ordinary generator errors (bindgen exit 1) and
    `marmot-c-bindgen` compile errors propagate immediately without fallback.
    """
    if fcntl is None:
        # Without cross-process `fcntl` locking (e.g. Windows), skip the shared
        # surface-crate directory and fall back to the full host build so
        # concurrent checkouts cannot race on `surface/crate/`.
        print(
            "note: surface stub skipped (fcntl file locking unavailable); falling back to full host build",
            file=sys.stderr,
        )
        return None
    spec = _surface_crate_spec(REPO)
    if spec is None:
        if os.environ.get(DISABLE_SURFACE_STUB_ENV, "").strip().lower() not in ("1", "true", "yes"):
            print(
                "note: surface stub skipped (workspace manifests or Cargo.lock did not satisfy self-containment checks); falling back to full host build",
                file=sys.stderr,
            )
        return None
    pkg_version, edition, uniffi_version = spec
    if host is None:
        host = _host_triple()
    if _host_rustflags_have_cfg(REPO, os.environ, host):
        print(
            "note: surface stub skipped (host rustflags pass --cfg or Cargo config could not be read); falling back to full host build",
            file=sys.stderr,
        )
        return None
    if require_audit:
        mismatch = _check_surface_audit(REPO, uniffi_version)
        if mismatch is not None:
            print(
                f"note: surface stub skipped ({mismatch}; run `just c-surface-audit-write` after auditing); falling back to full host build",
                file=sys.stderr,
            )
            return None

    host_root = isolated_cache if isolated_cache is not None else (target_dir / "marmot-c-host")
    host_root.mkdir(parents=True, exist_ok=True)

    priv_ctx = (
        tempfile.TemporaryDirectory(prefix=".target-", dir=host_root)
        if isolated_cache is None
        else None
    )
    try:
        priv_target = Path(priv_ctx.name) if priv_ctx is not None else None
        try:
            binary = _build_bindgen_tool(
                cargo=cargo,
                isolated_cache=isolated_cache,
                host=host,
                private_target_dir=priv_target,
                shared_build_dir=None if isolated_cache is not None else build_dir,
            )
        except HostArtifactUnusableError as exc:
            print(f"note: surface stub skipped ({exc}); falling back to full host build", file=sys.stderr)
            return None

        try:
            extract = subprocess.run(
                [binary, "--extract-surface", str(REPO / "crates" / "marmot-uniffi")],
                cwd=REPO,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
        except OSError as exc:
            print(
                f"note: surface stub extractor could not be executed ({exc}); falling back to full host build",
                file=sys.stderr,
            )
            return None
        if extract.returncode != 0:
            reason = extract.stderr.decode("utf-8", errors="replace").strip().splitlines()
            detail = reason[-1] if reason else f"exit {extract.returncode}"
            print(f"note: surface stub skipped ({detail}); falling back to full host build", file=sys.stderr)
            return None
        surface_rs = extract.stdout

        surface_root = host_root / "surface"
        crate_dir = surface_root / "crate"
        stub_target = surface_root / "target"
        macros_path = json.dumps(str((REPO / "crates" / "marmot-uniffi-macros").resolve()))
        manifest_text = (
            "[workspace]\n\n"
            "[package]\n"
            'name = "marmot-uniffi"\n'
            f"version = {json.dumps(pkg_version)}\n"
            f"edition = {json.dumps(edition)}\n\n"
            "[lib]\n"
            'name = "marmot_uniffi"\n'
            'crate-type = ["rlib"]\n\n'
            "[dependencies]\n"
            f"uniffi = {json.dumps('=' + uniffi_version)}\n"
            f"marmot-uniffi-macros = {{ path = {macros_path} }}\n\n"
            "[profile.dev]\n"
            "debug = 0\n"
            "incremental = false\n\n"
            '[profile.dev.package."*"]\n'
            "debug = 0\n"
            "opt-level = 1\n"
        ).encode("utf-8")

        with _host_cache_lock(surface_root / ".surface.lock"):
            _write_if_changed(crate_dir / "Cargo.toml", manifest_text)
            _write_if_changed(crate_dir / "src" / "lib.rs", surface_rs)

            ws_lock_bytes = (REPO / "Cargo.lock").read_bytes()
            ws_lock_sha = hashlib.sha256(ws_lock_bytes).hexdigest().encode("ascii")
            stamp_path = surface_root / "cargo.lock.sha256"
            lock_path = crate_dir / "Cargo.lock"
            # Invalidate any existing stamp before rewriting Cargo.lock so an
            # interrupted update from A -> B cannot leave B's lockfile beside
            # A's stamp when returning to A.
            stamp_matches = stamp_path.is_file() and stamp_path.read_bytes() == ws_lock_sha
            if not lock_path.is_file() or not stamp_matches:
                if stamp_path.exists():
                    stamp_path.unlink()
                _write_if_changed(lock_path, ws_lock_bytes)
                _write_if_changed(stamp_path, ws_lock_sha)

            stub_env = _clean_cargo_env(
                isolated_cache=stub_target,
                host=host,
            )
            stub_cmd = [
                cargo,
                "build",
                "--offline",
                "--manifest-path",
                str(crate_dir / "Cargo.toml"),
                "--message-format=json-render-diagnostics",
            ]
            if isolated_cache is not None or _configured_build_target(REPO, stub_env) is not None:
                stub_cmd.extend(["--target", host])

            stub_res = subprocess.run(
                stub_cmd,
                cwd=REPO,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                encoding="utf-8",
                env=stub_env,
                close_fds=False,
            )
            if stub_res.returncode != 0:
                stderr_tail = [
                    line for line in stub_res.stderr.strip().splitlines() if line.strip()
                ][-5:]
                detail = "; ".join(stderr_tail) if stderr_tail else "no stderr"
                print(
                    f"note: surface stub build exited {stub_res.returncode} ({detail}); "
                    "falling back to full host build",
                    file=sys.stderr,
                )
                return None

            rlib = None
            for line in stub_res.stdout.splitlines():
                artifact = json.loads(line)
                if artifact.get("reason") != "compiler-artifact":
                    continue
                if artifact["target"]["name"] == "marmot_uniffi":
                    rlib = next((p for p in artifact["filenames"] if p.endswith(".rlib")), None)
            if not rlib:
                print(
                    "note: surface stub build produced no rlib; falling back to full host build",
                    file=sys.stderr,
                )
                return None

            try:
                raw_modules = _run_bindgen(rlib, binary, abi=abi)
            except subprocess.CalledProcessError as exc:
                if exc.returncode == FALLBACK_EXIT_CODE:
                    print(
                        f"note: surface stub UniFFI metadata probe failed ({exc}); falling back to full host build",
                        file=sys.stderr,
                    )
                    return None
                raise
            except OSError as exc:
                print(
                    f"note: surface stub bindgen could not be executed ({exc}); falling back to full host build",
                    file=sys.stderr,
                )
                return None
    finally:
        if priv_ctx is not None:
            priv_ctx.cleanup()

    return _format_modules(raw_modules)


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


def _build_and_generate_full_host_target(*, cargo: str = "cargo", abi: str, target_dir: Path, build_dir: Path) -> list[bytes]:
    """Build full host `marmot-uniffi` + `marmot-c-bindgen`, run bindgen, and format."""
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
    return _format_modules(raw_modules)


def _build_and_generate_main_target(*, cargo: str = "cargo") -> tuple[list[bytes], Path]:
    """Build host tools into a private target dir sharing the main build dir, run bindgen, and format.

    Prefers the verified UniFFI surface stub `.rlib` when eligible, falling back
    automatically to the full host `marmot-uniffi` library build on any
    uncertainty. Keeping `CARGO_TARGET_DIR` private to this invocation while
    pointing `CARGO_BUILD_BUILD_DIR` at Cargo's main build directory reuses
    warmed dependencies without letting a concurrent checkout overwrite the
    finished library or generator between Cargo releasing its lock and
    `marmot-c-bindgen` reading them.
    """
    abi = published_abi()
    target_dir, build_dir = _cargo_dirs(cargo)
    stub_modules = _build_and_generate_via_surface_stub(
        cargo=cargo,
        abi=abi,
        target_dir=target_dir,
        build_dir=build_dir,
        isolated_cache=None,
    )
    if stub_modules is not None:
        return stub_modules, target_dir
    return _build_and_generate_full_host_target(
        cargo=cargo, abi=abi, target_dir=target_dir, build_dir=build_dir
    ), target_dir


def verify_surface_equivalence(*, cargo: str = "cargo", require_active: bool = False) -> int:
    """Prove the audited surface stub matches the full host library byte-for-byte.

    When `crates/marmot-c/surface-audit.json` matches the workspace, builds both
    the surface stub and the full host `marmot-uniffi` library and fails if the
    stub falls back or diverges by a single byte. When the audit manifest is
    stale or inactive (for example, after an un-audited `marmot-uniffi` edit),
    verifies that the fast path declines and falls back cleanly unless
    `require_active=True` is set.
    """
    abi = published_abi()
    target_dir, build_dir = _cargo_dirs(cargo)
    spec = _surface_crate_spec(REPO)
    audit_mismatch = (
        "workspace manifests or Cargo.lock did not satisfy self-containment checks"
        if spec is None
        else _check_surface_audit(REPO, spec[2])
    )
    if audit_mismatch is not None:
        stub_modules = _build_and_generate_via_surface_stub(
            cargo=cargo,
            abi=abi,
            target_dir=target_dir,
            build_dir=build_dir,
            isolated_cache=None,
            require_audit=True,
        )
        if stub_modules is not None:
            raise ValueError(
                f"surface stub unexpectedly activated despite audit mismatch ({audit_mismatch})"
            )
        if require_active:
            raise ValueError(
                f"audited surface manifest is inactive ({audit_mismatch}); run `just c-surface-audit-write`"
            )
        print(
            f"c-binding surface equivalence: audited surface manifest inactive ({audit_mismatch}); "
            "verified surface stub declined (full-host fallback selected)"
        )
        return 0
    # Build the full host library first so Cargo populates CARGO_HOME with every
    # locked crate before the `--offline` surface stub build runs on a fresh cache.
    full_modules = _build_and_generate_full_host_target(
        cargo=cargo, abi=abi, target_dir=target_dir, build_dir=build_dir
    )
    stub_modules = _build_and_generate_via_surface_stub(
        cargo=cargo,
        abi=abi,
        target_dir=target_dir,
        build_dir=build_dir,
        isolated_cache=None,
        require_audit=True,
    )
    if stub_modules is None:
        raise ValueError(
            "surface stub fell back despite matching surface-audit.json; cannot verify equivalence"
        )
    mismatches = [
        (name, len(stub_data), len(full_data))
        for name, stub_data, full_data in zip(OUTPUTS, stub_modules, full_modules, strict=True)
        if stub_data != full_data
    ]
    if mismatches:
        details = ", ".join(f"{name} (stub={s}B, full={f}B)" for name, s, f in mismatches)
        raise ValueError(f"surface stub output diverged from full host library: {details}")
    digest = _generated_modules_digest(stub_modules)
    print(f"c-binding surface equivalence: all {len(OUTPUTS)} modules byte-for-byte identical ({digest[:12]})")
    return 0


def write_surface_audit(*, cargo: str = "cargo") -> int:
    """Prove stub-vs-full equivalence on the current tree and write `surface-audit.json`."""
    spec = _surface_crate_spec(REPO)
    if spec is None:
        raise ValueError(
            "workspace manifests or Cargo.lock do not satisfy surface stub self-containment checks"
        )
    _, _, uniffi_version = spec
    files = _collect_surface_audit_files(REPO)
    if files is None:
        raise ValueError("could not hash surface input tree cleanly (missing files, symlinks, or build.rs)")
    abi = published_abi()
    target_dir, build_dir = _cargo_dirs(cargo)
    # Build the full host library first so Cargo populates CARGO_HOME with every
    # locked crate before the `--offline` surface stub build runs on a fresh cache.
    full_modules = _build_and_generate_full_host_target(
        cargo=cargo, abi=abi, target_dir=target_dir, build_dir=build_dir
    )
    stub_modules = _build_and_generate_via_surface_stub(
        cargo=cargo,
        abi=abi,
        target_dir=target_dir,
        build_dir=build_dir,
        isolated_cache=None,
        require_audit=False,
    )
    if stub_modules is None:
        raise ValueError(
            "surface stub fell back on the current marmot-uniffi sources; refusing to write surface-audit.json"
        )
    mismatches = [
        (name, len(stub_data), len(full_data))
        for name, stub_data, full_data in zip(OUTPUTS, stub_modules, full_modules, strict=True)
        if stub_data != full_data
    ]
    if mismatches:
        details = ", ".join(f"{name} (stub={s}B, full={f}B)" for name, s, f in mismatches)
        raise ValueError(
            f"surface stub output diverged from full host library ({details}); refusing to write surface-audit.json"
        )
    payload = {
        "schema_version": _SURFACE_AUDIT_SCHEMA_VERSION,
        "active": True,
        "uniffi_version": uniffi_version,
        "files": files,
    }
    _validate_surface_audit_data(payload)
    _atomic_write_text(REPO / SURFACE_AUDIT_REL, json.dumps(payload, indent=2, sort_keys=True) + "\n")
    digest = _generated_modules_digest(stub_modules)
    print(
        f"wrote {SURFACE_AUDIT_REL.as_posix()} ({len(files)} audited files, "
        f"uniffi {uniffi_version}, verified {len(OUTPUTS)} modules {digest[:12]})"
    )
    return 0


def disable_surface_audit(reason: str) -> int:
    """Explicitly mark `surface-audit.json` inactive when sources require the full host build."""
    cleaned = reason.strip()
    if not cleaned:
        raise ValueError("reason for disabling surface-audit.json must be non-empty")
    payload = {
        "schema_version": _SURFACE_AUDIT_SCHEMA_VERSION,
        "active": False,
        "reason": cleaned,
    }
    _validate_surface_audit_data(payload)
    _atomic_write_text(REPO / SURFACE_AUDIT_REL, json.dumps(payload, indent=2, sort_keys=True) + "\n")
    print(f"disabled {SURFACE_AUDIT_REL.as_posix()} ({cleaned})")
    return 0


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
        # Direct `cargo build -p marmot-c` without `MARMOT_C_PREBUILT_GENERATED_DIR`
        # stays authoritative and builds the full host `marmot-uniffi` library.
        abi = published_abi()
        cargo, host = os.environ["CARGO"], os.environ["HOST"]
        target_dir, _ = _cargo_dirs(cargo)
        cache = target_dir / "marmot-c-host"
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
    audit_path = REPO / SURFACE_AUDIT_REL
    if not audit_path.is_file():
        raise ValueError(
            f"missing {SURFACE_AUDIT_REL.as_posix()}; run `just c-surface-audit-write` "
            'or `just c-surface-audit-disable "<reason>"`'
        )
    try:
        raw = json.loads(audit_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"invalid {SURFACE_AUDIT_REL.as_posix()}: {exc}") from exc
    active, _, _ = _validate_surface_audit_data(raw)
    if not active:
        return
    try:
        import tomllib as _tomllib
    except ModuleNotFoundError:
        _tomllib = None
    spec = _surface_crate_spec(REPO)
    stub_disabled = os.environ.get(DISABLE_SURFACE_STUB_ENV, "").strip().lower() in (
        "1",
        "true",
        "yes",
    )
    if spec is None and _tomllib is not None and not stub_disabled:
        raise ValueError(
            f"{SURFACE_AUDIT_REL.as_posix()} is marked active, but workspace manifests or Cargo.lock "
            "do not satisfy surface stub self-containment checks. "
            'Run `just c-surface-audit-disable "<reason>"` if this change intentionally requires the full host build.'
        )
    uniffi_version = spec[2] if spec is not None else None
    mismatch = _check_surface_audit(REPO, uniffi_version)
    if mismatch is not None:
        raise ValueError(
            f"{SURFACE_AUDIT_REL.as_posix()} is out of date ({mismatch}). "
            "Run `just c-surface-audit-write` to verify equivalence and refresh it, "
            'or `just c-surface-audit-disable "<reason>"` if this change intentionally requires the full host build.'
        )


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
        "--verify-surface-equivalence",
        action="store_true",
        help="compare generated modules from the audited surface stub against the full host marmot-uniffi library",
    )
    mode.add_argument(
        "--write-surface-audit",
        action="store_true",
        help="prove stub-vs-full equivalence on the current tree and write crates/marmot-c/surface-audit.json",
    )
    mode.add_argument(
        "--disable-surface-audit",
        metavar="REASON",
        help="mark crates/marmot-c/surface-audit.json inactive when sources intentionally require the full host build",
    )
    mode.add_argument(
        "--write-expanded",
        metavar="RS_PATH",
        type=Path,
        help="generate bindings and write expanded marmot-c source for cbindgen",
    )
    mode.add_argument("--build", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument(
        "--require-active",
        action="store_true",
        help="with --verify-surface-equivalence, fail if surface-audit.json is inactive or stale",
    )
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
        if args.verify_surface_equivalence:
            return verify_surface_equivalence(require_active=args.require_active)
        if args.write_surface_audit:
            return write_surface_audit()
        if args.disable_surface_audit is not None:
            return disable_surface_audit(args.disable_surface_audit)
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
