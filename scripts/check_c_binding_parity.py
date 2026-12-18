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
    scripts/check_c_binding_parity.py            # check the host metadata and C sources
    scripts/check_c_binding_parity.py --static   # source-only checks in CI's format job
    scripts/check_c_binding_parity.py --list     # print the current gap
    scripts/check_c_binding_parity.py --print-dir  # print the generated Rust directory
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
from collections.abc import Iterable
from pathlib import Path

from c_record_parity import _end, parity_errors, record_fields, sources

REPO = Path(__file__).resolve().parent.parent
UNIFFI_SRC = REPO / "crates" / "marmot-uniffi" / "src"
C_SRC = REPO / "crates" / "marmot-c" / "src"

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


def generated_src(*, build: bool = False) -> Path:
    """Generate for Cargo's OUT_DIR or for inspection without building marmot-c."""
    if build:
        cargo, host = os.environ["CARGO"], os.environ["HOST"]
    else:
        cargo = "cargo"
        host = subprocess.check_output(["rustc", "--print", "host-tuple"], cwd=REPO, encoding="utf-8").strip()
    metadata = subprocess.check_output(
        [cargo, "metadata", "--format-version=1", "--locked", "--no-deps"], cwd=REPO,
    )
    # Share the host tool cache across targets, features and profiles. Cargo may put
    # intermediates in a different directory from the final binaries.
    cache = Path(json.loads(metadata)["target_directory"]) / "marmot-c-host"
    out = (Path(os.environ["OUT_DIR"]) if build else cache) / "src"
    # Cargo sets build-script variables but does not unset unrelated ones from
    # its caller. Do not pass target features or linker settings to host probes.
    env = {key: value for key, value in os.environ.items()
           if not key.startswith(("CARGO_CFG_", "CARGO_FEATURE_", "CARGO_MANIFEST_", "CARGO_PKG_", "DEP_"))
           and not (key.startswith("CARGO_TARGET_") and key.endswith(("_RUSTFLAGS", "_LINKER")))}
    for key in ("RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "RUSTC_WORKSPACE_WRAPPER", "CLIPPY_ARGS",
                "CARGO_BUILD_TARGET", "CARGO_BUILD_RUSTFLAGS", "CARGO_BUILD_BUILD_DIR",
                "RUSTC_BOOTSTRAP", "RUSTC_LINKER", "OUT_DIR", "TARGET", "HOST",
                "OPT_LEVEL", "DEBUG", "PROFILE", "NUM_JOBS"):
        env.pop(key, None)
    env.update(CARGO_TARGET_DIR=str(cache), CARGO_BUILD_BUILD_DIR=str(cache), CARGO_PROFILE_DEV_STRIP="none")
    build = subprocess.run(
        [cargo, "build", "--locked", "--target", host, "--message-format=json-render-diagnostics",
         "-p", "marmot-uniffi", "-p", "marmot-c-bindgen"],
        cwd=REPO, check=True, stdout=subprocess.PIPE, encoding="utf-8", env=env, close_fds=False,
    )
    library = binary = None
    for line in build.stdout.splitlines():
        artifact = json.loads(line)
        if artifact["reason"] != "compiler-artifact":
            continue
        if artifact["target"]["name"] == "marmot_uniffi":
            library = next((p for p in artifact["filenames"] if p.endswith((".so", ".dll", ".dylib"))), None)
        elif artifact["target"]["name"] == "marmot-c-bindgen":
            binary = artifact["executable"]
    if not library or not binary:
        raise ValueError("Cargo did not produce the host marmot-uniffi library and marmot-c-bindgen")
    modules = subprocess.check_output(
        [binary, library, *DELIBERATELY_UNEXPORTED], cwd=REPO, encoding="utf-8", input=published_abi(),
    ).split("\0")

    def formatted(source: str) -> str:
        return subprocess.check_output(["rustfmt", "--edition", "2024", "--emit", "stdout"],
                                       cwd=REPO, input=source, encoding="utf-8")

    return _publish(out, (formatted(source).encode() for source in modules))


def _publish(out: Path, modules: Iterable[bytes]) -> Path:
    # Prepare the complete set before replacing any module. An unchanged file
    # keeps its timestamp even when Cargo reruns the build script.
    out.mkdir(parents=True, exist_ok=True)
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
    mode.add_argument("--build", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    try:
        if args.build:
            generated_src(build=True)
            return 0
        if args.static:
            inputs()
            return 0
        generated = generated_src()
        if args.print_dir:
            print(generated)
            return 0
        if not args.list:
            inputs()
            sys.path.insert(0, str(REPO / "scripts/agent_rules"))
            from g6_bindings_cli import check_c_exports
            problems = check_c_exports(REPO, generated)
            if problems:
                raise ValueError("\n".join(problems))
        return check(generated, args.list)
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
