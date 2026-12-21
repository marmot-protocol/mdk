#!/usr/bin/env python3
"""Run local verification for crates a change touches and check every crate depending on them.

Team PRs compile nothing in CI, while bare-metal Canary continuously runs the
full workspace suite after merge. By default (fast mode) this script runs full
`nextest` on the directly changed crates (with Canary's test features) and
`cargo check --lib --bins --tests` with default features on shipped
reverse-dependent crates (skipping heavy offline `marmot-fuzz` and
`convergence-campaign-runner` harnesses unless directly touched or when no
direct crate is testable), so cross-crate API/signature breaks fail locally
without recompiling extra feature graphs or running 15 minutes of downstream
e2e suites on leaf changes. Pass `--full` (or touch a shared build input) to
run full `nextest` with Canary's test features across the entire
reverse-dependency closure, including `wn-cli`'s subprocess-heavy `cli` binary
when `wn-cli` is in scope. It leaves out `cgka-conformance-simulator` (the
land-change smoke and `just simulator-smoke` cover it).

Usage: python3 scripts/dependents_nextest.py [base] [--base origin/master] [--features <pkg/feat,...>] [--full] [--print]
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import subprocess
import sys

from classify_ci_changes import EXECUTABLE_MARKDOWN, EXECUTABLE_MARKDOWN_PREFIXES

ROOT = Path(__file__).resolve().parent.parent

# Inputs every crate builds from: a change here selects the whole workspace.
SHARED_INPUTS = ("Cargo.toml", "Cargo.lock", "rust-toolchain.toml", ".cargo/", "vendor/", ".config/nextest.toml")
EXCLUDED_PACKAGES = frozenset({"cgka-conformance-simulator"})
# Offline fuzzing and container-campaign harnesses: excluded from fast-mode
# reverse-dependent `cargo check` when at least one directly testable crate
# changed (editing them directly still tests them, simulator-only edits still
# check `convergence-campaign-runner`, and `--full` / Canary cover both).
FAST_CHECK_EXCLUDED_PACKAGES = frozenset({"marmot-fuzz", "convergence-campaign-runner"})
# Crates with no tests of their own: a direct change promotes their immediate
# reverse dependents into fast-mode nextest so `cargo nextest` runs real tests
# instead of exiting nonzero with "no tests to run".
TESTLESS_CRATES = frozenset({"marmot-ffi-runtime", "marmot-uniffi-macros", "workspace-hack"})
TEST_FILTER = "not (package(wn-cli) & binary(cli))"


def workspace_graph(metadata: dict) -> tuple[dict[str, Path], dict[str, set[str]]]:
    """Return each workspace package's directory and its workspace dependencies (all dependency kinds)."""
    members = set(metadata["workspace_members"])
    root = Path(metadata["workspace_root"])
    names = {pkg["id"]: pkg["name"] for pkg in metadata["packages"] if pkg["id"] in members}
    dirs = {
        pkg["name"]: Path(pkg["manifest_path"]).parent.relative_to(root)
        for pkg in metadata["packages"]
        if pkg["id"] in members
    }
    deps: dict[str, set[str]] = {name: set() for name in names.values()}
    for node in metadata["resolve"]["nodes"]:
        if node["id"] in names:
            deps[names[node["id"]]] = {names[d["pkg"]] for d in node["deps"] if d["pkg"] in names}
    return dirs, deps


def changed_packages(files: list[str], dirs: dict[str, Path]) -> set[str]:
    """Map changed paths to the workspace packages that own them; a shared build input selects all."""
    changed: set[str] = set()
    for file in files:
        if file in SHARED_INPUTS or any(file.startswith(p) for p in SHARED_INPUTS if p.endswith("/")):
            return set(dirs)
        if file.endswith(".md") and file not in EXECUTABLE_MARKDOWN and not file.startswith(EXECUTABLE_MARKDOWN_PREFIXES):
            continue
        # Cargo metadata cannot see the host tool invoked by marmot-c/build.rs.
        if file in ("scripts/check_c_binding_parity.py", "scripts/c_record_parity.py"):
            file = "crates/marmot-c"
        path = Path(file)
        owners = [name for name, d in dirs.items() if d != Path(".") and d in (path, *path.parents)]
        if owners:
            changed.add(max(owners, key=lambda name: len(dirs[name].parts)))
    return changed


def closure(start: set[str], edges: dict[str, set[str]]) -> set[str]:
    seen = set(start)
    stack = list(start)
    while stack:
        for nxt in edges.get(stack.pop(), ()):
            if nxt not in seen:
                seen.add(nxt)
                stack.append(nxt)
    return seen


def _selected_packages(files: list[str], metadata: dict) -> tuple[list[str], list[str], dict[str, set[str]]]:
    """Return (direct_packages, dependent_only_packages, deps_map) excluding simulator."""
    dirs, deps = workspace_graph(metadata)
    rdeps: dict[str, set[str]] = {name: set() for name in deps}
    for name, its_deps in deps.items():
        for dep in its_deps:
            rdeps[dep].add(name)
    if "marmot-c-bindgen" in rdeps and "marmot-c" in rdeps:
        rdeps["marmot-c-bindgen"].add("marmot-c")
    raw_changed = changed_packages(files, dirs)
    direct_set = set(raw_changed)
    for crate in raw_changed & TESTLESS_CRATES:
        direct_set |= rdeps.get(crate, set())
    direct = sorted(direct_set - EXCLUDED_PACKAGES)
    all_affected = sorted(closure(raw_changed, rdeps) - EXCLUDED_PACKAGES)
    direct_filtered = set(direct)
    dependents_only = [name for name in all_affected if name not in direct_filtered]
    return direct, dependents_only, deps


def _kept_features(packages: list[str], deps: dict[str, set[str]], features: list[str]) -> list[str]:
    # Cargo accepts `pkg/feature` only for a selected package or a direct dependency of one.
    in_scope = set(packages).union(*(deps[name] for name in packages))
    return [f for f in features if f.split("/", 1)[0] in in_scope]


def check_commands(
    files: list[str], metadata: dict, features: list[str], *, full: bool = False
) -> list[list[str]]:
    """Return `cargo check` commands for reverse-dependent crates in fast mode; empty in full mode."""
    del features  # Fast-mode rdep checks stay on default features to reuse clippy's warmed artifacts.
    if full:
        return []
    direct, dependents_only, _deps = _selected_packages(files, metadata)
    if direct:
        dependents_only = [name for name in dependents_only if name not in FAST_CHECK_EXCLUDED_PACKAGES]
    if not dependents_only:
        return []
    command = ["nice", "-n", "10", "cargo", "check", "--locked", "--lib", "--bins", "--tests"]
    for name in dependents_only:
        command += ["-p", name]
    return [command]


def nextest_commands(
    files: list[str], metadata: dict, features: list[str], *, full: bool = False
) -> list[list[str]]:
    """Return the nextest commands for a change, empty when it touches no testable crate."""
    direct, dependents_only, deps = _selected_packages(files, metadata)
    selected = sorted(set(direct) | set(dependents_only)) if full else direct
    if not selected:
        return []

    def run(packages: list[str], wanted: list[str] = features) -> list[str]:
        kept = _kept_features(packages, deps, wanted)
        command = ["cargo", "nextest", "run", "--locked", "--profile", "ci", "--no-fail-fast"]
        for name in packages:
            command += ["-p", name]
        return command + (["--features", ",".join(kept)] if kept else [])

    commands = [run(selected) + ["-E", TEST_FILTER]]
    if "wn-cli" in selected:
        commands.append(run(["wn-cli"]) + ["--test", "cli"])
    return commands


def build_command(command: list[str]) -> list[str]:
    """The `--no-run` build of a nextest run command at low CPU priority, so it can compile outside the verify lock."""
    build = ["nice", "-n", "10", *command[:3], "--no-run"]
    args = iter(command[3:])
    for arg in args:
        if arg == "-E":
            next(args, None)
        elif arg != "--no-fail-fast":
            build.append(arg)
    return build


def git_changed_files(base: str) -> list[str]:
    """Files changed since the merge-base with `base`, committed or not, plus untracked files."""

    def git(*args: str) -> str:
        return subprocess.run(["git", *args], cwd=ROOT, check=True, capture_output=True, text=True).stdout

    merge_base = git("merge-base", base, "HEAD").strip()
    # No rename detection: a moved file changes both its old crate and its new one.
    tracked = git("diff", "--no-renames", "--name-only", "-z", merge_base).split("\0")
    untracked = git("ls-files", "--others", "--exclude-standard", "-z").split("\0")
    return sorted((set(tracked) | set(untracked)) - {""})


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("positional_base", nargs="?", default=None, help="Base ref (alternative to --base)")
    parser.add_argument("--base", default=None, help="Base ref (default: origin/master)")
    parser.add_argument("--features", default="", help="Comma-separated `pkg/feature` list (the Canary's test features)")
    parser.add_argument(
        "--full",
        action="store_true",
        help="Run nextest across all reverse-dependent crates instead of cargo-checking dependents",
    )
    parser.add_argument("--print", action="store_true", help="Print the commands instead of running them")
    args = parser.parse_args(argv)
    if args.positional_base and args.base:
        parser.error("specify base either positionally or with --base, not both")
    base = args.base or args.positional_base or "origin/master"

    metadata = json.loads(
        subprocess.run(
            ["cargo", "metadata", "--format-version", "1", "--locked"],
            cwd=ROOT,
            check=True,
            capture_output=True,
            text=True,
        ).stdout
    )
    features = [f for f in args.features.split(",") if f]
    files = git_changed_files(base)
    checks = check_commands(files, metadata, features, full=args.full)
    commands = nextest_commands(files, metadata, features, full=args.full)
    if not commands and not checks:
        print(f"dependents-nextest: no testable crate changed since {base}")
        return 0
    if args.print:
        for command in checks:
            print("dependents-nextest: " + " ".join(command), flush=True)
        for command in commands:
            print("dependents-nextest: " + " ".join(command), flush=True)
        return 0
    # Lazy import keeps isolated check_pr_trailers tests independent of with_verify_lock.py.
    from with_verify_lock import acquire_verify_lock, run_command

    # Typecheck reverse dependents (fast mode) and compile every test binary before
    # taking a verify slot so holding a slot never idles the machine on compilation.
    failed = False
    if checks:
        print(
            "dependents-nextest: fast mode checks reverse dependents without running their suites "
            "(pass --full for cross-crate pub or core invariant changes)",
            flush=True,
        )
    for check in checks:
        print("dependents-nextest: " + " ".join(check), flush=True)
        rc, cancelled = run_command(check, cwd=ROOT)
        if cancelled is not None:
            return rc
        failed |= rc != 0
    runnable = []
    for command in commands:
        build = build_command(command)
        print("dependents-nextest: " + " ".join(build), flush=True)
        rc, cancelled = run_command(build, cwd=ROOT)
        if cancelled is not None:
            return rc
        if rc == 0:
            runnable.append(command)
    failed |= len(runnable) != len(commands)
    if commands and not runnable:
        return 1
    if runnable:
        with acquire_verify_lock("dependents-nextest"):
            for command in runnable:
                print("dependents-nextest: " + " ".join(command), flush=True)
                rc, cancelled = run_command(command, cwd=ROOT)
                if cancelled is not None:
                    return rc
                failed |= rc != 0
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
