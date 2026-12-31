#!/usr/bin/env python3
"""Run local verification for crates a change touches and check every crate depending on them.

Team PRs compile nothing in CI, while bare-metal Canary continuously runs the
full workspace suite after merge. By default (fast mode) this script runs full
`nextest` on the directly changed crates (with Canary's test features, omitting
`cgka-engine/test-crash-hooks` only for fast `marmot-app`-only runs and matching
`just flake-stress marmot-app`, since `test_crash_hooks` is `pub(crate)` in
`cgka-engine` and unused by `marmot-app`) and
`cargo check --lib --bins --tests` with default features on shipped
reverse-dependent crates (skipping heavy offline `marmot-fuzz` and
`convergence-campaign-runner` harnesses unless directly touched or when no
direct crate is testable), so cross-crate API/signature breaks fail locally
without recompiling extra feature graphs or running 15 minutes of downstream
e2e suites on leaf changes. Changes to app configuration, deployment or
notification code also run the public configuration tests in the integration
package. Pass `--full` (or touch a shared build input) to
run full `nextest` with Canary's test features across the entire
reverse-dependency closure, including `wn-cli`'s subprocess-heavy `cli` binary
when `wn-cli` is in scope. It leaves out `cgka-conformance-simulator` (the
land-change smoke and `just simulator-smoke` cover it).

Usage: python3 scripts/dependents_nextest.py [base] [--base origin/master] [--features <pkg/feat,...>] [--full] [--print]
       python3 scripts/dependents_nextest.py --features <pkg/feat,...> --print-features <crate>
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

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
# Features omitted only for fast `marmot-app`-only runs (and matching `just flake-stress marmot-app`):
# `cgka-engine::test_crash_hooks` is `pub(crate)` and exercised only by `cgka-engine`'s own crash-recovery
# suite, so omitting it lets the CLI smoke reuse `cgka-engine` and `marmot-session`. Preserved for
# `cgka-engine`, `marmot-session`, mixed-package runs, shared build inputs, `--full`, and Canary.
FAST_APP_OMITTED_FEATURES = frozenset({"cgka-engine/test-crash-hooks"})
TEST_FILTER = "not (package(wn-cli) & binary(cli))"
# Slow `marmot-app` tests (>= 20s real-time retry timers, serialized `max-threads = 1`
# groups, or `threads-required = "num-cpus"` tests) skipped in fast mode unless the
# diff touches one of their owning source/test paths (or passes `--full` / shared
# build inputs). Post-merge bare-metal Canary always runs the entire suite.
FAST_MODE_SLOW_APP_TESTS: tuple[tuple[str, tuple[str, ...]], ...] = (
    (
        "test(runtime::account_worker::tests::selective_history_tests::late_commit)",
        (
            "crates/marmot-app/src/runtime/account_worker.rs",
            "crates/marmot-app/src/runtime/account_worker/",
            "crates/marmot-app/src/client/history_recovery.rs",
            "crates/marmot-app/src/client/history_recovery/",
            "crates/marmot-app/src/client/recovery.rs",
        ),
    ),
    (
        "test(=tests::device_pairing::three_device_journeys::three_linked_devices_converge_after_competing_edits_and_a_durable_reopen)",
        (
            "crates/marmot-app/src/tests/device_pairing/",
            "crates/marmot-app/src/runtime/onboarding.rs",
            "crates/marmot-app/src/runtime/onboarding/",
            "crates/marmot-app/src/client/linked_device_chats.rs",
            "crates/marmot-app/src/client/link_chat_progress.rs",
            "crates/marmot-app/src/client/sign_ins.rs",
        ),
    ),
    (
        "test(runtime::account_worker::tests::secondary_retry_scheduler_tests::overdue_secondary_groups_)",
        (
            "crates/marmot-app/src/runtime/account_worker.rs",
            "crates/marmot-app/src/runtime/account_worker/",
        ),
    ),
    (
        "test(=runtime::account_worker::tests::automatic_group_recovery_tests::auto_rejoin_keeps_history) | "
        "test(=runtime::account_worker::tests::recovery_runner_host_tests::a_burst_of_quiet_joins_costs_recovery_linear_in_the_joins) | "
        "test(=client::history_recovery::recovery_runner::host::tests::admission_learns_an_event_was_refused_for_its_groups_resources)",
        (
            "crates/marmot-app/src/runtime/account_worker.rs",
            "crates/marmot-app/src/runtime/account_worker/",
            "crates/marmot-app/src/client/history_recovery.rs",
            "crates/marmot-app/src/client/history_recovery/",
            "crates/marmot-app/src/client/recovery.rs",
        ),
    ),
    (
        "test(=runtime::account_worker::attachments::tests::resume::attachment_body_idle_deadline_releases_global_capacity_and_retries) | "
        "test(=media::tests::blossom_upload_allows_continuous_slow_body_ingest)",
        (
            "crates/marmot-app/src/runtime/account_worker/attachments.rs",
            "crates/marmot-app/src/runtime/account_worker/attachments/",
            "crates/marmot-app/src/media/",
        ),
    ),
    (
        "test(=tests::a_refused_delivery_stays_fetchable_through_the_catch_up_drain) | "
        "test(=tests::an_unknown_route_delivery_is_not_marked_seen_but_still_advances_the_cursor) | "
        "test(=tests::a_refused_delivery_is_neither_marked_seen_nor_allowed_to_advance_the_cursor) | "
        "test(=tests::an_unknown_route_event_is_never_routed_to_a_delivery)",
        (
            "crates/marmot-app/src/tests.rs",
            "crates/marmot-app/src/runtime/account_worker.rs",
            "crates/marmot-app/src/runtime/account_worker/",
            "crates/marmot-app/src/runtime/event_routing.rs",
            "crates/marmot-app/src/client/sync.rs",
            "crates/marmot-app/src/client/sync/",
        ),
    ),
)


def _is_shared_input(file: str) -> bool:
    return file in SHARED_INPUTS or any(file.startswith(p) for p in SHARED_INPUTS if p.endswith("/"))


def _matches_prefix(file: str, prefix: str) -> bool:
    return file.startswith(prefix) if prefix.endswith("/") else file == prefix


def test_filter(files: list[str], selected: list[str], *, full: bool = False) -> str:
    """Return the nextest `-E` filter expression for `selected`."""
    if full or "marmot-app" not in selected or any(_is_shared_input(f) for f in files):
        return TEST_FILTER
    excluded = [
        predicate
        for predicate, prefixes in FAST_MODE_SLOW_APP_TESTS
        if not any(_matches_prefix(f, prefix) for f in files for prefix in prefixes)
    ]
    if not excluded:
        return TEST_FILTER
    return f"{TEST_FILTER} & not (package(marmot-app) & ({' | '.join(excluded)}))"


def workspace_graph(metadata: dict) -> tuple[dict[str, Path], dict[str, set[str]]]:
    """Return each workspace package's directory and its workspace dependencies (all dependency kinds)."""
    root, packages = Path(metadata["workspace_root"]), metadata["packages"]
    dirs = {pkg["name"]: Path(pkg["manifest_path"]).parent.relative_to(root) for pkg in packages}
    deps = {pkg["name"]: {dep["name"] for dep in pkg["dependencies"]} & dirs.keys() for pkg in packages}
    return dirs, deps


def changed_packages(files: list[str], dirs: dict[str, Path]) -> set[str]:
    """Map changed paths to the workspace packages that own them; a shared build input selects all."""
    changed: set[str] = set()
    for file in files:
        if _is_shared_input(file):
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


def _kept_features(
    packages: list[str],
    deps: dict[str, set[str]],
    features: list[str],
    *,
    full: bool = False,
) -> list[str]:
    # Cargo accepts `pkg/feature` only for a selected package or a direct dependency of one.
    # For fast `marmot-app`-only selection (and matching `flake-stress marmot-app`), drop
    # `FAST_APP_OMITTED_FEATURES` while preserving all other requested features and modes.
    in_scope = set(packages).union(*(deps[name] for name in packages))
    drop_fast_app_only = (not full) and packages == ["marmot-app"]
    return [
        f
        for f in features
        if f.split("/", 1)[0] in in_scope
        and not (drop_fast_app_only and f in FAST_APP_OMITTED_FEATURES)
    ]


def stress_features(crate: str, metadata: dict, features: list[str]) -> list[str]:
    """The features `crate` is tested with when it is the only one changed, so that `just flake-stress` shares the build."""
    _dirs, deps = workspace_graph(metadata)
    # `just simulator-smoke` builds the simulator, with default features. Cargo itself rejects an unknown crate.
    if crate in EXCLUDED_PACKAGES or crate not in deps:
        return []
    return _kept_features([crate], deps, features, full=False)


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
    files: list[str],
    metadata: dict,
    features: list[str],
    *,
    full: bool = False,
) -> list[list[str]]:
    """Return the nextest commands for a change, empty when it touches no testable crate."""
    direct, dependents_only, deps = _selected_packages(files, metadata)
    selected = sorted((set(direct) | set(dependents_only)) if full else set(direct))
    if not selected:
        return []

    def run(packages: list[str], wanted: list[str] = features) -> list[str]:
        kept = _kept_features(packages, deps, wanted, full=full)
        command = ["cargo", "nextest", "run", "--locked", "--profile", "ci", "--no-fail-fast"]
        for name in packages:
            command += ["-p", name]
        return command + (["--features", ",".join(kept)] if kept else [])

    commands = [run(selected) + ["-E", test_filter(files, selected, full=full)]]
    # These public configuration tests used to run in marmot-app's unit suite.
    # In fast mode the integration package would otherwise only be typechecked.
    # A direct test edit or a full run already includes the whole package.
    configuration_sources = {
        "crates/marmot-app/src/config.rs",
        "crates/marmot-app/src/deployment.rs",
        "crates/marmot-app/src/notifications.rs",  # validates the preset's push server keys
    }
    if configuration_sources.intersection(files) and "marmot-app-tests" not in selected:
        commands.append(run(["marmot-app-tests"]) + ["--test", "app", "-E", "test(/^configuration::/)"])
    if "wn-cli" in selected:
        commands.append(run(["wn-cli"]) + ["--test", "cli"])
    return commands


def _command_has_package(command: list[str], package: str) -> bool:
    for i, arg in enumerate(command[:-1]):
        if arg == "-p" and command[i + 1] == package:
            return True
    return False


def _needs_c_host_tools(checks: list[list[str]], commands: list[list[str]]) -> bool:
    """True when any check or nextest command builds `marmot-c`."""
    return any(_command_has_package(command, "marmot-c") for command in (*checks, *commands))


def _prepare_c_host_tools_command(output_path: Path) -> list[str]:
    return [
        "nice",
        "-n",
        "10",
        sys.executable,
        "scripts/check_c_binding_parity.py",
        "--prepare-generated",
        str(output_path),
    ]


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
    parser.add_argument(
        "--print-features",
        metavar="CRATE",
        help="Only print which of --features CRATE is tested with when nothing else changed (for `just flake-stress`)",
    )
    args = parser.parse_args(argv)
    if args.positional_base and args.base:
        parser.error("specify base either positionally or with --base, not both")
    base = args.base or args.positional_base or "origin/master"

    # `--no-deps` lists only the workspace and never touches Cargo.lock, which is stale while a manifest is being edited.
    metadata = json.loads(
        subprocess.run(
            ["cargo", "metadata", "--format-version", "1", "--no-deps"],
            cwd=ROOT,
            check=True,
            stdout=subprocess.PIPE,
            text=True,
        ).stdout
    )
    features = [f for f in args.features.split(",") if f]
    if args.print_features is not None:
        print(",".join(stress_features(args.print_features, metadata, features)))
        return 0
    files = git_changed_files(base)
    checks = check_commands(files, metadata, features, full=args.full)
    commands = nextest_commands(files, metadata, features, full=args.full)
    if not commands and not checks:
        print(f"dependents-nextest: no testable crate changed since {base}")
        return 0
    needs_c_tools = _needs_c_host_tools(checks, commands)
    if args.print:
        if needs_c_tools:
            print(
                "dependents-nextest: "
                + " ".join(_prepare_c_host_tools_command(Path("<generated-bindings.json>"))),
                flush=True,
            )
        for command in checks:
            print("dependents-nextest: " + " ".join(command), flush=True)
        for command in commands:
            print("dependents-nextest: " + " ".join(command), flush=True)
        return 0
    # Lazy import keeps isolated check_pr_trailers tests independent of with_verify_lock.py.
    from with_verify_lock import acquire_verify_lock, run_command, test_tmpdir

    # Typecheck reverse dependents (fast mode) and compile every test binary before
    # taking a verify slot so holding a slot never idles the machine on compilation.
    failed = False
    prebuilt_env: dict[str, str] = {}
    clear_prebuilt_env = False
    prebuilt_keys = ("MARMOT_C_PREBUILT_GENERATED_DIR",)
    fallback_exit_code = 3
    if needs_c_tools:
        with tempfile.TemporaryDirectory(prefix="mdk-c-host-tools-") as tmpdir:
            tools_file = Path(tmpdir) / "generated-bindings.json"
            prep_cmd = _prepare_c_host_tools_command(tools_file)
            print("dependents-nextest: " + " ".join(prep_cmd), flush=True)
            rc, cancelled = run_command(prep_cmd, cwd=ROOT)
            if cancelled is not None:
                return rc
            if rc == fallback_exit_code:
                # Cargo succeeded, but the host cdylib/metadata probe was
                # unusable (e.g. `+crt-static` or stripped symbols). Clear any
                # stale caller env var so `marmot-c/build.rs` falls back cleanly
                # to isolated `marmot-c-host`.
                clear_prebuilt_env = True
                print(
                    "dependents-nextest: warning: main-target C host artifacts were unusable; "
                    "falling back to marmot-c's isolated marmot-c-host build",
                    flush=True,
                )
            elif rc != 0:
                # Cargo compilation or generator error: fail immediately instead
                # of letting `marmot-c/build.rs` rebuild ~500 crates in
                # `marmot-c-host` only to hit the same compile error.
                return rc
            else:
                prebuilt_env = json.loads(tools_file.read_text(encoding="utf-8"))

    def child_env(base: dict[str, str] | None = None) -> dict[str, str] | None:
        if not prebuilt_env and not clear_prebuilt_env:
            return base
        merged = dict(os.environ if base is None else base)
        if clear_prebuilt_env:
            for key in prebuilt_keys:
                merged.pop(key, None)
        merged.update(prebuilt_env)
        return merged

    cmd_env = child_env()
    if checks:
        print(
            "dependents-nextest: fast mode checks reverse dependents without running their suites "
            "(pass --full for cross-crate pub or core invariant changes)",
            flush=True,
        )
    for check in checks:
        print("dependents-nextest: " + " ".join(check), flush=True)
        rc, cancelled = run_command(check, cwd=ROOT, env=cmd_env)
        if cancelled is not None:
            return rc
        failed |= rc != 0
    runnable = []
    for command in commands:
        build = build_command(command)
        print("dependents-nextest: " + " ".join(build), flush=True)
        rc, cancelled = run_command(build, cwd=ROOT, env=cmd_env)
        if cancelled is not None:
            return rc
        if rc == 0:
            runnable.append(command)
    failed |= len(runnable) != len(commands)
    if commands and not runnable:
        return 1
    if runnable:
        with acquire_verify_lock("dependents-nextest"), test_tmpdir("dependents-nextest") as options:
            run_options = dict(options)
            updated_env = child_env(run_options.get("env"))
            if updated_env is not None:
                run_options["env"] = updated_env
            for command in runnable:
                print("dependents-nextest: " + " ".join(command), flush=True)
                rc, cancelled = run_command(command, cwd=ROOT, **run_options)
                if cancelled is not None:
                    return rc
                failed |= rc != 0
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
