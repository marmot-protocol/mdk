"""Rules for crates/marmot-app that used to live only in its AGENTS.md.

- marmot-app-tokio-test-flavor: async tests run on the two-worker multi-thread
  runtime production bindings use. A test on one thread (`flavor =
  "current_thread"`, a bare `#[tokio::test]`, a `multi_thread` flavor with no
  `worker_threads`, `Builder::new_current_thread()` or
  `run_composed_app_runtime_test_on_one_thread`) carries a `//` comment saying
  why. `start_paused = true` needs none: Tokio pauses only a current-thread clock.
- marmot-app-rust-min-stack: deep debug futures are boxed, never papered over
  by a larger `RUST_MIN_STACK`.
- marmot-app-test-features: `test-support` and `test-policy-overrides` never
  reach an app artifact: they are enabled only from dev-dependencies, a test
  harness crate, or a non-default feature.
- marmot-app-cursor-seal: the checkpointed transport cursor moves only through
  `AppClient::seal_transport_cursor` / `abandon_transport_cursor`.
- marmot-app-read-classes-doc: the "Host read classes" table in
  docs/marmot-architecture/runtime-latency-telemetry.md lists every
  `AccountManager` read in `runtime/commands.rs` under its `ReadClass`, and
  marks exactly the reads answered from the published read state "from A".
"""

from __future__ import annotations

import re
import tomllib
from pathlib import Path

from _common import numbered_lines, skip_attributes, tracked_files

CRATE = "crates/marmot-app"


def _rust_specs(*dirs: str) -> list[str]:
    # Git pathspecs let `*` cross directories; the filesystem fallback needs `**`.
    return [spec for d in dirs for spec in (f"{d}/*.rs", f"{d}/**/*.rs")]

# --- marmot-app-tokio-test-flavor -------------------------------------------

TOKIO_TEST = re.compile(r"^\s*#\[tokio::test(?:\((?P<args>.*)\))?\]")
ONE_THREAD_CALL = re.compile(r"\bnew_current_thread\(\)|\brun_composed_app_runtime_test_on_one_thread\(")
FN_NAME = re.compile(r"\bfn\s+([A-Za-z_][A-Za-z0-9_]*)")

# One-thread tests that predate the rule and carry no reason yet, keyed by
# (path, test fn). Shrink only: give a new test a `//` reason instead.
LEGACY_ONE_THREAD_BASELINE = {
    ("crates/marmot-app/src/client/history_recovery/recovery_runner/repair/tests.rs",
     "a_cancel_wins_over_a_covered_window_and_a_covered_window_over_the_deadline"),
    ("crates/marmot-app/src/media/blossom.rs", "vetted_media_resolver_sends_vetted_ip_through_socks5_proxy"),
    ("crates/marmot-app/src/relay_event_limits.rs", "a_configured_limit_matches_any_spelling_of_its_relay"),
    ("crates/marmot-app/src/runtime/account_worker.rs", "avatar_dispatch_skips_public_jobs_when_disabled"),
    ("crates/marmot-app/src/runtime/account_worker/tests/read_state_tests.rs",
     "park_observer"),
    ("crates/marmot-app/src/runtime/tests.rs", "account_startup_observation_tracks_active_and_cancelled_opens"),
    ("crates/marmot-app/src/tests.rs", "commit_respects_late_delete"),
    ("crates/marmot-app/src/tests/device_group/idle_maintenance.rs", "a_settled_linked_account_runs_no_idle_maintenance"),
    ("crates/marmot-app/src/tests/key_package_selection.rs", "availability_deleted_stays_not_found"),
    ("crates/marmot-app/src/tests/relay_plane_runtime.rs", "late_activation_liveness"),
    ("crates/marmot-app/src/runtime/onboarding/tests.rs", "*multi_thread_without_worker_threads"),
}


def _is_test_path(path: Path) -> bool:
    parts = path.parts
    return "tests" in parts or path.name == "tests.rs" or path.name.endswith("_tests.rs")


def _has_reason(lines: list[str], index: int) -> bool:
    """A `//` comment in the comment/attribute block right above `index`."""
    j = index - 1
    while j >= 0:
        stripped = lines[j].strip()
        if stripped.startswith("//"):
            return True
        if stripped.startswith("#[") or stripped.startswith("#!["):
            j -= 1
            continue
        return False
    return False


def _next_fn(lines: list[str], index: int) -> str:
    for line in lines[index : index + 12]:
        match = FN_NAME.search(line)
        if match:
            return match.group(1)
    return "?"


def _enclosing_fn(lines: list[str], index: int) -> str:
    for line in reversed(lines[: index + 1]):
        match = FN_NAME.search(line)
        if match:
            return match.group(1)
    return "?"


def check_tokio_test_flavor(root: Path) -> list[str]:
    violations = []
    for rel in tracked_files(root, *_rust_specs(f"{CRATE}/src", f"{CRATE}/tests")):
        path = root / rel
        lines = [line for _, line in numbered_lines(path)]
        for index, line in enumerate(lines):
            message = None
            match = TOKIO_TEST.match(line)
            if match:
                args = (match.group("args") or "").replace(" ", "")
                if "start_paused=true" in args or ("multi_thread" in args and "worker_threads" in args):
                    continue
                if _has_reason(lines, index):
                    continue
                name = _next_fn(lines, index)
                if "multi_thread" in args:
                    key = (rel.as_posix(), "*multi_thread_without_worker_threads")
                    message = "multi_thread test without worker_threads; use worker_threads = 2 or say why in a `//` comment"
                else:
                    key = (rel.as_posix(), name)
                    message = "one-thread tokio test without a `//` comment above saying why"
            elif ONE_THREAD_CALL.search(line) and _is_test_path(rel) and "fn " not in line:
                if _has_reason(lines, index):
                    continue
                key = (rel.as_posix(), _enclosing_fn(lines, index))
                message = "one-thread test runtime without a `//` comment on the line above saying why"
            if message is None or key in LEGACY_ONE_THREAD_BASELINE:
                continue
            violations.append(f"{rel.as_posix()}:{index + 1}: {message} [marmot-app-tokio-test-flavor]")
    return violations


# --- marmot-app-rust-min-stack ----------------------------------------------

MAX_RUST_MIN_STACK = 4 * 1024 * 1024
MIN_STACK = re.compile(r"""RUST_MIN_STACK\s*=\s*["']?(\d+)""")


def check_rust_min_stack(root: Path) -> list[str]:
    violations = []
    config = root / ".cargo/config.toml"
    if config.is_file():
        for number, line in numbered_lines(config):
            match = MIN_STACK.search(line)
            if match and int(match.group(1)) > MAX_RUST_MIN_STACK:
                violations.append(
                    f".cargo/config.toml:{number}: RUST_MIN_STACK above {MAX_RUST_MIN_STACK}; box deep futures "
                    "(crate::client::boxed) instead [marmot-app-rust-min-stack]"
                )
    for rel in tracked_files(root, f"{CRATE}/*.toml", *_rust_specs(CRATE), f"{CRATE}/**/*.toml"):
        for number, line in numbered_lines(root / rel):
            if "RUST_MIN_STACK" in line:
                violations.append(
                    f"{rel.as_posix()}:{number}: marmot-app sets RUST_MIN_STACK; box deep futures "
                    "(crate::client::boxed) instead [marmot-app-rust-min-stack]"
                )
    return violations


# --- marmot-app-test-features -----------------------------------------------

TEST_FEATURES = ("test-support", "test-policy-overrides")
# Crates that are test harnesses themselves, never shipped in an app.
TEST_HARNESS_CRATES = {"cgka-conformance-simulator", "marmot-fuzz"}


def _dependency_tables(manifest: dict):
    for name in ("dependencies", "build-dependencies"):
        yield name, manifest.get(name, {})
    for target, table in manifest.get("target", {}).items():
        for name in ("dependencies", "build-dependencies"):
            yield f"target.{target}.{name}", table.get(name, {})


def _line_of(path: Path, *prefixes: str) -> int:
    for number, line in numbered_lines(path):
        if line.startswith(prefixes):
            return number
    return 1


def check_test_features(root: Path) -> list[str]:
    violations = []
    for rel in tracked_files(root, "Cargo.toml", "**/Cargo.toml"):
        path = root / rel
        try:
            manifest = tomllib.loads(path.read_text(encoding="utf-8"))
        except (tomllib.TOMLDecodeError, OSError):
            continue
        package = manifest.get("package", {}).get("name")
        if package == "marmot-app" or package in TEST_HARNESS_CRATES:
            continue
        for table_name, table in _dependency_tables(manifest):
            spec = table.get("marmot-app")
            if not isinstance(spec, dict):
                continue
            for feature in TEST_FEATURES:
                if feature in spec.get("features", []):
                    violations.append(
                        f"{rel.as_posix()}:{_line_of(path, 'marmot-app =', 'marmot-app.')}: [{table_name}] enables marmot-app/{feature}; "
                        "enable it only from [dev-dependencies] [marmot-app-test-features]"
                    )
        features = manifest.get("features", {})
        forwarding = {
            name
            for name, members in features.items()
            if any(member in (f"marmot-app/{f}" for f in TEST_FEATURES) for member in members)
        }
        reachable, stack = set(), list(features.get("default", []))
        while stack:
            name = stack.pop()
            if name in reachable or name not in features:
                continue
            reachable.add(name)
            stack.extend(features[name])
        for name in sorted(forwarding & reachable):
            violations.append(
                f"{rel.as_posix()}:{_line_of(path, 'default')}: default features reach `{name}`, which enables a "
                "marmot-app test feature [marmot-app-test-features]"
            )
    return violations


# --- marmot-app-cursor-seal -------------------------------------------------

CURSOR_WRITE = re.compile(r"\bcheckpointed_transport_timestamp\s*=(?!=)")
INLINE_TEST_MOD = re.compile(r"^mod \w+ \{")
CURSOR_WRITERS = {"seal_transport_cursor", "abandon_transport_cursor"}


def check_cursor_seal(root: Path) -> list[str]:
    violations = []
    for rel in tracked_files(root, *_rust_specs(f"{CRATE}/src")):
        if _is_test_path(rel):
            continue
        lines = [line for _, line in numbered_lines(root / rel)]
        in_tests = False
        for index, line in enumerate(lines):
            if line.startswith("mod tests {") or (
                line.strip() == "#[cfg(test)]"
                and (ahead := skip_attributes(lines, index + 1)) < len(lines)
                and INLINE_TEST_MOD.match(lines[ahead])
            ):
                in_tests = True
            if in_tests or not CURSOR_WRITE.search(line) or line.lstrip().startswith(("let ", "//")):
                continue
            if rel.as_posix() == f"{CRATE}/src/client/sync.rs" and _enclosing_fn(lines, index) in CURSOR_WRITERS:
                continue
            violations.append(
                f"{rel.as_posix()}:{index + 1}: checkpointed_transport_timestamp moves only through "
                "seal_transport_cursor/abandon_transport_cursor [marmot-app-cursor-seal]"
            )
    return violations


# --- marmot-app-read-classes-doc --------------------------------------------

COMMANDS = f"{CRATE}/src/runtime/commands.rs"
READ_DOC = "docs/marmot-architecture/runtime-latency-telemetry.md"
ANY_FN = re.compile(r"^\s*(?P<pub>pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s+(?P<name>[a-z_0-9]+)")
READ_CALL = re.compile(r"\.(read_from_state_where_held|read_from_state|read_group_from_state|read_command)\b")
SELF_CALL = re.compile(r"\bself\.([a-z_0-9]+)\(")
READ_CLASS = re.compile(r"ReadClass::(R\d+)")
DOC_ROW = re.compile(r"^\| (R\d+)[^|]*\| (.*) \|$")


def _code_reads(lines: list[str]) -> dict[str, set[tuple[str, str]]]:
    own: dict[str, set[tuple[str, str]]] = {}
    calls: dict[str, set[str]] = {}
    public: set[str] = set()
    current = None
    for index, line in enumerate(lines):
        match = ANY_FN.match(line)
        if match:
            current = match.group("name")
            if match.group("pub"):
                public.add(current)
            continue
        if current is None:
            continue
        read = READ_CALL.search(line)
        if read:
            for follow in lines[index : index + 4]:
                cls = READ_CLASS.search(follow)
                if cls:
                    kind = "worker" if read.group(1) == "read_command" else "A"
                    own.setdefault(current, set()).add((cls.group(1), kind))
                    break
        for callee in SELF_CALL.findall(line):
            calls.setdefault(current, set()).add(callee)
    reads = {}
    for name in public:
        found = set(own.get(name, set()))
        for callee in calls.get(name, ()):
            if callee not in public:
                found |= own.get(callee, set())
        if found:
            reads[name] = found
    return reads


def _doc_reads(path: Path) -> tuple[dict[str, set[tuple[str, str]]], int]:
    reads: dict[str, set[tuple[str, str]]] = {}
    in_section, first_row = False, 0
    for number, line in numbered_lines(path):
        if line.startswith("### "):
            in_section = line.strip() == "### Host read classes"
            continue
        row = DOC_ROW.match(line) if in_section else None
        if not row:
            continue
        first_row = first_row or number
        cls, cell = row.groups()
        worker, _, from_a = cell.partition("from A:")
        for kind, text in (("worker", worker), ("A", from_a)):
            for name in re.findall(r"`([a-z_0-9]+)`", text):
                reads.setdefault(name, set()).add((cls, kind))
    return reads, first_row


def check_read_classes_doc(root: Path) -> list[str]:
    commands, doc = root / COMMANDS, root / READ_DOC
    if not commands.is_file() or not doc.is_file():
        return []
    code = _code_reads([line for _, line in numbered_lines(commands)])
    documented, row = _doc_reads(doc)
    if not row:
        return [f"{READ_DOC}:1: no `### Host read classes` table [marmot-app-read-classes-doc]"]
    violations = []
    for name in sorted(code):
        want = code[name]
        # The table names `diagnostic_<read>` as "<read> and its diagnostic form".
        have = documented.get(name, set()) | documented.get(name.removeprefix("diagnostic_"), set())
        if not want <= have:
            missing = ", ".join(
                f"{cls}{' from A' if kind == 'A' else ''}" for cls, kind in sorted(want - have)
            )
            violations.append(
                f"{READ_DOC}:{row}: `{name}` ({COMMANDS}) is not listed as {missing} [marmot-app-read-classes-doc]"
            )
    for name in sorted(documented):
        stale = {(cls, kind) for cls, kind in documented[name] if kind == "A"} - code.get(name, set())
        if name in code and stale:
            violations.append(
                f"{READ_DOC}:{row}: `{name}` is listed from A in "
                f"{', '.join(cls for cls, _ in sorted(stale))} but {COMMANDS} does not answer it there "
                "[marmot-app-read-classes-doc]"
            )
    return violations


def check(root: Path) -> list[str]:
    return (
        check_tokio_test_flavor(root)
        + check_rust_min_stack(root)
        + check_test_features(root)
        + check_cursor_seal(root)
        + check_read_classes_doc(root)
    )
