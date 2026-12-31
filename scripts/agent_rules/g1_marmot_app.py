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
  harness crate, or a `test-*` feature that no `default` reaches.
- marmot-app-cursor-seal: the checkpointed transport cursor moves only through
  `AppClient::seal_transport_cursor` / `finish_transport_cursor`.
- marmot-app-read-classes-doc: the "Host read classes" table in
  docs/marmot-architecture/runtime-latency-telemetry.md lists every host read
  in the files of `runtime/` under its `ReadClass`, and marks exactly the reads
  answered from the published read state "from A".
- marmot-app-agents-routing: every nested `AGENTS.md` under `crates/marmot-app/`
  is linked from `crates/marmot-app/AGENTS.md` and links back to it so scoped
  instructions stay discoverable in both directions.
"""

from __future__ import annotations

import re
from pathlib import Path
from urllib.parse import unquote

from _common import TEST_HARNESS_DIRS, block_above, leaked_test_features, numbered_lines, production_lines, repo_files
from markdown_links import links as markdown_doc_links

CRATE = "crates/marmot-app"


def _rust_specs(*dirs: str) -> list[str]:
    # Git pathspecs let `*` cross directories; the filesystem fallback needs `**`.
    return [spec for d in dirs for spec in (f"{d}/*.rs", f"{d}/**/*.rs")]

# --- marmot-app-tokio-test-flavor -------------------------------------------

TOKIO_TEST = re.compile(r"^\s*#\[tokio::test(?:\((?P<args>.*)\))?\]")
ONE_THREAD_CALL = re.compile(r"\bnew_current_thread\(\)|\brun_composed_app_runtime_test_on_one_thread\(")
FN_NAME = re.compile(r"\bfn\s+([A-Za-z_][A-Za-z0-9_]*)")

LEGACY_UNBOUNDED_MULTI_THREAD_BASELINE = {
    (f"{CRATE}/src/runtime/onboarding/tests.rs", name)
    for name in (
        "late_publish_responses_do_not_resurrect_cancelled_repairs",
        "late_publish_does_not_overwrite_a_newer_attempt",
        "cancel_during_blocked_publish_releases_begin_without_aborting_caller",
        "cancel_during_blocked_signer_allows_fresh_external_begin",
        "cancel_between_liveness_and_activation_keeps_account_signed_out",
        "cancel_between_liveness_and_publish_admission_does_not_send",
        "dropped_reconcile_during_worker_reap_still_reaps",
        "cancel_during_ready_cleanup_hold_retains_setup",
        "pre_generation_checkpoints_resume_retry_and_cancel_without_replay",
        "dropped_cancel_after_reaper_finishes_still_cleans_up_and_restarts",
        "dropped_reconcile_reap_completes_with_zero_receivers_then_restarts",
        "timed_out_reap_waiter_retains_completion_through_shutdown",
        "shutdown_reaps_late_onboarding_worker_after_reconcile_is_dropped",
        "recovery_retires_blocked_external_signer_and_survives_dropped_caller",
    )
}


def _is_test_path(path: Path) -> bool:
    parts = path.parts
    return "tests" in parts or path.name == "tests.rs" or path.name.endswith("_tests.rs")


def _has_reason(lines: list[str], index: int) -> bool:
    """A `//` comment in the comment/attribute block right above `index`."""
    return any(line.startswith("//") for line in block_above(lines, index))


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
    for rel in repo_files(root, *_rust_specs(f"{CRATE}/src", f"{CRATE}/tests")):
        path = root / rel
        raw = path.read_text(encoding="utf-8", errors="replace")
        if (
            "tokio::test" not in raw
            and "new_current_thread" not in raw
            and "run_composed_app_runtime_test_on_one_thread" not in raw
        ):
            continue
        lines = [line for _, line in numbered_lines(path)]
        for index, line in enumerate(lines):
            message = None
            baseline = ()
            match = TOKIO_TEST.match(line)
            if match:
                args = (match.group("args") or "").replace(" ", "")
                if "start_paused=true" in args or ("multi_thread" in args and "worker_threads" in args):
                    continue
                if _has_reason(lines, index):
                    continue
                key = (rel.as_posix(), _next_fn(lines, index))
                if "multi_thread" in args:
                    baseline = LEGACY_UNBOUNDED_MULTI_THREAD_BASELINE
                    message = "multi_thread test without worker_threads; use worker_threads = 2 or say why in a `//` comment"
                else:
                    message = "one-thread tokio test without a `//` comment above saying why"
            elif ONE_THREAD_CALL.search(line) and _is_test_path(rel) and "fn " not in line:
                if _has_reason(lines, index):
                    continue
                key = (rel.as_posix(), _enclosing_fn(lines, index))
                message = "one-thread test runtime without a `//` comment on the line above saying why"
            if message is None or key in baseline:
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
    for rel in repo_files(root, f"{CRATE}/*.toml", *_rust_specs(CRATE), f"{CRATE}/**/*.toml"):
        path = root / rel
        if "RUST_MIN_STACK" not in path.read_text(encoding="utf-8", errors="replace"):
            continue
        for number, line in numbered_lines(path):
            if "RUST_MIN_STACK" in line:
                violations.append(
                    f"{rel.as_posix()}:{number}: marmot-app sets RUST_MIN_STACK; box deep futures "
                    "(crate::client::boxed) instead [marmot-app-rust-min-stack]"
                )
    return violations


# --- marmot-app-test-features -----------------------------------------------

TEST_FEATURES = ("test-support", "test-policy-overrides")


def check_test_features(root: Path) -> list[str]:
    return leaked_test_features(root, {"marmot-app": TEST_FEATURES.__contains__}, "marmot-app-test-features",
                                TEST_HARNESS_DIRS)


# --- marmot-app-cursor-seal -------------------------------------------------

CURSOR_WRITE = re.compile(r"\bcheckpointed_transport_timestamp\s*=(?!=)")
CURSOR_WRITERS = ("seal_transport_cursor", "finish_transport_cursor")


def check_cursor_seal(root: Path) -> list[str]:
    violations = []
    for rel in repo_files(root, *_rust_specs(f"{CRATE}/src")):
        if _is_test_path(rel):
            continue
        raw = (root / rel).read_text(encoding="utf-8", errors="replace")
        if "checkpointed_transport_timestamp" not in raw:
            continue
        lines = [line for _, line in numbered_lines(root / rel)]
        for number, line in production_lines(root / rel):
            index = number - 1
            if not CURSOR_WRITE.search(line) or line.lstrip().startswith(("let ", "//")):
                continue
            if rel.as_posix() == f"{CRATE}/src/client/sync.rs" and _enclosing_fn(lines, index) in CURSOR_WRITERS:
                continue
            violations.append(
                f"{rel.as_posix()}:{index + 1}: checkpointed_transport_timestamp moves only through "
                f"{'/'.join(CURSOR_WRITERS)} [marmot-app-cursor-seal]"
            )
    return violations


# --- marmot-app-read-classes-doc --------------------------------------------

RUNTIME = f"{CRATE}/src/runtime"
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
    code: dict[str, set[tuple[str, str]]] = {}
    for path in (root / RUNTIME).glob("*.rs"):
        for name, found in _code_reads([line for _, line in numbered_lines(path)]).items():
            code.setdefault(name, set()).update(found)
    doc = root / READ_DOC
    if not code or not doc.is_file():
        return []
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
                f"{READ_DOC}:{row}: `{name}` ({RUNTIME}) is not listed as {missing} [marmot-app-read-classes-doc]"
            )
    for name in sorted(documented):
        stale = {(cls, kind) for cls, kind in documented[name] if kind == "A"} - code.get(name, set())
        if name in code and stale:
            violations.append(
                f"{READ_DOC}:{row}: `{name}` is listed from A in "
                f"{', '.join(cls for cls, _ in sorted(stale))} but {RUNTIME} does not answer it there "
                "[marmot-app-read-classes-doc]"
            )
    return violations


# --- marmot-app-agents-routing ----------------------------------------------


def _resolved_markdown_targets(root: Path, source: Path) -> set[Path]:
    root_resolved = root.resolve()
    targets: set[Path] = set()
    for _number, raw_target in markdown_doc_links(source):
        if raw_target.startswith(("http://", "https://", "mailto:", "tel:", "data:", "ftp://", "/")):
            continue
        file_part, _, _anchor = raw_target.partition("#")
        if not file_part:
            continue
        resolved = (source.parent / unquote(file_part)).resolve()
        try:
            resolved.relative_to(root_resolved)
        except ValueError:
            continue
        targets.add(resolved)
    return targets


def check_agents_routing(root: Path) -> list[str]:
    entry_rel = Path(CRATE) / "AGENTS.md"
    entry = root / entry_rel
    if not entry.is_file():
        return []
    nested = [
        rel
        for rel in repo_files(root, f":(glob){CRATE}/**/AGENTS.md")
        if rel != entry_rel and (root / rel).is_file()
    ]
    if not nested:
        return []

    entry_resolved = entry.resolve()
    entry_targets = _resolved_markdown_targets(root, entry)
    violations: list[str] = []
    for rel in sorted(nested):
        nested_path = root / rel
        nested_resolved = nested_path.resolve()
        if nested_resolved not in entry_targets:
            violations.append(
                f"{entry_rel.as_posix()}:1: nested `{rel.relative_to(CRATE).as_posix()}` is not linked "
                "from the crate entry point [marmot-app-agents-routing]"
            )
        if entry_resolved not in _resolved_markdown_targets(root, nested_path):
            violations.append(
                f"{rel.as_posix()}:1: nested AGENTS.md does not link back to `{entry_rel.as_posix()}` "
                "[marmot-app-agents-routing]"
            )
    return violations


def check(root: Path) -> list[str]:
    return (
        check_tokio_test_flavor(root)
        + check_rust_min_stack(root)
        + check_test_features(root)
        + check_cursor_seal(root)
        + check_read_classes_doc(root)
        + check_agents_routing(root)
    )
