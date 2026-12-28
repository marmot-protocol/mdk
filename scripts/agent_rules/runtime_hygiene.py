"""Runtime-hygiene rules for production Rust code.

- detached-tokio-spawn: flag fire-and-forget Tokio spawns in production code:
  `tokio::spawn(...);`, `tokio::task::spawn(...);`,
  `tokio::task::spawn_blocking(...);`, `tokio::spawn_local(...);`,
  `Handle::current().spawn(...);`, bare calls to directly imported Tokio spawn
  functions, `let _ = ...;`, `_ = ...;`, and `drop(...)` around those calls.
  Keep the `JoinHandle` (for example in a `JoinSet`, an abort-on-drop wrapper,
  or an explicit shutdown owner) so tasks are bounded and cancelled on close.
  Known textual limits: method calls on a stored `tokio::runtime::Handle`
  variable (such as `runtime.spawn(...)` inside `Drop`) and `use ... as`
  aliases are not tracked.
- no-mem-forget-or-leak: flag `mem::forget`, `Box::leak`, and imports of
  `mem::forget` in production code. Skipping `Drop` bypasses RAII guards,
  leases, and sync/close invariants; leaking heap allocations (including
  runtime interning — prefer `Cow<'static, str>`, `Arc<str>`, or a bounded
  cache instead) leaves memory unclaimable.

Test-only code (test paths, `#[cfg(test)]` items and imports, `#[test]` /
`#[tokio::test]` functions, and out-of-line modules declared only from test
code), `benches/`, `examples/`, workspace test harnesses (`TEST_HARNESS_DIRS`),
and feature-gated test-suite modules (`TEST_SUITE_FILES`) are excluded.
"""

from __future__ import annotations

import re
from pathlib import Path

from _common import TEST_HARNESS_DIRS, repo_files
from check_lint_escapes import _test_only_modules
from check_test_timing_ratchet import (
    brace_pairs,
    cfg_requires_test,
    strip_comments_and_strings,
    test_ranges,
)

# Feature-gated test suites that live under `src/` so another crate's
# `[dev-dependencies]` can run them, and intentionally simulate crashes.
TEST_SUITE_FILES = frozenset({
    "crates/media-store/src/conformance.rs",
})

SPAWN_NAMES = ("spawn", "spawn_blocking", "spawn_local")
SPAWN_CALL = re.compile(
    r"(?:"
    r"(?<![\w:])(?:::)?tokio\s*::\s*(?:task\s*::\s*)?(?:spawn|spawn_blocking|spawn_local)"
    r"|(?<![\w:])(?:(?:::)?tokio\s*::\s*runtime\s*::\s*)?Handle\s*::\s*current\s*\(\s*\)\s*\.\s*(?:spawn|spawn_blocking)"
    r")\s*(?:::<[^;(){}]+\>\s*)?\("
)
TOKIO_SPAWN_IMPORT = re.compile(
    r"\buse\s+(?:::)?tokio\s*::\s*(?:task\s*::\s*)?"
    r"(?:(?P<single>spawn|spawn_blocking|spawn_local)\b(?!\s*as\b)|\{(?P<group>[^};]*)\})"
)
LET_DISCARD = re.compile(r"(?:\blet\s+_\s*(?::[^=;{}]+)?|(?<![\w.])_\s*)=\s*$")
DROP_CALL = re.compile(r"(?<![\w.])(?:(?:::)?(?:std|core)\s*::\s*mem\s*::\s*)?drop\s*\(\s*$")
FORGET_OR_LEAK_CALL = re.compile(
    r"(?<![\w:])(?:"
    r"(?:(?:::)?(?:std|core)\s*::\s*)?mem\s*::\s*forget"
    r"|(?:(?:::)?(?:std|alloc)\s*::\s*boxed\s*::\s*)?Box\s*::\s*leak"
    r")\s*(?:::<[^;(){}]+\>\s*)?\("
)
FORGET_IMPORT = re.compile(
    r"\buse\s+(?:::)?(?:std|core)\s*::\s*(?:"
    r"mem\s*::\s*(?:forget\b|\{[^};]*\bforget\b)"
    r"|\{[^;]*\bmem\s*::\s*(?:forget\b|\{[^};]*\bforget\b)"
    r")"
)
CFG_PREDICATE = re.compile(r"^#\s*\[\s*cfg\s*\((.*)\)\s*\]$", re.DOTALL)


def _is_excluded_path(rel: Path) -> bool:
    posix = rel.as_posix()
    if posix in TEST_SUITE_FILES:
        return True
    if any(part in ("benches", "examples") for part in rel.parts[:-1]):
        return True
    return any(posix == harness or posix.startswith(harness + "/") for harness in TEST_HARNESS_DIRS)


def _line_number(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def _in_ranges(offset: int, ranges: list[tuple[int, int]]) -> bool:
    return any(start <= offset < end for start, end in ranges)


def _match_paren(code: str, open_idx: int) -> int:
    depth = 0
    for idx in range(open_idx, len(code)):
        ch = code[idx]
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return idx
    return -1


def _split_trailing_attrs(text: str) -> tuple[str, list[str]]:
    """Peel balanced `#[...]` outer attributes off the end of `text`."""
    attrs: list[str] = []
    while True:
        text = text.rstrip()
        if not text.endswith("]"):
            return text, attrs
        depth = 0
        open_idx = -1
        for idx in range(len(text) - 1, -1, -1):
            ch = text[idx]
            if ch == "]":
                depth += 1
            elif ch == "[":
                depth -= 1
                if depth == 0:
                    open_idx = idx
                    break
        if open_idx <= 0:
            return text, attrs
        prefix = text[:open_idx].rstrip()
        if not prefix.endswith("#"):
            return text, attrs
        attrs.append(text[len(prefix) - 1:])
        text = prefix[:-1]


def _has_test_cfg_above(code: str, offset: int) -> bool:
    _, attrs = _split_trailing_attrs(code[:offset])
    for attr in attrs:
        cfg = CFG_PREDICATE.match(attr.strip())
        if cfg and cfg_requires_test(cfg.group(1)):
            return True
    return False


def _is_stmt_boundary(text: str) -> bool:
    trimmed, _ = _split_trailing_attrs(text)
    return not trimmed or trimmed[-1] in ";{}"


def _is_detached_spawn(code: str, match: re.Match[str]) -> bool:
    close_idx = _match_paren(code, match.end() - 1)
    if close_idx == -1:
        return False
    before = code[:match.start()].rstrip()
    after = code[close_idx + 1:].lstrip()
    if DROP_CALL.search(before) and after.startswith(")"):
        return True
    if not after.startswith(";"):
        return False
    let_discard = LET_DISCARD.search(before)
    if let_discard is not None:
        return _is_stmt_boundary(before[:let_discard.start()])
    return _is_stmt_boundary(before)


def _imported_spawn_names(code: str, tests: list[tuple[int, int]]) -> list[str]:
    names: set[str] = set()
    for match in TOKIO_SPAWN_IMPORT.finditer(code):
        if _in_ranges(match.start(), tests) or _has_test_cfg_above(code, match.start()):
            continue
        if match.group("single"):
            names.add(match.group("single"))
            continue
        group = match.group("group") or ""
        for name in SPAWN_NAMES:
            if re.search(rf"(?<![\w:]){name}\b(?!\s*as\b)", group):
                names.add(name)
    return sorted(names)


def check(root: Path) -> list[str]:
    rels = [rel for rel in repo_files(root, ":(glob)crates/**/*.rs") if (root / rel).is_file()]
    files = [rel.as_posix() for rel in rels]
    sources = {rel.as_posix(): (root / rel).read_text(encoding="utf-8", errors="replace") for rel in rels}
    test_only = _test_only_modules(files, sources)

    violations: list[str] = []
    for rel in rels:
        if _is_excluded_path(rel):
            continue
        posix = rel.as_posix()
        src = sources[posix]
        has_spawn = "spawn" in src
        has_forget_or_leak = "forget" in src or "leak" in src
        if not has_spawn and not has_forget_or_leak:
            continue
        code = strip_comments_and_strings(src)
        tests = test_ranges(posix, code, brace_pairs(code), posix in test_only)

        if has_spawn:
            seen_offsets: set[int] = set()
            patterns = [SPAWN_CALL]
            imported = _imported_spawn_names(code, tests)
            if imported:
                joined = "|".join(imported)
                patterns.append(re.compile(rf"(?<![\w.:])(?:{joined})\s*(?:::<[^;(){{}}]+\>\s*)?\("))
            for pattern in patterns:
                for match in pattern.finditer(code):
                    if match.start() in seen_offsets or _in_ranges(match.start(), tests):
                        continue
                    if _is_detached_spawn(code, match):
                        seen_offsets.add(match.start())
                        line = _line_number(code, match.start())
                        violations.append(
                            f"{posix}:{line}: detached Tokio spawn discards its JoinHandle; "
                            "own it in a JoinSet, abort-on-drop guard, or shutdown owner [detached-tokio-spawn]"
                        )

        if has_forget_or_leak:
            for match in FORGET_OR_LEAK_CALL.finditer(code):
                if _in_ranges(match.start(), tests):
                    continue
                line = _line_number(code, match.start())
                violations.append(
                    f"{posix}:{line}: production code must not call mem::forget or Box::leak "
                    "(bypasses Drop/RAII invariants or leaks heap memory) [no-mem-forget-or-leak]"
                )
            for match in FORGET_IMPORT.finditer(code):
                if _in_ranges(match.start(), tests) or _has_test_cfg_above(code, match.start()):
                    continue
                line = _line_number(code, match.start())
                violations.append(
                    f"{posix}:{line}: production code must not import mem::forget "
                    "(bypasses Drop/RAII invariants) [no-mem-forget-or-leak]"
                )

    return violations
