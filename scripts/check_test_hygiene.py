#!/usr/bin/env python3
"""Check bare Rust test attributes, databases on a NamedTempFile, live Blossom test configs, and missing functions in
CI exact filters."""

import re
import subprocess
from pathlib import Path

from check_test_timing_ratchet import brace_pairs, child_modules, strip_comments_and_strings, test_ranges


ROOT = Path(__file__).resolve().parents[1]
BARE_ATTRIBUTE = re.compile(r"(?m)^[^\S\n]*#\s*\[\s*(should_panic|ignore)\s*\]")
SHARED_TEMP_FILE = re.compile(r"\b(NamedTempFile)\s*::\s*new\s*\(")
FUNCTION = re.compile(r"\bfn\s+(?:r#)?([A-Za-z_]\w*)\s*(?:\(|<)")
EXACT_FILTER = re.compile(r'test\(\s*=\s*"?((?:[A-Za-z_]\w*::)*([A-Za-z_]\w*))"?\s*\)')
REMEDY = {
    "should_panic": 'add an expected message: #[should_panic(expected = "...")]',
    "ignore": 'add a reason that names how to run it: #[ignore = "..."]',
    "NamedTempFile": "use a new path in a tempfile::tempdir(): a database opened on this file leaves its .salt, -wal "
    "and -shm files behind, and the app re-keys the empty file as an old database",
}
WHITE_NOISE_CONFIG = re.compile(r"\bMarmotAppConfig\s*::\s*white_noise\s*\(\s*\)")
LOOPBACK_BLOB_ENABLE = re.compile(
    r"\.\s*with_allow_loopback_blob_endpoints\s*\(\s*true\s*\)|\ballow_loopback_blob_endpoints\s*[:=]\s*true\b"
)
DEPLOYMENT_OVERRIDE = re.compile(
    r"\.\s*with_deployment\s*\(|\bdeployment\s*[:,=]|\bdeployment\s*\.\s*new_group_media_endpoints\s*="
)
BARE_WHITE_NOISE_DEPLOYMENT = re.compile(
    r"\.\s*with_deployment\s*\(\s*(?:[\w:]+::)?MarmotDeployment\s*::\s*white_noise\s*\(\s*\)\s*\)"
)
STRUCT_UPDATE_PREFIX = re.compile(r"\.\.\s*(?:[A-Za-z_]\w*\s*::\s*)*$")
LET_MUT_BINDING = re.compile(r"\blet\s+mut\s+(?P<name>[A-Za-z_]\w*)\s*(?::[^=]+)?=\s*(?:[A-Za-z_]\w*\s*::\s*)*$")
ALLOW_WHITE_NOISE_LOOPBACK_MARKER = "allow-white-noise-loopback-blob:"


def files(root: Path, *pathspecs: str) -> list[Path]:
    listed = subprocess.check_output(
        ["git", "ls-files", "--cached", "--others", "--exclude-standard", "-z", "--", *pathspecs],
        cwd=root,
    )
    return sorted({Path(name) for name in listed.decode().split("\0") if name})


def _enclosing_brace(pairs: dict[int, int], offset: int) -> tuple[int, int] | None:
    containing = [(start, end) for start, end in pairs.items() if start < offset < end]
    return max(containing, key=lambda span: span[0]) if containing else None


def _chain_end(code: str, start: int, limit: int) -> int:
    depth = 0
    for index in range(start, limit):
        ch = code[index]
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            if depth == 0:
                return index
            depth -= 1
        elif depth == 0 and ch in ";,":
            return index
    return limit


def _has_allow_marker(raw_lines: list[str], start_line: int, end_line: int) -> bool:
    lo = max(0, start_line - 2)
    hi = min(len(raw_lines), end_line)
    return any(ALLOW_WHITE_NOISE_LOOPBACK_MARKER in raw_lines[i] for i in range(lo, hi))


def _check_white_noise_loopback(path: Path, raw: str, code: str, test_only: bool) -> list[str]:
    if "white_noise" not in code or "allow_loopback_blob_endpoints" not in code:
        return []
    pairs = brace_pairs(code)
    ranges = test_ranges(path.as_posix(), code, pairs, test_only)
    if not ranges:
        return []

    raw_lines = raw.splitlines()
    errors = []
    for match in WHITE_NOISE_CONFIG.finditer(code):
        offset = match.start()
        enclosing_range = next(((s, e) for s, e in ranges if s <= offset < e), None)
        if enclosing_range is None:
            continue
        r_start, r_end = enclosing_range
        before = code[r_start:offset]
        if STRUCT_UPDATE_PREFIX.search(before):
            brace = _enclosing_brace(pairs, offset)
            if brace is None:
                continue
            span_start, span_end = brace[0], brace[1] + 1
            snippet = code[span_start:span_end]
            has_loopback = LOOPBACK_BLOB_ENABLE.search(snippet) is not None
            has_override = DEPLOYMENT_OVERRIDE.search(snippet) is not None
        else:
            stmt_start = max(before.rfind(";"), before.rfind("{")) + 1 + r_start
            let_match = LET_MUT_BINDING.search(code[stmt_start:offset])
            span_start = offset
            span_end = _chain_end(code, match.end(), r_end)
            snippet = code[span_start:span_end]
            has_loopback = LOOPBACK_BLOB_ENABLE.search(snippet) is not None
            has_override = (
                DEPLOYMENT_OVERRIDE.search(snippet) is not None
                and BARE_WHITE_NOISE_DEPLOYMENT.search(snippet) is None
            )
            if let_match and not has_loopback:
                name = re.escape(let_match.group("name"))
                block = _enclosing_brace(pairs, offset)
                block_end = min(block[1], r_end) if block else r_end
                tail = code[span_end:block_end]
                mut_loopback = re.compile(
                    rf"\b{name}\s*\.\s*allow_loopback_blob_endpoints\s*=\s*true\b"
                    rf"|\b{name}\s*=\s*{name}\s*\.\s*with_allow_loopback_blob_endpoints\s*\(\s*true\s*\)"
                )
                mut_override = re.compile(
                    rf"\b{name}\s*\.\s*deployment\s*(?:\.\s*new_group_media_endpoints\s*)?="
                    rf"|\b{name}\s*=\s*{name}\s*\.\s*with_deployment\s*\("
                )
                if mut_loopback.search(tail):
                    has_loopback = True
                    span_end = block_end
                    if mut_override.search(tail):
                        has_override = True

        if not has_loopback or has_override:
            continue
        start_line = code.count("\n", 0, offset) + 1
        end_line = code.count("\n", 0, span_end) + 1
        if _has_allow_marker(raw_lines, start_line, end_line):
            continue
        errors.append(
            f"{path}:{start_line}: MarmotAppConfig::white_noise() paired with allow_loopback_blob_endpoints "
            "without overriding deployment; use MarmotAppConfig::default() (with MarmotDeployment::neutral() "
            "and a loopback URL when create_group needs encrypted-media) or add a "
            f"`// {ALLOW_WHITE_NOISE_LOOPBACK_MARKER} <reason>` comment"
        )
    return errors


def check(root: Path) -> list[str]:
    errors = []
    exact_filters: list[tuple[Path, int, str, str]] = []
    for path in files(root, "Justfile", ".config/nextest.toml", ".github/workflows"):
        full = root / path
        if not full.is_file():
            continue
        for number, line in enumerate(full.read_text(encoding="utf-8").splitlines(), 1):
            if line.lstrip().startswith("#"):
                continue
            for name, leaf in EXACT_FILTER.findall(line):
                exact_filters.append((path, number, name, leaf))
    needed_leaves = {leaf for _, _, _, leaf in exact_filters}
    unfound_leaves = set(needed_leaves)

    by_posix: dict[str, str] = {}
    loopback_candidates: list[tuple[Path, str, str]] = []
    for path in files(root, ":(glob)crates/**/*.rs", ":(glob)fuzz/**/*.rs"):
        full = root / path
        if not full.is_file():
            continue
        raw = full.read_text(encoding="utf-8")
        by_posix[path.as_posix()] = raw
        check_bare = "should_panic" in raw or "ignore" in raw
        check_temp = "NamedTempFile" in raw
        check_loopback = "white_noise" in raw and "allow_loopback_blob_endpoints" in raw
        check_leaves = any(leaf in raw for leaf in unfound_leaves)
        if not (check_bare or check_temp or check_loopback or check_leaves):
            continue
        text = strip_comments_and_strings(raw)
        if check_leaves:
            for name in FUNCTION.findall(text):
                unfound_leaves.discard(name)
        if check_bare:
            for match in BARE_ATTRIBUTE.finditer(text):
                line = text.count("\n", 0, match.start()) + 1
                errors.append(f"{path}:{line}: {REMEDY[match[1]]}")
        if check_temp:
            for match in SHARED_TEMP_FILE.finditer(text):
                line = text.count("\n", 0, match.start()) + 1
                errors.append(f"{path}:{line}: {REMEDY[match[1]]}")
        if check_loopback:
            loopback_candidates.append((path, raw, text))

    if loopback_candidates:
        test_only: set[str] = set()
        pending = [(posix, False) for posix in by_posix]
        while pending:
            posix, whole = pending.pop()
            for child in child_modules(posix, by_posix[posix], whole):
                if child in by_posix and child not in test_only:
                    test_only.add(child)
                    pending.append((child, True))
        for path, raw, text in loopback_candidates:
            errors.extend(_check_white_noise_loopback(path, raw, text, path.as_posix() in test_only))

    for path, number, name, leaf in exact_filters:
        if leaf in unfound_leaves:
            errors.append(f"{path}:{number}: no Rust function named {leaf} for exact filter {name}")
    return errors


if __name__ == "__main__":
    violations = check(ROOT)
    if violations:
        print("\n".join(violations))
        raise SystemExit(1)
