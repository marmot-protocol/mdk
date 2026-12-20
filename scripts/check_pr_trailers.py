#!/usr/bin/env python3
"""Validate commit trailers and changelog consistency for pull requests.

Every change targeting master records three trailers in the final Git trailer
block of its tip commit (the PR parent for a clean master update):

    Local-Checks: cargo fmt, clippy -p <crate>, nextest <area>, smoke
    Local-Review: claude + codex merge @ <short-sha>
    Release-Impact: none | patch | minor

Landed-commit contract (for Stage 3 release tooling reading `master`):
  - Under GitHub's `COMMIT_MESSAGES` squash setting, a single-commit PR keeps
    its tip trailer block at the end of the squash message, and a multi-commit
    PR puts the tip commit last (optionally followed by GitHub's `---------`
    separator and hoisted `Co-authored-by:` footer).
  - `extract_landed_trailers(message)` parses the final Git trailer block via
    `git interpret-trailers --parse --unfold` and strips a trailing GitHub
    `---------` trailer footer when needed, recovering the tip commit's
    attestation after ignoring trailing master update bullets.

PR cross-checks (against the branch's merge-base with `base`):
  - A change to a Rust workspace crate (or a shared build input) requires
    `Local-Checks:` to record `just dependents-nextest` (land-change step 2),
    except an automated Bisect Agent revert or a metadata-only automated RC
    promotion sync PR. `--advisory-dependents` downgrades
    only this check to a warning for full-CI PRs (`CI_MODE != fast`, including
    `ci:full` release/promotion PRs and external/fork PRs), which run the full
    Rust CI test matrix.
  - Any added or modified `changelog.d/<slug>.md` with a `### Breaking changes`
    section requires `Release-Impact: minor`.
  - Any added or modified `changelog.d/<slug>.md` with other sections forbids
    `Release-Impact: none`.
  - Automated Bisect Agent reverts (`Local-Review: exempt (automated bisect
    revert of <sha>)`) keep `Release-Impact: none` even when reverting a commit
    that added or restored a `changelog.d/<slug>.md` fragment.
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))

import changelog  # noqa: E402
from dependents_nextest import changed_packages  # noqa: E402

VALID_IMPACTS = ("none", "patch", "minor")
MDK_TRAILER_KEYS = frozenset({"local-checks", "local-review", "release-impact"})
PLACEHOLDER_VALUES = frozenset({"", "-", "...", "?", "n/a", "na", "none", "tbd", "todo"})
CROSS_MODEL_REVIEW = re.compile(
    r"^(?P<seat_a>[a-z][a-z0-9_-]*)\s*\+\s*(?P<seat_b>[a-z][a-z0-9_-]*)"
    r"\s+merge\s+@\s*(?P<sha>[0-9a-f]{7,40})(?:\s+.*)?$"
)
ARBITER_OVERRIDE_REVIEW = re.compile(
    r"^(?P<seat_a>[a-z][a-z0-9_-]*)\s*\+\s*(?P<seat_b>[a-z][a-z0-9_-]*)"
    r"\s*\+\s*arbiter\((?P<arbiter_a>[a-z][a-z0-9_-]*)(?:\s*\+\s*(?P<arbiter_b>[a-z][a-z0-9_-]*))?\)"
    r"\s+override-merge\s+@\s*(?P<sha>[0-9a-f]{7,40})(?:\s+.*)?$"
)
HUMAN_REVIEW = re.compile(r"^human(?:\s+\S.*)?$")
EXEMPT_REVIEW = re.compile(r"^exempt\s*\((?P<reason>[^()]+)\)$")
FRAGMENT_PATH = re.compile(r"(?:^|/)changelog\.d/[^/]+\.md$")
DEPENDENTS_EVIDENCE = "dependents-nextest"
BISECT_REVERT_REVIEW = re.compile(r"^exempt\s*\(automated bisect revert of [0-9a-f]{7,40}\)$")
PROMOTION_SYNC_REVIEW = re.compile(r"^exempt\s*\(automated promotion from verified RC \d+\.\d+\.\d+-rc\.\d+\)$")
VECTOR_PATH_RE = re.compile(r"^crates/cgka-conformance-simulator/vectors/.*\.json$")
CHANGELOG_PATH_RE = re.compile(r"^(?:.*/)?CHANGELOG\.md$")
RELEASE_DOC_RE = re.compile(r"^docs/(?:release|integration)/\d+\.\d+\.\d+\.md$")
EXACT_METADATA_PATHS = frozenset({
    "Cargo.toml",
    "Cargo.lock",
    "README.md",
    "release.md",
    "docs/integration/README.md",
})


def is_allowed_metadata_path(rel_path: str) -> bool:
    """Return True if `rel_path` belongs strictly to release metadata (shared with `promote_release`)."""
    return (
        rel_path in EXACT_METADATA_PATHS
        or bool(VECTOR_PATH_RE.fullmatch(rel_path))
        or bool(CHANGELOG_PATH_RE.fullmatch(rel_path))
        or bool(FRAGMENT_PATH.search(rel_path))
        or bool(RELEASE_DOC_RE.fullmatch(rel_path))
    )


def stamp_cargo_toml_text(text: str, new_version: str) -> str:
    """Replace `[workspace.package] version` in root `Cargo.toml` text."""
    updated, count = re.subn(
        r'(?m)^(\[workspace\.package\]\n(?:[^\[]*\n)*?version = ")([^"]+)(")',
        lambda m: f"{m.group(1)}{new_version}{m.group(3)}",
        text,
        count=1,
    )
    if count != 1:
        raise ValueError("could not locate [workspace.package] version in Cargo.toml")
    return updated


def stamp_cargo_lock_text(text: str, ws_names: set[str], new_version: str) -> str:
    """Replace `version` for workspace package entries in `Cargo.lock` text."""
    blocks = text.split("\n[[package]]\n")
    for idx in range(1, len(blocks)):
        block = blocks[idx]
        name_match = re.search(r'(?m)^name = "([^"]+)"$', block)
        if name_match and name_match.group(1) in ws_names:
            blocks[idx] = re.sub(
                r'(?m)^version = "[^"]+"$',
                f'version = "{new_version}"',
                block,
                count=1,
            )
    return "\n[[package]]\n".join(blocks)


def stamp_vector_text(text: str, new_version: str) -> str:
    """Replace `conformance_version` fields in a conformance vector JSON document."""
    return re.sub(
        r'("conformance_version"\s*:\s*")[^"]+(")',
        lambda m: f"{m.group(1)}{new_version}{m.group(2)}",
        text,
    )


def _is_version_only_promotion_sync(root: Path, base: str, head: str, files: list[str]) -> bool:
    """Return True if `base...head` touches only release metadata and version-only build-input stamps."""
    if not files or not all(is_allowed_metadata_path(f) for f in files):
        return False
    build_files = [f for f in files if f in {"Cargo.toml", "Cargo.lock"} or VECTOR_PATH_RE.fullmatch(f)]
    if not build_files:
        return True
    try:
        merge_base = git(root, "merge-base", base, head).strip()
        base_cargo = git(root, "show", f"{merge_base}:Cargo.toml")
        head_cargo = git(root, "show", f"{head}:Cargo.toml")
        target_version = tomllib.loads(head_cargo).get("workspace", {}).get("package", {}).get("version")
    except (subprocess.CalledProcessError, tomllib.TOMLDecodeError):
        return False
    if not isinstance(target_version, str) or not target_version:
        return False

    ws_names: set[str] | None = None
    for rel in build_files:
        try:
            if rel == "Cargo.toml":
                if stamp_cargo_toml_text(base_cargo, target_version) != head_cargo:
                    return False
            elif rel == "Cargo.lock":
                if ws_names is None:
                    members = tomllib.loads(base_cargo).get("workspace", {}).get("members", [])
                    ws_names = set()
                    for member in members:
                        if not isinstance(member, str):
                            continue
                        try:
                            member_toml = git(root, "show", f"{merge_base}:{member}/Cargo.toml")
                        except subprocess.CalledProcessError:
                            continue
                        name = tomllib.loads(member_toml).get("package", {}).get("name")
                        if name:
                            ws_names.add(str(name))
                if not ws_names:
                    return False
                base_lock = git(root, "show", f"{merge_base}:Cargo.lock")
                head_lock = git(root, "show", f"{head}:Cargo.lock")
                if stamp_cargo_lock_text(base_lock, ws_names, target_version) != head_lock:
                    return False
            else:
                base_vec = git(root, "show", f"{merge_base}:{rel}")
                head_vec = git(root, "show", f"{head}:{rel}")
                if stamp_vector_text(base_vec, target_version) != head_vec:
                    return False
        except (subprocess.CalledProcessError, tomllib.TOMLDecodeError, ValueError):
            return False
    return True
GITHUB_SQUASH_SEPARATOR = "---------"
GITHUB_SQUASH_FOOTER_LINE = re.compile(
    r"^(?:Co-authored-by|Signed-off-by|On-behalf-of):[ \t]+(?:\S[^\r\n]*[ \t]+)?<[^<>\s]+>$",
    re.IGNORECASE,
)


def git(root: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(root), *args],
        check=True,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    ).stdout


def parse_trailers(message: str) -> tuple[dict[str, str], list[str]]:
    """Parse Git trailers from a commit message using `git interpret-trailers`.

    Uses `--no-divider` so standalone `---` lines in commit bodies are never
    treated as format-patch dividers, unfolds multi-line values via Git's
    parser, permits repeated standard trailers (such as multiple
    `Co-authored-by:` lines), and rejects duplicate MDK trailers
    (`Local-Checks`, `Local-Review`, `Release-Impact`).
    """
    out = subprocess.run(
        [
            "git",
            "-c",
            "trailer.separators=:",
            "interpret-trailers",
            "--parse",
            "--unfold",
            "--no-divider",
        ],
        input=message,
        check=True,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    ).stdout

    trailers: dict[str, str] = {}
    errors: list[str] = []
    for line in out.splitlines():
        raw_key, sep, raw_value = line.partition(":")
        if not sep:
            continue
        key = raw_key.strip().lower()
        value = raw_value.strip()
        if key in MDK_TRAILER_KEYS:
            if key in trailers:
                errors.append(f"duplicate trailer '{raw_key.strip()}'")
            else:
                trailers[key] = value
        else:
            trailers.setdefault(key, value)
    return trailers, errors


def strip_github_squash_footer(message: str) -> str | None:
    """Return `message` before GitHub's trailing `---------` trailer footer, if present."""
    lines = message.splitlines()
    while lines and not lines[-1].strip():
        lines.pop()

    sep_idx = None
    for idx in range(len(lines) - 1, -1, -1):
        if lines[idx] == GITHUB_SQUASH_SEPARATOR:
            sep_idx = idx
            break
    if sep_idx is None:
        return None

    footer_slice = lines[sep_idx + 1 :]
    while footer_slice and not footer_slice[0].strip():
        footer_slice.pop(0)
    if not footer_slice or any(not GITHUB_SQUASH_FOOTER_LINE.match(line) for line in footer_slice):
        return None
    return "\n".join(lines[:sep_idx]).rstrip() + "\n"


MASTER_UPDATE = re.compile(r"Merge branch 'master' into \S+")


def pr_trailers(root: Path, base: str, head: str) -> tuple[dict[str, str], list[str]]:
    message = git(root, "show", "-s", "--format=%B", head)
    while MASTER_UPDATE.fullmatch(message.rstrip()):
        tree, *parents = git(root, "show", "-s", "--format=%T %P", head).split()
        if len(parents) != 2:
            break
        first, upstream = parents
        if git(root, "rev-list", "-1", f"{base}..{upstream}").strip():
            break
        if not git(root, "rev-list", "-1", f"{base}..{first}").strip():
            break
        try:
            merged = git(root, "merge-tree", "--write-tree", first, upstream)
        except subprocess.CalledProcessError as exc:
            if exc.returncode == 1:
                break
            raise
        if merged.splitlines()[0] != tree:
            break
        head = first
        message = git(root, "show", "-s", "--format=%B", head)
    return parse_trailers(message)


def extract_landed_trailers(message: str) -> tuple[dict[str, str], list[str]]:
    """Read the final trailer block before GitHub's footer and master update bullets."""
    trailers, errors = parse_trailers(message)
    if MDK_TRAILER_KEYS.intersection(trailers):
        return trailers, errors
    body = strip_github_squash_footer(message) or message
    while True:
        before, separator, last = body.rstrip().rpartition("\n\n* ")
        if not separator or not MASTER_UPDATE.fullmatch(last):
            break
        body = before
    if body != message:
        return parse_trailers(body)
    return trailers, errors


def validate_local_checks(value: str | None) -> list[str]:
    if value is None:
        return ["missing required trailer 'Local-Checks:' on PR commit"]
    if value.strip().lower() in PLACEHOLDER_VALUES:
        return [f"invalid 'Local-Checks:' value {value!r}; list the commands run locally"]
    return []


def validate_local_review(value: str | None) -> list[str]:
    if value is None:
        return ["missing required trailer 'Local-Review:' on PR commit"]
    stripped = value.strip()
    if stripped.lower() in PLACEHOLDER_VALUES:
        return [
            f"invalid 'Local-Review:' value {value!r}; expected "
            "'<seat-a> + <seat-b> merge @ <sha>', 'human', or 'exempt (<reason>)'"
        ]
    if HUMAN_REVIEW.match(stripped):
        return []
    if match := EXEMPT_REVIEW.match(stripped):
        if match.group("reason").strip().lower() in PLACEHOLDER_VALUES:
            return [f"invalid 'Local-Review:' exemption reason in {value!r}"]
        return []
    if match := CROSS_MODEL_REVIEW.match(stripped):
        seat_a, seat_b = match.group("seat_a"), match.group("seat_b")
        if seat_a in PLACEHOLDER_VALUES or seat_b in PLACEHOLDER_VALUES:
            return [f"placeholder seat name in 'Local-Review: {stripped}'"]
        if seat_a == seat_b:
            return [f"'Local-Review:' requires two distinct seats, got '{seat_a} + {seat_b}'"]
        return []
    if match := ARBITER_OVERRIDE_REVIEW.match(stripped):
        seat_a, seat_b = match.group("seat_a"), match.group("seat_b")
        arbiter_a, arbiter_b = match.group("arbiter_a"), match.group("arbiter_b")
        seats = [s for s in (seat_a, seat_b, arbiter_a, arbiter_b) if s is not None]
        if any(s in PLACEHOLDER_VALUES for s in seats):
            return [f"placeholder seat name in 'Local-Review: {stripped}'"]
        if seat_a == seat_b:
            return [f"'Local-Review:' requires two distinct seats, got '{seat_a} + {seat_b}'"]
        if arbiter_b is not None and arbiter_a == arbiter_b:
            return [f"'Local-Review:' arbiter seats must differ, got '{arbiter_a} + {arbiter_b}'"]
        return []
    return [
        f"invalid 'Local-Review:' format {value!r}; expected "
        "'<seat-a> + <seat-b> merge @ <sha>', "
        "'<seat-a> + <seat-b> + arbiter(<seat>) override-merge @ <sha>', "
        "'human', or 'exempt (<reason>)'"
    ]


def validate_release_impact(value: str | None) -> tuple[str | None, list[str]]:
    if value is None:
        return None, [
            "missing required trailer 'Release-Impact:' on PR commit "
            f"(expected one of: {', '.join(VALID_IMPACTS)})"
        ]
    stripped = value.strip()
    if stripped not in VALID_IMPACTS:
        return None, [
            f"invalid 'Release-Impact:' value {value!r} "
            f"(expected one of: {', '.join(VALID_IMPACTS)})"
        ]
    return stripped, []


def validate_range(root: Path, base: str, head: str) -> tuple[str | None, list[str]]:
    """Validate tip-commit trailers and changelog consistency for `base..head`."""
    revs = git(root, "rev-list", "--reverse", f"{base}..{head}").splitlines()
    if not revs:
        return None, [f"no commits found in range {base}..{head}"]

    trailers, errors = pr_trailers(root, base, head)

    errors.extend(validate_local_checks(trailers.get("local-checks")))
    errors.extend(validate_local_review(trailers.get("local-review")))
    impact, impact_errors = validate_release_impact(trailers.get("release-impact"))
    errors.extend(impact_errors)
    is_bisect_revert = bool(
        BISECT_REVERT_REVIEW.match((trailers.get("local-review") or "").strip())
    )

    # Cross-check changelog.d/ fragments added or modified since the branch point
    # (merge-base), using -z so non-ASCII paths are never Git-quoted or skipped.
    changed_files = [
        rel_path
        for rel_path in git(
            root, "diff", "--no-renames", "--name-only", "-z", "--diff-filter=AM", f"{base}...{head}"
        ).split("\0")
        if rel_path
    ]
    for rel_path in changed_files:
        if not FRAGMENT_PATH.search(rel_path):
            continue
        content = git(root, "show", f"{head}:{rel_path}")
        sections, parse_errors = changelog.parse_fragment(content)
        if parse_errors:
            errors.append(
                f"{rel_path}: invalid changelog fragment ({'; '.join(parse_errors)})"
            )
            continue
        if impact is None or is_bisect_revert:
            continue
        if "Breaking changes" in sections and impact != "minor":
            errors.append(
                f"{rel_path} includes '### Breaking changes', so 'Release-Impact:' "
                f"must be 'minor' (got '{impact}')"
            )
        elif sections and impact == "none":
            errors.append(
                f"{rel_path} records a user-facing changelog entry, so 'Release-Impact:' "
                "cannot be 'none' (use 'patch' or 'minor')"
            )

    return impact, errors


def validate_dependents_tests(root: Path, base: str, head: str) -> list[str]:
    """Require `just dependents-nextest` in `Local-Checks:` when `base...head` changes a workspace crate."""
    try:
        manifest = git(root, "show", f"{head}:Cargo.toml")
    except subprocess.CalledProcessError:
        return []
    members = tomllib.loads(manifest).get("workspace", {}).get("members", [])
    crates = {member: Path(member) for member in members if isinstance(member, str)}
    files = [f for f in git(root, "diff", "--no-renames", "--name-only", "-z", f"{base}...{head}").split("\0") if f]
    if not changed_packages(files, crates):
        return []
    tip_trailers, _ = pr_trailers(root, base, head)
    checks = tip_trailers.get("local-checks") or ""
    if DEPENDENTS_EVIDENCE in checks:
        return []
    review_value = (tip_trailers.get("local-review") or "").strip()
    if BISECT_REVERT_REVIEW.match(review_value):
        return []
    if PROMOTION_SYNC_REVIEW.match(review_value) and _is_version_only_promotion_sync(root, base, head, files):
        return []
    return [
        "this change touches a Rust workspace crate, so 'Local-Checks:' must record "
        "`just dependents-nextest` (land-change step 2)"
    ]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--root", type=Path, default=ROOT, help="repository root")
    parser.add_argument("--base", default="origin/master", help="base commit or ref")
    parser.add_argument("--head", default="HEAD", help="head commit or ref")
    parser.add_argument(
        "--advisory-dependents",
        action="store_true",
        help=(
            "downgrade missing `just dependents-nextest` to a warning for full-CI PRs "
            "while keeping trailer and changelog checks strict"
        ),
    )
    args = parser.parse_args(argv)

    in_gha = os.environ.get("GITHUB_ACTIONS") == "true"

    try:
        impact, errors = validate_range(args.root, args.base, args.head)
        dependents_errors = validate_dependents_tests(args.root, args.base, args.head)
    except subprocess.CalledProcessError as exc:
        msg = f"pr-trailers: failed to inspect {args.base}..{args.head}: {exc}"
        if in_gha:
            print(f"::error title=PR trailers::{msg}")
        print(msg, file=sys.stderr)
        return 1

    warnings = dependents_errors if args.advisory_dependents else []
    enforced = list(errors) + ([] if args.advisory_dependents else dependents_errors)

    for err in warnings:
        if in_gha:
            print(f"::warning title=PR trailers::{err}")
        print(f"pr-trailers: warning: {err}", file=sys.stderr)
    if enforced:
        for err in enforced:
            if in_gha:
                print(f"::error title=PR trailers::{err}")
            print(f"pr-trailers: {err}", file=sys.stderr)
        return 1

    print(f"pr-trailers: OK (Release-Impact: {impact})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
