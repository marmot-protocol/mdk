"""Relative Markdown links in tracked docs must resolve.

Pruning agent-facing prose deletes and renames files and headings; a dangling
link sends the next reader (human or agent) nowhere. This checks every
relative link target in tracked Markdown, and its `#anchor` when the target
is Markdown, using GitHub's heading-slug rules.
"""

from __future__ import annotations

import re
from functools import lru_cache
from pathlib import Path
from urllib.parse import unquote

from _common import tracked_files

LINK = re.compile(r"(?<!!)\[[^\]]*\]\(\s*<?([^)\s>]+)>?(?:\s+\"[^\"]*\")?\s*\)")
FENCE = re.compile(r"^\s*(```|~~~)")
HEADING = re.compile(r"^#{1,6}\s+(.*?)\s*#*\s*$")
EXPLICIT_ANCHOR = re.compile(r"<a\s+(?:name|id)=\"([^\"]+)\"")
SKIP_SCHEMES = ("http://", "https://", "mailto:", "tel:", "data:", "ftp://")
# Release and integration notes are frozen records of shipped versions; they
# link to files as they existed at that tag.
EXCLUDED_PREFIXES = ("docs/release/", "docs/integration/", "crates/marmot-markdown/tests/golden/")
EXCLUDED_NAMES = ("CHANGELOG.md",)


def github_slug(heading: str) -> str:
    text = re.sub(r"`([^`]*)`", r"\1", heading)
    text = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", text)
    text = re.sub(r"<[^>]+>", "", text)
    text = text.strip().lower()
    text = re.sub(r"[^\w\- ]", "", text, flags=re.UNICODE)
    return text.replace(" ", "-")


@lru_cache(maxsize=256)
def anchors(path: Path) -> frozenset[str]:
    found: set[str] = set()
    seen: dict[str, int] = {}
    in_fence = False
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        if FENCE.match(line):
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        found.update(EXPLICIT_ANCHOR.findall(line))
        match = HEADING.match(line)
        if not match:
            continue
        slug = github_slug(match.group(1))
        count = seen.get(slug, 0)
        seen[slug] = count + 1
        found.add(slug if count == 0 else f"{slug}-{count}")
    return frozenset(found)


def links(path: Path):
    in_fence = False
    for number, line in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
        if FENCE.match(line):
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        stripped = re.sub(r"`[^`]*`", "", line)
        for target in LINK.findall(stripped):
            yield number, target


def check(root: Path) -> list[str]:
    violations = []
    for rel in tracked_files(root, "*.md"):
        posix = rel.as_posix()
        if posix.startswith(EXCLUDED_PREFIXES) or rel.name in EXCLUDED_NAMES or "changelog.d/" in posix:
            continue
        source = root / rel
        if not source.is_file():
            violations.append(f"{posix}:1: Markdown source is not readable [markdown-link]")
            continue
        for number, target in links(source):
            if target.startswith(SKIP_SCHEMES) or "{" in target or target.startswith("/"):
                continue
            file_part, _, anchor = target.partition("#")
            anchor = unquote(anchor)
            resolved = source if not file_part else source.parent / unquote(file_part)
            try:
                resolved = resolved.resolve()
                resolved.relative_to(root.resolve())
            except ValueError:
                continue  # outside the repository (sibling checkouts)
            if not resolved.exists():
                violations.append(f"{posix}:{number}: broken link target {target} [markdown-link]")
                continue
            if anchor and resolved.suffix == ".md" and resolved.is_file():
                if anchor.lower() not in anchors(resolved):
                    violations.append(f"{posix}:{number}: missing anchor {target} [markdown-anchor]")
    return violations
