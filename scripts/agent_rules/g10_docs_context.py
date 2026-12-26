"""g10-dead-doc-ref: references to docs/marmot-architecture/{further-context,review} pages.

Any tracked text file that names a page in these directories by path must name
one that exists, and must not cite it by line number (pages are rewritten; line
citations rot silently). Markdown links are also covered by markdown_links.py;
this rule catches code comments, fixtures and plain text.
"""

from __future__ import annotations

import re
from pathlib import Path

from _common import numbered_lines, repo_files

DOCS = "docs/marmot-architecture"
_DIRS = "further-context|review"
# Anywhere: a path through docs/marmot-architecture/. Inside that tree: also relative paths.
ANCHORED = re.compile(r"marmot-architecture/(" + _DIRS + r")/([\w.-]+\.\w+)(:\d+)?")
RELATIVE = re.compile(r"(?:^|[\s(\[`'\"])(?:\.\./|\./)*(" + _DIRS + r")/([\w.-]+\.\w+)(:\d+)?")
TEXT_SUFFIXES = {".md", ".rs", ".py", ".sh", ".json", ".toml", ".yml", ".yaml", ".txt", ".kt", ".swift", ".ts"}
# Pinned historical URLs (`/blob/<sha>/` or `/tree/<sha>/`) intentionally point at deleted pages.
PINNED = re.compile(r"github\.com/[^\s)]+/(?:blob|tree)/[0-9a-f]{7,40}/")
# Rule modules and their tests name missing pages on purpose (baselines, fixtures).
SKIP_PREFIX = "scripts/agent_rules/"


def check(root: Path) -> list[str]:
    problems = []
    for path in repo_files(root, ":(glob)**/*"):
        posix = path.as_posix()
        if path.suffix not in TEXT_SUFFIXES or posix.startswith(SKIP_PREFIX) or not (root / path).is_file():
            continue
        patterns = (ANCHORED, RELATIVE) if posix.startswith(f"{DOCS}/") else (ANCHORED,)
        full = root / path
        raw = full.read_text(encoding="utf-8", errors="replace")
        if "further-context/" not in raw and "review/" not in raw:
            continue
        for number, line in numbered_lines(full):
            if PINNED.search(line):
                continue
            seen = set()
            for pattern in patterns:
                for match in pattern.finditer(line):
                    directory, name, cited_line = match.groups()
                    if (directory, name) in seen:
                        continue
                    seen.add((directory, name))
                    if not (root / DOCS / directory / name).is_file():
                        problems.append(f"{path}:{number}: reference to missing {directory}/{name} [g10-dead-doc-ref]")
                    elif cited_line:
                        problems.append(
                            f"{path}:{number}: line-number citation {directory}/{name}{cited_line}; cite the page "
                            f"or a heading instead [g10-dead-doc-ref]"
                        )
    return problems
