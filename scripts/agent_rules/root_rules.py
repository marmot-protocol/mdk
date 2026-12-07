"""Repository-wide rules from the root AGENTS.md.

- readme-crate-map: every workspace member links its README from the root README crate map; a member with no README
  of its own (a test package inside a crate) is covered by a link to the nearest enclosing crate's README.
- no-claude-md: AGENTS.md is the only agent-instruction file; no CLAUDE.md files or links.
- claude-skills-link: Claude Code reads `.claude/skills`, which must stay a link to `../.agents/skills`.
"""

from __future__ import annotations

import os
import re
import tomllib
from pathlib import Path

from _common import tracked_files


def check(root: Path) -> list[str]:
    violations = []
    manifest = root / "Cargo.toml"
    readme = root / "README.md"
    if manifest.is_file() and readme.is_file():
        members = tomllib.loads(manifest.read_text())["workspace"]["members"]
        text = readme.read_text()
        for member in members:
            target = Path(member)
            if not (root / member / "README.md").is_file():
                parent = target.parent
                while parent != Path(".") and not (root / parent / "README.md").is_file():
                    parent = parent.parent
                if parent != Path("."):
                    target = parent
            link = f"]({target.as_posix()}/README.md"
            if not re.search(re.escape(link) + r"(?:#[^)\s]*)?\)", text):
                violations.append(
                    f"README.md:1: workspace member {member} has no `{link})` crate-map link [readme-crate-map]"
                )
    for rel in tracked_files(root, "*CLAUDE.md"):
        if rel.name == "CLAUDE.md":
            violations.append(f"{rel.as_posix()}:1: use AGENTS.md, not CLAUDE.md [no-claude-md]")
    if (root / ".agents" / "skills").is_dir():
        link = root / ".claude" / "skills"
        if not link.is_symlink() or os.readlink(link) != "../.agents/skills":
            violations.append(".claude/skills:1: must be a symlink to ../.agents/skills [claude-skills-link]")
    return violations
