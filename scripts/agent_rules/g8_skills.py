"""Agent skill rules that used to be prose in `.agents/skills/`.

- every `.agents/skills/<dir>/` has a SKILL.md whose frontmatter has a `name`
  equal to `<dir>` and a `description` (the limits Claude Code and Codex load);
- every script, reference or `.agents/skills/` path that a skill's Markdown, or
  this repository's rules for a skill (`.agents/<skill>.md`), names exists, and
  every `just <recipe>` they name is a Justfile recipe;
- every file under a skill's `scripts/` is executable, and the skill's Markdown
  names it.
(`root_rules` keeps `.claude/skills` the symlink that exposes them to Claude Code.
Test-audit's mechanical test rules live in `scripts/check_test_hygiene.py`.)
"""

from __future__ import annotations

import os
import re
from pathlib import Path

from _common import numbered_lines, repo_files

SKILLS = Path(".agents/skills")
NAME = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
MAX_NAME = 64
MAX_DESCRIPTION = 1024
FRONTMATTER_KEY = re.compile(r"^([A-Za-z][\w-]*):\s*(.*)$")
# Paths a skill's Markdown points at: its own scripts/ and references/, and
# anything under .agents/skills/ (also inside absolute example paths).
SKILL_PATH = re.compile(r"(?<![\w.-])(\.agents/skills/[\w./-]*\w)|(?<![\w./-])((?:scripts|references)/[\w./-]*\w)")
JUST_RECIPE_USE = re.compile(r"`just ([a-z][\w-]*)")
JUST_RECIPE_DEF = re.compile(r"^@?([A-Za-z_][\w-]*)(?:\s[^:]*)?:(?!=)")


def frontmatter(path: Path) -> dict[str, str] | None:
    lines = path.read_text(encoding="utf-8").splitlines()
    if not lines or lines[0].strip() != "---":
        return None
    fields: dict[str, str] = {}
    key = None
    for line in lines[1:]:
        if line.strip() == "---":
            return {k: " ".join(v.split()) for k, v in fields.items()}
        match = FRONTMATTER_KEY.match(line)
        if match and not line[0].isspace():
            key = match.group(1)
            value = match.group(2).strip()
            fields[key] = "" if value in (">", ">-", "|", "|-") else value.strip("\"'")
        elif key and line.startswith((" ", "\t")):
            fields[key] += " " + line.strip()
    return None


def recipes(root: Path) -> set[str]:
    justfile = root / "Justfile"
    if not justfile.is_file():
        return set()
    return {m.group(1) for _, line in numbered_lines(justfile) if (m := JUST_RECIPE_DEF.match(line))}


def check_names(root: Path, doc: Path, bases: list[Path], known_recipes: set[str]) -> list[str]:
    """The paths and recipes `doc` names that do not exist. A relative path may start at any of `bases`."""
    violations: list[str] = []
    for number, line in numbered_lines(root / doc):
        for raw in (a or b for a, b in SKILL_PATH.findall(line)):
            target = Path(raw.rstrip("."))
            candidates = [target] if raw.startswith(".agents/") else [base / target for base in bases]
            if not any((root / candidate).exists() for candidate in candidates):
                violations.append(f"{doc}:{number}: names {raw}, which does not exist [skill-path]")
        for recipe in JUST_RECIPE_USE.findall(line):
            if recipe not in known_recipes:
                violations.append(f"{doc}:{number}: `just {recipe}` is not a Justfile recipe [skill-just-recipe]")
    return violations


def check_skills(root: Path) -> list[str]:
    violations: list[str] = []
    files = [f for f in repo_files(root, ":(glob).agents/skills/**/*") if (root / f).exists()]
    skill_dirs = sorted({f.parts[len(SKILLS.parts)] for f in files if len(f.parts) > len(SKILLS.parts) + 1})
    known_recipes = recipes(root)
    for name in skill_dirs:
        skill = SKILLS / name
        skill_md = skill / "SKILL.md"
        if not (root / skill_md).is_file():
            violations.append(f"{skill}:1: skill directory has no SKILL.md [skill-frontmatter]")
            continue
        fields = frontmatter(root / skill_md)
        if fields is None:
            violations.append(f"{skill_md}:1: missing or unterminated `---` frontmatter [skill-frontmatter]")
        else:
            declared = fields.get("name", "")
            if declared != name:
                violations.append(f"{skill_md}:1: frontmatter name {declared!r} must equal the directory {name!r} [skill-frontmatter]")
            if not NAME.match(name) or len(name) > MAX_NAME:
                violations.append(f"{skill_md}:1: skill name must be lowercase-hyphenated, at most {MAX_NAME} chars [skill-frontmatter]")
            description = fields.get("description", "")
            if not description:
                violations.append(f"{skill_md}:1: frontmatter needs a description [skill-frontmatter]")
            elif len(description) > MAX_DESCRIPTION:
                violations.append(f"{skill_md}:1: description is {len(description)} chars, over {MAX_DESCRIPTION} [skill-frontmatter]")

        own = [f for f in files if f.parts[: len(skill.parts)] == skill.parts]
        docs = [f for f in own if f.suffix == ".md"]
        for doc in docs:
            violations += check_names(root, doc, [doc.parent, skill, Path()], known_recipes)
        prose = "\n".join((root / doc).read_text(encoding="utf-8") for doc in docs)
        for script in (f for f in own if len(f.parts) > len(skill.parts) + 1 and f.parts[len(skill.parts)] == "scripts"):
            path = root / script
            if not os.access(path, os.X_OK):
                violations.append(f"{script}:1: skill script is not executable (chmod +x) [skill-script]")
            if not re.search(rf"(?<![\w.-]){re.escape(script.name)}(?![\w-])", prose):
                violations.append(f"{script}:1: no Markdown in {skill} names this script [skill-script]")

    for rules in repo_files(root, ":(glob).agents/*.md"):
        violations += check_names(root, rules, [Path()], known_recipes)
    return violations


def check(root: Path) -> list[str]:
    return check_skills(root)
