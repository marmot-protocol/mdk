"""Tests for the g8_skills rules."""

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent
sys.path.insert(0, str(HERE))

import g8_skills  # noqa: E402

SKILL_MD = """---
name: demo
description: >-
  Does a demo thing.
---

Run `bash .agents/skills/demo/scripts/go.sh` then `just known`.
"""


class Tree:
    def __init__(self, files: dict[str, str], executable: tuple[str, ...] = ()):
        self._dir = tempfile.TemporaryDirectory()
        self.root = Path(self._dir.name)
        for name, body in files.items():
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(body)
        for name in executable:
            os.chmod(self.root / name, 0o755)


def clean_files(**overrides: str) -> dict[str, str]:
    files = {
        ".agents/skills/demo/SKILL.md": SKILL_MD,
        ".agents/skills/demo/scripts/go.sh": "#!/bin/sh\n",
        "Justfile": "known arg=\"x\":\n    echo\n",
    }
    files.update(overrides)
    return files


class SkillRulesTest(unittest.TestCase):
    def check(self, tree: Tree) -> list[str]:
        self.addCleanup(tree._dir.cleanup)
        return g8_skills.check(tree.root)

    def assertOnly(self, violations: list[str], rule: str, fragment: str) -> None:
        self.assertEqual(len(violations), 1, violations)
        self.assertIn(rule, violations[0])
        self.assertIn(fragment, violations[0])

    def test_clean_tree_passes(self):
        self.assertEqual(self.check(Tree(clean_files(), (".agents/skills/demo/scripts/go.sh",))), [])

    def test_name_must_match_directory(self):
        files = clean_files(**{".agents/skills/demo/SKILL.md": SKILL_MD.replace("name: demo", "name: other")})
        self.assertOnly(self.check(Tree(files, (".agents/skills/demo/scripts/go.sh",))), "[skill-frontmatter]", "'other'")

    def test_missing_description_and_frontmatter(self):
        files = clean_files(**{".agents/skills/demo/SKILL.md": "---\nname: demo\n---\n`.agents/skills/demo/scripts/go.sh`\n"})
        self.assertOnly(self.check(Tree(files, (".agents/skills/demo/scripts/go.sh",))), "[skill-frontmatter]", "description")
        files = clean_files(**{".agents/skills/demo/SKILL.md": "# no frontmatter `.agents/skills/demo/scripts/go.sh`\n"})
        self.assertOnly(self.check(Tree(files, (".agents/skills/demo/scripts/go.sh",))), "[skill-frontmatter]", "frontmatter")

    def test_overlong_description(self):
        files = clean_files(**{".agents/skills/demo/SKILL.md": SKILL_MD.replace("Does a demo thing.", "x" * 1025)})
        self.assertOnly(self.check(Tree(files, (".agents/skills/demo/scripts/go.sh",))), "[skill-frontmatter]", "over 1024")

    def test_named_path_must_exist(self):
        files = clean_files(**{".agents/skills/demo/SKILL.md": SKILL_MD + "See scripts/gone.sh and references/x.md.\n"})
        violations = self.check(Tree(files, (".agents/skills/demo/scripts/go.sh",)))
        self.assertEqual([v.split("names ")[1].split(",")[0] for v in violations], ["scripts/gone.sh", "references/x.md"])
        self.assertTrue(all("[skill-path]" in v for v in violations))

    def test_unknown_just_recipe(self):
        files = clean_files(**{".agents/skills/demo/SKILL.md": SKILL_MD + "Then `just gone`.\n"})
        self.assertOnly(self.check(Tree(files, (".agents/skills/demo/scripts/go.sh",))), "[skill-just-recipe]", "just gone")

    def test_rules_for_a_skill_name_only_what_exists(self):
        rules = "Run `just known`, then `just gone`.\nSee .agents/skills/demo/SKILL.md and scripts/gone.py.\n"
        files = clean_files(**{".agents/demo.md": rules})
        violations = self.check(Tree(files, (".agents/skills/demo/scripts/go.sh",)))
        self.assertEqual([v.split("[")[1] for v in violations], ["skill-just-recipe]", "skill-path]"])
        self.assertTrue(all(v.startswith(".agents/demo.md:") for v in violations), violations)

    def test_script_must_be_executable_and_named(self):
        self.assertOnly(self.check(Tree(clean_files())), "[skill-script]", "not executable")
        files = clean_files(**{".agents/skills/demo/scripts/extra.sh": "#!/bin/sh\n"})
        tree = Tree(files, (".agents/skills/demo/scripts/go.sh", ".agents/skills/demo/scripts/extra.sh"))
        self.assertOnly(self.check(tree), "[skill-script]", "extra.sh")
        by_file_name = SKILL_MD.replace(".agents/skills/demo/scripts/go.sh", "/path/to/demo/scripts/go.sh")
        files = clean_files(**{".agents/skills/demo/SKILL.md": by_file_name})
        self.assertEqual(self.check(Tree(files, (".agents/skills/demo/scripts/go.sh",))), [])

    def test_a_longer_script_name_does_not_name_the_shorter_one(self):
        files = clean_files(**{
            ".agents/skills/demo/SKILL.md": SKILL_MD.replace("go.sh", "cargo.sh"),
            ".agents/skills/demo/scripts/cargo.sh": "#!/bin/sh\n",
        })
        tree = Tree(files, (".agents/skills/demo/scripts/go.sh", ".agents/skills/demo/scripts/cargo.sh"))
        self.assertOnly(self.check(tree), "[skill-script]", "scripts/go.sh")


class ShellScriptsTest(unittest.TestCase):
    def test_skill_shell_scripts_parse(self):
        for script in sorted((REPO / ".agents/skills").glob("*/scripts/*.sh")):
            with self.subTest(script=script.name):
                subprocess.run(["bash", "-n", str(script)], check=True)


if __name__ == "__main__":
    unittest.main()
