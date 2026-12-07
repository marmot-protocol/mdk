import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import root_rules  # noqa: E402

MANIFEST = '[workspace]\nmembers = ["crates/a", "crates/b"]\n'
README = "| [`a`](crates/a/README.md) |\n| [`b`](crates/b/README.md) |\n"


class RootRulesTest(unittest.TestCase):
    def tree(self, readme: str = README, skills: bool = True, link: str | None = "../.agents/skills") -> Path:
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (root / "Cargo.toml").write_text(MANIFEST)
        (root / "README.md").write_text(readme)
        if skills:
            (root / ".agents" / "skills").mkdir(parents=True)
            (root / ".claude").mkdir()
            if link:
                os.symlink(link, root / ".claude" / "skills")
        return root

    def test_clean_tree_passes(self):
        self.assertEqual(root_rules.check(self.tree()), [])

    def test_member_missing_from_crate_map(self):
        [violation] = root_rules.check(self.tree(readme="| [`a`](crates/a/README.md) |\n"))
        self.assertIn("crates/b", violation)
        self.assertIn("[readme-crate-map]", violation)

    def test_crate_map_links_may_carry_an_anchor(self):
        root = self.tree(readme="| [`a`](crates/a/README.md#a) |\n| [`b`](crates/b/README.md) |\n")
        self.assertEqual(root_rules.check(root), [])
        [violation] = root_rules.check(self.tree(readme="| [`a`](crates/a/README.mdx) |\n| [`b`](crates/b/README.md) |\n"))
        self.assertIn("no `](crates/a/README.md)` crate-map link", violation)

    def test_member_without_a_readme_links_its_enclosing_crate(self):
        root = self.tree(readme=README + "| [`a-tests`](crates/a/README.md#tests) |\n")
        (root / "Cargo.toml").write_text('[workspace]\nmembers = ["crates/a", "crates/b", "crates/a/tests"]\n')
        for crate in ("crates/a", "crates/b"):
            (root / crate).mkdir(parents=True)
            (root / crate / "README.md").write_text("x")
        (root / "crates/a/tests").mkdir()
        self.assertEqual(root_rules.check(root), [])
        (root / "README.md").write_text("| [`b`](crates/b/README.md) |\n")
        self.assertEqual([v.split(" has ")[0] for v in root_rules.check(root)],
                         ["README.md:1: workspace member crates/a", "README.md:1: workspace member crates/a/tests"])

    def test_claude_md_is_refused(self):
        root = self.tree()
        (root / "crates").mkdir()
        (root / "crates" / "CLAUDE.md").write_text("x")
        [violation] = root_rules.check(root)
        self.assertIn("crates/CLAUDE.md", violation)

    def test_claude_md_symlink_is_refused(self):
        root = self.tree()
        os.symlink("AGENTS.md", root / "CLAUDE.md")
        [violation] = root_rules.check(root)
        self.assertIn("[no-claude-md]", violation)

    def test_skills_link_must_point_at_agents_skills(self):
        for link in (None, "../elsewhere"):
            with self.subTest(link=link):
                [violation] = root_rules.check(self.tree(link=link))
                self.assertIn("[claude-skills-link]", violation)

    def test_no_skills_needs_no_link(self):
        self.assertEqual(root_rules.check(self.tree(skills=False)), [])


if __name__ == "__main__":
    unittest.main()
