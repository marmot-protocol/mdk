import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import g10_docs_context as rule  # noqa: E402

FC = "docs/marmot-architecture/further-context"


class G10DocsContextTest(unittest.TestCase):
    def tree(self, files: dict[str, str]) -> Path:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        for rel, text in files.items():
            path = root / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
        return root

    def test_clean_tree_passes(self):
        root = self.tree({
            f"{FC}/account-recovery.md": "# x\n",
            "docs/marmot-architecture/review/README.md": "See [sizes](e-transport.md).\n",
            "docs/marmot-architecture/review/e-transport.md": "# sizes\n",
            "docs/marmot-architecture/overview/a.md": "[r](../further-context/account-recovery.md#decisions)\n",
            "crates/x/src/lib.rs": "//! See `docs/marmot-architecture/review/e-transport.md`, section 2.\n",
            "crates/y/README.md": "Old: https://github.com/o/r/blob/9489bb091/docs/marmot-architecture/"
                                  "further-context/gone.md\n",
            ".agents/skills/s/review/notes.md": "see skills/review/other.md\n",
        })
        self.assertEqual(rule.check(root), [])

    def test_code_comment_to_missing_page_is_flagged(self):
        root = self.tree({
            "crates/x/src/lib.rs": "/// per `docs/marmot-architecture/further-context/cgka-engine-design.md`\n",
        })
        problems = rule.check(root)
        self.assertEqual(problems, [
            "crates/x/src/lib.rs:1: reference to missing further-context/cgka-engine-design.md [g10-dead-doc-ref]"
        ])

    def test_relative_link_inside_docs_to_missing_page_is_flagged(self):
        root = self.tree({"docs/marmot-architecture/index.md": "[m](./review/00-system-map.md)\n"})
        problems = rule.check(root)
        self.assertEqual(len(problems), 1)
        self.assertIn("review/00-system-map.md", problems[0])

    def test_line_number_citation_is_flagged(self):
        root = self.tree({
            f"{FC}/capability-negotiation.md": "# x\n",
            "crates/x/src/lib.rs": "// docs/marmot-architecture/further-context/capability-negotiation.md:12-20\n",
        })
        problems = rule.check(root)
        self.assertEqual(len(problems), 1)
        self.assertIn("line-number citation", problems[0])


if __name__ == "__main__":
    unittest.main()
