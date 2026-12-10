import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import markdown_links  # noqa: E402


class MarkdownLinksTest(unittest.TestCase):
    def tree(self, files: dict[str, str]) -> Path:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        for name, body in files.items():
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(body)
        return root

    def test_resolving_links_and_anchors_pass(self):
        root = self.tree({
            "a.md": "[b](sub/b.md#the-code-path) [self](#top) [web](https://x.y/z.md)\n# Top\n",
            "sub/b.md": "## The `code` path\n",
        })
        self.assertEqual(markdown_links.check(root), [])

    def test_percent_encoded_path_and_heading_resolve(self):
        root = self.tree({"a.md": "[b](a%20guide.md#caf%C3%A9)\n", "a guide.md": "# Café\n"})
        self.assertEqual(markdown_links.check(root), [])

    def test_parser_input_does_not_need_to_resolve_links(self):
        root = self.tree({"crates/marmot-markdown/tests/golden/input.md": "[link](absent.md)\n"})
        self.assertEqual(markdown_links.check(root), [])

    def test_missing_file_is_flagged(self):
        root = self.tree({"a.md": "see [gone](crates/x/src/moved.rs)\n"})
        [violation] = markdown_links.check(root)
        self.assertIn("a.md:1: broken link target crates/x/src/moved.rs", violation)

    def test_missing_anchor_is_flagged(self):
        root = self.tree({"a.md": "[b](b.md#renamed)\n", "b.md": "# Original\n"})
        [violation] = markdown_links.check(root)
        self.assertIn("missing anchor b.md#renamed", violation)

    def test_links_in_code_fences_and_spans_are_ignored(self):
        root = self.tree({"a.md": "```\n[x](nope.md)\n```\n`[y](nope.md)`\n"})
        self.assertEqual(markdown_links.check(root), [])

    def test_duplicate_headings_get_numbered_slugs(self):
        root = self.tree({"a.md": "[two](#notes-1)\n## Notes\n## Notes\n"})
        self.assertEqual(markdown_links.check(root), [])

    def test_angle_brackets_inside_code_spans_stay_in_the_slug(self):
        root = self.tree({
            "a.md": "[holds](#1-what-engines-holds) [tag](#a-b) [id](#MyAnchor)\n## 1. What `Engine<S>` holds\n"
            "## a <em>b</em>\n<a id=\"MyAnchor\"></a>\n",
        })
        self.assertEqual(markdown_links.check(root), [])


if __name__ == "__main__":
    unittest.main()
