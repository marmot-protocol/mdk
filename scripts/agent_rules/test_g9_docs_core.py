import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import g9_docs_core  # noqa: E402

CLEAN_DOC = "# Title\n\nSee `crates/traits/Cargo.toml` and `crates/missing/{a,b}.rs`.\n"


class G9DocsCoreTest(unittest.TestCase):
    def tree(self, files: dict[str, str]) -> Path:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        for rel, text in files.items():
            path = root / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
        return root

    def base(self, **overrides: str) -> dict[str, str]:
        files = {
            "docs/marmot-architecture/overview/page.md": CLEAN_DOC,
            "crates/traits/Cargo.toml": '[package]\nname = "cgka-traits"\n\n[dependencies]\nserde = "1"\n',
            "crates/cgka-engine/Cargo.toml": "[dependencies]\nnostr.workspace = true\n",
            "crates/storage-sqlite/Cargo.toml": "[dependencies]\nrusqlite = \"0\"\n",
        }
        files.update(overrides)
        return files

    def rules(self, root: Path) -> list[str]:
        return [v.rsplit("[", 1)[1].rstrip("]") for v in g9_docs_core.check(root)]

    def test_clean_tree_passes(self):
        self.assertEqual(g9_docs_core.check(self.tree(self.base())), [])

    def test_front_matter_is_allowed(self):
        root = self.tree(self.base(**{"docs/a.md": "---\nupdated: 2026-01-01\n---\n# A\n"}))
        self.assertEqual(g9_docs_core.check(root), [])

    def test_stale_term_flagged_outside_agents_md(self):
        root = self.tree(
            self.base(
                **{
                    "docs/marmot-architecture/x.md": "# X\n\nTBD: retry-deferred peel.\nLegacy whitenoise-rs core.\n",
                    "docs/AGENTS.md": "# Agents\n\nTODO and whitenoise-rs are allowed here.\n",
                }
            )
        )
        self.assertEqual(self.rules(root), ["g9-stale-term", "g9-stale-term"])

    def test_placeholders_flagged_but_mentions_and_commands_allowed(self):
        page = (
            "# X\n\n- TODO\nTBD\nRead it later. TODO: write this.\n"
            "The dependency is a self-flagged TODO (mdk#755).\n"
            "```sh\nrg 'TODO|retry-deferred' docs\n```\n"
        )
        root = self.tree(self.base(**{"docs/marmot-architecture/x.md": page}))
        self.assertEqual([v.split(": ")[0] for v in g9_docs_core.check(root)],
                         ["docs/marmot-architecture/x.md:3", "docs/marmot-architecture/x.md:4",
                          "docs/marmot-architecture/x.md:5"])

    def test_new_plan_doc_flagged_but_legacy_allowed(self):
        root = self.tree(
            self.base(
                **{
                    "docs/marmot-architecture/convergence-reliability-plan.md": "# Ledger\n",
                    "docs/marmot-architecture/further-context/rollout-plan.md": "# Plan\n",
                    "docs/release/0.1-plan.md": "# Frozen\n",
                }
            )
        )
        self.assertEqual(self.rules(root), ["g9-plan-doc"])

    def test_nostr_dependency_in_boundary_crate_flagged(self):
        root = self.tree(
            self.base(
                **{
                    "crates/traits/Cargo.toml": '[target.\'cfg(unix)\'.dependencies]\nnostr = "0.40"\n',
                    "crates/cgka-engine/Cargo.toml": "[dependencies]\nsdk = { package = \"nostr-sdk\", version = \"0.40\" }\n",
                }
            )
        )
        self.assertEqual(sorted(self.rules(root)), ["g9-transport-boundary", "g9-transport-boundary"])

    def test_dev_dependency_on_nostr_sdk_allowed(self):
        root = self.tree(
            self.base(**{"crates/cgka-engine/Cargo.toml": '[dev-dependencies]\nnostr-sdk = "0.40"\n'})
        )
        self.assertEqual(g9_docs_core.check(root), [])

    def test_page_missing_from_index_flagged(self):
        root = self.tree(
            self.base(
                **{
                    "docs/marmot-architecture/index.md": "- [Page](./overview/page.md)\n",
                    "docs/marmot-architecture/further-context/orphan.md": "# Orphan\n",
                    "docs/marmot-architecture/AGENTS.md": "# Agents\n",
                }
            )
        )
        violations = g9_docs_core.check(root)
        self.assertEqual(len(violations), 1)
        self.assertIn("orphan.md", violations[0])
        self.assertIn("[g9-index-coverage]", violations[0])

    def test_page_listed_by_a_linked_section_readme_or_its_map_is_covered(self):
        root = self.tree(
            self.base(
                **{
                    "docs/marmot-architecture/index.md": "- [Page](./overview/page.md)\n- [Review](review/README.md)\n",
                    "docs/marmot-architecture/review/README.md": "- [Map](00-map.md) and the pages it links\n",
                    "docs/marmot-architecture/review/00-map.md": "- [Part](part.md) [Other](../further-context/x.md)\n",
                    "docs/marmot-architecture/review/part.md": "# Part\n",
                    "docs/marmot-architecture/review/orphan.md": "# Orphan\n",
                    "docs/marmot-architecture/further-context/x.md": "# Linked only from a section map\n",
                }
            )
        )
        self.assertEqual(sorted(v.split(":")[0] for v in g9_docs_core.check(root)),
                         ["docs/marmot-architecture/further-context/x.md",
                          "docs/marmot-architecture/review/orphan.md"])

    def release_tree(self, **overrides: str) -> Path:
        files = self.base(
            **{
                "docs/release/0.10.1.md": "# Old, unpaired\n",
                "docs/release/0.11.0.md": "See [guide](../integration/0.11.0.md).\n",
                "docs/integration/0.11.0.md": "See [notes](../release/0.11.0.md).\n",
                "docs/integration/README.md": "| [0.11.0 integration](0.11.0.md) |\n",
            }
        )
        files.update(overrides)
        return self.tree(files)

    def test_release_pairing_clean_and_pre_0_10_2_exempt(self):
        self.assertEqual(g9_docs_core.check(self.release_tree()), [])

    def test_release_without_guide_or_links_flagged(self):
        root = self.release_tree(
            **{
                "docs/release/0.12.0.md": "# No guide\n",
                "docs/integration/0.11.0.md": "# Missing back link\n",
                "docs/integration/README.md": "# Empty index\n",
            }
        )
        violations = g9_docs_core.check(root)
        self.assertEqual(self.rules(root), ["g9-release-pairing"] * 3)
        self.assertTrue(any("missing docs/integration/0.12.0.md" in v for v in violations))
        self.assertTrue(any("does not link ../release/0.11.0.md" in v for v in violations))
        self.assertTrue(any("no entry for 0.11.0.md" in v for v in violations))


if __name__ == "__main__":
    unittest.main()
