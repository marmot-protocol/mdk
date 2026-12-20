#!/usr/bin/env python3
"""Unit tests for scripts/morning_digest.py."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
import sys
import unittest

SCRIPTS_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPTS_DIR.parent
sys.path.insert(0, str(SCRIPTS_DIR))

import morning_digest as md  # noqa: E402


class MorningDigestTest(unittest.TestCase):
    def setUp(self) -> None:
        self.now = datetime(2026, 12, 20, 14, 0, 0, tzinfo=timezone.utc)

    def test_ecosystem_repos_match_product_constitution(self) -> None:
        constitution = (REPO_ROOT / "docs" / "product-constitution.md").read_text(encoding="utf-8")
        for spec in md.ECOSYSTEM_REPOS:
            self.assertIn(
                spec.slug,
                constitution,
                f"ECOSYSTEM_REPOS entry {spec.slug!r} missing from docs/product-constitution.md",
            )

    def test_parse_mdk_metrics_valid_and_malformed(self) -> None:
        body = (
            "## Summary\nFixes flake.\n\n"
            '<!-- mdk-metrics: {"tier":"0a","build_secs":42,"test_secs":88,"review_rounds":2,"review_secs":65,"total_secs":240} -->\n'
        )
        parsed = md.parse_mdk_metrics(body)
        self.assertEqual(
            parsed,
            {
                "tier": "0a",
                "build_secs": 42.0,
                "test_secs": 88.0,
                "review_rounds": 2,
                "review_secs": 65.0,
                "total_secs": 240.0,
            },
        )

        # Canonical template in gh-create-pr/SKILL.md must parse cleanly.
        skill_text = (REPO_ROOT / ".agents" / "skills" / "gh-create-pr" / "SKILL.md").read_text(encoding="utf-8")
        from_skill = md.parse_mdk_metrics(skill_text)
        self.assertEqual(from_skill, {"tier": "0a", "review_rounds": 1})

        # Malformed JSON or unknown/negative fields should degrade cleanly.
        self.assertIsNone(md.parse_mdk_metrics("<!-- mdk-metrics: {not json} -->"))
        self.assertIsNone(md.parse_mdk_metrics("no metrics here"))
        partial = md.parse_mdk_metrics(
            '<!-- mdk-metrics: {"tier":"invalid","build_secs":-5,"total_secs":true,"review_rounds":1} -->'
        )
        self.assertEqual(partial, {"review_rounds": 1})

    def test_revert_and_rc_bump_detection(self) -> None:
        self.assertTrue(md.is_revert_pr('Revert "feat: foo"', []))
        self.assertTrue(md.is_revert_pr("revert: undo bad commit", []))
        self.assertTrue(md.is_revert_pr("Back out change", ["Revert"]))
        self.assertFalse(md.is_revert_pr("feat: add revertable draft", ["bug"]))

        self.assertTrue(md.is_rc_bump_pr("chore: bump MDK to 0.25.0-rc.1"))
        self.assertTrue(md.is_rc_bump_pr("Update MarmotKit 0.24.0-rc.5"))
        self.assertTrue(md.is_rc_bump_pr("marmot-c upgrade to 0.24.0"))
        self.assertFalse(md.is_rc_bump_pr("fix: show unread badge on archive"))

    def test_summarize_flake_feed_windows_and_loc_delta(self) -> None:
        feed = {
            "schema_version": 1,
            "runs": [
                {
                    "run_id": "old-run",
                    "created_at": "2026-12-10T10:00:00Z",  # >7d ago
                    "complete": True,
                    "duration_secs": 900,
                    "rust_lines": {"other": 700000, "test": 600000},
                },
                {
                    "run_id": "week-start",
                    "created_at": "2026-12-15T10:00:00Z",
                    "complete": True,
                    "duration_secs": 1200,
                    "step_durations": {"fast-ci": 400, "workspace-nextest": 700},
                    "rust_lines": {"other": 790000, "test": 620000},
                },
                {
                    "run_id": "recent-fail",
                    "created_at": "2026-12-20T12:00:00Z",
                    "complete": False,
                    "duration_secs": 1000,
                    "failed_step": "workspace-nextest",
                    "step_durations": {"fast-ci": 380, "workspace-nextest": 590},
                    "rust_lines": {"other": 791500, "test": 624000},
                    "outcomes": {
                        "marmot-app\ttests::foo": {
                            "classname": "marmot-app",
                            "name": "tests::foo",
                            "failed": 2,
                        }
                    },
                },
                {
                    "run_id": "recent-green",
                    "created_at": "2026-12-20T13:00:00Z",
                    "complete": True,
                    "duration_secs": 1100,
                    "step_durations": {"fast-ci": 360, "workspace-nextest": 610},
                    "rust_lines": {"other": 792000, "test": 624500},
                },
            ],
        }
        summary = md.summarize_flake_feed(feed, self.now)
        self.assertEqual(summary["total_recorded_runs"], 4)

        w24 = summary["window_24h"]
        self.assertEqual(w24["total_runs"], 2)
        self.assertEqual(w24["green_runs"], 1)
        self.assertEqual(w24["green_pct"], 50.0)
        self.assertEqual(w24["p50_duration_secs"], 1050.0)
        self.assertEqual(w24["step_p50_secs"]["fast-ci"], 370.0)
        self.assertEqual(w24["failed_steps"], [("workspace-nextest", 1)])
        self.assertEqual(w24["recurring_failures"], [("marmot-app::tests::foo", 1)])

        w7 = summary["window_7d"]
        self.assertEqual(w7["total_runs"], 3)
        self.assertEqual(w7["green_runs"], 2)

        loc = summary["rust_loc"]
        self.assertIsNotNone(loc)
        assert loc is not None
        self.assertEqual(loc["total"], 792000 + 624500)
        self.assertEqual(loc["delta_7d_other"], 2000)
        self.assertEqual(loc["delta_7d_test"], 4500)
        self.assertEqual(loc["delta_7d_total"], 6500)

    def test_summarize_mdk_merged_prs(self) -> None:
        prs = [
            {
                "number": 1,
                "title": "fix: fast bug",
                "mergedAt": "2026-12-20T12:00:00Z",
                "additions": 30,
                "deletions": 10,
                "labels": {"nodes": []},
                "body": '<!-- mdk-metrics: {"tier":"0a","build_secs":20,"test_secs":40,"review_secs":35,"total_secs":120,"review_rounds":1} -->',
            },
            {
                "number": 2,
                "title": 'Revert "bad change"',
                "mergedAt": "2026-12-20T10:00:00Z",
                "additions": 5,
                "deletions": 25,
                "labels": {"nodes": [{"name": "revert"}]},
                "body": "",
            },
            {
                "number": 3,
                "title": "feat: older week pr",
                "mergedAt": "2026-12-16T10:00:00Z",
                "additions": 100,
                "deletions": 40,
                "labels": {"nodes": []},
                "body": '<!-- mdk-metrics: {"tier":"1","build_secs":60,"test_secs":80,"review_secs":null,"total_secs":300,"review_rounds":3} -->',
            },
        ]
        vel = md.summarize_mdk_merged_prs(prs, self.now)
        v24 = vel["window_24h"]
        self.assertEqual(v24["merged_count"], 2)
        self.assertEqual(v24["by_tier"], {"0a": 1, "0b": 0, "1": 0, "untagged": 1})
        self.assertEqual(v24["revert_count"], 1)
        self.assertEqual(v24["revert_pct"], 50.0)
        self.assertEqual(v24["net_loc"], 0)
        self.assertEqual(v24["p50_build_secs"], 20.0)
        self.assertEqual(v24["p50_test_secs"], 40.0)
        self.assertEqual(v24["p50_review_secs"], 35.0)
        self.assertEqual(v24["p50_total_secs"], 120.0)

        v7 = vel["window_7d"]
        self.assertEqual(v7["merged_count"], 3)
        self.assertEqual(v7["by_tier"], {"0a": 1, "0b": 0, "1": 1, "untagged": 1})
        self.assertEqual(v7["p50_build_secs"], 40.0)
        self.assertEqual(v7["p50_test_secs"], 60.0)
        self.assertEqual(v7["p50_review_secs"], 35.0)
        self.assertEqual(v7["p50_total_secs"], 210.0)
        self.assertEqual(v7["p50_review_rounds"], 2.0)
        self.assertEqual(v7["measured_counts"]["review_secs"], 1)

    def test_overall_status_and_render_markdown(self) -> None:
        git_meta = {
            "tree_state": {"state": "green", "reason": "ok", "updated_at": "2026-12-20T10:00:00Z"},
            "canary_branch": {"master_sha": "abc123456", "canary_sha": "abc123456", "lag_commits": 0, "canary_age_hours": 0.5},
            "canary_telemetry": md.summarize_flake_feed({"runs": []}, self.now),
            "latest_rc": {"version": "0.24.0-rc.5", "date": "2026-12-17", "impact": "minor", "source_sha": "1a8faa788", "commits_on_canary_since_rc": 12},
        }
        status, _ = md.compute_overall_status(git_meta, None)
        self.assertEqual(status, "GREEN")

        git_meta_red = dict(git_meta, tree_state={"state": "red", "reason": "meltdown", "updated_at": "2026-12-20T11:00:00Z"})
        status_red, _ = md.compute_overall_status(git_meta_red, None)
        self.assertEqual(status_red, "RED")

        rendered = md.render_markdown(
            {
                "generated_at": "2026-12-20T14:00:00Z",
                "git": git_meta,
                "github": None,
                "warnings": [],
            }
        )
        self.assertIn("# MDK Morning Digest — 2026-12-20", rendered)
        self.assertIn("**Overall Status: `GREEN`**", rendered)
        self.assertIn("0.24.0-rc.5", rendered)

    def test_invalid_now_cli_exits_2(self) -> None:
        self.assertEqual(md.main(["--now", "not-a-timestamp", "--skip-github"]), 2)


if __name__ == "__main__":
    unittest.main()
