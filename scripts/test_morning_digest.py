#!/usr/bin/env python3
"""Unit tests for scripts/morning_digest.py."""

from __future__ import annotations

from datetime import datetime, timezone
import os
from pathlib import Path
import re
import sys
import tempfile
import unittest
from unittest import mock

SCRIPTS_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPTS_DIR.parent
sys.path.insert(0, str(SCRIPTS_DIR))

import morning_digest as md  # noqa: E402


class MorningDigestTest(unittest.TestCase):
    def setUp(self) -> None:
        self.now = datetime(2026, 12, 20, 14, 0, 0, tzinfo=timezone.utc)

    def test_ecosystem_repos_match_product_constitution_bidirectionally(self) -> None:
        constitution = (REPO_ROOT / "docs" / "product-constitution.md").read_text(encoding="utf-8")
        section_match = re.search(r"^## 5\. Ecosystem Repo Map\b(.*?)(?:^## |\Z)", constitution, re.MULTILINE | re.DOTALL)
        self.assertIsNotNone(section_match, "Section 5 Ecosystem Repo Map missing from docs/product-constitution.md")
        assert section_match is not None
        section_slugs = set(re.findall(r"`(marmot-protocol/[a-zA-Z0-9_.-]+)`", section_match.group(1)))
        configured_slugs = {spec.slug for spec in md.ECOSYSTEM_REPOS}
        self.assertEqual(
            configured_slugs,
            section_slugs,
            "ECOSYSTEM_REPOS in scripts/morning_digest.py drifted from docs/product-constitution.md §5",
        )

    def test_parse_mdk_metrics_valid_skill_example_and_malformed(self) -> None:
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

        # The template that agents copy must parse cleanly with a valid tier.
        rules_text = (REPO_ROOT / ".agents" / "gh-create-pr.md").read_text(encoding="utf-8")
        from_rules = md.parse_mdk_metrics(rules_text)
        self.assertIsNotNone(from_rules)
        assert from_rules is not None
        self.assertIn(from_rules.get("tier"), md.KNOWN_TIERS)

        # Malformed JSON or invalid/negative/boolean fields degrade cleanly.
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
        self.assertTrue(md.is_rc_bump_pr("marmot-c upgrade to v0.24.0"))
        self.assertFalse(md.is_rc_bump_pr("fix: update chat list after mdk sync"))
        self.assertFalse(md.is_rc_bump_pr("fix: show unread badge on archive"))

    def test_summarize_flake_feed_windows_loc_and_malformed_entries(self) -> None:
        feed = {
            "schema_version": 1,
            "runs": [
                None,
                "corrupted-entry",
                42,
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
        warnings: list[str] = []
        summary = md.summarize_flake_feed(feed, self.now, warnings=warnings)
        self.assertEqual(summary["total_recorded_runs"], 4)
        self.assertEqual(summary["malformed_entries"], 3)
        self.assertTrue(any("3 malformed" in w for w in warnings))

        w24 = summary["window_24h"]
        self.assertEqual(w24["total_runs"], 2)
        self.assertEqual(w24["green_runs"], 1)
        self.assertEqual(w24["green_pct"], 50.0)
        self.assertEqual(w24["p50_duration_secs"], 1050.0)
        self.assertEqual(w24["step_p50_secs"]["fast-ci"], 370.0)
        self.assertEqual(w24["failed_steps"], [("workspace-nextest", 1)])
        self.assertEqual(w24["failing_tests"], [("marmot-app::tests::foo", 1)])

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

    def test_digest_shows_failed_steps_alongside_failing_tests(self) -> None:
        run = {"created_at": "2026-12-20T12:00:00Z", "complete": False}
        runs = [
            dict(run, failed_step="android-check"),
            dict(run, failed_step="workspace-nextest", outcomes={"tests::retry": {"failed": 1}}),
        ]
        git = {
            "tree_state": {"state": "green"},
            "canary_branch": {"lag_commits": 0},
            "canary_telemetry": md.summarize_flake_feed({"runs": runs}, self.now),
        }
        rendered = md.render_markdown({"generated_at": self.now.isoformat(), "git": git})
        summary, details = rendered.split("## 1. Canary", 1)
        self.assertIn("android-check", summary)
        self.assertIn("tests::retry", summary)
        self.assertIn("`android-check` — failed in 1 run", details)
        self.assertIn("workspace-nextest", details)
        self.assertIn("tests::retry", details)

    def test_overall_status_fails_closed_when_inputs_missing_or_warned(self) -> None:
        base_git = {
            "tree_state": {"state": "green", "reason": "ok", "updated_at": "2026-12-20T10:00:00Z"},
            "canary_branch": {"master_sha": "abc123456", "canary_sha": "abc123456", "lag_commits": 0, "canary_age_hours": 0.5},
            "canary_telemetry": md.summarize_flake_feed({"runs": []}, self.now),
            "latest_rc": {"version": "0.24.0-rc.5", "date": "2026-12-17", "impact": "minor", "source_sha": "1a8faa788", "commits_on_canary_since_rc": 12},
        }
        status, green_reasons = md.compute_overall_status(base_git, None, [])
        self.assertEqual(status, "GREEN")
        self.assertTrue(any("GitHub checks skipped" in r for r in green_reasons))

        # Non-test Canary step failure (empty outcomes) must report YELLOW, not GREEN.
        step_fail_feed = {
            "runs": [
                {
                    "run_id": "canary-step-fail",
                    "created_at": "2026-12-20T12:00:00Z",
                    "complete": False,
                    "failed_step": "fast-ci",
                    "outcomes": {},
                }
            ]
        }
        step_fail_git = dict(base_git, canary_telemetry=md.summarize_flake_feed(step_fail_feed, self.now))
        st_step_fail, step_reasons = md.compute_overall_status(step_fail_git, None, [])
        self.assertEqual(st_step_fail, "YELLOW")
        self.assertTrue(any("fast-ci" in r for r in step_reasons))

        # Missing tree_state must never report GREEN.
        missing_tree = dict(base_git, tree_state=None)
        st_missing_tree, reasons_tree = md.compute_overall_status(missing_tree, None, [])
        self.assertEqual(st_missing_tree, "UNKNOWN")
        self.assertTrue(any("tree-state" in r for r in reasons_tree))

        # Missing canary lag must never report GREEN.
        missing_lag = dict(base_git, canary_branch={"master_sha": None, "canary_sha": None, "lag_commits": None})
        st_missing_lag, _ = md.compute_overall_status(missing_lag, None, [])
        self.assertEqual(st_missing_lag, "UNKNOWN")

        # Collector warnings (e.g., failed gh auth) must never report GREEN.
        st_warn, _ = md.compute_overall_status(base_git, None, ["GitHub query failed"])
        self.assertEqual(st_warn, "UNKNOWN")

        # Red tree-state takes precedence over warnings.
        red_git = dict(base_git, tree_state={"state": "red", "reason": "meltdown", "updated_at": "2026-12-20T11:00:00Z"})
        st_red, _ = md.compute_overall_status(red_git, None, ["some warning"])
        self.assertEqual(st_red, "RED")

        # Offline regression: empty tempdir isolated via GIT_CEILING_DIRECTORIES emits warnings and UNKNOWN status.
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.dict(os.environ, {"GIT_CEILING_DIRECTORIES": str(Path(tmp).resolve().parent)}):
                report = md.build_report(
                    Path(tmp),
                    fetch=False,
                    skip_github=True,
                    now=self.now,
                    proposals_file=Path(tmp) / "none.jsonl",
                )
            rendered = md.render_markdown(report)
            self.assertIn("**Overall Status: `UNKNOWN`**", rendered)
            self.assertTrue(any("origin/master" in w for w in report["warnings"]))
            self.assertTrue(any("origin/canary" in w for w in report["warnings"]))

    def test_pagination_and_truncation_disclosure_for_over_30_items(self) -> None:
        # Simulate 35 tracking issues (10 active + 25 stale) across 2 GraphQL pages,
        # plus 40 action items and 35 stale open PRs so >30 items are never silently dropped.
        tracking_page_1 = [
            {
                "number": 100 + i,
                "title": f"Active tracking {i}",
                "updatedAt": "2026-12-19T12:00:00Z",
                "url": f"https://example.invalid/issues/{100 + i}",
            }
            for i in range(10)
        ] + [
            {
                "number": 200 + i,
                "title": f"Stale tracking {i}",
                "updatedAt": "2026-11-01T12:00:00Z",
                "url": f"https://example.invalid/issues/{200 + i}",
            }
            for i in range(15)
        ]
        tracking_page_2 = [
            {
                "number": 300 + i,
                "title": f"Older stale tracking {i}",
                "updatedAt": "2026-10-01T12:00:00Z",
                "url": f"https://example.invalid/issues/{300 + i}",
            }
            for i in range(10)
        ]
        action_nodes = [
            {
                "number": 400 + i,
                "title": f"Proposal {i}",
                "updatedAt": "2026-12-19T10:00:00Z",
                "url": f"https://example.invalid/issues/{400 + i}",
                "repository": {"nameWithOwner": "marmot-protocol/mdk"},
                "labels": {"nodes": [{"name": "tier-0b"}]},
            }
            for i in range(40)
        ]
        stale_prs = [
            {
                "number": 500 + i,
                "title": f"Old PR {i}",
                "createdAt": "2026-12-10T10:00:00Z",
                "updatedAt": "2026-12-15T10:00:00Z",
                "url": f"https://example.invalid/pull/{500 + i}",
                "reviewDecision": None,
                "labels": {"nodes": []},
            }
            for i in range(35)
        ]

        changes_req_prs = [
            {
                "number": 600 + i,
                "title": f"Changes requested PR {i}",
                "createdAt": "2026-12-20T10:00:00Z",
                "updatedAt": "2026-12-20T12:00:00Z",
                "url": f"https://example.invalid/pull/{600 + i}",
                "reviewDecision": "CHANGES_REQUESTED",
                "labels": {"nodes": []},
            }
            for i in range(50)
        ]

        def fake_graphql(query: str, variables: dict[str, object] | None = None) -> dict[str, object]:
            q_var = str((variables or {}).get("q") or "")
            cursor = (variables or {}).get("cursor")
            if "r0_repo:" in query:
                out: dict[str, object] = {"mdk_o24": {"issueCount": 1}, "mdk_c24": {"issueCount": 2}}
                for idx in range(len(md.ECOSYSTEM_REPOS)):
                    out[f"r{idx}_repo"] = {
                        "openIssues": {"totalCount": 5},
                        # Downstream repo 1 has >50 open PRs -> informational note, not warning.
                        "openPrs": {"totalCount": 55 if idx == 1 else 1, "nodes": []},
                    }
                    out[f"r{idx}_m24"] = {"issueCount": 0}
                    out[f"r{idx}_m7d"] = {"issueCount": 0}
                    out[f"r{idx}_o7d"] = {"issueCount": 0}
                    out[f"r{idx}_c7d"] = {"issueCount": 0}
                return out
            if "is:pr is:merged" in q_var:
                return {"search": {"issueCount": 0, "pageInfo": {"hasNextPage": False, "endCursor": None}, "nodes": []}}
            if "org:marmot-protocol is:open" in q_var:
                return {
                    "search": {
                        "issueCount": 40,
                        "pageInfo": {"hasNextPage": False, "endCursor": None},
                        "nodes": action_nodes,
                    }
                }
            if "label:tracking-issue" in q_var:
                if cursor is None:
                    return {
                        "search": {
                            "issueCount": 35,
                            "pageInfo": {"hasNextPage": True, "endCursor": "page2"},
                            "nodes": tracking_page_1,
                        }
                    }
                return {
                    "search": {
                        "issueCount": 35,
                        "pageInfo": {"hasNextPage": False, "endCursor": None},
                        "nodes": tracking_page_2,
                    }
                }
            if "changesRequested:" in query:
                return {
                    "changesRequested": {"issueCount": 60, "nodes": changes_req_prs},
                    "staleOpen": {"issueCount": 35, "nodes": stale_prs},
                }
            raise AssertionError(f"unexpected query: {query[:80]}")

        warnings: list[str] = []
        notes: list[str] = []
        with mock.patch.object(md, "_gh_graphql", side_effect=fake_graphql):
            gh_data = md.collect_github_data(self.now, warnings, notes=notes)

        self.assertEqual(warnings, [])
        self.assertTrue(any("sampled most recent 50 PRs" in n for n in notes))

        aq = gh_data["action_queue"]
        self.assertEqual(len(aq["active_tracking_issues"]), 10)
        self.assertEqual(len(aq["stale_tracking_issues"]), 25)
        self.assertEqual(len(aq["labeled_items"]), 40)
        self.assertTrue(aq["mdk_attention_truncated"])
        self.assertEqual(aq["mdk_attention_changes_requested_total"], 60)
        self.assertEqual(aq["mdk_attention_stale_total"], 35)
        self.assertEqual(aq["mdk_attention_total"], 85)

        rendered = md.render_markdown(
            {
                "generated_at": "2026-12-20T14:00:00Z",
                "git": {
                    "tree_state": {"state": "green", "reason": "ok", "updated_at": "2026-12-20T10:00:00Z"},
                    "canary_branch": {"master_sha": "abc123456", "canary_sha": "abc123456", "lag_commits": 0},
                    "canary_telemetry": md.summarize_flake_feed({"runs": []}, self.now),
                    "latest_rc": None,
                },
                "github": gh_data,
                "notes": notes,
                "warnings": warnings,
            }
        )
        self.assertIn("**Overall Status: `GREEN`**", rendered)
        self.assertIn("showing 15 of 40 matching item(s)", rendered)
        self.assertIn("showing 10 of at least 85 matching open PR(s) (60 changes-requested, 35 stale >48h)", rendered)
        self.assertIn("Untouched >14d (25):", rendered)
        self.assertIn("(+17 more)", rendered)
        self.assertIn("## Collector Notes", rendered)

    def test_null_review_decision_truncated_action_queue_and_failed_queries(self) -> None:
        # 1. PRs returned by changesRequested with reviewDecision=None (0-required-approvals)
        #    must stay in mdk_attention_prs (both young unlabeled and overlapping stale).
        young_cr_pr = {
            "number": 901,
            "title": "Young PR with null reviewDecision",
            "createdAt": "2026-12-20T12:00:00Z",
            "updatedAt": "2026-12-20T13:00:00Z",
            "url": "https://example.invalid/pull/901",
            "reviewDecision": None,
            "labels": {"nodes": []},
        }
        overlap_pr = {
            "number": 902,
            "title": "Stale PR also in changesRequested with null reviewDecision",
            "createdAt": "2026-12-15T12:00:00Z",
            "updatedAt": "2026-12-19T12:00:00Z",
            "url": "https://example.invalid/pull/902",
            "reviewDecision": None,
            "labels": {"nodes": []},
        }

        advisory = {"state": "CHANGES_REQUESTED", "author": {"login": "Datawav"}}
        human = {"state": "CHANGES_REQUESTED", "author": {"login": "teammate"}}
        reviews = [
            {"totalCount": 2, "nodes": [advisory, dict(human, state="APPROVED")]},
            {"totalCount": 2, "nodes": [advisory, human]},
            {"totalCount": 2, "nodes": [advisory]},
            {"totalCount": 2, "nodes": [advisory, dict(human, author=None)]},
        ]
        reviewed = [dict(young_cr_pr, number=i, latestOpinionatedReviews=r) for i, r in enumerate(reviews, 903)]

        # 2. Truncated action-queue (201 matches, 200 sampled with no urgent label) -> UNKNOWN.
        def fake_graphql_truncated(query: str, variables: dict[str, object] | None = None) -> dict[str, object]:
            q_var = str((variables or {}).get("q") or "")
            if "r0_repo:" in query:
                out: dict[str, object] = {"mdk_o24": {"issueCount": 0}, "mdk_c24": {"issueCount": 0}}
                for idx in range(len(md.ECOSYSTEM_REPOS)):
                    out[f"r{idx}_repo"] = {"openIssues": {"totalCount": 0}, "openPrs": {"totalCount": 0, "nodes": []}}
                    out[f"r{idx}_m24"] = {"issueCount": 0}
                    out[f"r{idx}_m7d"] = {"issueCount": 0}
                    out[f"r{idx}_o7d"] = {"issueCount": 0}
                    out[f"r{idx}_c7d"] = {"issueCount": 0}
                return out
            if "is:pr is:merged" in q_var or "label:tracking-issue" in q_var:
                return {"search": {"issueCount": 0, "pageInfo": {"hasNextPage": False, "endCursor": None}, "nodes": []}}
            if "org:marmot-protocol is:open" in q_var:
                return {
                    "search": {
                        "issueCount": 201,
                        "pageInfo": {"hasNextPage": False, "endCursor": None},
                        "nodes": [
                            {
                                "number": 1000 + i,
                                "title": f"Tier 0b proposal {i}",
                                "updatedAt": "2026-12-20T10:00:00Z",
                                "url": f"https://example.invalid/issues/{1000 + i}",
                                "repository": {"nameWithOwner": "marmot-protocol/mdk"},
                                "labels": {"nodes": [{"name": "tier-0b"}]},
                            }
                            for i in range(200)
                        ],
                    }
                }
            if "changesRequested:" in query:
                return {
                    "changesRequested": {"issueCount": 6, "nodes": [young_cr_pr, overlap_pr, *reviewed]},
                    "staleOpen": {"issueCount": 1, "nodes": [overlap_pr]},
                }
            raise AssertionError(f"unexpected query: {query[:80]}")

        warnings: list[str] = []
        notes: list[str] = []
        with mock.patch.object(md, "_gh_graphql", side_effect=fake_graphql_truncated):
            gh_data = md.collect_github_data(self.now, warnings, notes=notes)

        attn_by_num = {pr["number"]: pr for pr in gh_data["action_queue"]["mdk_attention_prs"]}
        self.assertEqual(set(attn_by_num), {901, 902, 903, 904, 905, 906})
        self.assertEqual(attn_by_num[903]["reasons"], ["datawav_advisory"])
        for number in (904, 905, 906):
            self.assertEqual(attn_by_num[number]["reasons"], ["changes_requested"])
        self.assertIn("changes_requested", attn_by_num[901]["reasons"])
        self.assertIn("changes_requested", attn_by_num[902]["reasons"])
        self.assertTrue(any(r.startswith("open_") for r in attn_by_num[902]["reasons"]))

        clean_git = {
            "tree_state": {"state": "green", "reason": "ok", "updated_at": "2026-12-20T10:00:00Z"},
            "canary_branch": {"master_sha": "abc123456", "canary_sha": "abc123456", "lag_commits": 0},
            "canary_telemetry": md.summarize_flake_feed({"runs": []}, self.now),
            "latest_rc": None,
        }
        st_trunc, trunc_reasons = md.compute_overall_status(clean_git, gh_data, warnings)
        self.assertEqual(st_trunc, "UNKNOWN")
        self.assertTrue(any("truncated" in r for r in trunc_reasons))

        # Truncated WITH an observed urgent item still reports YELLOW (preserving known findings).
        gh_data["action_queue"]["labeled_items"][0]["labels"] = ["escalation"]
        st_urgent, _ = md.compute_overall_status(clean_git, gh_data, warnings)
        self.assertEqual(st_urgent, "YELLOW")

        # 3. Failed GitHub queries must render Unavailable instead of "None open." / "None."
        fail_warnings: list[str] = []
        with mock.patch.object(md, "_gh_graphql", return_value=None):
            failed_gh = md.collect_github_data(self.now, fail_warnings, notes=[])
        rendered_failed = md.render_markdown(
            {
                "generated_at": "2026-12-20T14:00:00Z",
                "git": clean_git,
                "github": failed_gh,
                "notes": [],
                "warnings": fail_warnings,
            }
        )
        self.assertIn("**Overall Status: `UNKNOWN`**", rendered_failed)
        self.assertIn("Unavailable (GitHub action-queue query failed).", rendered_failed)
        self.assertIn("Unavailable (GitHub ecosystem pulse query failed).", rendered_failed)
        self.assertIn("Unavailable (GitHub MDK attention-PR query failed).", rendered_failed)
        self.assertIn("Unavailable (GitHub tracking-issues query failed).", rendered_failed)
        self.assertNotIn("- None open.", rendered_failed)

    def test_load_and_render_private_tier0b_proposals(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp) / "does-not-exist.jsonl"
            notes: list[str] = []
            self.assertEqual(md.load_tier0b_proposals(missing, notes=notes), [])
            self.assertEqual(notes, [])

            prop_file = Path(tmp) / "tier0b-proposals.jsonl"
            prop_file.write_bytes(
                b"\n".join(
                    [
                        b"not valid json",
                        b"\xff\xfe",
                        b'{"title": ""}',
                        b'{"created_at":"2026-12-20T08:00:00Z","title":"Unify relay retry policy","lens":"duplication","score":8.5,"crates":["transport-nostr","marmot-app"],"summary":"Share backoff state machine","status":"proposed"}',
                        b'{"created_at":"2026-12-20T08:30:00Z","title":"Extract keypackage cache trait","lens":"duplication","score":7.5,"crates":["nostr-directory"],"summary":"Deduplicate lookup layer","status":"proposed"}',
                        b'{"created_at":"2026-12-20T09:00:00Z","title":"Split storage projection SQL","lens":"architecture","score":9.2,"crates":["storage-sqlite"],"summary":"Isolate read queries","status":"proposed"}',
                        b'{"created_at":"2026-12-20T10:00:00Z","title":"Unify relay retry policy","status":"approved"}',
                    ]
                )
                + b"\n"
            )
            notes = []
            loaded = md.load_tier0b_proposals(prop_file, notes=notes)
            self.assertEqual([item["title"] for item in loaded], [
                "Split storage projection SQL",
                "Extract keypackage cache trait",
            ])
            self.assertEqual([item["score"] for item in loaded], [9.2, 7.5])
            self.assertTrue(any("3 malformed" in n for n in notes))

            rendered = md.render_markdown(
                {
                    "generated_at": "2026-12-20T14:00:00Z",
                    "git": {
                        "tree_state": {"state": "green", "reason": "ok", "updated_at": "2026-12-20T10:00:00Z"},
                        "canary_branch": {"master_sha": "abc123456", "canary_sha": "abc123456", "lag_commits": 0},
                        "canary_telemetry": md.summarize_flake_feed({"runs": []}, self.now),
                        "latest_rc": None,
                    },
                    "github": None,
                    "tier0b_proposals": loaded,
                    "notes": notes,
                    "warnings": [],
                }
            )
            self.assertIn("Tier 0b Architectural Proposals (Private Queue)", rendered)
            self.assertIn("Split storage projection SQL", rendered)
            self.assertNotIn("Unify relay retry policy", rendered)

    def test_invalid_now_cli_exits_2(self) -> None:
        self.assertEqual(md.main(["--now", "not-a-timestamp", "--skip-github"]), 2)

    def test_v2_workflow_cohorts_coverage_and_regression_reporting(self) -> None:
        # Prior 6d baseline PRs (5 clean app|c=1|warm runs) + 24h regressed PRs (3 runs with +40% test_secs)
        # + 2 legacy/untagged PRs to verify backward compatibility and cohort separation.
        prs: list[dict[str, object]] = []
        for idx in range(5):
            prs.append({
                "number": 10 + idx,
                "title": f"fix: baseline app {idx}",
                "mergedAt": f"2026-12-17T1{idx}:00:00Z",
                "additions": 20,
                "deletions": 5,
                "labels": {"nodes": []},
                "body": (
                    '<!-- mdk-metrics: {"tier":"0a","build_secs":80,"test_secs":300,"review_rounds":1,'
                    '"review_secs":60,"total_secs":500,"schema":2,"workload":"app","concurrency":1,'
                    '"cache_state":"warm","spent_cpu_secs":2000,"peak_mem_mib":4200,'
                    '"target_growth_mib":800,"target_gib_hours":1.5,"queue_secs":10,"retries":0,"interrupted":0} -->'
                ),
            })
        for idx in range(3):
            prs.append({
                "number": 20 + idx,
                "title": f"fix: recent regressed app {idx}",
                "mergedAt": f"2026-12-20T1{idx}:00:00Z",
                "additions": 25,
                "deletions": 10,
                "labels": {"nodes": []},
                "body": (
                    '<!-- mdk-metrics: {"tier":"0a","build_secs":80,"test_secs":420,"review_rounds":2,'
                    '"review_secs":70,"total_secs":680,"schema":2,"workload":"app","concurrency":1,'
                    '"cache_state":"warm","spent_cpu_secs":2900,"peak_mem_mib":5100,'
                    '"target_growth_mib":1200,"target_gib_hours":2.3,"queue_secs":25,"retries":1,"interrupted":1} -->'
                ),
            })
        prs.extend([
            {
                "number": 30,
                "title": "fix: legacy v1 pr",
                "mergedAt": "2026-12-20T09:00:00Z",
                "additions": 10,
                "deletions": 2,
                "labels": {"nodes": []},
                "body": '<!-- mdk-metrics: {"tier":"0a","build_secs":null,"test_secs":350,"review_rounds":1,"review_secs":null,"total_secs":null} -->',
            },
            {
                "number": 31,
                "title": "docs: untagged pr",
                "mergedAt": "2026-12-20T08:00:00Z",
                "additions": 5,
                "deletions": 1,
                "labels": {"nodes": []},
                "body": "No metrics comment.",
            },
        ])

        vel = md.summarize_mdk_merged_prs(prs, self.now)
        v7 = vel["window_7d"]
        self.assertEqual(v7["merged_count"], 10)
        self.assertEqual(v7["metrics_count"], 9)
        self.assertIsNotNone(v7["p95_total_secs"])
        cohorts = v7["workflow"]["cohorts"]
        self.assertIn("app / c=1 / warm", cohorts)
        self.assertIn("unspecified / c=? / unknown", cohorts)
        self.assertTrue(cohorts["app / c=1 / warm"]["reliable"])
        self.assertIn("small_sample", cohorts["unspecified / c=? / unknown"]["quality_flags"])

        cmp = vel["workflow_comparison"]
        self.assertEqual(cmp["baseline_source"], "prior_6d")
        self.assertEqual(cmp["overall"]["target_assessment"]["elapsed"]["status"], "regressed")
        self.assertTrue(any(r["metric"] == "test_secs" and r["cohort"] == "app / c=1 / warm" for r in cmp["regressions"]))

        rendered = md.render_markdown({
            "generated_at": "2026-12-20T14:00:00Z",
            "git": {
                "tree_state": {"state": "green", "reason": "ok", "updated_at": "2026-12-20T10:00:00Z"},
                "canary_branch": {"master_sha": "abc123456", "canary_sha": "abc123456", "lag_commits": 0},
                "canary_telemetry": md.summarize_flake_feed({"runs": []}, self.now),
                "latest_rc": None,
            },
            "github": {
                "mdk_velocity": vel,
                "mdk_merged_truncated": False,
                "mdk_issue_burn": {},
                "ecosystem": [],
                "ecosystem_available": True,
                "action_queue": {},
            },
            "notes": [],
            "warnings": [],
        })
        self.assertIn("Agent Workflow Telemetry, Cohorts & Regressions (7d)", rendered)
        self.assertIn("`app / c=1 / warm`", rendered)
        self.assertIn("Workflow regressions flagged:", rendered)
        self.assertIn("test_secs", rendered)

        # Unmodified `workflow_metrics.py report --format json` output must load cleanly as `--baseline`.
        with tempfile.TemporaryDirectory() as tmp:
            base_file = Path(tmp) / "baseline.json"
            base_file.write_text(
                md.json.dumps({"report": v7["workflow"], "comparison": None}),
                encoding="utf-8",
            )
            loaded = md.workflow_metrics.load_summary_file(base_file)
            self.assertEqual(loaded["overall"]["total_changes"], 10)

        # Morning digest renderer must explicitly surface `incomparable cohorts` when windows do not overlap.
        disj_vel = dict(vel)
        disj_vel["workflow_comparison"] = {
            **md.workflow_metrics.compare_reports(
                md.workflow_metrics.summarize_by_cohort([
                    {"schema": 2, "tier": "0a", "workload": "wide", "concurrency": 1, "cache_state": "warm",
                     "total_secs": 3000.0, "spent_cpu_secs": 9000.0}
                    for _ in range(3)
                ]),
                md.workflow_metrics.summarize_by_cohort([
                    {"schema": 2, "tier": "0a", "workload": "docs-scripts", "concurrency": 1, "cache_state": "warm",
                     "total_secs": 300.0, "spent_cpu_secs": 100.0}
                    for _ in range(3)
                ]),
            ),
            "baseline_source": "prior_6d",
        }
        rendered_disj = md.render_markdown({
            "generated_at": "2026-12-20T14:00:00Z",
            "git": {
                "tree_state": {"state": "green", "reason": "ok", "updated_at": "2026-12-20T10:00:00Z"},
                "canary_branch": {"master_sha": "abc123456", "canary_sha": "abc123456", "lag_commits": 0},
                "canary_telemetry": md.summarize_flake_feed({"runs": []}, self.now),
                "latest_rc": None,
            },
            "github": {
                "mdk_velocity": disj_vel,
                "mdk_merged_truncated": False,
                "mdk_issue_burn": {},
                "ecosystem": [],
                "ecosystem_available": True,
                "action_queue": {},
            },
            "notes": [],
            "warnings": [],
        })
        self.assertIn("[incomparable cohorts]", rendered_disj)


if __name__ == "__main__":
    unittest.main()
