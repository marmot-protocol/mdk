#!/usr/bin/env python3
"""Self-contained unit tests for `scripts/workflow_metrics.py`."""

from __future__ import annotations

import io
import json
import math
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR))

import workflow_metrics as wm  # noqa: E402


class WorkflowMetricsTests(unittest.TestCase):
    def test_interval_union_deduplicates_concurrent_phases_and_review_seats(self) -> None:
        # Round 1: two concurrent review seats [100, 220] (120s) and [105, 250] (145s) -> union 150s, overlap 115s.
        # Round 2: two concurrent review seats [300, 390] (90s) and [302, 360] (58s) -> union 90s, overlap 58s.
        merged, union_secs, overlap_secs = wm.merge_intervals([
            (100.0, 220.0),
            (105.0, 250.0),
            (300.0, 390.0),
            (302.0, 360.0),
            (500.0, 400.0),  # invalid reversed interval ignored
        ])
        self.assertEqual(merged, [(100.0, 250.0), (300.0, 390.0)])
        self.assertEqual(union_secs, 240.0)
        self.assertEqual(overlap_secs, 173.0)

        summary = wm.summarize_task_metrics(
            planned_steps=[],
            confirmed_records={},
            attempts=[],
            events=[
                {"kind": "phase", "phase": "plan", "started_epoch": 0.0, "finished_epoch": 40.0},
                {"kind": "phase", "phase": "edit", "started_epoch": 30.0, "finished_epoch": 110.0},  # overlaps plan by 10s
                {"kind": "phase", "phase": "review", "round": 1, "started_epoch": 100.0, "finished_epoch": 220.0},
                {"kind": "phase", "phase": "review", "round": 1, "started_epoch": 105.0, "finished_epoch": 250.0},
                {"kind": "phase", "phase": "review", "round": 2, "started_epoch": 300.0, "finished_epoch": 390.0},
                {"kind": "phase", "phase": "review", "round": 2, "started_epoch": 302.0, "finished_epoch": 360.0},
                {"kind": "phase", "phase": "ci", "started_epoch": 390.0, "finished_epoch": 450.0},
                {"kind": "phase", "phase": "merge", "started_epoch": 450.0, "finished_epoch": 460.0},
                {"kind": "phase", "phase": "cleanup", "started_epoch": 460.0, "finished_epoch": 470.0},
            ],
        )
        t = summary["timing"]
        self.assertEqual(t["review_rounds"], 2)
        self.assertEqual(t["review_secs"], 240.0)
        self.assertEqual(t["total_secs"], 470.0)
        # Active union: [0, 250] (250s) + [300, 390] (90s) + [450, 470] (20s) = 360s (CI wait excluded).
        self.assertEqual(t["active_secs"], 360.0)
        # Raw active sum: 40 + 80 + 120 + 145 + 90 + 58 + 10 + 10 = 553s; overlap = 553 - 360 = 193s.
        self.assertEqual(t["overlap_secs"], 193.0)
        self.assertEqual(summary["mdk_metrics"]["review_rounds"], 2)
        self.assertEqual(summary["mdk_metrics"]["review_secs"], 240)
        self.assertEqual(summary["mdk_metrics"]["total_secs"], 470)
        self.assertEqual(summary["mdk_metrics"]["active_secs"], 360)

    def test_canceled_and_retried_runs_separate_spent_time_from_passing_verification(self) -> None:
        # Reproduce the exact #5346 scenario: a canceled `dependents-nextest` spent 391.81s
        # wall time and MUST stay excluded from passing `test_secs`, while spent totals keep it.
        steps = [
            {"step_id": "fmt-check", "phase": "check"},
            {"step_id": "clippy-default:marmot-app", "phase": "build"},
            {"step_id": "clippy-all-features:marmot-app", "phase": "build"},
            {"step_id": "dependents-nextest", "phase": "test"},
        ]
        fmt_ok = {
            "attempt_id": 1, "step_id": "fmt-check", "phase": "check", "status": "succeeded",
            "input_fingerprint": "fp-fmt", "started_at": "2026-12-31T10:00:00.000Z",
            "started_epoch": 1000.0, "finished_epoch": 1001.2, "wall_secs": 1.2, "cpu_secs": 0.9,
        }
        clippy1_ok = {
            "attempt_id": 2, "step_id": "clippy-default:marmot-app", "phase": "build", "status": "succeeded",
            "input_fingerprint": "fp-c1", "started_at": "2026-12-31T10:00:02.000Z",
            "started_epoch": 1002.0, "finished_epoch": 1026.0, "wall_secs": 24.0, "cpu_secs": 68.5,
        }
        clippy2_ok = {
            "attempt_id": 3, "step_id": "clippy-all-features:marmot-app", "phase": "build", "status": "succeeded",
            "input_fingerprint": "fp-c2", "started_at": "2026-12-31T10:00:26.000Z",
            "started_epoch": 1026.0, "finished_epoch": 1052.0, "wall_secs": 26.0, "cpu_secs": 72.1,
        }
        nx_canceled = {
            "attempt_id": 4, "step_id": "dependents-nextest", "phase": "test", "status": "interrupted",
            "input_fingerprint": "fp-nx", "started_at": "2026-12-31T10:00:52.000Z",
            "started_epoch": 1052.0, "finished_epoch": 1443.81, "wall_secs": 391.81, "cpu_secs": 1820.5,
            "queue_secs": 12.0,
        }

        # Stage 1: after cancellation, before retry -> test_secs MUST be None, spent_wall includes 391.81s.
        s1 = wm.summarize_task_metrics(
            planned_steps=steps,
            confirmed_records={
                "fmt-check": fmt_ok,
                "clippy-default:marmot-app": clippy1_ok,
                "clippy-all-features:marmot-app": clippy2_ok,
            },
            attempts=[fmt_ok, clippy1_ok, clippy2_ok, nx_canceled],
            workload="app",
            cache_state="warm",
        )
        self.assertFalse(s1["all_planned_steps_succeeded"])
        self.assertEqual(s1["build_secs"], 50)
        self.assertIsNone(s1["test_secs"])
        self.assertIsNone(s1["mdk_metrics"]["test_secs"])
        self.assertAlmostEqual(s1["spent"]["spent_wall_secs"], 443.01, places=2)
        self.assertAlmostEqual(s1["spent"]["non_passing_wall_secs"], 391.81, places=2)
        self.assertEqual(s1["spent"]["interrupted_attempts"], 1)
        self.assertEqual(s1["spent"]["retries"], 0)
        self.assertAlmostEqual(s1["cpu_secs"], 141.5, places=1)
        self.assertAlmostEqual(s1["spent"]["spent_cpu_secs"], 1962.0, places=1)
        # No start/end lifecycle boundaries -> total_secs preserved as None.
        self.assertIsNone(s1["mdk_metrics"]["total_secs"])

        # Stage 2: after `--resume` skips 3 confirmed steps and `dependents-nextest` passes with 18.5s queue wait.
        nx_ok = {
            "attempt_id": 5, "step_id": "dependents-nextest", "phase": "test", "status": "succeeded",
            "input_fingerprint": "fp-nx", "started_at": "2026-12-31T10:08:20.000Z",
            "started_epoch": 1500.0, "finished_epoch": 1910.0, "wall_secs": 410.0, "cpu_secs": 2100.0,
            "queue_secs": 18.5,
        }
        s2 = wm.summarize_task_metrics(
            planned_steps=steps,
            confirmed_records={
                "fmt-check": fmt_ok,
                "clippy-default:marmot-app": clippy1_ok,
                "clippy-all-features:marmot-app": clippy2_ok,
                "dependents-nextest": nx_ok,
            },
            attempts=[fmt_ok, clippy1_ok, clippy2_ok, nx_canceled, nx_ok],
            events=[
                {"kind": "resumed", "step_id": "fmt-check", "prior_wall_secs": 1.2},
                {"kind": "resumed", "step_id": "clippy-default:marmot-app", "prior_wall_secs": 24.0},
                {"kind": "resumed", "step_id": "clippy-all-features:marmot-app", "prior_wall_secs": 26.0},
            ],
            workload="app",
            cache_state="warm",
            concurrency=2,
        )
        self.assertTrue(s2["all_planned_steps_succeeded"])
        self.assertEqual(s2["build_secs"], 50)
        self.assertEqual(s2["test_secs"], 410)
        self.assertAlmostEqual(s2["spent"]["spent_wall_secs"], 853.01, places=2)
        self.assertAlmostEqual(s2["spent"]["non_passing_wall_secs"], 391.81, places=2)
        self.assertEqual(s2["spent"]["retries"], 1)
        self.assertEqual(s2["spent"]["interrupted_attempts"], 1)
        self.assertEqual(s2["spent"]["resumed_steps"], 3)
        self.assertAlmostEqual(s2["spent"]["reused_wall_secs"], 51.2, places=2)
        self.assertAlmostEqual(s2["timing"]["queue_secs"], 30.5, places=2)
        # Active wall = 853.01 - 30.5 = 822.51 (queue wait separated cleanly, never double-counted).
        self.assertAlmostEqual(s2["timing"]["active_secs"], 822.51, places=2)
        self.assertEqual(s2["mdk_metrics"]["test_secs"], 410)
        self.assertEqual(s2["mdk_metrics"]["spent_wall_secs"], 853)
        self.assertEqual(s2["mdk_metrics"]["non_passing_wall_secs"], 392)
        self.assertEqual(s2["mdk_metrics"]["queue_secs"], 30)
        self.assertEqual(s2["mdk_metrics"]["retries"], 1)
        self.assertEqual(s2["mdk_metrics"]["interrupted"], 1)

    def test_verify_lock_queue_parser_and_target_gib_hours_and_memory_preference(self) -> None:
        log = (
            "verify-lock (dependents-nextest): all 4 slot(s) at /tmp/x busy; waiting...\n"
            "verify-lock (dependents-nextest): acquired slot 2/4 after 14.3s\n"
            "verify-lock (simulator-smoke): acquired slot 1/4 after 5.7s\n"
        )
        self.assertEqual(wm.parse_verify_lock_queue_secs(log), 20.0)

        gib = 1024 * 1024 * 1024
        # 0 GiB at t=0 -> 8 GiB at t=1800 (avg 4 GiB * 0.5h = 2.0 GiB-h)
        # -> 12 GiB at t=3600 (avg 10 GiB * 0.5h = 5.0 GiB-h)
        # -> 0 GiB at t=3600 cleanup (0h) => total 7.0 GiB-h, peak 12288 MiB, growth 12288 MiB, end 0 MiB.
        tstats = wm.compute_target_stats([
            (0.0, 0),
            (1800.0, 8 * gib),
            (3600.0, 12 * gib),
            (3600.0, 0),
        ])
        self.assertEqual(tstats["target_start_mib"], 0.0)
        self.assertEqual(tstats["target_end_mib"], 0.0)
        self.assertEqual(tstats["target_peak_mib"], 12288.0)
        self.assertEqual(tstats["target_growth_mib"], 12288.0)
        self.assertEqual(tstats["target_lifetime_secs"], 3600.0)
        self.assertAlmostEqual(tstats["target_gib_hours"], 7.0, places=3)

        # Single target sample (or identical duplicated sample) cannot measure growth, lifetime, or GiB-hours -> all must stay None.
        for samples_1 in ([(100.0, 4 * gib)], [(100.0, 4 * gib), (100.0, 4 * gib)]):
            single_t = wm.compute_target_stats(samples_1)
            self.assertEqual(single_t["target_peak_mib"], 4096.0)
            self.assertIsNone(single_t["target_growth_mib"])
            self.assertIsNone(single_t["target_lifetime_secs"])
            self.assertIsNone(single_t["target_gib_hours"])

        # Prefer PSS over maxrss; fall back to maxrss when PSS is unavailable.
        att_pss = {
            "attempt_id": 1, "step_id": "s", "phase": "test", "status": "succeeded",
            "wall_secs": 10.0, "peak_pss_kib": 4 * 1024 * 1024, "maxrss_kib": 2 * 1024 * 1024,
        }
        res_pss = wm.summarize_task_metrics(planned_steps=[], confirmed_records={}, attempts=[att_pss])
        self.assertEqual(res_pss["resources"]["mem_metric"], "pss")
        self.assertEqual(res_pss["resources"]["peak_mem_mib"], 4096)

        att_mrss = {
            "attempt_id": 1, "step_id": "s", "phase": "test", "status": "succeeded",
            "wall_secs": 10.0, "peak_pss_kib": None, "maxrss_kib": 2 * 1024 * 1024,
        }
        res_mrss = wm.summarize_task_metrics(planned_steps=[], confirmed_records={}, attempts=[att_mrss])
        self.assertEqual(res_mrss["resources"]["mem_metric"], "maxrss")
        self.assertEqual(res_mrss["resources"]["peak_mem_mib"], 2048)

    def test_strict_privacy_allowlist_and_legacy_v1_compatibility(self) -> None:
        hostile = {
            "schema": 2,
            "tier": "0a",
            "workload": "app",
            "cache_state": "warm",
            "concurrency": 2,
            "build_secs": 45.4,
            "test_secs": 310.2,
            "review_rounds": 2,
            "review_secs": 95.0,
            "total_secs": None,
            # Hostile private fields that MUST NEVER pass sanitization:
            "task_id": "secret-task-123",
            "state_dir": "/home/jeff/.secret/worktree",
            "log_path": "/mnt/raid0/private.log",
            "branch": "t3/private-branch",
            "head_oid": "deadbeef1234567890",
            "env": {"GITHUB_TOKEN": "ghp_SUPER_SECRET"},
            "command": ["cargo", "test", "--token=xyz"],
            "seat": "codex",
            # Invalid scalar values that MUST be rejected:
            "queue_secs": -10,
            "active_secs": True,
            "cpu_secs": math.nan,
            "spent_cpu_secs": math.inf,
            "mem_metric": "summed-rss-not-allowed",
        }
        comment = wm.format_mdk_metrics_comment(hostile)
        for forbidden in (
            "secret-task-123", "/home/jeff", "/mnt/raid0", "private-branch",
            "deadbeef", "GITHUB_TOKEN", "ghp_SUPER_SECRET", "cargo", "codex", "summed-rss",
        ):
            self.assertNotIn(forbidden, comment)
        parsed = wm.parse_mdk_metrics(comment)
        self.assertIsNotNone(parsed)
        assert parsed is not None
        self.assertEqual(parsed["tier"], "0a")
        self.assertEqual(parsed["workload"], "app")
        self.assertEqual(parsed["build_secs"], 45.0)
        self.assertEqual(parsed["test_secs"], 310.0)
        self.assertNotIn("total_secs", parsed)  # preserved null -> omitted when parsed
        self.assertNotIn("queue_secs", parsed)
        self.assertNotIn("active_secs", parsed)
        self.assertNotIn("cpu_secs", parsed)
        self.assertNotIn("mem_metric", parsed)

        # Legacy v1 PR body parses cleanly without v2 fields and maps to unspecified cohort.
        v1 = wm.parse_mdk_metrics(
            '<!-- mdk-metrics: {"tier":"0b","build_secs":null,"test_secs":295,"review_rounds":2,"review_secs":150,"total_secs":null} -->'
        )
        self.assertEqual(v1, {"tier": "0b", "test_secs": 295.0, "review_rounds": 2, "review_secs": 150.0})
        self.assertEqual(wm.cohort_key(v1), ("unspecified", None, "unknown"))
        self.assertEqual(wm.cohort_key(None), ("unspecified", None, "unknown"))

    def test_cohort_aggregation_p50_p95_coverage_throughput_and_noise_flags(self) -> None:
        # Clean cohort (n=5, tight spread, 100% coverage) -> reliable.
        clean_app = [
            {
                "tier": "0a", "workload": "app", "concurrency": 1, "cache_state": "warm",
                "total_secs": float(v), "test_secs": 200.0, "spent_cpu_secs": 1000.0,
                "peak_mem_mib": 4000, "target_growth_mib": 500, "target_gib_hours": 1.2,
                "retries": 0, "interrupted": 0,
            }
            for v in (400, 420, 440, 460, 480)
        ]
        # Noisy small cohort (n=3, p95/p50 >= 2.5) -> flagged small_sample + noisy.
        noisy_wide = [
            {"tier": "0a", "workload": "wide", "concurrency": 3, "cache_state": "cold", "total_secs": 300.0, "retries": 1, "interrupted": 1},
            {"tier": "0a", "workload": "wide", "concurrency": 3, "cache_state": "cold", "total_secs": 320.0, "retries": 0, "interrupted": 0},
            {"tier": "0a", "workload": "wide", "concurrency": 3, "cache_state": "cold", "total_secs": 1500.0, "retries": 2, "interrupted": 1},
        ]
        # Legacy cohort with low coverage (3 PRs, only 1 has timing).
        legacy = [None, {"tier": "0a", "review_rounds": 1}, {"tier": "0a", "test_secs": 350.0, "review_rounds": 1}]

        rep = wm.summarize_by_cohort(clean_app + noisy_wide + legacy, window_hours=10.0)
        self.assertEqual(rep["overall"]["total_changes"], 11)
        self.assertEqual(rep["overall"]["throughput_changes_per_hour"], 1.1)

        c_app = rep["cohorts"]["app / c=1 / warm"]
        self.assertTrue(c_app["reliable"])
        self.assertEqual(c_app["quality_flags"], [])
        self.assertEqual(c_app["metrics"]["total_secs"]["p50"], 440.0)
        self.assertEqual(c_app["metrics"]["total_secs"]["p95"], 476.0)
        self.assertEqual(c_app["metrics"]["total_secs"]["coverage_pct"], 100.0)

        c_wide = rep["cohorts"]["wide / c=3 / cold"]
        self.assertFalse(c_wide["reliable"])
        self.assertIn("small_sample", c_wide["quality_flags"])
        self.assertIn("noisy", c_wide["quality_flags"])
        self.assertEqual(c_wide["retries"]["total_retries"], 3)
        self.assertEqual(c_wide["retries"]["total_interrupted"], 2)

        c_legacy = rep["cohorts"]["unspecified / c=? / unknown"]
        self.assertIn("low_coverage", c_legacy["quality_flags"])
        self.assertIn("small_sample", c_legacy["quality_flags"])

    def test_tracker_target_assessment_regressions_and_phase_cost_shifts(self) -> None:
        base_recs = [
            {
                "schema": 2, "tier": "0a", "workload": "app", "concurrency": 1, "cache_state": "warm",
                "total_secs": 1000.0, "build_secs": 100.0, "test_secs": 600.0, "review_secs": 100.0,
                "spent_cpu_secs": 4000.0, "peak_mem_mib": 4000, "target_growth_mib": 1000,
            }
            for _ in range(5)
        ]
        # Target met on elapsed (-35%) & CPU (-35%), BUT build_secs shifted up +50% while test_secs dropped -45%!
        improved_with_shift = [
            {
                "schema": 2, "tier": "0a", "workload": "app", "concurrency": 1, "cache_state": "warm",
                "total_secs": 650.0, "build_secs": 150.0, "test_secs": 330.0, "review_secs": 100.0,
                "spent_cpu_secs": 2600.0, "peak_mem_mib": 4100, "target_growth_mib": 1050,
            }
            for _ in range(5)
        ]
        base_rep = wm.summarize_by_cohort(base_recs, window_hours=24.0)
        cur_rep = wm.summarize_by_cohort(improved_with_shift, window_hours=24.0)
        cmp = wm.compare_reports(base_rep, cur_rep)
        ta = cmp["overall"]["target_assessment"]
        self.assertEqual(ta["elapsed"]["status"], "met")
        self.assertEqual(ta["elapsed"]["delta_pct"], -35.0)
        self.assertEqual(ta["cpu"]["status"], "met")
        self.assertEqual(ta["cpu"]["delta_pct"], -35.0)
        # Regression on build_secs (+50%) AND phase cost shift (test improved, build regressed) must both fire!
        self.assertTrue(any(r["metric"] == "build_secs" and r["delta_pct"] == 50.0 for r in cmp["regressions"]))
        self.assertTrue(any(
            any(x["metric"] == "test_secs" for x in s["improved"])
            and any(x["metric"] == "build_secs" for x in s["regressed"])
            for s in cmp["cost_shifts"]
        ))

        # Small cohort (<3) must report insufficient_data instead of false alarm.
        tiny_rep = wm.summarize_by_cohort(improved_with_shift[:2], window_hours=24.0)
        cmp_tiny = wm.compare_reports(base_rep, tiny_rep)
        self.assertEqual(cmp_tiny["overall"]["target_assessment"]["elapsed"]["status"], "insufficient_data")
        self.assertEqual(cmp_tiny["regressions"], [])

        # Mixed v1 baseline (total_secs = build+test+review) vs v2 current (total_secs = plan..cleanup)
        # MUST NOT trigger a fake elapsed regression or target decision!
        v1_base = [
            {"tier": "0a", "build_secs": 100.0, "test_secs": 300.0, "review_secs": 50.0, "total_secs": 450.0}
            for _ in range(5)
        ]
        v2_cur = [
            {
                "schema": 2, "tier": "0a", "workload": "app", "concurrency": 1, "cache_state": "warm",
                "build_secs": 100.0, "test_secs": 300.0, "review_secs": 50.0, "total_secs": 1800.0,
            }
            for _ in range(5)
        ]
        cmp_mixed = wm.compare_reports(wm.summarize_by_cohort(v1_base), wm.summarize_by_cohort(v2_cur))
        self.assertEqual(cmp_mixed["overall"]["target_assessment"]["elapsed"]["status"], "insufficient_data")
        self.assertFalse(any(r["metric"] == "total_secs" for r in cmp_mixed["regressions"]))

        # Disjoint workloads (`wide` vs `docs-scripts`) with untagged (`None`), legacy v1, and 1-PR overlap,
        # plus opposing phase changes (`build_secs` down, `review_secs` up), MUST stay `insufficient_data`
        # with cleared comparison values and delta, and zero regressions/cost shifts in BOTH directions!
        legacy_v1_filler = [{"tier": "0a", "build_secs": 100.0, "test_secs": 200.0, "review_secs": 100.0} for _ in range(3)]
        wide_base = [
            {"schema": 2, "tier": "0a", "workload": "wide", "concurrency": 1, "cache_state": "warm",
             "total_secs": 3000.0, "spent_cpu_secs": 9000.0, "build_secs": 900.0, "review_secs": 50.0}
            for _ in range(5)
        ] + [None, {"schema": 2, "tier": "0a", "workload": "app", "concurrency": 1, "cache_state": "warm",
                    "total_secs": 500.0, "spent_cpu_secs": 1500.0, "build_secs": 100.0, "review_secs": 100.0}] + legacy_v1_filler
        docs_cur = [
            {"schema": 2, "tier": "0a", "workload": "docs-scripts", "concurrency": 1, "cache_state": "warm",
             "total_secs": 300.0, "spent_cpu_secs": 100.0, "build_secs": 20.0, "review_secs": 300.0}
            for _ in range(5)
        ] + [None, {"schema": 2, "tier": "0a", "workload": "app", "concurrency": 1, "cache_state": "warm",
                    "total_secs": 490.0, "spent_cpu_secs": 1480.0, "build_secs": 100.0, "review_secs": 100.0}] + legacy_v1_filler
        for b_set, c_set in ((wide_base, docs_cur), (docs_cur, wide_base)):
            b_r, c_r = wm.summarize_by_cohort(b_set), wm.summarize_by_cohort(c_set)
            cmp_d = wm.compare_reports(b_r, c_r)
            self.assertTrue(cmp_d["overall"].get("incomparable_cohorts"))
            for k in ("elapsed", "cpu"):
                item = cmp_d["overall"]["target_assessment"][k]
                self.assertEqual(item["status"], "insufficient_data")
                self.assertIsNone(item["delta_pct"])
                self.assertIsNone(item["baseline_p50"])
                self.assertIsNone(item["current_p50"])
            self.assertEqual(cmp_d["regressions"], [])
            self.assertEqual(cmp_d["cost_shifts"], [])
            md_d = wm.render_report_markdown(c_r, cmp_d)
            self.assertIn("incomparable cohorts", md_d)

        # Disjoint below-threshold windows (2 wide vs 2 docs-scripts) MUST clear values/delta and mark incomparable!
        cmp_small_disj = wm.compare_reports(
            wm.summarize_by_cohort(wide_base[:2]),
            wm.summarize_by_cohort(docs_cur[:2]),
        )
        self.assertTrue(cmp_small_disj["overall"].get("incomparable_cohorts"))
        for k in ("elapsed", "cpu"):
            item = cmp_small_disj["overall"]["target_assessment"][k]
            self.assertEqual(item["status"], "insufficient_data")
            self.assertIsNone(item["delta_pct"])
            self.assertIsNone(item["baseline_p50"])
            self.assertIsNone(item["current_p50"])

        # 3-sample overlapping `app` cohort alongside 5 unmatched `wide` vs 5 unmatched `docs-scripts`
        # (plus opposing phase changes on the unmatched cohorts) MUST reflect ONLY the matched `app` cohort
        # (-2.0% forward, +2.0% reversed), never the pooled -90% / +900% distortion!
        wide_plus_3app = wide_base[:5] + [
            {"schema": 2, "tier": "0a", "workload": "app", "concurrency": 1, "cache_state": "warm",
             "total_secs": 500.0, "spent_cpu_secs": 1500.0, "build_secs": 100.0, "review_secs": 100.0}
            for _ in range(3)
        ]
        docs_plus_3app = docs_cur[:5] + [
            {"schema": 2, "tier": "0a", "workload": "app", "concurrency": 1, "cache_state": "warm",
             "total_secs": 490.0, "spent_cpu_secs": 1480.0, "build_secs": 100.0, "review_secs": 100.0}
            for _ in range(3)
        ]
        cmp_3ov = wm.compare_reports(wm.summarize_by_cohort(wide_plus_3app), wm.summarize_by_cohort(docs_plus_3app))
        self.assertEqual(cmp_3ov["overall"]["target_assessment"]["elapsed"]["status"], "flat")
        self.assertEqual(cmp_3ov["overall"]["target_assessment"]["elapsed"]["delta_pct"], -2.0)
        self.assertEqual(cmp_3ov["overall"]["target_assessment"]["elapsed"]["matched_cohorts"], ["app / c=1 / warm"])
        self.assertEqual(cmp_3ov["overall"]["target_assessment"]["cpu"]["status"], "flat")
        self.assertEqual(cmp_3ov["overall"]["target_assessment"]["cpu"]["delta_pct"], -1.3)
        self.assertEqual(cmp_3ov["regressions"], [])
        self.assertEqual(cmp_3ov["cost_shifts"], [])

        cmp_3ov_rev = wm.compare_reports(wm.summarize_by_cohort(docs_plus_3app), wm.summarize_by_cohort(wide_plus_3app))
        self.assertEqual(cmp_3ov_rev["overall"]["target_assessment"]["elapsed"]["status"], "flat")
        self.assertEqual(cmp_3ov_rev["overall"]["target_assessment"]["elapsed"]["delta_pct"], 2.0)
        self.assertEqual(cmp_3ov_rev["overall"]["target_assessment"]["cpu"]["status"], "flat")
        self.assertEqual(cmp_3ov_rev["overall"]["target_assessment"]["cpu"]["delta_pct"], 1.4)
        self.assertEqual(cmp_3ov_rev["regressions"], [])
        self.assertEqual(cmp_3ov_rev["cost_shifts"], [])

        # Changed proportions among fully overlapping cohorts (10 wide + 3 app vs 3 wide + 10 app, each unchanged)
        # MUST use fixed baseline sample weights (0.0% delta, `flat`, labeled baseline-weighted avg of cohort p50s)!
        mix_base = [
            {"schema": 2, "tier": "0a", "workload": "wide", "concurrency": 1, "cache_state": "warm",
             "total_secs": 3000.0, "spent_cpu_secs": 9000.0}
            for _ in range(10)
        ] + [
            {"schema": 2, "tier": "0a", "workload": "app", "concurrency": 1, "cache_state": "warm",
             "total_secs": 500.0, "spent_cpu_secs": 1500.0}
            for _ in range(3)
        ]
        mix_cur = [
            {"schema": 2, "tier": "0a", "workload": "wide", "concurrency": 1, "cache_state": "warm",
             "total_secs": 3000.0, "spent_cpu_secs": 9000.0}
            for _ in range(3)
        ] + [
            {"schema": 2, "tier": "0a", "workload": "app", "concurrency": 1, "cache_state": "warm",
             "total_secs": 500.0, "spent_cpu_secs": 1500.0}
            for _ in range(10)
        ]
        mix_base_r, mix_cur_r = wm.summarize_by_cohort(mix_base), wm.summarize_by_cohort(mix_cur)
        cmp_mix = wm.compare_reports(mix_base_r, mix_cur_r)
        for k in ("elapsed", "cpu"):
            item = cmp_mix["overall"]["target_assessment"][k]
            self.assertEqual(item["status"], "flat")
            self.assertEqual(item["delta_pct"], 0.0)
            self.assertEqual(item["aggregation"], "baseline_weighted_cohort_p50")
            self.assertEqual(sorted(item["matched_cohorts"]), ["app / c=1 / warm", "wide / c=1 / warm"])
        self.assertEqual(cmp_mix["regressions"], [])
        self.assertEqual(cmp_mix["cost_shifts"], [])
        md_mix = wm.render_report_markdown(mix_cur_r, cmp_mix)
        self.assertIn("baseline-weighted avg of 2 matched cohort p50s", md_mix)

        # Legacy single-cohort (`unspecified`) rolling regressions & cost shifts remain preserved.
        leg_b = [{"tier": "0a", "build_secs": 100.0, "test_secs": 400.0} for _ in range(5)]
        leg_c = [{"tier": "0a", "build_secs": 150.0, "test_secs": 200.0} for _ in range(5)]
        cmp_leg = wm.compare_reports(wm.summarize_by_cohort(leg_b), wm.summarize_by_cohort(leg_c))
        self.assertTrue(any(r["metric"] == "build_secs" for r in cmp_leg["regressions"]))
        self.assertTrue(any(s["cohort"] == "unspecified / c=? / unknown" for s in cmp_leg["cost_shifts"]))
        self.assertFalse(cmp_leg["overall"].get("incomparable_cohorts"))

        # Metric definitions MUST stay consistent across included cohorts: a cohort with only
        # `local_elapsed_secs` must NOT be mixed into a `total_secs` aggregate.
        def_base = [
            {"schema": 2, "tier": "0a", "workload": "app", "concurrency": 1, "cache_state": "warm",
             "total_secs": 1000.0, "spent_cpu_secs": 2000.0}
            for _ in range(3)
        ] + [
            {"schema": 2, "tier": "0a", "workload": "wide", "concurrency": 1, "cache_state": "warm",
             "local_elapsed_secs": 5000.0, "cpu_secs": 8000.0}
            for _ in range(3)
        ]
        def_cur = [
            {"schema": 2, "tier": "0a", "workload": "app", "concurrency": 1, "cache_state": "warm",
             "total_secs": 700.0, "spent_cpu_secs": 1400.0}
            for _ in range(3)
        ] + [
            {"schema": 2, "tier": "0a", "workload": "wide", "concurrency": 1, "cache_state": "warm",
             "local_elapsed_secs": 5000.0, "cpu_secs": 8000.0}
            for _ in range(3)
        ]
        cmp_def = wm.compare_reports(wm.summarize_by_cohort(def_base), wm.summarize_by_cohort(def_cur))
        self.assertEqual(cmp_def["overall"]["target_assessment"]["elapsed"]["metric"], "total_secs")
        self.assertEqual(cmp_def["overall"]["target_assessment"]["elapsed"]["matched_cohorts"], ["app / c=1 / warm"])
        self.assertEqual(cmp_def["overall"]["target_assessment"]["elapsed"]["delta_pct"], -30.0)
        self.assertEqual(cmp_def["overall"]["target_assessment"]["cpu"]["metric"], "spent_cpu_secs")
        self.assertEqual(cmp_def["overall"]["target_assessment"]["cpu"]["matched_cohorts"], ["app / c=1 / warm"])
        self.assertEqual(cmp_def["overall"]["target_assessment"]["cpu"]["delta_pct"], -30.0)

        # Switching memory metric from `maxrss` to `pss` MUST NOT flag a fake `peak_mem_mib` regression!
        mrss_base = [
            {"schema": 2, "tier": "0a", "workload": "app", "concurrency": 1, "cache_state": "warm",
             "total_secs": 500.0, "peak_mem_mib": 1000, "mem_metric": "maxrss"}
            for _ in range(5)
        ]
        pss_cur = [
            {"schema": 2, "tier": "0a", "workload": "app", "concurrency": 1, "cache_state": "warm",
             "total_secs": 500.0, "peak_mem_mib": 2500, "mem_metric": "pss"}
            for _ in range(5)
        ]
        cmp_mem = wm.compare_reports(wm.summarize_by_cohort(mrss_base), wm.summarize_by_cohort(pss_cur))
        self.assertFalse(any(r["metric"] == "peak_mem_mib" for r in cmp_mem["regressions"]))

    def test_one_sided_boundaries_unlocated_queue_overlap_incomplete_spent_and_two_commit_reruns(self) -> None:
        # 1. `plan_invocation` alone is never a workflow start boundary.
        s_plan_only = wm.summarize_task_metrics(
            planned_steps=[], confirmed_records={}, attempts=[],
            events=[
                {"kind": "plan_invocation", "phase": "verify", "started_epoch": 10.0, "finished_epoch": 11.0},
                {"kind": "phase", "phase": "merge", "finished_epoch": 200.0},
            ],
        )
        self.assertIsNone(s_plan_only["timing"]["total_secs"])
        self.assertFalse(s_plan_only["timing"]["has_start_boundary"])

        # 2. One-sided start (`plan` started_epoch=100) + verify [200, 300] + one-sided end (`merge` finished_epoch=500).
        #    `local_elapsed_secs` MUST end at the last local phase (300 - 100 = 200s) and stay unchanged
        #    when `ci`/`merge`/`cleanup` are added, while `total_secs` is 500 - 100 = 400s.
        verify_att = {"attempt_id": 1, "step_id": "t", "phase": "test", "status": "succeeded",
                      "started_epoch": 200.0, "finished_epoch": 300.0, "wall_secs": 100.0, "cpu_secs": 200.0}
        s_pre_merge = wm.summarize_task_metrics(
            planned_steps=[], confirmed_records={}, attempts=[verify_att],
            events=[{"kind": "phase", "phase": "plan", "started_epoch": 100.0}],
        )
        self.assertEqual(s_pre_merge["timing"]["local_elapsed_secs"], 200.0)
        self.assertIsNone(s_pre_merge["timing"]["total_secs"])

        s_one_sided = wm.summarize_task_metrics(
            planned_steps=[], confirmed_records={}, attempts=[verify_att],
            events=[
                {"kind": "phase", "phase": "plan", "started_epoch": 100.0},
                {"kind": "phase", "phase": "ci", "started_epoch": 300.0, "finished_epoch": 450.0},
                {"kind": "phase", "phase": "merge", "finished_epoch": 500.0},
            ],
        )
        self.assertEqual(s_one_sided["timing"]["local_elapsed_secs"], 200.0)
        self.assertEqual(s_one_sided["timing"]["total_secs"], 400.0)

        # Finish-only local `review` event (no start/duration) still advances `local_elapsed_secs`
        # while leaving `review_secs` unknown (`None`), and stays stable across `merge` backfill.
        verify_10m = {
            "attempt_id": 1, "step_id": "t", "phase": "test", "status": "succeeded",
            "started_epoch": 0.0, "finished_epoch": 600.0, "wall_secs": 600.0, "cpu_secs": 900.0,
        }
        s_fin_review = wm.summarize_task_metrics(
            planned_steps=[], confirmed_records={}, attempts=[verify_10m],
            events=[
                {"kind": "phase", "phase": "plan", "started_epoch": 0.0},
                {"kind": "phase", "phase": "review", "round": 1, "finished_epoch": 1800.0},
            ],
        )
        self.assertEqual(s_fin_review["timing"]["local_elapsed_secs"], 1800.0)
        self.assertIsNone(s_fin_review["timing"]["review_secs"])
        self.assertIsNone(s_fin_review["timing"]["total_secs"])

        s_fin_review_merged = wm.summarize_task_metrics(
            planned_steps=[], confirmed_records={}, attempts=[verify_10m],
            events=[
                {"kind": "phase", "phase": "plan", "started_epoch": 0.0},
                {"kind": "phase", "phase": "review", "round": 1, "finished_epoch": 1800.0},
                {"kind": "phase", "phase": "merge", "finished_epoch": 2400.0},
            ],
        )
        self.assertEqual(s_fin_review_merged["timing"]["local_elapsed_secs"], 1800.0)
        self.assertEqual(s_fin_review_merged["timing"]["total_secs"], 2400.0)
        self.assertIsNone(s_fin_review_merged["timing"]["review_secs"])

        # Reversed one-sided events (bare `finished_epoch` on `plan`, bare `started_epoch` on `merge`)
        # MUST NOT fabricate start/end boundaries!
        s_wrong_sided = wm.summarize_task_metrics(
            planned_steps=[], confirmed_records={}, attempts=[verify_att],
            events=[
                {"kind": "phase", "phase": "plan", "finished_epoch": 100.0},
                {"kind": "phase", "phase": "merge", "started_epoch": 500.0},
            ],
        )
        self.assertFalse(s_wrong_sided["timing"]["has_start_boundary"])
        self.assertFalse(s_wrong_sided["timing"]["has_end_boundary"])
        self.assertIsNone(s_wrong_sided["timing"]["local_elapsed_secs"])
        self.assertIsNone(s_wrong_sided["timing"]["total_secs"])

        # Start marker alone with no local end interval leaves `local_elapsed_secs` as None.
        s_start_only = wm.summarize_task_metrics(
            planned_steps=[], confirmed_records={}, attempts=[],
            events=[
                {"kind": "phase", "phase": "plan", "started_epoch": 100.0},
                {"kind": "phase", "phase": "merge", "finished_epoch": 500.0},
            ],
        )
        self.assertIsNone(s_start_only["timing"]["local_elapsed_secs"])
        self.assertEqual(s_start_only["timing"]["total_secs"], 400.0)

        # Inverted boundaries fail closed to None.
        s_inv = wm.summarize_task_metrics(
            planned_steps=[], confirmed_records={}, attempts=[],
            events=[
                {"kind": "phase", "phase": "plan", "started_epoch": 500.0},
                {"kind": "phase", "phase": "merge", "finished_epoch": 400.0},
            ],
        )
        self.assertIsNone(s_inv["timing"]["total_secs"])

        # 3. Unlocated duration-only queue wait overlapped by concurrent review fails closed (`active_secs=None`),
        #    while non-overlapping queue wait is deducted cleanly.
        att_unlocated = {
            "attempt_id": 1, "step_id": "dependents-nextest", "phase": "test", "status": "succeeded",
            "started_epoch": 0.0, "finished_epoch": 100.0, "wall_secs": 100.0, "cpu_secs": 300.0, "queue_secs": 20.0,
        }
        review_overlap = [{"kind": "phase", "phase": "review", "round": 1, "started_epoch": 0.0, "finished_epoch": 20.0}]
        s_ambig = wm.summarize_task_metrics(
            planned_steps=[], confirmed_records={}, attempts=[att_unlocated], events=review_overlap
        )
        self.assertTrue(s_ambig["timing"]["active_ambiguous"])
        self.assertIsNone(s_ambig["timing"]["active_secs"])
        self.assertIsNone(s_ambig["timing"]["overlap_secs"])
        self.assertEqual(s_ambig["timing"]["queue_secs"], 20.0)

        review_disjoint = [{"kind": "phase", "phase": "review", "round": 1, "started_epoch": 120.0, "finished_epoch": 150.0}]
        s_disjoint = wm.summarize_task_metrics(
            planned_steps=[], confirmed_records={}, attempts=[att_unlocated], events=review_disjoint
        )
        self.assertFalse(s_disjoint["timing"]["active_ambiguous"])
        self.assertEqual(s_disjoint["timing"]["active_secs"], 110.0)
        self.assertEqual(s_disjoint["timing"]["queue_secs"], 20.0)

        # Reattachment wait stays separate from verification-slot `queue_secs`, and a step canceled
        # mid-slot-wait (`queue_unmeasured=True`) omits both `queue_secs` and `active_secs`.
        s_reattach = wm.summarize_task_metrics(
            planned_steps=[], confirmed_records={},
            attempts=[{"attempt_id": 1, "step_id": "s", "phase": "test", "status": "succeeded",
                       "started_epoch": 0.0, "finished_epoch": 20.0, "wall_secs": 20.0, "cpu_secs": 10.0}],
            events=[{"kind": "reattach_wait", "wait_secs": 20.0, "started_epoch": 0.0, "finished_epoch": 20.0}],
        )
        self.assertIsNone(s_reattach["timing"]["queue_secs"])
        self.assertEqual(s_reattach["timing"]["reattach_wait_secs"], 20.0)
        self.assertNotIn("queue_secs", s_reattach["mdk_metrics"])

        s_mid_wait = wm.summarize_task_metrics(
            planned_steps=[], confirmed_records={},
            attempts=[{"attempt_id": 1, "step_id": "s", "phase": "test", "status": "interrupted",
                       "started_epoch": 0.0, "finished_epoch": 20.0, "wall_secs": 20.0, "cpu_secs": 0.5,
                       "queue_secs": None, "queue_unmeasured": True}],
        )
        self.assertIsNone(s_mid_wait["timing"]["queue_secs"])
        self.assertIsNone(s_mid_wait["timing"]["active_secs"])
        self.assertTrue(s_mid_wait["timing"]["active_ambiguous"])
        self.assertNotIn("queue_secs", s_mid_wait["mdk_metrics"])
        self.assertNotIn("active_secs", s_mid_wait["mdk_metrics"])

        # 4. Incomplete spent totals (missing wall or cpu on an attempt) omit spent_wall_secs / spent_cpu_secs from published mdk_metrics.
        att_killed = {"attempt_id": 1, "step_id": "s1", "phase": "test", "status": "interrupted", "input_fingerprint": "fp1", "wall_secs": None, "cpu_secs": None}
        att_retry_ok = {"attempt_id": 2, "step_id": "s1", "phase": "test", "status": "succeeded", "input_fingerprint": "fp1", "wall_secs": 50.0, "cpu_secs": 120.0}
        s_inc = wm.summarize_task_metrics(
            planned_steps=[{"step_id": "s1", "phase": "test"}],
            confirmed_records={"s1": att_retry_ok},
            attempts=[att_killed, att_retry_ok],
        )
        self.assertFalse(s_inc["spent"]["spent_wall_complete"])
        self.assertFalse(s_inc["spent"]["spent_cpu_complete"])
        self.assertEqual(s_inc["spent"]["missing_wall_attempts"], 1)
        self.assertEqual(s_inc["spent"]["spent_wall_secs"], 50.0)  # local subtotal kept
        self.assertNotIn("spent_wall_secs", s_inc["mdk_metrics"])  # omitted from published metrics
        self.assertNotIn("spent_cpu_secs", s_inc["mdk_metrics"])
        self.assertEqual(s_inc["spent"]["retries"], 1)

        # 5. Two-commit all-passing re-verification counts 0 retries and 3 superseded attempts.
        steps = [{"step_id": f"s{i}", "phase": "test"} for i in range(3)]
        c1_atts = [
            {"attempt_id": i + 1, "step_id": f"s{i}", "phase": "test", "status": "succeeded",
             "input_fingerprint": f"c1-{i}", "wall_secs": 10.0, "cpu_secs": 20.0}
            for i in range(3)
        ]
        c2_atts = [
            {"attempt_id": i + 4, "step_id": f"s{i}", "phase": "test", "status": "succeeded",
             "input_fingerprint": f"c2-{i}", "wall_secs": 10.0, "cpu_secs": 20.0}
            for i in range(3)
        ]
        s_two_commits = wm.summarize_task_metrics(
            planned_steps=steps,
            confirmed_records={f"s{i}": c2_atts[i] for i in range(3)},
            attempts=c1_atts + c2_atts,
        )
        self.assertEqual(s_two_commits["spent"]["retries"], 0)
        self.assertEqual(s_two_commits["spent"]["superseded_attempts"], 3)
        self.assertEqual(s_two_commits["mdk_metrics"]["retries"], 0)

    def test_cli_report_and_compare_end_to_end(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            base_jsonl = tdir / "base.jsonl"
            cur_jsonl = tdir / "cur.jsonl"
            base_json = tdir / "base_report.json"
            cur_json = tdir / "cur_report.json"
            base_jsonl.write_text(
                "\n".join(json.dumps({"schema": 2, "tier": "0a", "workload": "app", "concurrency": 1, "cache_state": "warm", "total_secs": 1000, "spent_cpu_secs": 3000}) for _ in range(5)) + "\n",
                encoding="utf-8",
            )
            cur_jsonl.write_text(
                "\n".join(json.dumps({"mdk_metrics": {"schema": 2, "tier": "0a", "workload": "app", "concurrency": 1, "cache_state": "warm", "total_secs": 750, "spent_cpu_secs": 2300}}) for _ in range(5)) + "\n",
                encoding="utf-8",
            )
            # Save unmodified `report --format json` envelopes directly and pass them back into `compare` & `report --baseline`.
            for src, dst in ((base_jsonl, base_json), (cur_jsonl, cur_json)):
                buf = io.StringIO()
                with mock.patch("sys.stdout", buf):
                    self.assertEqual(wm.main(["report", "--input", str(src), "--window-hours", "5", "--format", "json"]), 0)
                dst.write_text(buf.getvalue(), encoding="utf-8")

            md_buf = io.StringIO()
            with mock.patch("sys.stdout", md_buf):
                self.assertEqual(
                    wm.main([
                        "compare", "--baseline", str(base_json), "--current", str(cur_json),
                        "--target-reduction-pct", "20", "--format", "markdown",
                    ]),
                    0,
                )
            rendered = md_buf.getvalue()
            self.assertIn("`met`", rendered)
            self.assertIn("-20% target", rendered)
            self.assertIn("app / c=1 / warm", rendered)

            rep_base_buf = io.StringIO()
            with mock.patch("sys.stdout", rep_base_buf):
                self.assertEqual(
                    wm.main(["report", "--input", str(cur_jsonl), "--baseline", str(base_json), "--format", "json"]),
                    0,
                )
            rep_payload = json.loads(rep_base_buf.getvalue())
            self.assertEqual(rep_payload["comparison"]["overall"]["target_assessment"]["elapsed"]["delta_pct"], -25.0)

    def test_upsert_mdk_metrics_preserves_text_fences_crlf_privacy_and_idempotency(self) -> None:
        # 1. Existing PR body with an example inside a Markdown code fence, another HTML comment,
        #    and CRLF line endings: upsert MUST append a real comment without touching the fence!
        fenced_body = (
            "## Problem\r\n"
            "Explain metrics format:\r\n\r\n"
            "```markdown\r\n"
            '<!-- mdk-metrics: {"tier":"0a","build_secs":1,"test_secs":2,"review_rounds":1,"review_secs":3,"total_secs":4} -->\r\n'
            "```\r\n\r\n"
            "<!-- unrelated reviewer note -->\r\n"
        )
        poisoned_comment = (
            '<!-- mdk-metrics: {"tier":"0a","build_secs":20,"test_secs":null,"review_rounds":1,'
            '"review_secs":35,"total_secs":null,"secret_token":"ghp_NOPE","task_id":"br-leak"} -->'
        )
        updated, changed = wm.upsert_mdk_metrics_comment(fenced_body, poisoned_comment)
        self.assertTrue(changed)
        self.assertNotIn("ghp_NOPE", updated)
        self.assertNotIn("br-leak", updated)
        # Code fence example, unrelated HTML comment, and CRLF endings stay intact.
        self.assertIn(
            '```markdown\r\n<!-- mdk-metrics: {"tier":"0a","build_secs":1,"test_secs":2,"review_rounds":1,"review_secs":3,"total_secs":4} -->\r\n```',
            updated,
        )
        self.assertIn("<!-- unrelated reviewer note -->", updated)
        self.assertTrue(updated.endswith("-->\r\n"))

        # `parse_mdk_metrics` picks the real comment outside fences, NOT the code-fence example!
        parsed = wm.parse_mdk_metrics(updated)
        self.assertEqual(parsed, {"tier": "0a", "build_secs": 20.0, "review_rounds": 1, "review_secs": 35.0})

        # 2. Exact retry is a pure no-op (`changed=False`, zero diff).
        again, changed_again = wm.upsert_mdk_metrics_comment(updated, poisoned_comment)
        self.assertFalse(changed_again)
        self.assertEqual(again, updated)

        # 3. Updating with post-merge `total_secs` replaces ONLY the live comment, leaving fence untouched.
        post_merge_comment = wm.format_mdk_metrics_comment(
            {"schema": 2, "tier": "0a", "build_secs": 20, "test_secs": None, "review_rounds": 1, "review_secs": 35, "total_secs": 180}
        )
        final_body, changed_final = wm.upsert_mdk_metrics_comment(updated, post_merge_comment)
        self.assertTrue(changed_final)
        self.assertEqual(final_body.count("<!-- mdk-metrics:"), 2)  # 1 example in fence + 1 live comment
        self.assertEqual(wm.parse_mdk_metrics(final_body)["total_secs"], 180.0)
        self.assertNotIn("test_secs", wm.parse_mdk_metrics(final_body))  # unknown null preserved!

        # 4. Collapses accidental duplicate live comments outside fences into a single canonical comment.
        dup_body = (
            "Summary\n\n"
            '<!-- mdk-metrics: {"tier":"0a","build_secs":1,"test_secs":null,"review_rounds":1,"review_secs":null,"total_secs":null} -->\n'
            '<!-- mdk-metrics: {"tier":"0a","build_secs":2,"test_secs":null,"review_rounds":1,"review_secs":null,"total_secs":null} -->\n'
        )
        deduped, changed_dup = wm.upsert_mdk_metrics_comment(dup_body, post_merge_comment)
        self.assertTrue(changed_dup)
        self.assertEqual(deduped.count("<!-- mdk-metrics:"), 1)
        self.assertTrue(deduped.startswith("Summary\n\n"))

        # 5. Malformed opening comment + intervening prose + valid standalone comment:
        #    MUST preserve the malformed text AND all intervening prose, replacing only the valid comment.
        malformed_body = (
            "## Notes\n"
            "<!-- mdk-metrics: {unclosed or malformed\n"
            "Important human prose that must never be deleted.\n"
            '<!-- mdk-metrics: {"tier":"0a","build_secs":10,"test_secs":null,"review_rounds":1,"review_secs":null,"total_secs":null} -->\n'
        )
        fixed_malformed, changed_mal = wm.upsert_mdk_metrics_comment(malformed_body, post_merge_comment)
        self.assertTrue(changed_mal)
        self.assertIn("<!-- mdk-metrics: {unclosed or malformed\n", fixed_malformed)
        self.assertIn("Important human prose that must never be deleted.\n", fixed_malformed)
        self.assertEqual(wm.parse_mdk_metrics(fixed_malformed)["total_secs"], 180.0)

        # 6. Inline code span explaining the format MUST NOT be treated as the live comment or deleted.
        inline_prose = 'Document `<!-- mdk-metrics: {"tier":"1","total_secs":999} -->` inline.\n'
        with_live, changed_inline = wm.upsert_mdk_metrics_comment(inline_prose, post_merge_comment)
        self.assertTrue(changed_inline)
        self.assertIn(inline_prose, with_live)
        self.assertEqual(wm.parse_mdk_metrics(with_live)["total_secs"], 180.0)
        # Updating again leaves inline code untouched and updates only the standalone comment.
        with_live2, changed_inline2 = wm.upsert_mdk_metrics_comment(with_live, post_merge_comment)
        self.assertFalse(changed_inline2)
        self.assertEqual(with_live2, with_live)

        # 7. Rejects malformed comment strings cleanly.
        with self.assertRaises(ValueError):
            wm.upsert_mdk_metrics_comment("Summary\n", "not a metrics comment")


if __name__ == "__main__":
    unittest.main()
