#!/usr/bin/env python3
"""Exercise the CI mode selection, Required CI gate and packaging result gates."""

from __future__ import annotations

import contextlib
import fnmatch
import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
import textwrap
import tomllib
import datetime as dt
import io
import sys
import unittest
import unittest.mock
import tarfile
from pathlib import Path
from types import SimpleNamespace


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import rc_release  # noqa: E402
import ci_runner  # noqa: E402
import check_pr_signatures as signatures  # noqa: E402


def workflow_step(filename: str, name: str) -> str:
    text = (ROOT / ".github/workflows" / filename).read_text()
    step = text.split(f"      - name: {name}\n", 1)[1].split("\n      - name:", 1)[0]
    body = step.split("        run: |\n", 1)[1]
    lines = []
    for line in body.splitlines():
        if line and not line.startswith("          "):
            break
        lines.append(line)
    return textwrap.dedent("\n".join(lines))


class SignaturePolicyTests(unittest.TestCase):
    def pr(self, head="head", count=2):
        return {"head": {"sha": head}, "base": {"sha": "base"}, "commits": count, "state": "open"}

    def commit(self, sha, verified):
        return {"sha": sha, "commit": {"verification": {"verified": verified}}}

    def test_checks_the_entire_paginated_fork_range_including_unsigned_ancestors(self):
        # More than 250 commits must use the comparison API rather than the
        # truncated PR-commits endpoint; the signed tip cannot hide an ancestor.
        commits = [self.commit(f"commit-{i}", i != 1) for i in range(300)]
        commits[-1]["sha"] = "head"
        pages = [{"commits": commits[i:i+100]} for i in range(0, 300, 100)]
        with unittest.mock.patch.object(signatures, "api", side_effect=[self.pr(count=300), pages,
                                                                      self.pr(count=300)]) as api:
            self.assertEqual(signatures.inspect_signatures("base/repo", 7, "head"), ["commit-1"])
        self.assertEqual(api.call_args_list[1], unittest.mock.call(
            "repos/base/repo/compare/base...head?per_page=100", paginate=True))

    def test_accepts_only_explicit_github_verification(self):
        for verified, expected in [(True, []), (False, ["head"]), (None, ["head"]),
                                   ("true", ["head"])]:
            with self.subTest(verified=verified), unittest.mock.patch.object(
                signatures, "api", side_effect=[self.pr(count=1),
                    [{"commits": [self.commit("head", verified)]}], self.pr(count=1)]):
                self.assertEqual(signatures.inspect_signatures("o/r", 7, "head"), expected)

    def test_accepts_clock_skewed_commit_order_but_rejects_duplicate_pages(self):
        for commits, expected in [([self.commit("head", True), self.commit("old", True)], []),
                                   ([self.commit("head", True), self.commit("head", True)], None)]:
            with unittest.mock.patch.object(signatures, "api", side_effect=[self.pr(),
                    [{"commits": commits}], self.pr()]):
                if expected is None:
                    with self.assertRaisesRegex(ValueError, "complete current PR commit list"):
                        signatures.inspect_signatures("o/r", 7, "head")
                else:
                    self.assertEqual(signatures.inspect_signatures("o/r", 7, "head"), expected)

    def test_build_gate_checks_metadata_before_any_checkout_and_needs_no_pr_permission(self):
        script = workflow_step("pr-signatures.yml", "Verify every PR commit")
        good = self.commit("head", True)
        for pages, count, expected in [
            ([{"commits": [good]}], 1, True),
            ([{"commits": [self.commit("old", False)]}, {"commits": [good]}], 2, False),
            ([{"commits": [good]}, {"commits": [self.commit("old", True)]}], 2, True),
            ([{"commits": [good, good]}], 2, False),
            ([{"commits": [good]}], 2, False),
            ([{"commits": []}], 0, False),
            ([{"commits": [self.commit("other", True)]}], 1, False),
        ]:
            with self.subTest(pages=pages, count=count):
                result = subprocess.run(["bash", "-c", 'gh() { printf "%s" "$RESPONSE"; }\n' + script],
                    capture_output=True, timeout=10, env={**os.environ, "RESPONSE": json.dumps(pages),
                        "REPO": "o/r", "BASE_SHA": "base", "HEAD_SHA": "head", "COMMIT_COUNT": str(count)})
                self.assertEqual(result.returncode == 0, expected)
        failed = subprocess.run(["bash", "-c", 'gh() { return 1; }\n' + script],
            capture_output=True, timeout=10, env={**os.environ, "REPO": "o/r", "BASE_SHA": "base",
                                                "HEAD_SHA": "head", "COMMIT_COUNT": "1"})
        self.assertNotEqual(failed.returncode, 0)
        gate = (ROOT / ".github/workflows/pr-signatures.yml").read_text()
        self.assertNotIn("actions/checkout", gate)
        self.assertNotIn("scripts/", gate)
        self.assertNotIn("pull-requests:", gate)

    def test_truncated_empty_or_moving_snapshots_fail_closed(self):
        complete = [{"commits": [self.commit("old", True), self.commit("head", True)]}]
        for before, pages, after in [
            (self.pr(), [{"commits": [self.commit("head", True)]}], self.pr()),
            (self.pr(count=0), [{"commits": []}], self.pr(count=0)),
            (self.pr(), complete, self.pr("replacement")),
            (self.pr(), complete, {**self.pr(), "base": {"sha": "new-base"}}),
            (self.pr(), complete, self.pr(count=3)),
        ]:
            with self.subTest(before=before, pages=pages, after=after), unittest.mock.patch.object(
                signatures, "api", side_effect=[before, pages, after]):
                with self.assertRaisesRegex(ValueError, "complete current PR commit list"):
                    signatures.inspect_signatures("o/r", 7, "head")
        with unittest.mock.patch.object(signatures, "api", return_value=self.pr("replacement")):
            with self.assertRaisesRegex(ValueError, "head changed"):
                signatures.inspect_signatures("o/r", 7, "head")

    def test_api_errors_never_admit_a_build(self):
        with unittest.mock.patch.object(signatures, "api", side_effect=subprocess.CalledProcessError(1, "gh")):
            with self.assertRaises(subprocess.CalledProcessError):
                signatures.inspect_signatures("o/r", 7, "head")

    def test_comment_is_reused_and_resolves_after_signing_without_touching_human_comments(self):
        human = {"id": 1, "user": {"login": "contributor"}, "body": signatures.COMMENT_MARKER}
        bot = {"id": 2, "user": {"login": "github-actions[bot]"},
               "body": signatures.COMMENT_MARKER + "\nold blocker"}
        for pages, unsigned, endpoint, method, expected in [
            ([[human]], ["head"], "repos/o/r/issues/7/comments", "POST", "remains open"),
            ([[human], [bot]], ["head"], "repos/o/r/issues/comments/2", "PATCH", "remains open"),
            ([[human], [bot]], [], "repos/o/r/issues/comments/2", "PATCH", "blocker is resolved"),
        ]:
            with self.subTest(unsigned=unsigned, pages=pages), unittest.mock.patch.object(
                signatures, "api", side_effect=[pages, self.pr(), {}]) as api:
                signatures.update_comment("o/r", 7, "head", unsigned)
            write = api.call_args_list[-1]
            self.assertEqual(write.args, (endpoint,))
            self.assertEqual(write.kwargs["method"], method)
            self.assertIn(expected, write.kwargs["body"]["body"])
            self.assertNotIn("state", write.kwargs["body"])
        with unittest.mock.patch.object(signatures, "api", return_value=[[human]]) as api:
            signatures.update_comment("o/r", 7, "head", [])
        self.assertEqual(api.call_count, 1)  # No success comment on an unaffected PR.

    def test_stale_comment_runs_do_not_overwrite_a_replacement_head(self):
        with unittest.mock.patch.object(signatures, "api", side_effect=[[], self.pr("replacement")]) as api:
            with self.assertRaisesRegex(ValueError, "PR changed"):
                signatures.update_comment("o/r", 7, "head", ["head"])
        self.assertTrue(all(call.kwargs.get("method", "GET") == "GET" for call in api.call_args_list))

    def test_comment_cli_reads_paginated_signatures_and_posts_guidance_without_closing_pr(self):
        # Exercise the actual CLI and gh boundary, including pagination flags,
        # JSON decoding, and the only write: the explanatory comment.
        with tempfile.TemporaryDirectory() as tmp:
            event = Path(tmp) / "event.json"
            event.write_text(json.dumps({"number": 7, "pull_request": self.pr()}))
            comparison = [{"commits": [self.commit("old", False), self.commit("head", True)]}]
            responses = [self.pr(), comparison, self.pr(), [], self.pr(), {}]
            with unittest.mock.patch.dict(os.environ, {"GITHUB_EVENT_PATH": str(event),
                    "GITHUB_REPOSITORY": "o/r", "GITHUB_EVENT_NAME": "pull_request_target"}), \
                 unittest.mock.patch.object(subprocess, "run", side_effect=[
                     subprocess.CompletedProcess([], 0, json.dumps(value)) for value in responses]) as run, \
                 unittest.mock.patch("sys.stderr", new_callable=io.StringIO) as stderr:
                self.assertEqual(signatures.main(), 1)
                self.assertIn("must be signed", stderr.getvalue())
            self.assertIn("--paginate", run.call_args_list[1].args[0])
            self.assertIn("--slurp", run.call_args_list[1].args[0])
            write = run.call_args_list[-1]
            self.assertEqual(write.args[0][:5], ["gh", "api", "repos/o/r/issues/7/comments", "--method", "POST"])
            self.assertEqual(set(json.loads(write.kwargs["input"])), {"body"})

    def test_read_only_pr_context_cannot_request_comment_writes(self):
        with unittest.mock.patch.dict(os.environ, {"GITHUB_EVENT_NAME": "pull_request"}), \
             unittest.mock.patch.object(signatures, "api") as api:
            with self.assertRaisesRegex(ValueError, "Only the trusted pull_request_target"):
                signatures.main()
        api.assert_not_called()

    def test_every_pr_build_workflow_depends_on_the_read_only_gate(self):
        for path in (ROOT / ".github/workflows").glob("*.y*ml"):
            text = path.read_text()
            if not re.search(r"^  pull_request:", text, re.M):
                continue
            with self.subTest(path=path):
                jobs = {match[1]: match[2] for match in re.finditer(
                    r"^  ([a-z0-9-]+):\n(.*?)(?=^  [a-z0-9-]+:\n|\Z)",
                    text.split("\njobs:\n", 1)[1], re.M | re.S)}
                self.assertIn("uses: ./.github/workflows/pr-signatures.yml", jobs["signatures"])
                self.assertNotIn("write", jobs["signatures"])
                def gated(job, visited=frozenset()):
                    if job == "signatures":
                        return True
                    if job in visited:
                        return False
                    needs = re.search(r"^    needs:(.*(?:\n      - [a-z0-9-]+)*)", jobs[job], re.M)
                    return bool(needs) and any(gated(parent, visited | {job}) for parent in
                        re.findall(r"[a-z0-9][a-z0-9-]*", needs[1]))
                for job, body in jobs.items():
                    if job != "required-ci":
                        self.assertTrue(gated(job), f"{path.name}:{job} can run before signatures")
                        self.assertNotRegex(body, r"(?m)^    if:.*(?:always|failure|cancelled)\(")

    def test_only_canary_bypasses_startup_and_still_requires_builds(self):
        jobs = _workflow_job_blocks(".github/workflows/ci.yml")
        for job in ("signatures", "changes"):
            self.assertIn("    if: github.event_name == 'pull_request' || !inputs.canary_partitions\n", jobs[job])
        for name, body in jobs.items():
            if name in ("signatures", "changes", "required-ci"):
                continue
            with self.subTest(job=name):
                needs = re.search(r"^    needs: (.*)$", body, re.M)[1].strip("[]").split(", ")
                self.assertIn("changes", needs)
                build = "".join(f" && needs.{job}.result == 'success'" for job in needs if job != "changes")
                guard = re.search(r"^    if: >-\n((?:      .*\n)+)", body, re.M)[1].splitlines()
                self.assertRegex(guard[0], r"^      \(success\(\) && \(.+\)\)$")
                self.assertEqual(guard[1:], [
                    "      || (!cancelled() && github.event_name != 'pull_request' && inputs.canary_partitions"
                    + build + ")"
                ])
        self.assertIn("fromJSON(needs.changes.outputs.rust_test_partitions || inputs.canary_partitions)",
                      jobs["rust-test"])

    def test_canary_limits_short_matrices_and_keeps_workspace_parallel(self):
        jobs = _workflow_job_blocks(".github/workflows/ci.yml")
        self.assertNotIn("max-parallel:", jobs["rust-test"])
        for job, limit, size in (("cli-e2e", 1, 2), ("relay-runtime", 1, 2), ("conformance", 2, 3)):
            with self.subTest(job=job):
                self.assertIn(f"max-parallel: ${{{{ inputs.canary_partitions && {limit} || {size} }}}}", jobs[job])

    def test_comment_workflow_only_executes_trusted_default_branch_code(self):
        comment = (ROOT / ".github/workflows/pr-signature-comment.yml").read_text()
        self.assertIn("  pull_request_target:", comment)
        self.assertIn("ref: ${{ github.sha }}", comment)
        self.assertNotIn("github.event.pull_request.head", comment)
        self.assertNotIn("secrets.", comment)
        self.assertIn("persist-credentials: false", comment)
        self.assertIn("run: python3 scripts/check_pr_signatures.py", comment)
        gate = (ROOT / ".github/workflows/pr-signatures.yml").read_text()
        self.assertNotIn("write", gate)
        self.assertNotIn("--comment", gate)
        self.assertIn("if: github.event_name == 'pull_request'", gate)


class PackagingPolicyTests(unittest.TestCase):
    def test_packaging_workflows_do_not_trigger_on_master_push_or_core_crate_prs(self):
        bindings_profile = (ROOT / ".github/workflows/bindings-profile.yml").read_text()
        bp_trigger = bindings_profile.split("\npermissions:\n", 1)[0]
        self.assertIn("  workflow_dispatch:", bp_trigger)
        self.assertIn("  workflow_call:", bp_trigger)
        self.assertNotIn("  pull_request:", bp_trigger)
        self.assertNotIn("  push:", bp_trigger)
        self.assertNotIn("issues: write", bindings_profile)

    def test_gate_requires_every_candidate_package(self):
        script = workflow_step("bindings-profile.yml", "Require every candidate package")
        base = {**os.environ, "IDENTITY_RESULT": "success", "ANDROID_RESULT": "success",
                "IOS_RESULT": "success", "MACOS_RESULT": "success", "SOURCE_SHA": "candidate"}
        cases = [
            ({}, True),
            ({"IDENTITY_RESULT": "failure"}, False),
            ({"ANDROID_RESULT": "skipped"}, False),
            ({"ANDROID_RESULT": "failure"}, False),
            ({"IOS_RESULT": "skipped"}, False),
            ({"IOS_RESULT": "failure"}, False),
            ({"MACOS_RESULT": "skipped"}, False),
            ({"MACOS_RESULT": "failure"}, False),
            ({"ANDROID_RESULT": "", "IOS_RESULT": "", "MACOS_RESULT": ""}, False),
        ]
        for overrides, expected in cases:
            with self.subTest(overrides=overrides):
                result = subprocess.run(["bash", "-c", script], env={**base, **overrides}, capture_output=True)
                self.assertEqual(result.returncode == 0, expected)


class MergeGatePolicyTests(unittest.TestCase):
    def test_pr_trust_only_marks_same_repo_collaborator_prs_as_team(self):
        script = workflow_step("ci.yml", "Classify PR trust")
        fake_gh = textwrap.dedent("""\
            gh() {
              if [[ "$FAKE_PERM" == "error" ]]; then return 1; fi
              printf '%s\\n' "$FAKE_PERM"
            }
        """)
        cases = [
            ("pull_request", "marmot-protocol/mdk", "marmot-protocol/mdk", "false", "alice", "admin", "true"),
            ("pull_request", "marmot-protocol/mdk", "marmot-protocol/mdk", "false", "alice", "maintain", "true"),
            ("pull_request", "marmot-protocol/mdk", "marmot-protocol/mdk", "false", "alice", "write", "true"),
            # Organization member without write access must fail closed into full CI.
            ("pull_request", "marmot-protocol/mdk", "marmot-protocol/mdk", "false", "org-reader", "read", "false"),
            ("pull_request", "marmot-protocol/mdk", "marmot-protocol/mdk", "false", "outsider", "none", "false"),
            ("pull_request", "marmot-protocol/mdk", "marmot-protocol/mdk", "false", "alice", "error", "false"),
            ("pull_request", "marmot-protocol/mdk", "external/mdk", "true", "alice", "admin", "false"),
            ("pull_request", "marmot-protocol/mdk", "marmot-protocol/mdk", "true", "alice", "admin", "false"),
            ("pull_request", "marmot-protocol/mdk", "", "false", "alice", "admin", "false"),
            ("push", "marmot-protocol/mdk", "marmot-protocol/mdk", "false", "alice", "admin", "false"),
        ]
        for event, repo, head_repo, head_fork, author, perm, expected in cases:
            with self.subTest(event=event, head_repo=head_repo, head_fork=head_fork, perm=perm), tempfile.TemporaryDirectory() as tmp:
                output = Path(tmp) / "output"
                subprocess.run(
                    ["bash", "-c", fake_gh + script],
                    check=True,
                    capture_output=True,
                    timeout=10,
                    env={
                        **os.environ,
                        "EVENT_NAME": event,
                        "REPO": repo,
                        "HEAD_REPO": head_repo,
                        "HEAD_FORK": head_fork,
                        "PR_AUTHOR": author,
                        "FAKE_PERM": perm,
                        "GITHUB_OUTPUT": str(output),
                    },
                )
                self.assertEqual(output.read_text(), f"is_team_pr={expected}\n")

    def test_team_prs_select_fast_mode_while_external_prs_and_opt_ins_select_full(self):
        script = workflow_step("ci.yml", "Select CI mode")
        for event, full_label, is_team, requested_shards, expected_mode, expected_shards in [
            ("pull_request", "false", "true", "", "fast", "14"),
            ("pull_request", "true", "true", "6", "full", "14"),
            ("pull_request", "false", "false", "6", "full", "14"),
            ("pull_request", "false", "", "", "full", "14"),
            ("workflow_dispatch", "false", "false", "", "full", "14"),
            ("workflow_dispatch", "false", "false", "6", "full", "6"),
            ("schedule", "false", "false", "6", "full", "6"),
            ("push", "false", "false", "", "warm", "14"),
        ]:
            with self.subTest(
                event=event,
                full_label=full_label,
                is_team=is_team,
                shards=requested_shards,
            ), tempfile.TemporaryDirectory() as tmp:
                output = Path(tmp) / "output"
                subprocess.run(
                    ["bash", "-c", script],
                    check=True,
                    capture_output=True,
                    timeout=10,
                    env={
                        **os.environ,
                        "EVENT_NAME": event,
                        "FULL_CI": full_label,
                        "IS_TEAM_PR": is_team,
                        "REQUESTED_SHARDS": requested_shards,
                        "SOURCE_SHA": "",
                        "GITHUB_OUTPUT": str(output),
                    },
                )
                parsed = dict(line.split("=", 1) for line in output.read_text().splitlines() if "=" in line)
                self.assertEqual(parsed["ci_mode"], expected_mode)
                self.assertEqual(parsed["rust_test_shards"], expected_shards)
                self.assertEqual(
                    json.loads(parsed["rust_test_partitions"]),
                    list(range(1, int(expected_shards) + 1)),
                )

        # Invalid shard counts and malformed source_sha inputs must fail closed.
        for bad_env in (
            {"EVENT_NAME": "schedule", "REQUESTED_SHARDS": "9", "SOURCE_SHA": ""},
            {"EVENT_NAME": "schedule", "REQUESTED_SHARDS": "6", "SOURCE_SHA": "not-a-sha"},
        ):
            with self.subTest(bad_env=bad_env), tempfile.TemporaryDirectory() as tmp:
                output = Path(tmp) / "output"
                result = subprocess.run(
                    ["bash", "-c", script],
                    capture_output=True,
                    timeout=10,
                    env={
                        **os.environ,
                        "FULL_CI": "false",
                        "IS_TEAM_PR": "false",
                        "GITHUB_OUTPUT": str(output),
                        **bad_env,
                    },
                )
                self.assertNotEqual(result.returncode, 0)

    def test_canary_checkout_matches_source(self):
        script = workflow_step("canary.yml", "Validate Canary checkout")
        head = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
        for sha, error in [("invalid", "invalid source SHA"), ("0" * 40, "checkout mismatch"), (head, None)]:
            with self.subTest(sha=sha):
                result = subprocess.run(["bash", "-c", script], cwd=ROOT, capture_output=True, text=True,
                    env={**os.environ, "SOURCE_SHA": sha})
                self.assertEqual(result.returncode == 0, error is None, result.stderr)
                if error:
                    self.assertIn(error, result.stderr)

    def test_required_ci_accepts_only_the_two_planned_canary_skips(self):
        script = workflow_step("ci.yml", "Require every selected core CI job to succeed")
        jobs = _workflow_job_blocks(".github/workflows/ci.yml")
        required = re.findall(r"^      - ([a-z0-9-]+)$", jobs["required-ci"], re.M)
        self.assertEqual(set(required), set(jobs) - {"required-ci"})
        needs = {job: {"result": "success"} for job in required}
        for job in ("signatures", "changes"):
            needs[job] = {"result": "skipped"}
        for event, planned, overrides, expected in [
            ("schedule", "true", {}, True),
            ("workflow_dispatch", "true", {}, True),
            ("workflow_dispatch", "false", {}, False),
            ("schedule", "true", {"rust-test": {"result": "skipped"}}, False),
            ("schedule", "true", {"signatures": {"result": "cancelled"}}, False),
            ("schedule", "true", {"changes": {"result": "failure"}}, False),
        ]:
            with self.subTest(event=event, planned=planned, overrides=overrides):
                result = subprocess.run(["bash", "-c", script], capture_output=True, timeout=10,
                    env={**os.environ, "EVENT_NAME": event, "CI_MODE": "full", "CANARY": planned,
                         "CANARY_SHARDS": "6", "CANARY_PARTITIONS": "[1,2,3,4,5,6]",
                         "NEEDS": json.dumps({**needs, **overrides})})
                self.assertEqual(result.returncode == 0, expected, result.stderr)

        for count, slices in [
            ("14", "[1,2,3,4,5,6]"),
            ("7", "[1,2,3,4,5,6,7]"),
            ("6", "[1,2,3,4,5]"),
            ("6", "[1,2,3,4,5,5]"),
            ("6", "invalid"),
        ]:
            with self.subTest(count=count, slices=slices):
                result = subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=10,
                    env={**os.environ, "EVENT_NAME": "schedule", "CI_MODE": "full", "CANARY": "true",
                         "CANARY_SHARDS": count, "CANARY_PARTITIONS": slices, "NEEDS": json.dumps(needs)})
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("Canary requires six shards", result.stderr)

    def test_required_ci_enforces_fast_team_gate_and_full_external_gate(self):
        script = workflow_step("ci.yml", "Require every selected core CI job to succeed")
        passed = {
            "signatures": {"result": "success"},
            "changes": {"result": "success", "outputs": {"trailer_verdict": "success"}},
            "rust-format": {"result": "success"},
            "rust-audit": {"result": "success"},
            "ios-account-clippy": {"result": "success"},
            "marmotkit-native-host": {"result": "success"},
            "rust-test": {"result": "success"},
        }
        skipped = {
            **passed,
            "ios-account-clippy": {"result": "skipped"},
            "marmotkit-native-host": {"result": "skipped"},
            "rust-test": {"result": "skipped"},
        }
        apple_passed = {
            **skipped,
            "ios-account-clippy": {"result": "success"},
            "marmotkit-native-host": {"result": "success"},
        }
        failed = {**passed, "rust-test": {"result": "failure"}}
        cancelled = {**passed, "rust-test": {"result": "cancelled"}}
        for event, mode, is_team, apple_opt_in, needs, expected in [
            ("pull_request", "full", "false", "false", {**passed, "signatures": {"result": "skipped"}}, False),
            ("pull_request", "fast", "true", "false", skipped, True),
            ("pull_request", "fast", "true", "true", apple_passed, True),
            ("pull_request", "fast", "true", "true", skipped, False),
            ("pull_request", "fast", "true", "true", {**apple_passed, "ios-account-clippy": {"result": "skipped"}}, False),
            ("pull_request", "fast", "true", "true", {**apple_passed, "marmotkit-native-host": {"result": "skipped"}}, False),
            ("pull_request", "fast", "true", "false", failed, False),
            ("pull_request", "fast", "true", "false", {**skipped, "signatures": {"result": "skipped"}}, False),
            ("pull_request", "fast", "true", "false", {**skipped, "changes": {"result": "skipped"}}, False),
            ("pull_request", "fast", "true", "false", {**skipped, "rust-format": {"result": "skipped"}}, False),
            ("pull_request", "fast", "true", "false", {**skipped, "rust-audit": {"result": "skipped"}}, False),
            ("pull_request", "fast", "true", "false", {**skipped, "rust-audit": {"result": "failure"}}, False),
            ("pull_request", "fast", "true", "false", {**skipped, "rust-format": {"result": "failure"}}, False),
            ("pull_request", "fast", "true", "false", cancelled, False),
            ("pull_request", "fast", "false", "false", skipped, False),
            ("pull_request", "full", "false", "false", passed, True),
            ("pull_request", "full", "false", "false", skipped, False),
            ("pull_request", "full", "true", "true", skipped, False),
            ("pull_request", "", "true", "false", skipped, False),
            ("push", "warm", "false", "false", {**skipped, "changes": {"result": "success"}}, True),
            ("workflow_dispatch", "full", "false", "false", {**passed, "changes": {"result": "success"}}, True),
        ]:
            with self.subTest(event=event, mode=mode, is_team=is_team, apple=apple_opt_in, needs=needs):
                result = subprocess.run(
                    ["bash", "-c", script],
                    capture_output=True,
                    timeout=10,
                    env={
                        **os.environ,
                        "EVENT_NAME": event,
                        "CI_MODE": mode,
                        "CANARY": "false",
                        "IS_TEAM_PR": is_team,
                        "APPLE_OPT_IN": apple_opt_in,
                        "TREE_STATE": "green",
                        "TREE_STATE_REASON": "",
                        "TREE_FIX_OPT_IN": "false",
                        "NEEDS": json.dumps(needs),
                    },
                )
                self.assertEqual(result.returncode == 0, expected)

        for mode, team, jobs in (("fast", "true", skipped), ("full", "true", passed), ("full", "false", passed)):
            for verdict in (None, "skipped", "failure", "cancelled"):
                with self.subTest(mode=mode, team=team, verdict=verdict):
                    outputs = {} if verdict is None else {"trailer_verdict": verdict}
                    needs = {**jobs, "changes": {"result": "success", "outputs": outputs}}
                    result = subprocess.run(
                        ["bash", "-c", script], capture_output=True, text=True, timeout=10,
                        env={**os.environ, "EVENT_NAME": "pull_request", "CI_MODE": mode,
                             "IS_TEAM_PR": team, "APPLE_OPT_IN": "false", "TREE_STATE": "green",
                             "NEEDS": json.dumps(needs)},
                    )
                    self.assertEqual(result.returncode, 1)
                    self.assertIn("PR commit trailers did not pass", result.stderr)

        # Meltdown freeze (tree_state=red) blocks PRs unless labelled `tree-fix` or `revert`.
        for tree_state, tree_fix, expected in [
            ("red", "false", False),
            ("red", "", False),
            ("red", "true", True),
            ("green", "false", True),
        ]:
            with self.subTest(tree_state=tree_state, tree_fix=tree_fix):
                result = subprocess.run(
                    ["bash", "-c", script],
                    capture_output=True,
                    timeout=10,
                    env={
                        **os.environ,
                        "EVENT_NAME": "pull_request",
                        "CI_MODE": "fast",
                        "IS_TEAM_PR": "true",
                        "APPLE_OPT_IN": "false",
                        "TREE_STATE": tree_state,
                        "TREE_STATE_REASON": "canary red",
                        "TREE_FIX_OPT_IN": tree_fix,
                        "NEEDS": json.dumps(skipped),
                    },
                )
                self.assertEqual(result.returncode == 0, expected)

    def test_requires_selected_c_job(self):
        script = workflow_step("ci.yml", "Require every selected core CI job to succeed")
        needs = {
            name: {"result": "success"}
            for name in ("signatures", "rust-format", "rust-audit")
        }
        needs["changes"] = {"result": "success", "outputs": {"trailer_verdict": "success"}}
        for selected, result, expected in (
            ("false", "skipped", True),
            ("true", "skipped", False),
            ("true", "failure", False),
            ("true", "success", True),
        ):
            with self.subTest(selected=selected, result=result):
                needs["c-smoke"] = {"result": result}
                run = subprocess.run(
                    ["bash", "-c", script], capture_output=True, timeout=10,
                    env={**os.environ, "EVENT_NAME": "pull_request", "CI_MODE": "fast",
                         "IS_TEAM_PR": "true", "APPLE_OPT_IN": "false", "RUN_C": selected,
                         "TREE_STATE": "green", "NEEDS": json.dumps(needs)},
                )
                self.assertEqual(run.returncode == 0, expected)

    def test_c_job_always_compiles_the_rc_upgrade_driver(self):
        # A setup signature change once went unnoticed until the RC tried to compile the driver.
        jobs = re.split(r"\n  ([\w-]+):\n", (ROOT / ".github/workflows/ci.yml").read_text())
        job = jobs[jobs.index("c-smoke") + 1]
        before, step = job.split("      - name: Compile the RC upgrade driver against the header\n", 1)
        self.assertIn("bash crates/marmot-c/c-header.sh", before)
        step = step.split("\n      - name:", 1)[0]
        self.assertIn("run: python3 scripts/rc-upgrade/test_rc_upgrade.py", step)
        self.assertNotIn("if:", step)

    def test_c_job_compares_checked_declarations_with_the_pr_base(self):
        # The comparison reads abi.json, so this commit's copy must be checked and the base commit fetched.
        jobs = re.split(r"\n  ([\w-]+):\n", (ROOT / ".github/workflows/ci.yml").read_text())
        before, step = jobs[jobs.index("c-smoke") + 1].split("      - name: Compare C declarations\n", 1)
        self.assertIn("fetch-depth: 2", before)
        self.assertIn("python3 scripts/classify_release_impact.py --c-abi check", before)
        step = step.split("\n      - name:", 1)[0]
        self.assertIn("if: github.event_name == 'pull_request'", step)
        self.assertIn("BASE_SHA: ${{ needs.changes.outputs.pr_base }}", step)

    def test_c_abi_comparison_publishes_a_state_only_for_a_readable_base(self):
        # `C ABI PR notice` reads the state from the artifact name and links the diff inside it.
        script = workflow_step("ci.yml", "Compare C declarations")
        with tempfile.TemporaryDirectory() as tmp:
            repo, runner_temp = Path(tmp) / "repo", Path(tmp) / "runner"
            runner_temp.mkdir()
            shutil.copytree(ROOT / "scripts", repo / "scripts", ignore=shutil.ignore_patterns("test*", "__pycache__"))
            inventory = repo / "crates/marmot-c/abi.json"
            inventory.parent.mkdir(parents=True)

            def git(*args):
                return subprocess.run(
                    ["git", "-C", str(repo), "-c", "user.name=Test", "-c", "user.email=test@example.com",
                     "-c", "commit.gpgsign=false", *args],
                    check=True, capture_output=True, text=True, timeout=10,
                ).stdout.strip()

            def commit(signature):
                inventory.write_text(json.dumps(
                    {"constants": {}, "functions": {"marmot_ping": signature}, "types": {}}))
                git("add", "crates")
                git("commit", "--allow-empty", "-m", signature)
                return git("rev-parse", "HEAD")

            git("init")
            base = commit("void marmot_ping(void);")
            same = commit("void marmot_ping(void);")
            retyped = commit("bool marmot_ping(void);")
            for base_sha, merge_sha, state, patch in (
                (base, same, "unchanged", "No C declaration changes."),
                (base, retyped, "changed", "+bool marmot_ping(void);"),
                ("0" * 40, retyped, None, None),
                ("", retyped, None, None),
            ):
                with self.subTest(base=base_sha, state=state):
                    output = runner_temp / "output"
                    output.write_text("")
                    result = subprocess.run(
                        ["bash", "-c", script], cwd=repo, capture_output=True, text=True, timeout=30,
                        env={**os.environ, "BASE_SHA": base_sha, "GITHUB_SHA": merge_sha,
                             "RUNNER_TEMP": str(runner_temp), "GITHUB_OUTPUT": str(output),
                             "GITHUB_STEP_SUMMARY": str(runner_temp / "summary")},
                    )
                    self.assertEqual(result.returncode == 0, state is not None, result.stderr)
                    self.assertEqual(output.read_text(), f"state={state}\n" if state else "")
                    if patch:
                        self.assertIn(patch, (runner_temp / "c-abi.diff").read_text().splitlines())

    def test_read_tree_state_blocks_red_or_malformed_and_defaults_green_when_absent(self):
        script = workflow_step("ci.yml", "Read tree state")
        labels_script = workflow_step("ci.yml", "Check CI opt-in labels")
        self.assertIn('index("tree-fix") != null or index("revert") != null', labels_script)

        with tempfile.TemporaryDirectory() as tmp:
            origin = Path(tmp) / "origin.git"
            work = Path(tmp) / "work"
            subprocess.run(["git", "init", "--bare", str(origin)], check=True, capture_output=True)
            subprocess.run(["git", "init", "-b", "master", str(work)], check=True, capture_output=True)
            for args in (
                ("config", "user.name", "Test"),
                ("config", "user.email", "test@example.com"),
                ("config", "commit.gpgsign", "false"),
                ("remote", "add", "origin", str(origin)),
            ):
                subprocess.run(["git", "-C", str(work), *args], check=True, capture_output=True)
            (work / "README.md").write_text("hi\n")
            subprocess.run(["git", "-C", str(work), "add", "."], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(work), "commit", "-m", "init"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(work), "push", "origin", "master"], check=True, capture_output=True)

            def run_read(event="pull_request", repo="marmot-protocol/mdk"):
                out = Path(tmp) / "out"
                out.unlink(missing_ok=True)
                subprocess.run(
                    ["bash", "-c", script],
                    cwd=work,
                    check=True,
                    capture_output=True,
                    timeout=10,
                    env={**os.environ, "EVENT_NAME": event, "REPO": repo, "GITHUB_OUTPUT": str(out)},
                )
                return dict(line.split("=", 1) for line in out.read_text().splitlines() if "=" in line)

            # Missing tree-state branch defaults to green ONLY on standalone forks;
            # the canonical repository fails closed to red.
            self.assertEqual(run_read("pull_request", repo="someone/mdk")["tree_state"], "green")
            canonical_missing = run_read("pull_request", repo="marmot-protocol/mdk")
            self.assertEqual(canonical_missing["tree_state"], "red")
            self.assertIn("canonical origin/tree-state branch is missing", canonical_missing["tree_state_reason"])

            # Push orphan tree-state branch with green, red, and malformed JSON.
            ts = Path(tmp) / "ts"
            subprocess.run(["git", "init", "-b", "tree-state", str(ts)], check=True, capture_output=True)
            for args in (
                ("config", "user.name", "Test"),
                ("config", "user.email", "test@example.com"),
                ("config", "commit.gpgsign", "false"),
                ("remote", "add", "origin", str(origin)),
            ):
                subprocess.run(["git", "-C", str(ts), *args], check=True, capture_output=True)

            for payload, expected_state in [
                ('{"schema_version":1,"state":"green","reason":"ok"}\n', "green"),
                ('{"schema_version":1,"state":"red","reason":"broken canary"}\n', "red"),
                ('not-json\n', "red"),
            ]:
                (ts / "state.json").write_text(payload)
                subprocess.run(["git", "-C", str(ts), "add", "state.json"], check=True, capture_output=True)
                subprocess.run(["git", "-C", str(ts), "commit", "-m", "update"], check=True, capture_output=True)
                subprocess.run(["git", "-C", str(ts), "push", "-f", "origin", "tree-state"], check=True, capture_output=True)
                with self.subTest(payload=payload.strip()):
                    self.assertEqual(run_read("pull_request")["tree_state"], expected_state)
            # A colliding tag `refs/tags/tree-state` pointing to green must NOT shadow a red
            # `refs/heads/tree-state` branch (fetch must name `refs/heads/tree-state` explicitly).
            (ts / "state.json").write_text('{"schema_version":1,"state":"green","reason":"tag decoy"}\n')
            subprocess.run(["git", "-C", str(ts), "add", "state.json"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(ts), "commit", "-m", "tag green decoy"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(ts), "tag", "tree-state"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(ts), "push", "origin", "refs/tags/tree-state"], check=True, capture_output=True)
            (ts / "state.json").write_text('{"schema_version":1,"state":"red","reason":"real branch red"}\n')
            subprocess.run(["git", "-C", str(ts), "add", "state.json"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(ts), "commit", "-m", "branch red"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(ts), "push", "-f", "origin", "refs/heads/tree-state"], check=True, capture_output=True)
            colliding = run_read("pull_request")
            self.assertEqual(colliding["tree_state"], "red")
            self.assertEqual(colliding["tree_state_reason"].strip(), "real branch red")
            # Non-PR events skip freeze check.
            self.assertEqual(run_read("schedule")["tree_state"], "green")

            # Broken/unreachable remote must fail closed to red (never silently default green).
            subprocess.run(
                ["git", "-C", str(work), "remote", "set-url", "origin", str(Path(tmp) / "missing.git")],
                check=True,
                capture_output=True,
            )
            broken = run_read("pull_request")
            self.assertEqual(broken["tree_state"], "red")
            self.assertIn("unable to verify origin/tree-state", broken["tree_state_reason"])

    def test_ci_mode_selects_checks_without_rust_caches(self):
        blocks = _workflow_job_blocks(".github/workflows/ci.yml")
        for job in ("rust-wasm-check", "rust-android-check", "rust-clippy", "rust-test-build"):
            with self.subTest(job=job):
                self.assertIn("needs.changes.outputs.ci_mode != 'fast'", blocks[job])
        for job in ("rust-format", "rust-audit"):
            with self.subTest(job=job):
                self.assertIn("needs.changes.outputs.ci_mode != 'warm'", blocks[job])
        self.assertIn("needs.changes.outputs.ci_mode == 'full'", blocks["tla-liveness"])
        for job, mode in (("ios-account-clippy", "!= 'fast'"), ("marmotkit-native-host", "== 'full'")):
            with self.subTest(job=job):
                self.assertIn(
                    "needs.changes.outputs.apple_opt_in == 'true' "
                    f"|| (needs.changes.outputs.ci_mode {mode} && needs.changes.outputs.run_ios == 'true')",
                    blocks[job],
                )

    def test_android_check_and_workflow_call_contracts(self):
        workflow = (ROOT / ".github/workflows/ci.yml").read_text()
        justfile = (ROOT / "Justfile").read_text()
        self.assertIn("  workflow_call:\n", workflow)
        self.assertIn("ANDROID_NDK_VERSION: 27.2.12479018", workflow)
        android_job = workflow.split("\n  rust-android-check:\n", 1)[1].split("\n  rust-clippy:\n", 1)[0]
        # `ci_runner.py prepare` deletes /usr/local/lib/android, so android-check must skip it.
        self.assertNotIn("ci_runner.py prepare", android_job)
        self.assertNotIn("Upload runner diagnostics", android_job)
        # CI and local development share the single `just android-check` recipe.
        self.assertIn("run: just android-check", android_job)
        self.assertIn("cargo check --locked --target aarch64-linux-android -p marmot-uniffi", justfile)
        self.assertIn("aarch64-linux-android26-clang", justfile)
        # Every checkout honors the Canary pin.
        checkouts = workflow.count("uses: actions/checkout@")
        pinned = workflow.count("ref: ${{ inputs.source_sha }}")
        self.assertEqual(checkouts, pinned)
        self.assertGreater(checkouts, 0)

    def test_required_ci_needs_every_gating_job(self):
        # Required CI is the only required check, so a job missing from its
        # needs can fail without blocking a merge.
        workflow = (ROOT / ".github/workflows/ci.yml").read_text()
        jobs = set(re.findall(r"(?m)^  ([a-z0-9-]+):\n", workflow.split("\njobs:\n", 1)[1]))
        required = workflow.split("\n  required-ci:\n", 1)[1].split("\n    runs-on:", 1)[0]
        needs = re.findall(r"(?m)^      - ([a-z0-9-]+)$", required)
        self.assertEqual(sorted(needs), sorted(jobs - {"required-ci"}))

    def test_pq_tests_run_unconditionally_and_engine_no_default_features_is_checked(self):
        # PQ ciphersuites are built unconditionally in cgka-engine, so no
        # crate may gate tests on the retired `pq-ciphersuites-experimental`
        # feature, the redundant `pq-ciphersuites` CI job stays retired, and
        # CI/Justfile verify `cgka-engine --no-default-features --all-targets`.
        workflow = (ROOT / ".github/workflows/ci.yml").read_text()
        justfile = (ROOT / "Justfile").read_text()
        self.assertNotIn("\n  pq-ciphersuites:\n", workflow)
        check_cmd = "cargo check -p cgka-engine --no-default-features --all-targets --locked"
        clippy_job = workflow.split("\n  rust-clippy:\n", 1)[1].split("\n  c-smoke:\n", 1)[0]
        self.assertIn(check_cmd, clippy_job)
        self.assertIn(check_cmd, justfile.split("\ncheck-engine-no-default-features:\n", 1)[1])

        pq_cfg = re.compile(r"#!?\[cfg(?:_attr)?\([^]]*pq-ciphersuites-experimental")
        for crate_dir in ("crates/cgka-engine", "crates/marmot-session", "crates/marmot-app", "crates/cgka-conformance-simulator"):
            for rs_file in (ROOT / crate_dir).rglob("*.rs"):
                self.assertIsNone(
                    pq_cfg.search(rs_file.read_text()),
                    f"{rs_file.relative_to(ROOT)} must not gate tests on pq-ciphersuites-experimental",
                )

    def test_exporters_run_without_uv_and_include_ignored_observability_tests(self):
        job = _workflow_job_blocks(".github/workflows/ci.yml")["rust-test-extras"]
        self.assertNotIn("astral-sh/setup-uv", job)
        self.assertRegex(
            job,
            r"(?m)^ +cargo test -p marmot-observability .* -- --include-ignored$",
        )
        self.assertIn("--test relay_telemetry_otlp", job)

    def test_relay_e2e_job_and_justfile_run_both_real_relay_tests_in_lockstep(self):
        workflow = (ROOT / ".github/workflows/ci.yml").read_text()
        justfile = (ROOT / "Justfile").read_text()
        relay_job = workflow.split("\n  relay-e2e:\n", 1)[1].split("\n  conformance-build:\n", 1)[0]
        e2e_recipe = justfile.split('\ne2e-test test="":\n', 1)[1].split("\nconformance:\n", 1)[0]
        ci_filter = re.search(r"-E '([^']+)'", relay_job)
        just_filter = re.search(r"-E '([^']+)'", e2e_recipe)
        self.assertIsNotNone(ci_filter, "expected nextest -E filter in relay-e2e job")
        self.assertIsNotNone(just_filter, "expected nextest -E filter in Justfile e2e-test")
        self.assertEqual(ci_filter.group(1), just_filter.group(1))
        for test_name in (
            "real_local_relays_deliver_cli_messages_over_sdk_path",
            "daemon_real_relay_keeps_live_subscriptions_without_polling_knobs",
        ):
            self.assertIn(f"test(={test_name})", ci_filter.group(1))

    def test_full_runs_use_nextest_profiles_without_a_default_filter(self):
        profiles = tomllib.loads((ROOT / ".config/nextest.toml").read_text())["profile"]
        workflow = (ROOT / ".github/workflows/ci.yml").read_text()
        used = set(re.findall(r"--profile (\S+)", workflow)) - {"minimal"}
        self.assertEqual(used, {"ci", "default"})
        for profile in used:
            with self.subTest(profile=profile):
                config = profiles.get(profile, {})
                self.assertNotIn("default-filter", config)
                # Platform overrides can set their own default-filter.
                for override in config.get("overrides", []):
                    self.assertNotIn("default-filter", override)

    def test_no_nextest_profile_counts_a_stopped_test_as_passed(self):
        profiles = tomllib.loads((ROOT / ".config/nextest.toml").read_text())["profile"]
        for name, config in profiles.items():
            timeouts = [config.get("slow-timeout")]
            timeouts += [override.get("slow-timeout") for override in config.get("overrides", [])]
            passes = any(isinstance(t, dict) and t.get("on-timeout") == "pass" for t in timeouts)
            with self.subTest(profile=name):
                self.assertFalse(passes)
        workflow = (ROOT / ".github/workflows/ci.yml").read_text()
        self.assertNotIn("--profile precheck", workflow)

    def test_pq_multi_device_journeys_reserve_full_nextest_worker_budget(self):
        overrides = tomllib.loads((ROOT / ".config/nextest.toml").read_text())["profile"]["default"]["overrides"]
        matched = [
            override
            for override in overrides
            if override.get("filter")
            == "package(cgka-conformance-simulator) & binary(app_runtime_journeys) & test(/^pq_multi_device_journeys::pq_md_/)"
        ]
        self.assertEqual(len(matched), 1)
        self.assertEqual(matched[0].get("threads-required"), "num-cpus")
        self.assertEqual(matched[0].get("priority"), 90)

    def test_ci_has_no_dead_merge_group_triggers_or_write_permissions(self):
        workflow = (ROOT / ".github/workflows/ci.yml").read_text()
        self.assertNotIn("merge_group", workflow)
        self.assertNotIn("merge-group-fail-fast", workflow)
        # Build and test jobs run third-party code; none of them may hold write permissions
        # or job-level continue-on-error.
        self.assertEqual(len(re.findall(r"(?m)^ +[a-z-]+: write$", workflow)), 0)
        self.assertEqual(len(re.findall(r"(?m)^    continue-on-error:", workflow)), 0)
        # Required CI must still run and fail on cancelled runs.
        self.assertIn("\n  required-ci:\n    name: Required CI\n", workflow)
        required = workflow.split("\n  required-ci:\n", 1)[1].split("\n    needs:\n", 1)[0]
        self.assertRegex(required, r"(?m)^    if: always\(\)$")


class CacheBudgetPolicyTests(unittest.TestCase):
    def test_only_ci_saves_rust_caches(self):
        # GitHub evicts the least recently used caches past 10 GB. Another
        # saving workflow would push out the caches CI restores (ci.yml header).
        saving = set()
        for workflow in sorted((ROOT / ".github/workflows").glob("*.y*ml")):
            for step in workflow.read_text().split("\n      - ")[1:]:
                if "uses: Swatinem/rust-cache@" not in step:
                    continue
                save_if = re.search(r"(?m)^          save-if: (.+)$", step)
                # rust-cache saves unless save-if says otherwise.
                save_if = save_if.group(1) if save_if else "true"
                with self.subTest(workflow=workflow.name, step=step.splitlines()[0]):
                    if save_if == "false":
                        continue
                    saving.add(workflow.name)
                    # Pull requests and merge groups only restore.
                    self.assertEqual(save_if, "${{ github.ref == 'refs/heads/master' }}")
        self.assertEqual(saving, {"ci.yml"})

    def test_no_workflow_or_action_saves_an_actions_cache_outside_rust_cache(self):
        # Outside Swatinem/rust-cache, no workflow or action saves an Actions cache.
        savers = [path.relative_to(ROOT).as_posix()
                  for path in sorted((ROOT / ".github").rglob("*.y*ml"))
                  if re.search(r"uses: actions/cache(/save)?@", path.read_text())]
        self.assertEqual(savers, [])

    def test_binding_packages_build_from_a_clean_target_directory(self):
        for workflow in ("bindings.yaml", "bindings-profile.yml", "c-bindings.yml"):
            with self.subTest(workflow=workflow):
                text = (ROOT / ".github/workflows" / workflow).read_text()
                self.assertNotIn("Swatinem/rust-cache", text)
                self.assertNotIn("actions/cache", text)

    def test_every_rust_job_states_its_incremental_setting(self):
        # Cargo.toml makes some crates incremental for local rebuilds. CI starts
        # cold, so there the caches would only cost build time and disk.
        silent = []
        for workflow in sorted((ROOT / ".github/workflows").glob("*.y*ml")):
            shared = workflow.read_text().split("\njobs:\n", 1)[0]
            for name, job in _workflow_job_blocks(f".github/workflows/{workflow.name}").items():
                if re.search(r"\b(cargo|rustup) ", job) and "CARGO_INCREMENTAL:" not in shared + job:
                    silent.append(f"{workflow.name}: {name}")
        self.assertEqual(silent, [])


class RcReleasePolicyTests(unittest.TestCase):
    DAY = dt.date(2026, 11, 26)

    def test_rc_latest_json_names_each_track_asset_with_its_url_and_checksum(self):
        version = "0.20.0-rc.1"
        releases = {
            prefix: {"assets": [{"name": f"{prefix}.zip", "size": 3, "digest": "sha256:" + "b" * 64}]}
            for prefix in rc_release.TRACK_PREFIXES
        }
        document = rc_release.latest_rc_document(
            version, "a" * 40, releases, "o/r", "https://run", today=self.DAY
        )
        self.assertEqual((document["version"], document["source_sha"], document["date"]),
                         (version, "a" * 40, "2026-11-26"))
        self.assertEqual(document["tracks"]["marmotc"], {
            "tag": "marmotc-v" + version,
            "release_url": "https://github.com/o/r/releases/tag/marmotc-v" + version,
            "assets": [{"name": "marmotc.zip", "sha256": "b" * 64, "size": 3,
                        "url": f"https://github.com/o/r/releases/download/marmotc-v{version}/marmotc.zip"}],
        })
        releases["marmotc"]["assets"][0]["digest"] = None
        with self.assertRaises(rc_release.ReleaseError):
            rc_release.latest_rc_document(version, "a" * 40, releases, "o/r", "https://run", today=self.DAY)

    def test_only_release_promotion_and_snapshot_runs_hold_the_lane(self):
        busy = rc_release.busy_release_runs({
            "bindings.yaml": [{"id": 1, "status": "in_progress", "event": "workflow_dispatch"},
                              {"id": 2, "status": "completed", "event": "push"}],
            "c-bindings.yml": [{"id": 3, "status": "queued", "event": "push"}],
            "promote-release.yml": [{"id": 7, "status": "in_progress", "event": "workflow_dispatch"}],
        })
        self.assertEqual([run["id"] for run in busy], [1, 3, 7])

    def test_rc_workflow_requires_tracks_and_all_gates_before_publish_and_owns_concurrency(self):
        workflow = (ROOT / ".github/workflows/rc-releases.yml").read_text()
        self.assertIn(
            "    needs: [plan, lane, simulator-nightly, convergence-hardening, marmotkit, marmotc, stable-upgrade]\n",
            workflow,
        )
        self.assertIn("needs.lane.outputs.lane_free == 'true'", workflow)
        self.assertIn("needs.simulator-nightly.result == 'success'", workflow)
        self.assertIn("needs.convergence-hardening.result == 'success'", workflow)
        upgrade_job = workflow.split("\n  stable-upgrade:\n", 1)[1].split("\n  publish:\n", 1)[0]
        publish_job = workflow.split("\n  publish:\n", 1)[1].split("\n  cleanup-drafts:\n", 1)[0]
        self.assertIn("    needs: [plan, marmotc]\n", upgrade_job)
        self.assertIn("    if: success() && !inputs.build_only && !inputs.dry_run\n", upgrade_job)
        self.assertIn("    permissions:\n      actions: read\n      contents: read\n", upgrade_job)
        self.assertIn("          name: marmot-c-linux\n", upgrade_job)
        self.assertLess(upgrade_job.index("pin-upgrade-inputs"), upgrade_job.index("gh release download"))
        self.assertNotIn("pin-upgrade-inputs", workflow.split("\n  stable-upgrade:\n", 1)[0])
        self.assertIn('--upgrade-inputs "$RUNNER_TEMP/rc-upgrade/upgrade-inputs.json"', publish_job)
        self.assertIn("needs.stable-upgrade.result == 'success'", publish_job)
        # Packaging overlaps the hardening/simulator gates, which only publish waits for.
        jobs = _load_workflow_yaml(".github/workflows/rc-releases.yml")["jobs"]
        self.assertEqual(jobs["lane"]["needs"], ["plan"])
        self.assertEqual(jobs["lane"]["if"], "success() && needs.plan.outputs.skip != 'true' && !inputs.dry_run")
        self.assertEqual(jobs["marmotkit"]["needs"], ["plan", "lane"])
        self.assertEqual(jobs["marmotc"]["needs"], ["plan", "lane"])
        self.assertEqual(workflow.count("    if: success() && needs.lane.outputs.lane_free == 'true'\n"), 2)
        self.assertEqual(
            workflow.count("    if: success() && needs.plan.outputs.skip != 'true' && !inputs.dry_run && !inputs.build_only\n"),
            2,
        )
        # cleanup-drafts runs only when publish was skipped, never deleting drafts after publish starts.
        cleanup_block = workflow.split("\n  cleanup-drafts:\n", 1)[1].split("\n  retention:\n", 1)[0]
        self.assertIn("needs.publish.result == 'skipped'", cleanup_block)
        self.assertIn("marmotkit, marmotc, stable-upgrade, publish]\n", cleanup_block)
        # A verification-only failure keeps complete drafts, so re-running the failed jobs can publish them.
        self.assertIn(
            "      !(needs.marmotkit.result == 'success' && needs.marmotc.result == 'success' && "
            "needs.stable-upgrade.result == 'success')\n",
            cleanup_block,
        )
        # A run that never got the lane must not drop an earlier run's drafts.
        self.assertIn("      needs.lane.outputs.lane_free == 'true' &&\n", cleanup_block)
        # Never gate runner.temp uploads with hashFiles() (which only matches GITHUB_WORKSPACE).
        self.assertNotIn("hashFiles(", workflow)
        self.assertIn("uses: ./.github/workflows/simulator-nightly.yml", workflow)
        self.assertIn("uses: ./.github/workflows/convergence-hardening.yml", workflow)
        self.assertIn("--suite all", upgrade_job)
        self.assertIn("  group: rc-releases\n", workflow)
        self.assertNotIn("git push", workflow)
        bindings = (ROOT / ".github/workflows/bindings.yaml").read_text()
        # RCs and promotions must not share a same-SHA snapshot's concurrency group.
        self.assertIn("  group: marmotkit-bindings-${{ inputs.release_version || inputs.source_sha || github.ref }}-",
                      bindings)
        # Simulator nightly and convergence hardening must pin inputs.source_sha on workflow_call.
        for wf in ("simulator-nightly.yml", "convergence-hardening.yml"):
            text = (ROOT / ".github/workflows" / wf).read_text()
            self.assertIn("  workflow_call:\n", text)
            self.assertIn("      source_sha:\n", text)
            self.assertIn("ref: ${{ inputs.source_sha }}", text)
        sim_text = (ROOT / ".github/workflows/simulator-nightly.yml").read_text()
        self.assertNotIn("\n  schedule:\n", sim_text)
        self.assertIn('CARGO_PROFILE_RELEASE_OPT_LEVEL: "3"', sim_text)

    def test_nightly_pq_auto_upgrade_and_container_campaigns_stay_wired(self):
        justfile = (ROOT / "Justfile").read_text()
        pq_recipe = justfile.split("\nsimulator-pq-auto-upgrade:\n", 1)[1].split("\n\n", 1)[0]
        for expected in (
            "app_reinit_auto_upgrade::public_app_reinit_auto_upgrade_moves_a_direct_message_and_a_group_to_one_post_quantum_successor",
            "pq_multi_device_journeys::pq_md_02_staggered_reinit_upgrade_across_devices_and_restart",
            "pq_multi_device_journeys::pq_md_05_push_v2_kem_hold_and_reinit_unblock",
            "mixed_pq_campaigns::rolling_upgrade_classical_to_pq_converges_on_single_reinit_successor",
        ):
            self.assertIn(expected, pq_recipe)
        # Canary runs both recipes too, so a break shows up after the merge that
        # caused it and not first in a release candidate build.
        canary_job = _workflow_job_blocks(".github/workflows/ci.yml")["conformance-extras"]
        for recipe in ("simulator-fast-maintenance", "simulator-pq-auto-upgrade"):
            self.assertIn(f"        run: just {recipe}\n", canary_job)
        sim_doc = _load_workflow_yaml(".github/workflows/simulator-nightly.yml")
        sim_blocks = _workflow_job_blocks(".github/workflows/simulator-nightly.yml")
        main_job_block = sim_blocks["simulator-nightly"]
        for expected in (
            "container_runtime::real_container_nodes_survive_network_shaping_and_reach_exact_state",
            "container_runtime::four_party_cross_route_recovery_containers_match_unified_route",
            "container_runtime::mixed_classical_and_pq_containers_converge_on_classical_under_faults_and_restart",
        ):
            self.assertIn(expected, main_job_block)

        # The fast-image rolling-upgrade PQ container campaign runs in its own
        # parallel job so its second image build does not serialize against the
        # main nightly lane wall-clock budget.
        self.assertIn("rolling-upgrade-pq-containers", sim_blocks)
        rolling_job = sim_doc["jobs"]["rolling-upgrade-pq-containers"]
        self.assertNotIn("needs", rolling_job)
        self.assertEqual(rolling_job["if"], "${{ !inputs.recovery_only }}")
        step_timeouts = sum(
            step["timeout-minutes"]
            for step in rolling_job["steps"]
            if "timeout-minutes" in step
        )
        self.assertGreaterEqual(
            rolling_job["timeout-minutes"],
            step_timeouts + 15,
            "job timeout must leave setup/upload/alert headroom above timed steps",
        )
        rolling_job_block = sim_blocks["rolling-upgrade-pq-containers"]
        self.assertIn("ref: ${{ inputs.source_sha }}", rolling_job_block)
        for required_in_rolling in (
            "cargo build -p convergence-campaign-runner --bin cgka-distributed-campaign --locked",
            "cargo nextest run -p convergence-campaign-runner --features test-policy-overrides --test campaign --locked --no-run",
            "collect-observation",
            "check-budget nightly",
            "observed-usage.v1.json",
            "budget-evaluation.v1.json",
        ):
            self.assertIn(required_in_rolling, rolling_job_block)
        for expected in (
            "container_runtime::rolling_upgrade_classical_to_pq_containers_converge_on_reinit_successor",
            "--build-arg CARGO_FEATURES=test-policy-overrides",
            "CGKA_CONVERGENCE_FAST_IMAGE: marmot-conformance:local-fast",
            "--name distributed-fast-image-build",
            "--name rolling-upgrade-pq-container-campaign",
            "name: cgka-rolling-upgrade-pq-container-evidence",
        ):
            self.assertIn(expected, rolling_job_block)
            self.assertNotIn(expected, main_job_block)
        rc_upgrade_run = (ROOT / "scripts/rc-upgrade/run.py").read_text()
        self.assertIn("CASES = ALL_CASES", rc_upgrade_run)
        self.assertEqual(
            rc_release.UPGRADE_CASES,
            (
                "queued-send",
                "owed-welcome",
                "owed-unsealed-welcome",
                "unsettled-commit",
                "two-peer-upgrade",
                "linked-device-upgrade",
            ),
        )

    def test_convergence_lanes_run_every_stage_and_name_each_failure(self):
        # An RC used to surface one failure at a time: the first failed stage hid the rest.
        result = subprocess.run(
            ["bash", "-c", "source scripts/keep_going.sh; run false; run echo second; run sh -c 'exit 3'"],
            cwd=ROOT, text=True, capture_output=True,
        )
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, "second\n")
        self.assertEqual(result.stderr, "error: 2 stage(s) failed:\n  false\n  sh -c exit 3\n")
        passing = subprocess.run(["bash", "-c", "source scripts/keep_going.sh; run true"], cwd=ROOT)
        self.assertEqual(passing.returncode, 0)

        justfile = (ROOT / "Justfile").read_text()
        for recipe in ("convergence-nightly-lane", "simulator-full", "simulator-pq-auto-upgrade",
                       "adversarial-reliability-ci", "convergence-verification-ci"):
            body = justfile.split(f"\n{recipe}:", 1)[1].split("\n\n", 1)[0]
            shebang, source, *stages = [line.strip() for line in body.splitlines()[1:]]
            self.assertEqual((shebang, source), ("#!/usr/bin/env bash", "source scripts/keep_going.sh"), recipe)
            for stage in stages:
                with self.subTest(recipe=recipe, stage=stage):
                    self.assertRegex(stage, r"^(run|rm -rf --) ")
                    if stage.startswith(("run cargo nextest run", "run cargo test")):
                        self.assertIn(" --no-fail-fast ", f"{stage} ")

    def test_rc_runs_the_shared_nightly_suite_once(self):
        rc = _load_workflow_yaml(".github/workflows/rc-releases.yml")["jobs"]
        hardening = _load_workflow_yaml(".github/workflows/convergence-hardening.yml")["jobs"]
        # The RC skips the hardening job because it requires the nightly job for the same commit...
        self.assertIs(rc["convergence-hardening"]["with"]["app_catalog_only"], True)
        self.assertEqual(rc["simulator-nightly"]["with"]["source_sha"],
                         rc["convergence-hardening"]["with"]["source_sha"])
        self.assertNotIn("recovery_only", rc["simulator-nightly"]["with"])
        self.assertEqual(hardening["hardening"]["if"], "${{ !inputs.app_catalog_only }}")
        self.assertNotIn("if", hardening["app-catalog"])
        # ...and because the nightly job runs all of it: the same recipe, and every container test.
        nightly = (ROOT / ".github/workflows/simulator-nightly.yml").read_text()
        weekly_steps = {step["name"]: step.get("run", "") for step in hardening["hardening"]["steps"]}
        self.assertIn("-- just convergence-nightly-lane\n", weekly_steps["Run weekly/manual lane"])
        self.assertIn("-- just convergence-nightly-lane\n", nightly)
        # ...and keeps the evidence: every root the job budgets is also uploaded.
        steps = {step["name"]: step for step in
                 _load_workflow_yaml(".github/workflows/simulator-nightly.yml")["jobs"]["simulator-nightly"]["steps"]}
        upload = steps["Upload nightly vector report"]
        self.assertEqual(upload["if"], "always()")
        roots = re.findall(r"--artifact-root (\S+)", steps["Collect nightly lane observation"]["run"])
        self.assertIn("target/cgka-adversarial-reliability-ci", roots)
        self.assertLessEqual(set(roots), set(upload["with"]["path"].split()))
        container_tests = re.findall(
            r"#\[ignore[^\n]*\]\nasync fn (\w+)",
            (ROOT / "crates/convergence-campaign-runner/tests/campaign/container_runtime.rs").read_text(),
        )
        self.assertGreaterEqual(len(container_tests), 4)
        for name in container_tests:
            self.assertIn(f"test(=container_runtime::{name})", nightly)

    def test_simulator_nightly_alerts_via_explicit_workflow_call_input_from_scheduled_rc(self):
        sim = (ROOT / ".github/workflows/simulator-nightly.yml").read_text()
        rc = (ROOT / ".github/workflows/rc-releases.yml").read_text()

        # `simulator-nightly.yml` has no `schedule` trigger; gating on `github.event_name == 'schedule'`
        # or `github.workflow == 'Simulator Nightly'` made all three failure alerts dead code.
        self.assertNotIn("github.workflow == 'Simulator Nightly'", sim)
        self.assertNotIn("github.event_name == 'schedule'", sim)
        call_block = sim.split("\n  workflow_call:\n", 1)[1].split("\npermissions:\n", 1)[0]
        self.assertRegex(
            call_block,
            r"(?s)      report_failure:\n(?:        [^\n]+\n)*?        default: false\n        type: boolean\n",
        )
        for step_name in (
            "Report nightly failure",
            "Report scheduled rolling-upgrade PQ container failure",
            "Report scheduled relay runtime failure",
            "Report scheduled recovery failure",
        ):
            with self.subTest(step=step_name):
                step = sim.split(f"      - name: {step_name}\n", 1)[1].split("\n      - name:", 1)[0]
                self.assertIn("        if: ${{ failure() && inputs.report_failure == true }}\n", step)

        rc_sim_job = rc.split("\n  simulator-nightly:\n", 1)[1].split("\n  convergence-hardening:\n", 1)[0]
        self.assertIn("      issues: write\n", rc_sim_job)
        self.assertIn("      report_failure: ${{ github.event_name == 'schedule' }}\n", rc_sim_job)

    def test_all_workflows_and_bisect_classifier_align_on_one_cargo_nextest_version(self):
        expected_version = "0.9.132"
        found: list[tuple[str, str]] = []
        for path in sorted((ROOT / ".github/workflows").glob("*.y*ml")):
            text = path.read_text()
            for match in re.finditer(r"cargo-nextest@([0-9]+\.[0-9]+\.[0-9]+)", text):
                found.append((path.name, match.group(1)))
            for match in re.finditer(
                r"Install pinned cargo-nextest.*?version=([0-9]+\.[0-9]+\.[0-9]+)", text, re.S
            ):
                found.append((path.name, match.group(1)))
        self.assertTrue(
            {"ci.yml", "simulator-nightly.yml", "convergence-hardening.yml"} <= {wf for wf, _ in found},
            f"expected nextest pins in core/scheduled workflows, got {found}",
        )
        drifted = [(wf, ver) for wf, ver in found if ver != expected_version]
        self.assertEqual(drifted, [], f"drifted cargo-nextest pins: {drifted}")
        classifier = (ROOT / "scripts/bisect_agent/classifier.py").read_text()
        self.assertIn(expected_version, classifier)
        self.assertNotIn("0.9.148", classifier)

    def test_release_drafts_are_staged_and_published_with_the_release_token(self):
        # GitHub answers the workflow token's draft-release POST with 403 "Resource not
        # accessible by integration" (0.20.0-rc.3), so callers pass RELEASE_TOKEN to each track.
        workflows = ROOT / ".github/workflows"
        for caller in ("rc-releases.yml", "promote-release.yml"):
            text = (workflows / caller).read_text()
            for track in ("bindings.yaml", "c-bindings.yml"):
                with self.subTest(caller=caller, track=track):
                    call = text.split(f"uses: ./.github/workflows/{track}\n", 1)[1].split("\n\n", 1)[0]
                    self.assertIn("stage_token: ${{ secrets.RELEASE_TOKEN }}", call)
        for track in ("bindings.yaml", "c-bindings.yml"):
            with self.subTest(track=track):
                text = (workflows / track).read_text()
                self.assertIn("    secrets:\n      stage_token:\n", text)
                self.assertEqual(text.count("GH_TOKEN: ${{ secrets.stage_token || secrets.GITHUB_TOKEN }}"), 1)
        rc = (workflows / "rc-releases.yml").read_text()
        self.assertIn("Preflight release credentials", rc)
        publish = rc.split("- name: Publish the RC pre-releases and update rc-meta", 1)[1].split("run:", 1)[0]
        self.assertIn("GH_TOKEN: ${{ secrets.RELEASE_TOKEN }}", publish)
        self.assertIn("META_GH_TOKEN: ${{ secrets.GITHUB_TOKEN }}", publish)

    def test_promote_workflow_skips_test_lanes_and_requires_metadata_diff_guard(self):
        workflow = (ROOT / ".github/workflows/promote-release.yml").read_text()
        self.assertIn("  workflow_dispatch:\n", workflow)
        self.assertIn("      rc_version:\n", workflow)
        self.assertIn("      override_version:\n", workflow)
        self.assertNotIn("publish_crates_io", workflow)
        self.assertIn("Preflight release credentials", workflow)
        self.assertIn("META_GH_TOKEN: ${{ secrets.GITHUB_TOKEN }}", workflow)
        self.assertIn("PR_GH_TOKEN: ${{ secrets.RELEASE_TOKEN }}", workflow)
        self.assertIn("REF_GH_TOKEN: ${{ secrets.RELEASE_TOKEN }}", workflow)
        commit_step = workflow.split("- name: Push GitHub-signed release commit to release branch", 1)[1].split("run:", 1)[0]
        self.assertIn("GH_TOKEN: ${{ secrets.GITHUB_TOKEN }}", commit_step)
        self.assertIn("REF_GH_TOKEN: ${{ secrets.RELEASE_TOKEN }}", commit_step)
        sync_step = workflow.split("- name: Open signed docs and next-dev sync PR back to master", 1)[1].split("run:", 1)[0]
        self.assertIn("REF_GH_TOKEN: ${{ secrets.RELEASE_TOKEN }}", sync_step)
        upload_step = workflow.split("- name: Upload stamped release notes", 1)[1].split("- name:", 1)[0]
        self.assertIn("overwrite: true", upload_step)
        self.assertIn("validate-published-ios:", workflow)
        self.assertIn("validate-published-macos:", workflow)
        self.assertIn("\n  open-sync-pr:\n", workflow)
        self.assertIn("python3 scripts/promote_release.py verify-metadata-diff", workflow)
        self.assertIn("uses: ./.github/workflows/bindings.yaml", workflow)
        self.assertIn("uses: ./.github/workflows/c-bindings.yml", workflow)
        self.assertNotIn("simulator-nightly.yml", workflow)
        self.assertNotIn("convergence-hardening.yml", workflow)
        self.assertNotIn("cargo test", workflow)
        self.assertNotIn("cargo nextest", workflow)

    def test_a_failed_scheduled_rc_reports_to_one_open_issue(self):
        workflow = (ROOT / ".github/workflows/rc-releases.yml").read_text()
        jobs = re.findall(r"^  ([a-z][a-z-]*):\n", workflow.split("\njobs:\n", 1)[1], re.MULTILINE)
        report = workflow.split("\n  report:\n", 1)[1].split("\n    steps:\n", 1)[0]
        self.assertIn(f"    needs: [{', '.join(job for job in jobs if job != 'report')}]\n", report)
        self.assertIn("    if: github.event_name == 'schedule' && !cancelled() && "
                      "(failure() || contains(needs.*.result, 'cancelled'))\n", report)
        self.assertIn("    permissions:\n      issues: write\n", report)

        script = workflow_step("rc-releases.yml", "Open or update the RC failure issue")
        fake_gh = textwrap.dedent("""\
            gh() {
              if [[ "$1 $2" == "issue list" ]]; then
                while [[ "$1" != --jq ]]; do shift; done
                jq -r "$2" <<<"$ISSUES"
                return
              fi
              printf '%s\\n' "$*" >>"$LOG"
            }
        """)
        needs = json.dumps({"plan": {"result": "success"}, "marmotc": {"result": "failure"},
                            "marmotkit": {"result": "cancelled"}, "publish": {"result": "skipped"},
                            "retention": {"result": "failure"}})
        body = ("--body The scheduled RC (0.20.0-rc.1) failed for abc123 "
                "(failed jobs: marmotc, marmotkit (cancelled), retention). Run: https://run")
        for issues, expected in [
            ([{"number": 9, "title": "RC release failed twice"}],
             f"issue create --repo o/r --title RC release failed {body}"),
            ([{"number": 9, "title": "RC release failed twice"}, {"number": 12, "title": "RC release failed"}],
             f"issue comment 12 --repo o/r {body}"),
        ]:
            with self.subTest(issues=issues), tempfile.TemporaryDirectory() as tmp:
                log = Path(tmp) / "gh.log"
                subprocess.run(
                    ["bash", "-c", fake_gh + script], check=True, timeout=10,
                    env={**os.environ, "ISSUES": json.dumps(issues), "LOG": str(log), "NEEDS": needs,
                         "REPO": "o/r", "RUN_URL": "https://run", "SOURCE_SHA": "abc123",
                         "RC_VERSION": "0.20.0-rc.1"},
                )
                self.assertEqual(log.read_text(), expected + "\n")

    def test_tag_pushed_release_workflows_ignore_rc_and_nightly_tags(self):
        for workflow, prefix in [("bindings.yaml", "marmotkit"), ("c-bindings.yml", "marmotc")]:
            with self.subTest(workflow=workflow):
                text = (ROOT / ".github/workflows" / workflow).read_text()
                self.assertIn(f'      - "!{prefix}-v*-nightly.*"\n', text)
                self.assertIn(f'      - "!{prefix}-v*-rc.*"\n', text)
                self.assertIn("  workflow_call:\n", text)
                self.assertIn("      release_version:\n", text)
                # Tag pushes and dispatches have no release_version input at all (null), so
                # conditions must test truthiness rather than compare with ''.
                self.assertIsNone(re.search(r"inputs\.release_version\s*[!=]=", text))
                self.assertIn("inputs.release_version }}", text)

    def test_rcs_are_scheduled_pre_releases_that_never_become_latest(self):
        workflow = (ROOT / ".github/workflows/rc-releases.yml").read_text()
        self.assertIn('    - cron: "17 0 * * *"\n', workflow)
        script = (ROOT / "scripts/rc_release.py").read_text()
        self.assertIn('"make_latest": "false"', script)
        self.assertNotIn('"make_latest": "true"', script)
        self.assertEqual(rc_release.RETENTION_DAYS, 30)
        bindings = (ROOT / ".github/workflows/bindings.yaml").read_text()
        self.assertIn(
            '          if [[ "$IS_RC" == "true" ]]; then\n'
            '            title="v$version - MarmotKit"\n'
            '            release_flags=(--prerelease --latest=false --target "$SOURCE_SHA")\n',
            bindings,
        )


class FlakeReportPolicyTests(unittest.TestCase):
    def test_reads_actions_and_writes_only_issues(self):
        workflow = (ROOT / ".github/workflows/flake-report.yml").read_text()
        self.assertIn("permissions:\n  actions: read\n  contents: read\n  issues: write\n\n", workflow)
        self.assertNotIn("pull_request", workflow)
        # GITHUB_TOKEN's hourly budget is shared with CI; leave most of it.
        self.assertIn("--reserve 600", workflow_step("flake-report.yml", "Build the leaderboard"))

    def test_replaces_the_body_of_one_open_leaderboard_issue(self):
        script = workflow_step("flake-report.yml", "Replace the leaderboard issue body")
        fake_gh = textwrap.dedent("""\
            gh() {
              if [[ "$1 $2" == "issue list" ]]; then
                while [[ "$1" != --jq ]]; do shift; done
                jq -r "$2" <<<"$ISSUES"
                return
              fi
              printf '%s\\n' "$*" >>"$LOG"
            }
        """)
        for issues, expected in [
            ([{"number": 9, "title": "Flaky test leaderboard (old)"}],
             "issue create --repo o/r --title Flaky test leaderboard --body-file board.md"),
            ([{"number": 9, "title": "Flaky test leaderboard (old)"}, {"number": 12, "title": "Flaky test leaderboard"}],
             "issue edit 12 --repo o/r --body-file board.md"),
        ]:
            with self.subTest(issues=issues), tempfile.TemporaryDirectory() as tmp:
                log = Path(tmp) / "gh.log"
                subprocess.run(
                    ["bash", "-c", fake_gh + script], check=True, timeout=10,
                    env={**os.environ, "ISSUES": json.dumps(issues), "LOG": str(log), "REPO": "o/r",
                         "LEADERBOARD": "board.md"},
                )
                self.assertEqual(log.read_text(), expected + "\n")


class FakeRcGitHub:
    """In-memory stand-in for the GitHub calls that publish_rc makes."""

    SHA = "a" * 40
    C_ARCHIVE_SHA = "c" * 64

    def __init__(self, version: str, *, verified: bool = True):
        self.repository = "o/r"
        self.verified = verified
        self.fail_patch: set[str] = set()
        self.compare_status = "ahead"
        self.tags: dict[str, str] = {}
        self.meta_head: str | None = None
        self.meta_files: dict[str, str] = {}
        self.commits: dict[str, dict] = {}
        self.trees: dict[str, dict[str, str]] = {}
        self.blobs: dict[str, str] = {}
        self.releases = {}
        for index, (prefix, title) in enumerate(rc_release.TRACKS):
            tag = f"{prefix}-v{version}"
            self.releases[tag] = {
                "id": index, "tag_name": tag, "name": f"v{version} - {title}", "draft": True,
                "prerelease": True, "target_commitish": self.SHA, "immutable": False,
                "assets": [{"name": f"{prefix}.zip", "size": 1, "digest": "sha256:" + "c" * 64}],
            }
        archive = f"marmot-c-linux-x86_64-{version}.zip"
        checksum = f"{self.C_ARCHIVE_SHA}  {archive}\n".encode("ascii")
        self.releases[f"marmotc-v{version}"]["assets"] = [
            {"name": archive, "size": 1, "digest": f"sha256:{self.C_ARCHIVE_SHA}"},
            {"name": f"{archive}.sha256", "size": len(checksum),
             "digest": f"sha256:{hashlib.sha256(checksum).hexdigest()}"},
        ]

    def repo(self, suffix):
        return f"repos/o/r/{suffix}"

    def release_for_tag(self, tag):
        release = self.releases.get(tag)
        return dict(release) if release else None

    def tag_commit(self, tag):
        return self.tags.get(tag)

    def read_latest_rc(self):
        raw = self.meta_files.get(rc_release.RC_LATEST_FILE)
        return json.loads(raw) if raw else None

    def read_rc_counters(self):
        raw = self.meta_files.get(rc_release.RC_COUNTERS_FILE)
        return json.loads(raw).get("highest_rc", {}) if raw else {}

    def get(self, path, *, allow_404=False):
        suffix = path.removeprefix("repos/o/r/")
        if suffix.startswith("releases/"):
            release = next(r for r in self.releases.values() if r["id"] == int(suffix.split("/")[1]))
            return dict(release)
        if suffix.startswith("compare/"):
            base, head = suffix.removeprefix("compare/").removesuffix("?per_page=1").split("...")
            if base == head:
                return {"status": "identical"}
            # compare_status describes the candidate relative to the latest RC, so swapped ends invert it.
            swapped = {"ahead": "behind", "behind": "ahead"}
            return {"status": self.compare_status if head == self.SHA else swapped[self.compare_status]}
        if suffix == f"git/ref/heads/{rc_release.META_BRANCH}":
            return {"object": {"sha": self.meta_head}} if self.meta_head else None
        if suffix.startswith("git/commits/"):
            sha = suffix.removeprefix("git/commits/")
            return {"sha": sha, "tree": {"sha": self.commits[sha]["tree"]}}
        raise AssertionError(path)

    def request(self, method, path, body=None, **_):
        suffix = path.removeprefix("repos/o/r/")
        if method == "DELETE" and suffix.startswith("releases/"):
            rid = int(suffix.split("/")[1])
            tag = next(t for t, r in self.releases.items() if r["id"] == rid)
            del self.releases[tag]
            return None, ""
        if method == "PATCH" and suffix.startswith("releases/"):
            release = next(r for r in self.releases.values() if r["id"] == int(suffix.split("/")[1]))
            if release["tag_name"] in self.fail_patch:
                self.fail_patch.discard(release["tag_name"])
                raise rc_release.ReleaseError(f"PATCH {path} failed with HTTP 502")
            assert body == {"draft": False, "prerelease": True, "make_latest": "false"}
            release.update(draft=False, immutable=True)
            self.tags[release["tag_name"]] = release["target_commitish"]
            return None, ""
        if suffix == "git/blobs":
            sha = f"blob{len(self.blobs)}"
            self.blobs[sha] = body["content"]
            return {"sha": sha}, ""
        if suffix == "git/trees":
            base = dict(self.trees.get(body.get("base_tree", ""), {}))
            for entry in body["tree"]:
                base[entry["path"]] = self.blobs[entry["sha"]]
            tree_sha = f"tree{len(self.trees)}"
            self.trees[tree_sha] = base
            return {"sha": tree_sha}, ""
        if suffix == "git/commits":
            assert "author" not in body and "committer" not in body
            sha = f"commit{len(self.commits)}"
            self.commits[sha] = body
            return {"sha": sha, "verification": {"verified": self.verified, "reason": "valid"}}, ""
        if (method, suffix) in (("PATCH", f"git/refs/heads/{rc_release.META_BRANCH}"), ("POST", "git/refs")):
            assert body.get("force") in (None, False)
            self.meta_head = body["sha"]
            tree = self.commits[body["sha"]]["tree"]
            self.meta_files = dict(self.trees[tree])
            return None, ""
        raise AssertionError((method, path))


class RcPublishTests(unittest.TestCase):
    VERSION = "0.20.0-rc.1"
    DAY = dt.date(2026, 11, 26)

    def setUp(self):
        stable = {"version": "0.19.0", "sha": "b" * 40, "bundle_sha256": "d" * 64}
        candidate = {"version": self.VERSION, "sha": FakeRcGitHub.SHA}
        self.upgrade_inputs = {
            "stable": {**stable, "checksum_sha256": "e" * 64},
            "candidate": {**candidate, "workspace_version": "0.20.0-dev"},
        }
        self.upgrade_evidence = {
            "schema": 1, "status": "passed",
            "stable": stable,
            "candidate": {**candidate, "bundle_sha256": FakeRcGitHub.C_ARCHIVE_SHA},
            "results": [
                {"case": case, "mode": mode, "status": "passed"}
                for case in (
                    "queued-send",
                    "owed-welcome",
                    "owed-unsealed-welcome",
                    "unsettled-commit",
                    "two-peer-upgrade",
                    "linked-device-upgrade",
                )
                for mode in ("upgrade", "same-version")
            ] + [{"case": "owed-welcome", "mode": "resume-disabled", "status": "rejected"}],
        }

    def publish(self, gh, *, impact=None, delta=None, notes=None):
        with unittest.mock.patch.object(rc_release.time, "sleep"):
            return rc_release.publish_rc(
                gh, self.VERSION, FakeRcGitHub.SHA, "https://run",
                upgrade_inputs=self.upgrade_inputs, upgrade_evidence=self.upgrade_evidence,
                impact_report=impact, signature_delta=delta, integration_notes=notes, today=self.DAY,
            )

    def test_incomplete_or_unbound_upgrade_verdict_publishes_nothing(self):
        for field, key, replacement, message in (
            ("status", None, "failed", "verdict did not pass"),
            ("results", 4, {"case": "owed-unsealed-welcome", "mode": "upgrade", "status": "skipped"},
             "does not cover every required case"),
            ("stable", "bundle_sha256", "f" * 64, "does not match the pinned stable archive"),
            ("candidate", "sha", "f" * 40, "does not match the planned candidate version and SHA"),
            ("candidate", "bundle_sha256", "f" * 64, "release assets do not match the tested candidate archive"),
        ):
            with self.subTest(field=field, key=key):
                gh = FakeRcGitHub(self.VERSION)
                target, index = (self.upgrade_evidence, field) if key is None else (self.upgrade_evidence[field], key)
                old, target[index] = target[index], replacement
                try:
                    with self.assertRaisesRegex(rc_release.ReleaseError, message):
                        self.publish(gh)
                finally:
                    target[index] = old
                self.assertEqual(gh.tags, {})
                self.assertIsNone(gh.read_latest_rc())

    def test_publish_rechecks_the_c_draft_after_publishing_marmotkit(self):
        gh = FakeRcGitHub(self.VERSION)
        c_tag = f"marmotc-v{self.VERSION}"
        c_draft = gh.releases[c_tag]
        replacement = {**c_draft, "assets": [
            {**c_draft["assets"][0], "digest": "sha256:" + "f" * 64}, c_draft["assets"][1],
        ]}
        get = gh.get

        def substitute_c_draft(path, **kwargs):
            if path == gh.repo(f"releases/{c_draft['id']}"):
                return replacement
            return get(path, **kwargs)

        with (
            unittest.mock.patch.object(gh, "get", side_effect=substitute_c_draft),
            self.assertRaisesRegex(rc_release.ReleaseError, "release assets do not match the tested candidate archive"),
        ):
            self.publish(gh)
        self.assertEqual(gh.tags, {f"marmotkit-v{self.VERSION}": FakeRcGitHub.SHA})
        self.assertIsNone(gh.read_latest_rc())

    def test_substituted_staged_checksum_publishes_nothing(self):
        gh = FakeRcGitHub(self.VERSION)
        gh.releases["marmotc-v" + self.VERSION]["assets"][1]["digest"] = "sha256:" + "f" * 64
        with self.assertRaisesRegex(rc_release.ReleaseError, "release assets do not match the tested candidate archive"):
            self.publish(gh)
        self.assertEqual(gh.tags, {})
        self.assertIsNone(gh.read_latest_rc())

    def test_publishes_both_tracks_then_rc_meta_files_on_orphan_branch(self):
        gh = FakeRcGitHub(self.VERSION)
        self.publish(
            gh,
            impact={"impact": "minor", "baseline_tag": "v0.19.0", "baseline_sha": "b" * 40, "triggers": ["mig"]},
            delta={"schema": 1, "uniffi": {"breaking": []}},
            notes="# Notes\n",
        )
        self.assertTrue(all(not r["draft"] and r["immutable"] for r in gh.releases.values()))
        latest = gh.read_latest_rc()
        self.assertEqual(latest["version"], self.VERSION)
        self.assertEqual(sorted(latest["tracks"]), ["marmotc", "marmotkit"])
        self.assertIn(rc_release.RC_DELTA_FILE, gh.meta_files)
        self.assertIn(rc_release.RC_IMPACT_FILE, gh.meta_files)
        self.assertIn(rc_release.RC_NOTES_FILE, gh.meta_files)
        self.assertIn(f"{rc_release.RC_RELEASES_DIR}/{self.VERSION}.json", gh.meta_files)
        self.assertEqual(gh.commits[gh.meta_head]["parents"], [])

    def test_a_missing_or_wrong_track_publishes_nothing(self):
        for breakage in ("missing", "target", "title"):
            with self.subTest(breakage=breakage):
                gh = FakeRcGitHub(self.VERSION)
                tag = "marmotc-v" + self.VERSION
                if breakage == "missing":
                    del gh.releases[tag]
                elif breakage == "target":
                    gh.releases[tag]["target_commitish"] = "b" * 40
                else:
                    gh.releases[tag]["name"] = "v0.20.0 - Marmot C"
                with self.assertRaises(rc_release.ReleaseError):
                    self.publish(gh)
                self.assertTrue(all(r["draft"] for r in gh.releases.values() if r["tag_name"] != tag))
                self.assertIsNone(gh.read_latest_rc())

    def test_a_failed_publication_resumes_after_cleanup_without_moving_latest_early(self):
        gh = FakeRcGitHub(self.VERSION)
        latest = {"version": "0.19.1-rc.1", "source_sha": "b" * 40}
        gh.meta_files[rc_release.RC_LATEST_FILE] = json.dumps(latest)
        gh.fail_patch.add("marmotc-v" + self.VERSION)
        with self.assertRaisesRegex(rc_release.ReleaseError, "Published so far: marmotkit-v"):
            self.publish(gh)
        self.assertEqual(gh.read_latest_rc(), latest)
        self.assertTrue(gh.releases["marmotkit-v" + self.VERSION]["immutable"])
        self.assertEqual(rc_release.cleanup_unpublished_drafts(gh, self.VERSION), [])
        self.publish(gh)
        self.assertTrue(all(not r["draft"] for r in gh.releases.values()))
        self.assertEqual(gh.read_latest_rc()["version"], self.VERSION)
        self.assertEqual(gh.read_rc_counters(), {"0.20.0": 1})
        commits = len(gh.commits)
        self.assertIsNone(self.publish(gh))
        self.assertEqual(len(gh.commits), commits)

    def test_a_superseded_candidate_publishes_nothing_and_keeps_latest(self):
        for status, version, source_sha in (
            ("behind", "0.19.1-rc.1", "b" * 40),
            ("diverged", "0.19.1-rc.1", "b" * 40),
            ("identical", "0.20.0-rc.2", FakeRcGitHub.SHA),
            ("identical", "0.21.0-rc.1", FakeRcGitHub.SHA),
        ):
            with self.subTest(status=status, version=version):
                latest = {"version": version, "source_sha": source_sha}
                gh = FakeRcGitHub(self.VERSION)
                gh.meta_files[rc_release.RC_LATEST_FILE] = json.dumps(latest)
                gh.compare_status = status
                with self.assertRaisesRegex(rc_release.ReleaseError, "is superseded"):
                    self.publish(gh)
                self.assertTrue(all(release["draft"] for release in gh.releases.values()))
                self.assertEqual(gh.read_latest_rc(), latest)

    def test_newer_source_or_a_forced_rebuild_replaces_latest(self):
        # Newer source wins even with a lower version: reverting a breaking change lowers the base.
        for version, source_sha in (("0.21.0-rc.1", "b" * 40), ("0.19.1-rc.9", FakeRcGitHub.SHA)):
            with self.subTest(version=version):
                gh = FakeRcGitHub(self.VERSION)
                gh.meta_files[rc_release.RC_LATEST_FILE] = json.dumps({"version": version, "source_sha": source_sha})
                self.publish(gh)
                self.assertEqual(gh.read_latest_rc()["version"], self.VERSION)

    def test_cleanup_drops_all_drafts_when_zero_tracks_were_published(self):
        gh = FakeRcGitHub(self.VERSION)
        deleted = rc_release.cleanup_unpublished_drafts(gh, self.VERSION)
        self.assertEqual(len(deleted), 2)
        self.assertEqual(gh.releases, {})

    def test_an_unverified_metadata_commit_never_moves_the_branch(self):
        gh = FakeRcGitHub(self.VERSION, verified=False)
        with self.assertRaisesRegex(rc_release.ReleaseError, "not verified"):
            self.publish(gh)
        self.assertIsNone(gh.meta_head)
        gh.verified = True
        self.publish(gh)
        self.assertEqual(gh.read_latest_rc()["source_sha"], FakeRcGitHub.SHA)

    def test_releases_and_snapshots_wait_only_for_an_rc_past_its_lane_wait(self):
        lane = rc_release.LANE_JOB
        step = rc_release.LANE_STEP
        building = rc_release.rc_is_building
        self.assertFalse(building([{"name": "Plan SemVer RC", "conclusion": "success"}]))
        # Pre-lane simulator/convergence gates must NOT hold the macOS release lane.
        self.assertFalse(building([
            {"name": "Plan SemVer RC", "status": "completed", "conclusion": "success"},
            {"name": "Simulator Nightly gate / Full simulator, campaigns, and vectors", "status": "in_progress", "conclusion": None},
            {"name": "Convergence Hardening gate / Weekly or release convergence hardening", "status": "in_progress", "conclusion": None},
        ]))
        self.assertFalse(building([{"name": lane, "conclusion": None,
                                    "steps": [{"name": step, "status": "in_progress", "conclusion": None}]}]))
        self.assertTrue(building([{"name": lane, "conclusion": None,
                                   "steps": [{"name": step, "status": "completed", "conclusion": "success"}]}]))
        self.assertTrue(building([{"name": lane, "conclusion": "success"}]))
        self.assertTrue(building([
            {"name": lane, "status": "completed", "conclusion": "success"},
            {"name": "MarmotKit / Build Apple libraries", "status": "in_progress", "conclusion": None},
        ]))
        # Once packaging finishes, the Ubuntu upgrade gate and publish do not hold the macOS lane.
        self.assertFalse(building([
            {"name": lane, "status": "completed", "conclusion": "success"},
            {"name": "MarmotKit / Create GitHub release", "status": "completed", "conclusion": "success"},
            {"name": "Marmot C / Publish Marmot C", "status": "completed", "conclusion": "success"},
            {"name": "Stable-to-candidate upgrade gate", "status": "in_progress", "conclusion": None},
            {"name": "Publish SemVer RC and rc-meta", "status": "queued", "conclusion": None},
        ]))
        # Verification can outlast packaging, and does not hold the lane either.
        self.assertFalse(building([
            {"name": lane, "status": "completed", "conclusion": "success"},
            {"name": "Simulator Nightly gate / Full simulator, campaigns, and vectors", "status": "in_progress", "conclusion": None},
            {"name": "MarmotKit / Create GitHub release", "status": "completed", "conclusion": "success"},
        ]))
        workflow = (ROOT / ".github/workflows/rc-releases.yml").read_text()
        self.assertIn(f"    name: {lane}\n", workflow)
        self.assertIn(f"      - name: {step}\n", workflow)

    def test_binding_jobs_never_inherit_a_skipped_ancestor(self):
        bindings = (ROOT / ".github/workflows/bindings.yaml").read_text()
        lane = bindings.split("\n  release-lane:\n", 1)[1].split("\n    steps:\n", 1)[0]
        self.assertNotIn("\n    if:", lane)
        self.assertIn("\n    needs: release-lane\n", bindings.split("\n  metadata:\n", 1)[1].split("\n    steps:", 1)[0])


class WorkspacePartitionGateTests(unittest.TestCase):
    def test_workspace_partition_gate_counts_ignored_tests_exactly_once(self):
        with tempfile.TemporaryDirectory() as tmp:
            cargo = Path(tmp) / "cargo"
            cargo.write_text(textwrap.dedent("""\
                #!/usr/bin/env bash
                set -eu
                if [[ $1 == metadata ]]; then
                    echo '{}'
                    exit
                fi
                [[ " $* " == *" --list-type binaries-only "* ]] && { echo '{}'; exit; }
                [[ " $* " == *" --profile ci "* && " $* " == *" -E all() "* ]] || exit 2
                ordinary='"a":{"ignored":false,"filter-match":{"status":"matches"}}'
                ignored='"b":{"ignored":true,"filter-match":{"status":"matches"}}'
                if [[ " $* " != *" --run-ignored all "* ]]; then
                    ignored="${ignored/matches/mismatch}"
                fi
                tests="$ordinary,$ignored"
                case " $* " in
                    *" --partition slice:1/2 "*) tests="$ordinary"
                        if [[ $CASE == duplicate ]]; then tests+=",$ignored"; fi ;;
                    *" --partition slice:2/2 "*) tests="$ignored"
                        if [[ $CASE == missing ]]; then tests=""; fi ;;
                esac
                if [[ $CASE == empty ]]; then tests=""; fi
                printf '{"rust-suites":{"pkg":{"testcases":{%s}}}}' "$tests"
                """))
            cargo.chmod(0o755)
            for case, code, marker in [("valid", 0, ""), ("missing", 1, "-pkg::b"),
                                       ("duplicate", 1, "+pkg::b"), ("empty", 1, "")]:
                with self.subTest(case=case):
                    result = subprocess.run(
                        ["bash", "scripts/check_ci_partitions.sh", "slice:2", "--workspace",
                         "--locked", "--profile", "ci", "-E", "all()"],
                        cwd=ROOT, capture_output=True, text=True, timeout=10,
                        env={**os.environ, "PATH": tmp + os.pathsep + os.environ["PATH"], "CASE": case},
                    )
                    self.assertEqual(result.returncode, code, result.stderr)
                    self.assertIn(marker, result.stdout)


class RunnerEvidenceTests(unittest.TestCase):
    def archive(self, root):
        raw = root / "fixture.tar"
        with tarfile.open(raw, "w") as tar:
            member = tarfile.TarInfo("target/debug/deps/fixture")
            member.size = 1001
            tar.addfile(member, io.BytesIO(b"x" * member.size))
        archive = root / "fixture.tar.zst"
        subprocess.run(["zstd", "--quiet", str(raw), "-o", str(archive)], check=True)
        return archive

    def test_manifest_checks_the_complete_compressed_stream_and_sizes_expanded_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            archive = self.archive(Path(tmp))
            ci_runner.manifest(archive)
            document = json.loads(ci_runner.manifest_path(archive).read_text())
            self.assertEqual(document["expanded_bytes"], 8192)
            self.assertEqual(document["archive_bytes"], archive.stat().st_size)
            archive.write_bytes(archive.read_bytes()[:-1])
            ci_runner.manifest_path(archive).unlink()
            result = subprocess.run([sys.executable, str(ROOT / "scripts/ci_runner.py"),
                                     "manifest", str(archive)], capture_output=True)
            self.assertEqual(result.returncode, 1)
            self.assertIn(b"CI infrastructure error", result.stderr)
            self.assertFalse(ci_runner.manifest_path(archive).exists())

    def test_bad_transfer_and_insufficient_disk_refuse_extraction(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            archive = self.archive(root)
            ci_runner.manifest(archive)
            contents = archive.read_bytes()
            archive.write_bytes(b"wrong transfer")
            with unittest.mock.patch.dict(os.environ, {"RUNNER_TEMP": tmp}):
                with self.assertRaisesRegex(ValueError, "checksum/size mismatch"):
                    ci_runner.extract(archive)
                archive.write_bytes(contents)
                # Boundary values exercise the actual admission calculation;
                # no unpacker is installed by this fixture.
                usage = type("Usage", (), {"total": 100, "used": 99, "free": 1})()
                with unittest.mock.patch.object(ci_runner.shutil, "disk_usage", return_value=usage):
                    with self.assertRaisesRegex(ValueError, "insufficient runner disk"):
                        ci_runner.extract(archive)
            self.assertTrue(archive.exists(), "a refused archive remains available for diagnosis")

    def test_command_failure_and_signal_survive_bounded_log_capture(self):
        cases = [("import sys; sys.stdout.write('x'*1100000); sys.exit(37)", 37),
                 ("import os,signal; os.kill(os.getpid(),signal.SIGTERM)", 143)]
        for program, expected in cases:
            with self.subTest(expected=expected), tempfile.TemporaryDirectory() as tmp:
                result = subprocess.run(
                    [sys.executable, str(ROOT / "scripts/ci_runner.py"), "run", "fixture",
                     "--", sys.executable, "-c", program], cwd=tmp,
                    env={**os.environ, "RUNNER_TEMP": tmp}, capture_output=True)
                self.assertEqual(result.returncode, expected, result.stderr)
                reports = Path(tmp) / "mdk-ci-reports"
                outcomes = [json.loads(p.read_text()) for p in reports.glob("fixture-*.json")]
                self.assertEqual(len(outcomes), 1)
                self.assertEqual(outcomes[0]["exit_code"], 37 if expected == 37 else -15)
                for log in reports.glob("*.log"):
                    self.assertEqual(log.stat().st_size, ci_runner.TAIL_BYTES)
                    self.assertEqual(log.stat().st_mode & 0o777, 0o600)

    def test_command_inherits_caller_umask_while_reports_stay_private(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = subprocess.run(
                [sys.executable, str(ROOT / "scripts/ci_runner.py"), "run", "umask",
                 "--", sys.executable, "-c",
                 "import os; os.mkdir('child-output'); assert os.stat('child-output').st_mode & 0o777 == 0o755"],
                cwd=tmp, env={**os.environ, "RUNNER_TEMP": tmp}, umask=0o022, capture_output=True)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            for report in (Path(tmp) / "mdk-ci-reports").iterdir():
                self.assertEqual(report.stat().st_mode & 0o777, 0o600)

    def test_evidence_write_error_preserves_the_command_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            stdout_buf = io.BytesIO()
            stdout = io.TextIOWrapper(stdout_buf, encoding="utf-8")
            stderr = io.StringIO()
            with unittest.mock.patch.dict(os.environ, {"RUNNER_TEMP": tmp}):
                with unittest.mock.patch.object(Path, "write_bytes", side_effect=OSError("No space left on device")):
                    with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                        code = ci_runner.run("full-disk", [sys.executable, "-c",
                                                      "print('command failure evidence'); raise SystemExit(37)"])
            stdout.flush()
            self.assertEqual(code, 37)
            self.assertIn("command failure evidence", stdout_buf.getvalue().decode("utf-8"))
            self.assertIn("CI evidence write failed: No space left on device", stderr.getvalue())
            outcome = json.loads(next((Path(tmp) / "mdk-ci-reports").glob("full-disk-*.json")).read_text())
            self.assertEqual(outcome["exit_code"], 37)

    def test_wrapper_cancellation_drains_the_child_and_records_interruption(self):
        # SIGTERM can arrive before the readiness write returns. Neither write
        # may hold a buffered stdout lock that the signal handler could reenter.
        program = """import os,signal,sys
signal.signal(signal.SIGTERM, lambda *_: (os.write(1, b'last cancellation evidence\\n'), sys.exit(0)))
os.write(1, b'ready for cancellation\\n')
signal.pause()
"""
        with tempfile.TemporaryDirectory() as tmp:
            with subprocess.Popen(
                [sys.executable, str(ROOT / "scripts/ci_runner.py"), "run", "cancelled",
                 "--", sys.executable, "-c", program], cwd=tmp,
                env={**os.environ, "RUNNER_TEMP": tmp}, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                text=True) as process:
                while "ready for cancellation" not in process.stdout.readline():
                    self.assertIsNone(process.poll(), "child must be ready before cancellation")
                process.terminate()
                output, error = process.communicate(timeout=10)
                self.assertEqual(process.returncode, 143, error)
                self.assertIn("last cancellation evidence", output)
            reports = Path(tmp) / "mdk-ci-reports"
            self.assertIn("last cancellation evidence", next(reports.glob("*.log")).read_text())
            outcome = json.loads(next(reports.glob("cancelled-*.json")).read_text())
            self.assertEqual(outcome, {"label": "cancelled", "exit_code": 0, "signal": 15})

    def test_sdk_cleanup_refuses_non_hosted_invocation(self):
        result = subprocess.run([sys.executable, str(ROOT / "scripts/ci_runner.py"), "prepare"],
                                env={**os.environ, "GITHUB_ACTIONS": "false"}, capture_output=True)
        self.assertEqual(result.returncode, 1)
        self.assertIn(b"only for GitHub-hosted Linux CI runners", result.stderr)

    def test_sdk_cleanup_budgets(self):
        archive_minimum = 32 * 1024**3
        precheck_minimum = 64 * 1024**3
        build_minimum = 32 * 1024**3
        for command, available, removed in (
            ("prepare-build", 93_131_423_744, False),
            ("prepare-build", build_minimum, False),
            ("prepare-build", build_minimum - 1, True),
            ("prepare-archive", archive_minimum, False),
            ("prepare-archive", archive_minimum - 1, True),
            ("prepare-precheck", precheck_minimum, False),
            ("prepare-precheck", precheck_minimum - 1, True),
            ("prepare", precheck_minimum, True),
        ):
            with self.subTest(command=command, available=available), tempfile.TemporaryDirectory() as tmp:
                sdk = Path(tmp) / "unused-sdk"
                sdk.mkdir()
                (sdk / "payload").write_text("keep unless space is needed")
                sudo = Path(tmp) / "sudo"
                sudo.write_text('#!/bin/sh\nexec "$@"\n')
                sudo.chmod(0o700)
                total = 2 * precheck_minimum
                def usage(_):
                    free = available if sdk.exists() else available + 1
                    return SimpleNamespace(total=total, used=total - free, free=free)

                with unittest.mock.patch.dict(os.environ, {
                    "RUNNER_TEMP": tmp, "GITHUB_ACTIONS": "true",
                    "MDK_RUNNER_ENVIRONMENT": "github-hosted",
                    "PATH": tmp + os.pathsep + os.environ["PATH"],
                }), unittest.mock.patch.object(sys, "platform", "linux"), \
                     unittest.mock.patch.object(sys, "argv", ["ci_runner.py", command]), \
                     unittest.mock.patch.object(os, "umask", return_value=0o22), \
                     unittest.mock.patch.object(ci_runner, "UNUSED_SDKS", (str(sdk),)), \
                     unittest.mock.patch.object(ci_runner.shutil, "disk_usage", side_effect=usage):
                    self.assertEqual(ci_runner.main(), 0)
                self.assertEqual(sdk.exists(), not removed)
                report = Path(tmp) / "mdk-ci-reports" / "disk.jsonl"
                stages = [json.loads(row)["stage"] for row in report.read_text().splitlines()]
                self.assertEqual(stages, ["before-sdk-cleanup",
                                          "after-sdk-cleanup" if removed else "sdk-cleanup-not-needed"])

    def test_build_requires_successful_cleanup_and_enough_remaining_space(self):
        usage = SimpleNamespace(total=64 * 1024**3, used=48 * 1024**3, free=16 * 1024**3)
        with tempfile.TemporaryDirectory() as tmp, unittest.mock.patch.dict(os.environ, {
            "RUNNER_TEMP": tmp, "GITHUB_ACTIONS": "true", "MDK_RUNNER_ENVIRONMENT": "github-hosted",
        }), unittest.mock.patch.object(sys, "platform", "linux"), \
             unittest.mock.patch.object(sys, "argv", ["ci_runner.py", "prepare-build"]), \
             unittest.mock.patch.object(os, "umask", return_value=0o22), \
             unittest.mock.patch.object(shutil, "disk_usage", return_value=usage), \
             unittest.mock.patch.object(subprocess, "run") as cleanup:
            with contextlib.redirect_stderr(io.StringIO()) as errors:
                self.assertEqual(ci_runner.main(), 1)
                self.assertIn("insufficient runner disk", errors.getvalue())
            cleanup.side_effect = subprocess.CalledProcessError(1, "sudo")
            with contextlib.redirect_stderr(io.StringIO()) as errors:
                self.assertEqual(ci_runner.main(), 1)
                self.assertIn("sudo", errors.getvalue())


class RunnerInfrastructurePolicyTests(unittest.TestCase):
    def test_producer_archives_carry_integrity_and_expanded_size_manifests(self):
        workflow = (ROOT / ".github/workflows/ci.yml").read_text()
        jobs = re.split(r"\n  (?=[a-z][a-z0-9-]*:\n)", workflow.split("\njobs:\n", 1)[1])
        producers = [job for job in jobs if "cargo nextest archive" in job]
        self.assertTrue(producers)
        for job in producers:
            with self.subTest(job=job.splitlines()[0]):
                self.assertIn("ci_runner.py prepare", job)
                self.assertLess(job.index("ci_runner.py prepare"), job.index("uses: Swatinem/rust-cache@"))
                self.assertIn("ci_runner.py manifest", job)
                self.assertIn(".tar.zst.manifest.json", job)

    def test_consumer_archive_downloads_are_bounded_and_retried_once(self):
        workflow = (ROOT / ".github/workflows/ci.yml").read_text()
        jobs = re.split(r"\n  (?=[a-z][a-z0-9-]*:\n)", workflow.split("\njobs:\n", 1)[1])
        consumers = [job for job in jobs if "actions/download-artifact@" in job]
        extractors = [job for job in jobs if "ci_runner.py extract " in job]
        self.assertTrue(consumers)
        self.assertEqual(
            {job.splitlines()[0].rstrip(":") for job in consumers},
            {job.splitlines()[0].rstrip(":") for job in extractors},
        )
        # Required CI checks the trailer outcome. Only retried downloads may otherwise ignore failure.
        self.assertEqual(len(re.findall(r"(?m)^        continue-on-error:", workflow)), len(consumers) + 1)
        for job in consumers:
            job_name = job.splitlines()[0].rstrip(":")
            with self.subTest(job=job_name):
                job_timeout = int(re.search(r"(?m)^    timeout-minutes: (\d+)$", job).group(1))
                steps = re.split(r"\n      - (?=name: )", job.split("\n    steps:\n", 1)[1])
                downloads = [(i, step) for i, step in enumerate(steps) if "actions/download-artifact@" in step]
                self.assertEqual(len(downloads), 2, "expected one bounded download and one bounded retry")
                (first_idx, first), (retry_idx, retry) = downloads
                self.assertEqual(retry_idx, first_idx + 1, "retry must follow the first download immediately")

                first_id = re.search(r"(?m)^        id: ([a-z0-9-]+)$", first)
                self.assertIsNotNone(first_id, "first download must declare an id")
                self.assertNotIn("\n        if:", first, "first download must run under the default success condition")
                self.assertIn("\n        continue-on-error: true\n", first)
                first_timeout = int(re.search(r"(?m)^        timeout-minutes: (\d+)$", first).group(1))

                self.assertIn(f"\n        if: steps.{first_id.group(1)}.outcome == 'failure'\n", retry)
                self.assertNotIn("continue-on-error:", retry)
                retry_timeout = int(re.search(r"(?m)^        timeout-minutes: (\d+)$", retry).group(1))
                if job_name == "rust-test":
                    # A retry restarts from byte 0, so it keeps the full 25-minute slow-runner budget (#2568).
                    self.assertGreaterEqual(retry_timeout, 25)

                other_timeouts = sum(
                    int(m.group(1))
                    for i, step in enumerate(steps)
                    if i not in (first_idx, retry_idx)
                    for m in [re.search(r"(?m)^        timeout-minutes: (\d+)$", step)]
                    if m
                )
                self.assertLess(first_timeout + retry_timeout + other_timeouts, job_timeout)

    def test_formal_bootstrap_rejects_the_unsupported_distro_maude(self):
        workflow = (ROOT / ".github/workflows/ci.yml").read_text()
        formal = workflow.split("\n  formal:\n", 1)[1].split("\n  windows-filesystem:\n", 1)[0]
        self.assertNotIn("--no-install-recommends graphviz maude", formal)
        # The proofs need nothing from the Ubuntu archives, so an archive
        # outage cannot stop the formal job (Canonical DDoS, 2026-11-11).
        self.assertNotIn("apt-get", formal)
        script = workflow_step("ci.yml", "Install Maude")
        self.assertIn("Maude3.5.1/Maude-3.5.1-linux-x86_64.zip", script)
        self.assertLess(script.index("sha256sum"), script.index("python3 -m zipfile -e"))
        self.assertIn("maude --version", script)

    def test_corrupt_maude_download_cannot_reach_installation(self):
        script = workflow_step("ci.yml", "Install Maude")
        with tempfile.TemporaryDirectory() as tmp:
            result = subprocess.run(["bash", "-c", '''
curl() { printf 'corrupt transfer' > "$RUNNER_TEMP/maude.zip"; }
sha256sum() { shasum -a 256 "$@"; }
''' + script], env={**os.environ, "RUNNER_TEMP": tmp,
                    "GITHUB_PATH": tmp + "/path", "GITHUB_ENV": tmp + "/env"}, capture_output=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(b"checksum", result.stderr)
            self.assertFalse((Path(tmp) / "maude-3.5.1").exists())

    def test_windows_nextest_download_tolerates_only_an_offline_revocation_check(self):
        # SChannel fails a handshake whose revocation server is offline; the
        # step skips only that check, and a bad archive still never installs.
        script = workflow_step("ci.yml", "Install pinned cargo-nextest")
        with tempfile.TemporaryDirectory() as tmp:
            result = subprocess.run(["bash", "-c", '''
cygpath() { printf '%s\\n' "$2"; }
curl() {
  printf '%s\\n' "$@" > "$RUNNER_TEMP/curl-args"
  while [ "$1" != --output ]; do shift; done
  printf 'corrupt transfer' > "$2"
}
sha256sum() { shasum -a 256 "$@"; }
''' + script], env={**os.environ, "RUNNER_TEMP": tmp, "GITHUB_PATH": tmp + "/path"},
                capture_output=True)
            arguments = (Path(tmp) / "curl-args").read_text().splitlines()
            self.assertIn("--ssl-revoke-best-effort", arguments)
            self.assertFalse({"-k", "--insecure", "--ssl-no-revoke"} & set(arguments))
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(b"checksum", result.stderr)
            self.assertFalse((Path(tmp) / "cargo-nextest-0.9.132").exists())
            self.assertFalse((Path(tmp) / "path").exists())

    def test_pr_trailer_contract_and_enforced_step_resolve_pr_refs(self):
        workflow = (ROOT / ".github/workflows/ci.yml").read_text()
        changes = workflow.split("\n  changes:\n", 1)[1].split("\n  rust-format:\n", 1)[0]
        rust_format = workflow.split("\n  rust-format:\n", 1)[1].split("\n  rust-audit:\n", 1)[0]
        self.assertNotIn("\n  pr-trailers:", workflow)
        self.assertEqual(changes.count("uses: actions/checkout@"), 1)
        self.assertIn("fetch-depth: 0", changes)
        self.assertIn("trailer_verdict: ${{ steps.trailers.outcome }}", changes)
        trailers = changes.split("- name: PR commit trailers\n", 1)[1].split("\n      - ", 1)[0]
        self.assertIn("id: trailers", trailers)
        self.assertIn("if: github.event_name == 'pull_request'", trailers)
        self.assertIn("continue-on-error: true", trailers)
        self.assertIn("CI_MODE: ${{ steps.mode.outputs.ci_mode }}", trailers)
        self.assertIn("run: python3 scripts/test_check_pr_trailers.py", rust_format)

        script = workflow_step("ci.yml", "PR commit trailers")
        self.assertIn('python3 scripts/check_pr_trailers.py "${args[@]}"', script)
        # Team PRs (fast mode) enforce `just dependents-nextest`, while full-CI runs
        # downgrade only that check and enforce every trailer and changelog check on all PRs.
        self.assertNotIn("--advisory ", script)
        self.assertNotIn("--enforce-dependents", script)
        self.assertNotIn("|| echo", script)
        self.assertNotIn("${{", script)

        # Execute the exact workflow step in a synthetic PR merge-ref checkout
        # (matching `actions/checkout` with `fetch-depth: 0` on pull_request).
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            def git(*args):
                return subprocess.run(
                    ["git", "-C", str(repo), *args],
                    check=True, capture_output=True, text=True,
                ).stdout.strip()

            git("init", "-b", "master")
            git("config", "user.name", "Test")
            git("config", "user.email", "test@example.com")
            git("config", "commit.gpgsign", "false")
            scripts_dir = repo / "scripts"
            scripts_dir.mkdir()
            for name in ("check_pr_trailers.py", "changelog.py", "dependents_nextest.py", "classify_ci_changes.py"):
                (scripts_dir / name).write_text((ROOT / "scripts" / name).read_text())
            (repo / "Cargo.toml").write_text('[workspace]\nmembers = ["crates/app"]\n')
            (repo / "crates/app").mkdir(parents=True)
            (repo / "crates/app/Cargo.toml").write_text('[package]\nname = "app"\n')
            git("add", "scripts", "Cargo.toml", "crates")
            git("commit", "-m", "Base commit")
            git("checkout", "-b", "pr-branch")
            (repo / "feature.txt").write_text("ok\n")
            git("add", "feature.txt")
            git(
                "commit", "-m",
                "Add feature\n\n"
                "Local-Checks: cargo fmt\n"
                "Local-Review: claude + codex merge @ 1234567\n"
                "Release-Impact: patch\n",
            )
            head_sha = git("rev-parse", "HEAD")

            git("checkout", "master")
            (repo / "master.txt").write_text("advanced\n")
            git("add", "master.txt")
            git("commit", "-m", "Advance master")
            base_sha = git("rev-parse", "HEAD")
            git("merge", "--no-ff", "pr-branch", "-m", "Synthetic refs/pull/1/merge")

            result = subprocess.run(
                ["bash", "-c", script],
                cwd=repo,
                env={
                    **os.environ,
                    "GITHUB_ACTIONS": "true",
                    "EVENT_NAME": "pull_request",
                    "BASE_SHA": base_sha,
                    "HEAD_SHA": head_sha,
                    "CI_MODE": "fast",
                },
                capture_output=True,
                text=True,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("pr-trailers: OK (Release-Impact: patch)", result.stdout)
            self.assertNotIn("::warning", result.stdout)

            # A crate change without `just dependents-nextest` fails a team PR and only
            # warns when the full CI matrix runs the tests itself.
            git("checkout", "-b", "crate-branch", base_sha)
            (repo / "crates/app/lib.rs").write_text("changed\n")
            git("add", "crates/app/lib.rs")
            git(
                "commit", "-m",
                "Change crate\n\n"
                "Local-Checks: cargo fmt; cargo clippy -p app\n"
                "Local-Review: claude + codex merge @ 1234567\n"
                "Release-Impact: none\n",
            )
            crate_head = git("rev-parse", "HEAD")
            for mode, expected, marker in (
                ("fast", 1, "::error title=PR trailers::"),
                ("full", 0, "::warning title=PR trailers::"),
            ):
                with self.subTest(mode=mode):
                    run = subprocess.run(
                        ["bash", "-c", script],
                        cwd=repo,
                        env={**os.environ, "GITHUB_ACTIONS": "true", "EVENT_NAME": "pull_request",
                             "BASE_SHA": base_sha, "HEAD_SHA": crate_head, "CI_MODE": mode},
                        capture_output=True,
                        text=True,
                    )
                    self.assertEqual(run.returncode, expected, run.stdout + run.stderr)
                    self.assertIn(marker, run.stdout)
                    self.assertIn("just dependents-nextest", run.stdout)

            # Missing trailers or changelog/Release-Impact mismatches fail in both fast and full modes.
            git("checkout", "-b", "missing-trailers-branch", base_sha)
            (repo / "note.txt").write_text("bad\n")
            git("add", "note.txt")
            git("commit", "-m", "Missing trailers")
            bad_head = git("rev-parse", "HEAD")
            for mode in ("fast", "full"):
                with self.subTest(case="missing-trailers", mode=mode):
                    run = subprocess.run(
                        ["bash", "-c", script],
                        cwd=repo,
                        env={**os.environ, "GITHUB_ACTIONS": "true", "EVENT_NAME": "pull_request",
                             "BASE_SHA": base_sha, "HEAD_SHA": bad_head, "CI_MODE": mode},
                        capture_output=True,
                        text=True,
                    )
                    self.assertEqual(run.returncode, 1, run.stdout + run.stderr)
                    self.assertIn("::error title=PR trailers::", run.stdout)

            git("checkout", "-b", "changelog-mismatch-branch", base_sha)
            (repo / "changelog.d").mkdir(exist_ok=True)
            (repo / "changelog.d/breaking.md").write_text("### Breaking changes\n\n- Break.\n")
            git("add", "changelog.d/breaking.md")
            git(
                "commit", "-m",
                "Breaking change\n\n"
                "Local-Checks: docs-only\n"
                "Local-Review: human\n"
                "Release-Impact: patch\n",
            )
            mismatch_head = git("rev-parse", "HEAD")
            for mode in ("fast", "full"):
                with self.subTest(case="changelog-mismatch", mode=mode):
                    run = subprocess.run(
                        ["bash", "-c", script],
                        cwd=repo,
                        env={**os.environ, "GITHUB_ACTIONS": "true", "EVENT_NAME": "pull_request",
                             "BASE_SHA": base_sha, "HEAD_SHA": mismatch_head, "CI_MODE": mode},
                        capture_output=True,
                        text=True,
                    )
                    self.assertEqual(run.returncode, 1, run.stdout + run.stderr)
                    self.assertIn("::error title=PR trailers::", run.stdout)


class CanaryWorkflowPolicyTests(unittest.TestCase):
    def test_oracle_keeps_candidate_code_in_offline_container(self):
        workflow = _load_workflow_yaml(".github/workflows/convergence-oracle.yml")
        self.assertEqual(workflow["permissions"], {"contents": "read"})
        checkout, build, compare = workflow["jobs"]["compare"]["steps"]
        self.assertEqual(checkout["with"]["ref"], "${{ github.event.pull_request.base.sha || github.sha }}")
        self.assertIs(checkout["with"]["persist-credentials"], False)
        self.assertIn("docker build --tag selector ci/lean-marmot", build["run"])
        script = compare["run"]
        self.assertIn('git cat-file blob "$SHA:$path"', script)
        self.assertIn("crates/cgka-engine/src/convergence.rs crates/traits/src/engine.rs formal/tamarin/policy_cases.json", script)
        for flag in ("--network none", "--cap-drop ALL", "--security-opt no-new-privileges", ":/candidate:ro"):
            self.assertIn(flag, script)

    def test_oracle_tracks_live_selector_and_policy_inputs(self):
        workflow = _load_workflow_yaml(".github/workflows/convergence-oracle.yml")
        triggers = workflow.get("on", workflow.get(True))
        paths = triggers["pull_request_target"]["paths"]
        for path in (
            "crates/cgka-engine/src/convergence.rs", "crates/traits/src/engine.rs",
            "formal/tamarin/policy_cases.json", "ci/lean-marmot/lean/MarmotCore/Trace.lean",
            ".github/workflows/convergence-oracle.yml",
        ):
            self.assertTrue(any(fnmatch.fnmatchcase(path, glob) for glob in paths), path)
        self.assertFalse(any(fnmatch.fnmatchcase("README.md", glob) for glob in paths))


    @staticmethod
    def _permissions_union(text: str) -> dict[str, str]:
        rank = {"none": 0, "read": 1, "write": 2}
        merged: dict[str, str] = {}
        for match in re.finditer(r"(?m)^([ ]*)permissions:\n((?:\1  [a-z-]+: [a-z]+\n)+)", text):
            for scope, level in re.findall(r"([a-z-]+): ([a-z]+)", match.group(2)):
                if rank.get(level, -1) > rank.get(merged.get(scope, "none"), -1):
                    merged[scope] = level
        return merged

    def test_canary_workflow_structure_permissions_and_concurrency(self):
        workflow = (ROOT / ".github/workflows/canary.yml").read_text()
        ci_workflow = (ROOT / ".github/workflows/ci.yml").read_text()
        bp_workflow = (ROOT / ".github/workflows/bindings-profile.yml").read_text()

        self.assertIn('    - cron: "7 * * * *"\n', workflow)
        self.assertIn("  workflow_dispatch:\n", workflow)
        self.assertNotIn("  pull_request:", workflow)
        self.assertIn("permissions:\n  actions: read\n  contents: read\n", workflow)
        self.assertIn("concurrency:\n  group: canary\n  cancel-in-progress: false\n", workflow)
        self.assertIn("uses: ./.github/workflows/ci.yml", workflow)
        self.assertIn("rust_test_shards: 6", workflow)
        self.assertIn("canary_partitions: '[1,2,3,4,5,6]'", workflow)
        self.assertIn("uses: ./.github/workflows/bindings-profile.yml", workflow)

        # `verify-ci` must cover the full permission union requested by `ci.yml`
        # (GitHub validates nested permissions before evaluating job `if:`s),
        # while no other Canary job may hold write permissions.
        verify_ci = workflow.split("\n  verify-ci:\n", 1)[1].split("\n  # Serialization", 1)[0]
        verify_bp = workflow.split("\n  verify-bindings-profile:\n", 1)[1].split("\n  summary:\n", 1)[0]
        plan_block = workflow.split("\n  plan:\n", 1)[1].split("\n  # GitHub validates", 1)[0]
        summary_block = workflow.split("\n  summary:\n", 1)[1]

        rank = {"none": 0, "read": 1, "write": 2}
        ci_required = self._permissions_union(ci_workflow)
        verify_ci_granted = self._permissions_union(verify_ci)
        for scope, level in ci_required.items():
            with self.subTest(scope=scope, required=level):
                self.assertGreaterEqual(rank[verify_ci_granted.get(scope, "none")], rank[level])

        bp_required = self._permissions_union(bp_workflow)
        verify_bp_granted = self._permissions_union(verify_bp)
        for scope, level in bp_required.items():
            with self.subTest(bp_scope=scope, required=level):
                self.assertGreaterEqual(rank[verify_bp_granted.get(scope, "none")], rank[level])

        for readonly_name, block in (
            ("plan", plan_block),
            ("verify-ci", verify_ci),
            ("verify-bindings-profile", verify_bp),
            ("summary", summary_block),
        ):
            with self.subTest(job=readonly_name):
                self.assertNotIn(": write", block)

        # Avoid nested concurrency deadlock: `bindings-profile.yml` owns `macos-packaging`.
        self.assertNotIn("concurrency:", verify_bp)
        self.assertIn("group: macos-packaging", bp_workflow)
        self.assertIn("canary_summary: true", verify_bp)
        validation = _workflow_job_blocks(".github/workflows/bindings-profile.yml")["candidate-validation"]
        self.assertIn("if: always() && !inputs.canary_summary", validation)
        for name in ("identity", "android", "ios", "macos"):
            job_id = name if name == "identity" else f"{name}-package"
            self.assertIn(f"{name}_result:\n        value: ${{{{ jobs.{job_id}.outputs.result }}}}", bp_workflow)
            self.assertIn(f"{name.upper()}_RESULT: ${{{{ needs.verify-bindings-profile.outputs.{name}_result }}}}",
                          summary_block)

    def test_canary_plan_skips_unchanged_master_and_triggers_packaging_only_on_binding_diffs(self):
        script = workflow_step("canary.yml", "Resolve Canary target and packaging trigger")
        fake_gh = textwrap.dedent("""\
            gh() {
              local endpoint=""
              for arg in "$@"; do
                case "$arg" in
                  repos/*) endpoint="$arg" ;;
                esac
              done
              if [[ -n "${FAKE_GH_LOG:-}" ]]; then
                printf '%s\\n' "$*" >> "$FAKE_GH_LOG"
              fi
              if [[ "$endpoint" == *"/jobs"* ]]; then
                if [[ "$FAKE_JOBS_JSON" == "error" ]]; then return 1; fi
                if [[ "$FAKE_JOBS_JSON" == "error_body" ]]; then
                  printf '{"message":"Internal Server Error"}\\n'
                  return 1
                fi
                printf '%s\\n' "$FAKE_JOBS_JSON"
                return 0
              fi
              if [[ "$FAKE_RUNS_JSON" == "error" ]]; then return 1; fi
              if [[ "$FAKE_RUNS_JSON" == "error_body" ]]; then
                printf '{"message":"Internal Server Error"}\\n'
                return 1
              fi
              printf '%s\\n' "$FAKE_RUNS_JSON"
            }
        """)
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            def git(*args):
                return subprocess.run(
                    ["git", "-C", str(repo), *args],
                    check=True, capture_output=True, text=True,
                ).stdout.strip()

            git("init", "-b", "master")
            git("config", "user.name", "Test")
            git("config", "user.email", "test@example.com")
            git("config", "commit.gpgsign", "false")
            (repo / "crates/cgka-engine/src").mkdir(parents=True)
            (repo / "crates/cgka-engine/src/lib.rs").write_text("// base\n")
            git("add", ".")
            git("commit", "-m", "c0")
            c0 = git("rev-parse", "HEAD")

            (repo / "crates/cgka-engine/src/lib.rs").write_text("// core change\n")
            git("add", ".")
            git("commit", "-m", "c1")
            c1 = git("rev-parse", "HEAD")

            (repo / "crates/marmot-uniffi/src").mkdir(parents=True)
            (repo / "crates/marmot-uniffi/src/lib.rs").write_text("// binding change\n")
            git("add", ".")
            git("commit", "-m", "c2")
            c2 = git("rev-parse", "HEAD")

            (repo / "rust-toolchain.toml").write_text('[toolchain]\nchannel = "1.100.1"\n')
            git("add", ".")
            git("commit", "-m", "c3")
            c3 = git("rev-parse", "HEAD")

            (repo / ".cargo").mkdir(parents=True)
            (repo / ".cargo/config.toml").write_text("[build]\n")
            git("add", ".")
            git("commit", "-m", "c4")
            c4 = git("rev-parse", "HEAD")

            (repo / "crates/marmot-uniffi-macros/src").mkdir(parents=True)
            (repo / "crates/marmot-uniffi-macros/src/lib.rs").write_text("// macro change\n")
            git("add", ".")
            git("commit", "-m", "c5")
            c5 = git("rev-parse", "HEAD")

            # Simulate bare-metal Canary already sitting at c2.
            git("update-ref", "refs/remotes/origin/canary", c2)

            def job(name, conclusion="success", status="completed"):
                return {"name": name, "status": status, "conclusion": conclusion}

            def run_plan(checkout_sha, runs, force="false", force_bp="false", jobs="error"):
                git("checkout", "-q", checkout_sha)
                out = repo / "gh_out"
                gh_log = repo / "gh_calls.log"
                out.unlink(missing_ok=True)
                gh_log.unlink(missing_ok=True)
                if isinstance(runs, str):
                    runs_json = runs
                elif isinstance(runs, dict):
                    runs_json = json.dumps(runs)
                else:
                    runs_json = json.dumps({"workflow_runs": runs})
                if isinstance(jobs, str):
                    jobs_json = jobs
                elif isinstance(jobs, list) and jobs and all(isinstance(p, dict) and "jobs" in p for p in jobs):
                    jobs_json = json.dumps(jobs)
                elif isinstance(jobs, dict):
                    jobs_json = json.dumps(jobs)
                else:
                    jobs_json = json.dumps([{"jobs": jobs}])
                subprocess.run(
                    ["bash", "-c", fake_gh + script],
                    cwd=repo,
                    check=True,
                    capture_output=True,
                    timeout=10,
                    env={
                        **os.environ,
                        "REPO": "marmot-protocol/mdk",
                        "RUN_ID": "999",
                        "FAKE_RUNS_JSON": runs_json,
                        "FAKE_JOBS_JSON": jobs_json,
                        "FAKE_GH_LOG": str(gh_log),
                        "FORCE": force,
                        "FORCE_BINDINGS_PROFILE": force_bp,
                        "GITHUB_OUTPUT": str(out),
                    },
                )
                result = dict(line.split("=", 1) for line in out.read_text().splitlines() if "=" in line)
                result["_gh_calls"] = gh_log.read_text().splitlines() if gh_log.exists() else []
                return result

            def green(sha, run_id=100, updated_at="2026-11-26T15:00:00Z", run_attempt=1):
                return {
                    "id": run_id,
                    "run_attempt": run_attempt,
                    "head_sha": sha,
                    "conclusion": "success",
                    "updated_at": updated_at,
                }

            def failed(sha, run_id=101, updated_at="2026-11-26T15:30:00Z", run_attempt=1):
                return {
                    "id": run_id,
                    "run_attempt": run_attempt,
                    "head_sha": sha,
                    "conclusion": "failure",
                    "updated_at": updated_at,
                }

            ci_only_failed_jobs = [
                job("Plan Canary batch", "success"),
                job("Full cross-platform CI (6 shards) / Relay runtime tests (1/2)", "failure"),
                job("Full cross-platform CI (6 shards) / Required CI", "failure"),
                job("Record Canary summary", "failure"),
            ]
            packaging_failed_jobs = [
                job("Plan Canary batch", "success"),
                job("Full cross-platform CI (6 shards) / Required CI", "success"),
                job("MarmotKit Release Profile / Resolve exact candidate identity", "success"),
                job("MarmotKit Release Profile / Build Apple candidate input (ios-device)", "failure"),
                job("Record Canary summary", "failure"),
            ]
            packaging_passed_ci_failed_jobs = [
                job("Plan Canary batch", "success"),
                job("Full cross-platform CI (6 shards) / Relay runtime tests (1/2)", "failure"),
                job("MarmotKit Release Profile / Resolve exact candidate identity", "success"),
                job("MarmotKit Release Profile / Build Apple candidate input (ios-device)", "success"),
                job("MarmotKit Release Profile / Validate Android candidate package", "success"),
                job("MarmotKit Release Profile / Assemble and validate iOS candidate", "success"),
                job("MarmotKit Release Profile / Assemble and validate macOS candidate", "success"),
                job("MarmotKit Release Profile / MarmotKit exact-head packaging", "skipped"),
                job("Record Canary summary", "failure"),
            ]

            # Unchanged master whose latest completed run succeeded skips quickly.
            self.assertEqual(run_plan(c1, [green(c1)])["should_run"], "false")
            # Force overrides skip.
            forced = run_plan(c1, [green(c1)], force="true")
            self.assertEqual((forced["should_run"], forced["run_bindings_profile"]), ("true", "false"))
            # Manual run_bindings_profile=true also bypasses early skip on an already-green SHA.
            forced_bp = run_plan(c1, [green(c1)], force="false", force_bp="true")
            self.assertEqual((forced_bp["should_run"], forced_bp["run_bindings_profile"]), ("true", "true"))
            # Core-only diff whose previous attempt failed in CI only does NOT force packaging on retry.
            core_ci_retry = run_plan(
                c1,
                [failed(c1, 102, run_attempt=2), green(c0, 100)],
                jobs=ci_only_failed_jobs,
            )
            self.assertEqual((core_ci_retry["should_run"], core_ci_retry["run_bindings_profile"]), ("true", "false"))
            self.assertTrue(
                any("repos/marmot-protocol/mdk/actions/runs/102/attempts/2/jobs?per_page=100" in c for c in core_ci_retry["_gh_calls"]),
                core_ci_retry["_gh_calls"],
            )
            oracle_retry = run_plan(
                c1, [failed(c1), green(c0, 100)],
                jobs=[job("Plan Canary batch", "success"), job("oracle / compare", "failure"),
                      job("Record Canary summary", "failure")],
            )
            self.assertEqual((oracle_retry["should_run"], oracle_retry["run_bindings_profile"]), ("true", "false"))
            # An older green run followed by a newer failed packaging run on the same SHA must NOT skip
            # and must retry packaging rather than letting the older green run bury the failure.
            failed_bp_after_green = run_plan(
                c1,
                [failed(c1, 102), green(c1, 100)],
                jobs=packaging_failed_jobs,
            )
            self.assertEqual(
                (failed_bp_after_green["should_run"], failed_bp_after_green["run_bindings_profile"]),
                ("true", "true"),
            )
            # If a newer failed run on an already-green SHA passed packaging and only failed CI,
            # the retry reruns CI without repeating 60-minute packaging.
            failed_ci_bp_passed = run_plan(
                c1,
                [failed(c1, 102), green(c1, 100)],
                jobs=packaging_passed_ci_failed_jobs,
            )
            self.assertEqual(
                (failed_ci_bp_passed["should_run"], failed_ci_bp_passed["run_bindings_profile"]),
                ("true", "false"),
            )
            # A rerun of an older run ID sits behind a newer ID in GitHub's creation-ordered list,
            # but has a newer updated_at; ordering by completion recency must inspect its exact attempt.
            rerun_failed_bp = run_plan(
                c1,
                [
                    green(c1, 105, updated_at="2026-11-26T15:10:00Z"),
                    failed(c1, 100, updated_at="2026-11-26T15:45:00Z", run_attempt=2),
                ],
                jobs=packaging_failed_jobs,
            )
            self.assertEqual(
                (rerun_failed_bp["should_run"], rerun_failed_bp["run_bindings_profile"]),
                ("true", "true"),
            )
            self.assertTrue(
                any("repos/marmot-protocol/mdk/actions/runs/100/attempts/2/jobs?per_page=100" in c for c in rerun_failed_bp["_gh_calls"]),
                rerun_failed_bp["_gh_calls"],
            )
            rerun_failed_ci_only = run_plan(
                c1,
                [
                    green(c1, 105, updated_at="2026-11-26T15:10:00Z"),
                    failed(c1, 100, updated_at="2026-11-26T15:45:00Z", run_attempt=2),
                ],
                jobs=ci_only_failed_jobs,
            )
            self.assertEqual(
                (rerun_failed_ci_only["should_run"], rerun_failed_ci_only["run_bindings_profile"]),
                ("true", "false"),
            )
            # Multi-page jobs response still catches a packaging failure on page 2.
            paginated_bp_fail = run_plan(
                c1,
                [failed(c1, 102), green(c0, 100)],
                jobs=[
                    {"jobs": [job("Plan Canary batch", "success"), job("Full cross-platform CI (6 shards) / Required CI", "failure")]},
                    {"jobs": [job("MarmotKit Release Profile / Build Apple candidate input (ios-device)", "failure"), job("Record Canary summary", "failure")]},
                ],
            )
            self.assertEqual((paginated_bp_fail["should_run"], paginated_bp_fail["run_bindings_profile"]), ("true", "true"))
            # Uninspectable, cancelled, plan-failed, or zero-job packaging failures fail safe to retrying packaging.
            for unsafe_jobs in (
                "error",
                "error_body",
                {"message": "bad payload"},
                [],
                [job("Plan Canary batch", "failure")],
                [j for j in packaging_passed_ci_failed_jobs if "iOS candidate" not in j["name"]],
                [
                    job("Plan Canary batch", "success"),
                    job("Full cross-platform CI (6 shards) / Required CI", "failure"),
                    job("Record Canary summary", "cancelled"),
                ],
                [
                    job("Plan Canary batch", "success"),
                    job("Full cross-platform CI (6 shards) / Required CI", "success"),
                    job("Record Canary summary", "failure"),
                ],
            ):
                with self.subTest(unsafe_jobs=unsafe_jobs):
                    res = run_plan(c1, [failed(c1, 102), green(c0, 100)], jobs=unsafe_jobs)
                    self.assertEqual((res["should_run"], res["run_bindings_profile"]), ("true", "true"))
            # Binding diff whose latest attempt failed in CI only STILL requires packaging because c1..c2 touched bindings.
            binding_ci_retry = run_plan(
                c2,
                [failed(c2, 102), green(c1, 100)],
                jobs=ci_only_failed_jobs,
            )
            self.assertEqual((binding_ci_retry["should_run"], binding_ci_retry["run_bindings_profile"]), ("true", "true"))
            # Core-only diff runs CI without heavy macOS bindings-profile packaging.
            core = run_plan(c1, [green(c0)])
            self.assertEqual((core["should_run"], core["run_bindings_profile"]), ("true", "false"))
            # Binding diff triggers bindings-profile packaging.
            binding = run_plan(c2, [green(c1)])
            self.assertEqual((binding["should_run"], binding["run_bindings_profile"]), ("true", "true"))
            # Tooling-only diff (rust-toolchain.toml) also triggers bindings-profile packaging.
            toolchain_diff = run_plan(c3, [green(c2)])
            self.assertEqual((toolchain_diff["should_run"], toolchain_diff["run_bindings_profile"]), ("true", "true"))
            # Cargo config diff (.cargo/config.toml) also triggers bindings-profile packaging.
            cargo_cfg = run_plan(c4, [green(c3)])
            self.assertEqual((cargo_cfg["should_run"], cargo_cfg["run_bindings_profile"]), ("true", "true"))
            # Binding proc-macro diff (crates/marmot-uniffi-macros/) also triggers packaging.
            macro_diff = run_plan(c5, [green(c4)])
            self.assertEqual((macro_diff["should_run"], macro_diff["run_bindings_profile"]), ("true", "true"))
            # API failure (empty, error JSON on stdout with nonzero exit, or malformed payload)
            # and missing hosted baseline all fail safe to running CI + packaging even if
            # bare-metal `origin/canary` already sits at `source_sha`.
            for bad_runs in ("error", "error_body", {"message": "bad payload"}, []):
                with self.subTest(bad_runs=bad_runs):
                    res = run_plan(c2, bad_runs)
                    self.assertEqual((res["should_run"], res["run_bindings_profile"]), ("true", "true"))

    def test_canary_summary_records_json_and_enforces_gate(self):
        write_script = workflow_step("canary.yml", "Write Canary summary artifact")
        gate_script = workflow_step("canary.yml", "Enforce Canary gate")
        cases = [
            ("success", "false", "false", "skipped", "skipped", "skipped", True),
            ("success", "true", "false", "success", "skipped", "success", True),
            ("success", "true", "true", "success", "success", "success", True),
            ("success", "true", "false", "failure", "skipped", "failure", False),
            ("success", "true", "true", "success", "failure", "failure", False),
            ("failure", "true", "false", "skipped", "skipped", "failure", False),
            ("success", "true", "true", "success", "cancelled", "failure", False),
            ("success", "true", "true", "success", "skipped", "failure", False),
            ("success", "true", "true", "success", "", "failure", False),
            ("success", "true", "", "success", "skipped", "failure", False),
            ("success", "", "false", "skipped", "skipped", "failure", False),
        ]
        packages = dict(IDENTITY_RESULT="success", ANDROID_RESULT="success",
                        IOS_RESULT="success", MACOS_RESULT="success", CANDIDATE_SHA="a" * 40)
        cases = [(*case, {}) for case in cases]
        for result in ("failure", "skipped", "cancelled", ""):
            cases.append(("success", "true", "false", "success", "skipped", "failure", False,
                          {"ORACLE_RESULT": result}))
        for field in packages:
            for value in ("", "b" * 40) if field == "CANDIDATE_SHA" else ("", "failure", "cancelled", "skipped"):
                cases.append(("success", "true", "true", "success", "success", "failure", False, {field: value}))
        for plan_res, should_run, run_bp, ci_res, bp_res, expected_overall, gate_ok, overrides in cases:
            with self.subTest(plan=plan_res, should_run=should_run, run_bp=run_bp, ci=ci_res, bp=bp_res, overrides=overrides), \
                    tempfile.TemporaryDirectory() as tmp:
                tmp_path = Path(tmp)
                out = tmp_path / "out"
                summary_md = tmp_path / "summary.md"
                subprocess.run(
                    ["bash", "-c", write_script],
                    check=True,
                    capture_output=True,
                    timeout=10,
                    env={
                        **os.environ,
                        "RUNNER_TEMP": tmp,
                        "GITHUB_OUTPUT": str(out),
                        "GITHUB_STEP_SUMMARY": str(summary_md),
                        "PLAN_RESULT": plan_res,
                        "SHOULD_RUN": should_run,
                        "SOURCE_SHA": "a" * 40,
                        "PREVIOUS_SHA": "b" * 40,
                        "RUN_BINDINGS_PROFILE": run_bp,
                        "CI_RESULT": ci_res,
                        "ORACLE_RESULT": "success",
                        "BINDINGS_PROFILE_RESULT": bp_res,
                        **packages,
                        **overrides,
                        "RUN_ID": "42",
                        "RUN_URL": "https://github.com/marmot-protocol/mdk/actions/runs/42",
                    },
                )
                doc = json.loads((tmp_path / "canary-summary.json").read_text())
                self.assertEqual(doc["overall"], expected_overall)
                self.assertEqual(doc["schema_version"], 1)
                self.assertEqual(doc["jobs"], {"verify_ci": ci_res,
                                               "oracle": overrides.get("ORACLE_RESULT", "success"),
                                               "verify_bindings_profile": "failure" if packages.keys() & overrides.keys() else bp_res})
                gate = subprocess.run(
                    ["bash", "-c", gate_script],
                    capture_output=True,
                    timeout=10,
                    env={**os.environ, "OVERALL": doc["overall"]},
                )
                self.assertEqual(gate.returncode == 0, gate_ok)


def _workflow_job_blocks(rel_path: str) -> dict[str, str]:
    workflow = (ROOT / rel_path).read_text()
    jobs_section = workflow.split("\njobs:\n", 1)[1]
    return {
        block.split(":\n", 1)[0]: block
        for block in re.split(r"(?m)^  (?=[a-z0-9-]+:$)", jobs_section)
        if ":\n" in block
    }


class SanitizersNightlyPolicyTests(unittest.TestCase):
    def test_sanitizers_nightly_is_scheduled_read_only_and_no_rust_cache(self) -> None:
        workflow = (ROOT / ".github/workflows/sanitizers-nightly.yml").read_text()
        trigger = workflow.split("\npermissions:\n", 1)[0]
        self.assertIn("\n  schedule:\n", trigger)
        self.assertIn("\n  workflow_dispatch:\n", trigger)
        self.assertNotIn("pull_request:", trigger)
        self.assertIn("permissions:\n  contents: read\n", workflow)
        self.assertEqual(len(re.findall(r"(?m)^ +[a-z-]+: write$", workflow)), 0)
        self.assertNotIn("secrets.", workflow)
        # Deliberately omit Rust build caches here.
        self.assertNotIn("Swatinem/rust-cache", workflow)
        self.assertNotIn("actions/cache", workflow)
        self.assertIn("cargo-nextest@0.9.132", workflow)
        self.assertIn("cargo-mutants@26.2.0", workflow)
        self.assertIn('-- "${nextest_args[@]}"', workflow)

        doc = _load_workflow_yaml(".github/workflows/sanitizers-nightly.yml")
        self.assertEqual(doc["env"]["CARGO_INCREMENTAL"], "0")
        mutants_job = doc["jobs"]["cargo-mutants"]
        self.assertEqual(mutants_job["env"]["CARGO_INCREMENTAL"], "1")
        targets = mutants_job["strategy"]["matrix"]["target"]
        expected_files = {
            "crates/cgka-engine/src/convergence.rs",
            "crates/cgka-engine/src/roster_key_binding.rs",
            "crates/cgka-engine/src/app_components.rs",
            "crates/cgka-engine/src/push_v2.rs",
            "crates/cgka-engine/src/reinit.rs",
            "crates/storage-sqlite/src/app/recovery_coverage.rs",
            "crates/marmot-session/src/runtime/reinit_auto_upgrade.rs",
            "crates/marmot-app/src/client/history_recovery/recovery_coverage.rs",
            "crates/marmot-app/src/client/account_pq_seed.rs",
            "crates/marmot-app/src/client/push_v2_readiness.rs",
            "crates/fs-private/src/replace.rs",
            "crates/media-store/src/synced.rs",
            "crates/media-store/src/disk.rs",
        }
        seen_labels: set[str] = set()
        by_file: dict[str, list[dict[str, object]]] = {}
        for entry in targets:
            label = str(entry["label"])
            self.assertNotIn(label, seen_labels, f"duplicate label {label}")
            seen_labels.add(label)
            rel_path = str(entry["file"])
            self.assertTrue((ROOT / rel_path).is_file(), f"missing mutant target {rel_path}")
            timeout = str(entry["timeout"])
            self.assertTrue(timeout.isdigit() and int(timeout) > 0, f"invalid timeout {timeout!r}")
            cargo_tokens = str(entry["cargo_args"]).split()
            self.assertTrue(
                any(tok == "--lib" or tok.startswith("--test=") for tok in cargo_tokens),
                f"expected explicit target scope (--lib or --test=...) in {cargo_tokens}",
            )
            self.assertTrue(str(entry["nextest_filter"]).strip())
            by_file.setdefault(rel_path, []).append(entry)

        self.assertEqual(set(by_file), expected_files)
        for rel_path, entries in by_file.items():
            with self.subTest(file=rel_path):
                shards = [entry.get("shard") for entry in entries]
                if any(shard is not None for shard in shards):
                    self.assertTrue(all(shard is not None for shard in shards))
                    parsed = [tuple(map(int, str(shard).split("/"))) for shard in shards]
                    totals = {total for _, total in parsed}
                    self.assertEqual(totals, {len(entries)})
                    self.assertEqual(sorted(idx for idx, _ in parsed), list(range(len(entries))))
                configs = {
                    (entry["crate"], entry["cargo_args"], entry["nextest_filter"], str(entry["timeout"]))
                    for entry in entries
                }
                self.assertEqual(len(configs), 1, f"inconsistent shard config for {rel_path}")
        app_components_filter = str(by_file["crates/cgka-engine/src/app_components.rs"][0]["nextest_filter"])
        for clause in (
            "test(/^account_identity_proof_v3::/)",
            "test(/^multi_suite::reinit::/)",
            "test(/^push_v2::/)",
        ):
            self.assertIn(clause, app_components_filter)

    def test_mutants_step_passes_only_a_completed_run_with_accepted_misses(self) -> None:
        # cargo-mutants exits 2 for missed mutants, which check_mutants.py
        # judges, and otherwise nonzero for a timeout or a failed baseline.
        doc = _load_workflow_yaml(".github/workflows/sanitizers-nightly.yml")
        [script] = [
            step["run"] for step in doc["jobs"]["cargo-mutants"]["steps"] if "cargo mutants" in str(step.get("run"))
        ]
        for cargo_exit, check_exit, passes in [(0, 0, True), (2, 0, True), (2, 1, False), (3, 0, False), (4, 0, False)]:
            with self.subTest(cargo=cargo_exit, check=check_exit), tempfile.TemporaryDirectory() as bin_dir:
                for name, code in (("cargo", cargo_exit), ("python3", check_exit)):
                    stub = Path(bin_dir, name)
                    stub.write_text(f"#!/bin/sh\nexit {code}\n")
                    stub.chmod(0o755)
                env = {"PATH": f"{bin_dir}:/usr/bin:/bin", "CARGO_ARGS": "--lib"}
                env |= dict.fromkeys(("TARGET_CRATE", "TARGET_FILE", "NEXTEST_FILTER", "MUTANT_TIMEOUT"), "x")
                result = subprocess.run(["bash", "-c", script], env=env, capture_output=True, text=True)
                self.assertEqual(result.returncode == 0, passes, result.stderr)

    def test_sanitizer_jobs_build_with_the_pinned_toolchain(self) -> None:
        # The floating nightly ran out of memory building marmot-app's tests.
        # The pinned compiler takes `-Zsanitizer` and `-Zbuild-std` with
        # RUSTC_BOOTSTRAP, and `-Zbuild-std` needs `rust-src`.
        doc = _load_workflow_yaml(".github/workflows/sanitizers-nightly.yml")
        for job_name in ("asan", "tsan"):
            with self.subTest(job=job_name):
                job = doc["jobs"][job_name]
                script = "\n".join(str(step.get("run", "")) for step in job["steps"])
                self.assertNotIn("nightly", script)
                self.assertIn("rust-toolchain.toml", script)
                self.assertRegex(script, r"rustup toolchain install .*--component \S*\brust-src\b")
                self.assertEqual(job["env"]["RUSTC_BOOTSTRAP"], "1")

    def test_sanitizer_jobs_run_every_test_after_a_failure(self) -> None:
        # ThreadSanitizer stopped at its first failure and ran 215 of 2,255 tests.
        doc = _load_workflow_yaml(".github/workflows/sanitizers-nightly.yml")
        for job_name in ("asan", "tsan"):
            with self.subTest(job=job_name):
                suites = [step for step in doc["jobs"][job_name]["steps"] if "nextest run" in str(step.get("run"))]
                self.assertEqual(len(suites), 2)
                for step in suites:
                    self.assertIn("--no-fail-fast", step["run"])
                self.assertEqual(suites[0]["id"], "core")
                self.assertIn("steps.core.outcome == 'failure'", suites[1]["if"])

    def test_miri_job_runs_nightly_miri_over_pure_rust_suites(self) -> None:
        doc = _load_workflow_yaml(".github/workflows/sanitizers-nightly.yml")
        job = doc["jobs"]["miri"]
        steps = job["steps"]
        checkout = steps[0]
        self.assertRegex(
            str(checkout.get("uses", "")),
            r"^actions/checkout@[0-9a-f]{40}$",
        )
        self.assertIs(checkout["with"]["persist-credentials"], False)
        script = "\n".join(str(step.get("run", "")) for step in steps)
        self.assertRegex(script, r"rustup toolchain install nightly .*--component miri,rust-src")
        suites = [step for step in steps if "cargo +nightly miri test" in str(step.get("run"))]
        self.assertEqual(len(suites), 2)
        self.assertEqual(suites[0]["id"], "leaf")
        self.assertIn("steps.leaf.outcome == 'failure'", suites[1]["if"])
        for crate in ("marmot-markdown", "marmot-pairing", "cgka-traits", "cgka-engine"):
            self.assertIn(f"-p {crate}", script)
        for suite in suites:
            miri_lines = [
                line.strip()
                for line in str(suite["run"]).splitlines()
                if "cargo +nightly miri test" in line
            ]
            self.assertGreaterEqual(len(miri_lines), 1)
            for line in miri_lines:
                self.assertIn("--locked", line)
        engine_run = suites[1]["run"]
        tokens = [tok for tok in engine_run.split() if tok != "\\"]
        sep_idx = tokens.index("--")
        before_sep = tokens[:sep_idx]
        after_sep = tokens[sep_idx + 1 :]
        enabled_features: set[str] = set()
        idx = 0
        while idx < len(before_sep):
            token = before_sep[idx]
            if token in ("--features", "-F") and idx + 1 < len(before_sep):
                enabled_features.update(
                    feat for feat in re.split(r"[,\s]+", before_sep[idx + 1]) if feat
                )
                idx += 2
                continue
            if token.startswith("--features="):
                enabled_features.update(
                    feat
                    for feat in re.split(r"[,\s]+", token.split("=", 1)[1])
                    if feat
                )
                idx += 1
                continue
            idx += 1
        positive_filters: list[str] = []
        idx = 0
        while idx < len(after_sep):
            token = after_sep[idx]
            if token == "--skip":
                idx += 2
                continue
            if token.startswith("--skip="):
                idx += 1
                continue
            if not token.startswith("-") and "::" in token:
                positive_filters.append(token)
            idx += 1
        expected_filters = {
            "auto_committer::",
            "bounded_id_set::",
            "change_generation::",
            "commit_class::",
            "conformance_snapshot::",
            "convergence::",
            "convergence_input::",
            "device_tag::",
            "engine_metrics::",
            "epoch_manager::",
            "group_context_view::",
            "group_state_changes::",
            "invitation_admission::",
            "own_commit_intent::",
            "roster_key_binding::",
            "wire_format::tests::application_data_wire::",
        }
        self.assertEqual(len(positive_filters), len(expected_filters))
        self.assertEqual(set(positive_filters), expected_filters)
        src_root = ROOT / "crates/cgka-engine/src"
        lib_rs_text = (src_root / "lib.rs").read_text()
        gated_modules = {
            match.group("mod"): match.group("feat")
            for match in re.finditer(
                r'#\[cfg\(feature\s*=\s*"(?P<feat>[^"]+)"\)\]\s*(?:#\[[^\]]+\]\s*)*(?:pub(?:\([^)]*\))?\s+)?mod\s+(?P<mod>[a-zA-Z0-9_]+)\s*;',
                lib_rs_text,
            )
        }
        self.assertIn("conformance_snapshot", gated_modules)
        for filt in positive_filters:
            parts = [part for part in filt.split("::") if part]
            module = parts[0]
            module_file = src_root / f"{module}.rs"
            module_dir_mod = src_root / module / "mod.rs"
            self.assertTrue(
                module_file.is_file() or module_dir_mod.is_file(),
                f"Miri cgka-engine filter {filt} has no matching source module under {src_root}",
            )
            if module in gated_modules:
                required_feature = gated_modules[module]
                self.assertIn(
                    required_feature,
                    enabled_features,
                    f"Miri cgka-engine filter {filt} is gated by feature `{required_feature}` in lib.rs, "
                    f"but `--features` only enables {sorted(enabled_features)}",
                )
            if len(parts) >= 3 and parts[1] == "tests":
                submod = parts[2]
                source_path = module_file if module_file.is_file() else module_dir_mod
                self.assertTrue(
                    (src_root / module / f"{submod}.rs").is_file()
                    or re.search(rf"\bmod\s+{re.escape(submod)}\b", source_path.read_text()) is not None,
                    f"Miri cgka-engine nested filter {filt} has no matching test submodule `{submod}`",
                )


def _load_workflow_yaml(rel_path: str) -> dict:
    path = ROOT / rel_path
    try:
        import yaml  # type: ignore[import-not-found]
    except ImportError:
        yaml = None

    if yaml is not None:
        loaded = yaml.safe_load(path.read_text())
    else:
        ruby = shutil.which("ruby")
        if ruby is None:
            raise RuntimeError(
                "workflow YAML validation requires either PyYAML (`yaml`) or `ruby` on PATH"
            )
        proc = subprocess.run(
            [ruby, "-rjson", "-ryaml", "-e", "puts JSON.generate(YAML.safe_load(File.read(ARGV[0])))", str(path)],
            capture_output=True,
            text=True,
            check=True,
        )
        loaded = json.loads(proc.stdout)
    if not isinstance(loaded, dict):
        raise ValueError(f"{path}: expected top-level YAML mapping")
    return loaded


def _parse_workflow_yaml(paths: list[Path]) -> None:
    try:
        import yaml  # type: ignore[import-not-found]
    except ImportError:
        yaml = None

    if yaml is not None:
        for path in paths:
            try:
                loaded = yaml.safe_load(path.read_text())
            except yaml.YAMLError as exc:
                raise ValueError(f"{path}: {exc}") from exc
            if not isinstance(loaded, dict):
                raise ValueError(f"{path}: expected top-level YAML mapping")
        return

    ruby = shutil.which("ruby")
    if ruby is None:
        raise RuntimeError(
            "workflow YAML validation requires either PyYAML (`yaml`) or `ruby` on PATH"
        )
    script = """
require "yaml"
abort("expected at least one path") if ARGV.empty?
ARGV.each do |path|
  count = 0
  Psych.parse_stream(File.read(path)) do |doc|
    count += 1
    unless doc.is_a?(Psych::Nodes::Document) && doc.children.first.is_a?(Psych::Nodes::Mapping)
      abort "#{path}: expected top-level YAML mapping"
    end
  end
  abort "#{path}: empty YAML stream" if count == 0
end
"""
    proc = subprocess.run(
        [ruby, "-e", script, *(str(p) for p in paths)],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        detail = proc.stderr.strip() or proc.stdout.strip() or f"exit {proc.returncode}"
        raise ValueError(detail)


class WorkflowYamlSyntaxTests(unittest.TestCase):
    def test_all_github_workflows_parse_as_valid_yaml_mappings(self) -> None:
        workflows = sorted(
            [
                *(ROOT / ".github/workflows").glob("*.yml"),
                *(ROOT / ".github/workflows").glob("*.yaml"),
            ]
        )
        self.assertTrue(workflows, "expected workflow files under .github/workflows")
        _parse_workflow_yaml(workflows)

    def test_workflow_yaml_parser_rejects_misindented_step_inside_run_block(self) -> None:
        bad_workflow = textwrap.dedent(
            """\
            name: broken
            on: workflow_dispatch
            jobs:
              pack:
                runs-on: ubuntu-latest
                steps:
                  - name: Build
                    run: |
                      set -euo pipefail
                      echo "building"

                  - name: Check container entrypoint syntax
                    run: bash -n scripts/example_entrypoint.sh
                      cat > manifest.json <<EOF
                      {
                        "name": "example-package"
                      }
                      EOF
                      ( cd pkg && tar -czf bundle.tar.gz . )
            """
        )
        with tempfile.TemporaryDirectory() as tmp:
            bad_path = Path(tmp) / "broken.yml"
            bad_path.write_text(bad_workflow)
            with self.assertRaises(ValueError):
                _parse_workflow_yaml([bad_path])

    def test_workflow_yaml_parser_normalizes_pyyaml_error_to_value_error(self) -> None:
        class FakeYAMLError(Exception):
            pass

        class FakeYamlModule:
            YAMLError = FakeYAMLError

            @staticmethod
            def safe_load(_content: str) -> object:
                raise FakeYAMLError("mapping values are not allowed here")

        with tempfile.TemporaryDirectory() as tmp:
            bad_path = Path(tmp) / "broken.yml"
            bad_path.write_text("name: broken\n")
            with unittest.mock.patch.dict(sys.modules, {"yaml": FakeYamlModule}):
                with self.assertRaises(ValueError):
                    _parse_workflow_yaml([bad_path])


class FuzzNightlyWorkflowPolicyTests(unittest.TestCase):
    def test_fuzz_nightly_workflow_enforces_least_privilege_bounds_and_no_secrets(self):
        workflow = (ROOT / ".github/workflows/fuzz-nightly.yml").read_text()
        self.assertNotIn("pull_request:", workflow)
        self.assertIn("  schedule:", workflow)
        self.assertIn("  workflow_dispatch:", workflow)
        self.assertNotIn("secrets.", workflow)
        self.assertIn("permissions:\n  contents: read", workflow)
        self.assertNotIn("write", workflow)
        self.assertIn("timeout-minutes: 15", workflow)
        self.assertIn("          save-if: false", workflow)
        self.assertIn("          shared-key: rust-test", workflow)
        self.assertIn("--jobs 2", workflow)
        self.assertIn("retention-days: 7", workflow)
        # Ensure dispatch inputs stay bound in env rather than interpolated in shell scripts,
        # and reports/reproducers are staged and privacy-checked before entering $upload_root.
        run_section = workflow.split("- name: Replay corpora and run bounded targets offline", 1)[1]
        shell_body = run_section.split("run: |", 1)[1].split("\n      - name:", 1)[0]
        run_net_isolated_block = shell_body.split("run_net_isolated() {", 1)[1].split("}\n", 1)[0]
        self.assertIn("sudo -n unshare --net", run_net_isolated_block)
        self.assertNotIn("${{", shell_body)
        self.assertIn("target_max_seconds=45", shell_body)
        self.assertIn("run_net_isolated timeout 20 ./target/debug/marmot-fuzz replay", shell_body)
        self.assertIn(
            'run_net_isolated timeout "$((target_max_seconds + 10))" ./target/debug/marmot-fuzz fuzz',
            shell_body,
        )
        self.assertIn("run_net_isolated timeout 45 ./target/debug/marmot-fuzz minimize", shell_body)
        isolated_cmds = set()
        for raw_line in shell_body.splitlines():
            stripped = raw_line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            match = re.search(r"\./target/debug/marmot-fuzz\s+(replay|fuzz|minimize)\b", stripped)
            if match:
                self.assertRegex(
                    stripped,
                    r'^(?:if\s+)?run_net_isolated\s+timeout\s+(?:"[^"]+"|\S+)\s+\./target/debug/marmot-fuzz\s+(replay|fuzz|minimize)\b',
                    f"expected network isolation wrapper on fuzz command: {stripped}",
                )
                isolated_cmds.add(match.group(1))
        self.assertEqual(isolated_cmds, {"replay", "fuzz", "minimize"})
        self.assertIn("--probe-timeout-seconds 10", shell_body)
        self.assertIn("--max-evals 64", shell_body)
        self.assertIn("--max-seconds 35", shell_body)
        self.assertIn('"$artifact_root/staged/reports"', shell_body)
        self.assertIn('"$artifact_root/staged/reproducers"', shell_body)
        self.assertNotIn('--report-out "$upload_root', shell_body)
        self.assertNotIn('--report-out "${upload_root}', shell_body)
        self.assertNotIn('--output "$upload_root', shell_body)
        self.assertNotIn('--output "${upload_root}', shell_body)

    def test_scale_tier_weekly_workflow_is_decoupled_and_uses_runner_and_pinned_nextest(self):
        scale_wf = (ROOT / ".github/workflows/scale-tier-weekly.yml").read_text()
        self.assertIn("persist-credentials: false", scale_wf)
        self.assertIn("tool: cargo-nextest@0.9.132", scale_wf)
        self.assertIn("python3 scripts/scale_tier.py", scale_wf)
        self.assertIn("schedule:", scale_wf)
        self.assertIn("workflow_dispatch:", scale_wf)
        self.assertIn("lane: ${{ fromJson(needs.plan.outputs.lanes) }}", scale_wf)
        for release_override in (
            'CARGO_PROFILE_RELEASE_OPT_LEVEL: "3"',
            'CARGO_PROFILE_RELEASE_LTO: "off"',
            'CARGO_PROFILE_RELEASE_CODEGEN_UNITS: "16"',
            'CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS: "false"',
        ):
            self.assertIn(release_override, scale_wf)
        # GitHub Actions disallows `matrix.*` in job-level `if:` conditions.
        job_header = scale_wf.split("\n  scale-tier:\n", 1)[1].split("\n    steps:\n", 1)[0]
        self.assertNotIn("matrix.", job_header.split("\n    strategy:\n", 1)[0].replace("name: Scale tier (${{ matrix.lane }})", ""))
        self.assertNotRegex(job_header, r"(?m)^\s+if:.*matrix\.")
        for lane in ("pq-wire-sizes", "recovery-proofs", "large-account", "process-kills"):
            self.assertIn(f"- {lane}", scale_wf)
            self.assertIn(f'"{lane}"', scale_wf)
        # Must remain strictly decoupled from PR, Canary, RC, and promotion gates.
        for gate_wf in ("ci.yml", "canary.yml", "rc-releases.yml", "promote-release.yml"):
            text = (ROOT / ".github/workflows" / gate_wf).read_text()
            self.assertNotIn("scale-tier-weekly.yml", text)
            self.assertNotIn("scripts/scale_tier.py", text)
        ci_wf = (ROOT / ".github/workflows/ci.yml").read_text()
        self.assertIn("python3 scripts/test_scale_tier.py", ci_wf)
        # Bare-metal systemd deploy unit must run directly as unprivileged mdk-runner
        # with systemd-owned state/cache dirs and never load mdk-bot secrets.
        service = (ROOT / "scripts/scale_tier/deploy/mdk-scale-tier.service").read_text()
        active_service = "\n".join(
            line for line in service.splitlines() if not line.lstrip().startswith("#")
        )
        self.assertIn("User=mdk-runner", active_service)
        self.assertIn("Group=mdk-runner", active_service)
        self.assertIn("StateDirectory=mdk-scale-tier", active_service)
        self.assertIn("CacheDirectory=mdk-scale-tier", active_service)
        self.assertIn("Environment=CARGO_PROFILE_RELEASE_OPT_LEVEL=3", active_service)
        self.assertIn("Environment=CARGO_PROFILE_RELEASE_LTO=off", active_service)
        self.assertIn("Environment=CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16", active_service)
        self.assertIn("Environment=CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS=false", active_service)
        self.assertIn("LimitMEMLOCK=infinity", active_service)
        self.assertIn("/usr/bin/flock -n %S/mdk-scale-tier/scale-tier.lock", active_service)
        self.assertIn("--cargo-target-dir %C/mdk-scale-tier", active_service)
        self.assertIn("--out %S/mdk-scale-tier/latest", active_service)
        self.assertNotIn("User=mdk-bot", active_service)
        self.assertNotIn("sudo", active_service)
        self.assertNotIn("/srv/mdk/env", active_service)


if __name__ == "__main__":
    unittest.main()
