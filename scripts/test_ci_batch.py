#!/usr/bin/env python3
"""Exercise the batch check with real merges, patches, and failing commands."""

from __future__ import annotations

from contextlib import chdir
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import ci_batch as batch
from ci_batch_checks import cached_check, check, commands, fingerprint, materialize, metadata, trial_inputs
from test_dependents_nextest import FEATURES, WORKSPACE, packages


SETTINGS = {"test-features": ",".join(FEATURES), "simulator-smoke-filter": "binary(simulator)",
            "simulator-process-filter": "binary(process_orchestrator)"}


class Selection(unittest.TestCase):
    def test_docs_still_run_formatting_but_not_nextest(self):
        self.assertEqual(commands(["README.md"], WORKSPACE, SETTINGS), [["cargo", "fmt", "--all", "--check"]])

    def test_dependency_changes_include_callers_cli_and_separate_simulator_suites(self):
        _, tests, cli, smoke, process = commands(["crates/marmot-session/src/lib.rs"], WORKSPACE, SETTINGS)
        self.assertEqual(packages(tests), ["marmot-app", "marmot-session", "wn-cli"])
        self.assertIn("--test", cli)
        self.assertIn("cli", cli)
        self.assertEqual(packages(smoke), ["cgka-conformance-simulator"])
        self.assertIn("process_orchestrator", process)
        for cmd in (tests, cli, smoke, process):
            self.assertEqual(cmd[cmd.index("--retries") + 1], "0")
            self.assertEqual(cmd[cmd.index("--no-tests") + 1], "fail")

    def test_removed_crates_manifests_and_unknown_inputs_do_not_narrow_coverage(self):
        for name in ("crates/removed/src/lib.rs", "crates/cli/Cargo.toml", "Cargo.lock", "fixtures/vector"):
            with self.subTest(name=name):
                tests = commands([name], WORKSPACE, SETTINGS)[1]
                self.assertIn("marmot-markdown-ast", packages(tests))
                self.assertIn("cgka-engine", packages(tests))

    def test_carried_pass_tracks_transitive_sources_shared_inputs_and_command(self):
        cli = ["cargo", "nextest", "run", "-p", "wn-cli"]

        def key(path, blob, argv=cli, env="linux"):
            return fingerprint(argv, env, [f"100644 blob {blob}\t{path}".encode()], WORKSPACE)

        unrelated = "crates/marmot-markdown/src/lib.rs"
        self.assertEqual(key(unrelated, "a"), key(unrelated, "b"))
        for path in ("crates/cli/src/main.rs", "crates/cgka-engine/src/lib.rs", "crates/marmot-markdown/Cargo.toml",
                     "crates/marmot-markdown/tests/golden/a.md", "Cargo.lock", ".config/nextest.toml", "build.rs"):
            self.assertNotEqual(key(path, "a"), key(path, "b"), path)
        self.assertNotEqual(key(unrelated, "a"), key(unrelated, "a", cli + ["--all-features"]))
        self.assertNotEqual(key(unrelated, "a"), key(unrelated, "a", env="different runner"))
        self.assertNotEqual(key(unrelated, "a"), key(unrelated + ".new", "a"))

    def test_only_a_matching_pass_skips_execution(self):
        bad = [sys.executable, "-c", "raise SystemExit(4)"]
        prior = {"old": "https://example.org/run"}
        self.assertEqual(cached_check([], bad, "old", prior)["source"], prior["old"])
        self.assertEqual(cached_check([], bad, "new", prior)["exit"], 4)

    def test_only_verified_successful_batches_can_supply_prior_results(self):
        run = {"id": 17, "head_sha": "base", "html_url": "https://example.org/17"}
        checks = [{"status": "passed", "key": "new"},
                  {"status": "reused", "key": "carried", "source": "https://example.org/9"}]
        report = {"base": "base", "tree": "tree", "accepted": [1], "refused": [],
                  "trials": {"tree": {"checks": checks}}}

        def prior(verified=True, **changes):
            def github(cmd, **kwargs):
                if cmd[1:3] == ["run", "download"]:
                    folder = Path(cmd[cmd.index("--dir") + 1])
                    (folder / "report.json").write_text(json.dumps({**report, **changes}))
                elif not verified:
                    raise subprocess.CalledProcessError(1, cmd)
            with patch.object(batch.signatures, "api", return_value={"workflow_runs": [run]}), \
                    patch.object(subprocess, "run", side_effect=github):
                return batch.previous("team/mdk")

        self.assertEqual(prior(), {"new": run["html_url"], "carried": "https://example.org/9"})
        self.assertEqual(prior(verified=False), {})
        self.assertEqual(prior(base="different"), {})
        self.assertEqual(prior(refused=[{"pr": 2}]), {})
        self.assertEqual(prior(accepted=[]), {})

    def test_metadata_infrastructure_errors_do_not_blame_a_pr(self):
        for code in (125, 137):
            with self.subTest(code=code), self.assertRaisesRegex(RuntimeError, f"container failed .*{code}"):
                metadata([sys.executable, "-c", f"raise SystemExit({code})"])

    def test_invalid_or_duplicate_prs_do_not_start_a_batch(self):
        self.assertEqual(batch.numbers("42, 17 10"), [42, 17, 10])
        for value in ("", "0", "32,32", "12; echo 3", "1 2 3 4 5 6 7 8 9"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                batch.numbers(value)


class Integration(unittest.TestCase):
    def setUp(self):
        directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.out = directory / "out"
        self.out.mkdir()
        repo = directory / "repo"
        repo.mkdir()
        self.enterContext(chdir(repo))
        env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        self.enterContext(patch.dict(os.environ, env, clear=True, GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1"))
        batch.git("init", "-q")
        batch.git("config", "user.name", "Batch test")
        batch.git("config", "user.email", "batch@localhost")
        self.base = self.commit({"a": "0", "b": "0", "c": "0", "inline.rs": "#[test]\nfn old() {}\n"})
        batch.git("update-ref", "HEAD", self.base)
        self.rule = "from pathlib import Path; assert int(Path('a').read_text()) + int(Path('b').read_text()) < 2, 'sum too large'"

    def commit(self, files):
        if hasattr(self, "base"):
            batch.git("read-tree", self.base)
        for name, value in files.items():
            if value is None:
                batch.git("update-index", "--force-remove", name)
            else:
                blob = subprocess.check_output(["git", "hash-object", "-w", "--stdin"], input=value.encode()).decode().strip()
                batch.git("update-index", "--add", "--cacheinfo", f"100644,{blob},{name}")
        parents = ["-p", self.base] if hasattr(self, "base") else []
        return batch.git("commit-tree", batch.git("write-tree"), *parents, "-m", "test input")

    def run_checks(self, base, tree):
        with tempfile.TemporaryDirectory() as tmp:
            _, entries = trial_inputs(base, tree)
            source = materialize(entries, Path(tmp))
            return [check(["env", "-C", str(source)], [sys.executable, "-c", self.rule])]

    def run_batch(self, *changes):
        heads = {n: self.commit(files) for n, files in enumerate(changes, 1)}
        return batch.batch(self.base, heads, self.run_checks, self.out)

    def apply_patch(self, name):
        batch.git("read-tree", self.base)
        batch.git("apply", "--cached", str(self.out / name))
        return batch.git("write-tree")

    def test_clean_group_checks_one_combination_and_exports_its_exact_tree(self):
        report = self.run_batch({"a": "1"}, {"c": "binary\x00content", "inline.rs": None})
        self.assertEqual(report["accepted"], [1, 2])
        self.assertEqual(report["refused"], [])
        self.assertEqual(list(report["trials"]), [report["tree"]])
        self.assertEqual(report["test_changes"][2], {"inline.rs": "D"})
        self.assertEqual(self.apply_patch("batch.patch"), report["tree"])
        self.assertEqual(batch.git("rev-parse", "HEAD"), self.base)

    def test_report_includes_executable_specs_helpers_and_inline_test_guards(self):
        tests = {"crates/cgka-conformance-simulator/MUTATION_MATRIX.md": "policy",
                 "src/helpers_test.rs": "fn helper() {}", "src/test_support/files.rs": "fn fixture() {}",
                 "src/guard.rs": "#![cfg(test)]", "src/module.rs": "#[cfg(all(not(windows), test))]"}
        head = self.commit({**tests, "README.md": "docs"})
        self.assertEqual(batch.test_changes(self.base, head), dict.fromkeys(tests, "A"))

    def test_candidate_attributes_cannot_rewrite_source_or_run_filters(self):
        batch.git("config", "filter.local.smudge", "touch invoked; tr a-z A-Z")
        head = self.commit({".gitattributes": "target filter=local ident text eol=crlf\n",
                            "target": "tracked input $Id$\n"})
        _, entries = trial_inputs(self.base, head)
        with tempfile.TemporaryDirectory() as tmp:
            source = materialize(entries, Path(tmp))
            self.assertEqual((source / "target").read_bytes(), b"tracked input $Id$\n")
        self.assertFalse(Path("invoked").exists())

    def test_checks_do_not_inherit_credentials_or_runner_commands(self):
        private = {"GH_TOKEN": "fixture", "ACTIONS_RUNTIME_TOKEN": "fixture", "GITHUB_ENV": "fixture"}
        cmd = f"import os; assert not set(os.environ).intersection({list(private)})"
        with patch.dict(os.environ, private):
            self.assertEqual(check([], [sys.executable, "-c", cmd])["status"], "passed")

    def test_changed_justfile_does_not_prevent_testing_other_prs(self):
        report = self.run_batch({"Justfile": "test-features := 'other'"}, {"a": "1"})
        self.assertEqual(report["accepted"], [2])
        self.assertEqual(report["refused"][0]["reason"], "unsupported")
        self.assertEqual(batch.git("show", f"{self.apply_patch('batch.patch')}:a"), "1")

    def test_toolchain_and_cargo_configuration_cannot_control_resolution(self):
        for name in (".cargo/config.toml", ".cargo/config", "rust-toolchain.toml", "rust-toolchain"):
            head = self.commit({name: "changed"})
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "base toolchain"):
                trial_inputs(self.base, head)

    def test_passing_metadata_retry_refuses_the_whole_batch(self):
        cmd = "from pathlib import Path; p = Path('first'); retry = p.exists(); p.touch(); exit(0 if retry else 101)"
        heads = {1: self.commit({"a": "1"}), 2: self.commit({"c": "3"})}

        def resolve(base, tree):
            row, _ = metadata([sys.executable, "-c", cmd])
            return [row]

        result = batch.batch(self.base, heads, resolve, self.out)
        self.assertEqual(result["accepted"], [])
        self.assertEqual([r["reason"] for r in result["refused"]], ["flaky", "flaky"])
        self.assertFalse((self.out / "batch.patch").exists())

    def test_deleted_fork_is_not_a_team_pr(self):
        pr = {"state": "open", "draft": False, "base": {"ref": "master", "sha": self.base},
              "head": {"repo": None, "sha": self.base}}
        with patch.object(batch.signatures, "api", return_value=pr), self.assertRaisesRegex(ValueError, "this repository"):
            batch.snapshot("team/mdk", self.base, [1])

    def test_conflict_keeps_earlier_pr_and_later_independent_change(self):
        report = self.run_batch({"a": "1"}, {"a": "2"}, {"c": "3"})
        self.assertEqual(report["accepted"], [1, 3])
        self.assertEqual(report["refused"], [{"pr": 2, "reason": "conflict", "paths": ["a"], "with": [1]}])
        self.assertEqual(batch.git("show", f"{self.apply_patch('batch.patch')}:a"), "1")

    def test_interaction_keeps_only_a_tested_subset_with_repro_for_refusal(self):
        report = self.run_batch({"a": "1"}, {"b": "1"}, {"c": "3"})
        self.assertEqual(report["accepted"], [1, 3])
        rejection, = report["refused"]
        self.assertEqual((rejection["pr"], rejection["with"]), (2, [1]))
        failed = report["trials"][rejection["tree"]]
        self.assertIn("sum too large", failed["checks"][0]["output"])
        self.assertEqual(self.apply_patch(failed["patch"]), rejection["tree"])
        tree = self.apply_patch("batch.patch")
        self.assertEqual(tree, report["tree"])
        self.assertEqual(batch.git("show", f"{tree}:b"), "0")
        self.assertEqual(batch.git("show", f"{tree}:c"), "3")
        self.assertEqual(report["trials"][tree]["checks"][0]["status"], "passed")

    def test_failed_early_pr_does_not_exclude_a_later_conflicting_fix(self):
        report = self.run_batch({"a": "2"}, {"a": "1"})
        self.assertEqual(report["accepted"], [2])
        self.assertEqual(report["refused"][0]["reason"], "failed")

    def test_changed_heads_or_master_leave_no_publishable_directory(self):
        heads = {1: self.commit({"a": "1"})}
        published = self.out / "batch"
        for head, master, reason in ((self.base, self.base, "PR head moved"), (heads[1], heads[1], "master moved")):
            pr = {"state": "open", "draft": False, "base": {"ref": "master", "sha": self.base},
                  "head": {"repo": {"full_name": "team/mdk"}, "sha": head}}
            with self.subTest(reason=reason), patch.object(batch.signatures, "api", side_effect=[pr, {"object": {"sha": master}}]):
                with self.assertRaisesRegex(ValueError, reason):
                    batch.publish("team/mdk", self.base, heads, self.run_checks, published)
                self.assertFalse(published.exists())

    def test_unsigned_and_stacked_prs_do_not_enter_a_trial(self):
        head = self.commit({"a": "1"})
        with patch.object(batch, "snapshot", return_value={1: head, 2: head}):
            with patch.object(batch.signatures, "inspect_signatures", return_value=[head]):
                with self.assertRaisesRegex(ValueError, "unsigned"):
                    batch.inputs("team/mdk", self.base, [1, 2])
            with patch.object(batch.signatures, "inspect_signatures", return_value=[]):
                with self.assertRaisesRegex(ValueError, "stacked"):
                    batch.inputs("team/mdk", self.base, [1, 2])

    def test_passing_diagnostic_never_exports_a_patch(self):
        self.rule = "from pathlib import Path; f = Path('once'); seen = f.exists(); f.touch(); assert seen"
        report = self.run_batch({"a": "1"}, {"b": "1"})
        self.assertFalse(report["accepted"])
        self.assertEqual(report["refused"][0]["reason"], "flaky")
        self.assertFalse((self.out / "batch.patch").exists())

    def test_empty_batch_no_op_and_empty_check_list_are_not_green(self):
        with self.assertRaisesRegex(ValueError, "empty batch"):
            self.run_batch()
        report = self.run_batch({"a": "0"})
        self.assertEqual(report["refused"][0]["reason"], "empty_change")
        with self.assertRaisesRegex(ValueError, "no checks selected"):
            batch.batch(self.base, {1: self.commit({"c": "3"})}, lambda *_: [], self.out)
        self.assertFalse((self.out / "batch.patch").exists())


if __name__ == "__main__":
    unittest.main()
