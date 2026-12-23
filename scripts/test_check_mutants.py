#!/usr/bin/env python3
"""Tests for scripts/check_mutants.py and its list of accepted mutants."""

from __future__ import annotations

import json
import re
import tempfile
import unittest
from pathlib import Path

import check_mutants

SOURCE = """\
fn owed(&self) -> bool {
    self.held && !self.paused && self.due
}
"""


def outcome(column: int, summary: str = "MissedMutant", line: int = 2) -> dict:
    """The outcome of replacing the `&&` at `column` of `line`."""
    return {
        "summary": summary,
        "scenario": {
            "Mutant": {
                "name": f"src/owed.rs:{line}:{column}: replace && with || in owed",
                "file": "src/owed.rs",
                "function": {"span": {"start": {"line": 1, "column": 1}}},
                "span": {"start": {"line": line, "column": column}, "end": {"line": line, "column": column + 2}},
            }
        },
    }


class UnacceptedMutants(unittest.TestCase):
    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        (self.root / "src").mkdir()
        self.write(SOURCE)

    def write(self, source: str) -> None:
        (self.root / "src" / "owed.rs").write_text(source, encoding="utf-8")

    def unaccepted(self, *outcomes: dict) -> list[tuple[str, str]]:
        accepted = {"src/owed.rs": {"replace && with || in owed: self.held «&&» !self.paused && self.due"}}
        return check_mutants.unaccepted({"outcomes": list(outcomes)}, accepted, self.root)

    def test_only_the_accepted_operator_of_a_line_is_accepted(self) -> None:
        self.assertEqual(
            self.unaccepted({"summary": "Success", "scenario": "Baseline"}, outcome(15), outcome(31)),
            [("src/owed.rs:2", "replace && with || in owed: self.held && !self.paused «&&» self.due")],
        )

    def test_a_repeat_of_an_accepted_line_is_not_accepted(self) -> None:
        self.write(SOURCE.replace("}", SOURCE.splitlines()[1] + "\n}"))
        self.assertEqual(
            self.unaccepted(outcome(15), outcome(15, line=3)),
            [("src/owed.rs:3", "replace && with || in owed: self.held «&&» !self.paused && self.due #2")],
        )

    def test_a_caught_or_timed_out_mutant_is_not_reported_as_missed(self) -> None:
        self.assertEqual(self.unaccepted(outcome(31, "CaughtMutant"), outcome(31, "Timeout")), [])

    def test_an_edit_to_the_line_ends_its_acceptance(self) -> None:
        self.write(SOURCE.replace("self.due", "self.late"))
        self.assertEqual(len(self.unaccepted(outcome(15))), 1)

    def test_code_replaced_across_lines_is_named_by_its_first(self) -> None:
        self.write("fn owed() -> bool {\n    matches!(\n        step, Step::Due\n    )\n}\n")
        mutant = outcome(5)
        mutant["scenario"]["Mutant"]["span"]["end"] = {"line": 4, "column": 6}
        self.assertEqual(self.unaccepted(mutant), [("src/owed.rs:2", "replace && with || in owed: «matches!(»")])


class AcceptedList(unittest.TestCase):
    def test_every_accepted_mutant_has_a_reason_and_names_a_line_of_its_file(self) -> None:
        for file, groups in json.loads(check_mutants.ACCEPTED.read_text(encoding="utf-8")).items():
            lines = {line.strip() for line in (check_mutants.ROOT / file).read_text(encoding="utf-8").splitlines()}
            for group in groups:
                self.assertTrue(group["reason"].strip(), file)
                for mutant in group["mutants"]:
                    with self.subTest(file=file, mutant=mutant):
                        self.assertRegex(mutant, "«.+»")
                        unmarked = re.sub(r"[«»]| #\d+$", "", mutant)
                        self.assertTrue(
                            any(unmarked.endswith(f": {line}") for line in lines if line),
                            "its line changed: drop the entry, and the next nightly run judges the new code",
                        )


if __name__ == "__main__":
    unittest.main()
