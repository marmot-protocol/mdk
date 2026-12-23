#!/usr/bin/env python3
"""Fail a cargo-mutants run that missed a mutant nobody has accepted.

cargo-mutants changes the code one small step at a time and reports each
change that no test notices as missed. scripts/accepted_mutants.json holds the
missed ones that need no test, by source file, in groups that give the reason.

Each is named by the change and by its source line, with the replaced code
between « and »:

    replace || with && in Engine<S>::plan: if !group.is_active() «||» group.disbanded

That tells apart several changes to one line and survives edits elsewhere in
the file. When a function repeats a line, #2 at the end names the second one.
An edit to the line itself makes its mutants new: drop their entries and let
the next nightly run judge the new code.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ACCEPTED = ROOT / "scripts" / "accepted_mutants.json"


def accepted_mutants(path: Path = ACCEPTED) -> dict[str, set[str]]:
    """The accepted mutants of each source file."""
    groups = json.loads(path.read_text(encoding="utf-8"))
    return {file: {mutant for group in listed for mutant in group["mutants"]} for file, listed in groups.items()}


def describe(mutant: dict, root: Path) -> str:
    """`mutant` as scripts/accepted_mutants.json names it."""
    start, end = mutant["span"]["start"], mutant["span"]["end"]
    lines = (root / mutant["file"]).read_text(encoding="utf-8").splitlines()
    line = lines[start["line"] - 1]
    first = start["column"] - 1
    # Code replaced across several lines is named by its first.
    last = end["column"] - 1 if end["line"] == start["line"] else len(line)
    change = mutant["name"].split(": ", 1)[1]
    name = f"{change}: {f'{line[:first]}«{line[first:last]}»{line[last:]}'.strip()}"
    function = mutant["function"]
    above = lines[function["span"]["start"]["line"] - 1 if function else 0 : start["line"] - 1]
    repeats = sum(other.strip() == line.strip() for other in above)
    return f"{name} #{repeats + 1}" if repeats else name


def unaccepted(outcomes: dict, accepted: dict[str, set[str]], root: Path) -> list[tuple[str, str]]:
    """Each missed mutant that is not accepted: where it is, and its name."""
    found = []
    for outcome in outcomes["outcomes"]:
        if outcome["summary"] != "MissedMutant":
            continue
        mutant = outcome["scenario"]["Mutant"]
        name = describe(mutant, root)
        if name not in accepted.get(mutant["file"], set()):
            found.append((f"{mutant['file']}:{mutant['span']['start']['line']}", name))
    return found


def main(argv: list[str]) -> int:
    if len(argv) != 1:
        print("usage: check_mutants.py <mutants.out directory>", file=sys.stderr)
        return 2
    outcomes = json.loads((Path(argv[0]) / "outcomes.json").read_text(encoding="utf-8"))
    found = unaccepted(outcomes, accepted_mutants(), ROOT)
    for place, name in found:
        print(f"{place}: no test notices: {name}")
    if found:
        print(
            f"\n{len(found)} missed mutant(s). Add a test that fails on each, or, if it changes nothing"
            f" that matters, accept it with the reason in {ACCEPTED.relative_to(ROOT)}."
        )
        return 1
    print(f"{outcomes['caught']} mutants caught, {outcomes['missed']} accepted ones missed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
