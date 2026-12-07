#!/usr/bin/env python3
"""Run the repository rules that used to live only as AGENTS.md prose.

Each module in scripts/agent_rules/ (other than test_*.py and _*.py) exposes
`check(root: Path) -> list[str]`, returning one `path:line: message [rule-id]`
string per violation. This driver runs every module against the repository
root and fails when any (rule, file) pair has more violations than
`scripts/agent_rules_baseline.json` records. The baseline holds the
violations that predate the gate; it only shrinks.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import re
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RULES_DIR = ROOT / "scripts" / "agent_rules"
BASELINE = ROOT / "scripts" / "agent_rules_baseline.json"
UPDATE_HINT = "python3 scripts/check_agent_rules.py --update"
VIOLATION = re.compile(r"^(?P<path>[^:]+):\d+: .*\[(?P<rule>[a-z0-9-]+)\]$")
sys.path.insert(0, str(RULES_DIR))


def load_rule_modules(rules_dir: Path = RULES_DIR):
    for path in sorted(rules_dir.glob("*.py")):
        if path.name.startswith(("test_", "_")):
            continue
        spec = importlib.util.spec_from_file_location(f"agent_rules.{path.stem}", path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        yield path.stem, module


def run(root: Path, rules_dir: Path = RULES_DIR) -> list[str]:
    return [violation for _name, module in load_rule_modules(rules_dir) for violation in module.check(root)]


def key(violation: str) -> str:
    match = VIOLATION.match(violation)
    if match is None:
        raise ValueError(f"agent rule output is not `path:line: message [rule-id]`: {violation!r}")
    return f"{match['rule']} {match['path']}"


def load_baseline(path: Path) -> Counter[str]:
    document = json.loads(path.read_text(encoding="utf-8"))
    if document.get("version") != 1 or not isinstance(document.get("violations"), dict):
        raise ValueError(f"{path}: unexpected baseline format")
    return Counter(document["violations"])


def write_baseline(path: Path, counts: Counter[str]) -> None:
    document = {
        "version": 1,
        "comment": "Agent-rule violations that predate the gate, as `rule path` -> count. Only decreases are "
                   "expected; see scripts/check_agent_rules.py.",
        "violations": {name: counts[name] for name in sorted(counts)},
    }
    path.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")


def main(argv: list[str] | None = None, root: Path = ROOT, baseline_path: Path = BASELINE,
         rules_dir: Path = RULES_DIR) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n", 1)[0])
    parser.add_argument("--update", action="store_true",
                        help="rewrite the baseline with current counts; only decreases unless --allow-increase")
    parser.add_argument("--allow-increase", action="store_true",
                        help="with --update, also record increases (an explicitly reviewed exception)")
    args = parser.parse_args(argv)
    if args.allow_increase and not args.update:
        parser.error("--allow-increase only applies with --update")

    violations = run(root, rules_dir)
    current = Counter(key(violation) for violation in violations)
    baseline = load_baseline(baseline_path)
    increased = {name for name in current if current[name] > baseline[name]}
    decreased = sorted(name for name in baseline if current[name] < baseline[name])

    if args.update:
        if increased and not args.allow_increase:
            print("agent rules: refusing to record new violations:", file=sys.stderr)
            print("\n".join(f"  {name}: {baseline[name]} -> {current[name]}" for name in sorted(increased)),
                  file=sys.stderr)
            return 1
        write_baseline(baseline_path, current)
        print(f"agent rules: baseline updated ({len(decreased)} decreases, {len(increased)} increases)")
        return 0

    if increased:
        for violation in violations:
            if key(violation) in increased:
                print(violation, file=sys.stderr)
        print(f"agent rules: {sum(current[n] - baseline[n] for n in increased)} new violation(s). Fix them; the "
              f"rule id names the rule in scripts/agent_rules/. For a reviewed exception, run "
              f"`{UPDATE_HINT} --allow-increase` and commit the baseline.", file=sys.stderr)
        return 1
    if decreased:
        print(f"agent rules: {len(decreased)} baselined violation group(s) shrank; run `{UPDATE_HINT}` and commit "
              "it to lock them in.")
    else:
        print("agent rules: no new violations")
    return 0


if __name__ == "__main__":
    sys.exit(main())
