#!/usr/bin/env python3
"""Check bare Rust test attributes and missing functions in CI exact filters."""

import re
import subprocess
from pathlib import Path

from check_test_timing_ratchet import strip_comments_and_strings


ROOT = Path(__file__).resolve().parents[1]
BARE_ATTRIBUTE = re.compile(r"(?m)^[^\S\n]*#\s*\[\s*(should_panic|ignore)\s*\]")
FUNCTION = re.compile(r"\bfn\s+(?:r#)?([A-Za-z_]\w*)\s*(?:\(|<)")
EXACT_FILTER = re.compile(r'test\(\s*=\s*"?((?:[A-Za-z_]\w*::)*([A-Za-z_]\w*))"?\s*\)')
REMEDY = {
    "should_panic": 'add an expected message: #[should_panic(expected = "...")]',
    "ignore": 'add a reason that names how to run it: #[ignore = "..."]',
}


def files(root: Path, *pathspecs: str) -> list[Path]:
    listed = subprocess.check_output(
        ["git", "ls-files", "--cached", "--others", "--exclude-standard", "-z", "--", *pathspecs],
        cwd=root,
    )
    return sorted({Path(name) for name in listed.decode().split("\0") if name})


def check(root: Path) -> list[str]:
    errors = []
    names = set()
    for path in files(root, ":(glob)crates/**/*.rs", ":(glob)integrations/**/*.rs", ":(glob)fuzz/**/*.rs"):
        full = root / path
        if not full.is_file():
            continue
        text = strip_comments_and_strings(full.read_text(encoding="utf-8"))
        names.update(FUNCTION.findall(text))
        for match in BARE_ATTRIBUTE.finditer(text):
            line = text.count("\n", 0, match.start()) + 1
            errors.append(f"{path}:{line}: {REMEDY[match[1]]}")

    for path in files(root, "Justfile", ".config/nextest.toml", ".github/workflows"):
        full = root / path
        if not full.is_file():
            continue
        for number, line in enumerate(full.read_text(encoding="utf-8").splitlines(), 1):
            if line.lstrip().startswith("#"):
                continue
            for name, leaf in EXACT_FILTER.findall(line):
                if leaf not in names:
                    errors.append(f"{path}:{number}: no Rust function named {leaf} for exact filter {name}")
    return errors


if __name__ == "__main__":
    violations = check(ROOT)
    if violations:
        print("\n".join(violations))
        raise SystemExit(1)
