"""Mechanical rules for the core architecture docs (docs/, marmot-architecture/, overview/).

Rules:
- g9-front-matter: no YAML front matter. Its `created`/`updated`/`status` fields went stale
  faster than the prose; `git log` is the record of when a page changed.
- g9-stale-term: vocabulary from retired designs (and TODO/TBD placeholders) must not
  reappear in current docs.
- g9-path-ref: a backticked repository path (`crates/...`, `scripts/...`, ...) must exist.
- g9-plan-doc: plans live in GitHub issues; no new `docs/**/*-plan.md` beyond the legacy set.
- g9-index-coverage: every page under docs/marmot-architecture/ is linked from its index.md, so none is orphaned.
- g9-release-pairing: from 0.10.2 on, each docs/release/<v>.md has docs/integration/<v>.md, the two link each
  other, and docs/integration/README.md lists the guide.
- g9-transport-boundary: `cgka-traits` and `storage-sqlite` depend on no Nostr crate, and
  `cgka-engine` does not depend on `nostr-sdk`; Nostr transport types stay in the transport crates.
"""

from __future__ import annotations

import re
import sys
import tomllib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _common import numbered_lines, tracked_files  # noqa: E402

CORE_DOCS = (
    ":(glob)docs/*.md",
    ":(glob)docs/marmot-architecture/*.md",
    ":(glob)docs/marmot-architecture/overview/*.md",
)

STALE_TERMS = re.compile(
    r"\bTODO\b|\bTBD\b|future SQLite|production storage|retry-deferred|AlreadyAtEpoch.*Peel"
)

PATH_PREFIXES = ("crates/", "scripts/", "docs/", "integrations/", "formal/", ".agents/", ".github/")
PATH_TOKEN = re.compile(r"`([^`\s]+)`")

# Plan pages that predate the "plans live in issues" rule. Do not add to this list.
LEGACY_PLAN_DOCS = frozenset(
    {
        "docs/marmot-architecture/convergence-reliability-plan.md",
    }
)

# crate manifest -> dependency names it must not declare (normal, build or target-specific).
TRANSPORT_BOUNDARY = {
    "crates/traits/Cargo.toml": ("nostr", "nostr-sdk"),
    "crates/storage-sqlite/Cargo.toml": ("nostr", "nostr-sdk"),
    "crates/cgka-engine/Cargo.toml": ("nostr-sdk",),
}


def _core_docs(root: Path) -> list[Path]:
    return [p for p in tracked_files(root, *CORE_DOCS) if (root / p).is_file()]


def _front_matter(root: Path, rel: Path) -> list[str]:
    for number, line in numbered_lines(root / rel):
        if number == 1 and line.strip() == "---":
            return [f"{rel}:1: YAML front matter; drop it (git log records dates) [g9-front-matter]"]
        break
    return []


def _stale_terms(root: Path, rel: Path) -> list[str]:
    if rel.name == "AGENTS.md":
        return []
    return [
        f"{rel}:{number}: stale or placeholder term {match.group(0)!r} [g9-stale-term]"
        for number, line in numbered_lines(root / rel)
        for match in [STALE_TERMS.search(line)]
        if match
    ]


def _path_refs(root: Path, rel: Path) -> list[str]:
    out = []
    for number, line in numbered_lines(root / rel):
        for token in PATH_TOKEN.findall(line):
            if not token.startswith(PATH_PREFIXES) or any(c in token for c in "*{}<>$"):
                continue
            path = re.sub(r":\d+(-\d+)?$", "", token.split("::")[0]).rstrip("/.,:")
            if not (root / path).exists():
                out.append(f"{rel}:{number}: referenced path {path} does not exist [g9-path-ref]")
    return out


def _plan_docs(root: Path) -> list[str]:
    return [
        f"{rel}:1: plan page; put plans in a GitHub tracking issue [g9-plan-doc]"
        for rel in tracked_files(root, ":(glob)docs/**/*-plan.md")
        if rel.as_posix() not in LEGACY_PLAN_DOCS
        and not rel.as_posix().startswith(("docs/release/", "docs/integration/"))
    ]


def _dependency_tables(manifest: dict):
    for key in ("dependencies", "build-dependencies"):
        yield manifest.get(key, {})
    for target in manifest.get("target", {}).values():
        for key in ("dependencies", "build-dependencies"):
            yield target.get(key, {})


def _transport_boundary(root: Path) -> list[str]:
    out = []
    for rel, banned in TRANSPORT_BOUNDARY.items():
        path = root / rel
        if not path.is_file():
            continue
        manifest = tomllib.loads(path.read_text(encoding="utf-8"))
        declared = set()
        for table in _dependency_tables(manifest):
            for name, spec in table.items():
                declared.add(spec.get("package", name) if isinstance(spec, dict) else name)
                declared.add(name)
        for name in sorted(declared.intersection(banned)):
            line = next(
                (n for n, text in numbered_lines(path) if re.match(rf"\s*{re.escape(name)}\b", text)),
                1,
            )
            out.append(
                f"{rel}:{line}: depends on {name}; Nostr transport types stay in the transport crates "
                "[g9-transport-boundary]"
            )
    return out


ARCH_DIR = "docs/marmot-architecture"
LINK_TARGET = re.compile(r"\]\(\s*<?([^)\s>#]+)")
RELEASE_DOC = re.compile(r"^(\d+)\.(\d+)\.(\d+)\.md$")
FIRST_PAIRED_RELEASE = (0, 10, 2)


def _index_coverage(root: Path) -> list[str]:
    index = root / ARCH_DIR / "index.md"
    if not index.is_file():
        return []
    linked = {
        (index.parent / target).resolve()
        for _, line in numbered_lines(index)
        for target in LINK_TARGET.findall(line)
        if not target.startswith(("http://", "https://"))
    }
    return [
        f"{rel}:1: not linked from {ARCH_DIR}/index.md [g9-index-coverage]"
        for rel in tracked_files(root, f":(glob){ARCH_DIR}/**/*.md")
        if rel.name not in ("AGENTS.md", "index.md")
        and (root / rel).is_file()
        and (root / rel).resolve() not in linked
    ]


def _release_pairing(root: Path) -> list[str]:
    out = []
    readme = root / "docs/integration/README.md"
    readme_text = readme.read_text(encoding="utf-8") if readme.is_file() else ""
    for rel in tracked_files(root, ":(glob)docs/release/*.md"):
        match = RELEASE_DOC.match(rel.name)
        if not match or tuple(map(int, match.groups())) < FIRST_PAIRED_RELEASE or not (root / rel).is_file():
            continue
        name = rel.name
        guide = root / "docs/integration" / name
        if not guide.is_file():
            out.append(f"{rel}:1: missing docs/integration/{name} [g9-release-pairing]")
            continue
        if f"../integration/{name}" not in (root / rel).read_text(encoding="utf-8"):
            out.append(f"{rel}:1: does not link ../integration/{name} [g9-release-pairing]")
        if f"../release/{name}" not in guide.read_text(encoding="utf-8"):
            out.append(f"docs/integration/{name}:1: does not link ../release/{name} [g9-release-pairing]")
        if f"]({name})" not in readme_text:
            out.append(f"docs/integration/README.md:1: no entry for {name} [g9-release-pairing]")
    return out


def check(root: Path) -> list[str]:
    violations: list[str] = []
    for rel in _core_docs(root):
        violations += _front_matter(root, rel)
        violations += _stale_terms(root, rel)
        violations += _path_refs(root, rel)
    violations += _plan_docs(root)
    violations += _index_coverage(root)
    violations += _release_pairing(root)
    violations += _transport_boundary(root)
    return violations
