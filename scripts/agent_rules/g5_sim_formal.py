"""Rules for the conformance simulator, campaign runner, Tamarin model,
forensic audit schema and diagnostics exporters.

Each rule replaces a sentence that used to live in one of those AGENTS.md
files; the rule id names the rule in failure output.
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

from _common import numbered_lines, tracked_files

SIM = "crates/cgka-conformance-simulator"
VECTORS = f"{SIM}/vectors"
TAMARIN = "formal/tamarin"
FORENSICS = "crates/marmot-forensics"
OBSERVABILITY = "crates/marmot-observability"
RUNNER = "crates/convergence-campaign-runner"

# --- vectors --------------------------------------------------------------

# Fixture discovery and the manifest test only read `*.v1.json`; anything
# else in these directories is silently skipped.
FIXTURE_NAME = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*\.v1\.json$")
GENERATED_INPUT_NAME = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*\.generated-input\.json$")
FIXTURE_DIRS = ("", "incidents", "byte-fixtures")
# Never commit participant databases, WAL/SHM sidecars, or raw audit exports.
PRIVATE_SUFFIXES = (".db", ".sqlite", ".sqlite3", ".sqlcipher", ".jsonl", "-wal", "-shm")
SENSITIVE_JSON = re.compile(r'"sensitive_local"|"sensitive_checkpoint"\s*:')


def _vector_layout(root: Path) -> list[str]:
    out = []
    for rel in tracked_files(root, f":(glob){VECTORS}/**/*"):
        inner = rel.relative_to(VECTORS)
        name = inner.name
        parent = inner.parent.as_posix()
        parent = "" if parent == "." else parent
        if name.endswith(PRIVATE_SUFFIXES):
            out.append(f"{rel}:1: participant database or audit export committed as a vector [sim-vector-private-artifact]")
            continue
        if parent == "" and name == "AGENTS.md":
            continue
        if parent == "generated-inputs":
            if not GENERATED_INPUT_NAME.match(name):
                out.append(f"{rel}:1: saved generated inputs must be named <name>.generated-input.json [sim-vector-layout]")
        elif parent in FIXTURE_DIRS:
            if not FIXTURE_NAME.match(name):
                out.append(f"{rel}:1: vector fixtures must be kebab-case <name>.v1.json or the sweep skips them [sim-vector-layout]")
        else:
            out.append(f"{rel}:1: unknown vector directory {parent!r}; use top level, incidents/, byte-fixtures/ or generated-inputs/ [sim-vector-layout]")
    return out


def _sensitive_artifacts(root: Path) -> list[str]:
    out = []
    for rel in tracked_files(root, ":(glob)**/*.json"):
        if rel.name.endswith(".schema.json"):
            continue
        path = root / rel
        if not path.is_file():
            continue
        for number, line in numbered_lines(path):
            if SENSITIVE_JSON.search(line):
                out.append(f"{rel}:{number}: sensitive failure capsule or replay checkpoint committed; it holds key material [sim-sensitive-capsule]")
                break
    return out


def _scenario_registry(root: Path) -> list[str]:
    registry_path = root / SIM / "SCENARIOS.md"
    if not registry_path.is_file():
        return []
    registry = registry_path.read_text(encoding="utf-8")
    out = []
    for rel in tracked_files(root, f":(glob){VECTORS}/*.v1.json", f":(glob){VECTORS}/incidents/*.v1.json"):
        if rel.name == "manifest.v1.json":
            continue
        try:
            name = json.loads((root / rel).read_text(encoding="utf-8")).get("scenario_name", "")
        except (OSError, ValueError, AttributeError):
            name = ""
        stem = rel.name[: -len(".v1.json")]
        if not (name and name in registry) and f"{stem}/v1" not in registry:
            out.append(f"{rel}:1: vector is not described in {SIM}/SCENARIOS.md [sim-scenario-registry]")
    return out


FAMILY_REGISTRIES = ("SCENARIOS.md", "APP_SCENARIO_INVENTORY.md", "APP_RECOVERY_EXPANSION.md")
FAMILY_CONST = re.compile(r'pub const ([A-Z0-9_]+): &str = "([a-z0-9-]+/v\d+)"')


def _family_registry(root: Path) -> list[str]:
    family_rs = root / SIM / "src/family.rs"
    if not family_rs.is_file():
        return []
    consts = {}
    for rel in tracked_files(root, f":(glob){SIM}/src/**/*.rs"):
        consts.update(FAMILY_CONST.findall((root / rel).read_text(encoding="utf-8")))
    text = family_rs.read_text(encoding="utf-8")
    start = text.find("pub fn generate_family_case(")
    if start < 0:
        return [f"{SIM}/src/family.rs:1: generate_family_case not found [sim-family-registry]"]
    end = text.find("\n}\n", start)
    body_start_line = text.count("\n", 0, start) + 1
    registries = "".join(
        (root / SIM / name).read_text(encoding="utf-8")
        for name in FAMILY_REGISTRIES
        if (root / SIM / name).is_file()
    )
    out = []
    for offset, line in enumerate(text[start:end].splitlines()):
        if not line.strip().startswith(('"', "|", "crate::")):
            continue
        arm = line.split("=>")[0]
        names = re.findall(r'"([a-z0-9-]+/v\d+)"', arm)
        names += [consts[c] for c in re.findall(r"crate::([A-Z0-9_]+)", arm) if c in consts]
        for name in names:
            if name not in registries:
                out.append(f"{SIM}/src/family.rs:{body_start_line + offset}: family {name} is not described in SCENARIOS.md or the app inventories [sim-family-registry]")
    return out


PROPTEST_TEST = re.compile(r"#\[test\]\s*fn\s+([a-z0-9_]+)")
PROPERTY_HEADING = re.compile(r"^### `([a-z0-9_]+)`")


def _property_registry(root: Path) -> list[str]:
    registry = root / SIM / "PROPERTY_TESTS.md"
    if not registry.is_file():
        return []
    headings = {}
    for number, line in numbered_lines(registry):
        match = PROPERTY_HEADING.match(line)
        if match:
            headings[match.group(1)] = number
    sources = {rel: (root / rel).read_text(encoding="utf-8") for rel in tracked_files(root, f":(glob){SIM}/tests/**/*.rs")}
    out = []
    for rel, text in sources.items():
        for block in re.finditer(r"proptest!\s*\{", text):
            depth, index = 1, block.end()
            while depth and index < len(text):
                depth += {"{": 1, "}": -1}.get(text[index], 0)
                index += 1
            for test in PROPTEST_TEST.finditer(text, block.end(), index):
                if test.group(1) not in headings:
                    line = text.count("\n", 0, test.start()) + 1
                    out.append(f"{rel}:{line}: property test {test.group(1)} has no heading in {SIM}/PROPERTY_TESTS.md [sim-property-registry]")
    all_text = "\n".join(sources.values()) + "\n".join(
        (root / rel).read_text(encoding="utf-8") for rel in tracked_files(root, f":(glob){RUNNER}/tests/**/*.rs")
    )
    for name, number in headings.items():
        if not re.search(rf"\bfn {name}\b", all_text):
            out.append(f"{SIM}/PROPERTY_TESTS.md:{number}: {name} names no simulator or campaign-runner test [sim-property-registry]")
    return out


# The independent oracles must not share code with what they check.
REFERENCE_FILES = ("src/reference_convergence.rs", "src/reference_subject.rs")
PRODUCTION_PATH = re.compile(r"\b(?:cgka_engine|canonicalization|convergence|openmls_projection)::|\bcgka_engine\b|\bHarnessClient\b|\bEngine<")


def _reference_independent(root: Path) -> list[str]:
    out = []
    for name in REFERENCE_FILES:
        path = root / SIM / name
        if not path.is_file():
            continue
        for number, line in numbered_lines(path):
            code = line.split("//", 1)[0]
            if PRODUCTION_PATH.search(code):
                out.append(f"{SIM}/{name}:{number}: independent reference model reaches production engine code [sim-reference-independent]")
    return out


def _no_mutation_feature(root: Path) -> list[str]:
    out = []
    for rel in tracked_files(root, "Cargo.toml", ":(glob)crates/*/Cargo.toml"):
        in_features = False
        for number, line in numbered_lines(root / rel):
            if line.startswith("["):
                in_features = line.strip() == "[features]"
                continue
            key = line.split("=", 1)[0].strip()
            if in_features and re.search(r"mutat|mutant", key):
                out.append(f"{rel}:{number}: semantic mutants stay simulator-only; production code never compiles with a mutation feature [sim-no-mutation-feature]")
    return out


# --- Tamarin --------------------------------------------------------------

LEMMA = re.compile(r"^lemma\s+([a-z0-9_]+)\s*:")
INVENTORY_ROW = re.compile(r"^\|[^|]+\|(.*)\|\s*$")

# Executable lemmas whose scenario stem had no Rust/vector/policy-case
# counterpart when this check landed. New lemmas must not join this list;
# remove an entry once a test or fixture uses the stem.
LEGACY_UNGREPPABLE_SCENARIOS = frozenset({
    "raw_depth_lead",
    "stale_rewind",
    "outbound_queue_release",
    "outbound_settled_publish",
    "three_branch_permutation",
    "withheld_published_after_anchor",
    "retained_anchor_within_horizon",
    "beyond_anchor_invalidated",
    "commit_application_app_output",
    "welcome_before_commit_handoff",
    "own_commit_fork_handoff",
    "proposal_canonical_consumption",
    "delivery_order_robustness",
})


def _tamarin_lemmas(root: Path) -> dict[str, tuple[Path, int]]:
    lemmas = {}
    for rel in tracked_files(root, f":(glob){TAMARIN}/*.spthy"):
        for number, line in numbered_lines(root / rel):
            match = LEMMA.match(line)
            if match:
                lemmas[match.group(1)] = (rel, number)
    return lemmas


def _tamarin_inventory(root: Path) -> list[str]:
    readme = root / TAMARIN / "README.md"
    lemmas = _tamarin_lemmas(root)
    if not lemmas or not readme.is_file():
        return []
    listed: dict[str, list[int]] = {}
    in_inventory = False
    for number, line in numbered_lines(readme):
        if line.startswith("## "):
            in_inventory = line.strip() == "## Proof Inventory"
            continue
        row = INVENTORY_ROW.match(line) if in_inventory else None
        if row:
            for name in re.findall(r"`([a-z0-9_]+)`", row.group(1)):
                listed.setdefault(name, []).append(number)
    out = []
    for name, (rel, number) in sorted(lemmas.items()):
        if name not in listed:
            out.append(f"{rel}:{number}: lemma {name} is missing from the README Proof Inventory [tamarin-proof-inventory]")
    for name, numbers in sorted(listed.items()):
        if name not in lemmas:
            out.append(f"{TAMARIN}/README.md:{numbers[0]}: Proof Inventory lists unknown lemma {name} [tamarin-proof-inventory]")
        elif len(numbers) > 1:
            out.append(f"{TAMARIN}/README.md:{numbers[1]}: lemma {name} is in more than one Proof Inventory category [tamarin-proof-inventory]")
    return out


def _tamarin_scenario_grep(root: Path) -> list[str]:
    lemmas = _tamarin_lemmas(root)
    if not lemmas:
        return []
    corpus = "\n".join(
        (root / rel).read_text(encoding="utf-8", errors="replace")
        for rel in tracked_files(root, ":(glob)crates/**/*.rs", f":(glob){VECTORS}/**/*.json", f"{TAMARIN}/policy_cases.json")
    )
    out = []
    for name, (rel, number) in sorted(lemmas.items()):
        if not name.endswith("_executable"):
            continue
        stem = name[: -len("_executable")]
        found = stem in corpus or stem.replace("_", "-") in corpus
        if stem in LEGACY_UNGREPPABLE_SCENARIOS:
            if found:
                out.append(f"{rel}:{number}: {stem} now has a Rust or fixture counterpart; drop it from LEGACY_UNGREPPABLE_SCENARIOS [tamarin-scenario-grep]")
        elif not found:
            out.append(f"{rel}:{number}: executable lemma scenario {stem} has no Rust test, vector or policy case using that name [tamarin-scenario-grep]")
    return out


# --- Cargo manifests ------------------------------------------------------

WORKSPACE_PATH_DEP = re.compile(r"^([A-Za-z0-9_-]+)\s*=\s*\{[^}]*\bpath\s*=")
DEP_KEY = re.compile(r"^([A-Za-z0-9_-]+)(?:\.workspace)?\s*=")


def _workspace_crates(root: Path) -> set[str]:
    manifest = root / "Cargo.toml"
    if not manifest.is_file():
        return set()
    return {m.group(1) for _, line in numbered_lines(manifest) if (m := WORKSPACE_PATH_DEP.match(line))}


def _dependency_lines(path: Path):
    """Yield (line number, crate, table header, line) for each dependency entry."""
    table = ""
    for number, line in numbered_lines(path):
        stripped = line.strip()
        if stripped.startswith("["):
            table = stripped
            continue
        if "dependencies" not in table:
            continue
        match = DEP_KEY.match(stripped)
        if match:
            yield number, match.group(1), table, stripped


def _allowed_workspace_deps(root: Path, crate_dir: str, allowed: set[str], rule: str, why: str) -> list[str]:
    manifest = root / crate_dir / "Cargo.toml"
    if not manifest.is_file():
        return []
    workspace = _workspace_crates(root)
    return [
        f"{crate_dir}/Cargo.toml:{number}: {crate} is not an allowed workspace dependency ({why}) [{rule}]"
        for number, crate, _, _ in _dependency_lines(manifest)
        if crate in workspace and crate not in allowed and crate != "workspace-hack"
    ]


FROZEN_AUDIT_SCHEMAS = {
    "audit-log-event.v1.schema.json": "055ef92c1d7384be8bb21ac6eb313aa642bdc0a5b94bf8103c89deefcce1917c",
    "audit-log-event.v2.schema.json": "39b496b1796a351705335d07e3f034859de9873e4dae1cea27713c764fa40dde",
    "audit-log-event.v3.schema.json": "4a89123b1b5ccf11be2e37f2d75f6b46a74b7b3176469395b318bf2ff26f762e",
    "audit-log-event.v4.schema.json": "46575828346220ad40197e61b9a07ba389f9e35bfce58ab711561b0a3f32d6e2",
}


def _frozen_audit_schemas(root: Path) -> list[str]:
    out = []
    for name, digest in FROZEN_AUDIT_SCHEMAS.items():
        path = root / FORENSICS / "schema" / name
        if not path.is_file():
            out.append(f"{FORENSICS}/schema/{name}:1: frozen audit schema removed [forensics-frozen-schema]")
        elif hashlib.sha256(path.read_bytes()).hexdigest() != digest:
            out.append(f"{FORENSICS}/schema/{name}:1: frozen audit schema changed; add fields to the current v5 schema instead [forensics-frozen-schema]")
    return out


OBSERVABILITY_PUB_MODULES = {"audit_otlp_sender", "product_analytics", "wiring"}


def _observability(root: Path) -> list[str]:
    crate = root / OBSERVABILITY
    if not crate.is_dir():
        return []
    out = _allowed_workspace_deps(
        root,
        OBSERVABILITY,
        {"cgka-traits", "marmot-forensics", "transport-nostr", "transport-nostr-adapter"},
        "obs-deps",
        "marmot-app depends on this crate, not the reverse; no storage or fs-private",
    )
    for rel in tracked_files(root, ":(glob)crates/*/Cargo.toml"):
        owner = rel.parent.as_posix()
        if owner == OBSERVABILITY:
            continue
        for number, dep, table, line in _dependency_lines(root / rel):
            if dep != "marmot-observability":
                continue
            if owner != "crates/marmot-app":
                out.append(f"{rel}:{number}: only marmot-app depends on marmot-observability; hosts use its re-exports [obs-dependents]")
            if "test-support" in line and "dev-dependencies" not in table:
                out.append(f"{rel}:{number}: enable marmot-observability/test-support only as a dev-dependency [obs-test-support-dev-only]")
    lib = crate / "src/lib.rs"
    if lib.is_file():
        for number, line in numbered_lines(lib):
            match = re.match(r"pub mod ([a-z0-9_]+)", line)
            if match and match.group(1) not in OBSERVABILITY_PUB_MODULES:
                out.append(f"{OBSERVABILITY}/src/lib.rs:{number}: module {match.group(1)} must stay private; re-export its items at the root [obs-pub-modules]")
    for rel in tracked_files(root, f":(glob){OBSERVABILITY}/src/**/*.rs"):
        parts = rel.relative_to(f"{OBSERVABILITY}/src").parts
        module = parts[0].removesuffix(".rs")
        expected = f"marmot_observability::{module}"
        for number, line in numbered_lines(root / rel):
            for target in re.findall(r'\btarget:\s*"([^"]+)"', line):
                if target != expected:
                    out.append(f'{rel}:{number}: tracing target "{target}" must be "{expected}" [obs-tracing-target]')
    manifest = crate / "Cargo.toml"
    if manifest.is_file() and "version.workspace = true" not in manifest.read_text(encoding="utf-8"):
        out.append(f"{OBSERVABILITY}/Cargo.toml:1: product payloads report sdkVersion from CARGO_PKG_VERSION; keep version.workspace = true [obs-workspace-version]")
    return out


# --- campaign runner ------------------------------------------------------

SHELL_LITERAL = re.compile(r'"(?:/bin/)?(?:sh|bash|zsh|dash)"|"-c"')
PRIVILEGE_LITERAL = re.compile(r'"(?:NET_ADMIN|--cap-add|--privileged|SYS_ADMIN)"')
FN_DEF = re.compile(r"^\s*(?:pub(?:\([a-z]+\))?\s+)?(?:async\s+)?fn\s+([a-z0-9_]+)")


def _runner(root: Path) -> list[str]:
    out = []
    for rel in tracked_files(root, f":(glob){RUNNER}/src/**/*.rs"):
        current_fn = ""
        for number, line in numbered_lines(root / rel):
            code = line.split("//", 1)[0]
            match = FN_DEF.match(code)
            if match:
                current_fn = match.group(1)
            if SHELL_LITERAL.search(code):
                out.append(f"{rel}:{number}: external commands are argv arrays; never run a shell [runner-no-shell]")
            if PRIVILEGE_LITERAL.search(code) and not (rel.as_posix() == f"{RUNNER}/src/plan.rs" and current_fn == "network_exec"):
                out.append(f"{rel}:{number}: only the short-lived fault-injector container (plan.rs network_exec) gets added capabilities [runner-net-admin]")
    return out


def check(root: Path) -> list[str]:
    return [
        *_vector_layout(root),
        *_sensitive_artifacts(root),
        *_scenario_registry(root),
        *_family_registry(root),
        *_property_registry(root),
        *_reference_independent(root),
        *_no_mutation_feature(root),
        *_tamarin_inventory(root),
        *_tamarin_scenario_grep(root),
        *_allowed_workspace_deps(
            root,
            FORENSICS,
            {"fs-private"},
            "forensics-deps",
            "the audit schema stays independent of engine, app, storage, transport and simulator crates",
        ),
        *_frozen_audit_schemas(root),
        *_observability(root),
        *_runner(root),
    ]
