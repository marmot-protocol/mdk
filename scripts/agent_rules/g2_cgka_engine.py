"""cgka-engine layering and pinning rules.

- cgka-engine-deps: the engine's non-dev dependencies name no workspace crate
  other than `cgka-traits` / `marmot-forensics` and no transport or storage
  backend; the engine stays generic over `StorageProvider` and below every
  transport.
- cgka-engine-nostr-confined: production engine code uses the `nostr` crate
  only in the account identity proof (tracked layering exception mdk#755).
- cgka-engine-test-features: the engine's `test-*` features are enabled only
  by test-only crates or forwarded from a consumer's own `test-*` feature,
  never by a production dependency entry or a `default` feature.
- openmls-single-rev: every `openmls*` crate comes from one workspace source;
  companion-crate skew has broken this stack before.
- cgka-engine-no-pairwise-fork-recovery: the deleted pairwise fork fast path
  stays deleted; every member adjudicates forks through distributed
  convergence.
- cgka-engine-tests-no-sleep: engine tests move a manual clock instead of
  sleeping (mdk#3496).
"""

from __future__ import annotations

import re
import tomllib
from pathlib import Path

from _common import default_features, numbered_lines, production_lines, tracked_files

ENGINE = "crates/cgka-engine"
ENGINE_MANIFEST = f"{ENGINE}/Cargo.toml"
ENGINE_PACKAGE = "cgka-engine"

ALLOWED_WORKSPACE_DEPS = {"cgka-traits", "marmot-forensics"}
# Transport, relay, network and storage-backend crates the engine must never
# depend on outside dev-dependencies.
FORBIDDEN_DEP = re.compile(
    r"^(nostr-.+|transport-.+|storage-.+|rusqlite|libsqlite3-sys|reqwest|hyper|"
    r"tungstenite|tokio-tungstenite|async-tungstenite|tokio-rustls|rustls)$"
)

NOSTR_ALLOWED = {
    f"{ENGINE}/src/account_identity_proof.rs",
    f"{ENGINE}/src/identity/proof_reuse_tests.rs",
}
NOSTR_USE = re.compile(r"(?<![\w:])(?:::)?nostr::|^\s*(?:pub(?:\([^)]*\))?\s+)?use\s+(?:::)?nostr\b|extern\s+crate\s+nostr\b")

# Crates that exist only to test the engine may enable its test features.
TEST_ONLY_CONSUMERS = {"crates/cgka-conformance-simulator"}

PAIRWISE_FORK = re.compile(r"\b(ForkRecoveryManager|ForkRecovered)\b")

SLEEP = re.compile(r"\bsleep(?:_until)?\s*\(")
# Sleeps that predate the injected-clock rule; shrink, never grow.
LEGACY_SLEEP_BASELINE = {
    f"{ENGINE}/tests/engine/apply_history_cost.rs": 2,
    f"{ENGINE}/tests/engine/group_creation.rs": 1,  # OpenMLS judges KeyPackage lifetimes on the system clock
    f"{ENGINE}/tests/engine/publish_lifecycle.rs": 1,
    f"{ENGINE}/tests/engine/record_write_atomicity.rs": 2,
}


def _code(line: str) -> str:
    stripped = line.lstrip()
    if stripped.startswith("//"):
        return ""
    return line.split(" //", 1)[0]


def _load_toml(path: Path) -> dict:
    with path.open("rb") as handle:
        return tomllib.load(handle)


def _line_of(path: Path, pattern: re.Pattern[str], default: int = 1) -> int:
    for number, line in numbered_lines(path):
        if pattern.search(line):
            return number
    return default


def _dep_line(path: Path, name: str) -> int:
    return _line_of(path, re.compile(rf"^\s*{re.escape(name)}\s*(?:\.|=)"))


def _workspace_packages(root: Path) -> set[str]:
    manifest = root / "Cargo.toml"
    if not manifest.is_file():
        return set()
    members = _load_toml(manifest).get("workspace", {}).get("members", [])
    names = set()
    for pattern in members:
        for member in root.glob(pattern):
            member_manifest = member / "Cargo.toml"
            if member_manifest.is_file():
                package = _load_toml(member_manifest).get("package", {})
                if "name" in package:
                    names.add(package["name"])
    return names


def _normal_dependency_tables(manifest: dict) -> list[dict]:
    tables = [manifest.get("dependencies", {})]
    for target in manifest.get("target", {}).values():
        tables.append(target.get("dependencies", {}))
    return tables


def _check_engine_deps(root: Path) -> list[str]:
    path = root / ENGINE_MANIFEST
    if not path.is_file():
        return []
    workspace = _workspace_packages(root) - {ENGINE_PACKAGE}
    violations = []
    for table in _normal_dependency_tables(_load_toml(path)):
        for key, spec in table.items():
            name = spec.get("package", key) if isinstance(spec, dict) else key
            if name in ALLOWED_WORKSPACE_DEPS:
                continue
            if name in workspace or FORBIDDEN_DEP.match(name):
                violations.append(
                    f"{ENGINE_MANIFEST}:{_dep_line(path, key)}: cgka-engine must not depend on `{name}` "
                    "outside dev-dependencies; keep transport, storage backends and higher layers out of the engine "
                    "[cgka-engine-deps]"
                )
    return violations


def _check_nostr_confined(root: Path) -> list[str]:
    violations = []
    for rel in tracked_files(root, f"{ENGINE}/src/**/*.rs", f"{ENGINE}/src/*.rs"):
        if rel.as_posix() in NOSTR_ALLOWED:
            continue
        for number, line in production_lines(root / rel):
            if NOSTR_USE.search(_code(line)):
                violations.append(
                    f"{rel.as_posix()}:{number}: `nostr` crate use outside account_identity_proof.rs; "
                    "keep transport-specific code out of cgka-engine (mdk#755) [cgka-engine-nostr-confined]"
                )
    return violations


def _engine_test_features(features: object) -> list[str]:
    if not isinstance(features, list):
        return []
    return [f for f in features if isinstance(f, str) and f.startswith("test-")]


def _check_test_features(root: Path) -> list[str]:
    violations = []
    forward = re.compile(rf"^{re.escape(ENGINE_PACKAGE)}\??/(test-[\w-]+)$")
    for rel in tracked_files(root, "Cargo.toml", "**/Cargo.toml"):
        path = root / rel
        manifest = _load_toml(path)
        features = manifest.get("features", {})
        if rel.as_posix() == ENGINE_MANIFEST:
            enabled = sorted(name for name in default_features(features) if name.startswith("test-"))
            if enabled:
                violations.append(
                    f"{rel}:{_dep_line(path, 'default')}: default activates {', '.join(enabled)} [cgka-engine-test-features]"
                )
            continue
        crate_dir = rel.parent.as_posix()
        tables = _normal_dependency_tables(manifest)
        tables.append(manifest.get("workspace", {}).get("dependencies", {}))
        for table in tables:
            spec = table.get(ENGINE_PACKAGE)
            enabled = _engine_test_features(spec.get("features") if isinstance(spec, dict) else None)
            if enabled and crate_dir not in TEST_ONLY_CONSUMERS:
                violations.append(
                    f"{rel.as_posix()}:{_dep_line(path, ENGINE_PACKAGE)}: production dependency on cgka-engine "
                    f"enables test-only feature(s) {', '.join(enabled)} [cgka-engine-test-features]"
                )
        test_forwarders = {
            name
            for name, items in features.items()
            if any(isinstance(i, str) and forward.match(i) for i in items)
        }
        for name in sorted(test_forwarders):
            if not name.startswith("test-"):
                violations.append(
                    f"{rel.as_posix()}:{_dep_line(path, name)}: feature `{name}` forwards a cgka-engine test-only "
                    "feature; name it `test-*` so production builds never select it [cgka-engine-test-features]"
                )
        leaked = sorted(i for i in default_features(features) if i in test_forwarders or forward.match(i))
        if leaked:
            violations.append(
                f"{rel.as_posix()}:{_dep_line(path, 'default')}: default features enable cgka-engine test-only "
                f"feature(s) via {', '.join(leaked)} [cgka-engine-test-features]"
            )
    return violations


def _check_openmls_single_rev(root: Path) -> list[str]:
    violations = []
    manifest_path = root / "Cargo.toml"
    if manifest_path.is_file():
        deps = _load_toml(manifest_path).get("workspace", {}).get("dependencies", {})
        sources = {}
        for name, spec in deps.items():
            if not name.startswith("openmls"):
                continue
            spec = spec if isinstance(spec, dict) else {"version": spec}
            sources[name] = tuple(
                (k, spec[k]) for k in ("git", "rev", "tag", "branch", "version", "path") if k in spec
            )
        if len(set(sources.values())) > 1:
            for name in sorted(sources):
                violations.append(
                    f"Cargo.toml:{_dep_line(manifest_path, name)}: `{name}` source {dict(sources[name])} differs "
                    "from its openmls siblings; move every openmls* crate together [openmls-single-rev]"
                )
    for rel in tracked_files(root, "**/Cargo.toml"):
        # Hakari generates workspace-hack from the resolved graph, so its
        # openmls entries name the same sources the workspace pins.
        if rel.as_posix() in ("Cargo.toml", "crates/workspace-hack/Cargo.toml"):
            continue
        path = root / rel
        manifest = _load_toml(path)
        tables = _normal_dependency_tables(manifest)
        tables.append(manifest.get("dev-dependencies", {}))
        tables.append(manifest.get("build-dependencies", {}))
        for target in manifest.get("target", {}).values():
            tables.append(target.get("dev-dependencies", {}))
        for table in tables:
            for key, spec in table.items():
                name = spec.get("package", key) if isinstance(spec, dict) else key
                if name.startswith("openmls") and not (isinstance(spec, dict) and spec.get("workspace") is True):
                    violations.append(
                        f"{rel.as_posix()}:{_dep_line(path, key)}: `{name}` must come from the workspace pin "
                        "(`workspace = true`) [openmls-single-rev]"
                    )
    return violations


def _check_no_pairwise_fork(root: Path) -> list[str]:
    violations = []
    for rel in tracked_files(root, "crates/**/*.rs", "integrations/**/*.rs"):
        for number, line in numbered_lines(root / rel):
            match = PAIRWISE_FORK.search(_code(line))
            if match:
                violations.append(
                    f"{rel.as_posix()}:{number}: `{match.group(1)}` reintroduces the deleted pairwise fork path; "
                    "forks resolve through distributed convergence [cgka-engine-no-pairwise-fork-recovery]"
                )
    return violations


def _check_tests_no_sleep(root: Path) -> list[str]:
    violations = []
    for rel in tracked_files(root, f"{ENGINE}/tests/**/*.rs", f"{ENGINE}/tests/*.rs"):
        hits = [n for n, line in numbered_lines(root / rel) if SLEEP.search(_code(line))]
        allowed = LEGACY_SLEEP_BASELINE.get(rel.as_posix(), 0)
        if len(hits) > allowed:
            for number in hits[allowed:]:
                violations.append(
                    f"{rel.as_posix()}:{number}: engine test sleeps ({len(hits)} > baseline {allowed}); "
                    "move a manual clock (`EngineBuilder::monotonic_clock`) instead [cgka-engine-tests-no-sleep]"
                )
    return violations


def check(root: Path) -> list[str]:
    return [
        *_check_engine_deps(root),
        *_check_nostr_confined(root),
        *_check_test_features(root),
        *_check_openmls_single_rev(root),
        *_check_no_pairwise_fork(root),
        *_check_tests_no_sleep(root),
    ]
