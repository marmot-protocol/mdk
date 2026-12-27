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
- audit-failure-names: every name that the engine's failure-naming functions
  return is in the audit log's list, or the log writes it as `unclassified`.
  A reason written out where the event is recorded is not seen.

Engine tests that sleep instead of moving a manual clock (mdk#3496) are held
by `scripts/check_test_timing_ratchet.py`.
"""

from __future__ import annotations

import re
import tomllib
from pathlib import Path

from _common import leaked_test_features, numbered_lines, production_lines, repo_files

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
TEST_ONLY_CONSUMERS = frozenset({"crates/cgka-conformance-simulator"})

PAIRWISE_FORK = re.compile(r"\b(ForkRecoveryManager|ForkRecovered)\b")

# The names the audit log keeps in its `reason` and error-kind fields, and the
# functions that name a failure for them. Every string in these functions is
# such a name, except the `method` of a tracing call.
AUDIT_NAME_LIST = ("crates/marmot-forensics/src/v5/operational.rs", "safe_failure_category")
AUDIT_NAME_SOURCES = (
    ("crates/traits/src/error.rs", "privacy_safe_kind"),
    ("crates/traits/src/transport_adapter.rs", "privacy_safe_kind"),
    (f"{ENGINE}/src/app_components.rs", "proposal_rejection_category_tag"),
    (f"{ENGINE}/src/audit_helpers.rs", "ingest_outcome_event"),
    (f"{ENGINE}/src/audit_helpers.rs", "input_rejection_category_tag"),
    (f"{ENGINE}/src/audit_helpers.rs", "peeler_error_kind"),
    (f"{ENGINE}/src/audit_helpers.rs", "stale_reason_str"),
    (f"{ENGINE}/src/auto_committer.rs", "decide_with_reason"),
    (f"{ENGINE}/src/distributed_convergence.rs", "canonicalization_error_tag"),
    (f"{ENGINE}/src/distributed_convergence.rs", "failed_pass_reason"),
    (f"{ENGINE}/src/distributed_convergence.rs", "projection_error_kind"),
    (f"{ENGINE}/src/engine.rs", "hydration_quarantine_reason_tag"),
    (f"{ENGINE}/src/message_disposition.rs", "tag"),
    (f"{ENGINE}/src/openmls_projection.rs", "openmls_canonicalization_dispositions"),
    (f"{ENGINE}/src/queued_intent_refusal.rs", "announce_refused_queued_intent"),
)
AUDIT_NAME = re.compile(r'(?<!method = )"([a-z0-9_]+)"')
# In the list, `"name".to_owned()` is what another text becomes. The name itself is not kept.
AUDIT_NAME_KEPT = re.compile(r'"([a-z0-9_]+)"(?!\.to_owned)')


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
    for rel in repo_files(root, f"{ENGINE}/src/**/*.rs", f"{ENGINE}/src/*.rs"):
        if rel.as_posix() in NOSTR_ALLOWED:
            continue
        for number, line in production_lines(root / rel):
            if NOSTR_USE.search(_code(line)):
                violations.append(
                    f"{rel.as_posix()}:{number}: `nostr` crate use outside account_identity_proof.rs; "
                    "keep transport-specific code out of cgka-engine (mdk#755) [cgka-engine-nostr-confined]"
                )
    return violations


def _check_test_features(root: Path) -> list[str]:
    return leaked_test_features(root, {ENGINE_PACKAGE: lambda feature: feature.startswith("test-")},
                                "cgka-engine-test-features", TEST_ONLY_CONSUMERS)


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
    for rel in repo_files(root, "**/Cargo.toml"):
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
            tables.append(target.get("build-dependencies", {}))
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
    for rel in repo_files(root, "crates/**/*.rs"):
        path = root / rel
        raw = path.read_text(encoding="utf-8", errors="replace")
        if "ForkRecover" not in raw or not PAIRWISE_FORK.search(raw):
            continue
        for number, line in numbered_lines(path):
            match = PAIRWISE_FORK.search(_code(line))
            if match:
                violations.append(
                    f"{rel.as_posix()}:{number}: `{match.group(1)}` reintroduces the deleted pairwise fork path; "
                    "forks resolve through distributed convergence [cgka-engine-no-pairwise-fork-recovery]"
                )
    return violations


def _names_in(path: Path, function: str, pattern: re.Pattern[str]) -> list[tuple[int, str]]:
    """The names in the body of a function of a rustfmt-formatted file."""
    found = []
    end = None
    for number, line in numbered_lines(path) if path.is_file() else ():
        opened = re.match(rf"(\s*)(?:pub(?:\([^)]*\))? )?(?:const )?fn {function}\b", line)
        if opened:
            end = opened[1] + "}"
        if end is not None:
            found += [(number, name) for name in pattern.findall(_code(line))]
            if line == end:
                break
    return found


def _check_audit_failure_names(root: Path) -> list[str]:
    path, function = AUDIT_NAME_LIST
    if not (root / path).is_file():
        return []
    listed = {name for _, name in _names_in(root / path, function, AUDIT_NAME_KEPT)}
    violations = []
    for source, function in AUDIT_NAME_SOURCES:
        names = _names_in(root / source, function, AUDIT_NAME)
        if not names:
            violations.append(f"{source}:1: `{function}` names no failures any more; correct AUDIT_NAME_SOURCES in "
                              "scripts/agent_rules/g2_cgka_engine.py [audit-failure-names]")
        violations += [f"{source}:{number}: the audit log writes `{name}` as `unclassified`; add it to "
                       f"`{AUDIT_NAME_LIST[1]}` in {path} [audit-failure-names]"
                       for number, name in names if name not in listed]
    return violations


def check(root: Path) -> list[str]:
    return [
        *_check_engine_deps(root),
        *_check_nostr_confined(root),
        *_check_test_features(root),
        *_check_openmls_single_rev(root),
        *_check_no_pairwise_fork(root),
        *_check_audit_failure_names(root),
    ]
