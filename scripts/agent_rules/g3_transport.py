"""Rules for the Nostr transport crates and the directory.

- g3-retired-relay-literal: a host on `RETIRED_RELAY_HOSTS`
  (crates/transport-nostr/src/safety.rs) appears only in that denylist, in
  test code, and in release history (changelogs, docs/release, docs/integration).
- g3-client-default: production code in the network crates never builds a
  relay or HTTP client through `Default`, which clippy's `disallowed-methods`
  cannot name; build through the proxy-aware builders.
- g3-dial-lint-allow: production code allows `clippy::disallowed_methods` only
  at the sanctioned proxy hand-offs in `SANCTIONED_DIAL_ALLOWS`.
- g3-crate-deps: dependency direction of the transport crates and the directory;
  the adapter keeps `nostr-sdk` optional (behind its `sdk` feature).
- g3-test-support-dev-only: the transport crates' and the directory's
  `test-support` feature is enabled only from dev-dependencies or another
  `test-support` feature, never in an artifact's dependency graph.
- g3-test-hook-gated: `*_for_test` hooks in transport-nostr and nostr-directory
  sit behind a `cfg` naming `test`/`test-support`, or in the gated
  `test_support` module.
- g3-directory-tracing-target: nostr-directory tracing targets are
  `nostr_directory::<module that emits it>`.
- g3-directory-public-modules: nostr-directory exposes only `config` and
  `error` as public modules; the rest of its surface is re-exports.
- g3-directory-error-row: every `DirectoryError` variant has a row in
  marmot-app's `directory_error_tests`.
- g3-directory-frozen-schema: the directory cache's numbered schema files are
  frozen; a schema change adds a migration and pins its new file here.
- g3-nip59-single-wrap: outbound NIP-59 wraps go through the peeler's
  `gift_wrap_rumor`; no second wrap construction.
- g3-routing-tag-single: routing tags (`h`, `p`) are read with
  `single_tag_value`, never the first-match `tag_value`/`tag_values`.
- g3-nip104-kind: KeyPackages use Marmot kind 30443 published to NIP-65 relays;
  the deprecated NIP-104 kinds 443 and 10051 stay out of production code.
"""

from __future__ import annotations

import hashlib
import re
import tomllib
from pathlib import Path
from typing import Iterator

from _common import default_features, numbered_lines, production_lines, tracked_files

SAFETY_RS = "crates/transport-nostr/src/safety.rs"
RETIRED_LIST = re.compile(r"RETIRED_RELAY_HOSTS\s*:\s*&\[&str\]\s*=\s*&\[(.*?)\];", re.S)
HISTORY_PREFIXES = ("docs/release/", "docs/integration/")

NETWORK_CRATES = ("nostr-directory", "transport-nostr", "transport-nostr-adapter")
TRANSPORT_CRATES = NETWORK_CRATES + ("transport-nostr-peeler",)

CLIENT_DEFAULT = re.compile(r"(?<![\w])(?:Client|ClientBuilder|NostrSdkClient)::default\(\)")
DIAL_ALLOW = re.compile(r"#!?\[(?:allow|expect)\([^\]]*clippy::disallowed_(?:methods|types)")
# The one constructor each crate's clippy.toml points to.
SANCTIONED_DIAL_ALLOWS = {
    "crates/transport-nostr-adapter/src/network_proxy.rs": 1,  # nostr_builder()
    "crates/nostr-directory/src/open_ranking.rs": 1,  # builder handed to DirectoryConfig::http_builder
}

# Every dependency table (normal, dev, build, target-specific) is checked.
FORBIDDEN_DEPS = {
    "transport-nostr-peeler": (
        "the peeler is the wire-format edge; relay networking, sessions and storage live above it",
        {"nostr-sdk", "nostr-relay-pool", "reqwest", "async-wsocket", "tokio-tungstenite",
         "storage-sqlite", "rusqlite", "marmot-session", "marmot-app",
         "transport-nostr", "transport-nostr-adapter"},
    ),
    "transport-nostr-adapter": (
        "the adapter owns no storage, MLS convergence or app state",
        {"storage-sqlite", "rusqlite", "cgka-engine", "openmls", "marmot-session", "marmot-app",
         "transport-nostr"},
    ),
    "transport-nostr": (
        "the app supplies storage and policy to the plane through callbacks and traits",
        {"marmot-app", "storage-sqlite"},
    ),
    "nostr-directory": (
        "the directory reaches the app only through its own traits; app-backed tests live in marmot-app",
        {"marmot-app", "marmot-account"},
    ),
}
OPTIONAL_DEPS = {"transport-nostr-adapter": ("nostr-sdk", "sdk")}
TEST_SUPPORT_CRATES = ("transport-nostr", "transport-nostr-adapter", "nostr-directory")
TEST_HOOK_CRATES = ("transport-nostr", "nostr-directory")
FOR_TEST_FN = re.compile(r"\bfn\s+\w+_for_test\b")

DIRECTORY_TARGET = re.compile(r"\btarget:\s*\"([^\"]*)\"")
DIRECTORY_PUBLIC_MODULES = {"config", "error"}
DIRECTORY_ERROR_RS = "crates/nostr-directory/src/error.rs"
APP_ERROR_RS = "crates/marmot-app/src/error.rs"
FROZEN_DIRECTORY_SCHEMAS = {
    "v1.sql": "591133d9873513c659456ad5770f2d2a6e67416ce2ee841ada16c84646d53ccb",
    "v2.sql": "81b5843b373a62f7560c3444ccb2d1f608a78d9b4df9ddce6af4b84658dfb31e",
    "v3.sql": "06e049da3d6f3ba18c888ec9ade0840e340684f1729ba54a3994bc15962cf8ee",
    "v4.sql": "6d6ec7f1f97d87a3232d27731c8e61bbc523ee33f5dbb3bf0193a8799e0b83ba",
    "v5.sql": "e663e654fedc716afefad817af06468d5a97c060fcd86f2ffc69ea38ef3dd706",
}

NIP59_WRAP = re.compile(
    r"\b(?:GiftWrapBuilder|GiftWrapSealBuilder|EventBuilder::gift_wrap\w*|nip59::(?:gift_wrap(?!_rumor)\w*|make_seal))\b"
)
NIP59_HOME = "crates/transport-nostr-peeler/src/nip59.rs"
# Production wraps that predate the rule; route them through `gift_wrap_rumor`
# and drop the entry.
LEGACY_NIP59_WRAP_BASELINE = {"crates/marmot-app/src/notifications.rs"}

ROUTING_TAG_READ = re.compile(r"\.tag_values?\(\s*(?:\"[hp]\"|GROUP_TAG|RECIPIENT_TAG)\s*\)")
NIP104_KIND = re.compile(r"\bKind::(?:MlsKeyPackage|MlsKeyPackageRelays)\b|\bKind::(?:Custom|from)\(\s*(?:443|10_?051)(?:u16)?\s*\)")


def _is_test_path(rel: Path) -> bool:
    name = rel.name
    return (
        any(part in ("tests", "benches", "fixtures") for part in rel.parts[:-1])
        or name in ("tests.rs", "test_support.rs")
        or name.endswith(("_tests.rs", "_test.rs"))
        or name.startswith("test_")
    )


def _is_history(rel: Path) -> bool:
    return rel.name == "CHANGELOG.md" or rel.as_posix().startswith(HISTORY_PREFIXES)


def _production_rust(root: Path, *prefixes: str) -> Iterator[Path]:
    specs = [f":(glob){prefix}/**/*.rs" for prefix in prefixes]
    for rel in tracked_files(root, *specs):
        if "examples" in rel.parts or _is_test_path(rel) or not (root / rel).is_file():
            continue
        yield rel


def _scan(root: Path, rels, pattern: re.Pattern, message: str, rule: str) -> list[str]:
    out = []
    for rel in rels:
        for number, line in production_lines(root / rel):
            if not line.lstrip().startswith("//") and pattern.search(line):
                out.append(f"{rel.as_posix()}:{number}: {message} [{rule}]")
    return out


def retired_hosts(root: Path) -> list[str] | None:
    path = root / SAFETY_RS
    if not path.is_file():
        return None
    match = RETIRED_LIST.search(path.read_text(encoding="utf-8"))
    return re.findall(r"\"([^\"]+)\"", match.group(1)) if match else None


def _retired_relay_literals(root: Path) -> list[str]:
    hosts = retired_hosts(root)
    if hosts is None:
        return [f"{SAFETY_RS}:1: RETIRED_RELAY_HOSTS not found; update this rule [g3-retired-relay-literal]"]
    needles = [host.lower().encode() for host in hosts]
    out = []
    for rel in tracked_files(root, ":(glob)**/*"):
        if rel.as_posix() == SAFETY_RS or _is_test_path(rel) or _is_history(rel):
            continue
        path = root / rel
        try:
            data = path.read_bytes()
        except (IsADirectoryError, FileNotFoundError):
            continue
        if b"\0" in data or not any(needle in data.lower() for needle in needles):
            continue
        lines = production_lines(path) if rel.suffix == ".rs" else numbered_lines(path)
        for number, line in lines:
            lowered = line.lower()
            for host in hosts:
                if host.lower() in lowered:
                    out.append(
                        f"{rel.as_posix()}:{number}: retired relay host {host} outside the denylist "
                        "and its rejection tests [g3-retired-relay-literal]"
                    )
    return out


def _dial_lint_allows(root: Path) -> list[str]:
    out = []
    counts: dict[str, int] = {}
    for rel in _production_rust(root, *(f"crates/{crate}/src" for crate in TRANSPORT_CRATES)):
        key = rel.as_posix()
        for number, line in production_lines(root / rel):
            if not DIAL_ALLOW.search(line):
                continue
            counts[key] = counts.get(key, 0) + 1
            if counts[key] > SANCTIONED_DIAL_ALLOWS.get(key, 0):
                out.append(
                    f"{key}:{number}: clippy::disallowed_methods allowed outside the sanctioned proxy "
                    "builders; build through nostr_builder()/DirectoryConfig::http_builder [g3-dial-lint-allow]"
                )
    return out


def _dependency_tables(manifest: dict):
    for key in ("dependencies", "dev-dependencies", "build-dependencies"):
        yield key, manifest.get(key, {})
    for target in manifest.get("target", {}).values():
        for key in ("dependencies", "dev-dependencies", "build-dependencies"):
            yield key, target.get(key, {})


def _dep_name(name: str, spec) -> str:
    return spec.get("package", name) if isinstance(spec, dict) else name


def _manifest_line(path: Path, pattern: str) -> int:
    return next((n for n, text in numbered_lines(path) if re.search(pattern, text)), 1)


def _crate_deps(root: Path) -> list[str]:
    out = []
    for crate, (reason, banned) in FORBIDDEN_DEPS.items():
        rel = f"crates/{crate}/Cargo.toml"
        path = root / rel
        if not path.is_file():
            continue
        manifest = tomllib.loads(path.read_text(encoding="utf-8"))
        for _, table in _dependency_tables(manifest):
            for name, spec in table.items():
                dep = _dep_name(name, spec)
                if dep in banned:
                    line = _manifest_line(path, rf"^\s*{re.escape(name)}\b")
                    out.append(f"{rel}:{line}: {crate} must not depend on {dep}: {reason} [g3-crate-deps]")
        if crate in OPTIONAL_DEPS:
            dep, feature = OPTIONAL_DEPS[crate]
            for kind, table in _dependency_tables(manifest):
                if kind != "dependencies":
                    continue
                for name, spec in table.items():
                    if _dep_name(name, spec) == dep and not (isinstance(spec, dict) and spec.get("optional")):
                        line = _manifest_line(path, rf"^\s*{re.escape(name)}\b")
                        out.append(
                            f"{rel}:{line}: {dep} must stay optional behind the `{feature}` feature [g3-crate-deps]"
                        )
    return out


def _test_support_dev_only(root: Path) -> list[str]:
    out = []
    for rel in tracked_files(root, ":(glob)**/Cargo.toml"):
        path = root / rel
        if not path.is_file():
            continue
        manifest = tomllib.loads(path.read_text(encoding="utf-8"))
        for kind, table in _dependency_tables(manifest):
            if kind == "dev-dependencies":
                continue
            for name, spec in table.items():
                dep = _dep_name(name, spec)
                if dep in TEST_SUPPORT_CRATES and isinstance(spec, dict) and "test-support" in spec.get("features", []):
                    line = _manifest_line(path, rf"^\s*{re.escape(name)}\b.*test-support")
                    out.append(
                        f"{rel.as_posix()}:{line}: {dep}'s test-support enabled outside dev-dependencies "
                        "[g3-test-support-dev-only]"
                    )
        features = manifest.get("features", {})
        enabled = default_features(features)
        if "test-support" in enabled and (
            manifest.get("package", {}).get("name") in TEST_SUPPORT_CRATES
            or any(
                member.endswith("/test-support") and member.split("/", 1)[0].rstrip("?") in TEST_SUPPORT_CRATES
                for member in enabled
            )
        ):
            line = _manifest_line(path, r"^\s*default\s*=")
            out.append(f"{rel}:{line}: default activates test-support [g3-test-support-dev-only]")
        for feature, members in features.items():
            if feature == "test-support":
                continue
            for member in members:
                dep = member.split("/", 1)[0].removeprefix("dep:").rstrip("?")
                if member.endswith("/test-support") and dep in TEST_SUPPORT_CRATES:
                    line = _manifest_line(path, rf"^\s*{re.escape(feature)}\s*=")
                    out.append(
                        f"{rel.as_posix()}:{line}: feature {feature} forwards {member}; only a test-support "
                        "feature may [g3-test-support-dev-only]"
                    )
    return out


def _test_hooks_gated(root: Path) -> list[str]:
    out = []
    for crate in TEST_HOOK_CRATES:
        lib = root / f"crates/{crate}/src/lib.rs"
        if lib.is_file():
            lines = lib.read_text(encoding="utf-8").splitlines()
            for index, line in enumerate(lines):
                if re.match(r"\s*(?:pub(?:\([^)]*\))?\s+)?mod\s+test_support\s*;", line):
                    gate = lines[index - 1] if index else ""
                    if "test" not in gate or "cfg" not in gate:
                        out.append(
                            f"crates/{crate}/src/lib.rs:{index + 1}: test_support module must be "
                            "cfg(any(test, feature = \"test-support\")) [g3-test-hook-gated]"
                        )
        for rel in _production_rust(root, f"crates/{crate}/src"):
            lines = list(production_lines(root / rel))
            for position, (number, line) in enumerate(lines):
                if not FOR_TEST_FN.search(line):
                    continue
                gated = False
                back = position - 1
                while back >= 0 and lines[back][1].strip().startswith(("#[", "///", "//")):
                    text = lines[back][1]
                    if "cfg(" in text and "test" in text:
                        gated = True
                    back -= 1
                if not gated:
                    out.append(
                        f"{rel.as_posix()}:{number}: _for_test hook without "
                        "cfg(any(test, feature = \"test-support\")) [g3-test-hook-gated]"
                    )
    return out


def _directory_tracing_targets(root: Path) -> list[str]:
    out = []
    base = Path("crates/nostr-directory/src")
    for rel in _production_rust(root, base.as_posix()):
        module = rel.relative_to(base).parts[0].removesuffix(".rs")
        expected = f"nostr_directory::{module}"
        for number, line in production_lines(root / rel):
            for target in DIRECTORY_TARGET.findall(line):
                if target != expected:
                    out.append(
                        f"{rel.as_posix()}:{number}: tracing target {target!r} should be {expected!r} "
                        "[g3-directory-tracing-target]"
                    )
    return out


def _directory_public_modules(root: Path) -> list[str]:
    rel = "crates/nostr-directory/src/lib.rs"
    path = root / rel
    if not path.is_file():
        return []
    out = []
    for number, line in numbered_lines(path):
        match = re.match(r"\s*pub(?:\([^)]*\))?\s+mod\s+(\w+)", line)
        if match and line.lstrip().startswith("pub mod") and match.group(1) not in DIRECTORY_PUBLIC_MODULES:
            out.append(
                f"{rel}:{number}: public module {match.group(1)}; keep modules private and re-export "
                "from lib.rs [g3-directory-public-modules]"
            )
    return out


def _directory_error_rows(root: Path) -> list[str]:
    error_path, app_path = root / DIRECTORY_ERROR_RS, root / APP_ERROR_RS
    if not error_path.is_file() or not app_path.is_file():
        return []
    source = error_path.read_text(encoding="utf-8")
    enum = re.search(r"pub enum DirectoryError\s*\{(.*?)\n\}", source, re.S)
    if not enum:
        return [f"{DIRECTORY_ERROR_RS}:1: DirectoryError not found; update this rule [g3-directory-error-row]"]
    variants = re.findall(r"^    ([A-Z]\w*)", enum.group(1), re.M)
    app = app_path.read_text(encoding="utf-8")
    tests_at = app.find("mod directory_error_tests")
    rows = set(re.findall(r"DirectoryError::(\w+)", app[tests_at:])) if tests_at >= 0 else set()
    out = []
    for variant in variants:
        if variant not in rows:
            line = _manifest_line(error_path, rf"^    {variant}\b")
            out.append(
                f"{DIRECTORY_ERROR_RS}:{line}: DirectoryError::{variant} has no row in "
                f"{APP_ERROR_RS} directory_error_tests [g3-directory-error-row]"
            )
    return out


def _directory_frozen_schemas(root: Path) -> list[str]:
    out = []
    cache = "crates/nostr-directory/src/cache"
    for rel in tracked_files(root, f":(glob){cache}/v*.sql"):
        path = root / rel
        if not re.fullmatch(r"v\d+\.sql", rel.name) or not path.is_file():
            continue
        pinned = FROZEN_DIRECTORY_SCHEMAS.get(rel.name)
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        if pinned is None:
            out.append(
                f"{rel.as_posix()}:1: new schema file; pin sha256 {digest} in FROZEN_DIRECTORY_SCHEMAS "
                "[g3-directory-frozen-schema]"
            )
        elif digest != pinned:
            out.append(
                f"{rel.as_posix()}:1: frozen schema changed; add a numbered migration instead "
                "[g3-directory-frozen-schema]"
            )
    return out


def check(root: Path) -> list[str]:
    violations = _retired_relay_literals(root)
    violations += _scan(
        root,
        _production_rust(root, *(f"crates/{crate}/src" for crate in NETWORK_CRATES)),
        CLIENT_DEFAULT,
        "client built through Default bypasses the proxy-aware builder",
        "g3-client-default",
    )
    violations += _dial_lint_allows(root)
    violations += _crate_deps(root)
    violations += _test_support_dev_only(root)
    violations += _test_hooks_gated(root)
    violations += _directory_tracing_targets(root)
    violations += _directory_public_modules(root)
    violations += _directory_error_rows(root)
    violations += _directory_frozen_schemas(root)
    rust = list(_production_rust(root, "crates", "integrations"))
    violations += _scan(
        root,
        [rel for rel in rust if rel.as_posix() != NIP59_HOME and rel.as_posix() not in LEGACY_NIP59_WRAP_BASELINE],
        NIP59_WRAP,
        "NIP-59 wrap built outside transport_nostr_peeler::gift_wrap_rumor",
        "g3-nip59-single-wrap",
    )
    violations += _scan(
        root,
        rust,
        ROUTING_TAG_READ,
        "routing tag read with first-match tag_value/tag_values; use single_tag_value",
        "g3-routing-tag-single",
    )
    violations += _scan(
        root,
        rust,
        NIP104_KIND,
        "deprecated NIP-104 KeyPackage kind; use Marmot kind 30443 on NIP-65 relays",
        "g3-nip104-kind",
    )
    return violations
