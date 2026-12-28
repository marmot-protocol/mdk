"""Layering and file-safety rules for the session, account and storage crates.

- g4-crate-deps: dependency direction. cgka-traits stays below engine,
  storage and transport crates (OpenMLS only through `openmls_traits`);
  media-store holds no SQL and no higher layer; fs-private needs only `libc`;
  marmot-account needs no protocol crate (mdk#2602); marmot-pairing stays
  free of transport, storage and async runtimes; marmot-session reaches Nostr
  only through injected adapters, so Nostr crates are dev-dependencies.
- g4-test-features: `test-*` features of marmot-session, marmot-pairing,
  storage-sqlite and media-store are enabled only from [dev-dependencies],
  test-only harness crates, or a consumer's own `test-*` feature, and never
  reached from `default`. They expose sessions, pinned secrets and relaxed
  storage settings that must not ship.
- g4-session-hosts-no-engine: a crate that depends on marmot-session names
  engine items through it, never through a direct cgka-engine dependency
  (mdk#2602).
- g4-migration-registry: `register_migrations!` declares each numbered
  account migration once, in version order, with a matching module name
  and the foreign key scope declared by the body.
- g4-db-open-site: storage-sqlite production code prepares every database
  file with `ensure_private_db_files` (owner-only files, no descriptor on a
  live database) right before a read-write SQLite open.
- g4-sqlite-process-setup: production code opens SQLite only through
  `storage_sqlite::open_sqlite*`, which set SQLite up once for the process
  before its first connection (mdk#3633).
- g4-octal-mode-parser: `fs_private::parse_octal_mode` is the workspace's
  only octal permission-mode parser.
- g4-openmls-labels: OpenMLS storage labels live in `labels.rs`; the
  provider uses no inline byte-string keys.
- g4-message-derived-columns: `openmls_content` / `openmls_epoch` are derived
  from the payload in `protocol/storage/messages.rs`; no other production
  storage code names them (migrations excepted).
- g4-account-home-writes: marmot-account replaces account-home files only
  through the `io.rs` writers.
- g4-session-trace-target: marmot-session tracing targets are
  `marmot_session::<top-level module>`.
- g4-no-shipped-openssl: shipped workspace crates must not depend on `openssl`,
  `openssl-sys`, or `openssl-src` in normal/build dependencies, enable
  `bundled-sqlcipher-vendored-openssl` in dependencies or `[features]`, or
  reach any OpenSSL crate transitively through `Cargo.lock` from shipped
  artifacts (`marmot-uniffi`, `marmot-c`, `wn-cli`).
"""

from __future__ import annotations

import re
import tomllib
from pathlib import Path

from _common import (
    leaked_test_features, numbered_lines, production_lines, repo_files, strip_comments_and_strings,
)

# --- shared helpers ---------------------------------------------------------


def _load_toml(path: Path) -> dict:
    try:
        return tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError):
        return {}


def _line_of(path: Path, pattern: str) -> int:
    regex = re.compile(pattern)
    for number, line in numbered_lines(path):
        if regex.search(line):
            return number
    return 1


def _dep_line(path: Path, key: str) -> int:
    return _line_of(path, rf"^\s*{re.escape(key)}(\.workspace)?\s*=|^\s*\[.*dependencies\.{re.escape(key)}\]")


def _normal_tables(manifest: dict) -> list[dict]:
    tables = [manifest.get("dependencies", {}), manifest.get("build-dependencies", {})]
    for target in manifest.get("target", {}).values():
        tables.append(target.get("dependencies", {}))
        tables.append(target.get("build-dependencies", {}))
    return tables


def _all_tables(manifest: dict) -> list[dict]:
    tables = _normal_tables(manifest) + [manifest.get("dev-dependencies", {})]
    for target in manifest.get("target", {}).values():
        tables.append(target.get("dev-dependencies", {}))
    return tables


def _deps(tables: list[dict]):
    for table in tables:
        for key, spec in table.items():
            name = spec.get("package", key) if isinstance(spec, dict) else key
            yield key, name, spec


def _is_test_file(rel: Path) -> bool:
    name = rel.name
    return (
        "tests" in rel.parts
        or "benches" in rel.parts
        or "examples" in rel.parts
        or name in ("tests.rs", "test_support.rs")
        or name.endswith("_tests.rs")
    )


def _code(line: str) -> str:
    stripped = line.lstrip()
    if stripped.startswith("//"):
        return ""
    return line


def _rust_sources(root: Path, crate: str) -> list[Path]:
    return [p for p in repo_files(root, f"{crate}/src/*.rs", f"{crate}/src/**/*.rs") if p.suffix == ".rs"]


# --- g4-crate-deps ----------------------------------------------------------

DEP_RULES = [
    # (crate dir, tables selector, forbidden regex or None, allowed set or None, why)
    (
        "crates/traits",
        _normal_tables,
        re.compile(r"^(cgka-engine|storage-.+|rusqlite|nostr.*|transport-.+|marmot-.+|openmls|openmls_rust_crypto|openmls_basic_credential)$"),
        None,
        "cgka-traits sits below the engine, storage and transport crates; OpenMLS enters only as `openmls_traits`",
    ),
    (
        "crates/media-store",
        _all_tables,
        re.compile(r"^(rusqlite|libsqlite3-sys|storage-sqlite|marmot-app|cgka-engine|cgka-traits)$"),
        None,
        "media-store holds no SQL; metadata lives behind the catalog trait storage-sqlite implements",
    ),
    (
        "crates/fs-private",
        _normal_tables,
        None,
        {"libc"},
        "fs-private depends on std and libc only, so any crate can use it",
    ),
    (
        "crates/marmot-account",
        _normal_tables,
        re.compile(r"^(cgka-.+|marmot-forensics|marmot-session|marmot-app|storage-.+|media-store|rusqlite|openmls.*|transport-.+)$"),
        None,
        "marmot-account is identity only and depends on no protocol or storage crate (mdk#2602)",
    ),
    (
        "crates/marmot-pairing",
        _normal_tables,
        re.compile(r"^(nostr.*|transport-.+|storage-.+|media-store|rusqlite|cgka-engine|marmot-session|marmot-app|tokio.*|futures.*|async-.+|web-time)$"),
        None,
        "marmot-pairing is transport-, storage- and runtime-neutral; hosts pass time in",
    ),
    (
        "crates/marmot-session",
        _normal_tables,
        re.compile(r"^(nostr.*|transport-nostr.*)$"),
        None,
        "marmot-session is transport-generic; Nostr crates are dev-dependencies only",
    ),
]


def check_crate_deps(root: Path) -> list[str]:
    violations = []
    for crate, tables, forbidden, allowed, why in DEP_RULES:
        manifest_rel = f"{crate}/Cargo.toml"
        path = root / manifest_rel
        if not path.is_file():
            continue
        for key, name, _ in _deps(tables(_load_toml(path))):
            bad = (forbidden is not None and forbidden.match(name)) or (allowed is not None and name not in allowed)
            if bad:
                violations.append(f"{manifest_rel}:{_dep_line(path, key)}: dependency on `{name}`: {why} [g4-crate-deps]")
    return violations


# --- g4-test-features -------------------------------------------------------

GUARDED_CRATES = ("marmot-session", "marmot-pairing", "storage-sqlite", "media-store")
# Crates that exist only to test the stack and never ship.
TEST_ONLY_CONSUMERS = frozenset({"crates/cgka-conformance-simulator", "fuzz"})


def check_test_features(root: Path) -> list[str]:
    return leaked_test_features(root, {crate: lambda feature: feature.startswith("test-") for crate in GUARDED_CRATES},
                                "g4-test-features", TEST_ONLY_CONSUMERS)


# --- g4-session-hosts-no-engine ---------------------------------------------


def check_session_hosts_no_engine(root: Path) -> list[str]:
    violations = []
    for rel in repo_files(root, "Cargo.toml", "**/Cargo.toml"):
        if rel.name != "Cargo.toml" or rel.parent.as_posix() in TEST_ONLY_CONSUMERS:
            continue
        path = root / rel
        names = {name: key for key, name, _ in _deps(_normal_tables(_load_toml(path)))}
        if "marmot-session" in names and "cgka-engine" in names:
            violations.append(
                f"{rel.as_posix()}:{_dep_line(path, names['cgka-engine'])}: depends on marmot-session and cgka-engine; "
                "hosts name engine items through marmot-session's re-exports (mdk#2602) [g4-session-hosts-no-engine]"
            )
    return violations


# --- g4-migration-registry --------------------------------------------------

MIGRATIONS_DIR = "crates/storage-sqlite/src/base/migrations"
MIGRATIONS_RS = "crates/storage-sqlite/src/base/migrations.rs"
NUMBERED = re.compile(r"^(\d{4})_[a-z0-9_]+\.rs$")
LOOKS_NUMBERED = re.compile(r"^\d")
REGISTRY = re.compile(r"\bregister_migrations!\s*\{([^}]*)\}")
ENTRY = re.compile(
    r'#\[path = "migrations/(\d{4}_[a-z0-9_]+)\.rs"\]\s*'
    r'(#\[suspend_foreign_keys\]\s*)?mod\s+(\w+);'
)


def check_migration_registry(root: Path) -> list[str]:
    registry_path = root / MIGRATIONS_RS
    if not registry_path.is_file():
        return []
    violations = []
    files = [p for p in repo_files(root, f"{MIGRATIONS_DIR}/*.rs") if p.parent.as_posix() == MIGRATIONS_DIR]
    stems = set()
    for rel in files:
        if NUMBERED.match(rel.name):
            stems.add(rel.stem)
        elif LOOKS_NUMBERED.match(rel.name):
            violations.append(
                f"{rel.as_posix()}:1: migration file names are a 4-digit version and a snake_case name, "
                "e.g. `0001_initial_schema.rs` [g4-migration-registry]"
            )
    source = registry_path.read_text(encoding="utf-8")
    code = strip_comments_and_strings(source)
    registry = REGISTRY.search(code)
    if not registry:
        violations.append(f"{MIGRATIONS_RS}:1: missing `register_migrations!` [g4-migration-registry]")
        return violations
    previous = 0
    registered = set()
    for match in ENTRY.finditer(source, *registry.span(1)):
        if code[match.start()] != "#":  # Commented-out declaration.
            continue
        stem, scope, module = match.groups()
        registered.add(stem)
        location = f"{MIGRATIONS_RS}:{source.count(chr(10), 0, match.start()) + 1}"
        if module != f"migration_{stem}":
            violations.append(
                f"{location}: module for `{stem}.rs` must be `migration_{stem}` [g4-migration-registry]"
            )
        version = int(stem[:4])
        if version <= previous:
            violations.append(
                f"{location}: migration versions must increase: {previous} then {version} [g4-migration-registry]"
            )
        previous = version
        if stem not in stems:
            violations.append(f"{location}: missing `{stem}.rs` [g4-migration-registry]")
            continue
        body = (root / MIGRATIONS_DIR / f"{stem}.rs").read_text(encoding="utf-8")
        declares_scope = re.search(r"\bconst\s+SUSPEND_FOREIGN_KEYS\b", strip_comments_and_strings(body))
        if bool(scope) != bool(declares_scope):
            violations.append(
                f"{location}: `#[suspend_foreign_keys]` must match `SUSPEND_FOREIGN_KEYS` in `{stem}.rs` "
                "[g4-migration-registry]"
            )
    for stem in sorted(stems - registered):
        violations.append(
            f"{MIGRATIONS_DIR}/{stem}.rs:1: migration file is not in `register_migrations!` [g4-migration-registry]"
        )
    return violations


# --- g4-db-open-site --------------------------------------------------------

STORAGE = "crates/storage-sqlite"
PROCESS_SETUP = f"{STORAGE}/src/base/process_setup.rs"
FILE_OPEN = re.compile(r"\bopen_sqlite(?:_with_flags)?\s*\(")
RAW_OPEN = re.compile(r"\bConnection::open\w*")


def check_db_open_site(root: Path) -> list[str]:
    violations = []
    for rel in _rust_sources(root, STORAGE):
        if _is_test_file(rel) or rel.as_posix() == PROCESS_SETUP:
            continue
        raw = (root / rel).read_text(encoding="utf-8", errors="replace")
        if "open_sqlite" not in raw:
            continue
        lines = production_lines(root / rel)
        for index, (number, line) in enumerate(lines):
            if not FILE_OPEN.search(_code(line)):
                continue
            call = " ".join(text for _, text in lines[max(0, index - 3) : index + 4])
            if "SQLITE_OPEN_READ_ONLY" in call:
                # A read-only companion of a live database must not touch its files.
                continue
            if not any("ensure_private_db_files(" in prior for _, prior in lines[max(0, index - 3) : index]):
                violations.append(
                    f"{rel.as_posix()}:{number}: call ensure_private_db_files(path) right before opening a "
                    "file-backed SQLite connection [g4-db-open-site]"
                )
    return violations


# --- g4-sqlite-process-setup ------------------------------------------------


def check_sqlite_process_setup(root: Path) -> list[str]:
    violations = []
    for rel in repo_files(root, "crates/*/src/*.rs", "crates/*/src/**/*.rs"):
        test_dir = any(part.endswith("_tests") for part in rel.parts)
        if test_dir or _is_test_file(rel) or rel.as_posix() == PROCESS_SETUP:
            continue
        if "Connection::open" not in (root / rel).read_text(encoding="utf-8", errors="replace"):
            continue
        for number, line in production_lines(root / rel):
            if RAW_OPEN.search(_code(line)):
                violations.append(
                    f"{rel.as_posix()}:{number}: open SQLite through `storage_sqlite::open_sqlite*`, which runs "
                    "the process-wide setup first [g4-sqlite-process-setup]"
                )
    return violations


# --- g4-octal-mode-parser ---------------------------------------------------

OCTAL_PARSE = re.compile(r"from_str_radix\s*\([^;]*?,\s*8\s*,?\s*\)", re.S)


def check_octal_mode_parser(root: Path) -> list[str]:
    violations = []
    for rel in repo_files(root, "*.rs", "**/*.rs"):
        if rel.suffix != ".rs" or rel.parts[:2] == ("crates", "fs-private"):
            continue
        try:
            text = (root / rel).read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        if "from_str_radix" not in text:
            continue
        for match in OCTAL_PARSE.finditer(strip_comments_and_strings(text)):
            violations.append(
                f"{rel.as_posix()}:{text.count(chr(10), 0, match.start()) + 1}: parse octal modes with "
                "fs_private::parse_octal_mode [g4-octal-mode-parser]"
            )
    return violations


# --- g4-openmls-labels ------------------------------------------------------

PROVIDER_RS = f"{STORAGE}/src/protocol/openmls_storage/provider.rs"
BYTE_STRING = re.compile(r'\bb"')


def check_openmls_labels(root: Path) -> list[str]:
    path = root / PROVIDER_RS
    if not path.is_file():
        return []
    return [
        f"{PROVIDER_RS}:{number}: inline byte string in the OpenMLS provider; add a label in labels.rs "
        "[g4-openmls-labels]"
        for number, line in production_lines(path)
        if BYTE_STRING.search(_code(line))
    ]


# --- g4-message-derived-columns ---------------------------------------------

MESSAGES_RS = f"{STORAGE}/src/protocol/storage/messages.rs"
SQL_STRING = re.compile(r'r(?P<hash>#+)"(?P<raw>.*?)"(?P=hash)|"(?P<plain>(?:[^"\\]|\\.)*)"', re.S)
DERIVED_COLUMN = re.compile(r'\bopenmls_(?:content|epoch)\b', re.I)
SQL_INSERT_COLUMNS = re.compile(r"\b(?:INSERT|REPLACE)(?:\s+OR\s+\w+)?\s+INTO\s+\w+\s*\(([^)]*)\)", re.I)
SQL_UPDATE = re.compile(r"\bUPDATE\b[^;]*?\bSET\b([^;]*?)(?=\bWHERE\b|\bRETURNING\b|;|$)", re.I)
DERIVED_ASSIGNMENT = re.compile(r'\bopenmls_(?:content|epoch)\b["`\]]?\s*=', re.I)
TUPLE_ASSIGNMENT = re.compile(r"\(([^()]*)\)\s*=")


def _writes_derived_column(sql: str) -> bool:
    if any(DERIVED_COLUMN.search(cols) for cols in SQL_INSERT_COLUMNS.findall(sql)):
        return True
    return any(
        DERIVED_ASSIGNMENT.search(assignments)
        or any(DERIVED_COLUMN.search(cols) for cols in TUPLE_ASSIGNMENT.findall(assignments))
        for assignments in SQL_UPDATE.findall(sql)
    )


def check_message_derived_columns(root: Path) -> list[str]:
    violations = []
    for rel in _rust_sources(root, STORAGE):
        posix = rel.as_posix()
        if _is_test_file(rel) or posix in (MESSAGES_RS, MIGRATIONS_RS) or posix.startswith(f"{MIGRATIONS_DIR}/"):
            continue
        raw = (root / rel).read_text(encoding="utf-8", errors="replace")
        if "openmls_" not in raw.lower():
            continue
        lines = production_lines(root / rel)
        text = "\n".join(_code(line) for _, line in lines)
        for match in SQL_STRING.finditer(text):
            sql = (match["raw"] if match["hash"] is not None else match["plain"]).replace("\\\n", "")
            if not _writes_derived_column(sql):
                continue
            number = lines[text.count("\n", 0, match.start())][0]
            violations.append(
                f"{posix}:{number}: write derived message columns only through messages.rs "
                "(put_message_on_connection) [g4-message-derived-columns]"
            )
    return violations


# --- g4-account-home-writes -------------------------------------------------

ACCOUNT = "crates/marmot-account"
ACCOUNT_WRITERS_RS = f"{ACCOUNT}/src/io.rs"
RAW_WRITE = re.compile(
    r"\bfs::(?:write|copy)\s*\(|\bFile::create(?:_new)?\s*\(|\bOpenOptions::new\s*\(|"
    r"\b(?:write_private|create_new_private|open_private_append)\s*\("
)


def check_account_home_writes(root: Path) -> list[str]:
    violations = []
    for rel in _rust_sources(root, ACCOUNT):
        if _is_test_file(rel) or rel.as_posix() == ACCOUNT_WRITERS_RS:
            continue
        for number, line in production_lines(root / rel):
            if RAW_WRITE.search(_code(line)):
                violations.append(
                    f"{rel.as_posix()}:{number}: write account-home files through io.rs "
                    "(write_private_json/write_private_bytes/write_secret_json) [g4-account-home-writes]"
                )
    return violations


# --- g4-session-trace-target ------------------------------------------------

SESSION = "crates/marmot-session"
TRACE_CONST = re.compile(r'const\s+TRACE_TARGET\s*:\s*&(?:\'static\s+)?str\s*=\s*"([^"]*)"')
TRACE_LITERAL = re.compile(r'\btarget:\s*"([^"]*)"')


def check_session_trace_target(root: Path) -> list[str]:
    violations = []
    for rel in _rust_sources(root, SESSION):
        if _is_test_file(rel):
            continue
        parts = rel.relative_to(f"{SESSION}/src").with_suffix("").parts
        expected = f"marmot_session::{parts[0]}"
        for number, line in production_lines(root / rel):
            code = _code(line)
            for regex in (TRACE_CONST, TRACE_LITERAL):
                for value in regex.findall(code):
                    if value != expected:
                        violations.append(
                            f"{rel.as_posix()}:{number}: tracing target `{value}` should be `{expected}` "
                            "[g4-session-trace-target]"
                        )
    return violations


# --- g4-no-shipped-openssl --------------------------------------------------

NON_SHIPPED_CRATES = {
    "crates/cgka-conformance-simulator",
    "crates/convergence-campaign-runner",
    "crates/marmot-app/tests",
    "crates/workspace-hack",
    "fuzz",
}
SHIPPED_ROOT_PACKAGES = ("marmot-uniffi", "marmot-c", "wn-cli")
FORBIDDEN_OPENSSL_DEPS = {"openssl", "openssl-sys", "openssl-src"}
VENDORED_OPENSSL_FEATURE = "bundled-sqlcipher-vendored-openssl"


def _lock_dep_parts(entry: str) -> tuple[str, str | None]:
    parts = entry.split(" ")
    name = parts[0]
    version = parts[1] if len(parts) >= 2 else None
    return name, version


def _check_shipped_openssl_lockfile(
    root: Path, ws_normal_deps: dict[str, set[str]]
) -> list[str]:
    lock_path = root / "Cargo.lock"
    if not lock_path.is_file():
        return []
    lock = _load_toml(lock_path)
    packages = lock.get("package", [])
    if not packages:
        return []

    by_name: dict[str, list[dict]] = {}
    by_name_ver: dict[tuple[str, str], list[dict]] = {}
    for pkg in packages:
        name = pkg.get("name")
        version = pkg.get("version")
        if isinstance(name, str):
            by_name.setdefault(name, []).append(pkg)
            if isinstance(version, str):
                by_name_ver.setdefault((name, version), []).append(pkg)

    violations = []
    for root_pkg in SHIPPED_ROOT_PACKAGES:
        root_entries = by_name.get(root_pkg)
        if not root_entries:
            continue
        queue: list[tuple[tuple[str, str | None], list[str]]] = []
        visited: set[tuple[str, str | None]] = set()
        for entry in root_entries:
            node = (root_pkg, entry.get("version"))
            visited.add(node)
            queue.append((node, [root_pkg]))
        found_path: list[str] | None = None
        while queue:
            (current_name, current_ver), trail = queue.pop(0)
            allowed = ws_normal_deps.get(current_name)
            matching_pkgs = (
                by_name_ver.get((current_name, current_ver), [])
                if current_ver is not None
                else by_name.get(current_name, [])
            )
            for pkg in matching_pkgs:
                for raw_dep in pkg.get("dependencies", []):
                    dep_name, dep_ver = _lock_dep_parts(raw_dep)
                    if allowed is not None and dep_name not in allowed:
                        continue
                    if dep_name in FORBIDDEN_OPENSSL_DEPS:
                        found_path = [*trail, dep_name]
                        break
                    dep_pkgs = (
                        by_name_ver.get((dep_name, dep_ver), [])
                        if dep_ver is not None
                        else by_name.get(dep_name, [])
                    )
                    next_nodes = (
                        [(dep_name, p.get("version")) for p in dep_pkgs]
                        if dep_pkgs
                        else [(dep_name, dep_ver)]
                    )
                    for next_node in next_nodes:
                        if next_node not in visited:
                            visited.add(next_node)
                            queue.append((next_node, [*trail, dep_name]))
                if found_path is not None:
                    break
            if found_path is not None:
                break
        if found_path is not None:
            chain = " -> ".join(found_path)
            violations.append(
                f"Cargo.lock:1: shipped package `{root_pkg}` transitively reaches "
                f"`{found_path[-1]}` ({chain}) [g4-no-shipped-openssl]"
            )
    return violations


def check_no_shipped_openssl(root: Path) -> list[str]:
    violations = []
    root_manifest_path = root / "Cargo.toml"
    root_manifest = _load_toml(root_manifest_path)
    ws_deps = root_manifest.get("workspace", {}).get("dependencies", {})
    for key, spec in ws_deps.items():
        if isinstance(spec, dict) and VENDORED_OPENSSL_FEATURE in (spec.get("features") or []):
            line = _line_of(root_manifest_path, re.escape(VENDORED_OPENSSL_FEATURE))
            violations.append(
                f"Cargo.toml:{line}: workspace dependency `{key}` must not enable "
                f"`{VENDORED_OPENSSL_FEATURE}`; SQLCipher uses `sqlcipher-crypto` [g4-no-shipped-openssl]"
            )

    ws_normal_deps: dict[str, set[str]] = {}
    for member in root_manifest.get("workspace", {}).get("members", []):
        manifest_path = root / member / "Cargo.toml"
        manifest = _load_toml(manifest_path)
        pkg_name = manifest.get("package", {}).get("name")
        normal_names = {name for _, name, _ in _deps(_normal_tables(manifest))}
        if isinstance(pkg_name, str):
            ws_normal_deps[pkg_name] = normal_names
        if member in NON_SHIPPED_CRATES:
            continue
        for key, name, spec in _deps(_normal_tables(manifest)):
            if name in FORBIDDEN_OPENSSL_DEPS:
                line = _dep_line(manifest_path, key)
                violations.append(
                    f"{member}/Cargo.toml:{line}: shipped crate must not depend on `{name}` "
                    "[g4-no-shipped-openssl]"
                )
            if isinstance(spec, dict) and VENDORED_OPENSSL_FEATURE in (spec.get("features") or []):
                line = _line_of(manifest_path, re.escape(VENDORED_OPENSSL_FEATURE))
                violations.append(
                    f"{member}/Cargo.toml:{line}: shipped crate must not enable `{VENDORED_OPENSSL_FEATURE}` "
                    "[g4-no-shipped-openssl]"
                )
        for feat_name, entries in (manifest.get("features") or {}).items():
            for entry in entries or []:
                if VENDORED_OPENSSL_FEATURE in entry:
                    line = _line_of(manifest_path, re.escape(VENDORED_OPENSSL_FEATURE))
                    violations.append(
                        f"{member}/Cargo.toml:{line}: feature `{feat_name}` must not enable "
                        f"`{VENDORED_OPENSSL_FEATURE}` [g4-no-shipped-openssl]"
                    )

    violations.extend(_check_shipped_openssl_lockfile(root, ws_normal_deps))
    return violations


def check(root: Path) -> list[str]:
    return [
        *check_crate_deps(root),
        *check_test_features(root),
        *check_session_hosts_no_engine(root),
        *check_migration_registry(root),
        *check_db_open_site(root),
        *check_sqlite_process_setup(root),
        *check_octal_mode_parser(root),
        *check_openmls_labels(root),
        *check_message_derived_columns(root),
        *check_account_home_writes(root),
        *check_session_trace_target(root),
        *check_no_shipped_openssl(root),
    ]
