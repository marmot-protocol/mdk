"""Mechanical rules for host integrations (`integrations/`) and their installers.

Integrations are control-plane clients of `wn-agent`; these checks keep protocol
code out of them, keep installers safe to run unattended, pin the OpenClaw SDK
surface the plugin links against, keep backend sessions bound to the exact
connector-generated id, and keep each terminal harness wired into the shared
recipes and CI.
"""

from __future__ import annotations

import json
import re
import tomllib
from pathlib import Path

from _common import numbered_lines, tracked_files

# Workspace crates an integration may depend on. Everything else in the
# workspace (engine, storage, transport, account, app runtime) is protocol or
# state logic that `wn-agent` owns.
# workspace-hack only unifies features for faster builds (`just workspace-hack`).
ALLOWED_WORKSPACE_CRATES = frozenset({"agent-control", "fs-private", "marmot-terminal-harness", "workspace-hack"})
FORBIDDEN_RUST_CRATE = re.compile(
    r"^(openmls.*|nostr.*|mdk.*|rusqlite|sqlx.*|hpke.*|secp256k1|chacha20.*|aes-gcm.*|x25519.*|ed25519.*)$"
)
FORBIDDEN_PY_MODULE = re.compile(
    r"^(nostr|pynostr|nostr_sdk|cryptography|nacl|Crypto|Cryptodome|coincurve|secp256k1|openmls|mls)(\.|$)"
)
FORBIDDEN_JS_PACKAGE = re.compile(
    r"^(nostr-tools|@nostr-dev-kit/.*|@noble/.*|@scure/.*|ts-mls|@hpke/.*|tweetnacl.*|libsodium.*|better-sqlite3|sqlite3)$"
)

INSTALLER_SPECS = ("scripts/install-*-marmot.sh", "scripts/install-wn-agent.sh")
# Pre-existing release-asset downloads without a time bound. Adding one changes
# installer behaviour (large assets on slow links), which is out of scope for
# the rule extraction that introduced this check; shrink this, never grow it.
LEGACY_UNBOUNDED_CURL = frozenset(
    {
        ("scripts/install-hermes-marmot.sh", 'curl -fsSL "$url" -o "$dest"'),
        ("scripts/install-openclaw-marmot.sh", 'curl -fsSL "$url" -o "$dest"'),
    }
)

# Flags that let a backend pick a session the connector did not create.
FORBIDDEN_BACKEND_FLAGS = {
    "claude": ("--continue", "-c"),
    "goose": ("--session-id", "--no-session", "--path"),
}

OPENCLAW = "integrations/openclaw/marmot"
OPENCLAW_ENTRIES = ("index.ts", "setup-entry.ts", "doctor-contract-api.ts")
SDK_SURFACE_TEST = f"{OPENCLAW}/test/plugin-sdk-surface.test.ts"
HERMES_PLUGIN = "integrations/hermes/marmot"
NSEC = re.compile(r"nsec1[02-9ac-hj-np-z]{58}")

HEREDOC = re.compile(r"<<-?\s*(['\"]?)([A-Za-z_][A-Za-z0-9_]*)\1")
QUOTED = re.compile(r"'[^']*'|\"(?:\\.|[^\"\\])*\"")


def _files_under(root: Path, prefix: str, suffix: str = "") -> list[Path]:
    """Tracked files below directory `prefix` (any depth) ending in `suffix`."""
    files = tracked_files(root, prefix) or [
        p.relative_to(root) for p in (root / prefix).rglob("*") if p.is_file()
    ]
    return sorted(
        rel
        for rel in files
        if rel.name.endswith(suffix) and "node_modules" not in rel.parts and (root / rel).is_file()
    )


def _read(root: Path, rel: str) -> str | None:
    path = root / rel
    return path.read_text(encoding="utf-8", errors="replace") if path.is_file() else None


def _shell_commands(path: Path) -> list[tuple[int, str]]:
    """Logical shell lines the script executes: comments, heredoc bodies and
    `\\` continuations resolved (heredoc bodies are printed text, not code)."""
    out: list[tuple[int, str]] = []
    terminator: str | None = None
    pending: tuple[int, str] | None = None
    for number, line in numbered_lines(path):
        if terminator is not None:
            if line.strip() == terminator:
                terminator = None
            continue
        if pending is None and line.lstrip().startswith("#"):
            continue
        if pending is not None:
            pending = (pending[0], pending[1] + " " + line.strip())
        else:
            pending = (number, line)
        if line.endswith("\\"):
            pending = (pending[0], pending[1][:-1])
            continue
        out.append(pending)
        heredoc = HEREDOC.search(pending[1].replace("<<<", ""))
        if heredoc:
            terminator = heredoc.group(2)
        pending = None
    if pending is not None:
        out.append(pending)
    return out


def _curl_calls(commands: list[tuple[int, str]]) -> list[tuple[int, str]]:
    calls = []
    for number, line in commands:
        code = QUOTED.sub("''", line)
        if re.search(r"(^|[\s;&|(!])curl\s", code) and not re.search(r"command\s+-v\s+curl", code):
            calls.append((number, line))
    return calls


def check_installers(root: Path) -> list[str]:
    errors = []
    for rel in tracked_files(root, *INSTALLER_SPECS):
        if not (root / rel).is_file():
            continue
        commands = _shell_commands(root / rel)
        curls = _curl_calls(commands)
        for number, line in curls:
            if re.search(r"(--max-time|\s-m\s)", line):
                continue
            if (rel.as_posix(), line.strip()) in LEGACY_UNBOUNDED_CURL:
                continue
            errors.append(
                f"{rel}:{number}: curl without --max-time; an installer must not hang on a stalled "
                "download [g7-installer-curl-timeout]"
            )
        if curls and not any(re.search(r"\b(sha256sum|shasum\s+-a\s+256)\b", line) for _, line in commands):
            errors.append(
                f"{rel}:{curls[0][0]}: installer downloads with curl but never verifies a SHA-256 "
                "(shasum -a 256 / sha256sum) [g7-installer-sha256]"
            )
        for number, line in commands:
            if re.search(r"\b(hermes|openclaw)\s+gateway\s+(restart|start|stop|run)\b", QUOTED.sub("''", line)):
                errors.append(
                    f"{rel}:{number}: installers print gateway restart guidance instead of restarting "
                    "the user's Hermes/OpenClaw gateway [g7-installer-no-gateway-restart]"
                )
    return errors


def _workspace_path_crates(root: Path) -> set[str]:
    text = _read(root, "Cargo.toml")
    if text is None:
        return set()
    deps = tomllib.loads(text).get("workspace", {}).get("dependencies", {})
    return {name for name, spec in deps.items() if isinstance(spec, dict) and "path" in spec}


def _dependency_tables(manifest: dict) -> list[dict]:
    tables = [manifest.get(key, {}) for key in ("dependencies", "dev-dependencies", "build-dependencies")]
    for target in manifest.get("target", {}).values():
        tables.extend(target.get(key, {}) for key in ("dependencies", "dev-dependencies", "build-dependencies"))
    return tables


def _line_of(path: Path, needle: re.Pattern[str]) -> int:
    for number, line in numbered_lines(path):
        if needle.search(line):
            return number
    return 1


def check_control_plane(root: Path) -> list[str]:
    errors = []
    workspace_crates = _workspace_path_crates(root)
    for rel in _files_under(root, "integrations", "Cargo.toml"):
        manifest = tomllib.loads((root / rel).read_text(encoding="utf-8"))
        for table in _dependency_tables(manifest):
            for name, spec in table.items():
                crate = spec.get("package", name) if isinstance(spec, dict) else name
                local = crate in workspace_crates or (isinstance(spec, dict) and "path" in spec)
                if (local and crate not in ALLOWED_WORKSPACE_CRATES) or FORBIDDEN_RUST_CRATE.match(crate):
                    line = _line_of(root / rel, re.compile(rf"^\s*{re.escape(name)}\b"))
                    errors.append(
                        f"{rel}:{line}: integrations stay control-plane only; `{crate}` belongs behind "
                        "wn-agent [g7-control-plane-only]"
                    )
    for rel in _files_under(root, HERMES_PLUGIN, ".py"):
        for number, line in numbered_lines(root / rel):
            match = re.match(r"\s*(?:from\s+(\S+)\s+import|import\s+(\S+))", line)
            module = match and (match.group(1) or match.group(2)).rstrip(",")
            if module and FORBIDDEN_PY_MODULE.match(module):
                errors.append(
                    f"{rel}:{number}: integrations stay control-plane only; `{module}` belongs behind "
                    "wn-agent [g7-control-plane-only]"
                )
    for rel in _files_under(root, "integrations", "package.json"):
        package = json.loads((root / rel).read_text(encoding="utf-8"))
        for section in ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies"):
            for name in package.get(section, {}):
                if FORBIDDEN_JS_PACKAGE.match(name):
                    line = _line_of(root / rel, re.compile(rf'"{re.escape(name)}"\s*:'))
                    errors.append(
                        f"{rel}:{line}: integrations stay control-plane only; `{name}` belongs behind "
                        "wn-agent [g7-control-plane-only]"
                    )
    return errors


def check_backend_session_flags(root: Path) -> list[str]:
    errors = []
    for runtime, flags in FORBIDDEN_BACKEND_FLAGS.items():
        for rel in _files_under(root, f"integrations/{runtime}/marmot/src", ".rs"):
            for number, line in numbered_lines(root / rel):
                for flag in flags:
                    if f'"{flag}"' in line:
                        errors.append(
                            f"{rel}:{number}: `{flag}` lets {runtime} pick a session the connector did "
                            "not create; resume only the exact stored session [g7-backend-session-flags]"
                        )
    return errors


def check_hermes_plugin(root: Path) -> list[str]:
    errors = []
    for rel in _files_under(root, HERMES_PLUGIN):
        inner = rel.relative_to(HERMES_PLUGIN)
        name = inner.name
        if (
            any(part in {"tests", "test", "fixtures"} for part in inner.parts[:-1])
            or re.match(r"^(test_.*|.*_test|conftest)\.py$", name)
        ):
            errors.append(
                f"{rel}:1: Hermes copies the plugin directory as-is; test files belong in "
                "integrations/hermes/tests/marmot [g7-hermes-plugin-runtime-only]"
            )
            continue
        for number, line in numbered_lines(root / rel):
            if NSEC.search(line):
                errors.append(
                    f"{rel}:{number}: secret-key fixture in the shipped plugin directory "
                    "[g7-hermes-plugin-runtime-only]"
                )
    return errors


IMPORT = re.compile(r"^\s*(import|export)\s+(type\s+)?([^;]*?)\s+from\s+[\"']([^\"']+)[\"']", re.M | re.S)


def _imports(text: str):
    for match in IMPORT.finditer(text):
        line = text.count("\n", 0, match.start(1)) + 1
        yield line, bool(match.group(2)), match.group(3).strip(), match.group(4)


def _runtime_names(clause: str) -> list[str] | None:
    """Value names a non-type import clause binds; None for default/namespace imports."""
    braces = re.search(r"\{(.*)\}", clause, re.S)
    rest = re.sub(r"\{.*\}", "", clause, flags=re.S).strip().strip(",").strip()
    if rest:
        return None
    names = []
    for item in (braces.group(1) if braces else "").split(","):
        item = item.strip()
        if item and not item.startswith("type "):
            names.append(item.split(" as ")[0].strip())
    return names


def _openclaw_production(root: Path) -> list[Path]:
    files = [rel for rel in _files_under(root, f"{OPENCLAW}/src", ".ts") if not rel.name.endswith(".d.ts")]
    files += [rel for entry in OPENCLAW_ENTRIES for rel in tracked_files(root, f"{OPENCLAW}/{entry}") if (root / rel).is_file()]
    return files


def check_openclaw(root: Path) -> list[str]:
    if not (root / OPENCLAW).is_dir():
        return []
    errors = []
    imported: dict[tuple[str, str], str] = {}
    for rel in _openclaw_production(root):
        text = (root / rel).read_text(encoding="utf-8")
        is_doctor = rel.name == "doctor-contract-api.ts"
        for line, type_only, clause, spec in _imports(text):
            where = f"{rel}:{line}"
            if is_doctor and spec.split("/")[0] == "openclaw" and not type_only:
                errors.append(
                    f"{where}: doctor-contract-api.ts must load on every supported host; no runtime "
                    "openclaw imports [g7-openclaw-doctor-contract-imports]"
                )
            if "openclaw-loader" in spec or "/test/" in f"/{spec}":
                errors.append(
                    f"{where}: the host's private plugin loader is test-only "
                    "[g7-openclaw-private-loader]"
                )
            if type_only or not spec.startswith("openclaw/plugin-sdk/"):
                continue
            names = _runtime_names(clause)
            if names is None:
                errors.append(
                    f"{where}: use named imports from {spec} so the SDK surface test can pin them "
                    "[g7-openclaw-sdk-surface]"
                )
                continue
            for name in names:
                imported.setdefault((spec, name), where)
        for number, line in enumerate(text.splitlines(), 1):
            if "openclaw/dist/" in line:
                errors.append(f"{rel}:{number}: the host's private plugin loader is test-only [g7-openclaw-private-loader]")
            if ".sendMedia(" in line and rel.as_posix() != f"{OPENCLAW}/src/outbound.ts":
                errors.append(
                    f"{rel}:{number}: media leaves through the message adapter (src/outbound.ts), which "
                    "authorizes the source path first [g7-openclaw-send-media]"
                )

    surface_text = _read(root, SDK_SURFACE_TEST) or ""
    block = re.search(r"RUNTIME_IMPORTS[^=]*=\s*\[(.*?)\n\];", surface_text, re.S)
    pinned: dict[tuple[str, str], int] = {}
    if block:
        start = surface_text.count("\n", 0, block.start(1)) + 1
        for entry in re.finditer(r"\[\s*\"(openclaw/plugin-sdk/[^\"]+)\",\s*\[([^\]]*)\]", block.group(1), re.S):
            line = start + block.group(1).count("\n", 0, entry.start())
            for name in re.findall(r"\"([^\"]+)\"", entry.group(2)):
                pinned[(entry.group(1), name)] = line
    for key, where in sorted(imported.items()):
        if key not in pinned:
            errors.append(
                f"{where}: runtime import {key[1]} from {key[0]} is missing from "
                f"{SDK_SURFACE_TEST} RUNTIME_IMPORTS; an unexported name fails the whole plugin load "
                "[g7-openclaw-sdk-surface]"
            )
    for key, line in sorted(pinned.items()):
        if key not in imported:
            errors.append(
                f"{SDK_SURFACE_TEST}:{line}: RUNTIME_IMPORTS pins {key[1]} from {key[0]}, which no "
                "production file imports at runtime [g7-openclaw-sdk-surface]"
            )

    package_rel = f"{OPENCLAW}/package.json"
    package = json.loads(_read(root, package_rel) or "{}")
    pin = package.get("devDependencies", {}).get("openclaw") or package.get("dependencies", {}).get("openclaw")
    peer = package.get("peerDependencies", {}).get("openclaw")
    if not pin or not re.fullmatch(r"\d+\.\d+\.\d+(-[0-9A-Za-z.]+)?", pin) or peer != f">={pin}":
        line = _line_of(root / package_rel, re.compile(r'^\s*"openclaw":\s*"'))
        errors.append(
            f"{package_rel}:{line}: pin the openclaw SDK to an exact version and declare the same "
            "version as the >= peer minimum [g7-openclaw-sdk-pinned]"
        )
    return errors


def _has_recipe(justfile: str, name: str) -> bool:
    return re.search(rf"^{re.escape(name)}(\s[^\n]*)?:", justfile, re.M) is not None


def check_layout(root: Path) -> list[str]:
    errors = []
    justfile = _read(root, "Justfile") or ""
    ci = _read(root, ".github/workflows/ci.yml") or ""
    classify = _read(root, "scripts/classify_ci_changes.py") or ""
    runtimes = sorted({rel.parts[1] for rel in _files_under(root, "integrations") if len(rel.parts) >= 3})
    for runtime in runtimes:
        if runtime == "terminal-harness":
            continue
        if not (root / "integrations" / runtime / "marmot" / "README.md").is_file():
            errors.append(
                f"integrations/{runtime}:1: an integration lives in integrations/<runtime>/marmot with a "
                "README.md [g7-integration-layout]"
            )
    for rel in _files_under(root, "integrations", "Cargo.toml"):
        if len(rel.parts) != 4 or rel.parts[2] != "marmot":
            continue
        if "marmot-terminal-harness" not in (root / rel).read_text(encoding="utf-8"):
            continue
        runtime = rel.parts[1]
        crate_dir = root / rel.parent
        wiring = []
        if (crate_dir / "tests" / "e2e_connector.rs").is_file() and not _has_recipe(justfile, f"{runtime}-dev-e2e-connector"):
            wiring.append(f"Justfile recipe `{runtime}-dev-e2e-connector`")
        if (crate_dir / "tests" / "test_installer.sh").is_file():
            if not _has_recipe(justfile, f"{runtime}-installer-test"):
                wiring.append(f"Justfile recipe `{runtime}-installer-test`")
            if f"test_installer.sh {runtime}\n" not in ci:
                wiring.append(f"ci.yml installer step `test_installer.sh {runtime}`")
        if f'"integrations/{runtime}/"' not in classify:
            wiring.append("scripts/classify_ci_changes.py run_installers path")
        if not (root / "scripts" / f"install-{runtime}-marmot.sh").is_file():
            wiring.append(f"scripts/install-{runtime}-marmot.sh")
        for missing in wiring:
            errors.append(f"{rel}:1: terminal harness `{runtime}` lacks {missing} [g7-harness-wiring]")
    return errors


def check(root: Path) -> list[str]:
    return (
        check_control_plane(root)
        + check_installers(root)
        + check_backend_session_flags(root)
        + check_hermes_plugin(root)
        + check_openclaw(root)
        + check_layout(root)
    )
