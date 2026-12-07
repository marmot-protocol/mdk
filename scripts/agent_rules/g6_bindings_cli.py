"""Rules for the binding crates (marmot-uniffi, marmot-c), the CLI, the agent
connector/control crates and marmot-markdown.

Each rule used to be prose in a crate AGENTS.md. Rule ids:

- c-ffi-guard: every exported `marmot_*` body starts inside a panic guard, so a
  panic becomes a status instead of aborting the host.
- c-abi-integer-inputs: values C writes (by-value or `*const` parameters and the
  fields of borrowed input structs) are never Rust `bool` or enum mirrors; an
  out-of-range byte would be undefined behavior before any guard runs.
- binding-dependency-direction: marmot-uniffi reaches lower crates only through
  marmot-app; marmot-c reaches the runtime only through marmot-uniffi and logs nothing.
- packager-no-test-policy: binding build/packaging scripts never enable
  `test-policy-overrides` timing knobs in shipped artifacts.
- binding-readme-contents / binding-readme-narration: binding READMEs list every
  `##` section in Contents and describe current behavior, not a change.
- readme-cli-flags: every visible `wn` / `wn-agent` long flag and env var is in
  the crate README.
- cli-daemon-start-flags: `wn daemon start` forwards only setup flags `wnd` accepts.
- cli-secret-not-argv: secret-bearing CLI inputs are stdin toggles, never values.
- agent-control-deps / markdown-deps: dependency-light crates keep their allowlists.
- markdown-unsafe-scope: only `mod native` may allow `unsafe_code`.
- markdown-odin-bans: the Odin parser uses no built-in maps, runtime type
  inspection, or the context random generator (cannot link on Android ARMv7).
"""

from __future__ import annotations

import re
import tomllib
from pathlib import Path

from _common import numbered_lines, skip_attributes, tracked_files
from markdown_links import github_slug

# --- marmot-c -----------------------------------------------------------------

C_SRC = "crates/marmot-c/src"
EXPORT = re.compile(r"#\[unsafe\(no_mangle\)\]\s*(?:#\[[^\]]*\]\s*)*pub\s+(?:unsafe\s+)?extern\s+\"C\"\s+fn\s+(\$?\w+)\s*\(")
FIRST_CALL = re.compile(r"((?:\$?\w+::)*\$?\w+)\s*\(")
# Calls that open a panic guard. `edit` (deployment.rs) wraps its body in ffi_guard.
GUARDS = {"ffi_guard", "free_guard", "catch_unwind", "edit"}
C_ENUM = re.compile(r"c_enum!\s*\{\s*(?:(?:#\[[^\]]*\]|///[^\n]*)\s*)*(\w+)\s+from\b")
REPR_ENUM = re.compile(r"#\[repr\([^)]*\)\]\s*(?:#\[[^\]]*\]\s*)*pub\s+enum\s+(\w+)")
C_MIRROR = re.compile(r"c_mirror!\s*\{\s*(?:(?:#\[[^\]]*\]|///[^\n]*)\s*)*(\w+)\s+from\b")
HAND_STRUCT = re.compile(r"pub\s+struct\s+(\w+)\s*\{")
# Pre-existing: `marmot_set_audit_otlp_config_v5` reads these `bool`s straight
# from C memory. Fixing them changes the header type, an ABI change tracked
# outside this gate. Do not add entries.
LEGACY_C_BOOL_INPUTS = {
    ("MarmotAuditOtlpConfigV5", "enabled"),
    ("MarmotAuditOtlpConfigV5", "allow_loopback_dev"),
}


def _strip_comments(body: str) -> str:
    return re.sub(r"^\s*(?://[^\n]*\n\s*)+", "", body)


def _balanced(text: str, start: int, open_: str, close: str) -> int:
    """Index just past the delimiter matching `text[start]`."""
    depth = 0
    for index in range(start, len(text)):
        if text[index] == open_:
            depth += 1
        elif text[index] == close:
            depth -= 1
            if depth == 0:
                return index + 1
    return len(text)


def _line(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def _rust_sources(root: Path, base: str) -> dict[Path, str]:
    return {
        path: (root / path).read_text(encoding="utf-8")
        for path in tracked_files(root, f"{base}/**/*.rs", f"{base}/*.rs")
    }


def _exports(sources: dict[Path, str]):
    """(path, text, name, params, params_offset, body_offset) per export."""
    for path, text in sources.items():
        for match in EXPORT.finditer(text):
            params_end = _balanced(text, match.end() - 1, "(", ")")
            body = text.index("{", params_end)
            yield path, text, match.group(1), text[match.end():params_end - 1], match.end(), body


def check_ffi_guard(root: Path) -> list[str]:
    problems = []
    for path, text, name, _params, _offset, body in _exports(_rust_sources(root, C_SRC)):
        call = FIRST_CALL.search(_strip_comments(text[body + 1:]))
        callee = call.group(1).rsplit("::", 1)[-1] if call else ""
        if callee not in GUARDS and not callee.startswith("marmot_"):
            problems.append(
                f"{path}:{_line(text, body)}: `{name}` must run its body inside ffi_guard/free_guard "
                f"(first call is `{callee or 'none'}`) [c-ffi-guard]"
            )
    return problems


def _struct_fields(sources: dict[Path, str]) -> dict[str, list[tuple[Path, int, str, str]]]:
    """Struct name -> (path, line, field, type) for hand-written and c_mirror! structs."""
    fields: dict[str, list[tuple[Path, int, str, str]]] = {}
    for path, text in sources.items():
        for match in HAND_STRUCT.finditer(text):
            start = match.end() - 1
            block = text[start:_balanced(text, start, "{", "}")]
            fields[match.group(1)] = [
                (path, _line(text, start + field.start()), field.group(1), field.group(2).strip())
                for field in re.finditer(r"\bpub(?:\([^)]*\))?\s+(\w+)\s*:\s*([^,\n]+)", block)
            ]
        for match in C_MIRROR.finditer(text):
            start = text.index("{", match.end())
            block = text[start:_balanced(text, start, "{", "}")]
            entries = []
            for field in re.finditer(r"\b(copy|opt_copy|rec)\s+([\w/]+)\s*:\s*(\w+)", block):
                line = _line(text, start + field.start())
                kind, names, ty = field.groups()
                if kind == "opt_copy":
                    flag, value = names.split("/")
                    entries += [(path, line, flag, "bool"), (path, line, value, ty)]
                else:
                    entries.append((path, line, names, ty))
            fields[match.group(1)] = entries
    return fields


def check_integer_inputs(root: Path) -> list[str]:
    sources = _rust_sources(root, C_SRC)
    enums = {name for text in sources.values() for pattern in (C_ENUM, REPR_ENUM) for name in pattern.findall(text)}
    structs = _struct_fields(sources)
    problems = []
    borrowed: list[str] = []
    for path, text, name, params, offset, _body in _exports(sources):
        for param in re.finditer(r"(\w+)\s*:\s*((?:\*const\s+)?)(\w+)\s*(?=,|$)", params):
            pname, pointer, ty = param.groups()
            if ty == "bool" or ty in enums:
                problems.append(
                    f"{path}:{_line(text, offset + param.start())}: `{name}` parameter `{pname}` is `{ty}`; "
                    "take u8/u32 and validate [c-abi-integer-inputs]"
                )
            elif pointer and ty in structs:
                borrowed.append(ty)
    seen: set[str] = set()
    while borrowed:
        struct = borrowed.pop()
        if struct in seen:
            continue
        seen.add(struct)
        for path, line, field, ty in structs[struct]:
            ty = ty.removeprefix("*const ").strip()
            if (ty == "bool" or ty in enums) and (struct, field) not in LEGACY_C_BOOL_INPUTS:
                problems.append(
                    f"{path}:{line}: borrowed input `{struct}.{field}` is `{ty}`; use u8/u32 "
                    "(enum_val for enums) [c-abi-integer-inputs]"
                )
            elif ty in structs:
                borrowed.append(ty)
    return problems


# --- manifests ------------------------------------------------------------------


def _dependencies(manifest: dict, sections: tuple[str, ...]) -> set[str]:
    tables = [manifest.get(section, {}) for section in sections]
    for target in manifest.get("target", {}).values():
        tables += [target.get(section, {}) for section in sections]
    return {name for table in tables for name in table}


def _manifest_problems(root: Path, crate: str, sections: tuple[str, ...], rule: str, bad) -> list[str]:
    path = root / crate / "Cargo.toml"
    if not path.is_file():
        return []
    try:
        manifest = tomllib.loads(path.read_text(encoding="utf-8"))
    except tomllib.TOMLDecodeError as error:
        return [f"{crate}/Cargo.toml:1: cannot parse manifest ({error}) [{rule}]"]
    deps = _dependencies(manifest, sections)
    problems = []
    for dep in sorted(deps):
        reason = bad(dep)
        if reason:
            line = next((n for n, text in numbered_lines(path) if re.match(rf"\s*{re.escape(dep)}\b", text)), 1)
            problems.append(f"{crate}/Cargo.toml:{line}: `{dep}` {reason} [{rule}]")
    return problems


ALL_DEPS = ("dependencies", "dev-dependencies", "build-dependencies")
AGENT_CONTROL_DEPS = {"serde", "serde_json", "thiserror", "tokio"}


def check_manifests(root: Path) -> list[str]:
    def logging(dep: str) -> bool:
        return dep == "log" or dep == "tracing" or dep.startswith("tracing-")

    return [
        *_manifest_problems(
            root, "crates/marmot-uniffi", ALL_DEPS, "binding-dependency-direction",
            lambda dep: "is reached through marmot_app re-exports" if dep == "cgka-engine" else None,
        ),
        *_manifest_problems(
            root, "crates/marmot-c", ("dependencies",), "binding-dependency-direction",
            lambda dep: "must go through marmot-uniffi" if dep in {"marmot-app", "cgka-engine"}
            else "is logging; marmot-c reports only status and last-error text" if logging(dep) else None,
        ),
        *_manifest_problems(
            root, "crates/agent-control", ("dependencies", "build-dependencies"), "agent-control-deps",
            lambda dep: None if dep in AGENT_CONTROL_DEPS else "is outside the protocol crate's allowlist",
        ),
        *_manifest_problems(
            root, "crates/marmot-markdown", ("dependencies", "build-dependencies"), "markdown-deps",
            lambda dep: None if dep == "marmot-markdown-ast" else "is outside the parser's allowlist",
        ),
        *_manifest_problems(
            root, "crates/marmot-markdown-ast", ("dependencies", "build-dependencies"), "markdown-deps",
            lambda dep: None if dep == "serde" else "is outside the AST's allowlist",
        ),
    ]


# --- packaging ------------------------------------------------------------------


def check_packagers(root: Path) -> list[str]:
    problems = []
    for path in tracked_files(root, "crates/marmot-uniffi/*.sh", "crates/marmot-c/*.sh"):
        for number, line in numbered_lines(root / path):
            if "test-policy-overrides" in line:
                problems.append(f"{path}:{number}: binding scripts must not enable test-policy-overrides [packager-no-test-policy]")
    return problems


# --- READMEs --------------------------------------------------------------------

BINDING_READMES = ("crates/marmot-uniffi/README.md", "crates/marmot-c/README.md")
NARRATION = re.compile(
    r"\bthis change\b|\bis now\b|\bnow (?:the same|returns|supports|exposes|uses|accepts|carries|requires)\b",
    re.IGNORECASE,
)


def check_binding_readmes(root: Path) -> list[str]:
    problems = []
    for readme in BINDING_READMES:
        path = root / readme
        if not path.is_file():
            continue
        contents, headings, section, fenced = "", [], None, False
        for number, line in numbered_lines(path):
            if line.lstrip().startswith(("```", "~~~")):
                fenced = not fenced
            if fenced:
                continue
            if line.startswith("## "):
                section = line[3:].strip()
                if section != "Contents":
                    headings.append((number, section))
                continue
            if section == "Contents":
                contents += line + "\n"
            if NARRATION.search(line):
                problems.append(f"{readme}:{number}: describe current behavior, not a change [binding-readme-narration]")
        for number, heading in headings:
            if f"(#{github_slug(heading)})" not in contents:
                problems.append(f"{readme}:{number}: `## {heading}` is missing from Contents [binding-readme-contents]")
    return problems


ARG_ATTR = re.compile(r"#\[arg\(")
FIELD = re.compile(r"\s*(?:(?:#\[[^\]]*\]|//[^\n]*)\s*)*(?:pub(?:\([^)]*\))?\s+)?(\w+)\s*:\s*([^,\n]+)")


def clap_fields(text: str):
    """(offset, long flag or None, env or None, hidden, field, type) per `#[arg(...)]` field."""
    for match in ARG_ATTR.finditer(text):
        end = _balanced(text, match.end() - 1, "(", ")")
        attrs = text[match.end():end - 1]
        field = FIELD.match(text, end + 1)
        if not field:
            continue
        name = field.group(1)
        explicit = re.search(r"\blong\s*=\s*\"([^\"]+)\"", attrs)
        long = explicit.group(1) if explicit else name.replace("_", "-") if re.search(r"\blong\b", attrs) else None
        env = re.search(r"\benv\s*=\s*\"([^\"]+)\"", attrs)
        hidden = re.search(r"\bhide\s*=\s*true\b", attrs) is not None
        yield match.start(), long, env.group(1) if env else None, hidden, name, field.group(2).strip()


README_FLAG_SOURCES = {
    "crates/cli/README.md": ("crates/cli/src/args.rs",),
    "crates/agent-connector/README.md": ("crates/agent-connector/src/bin/wn-agent.rs",),
}


def check_readme_flags(root: Path) -> list[str]:
    problems = []
    for readme, sources in README_FLAG_SOURCES.items():
        if not (root / readme).is_file():
            continue
        documented = (root / readme).read_text(encoding="utf-8")
        for source in sources:
            if not (root / source).is_file():
                continue
            text = (root / source).read_text(encoding="utf-8")
            reported: set[str] = set()
            for offset, long, env, hidden, _name, _ty in clap_fields(text):
                if hidden:
                    continue
                for token, present in (
                    (f"--{long}" if long else None, lambda t: re.search(rf"{re.escape(t)}(?![\w-])", documented)),
                    (env, lambda t: re.search(rf"\b{re.escape(t)}\b", documented)),
                ):
                    if token and token not in reported and not present(token):
                        reported.add(token)
                        problems.append(f"{source}:{_line(text, offset)}: `{token}` is not documented in {readme} [readme-cli-flags]")
    return problems


def _block(text: str, header: str) -> tuple[int, str]:
    match = re.search(header, text)
    if not match:
        return 0, ""
    start = text.index("{", match.end() - 1)
    return start, text[start:_balanced(text, start, "{", "}")]


def check_daemon_start_flags(root: Path) -> list[str]:
    args, lifecycle = root / "crates/cli/src/args.rs", root / "crates/cli/src/daemon/lifecycle.rs"
    if not (args.is_file() and lifecycle.is_file()):
        return []
    args_text = args.read_text(encoding="utf-8")
    _, enum_block = _block(args_text, r"enum\s+DaemonCommand\s*\{")
    enum_start = args_text.find(enum_block)
    start_offset, start_block = _block(enum_block, r"\bStart\s*\{")
    _, wnd_block = _block(lifecycle.read_text(encoding="utf-8"), r"struct\s+DaemonArgs\s*\{")
    wnd_flags = {long for _o, long, *_ in clap_fields(wnd_block) if long}
    return [
        f"crates/cli/src/args.rs:{_line(args_text, enum_start + start_offset + offset)}: `wn daemon start --{long}` "
        f"has no matching `wnd` flag in daemon/lifecycle.rs DaemonArgs [cli-daemon-start-flags]"
        for offset, long, *_ in clap_fields(start_block)
        if long and long not in wnd_flags
    ]


SECRET_FIELD = re.compile(r"nsec|private_key|secret_key|bunker_uri")
SECRET_SOURCES = ("crates/cli/src/args.rs", "crates/cli/src/daemon/lifecycle.rs", "crates/agent-connector/src/bin/wn-agent.rs")


def check_secret_args(root: Path) -> list[str]:
    problems = []
    for source in SECRET_SOURCES:
        path = root / source
        if not path.is_file():
            continue
        text = path.read_text(encoding="utf-8")
        for match in re.finditer(r"(?m)^\s*(?:pub(?:\([^)]*\))?\s+)?(\w+)\s*:\s*([^,\n]+),?\s*$", text):
            name, ty = match.group(1), match.group(2).strip().rstrip(",")
            if SECRET_FIELD.search(name) and ty != "bool":
                problems.append(
                    f"{source}:{_line(text, match.start(1))}: CLI field `{name}: {ty}` takes a secret as an argument; "
                    "read it from stdin behind a bool flag [cli-secret-not-argv]"
                )
    return problems


# --- marmot-markdown -------------------------------------------------------------

ODIN_BANS = {
    "map[": "built-in maps",
    "typeid_of": "runtime type inspection",
    "type_info_of": "runtime type inspection",
    "core:reflect": "runtime type inspection",
    "core:fmt": "runtime type inspection",
    "core:math/rand": "the context random generator",
    "random_generator": "the context random generator",
}
# `unsafe_code` anywhere in an allow/expect lint list; a reason string may hold parentheses.
UNSAFE_ESCAPE = re.compile(r"""\b(?:allow|expect)\s*\((?:[^"()]|"[^"]*")*?\bunsafe_code\b""")


def check_markdown(root: Path) -> list[str]:
    problems = []
    for path in tracked_files(root, "crates/marmot-markdown/src/**/*.rs", "crates/marmot-markdown/src/*.rs"):
        texts = [text for _n, text in numbered_lines(root / path)]
        for index, line in enumerate(texts):
            if not line.lstrip().startswith(("#[", "#![")):
                continue
            end = index
            depth = line.count("[") - line.count("]")
            while depth > 0 and end + 1 < len(texts):
                end += 1
                depth += texts[end].count("[") - texts[end].count("]")
            if not UNSAFE_ESCAPE.search(" ".join(texts[index:end + 1])):
                continue
            ahead = skip_attributes(texts, end + 1)
            following = texts[ahead].strip() if ahead < len(texts) else ""
            # An inner `#![...]` escapes the enclosing module, whatever item follows it.
            if line.lstrip().startswith("#![") or following != "mod native;":
                problems.append(f"{path}:{index + 1}: only `mod native;` may escape unsafe_code [markdown-unsafe-scope]")
    for path in tracked_files(root, "crates/marmot-markdown/odin/*.odin"):
        if path.name.endswith("_test.odin"):
            continue
        for number, line in numbered_lines(root / path):
            code = line.split("//", 1)[0]
            for token, what in ODIN_BANS.items():
                if token in code:
                    problems.append(f"{path}:{number}: `{token}` brings in {what}; the parser avoids it [markdown-odin-bans]")
    return problems


def check(root: Path) -> list[str]:
    return [
        *check_ffi_guard(root),
        *check_integer_inputs(root),
        *check_manifests(root),
        *check_packagers(root),
        *check_binding_readmes(root),
        *check_readme_flags(root),
        *check_daemon_start_flags(root),
        *check_secret_args(root),
        *check_markdown(root),
    ]
