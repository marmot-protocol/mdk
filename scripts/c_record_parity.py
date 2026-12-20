"""Compare UniFFI record fields with the C declarations and conversions that expose them."""

from __future__ import annotations

import re
from collections.abc import Iterator
from pathlib import Path


# Strip comments and literals together: `//` in a URL doesn't start a comment.
# Keep identifier strings for the keys of the NIP-46 JSON result.
_NON_CODE = re.compile(
    r'//[^\n]*|/\*.*?\*/|\b[bc]?r(#*)".*?"\1|(?P<key>"\w+")|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])\'',
    re.DOTALL,
)
_TEST = re.compile(
    r"#\[\s*(?:cfg\(\s*(?:all\(\s*)?test\b[^]]*|test)\s*\]\s*"
    r"(?:#\[[^]]*\]\s*)*(?:mod|fn)\s+\w+[^;{]*\{"
)
_ATTRS = r"(?:#\s*\[(?:[^\[\]]|\[[^\]]*\])*\]\s*)*"
_RECORD = re.compile(r"#\s*\[\s*derive\s*\([^]]*\bRecord\b[^]]*\)\s*\]\s*" + _ATTRS)
_DECL = re.compile(r"pub\s+struct\s+(\w+)\s*(.)")
_IDENT = r"(?:r#)?\w+"


def _end(src: str, start: int) -> int:
    """Index of the closing brace, given the position after the opening brace."""
    depth = 1
    for i in range(start, len(src)):
        if src[i] == "{":
            depth += 1
        elif src[i] == "}":
            depth -= 1
            if not depth:
                return i
    raise ValueError(f"unclosed block near {src[max(0, start - 60):start]}")


def sources(root: Path, generated: Path | None = None) -> Iterator[tuple[Path, str]]:
    """Yield production Rust without comments, test modules, or string contents other than identifiers."""
    if generated is not None:
        for path, text in sources(generated):
            yield root / path.relative_to(generated), text
    for path in sorted(root.rglob("*.rs")):
        if "tests" in path.relative_to(root).parts or path.name == "tests.rs":
            continue
        src = _NON_CODE.sub(lambda m: m["key"] or " ", path.read_text(encoding="utf-8"))
        start = 0
        parts = []
        while match := _TEST.search(src, start):
            parts.append(src[start:match.start()])
            start = _end(src, match.end()) + 1
        parts.append(src[start:])
        yield path, "\n".join(parts)


def _items(body: str, *, types: bool = False, separator: str = ","):
    """Split fields at outer commas or complete statements at outer semicolons."""
    opens, closes = ("{[(<", "}])>") if types else ("{[(", "}])")
    start = depth = 0
    for i, char in enumerate(body):
        if char in opens:
            depth += 1
        elif char in closes:
            depth -= 1
        elif char == separator and not depth:
            yield body[start:i].strip()
            start = i + 1
    if separator == "," and body[start:].strip():
        yield body[start:].strip()


def record_fields(uniffi_src: Path) -> dict[str, dict[str, str]]:
    """Return the fields of each ...Ffi record in declaration order."""
    records = {}
    for path, src in sources(uniffi_src):
        for derive in _RECORD.finditer(src):
            decl = _DECL.match(src, derive.end())
            if not decl or decl[2] != "{":
                raise ValueError(f"{path}: unsupported UniFFI record: {src[derive.end():derive.end()+80]}")
            name = decl[1]
            if not name.endswith("Ffi"):
                continue
            if name in records:
                raise ValueError(f"duplicate UniFFI record {name}")
            start = decl.end()
            fields = {}
            for item in _items(src[start:_end(src, start)], types=True):
                field = re.fullmatch(_ATTRS + rf"pub\s+({_IDENT})\s*:\s*([\w:<>#,\s]+)", item)
                if not field or field[1] in fields:
                    raise ValueError(f"{name}: unsupported or duplicate field: {item}")
                fields[field[1]] = re.sub(r"\s+", "", field[2])
            if not fields:
                raise ValueError(f"{name}: no record fields")
            records[name] = fields
    if not records:
        raise ValueError(f"no UniFFI ...Ffi records found in {uniffi_src}")
    return records


_STRUCT = re.compile(r"#\[\s*repr\(C\)\s*\]\s*" + _ATTRS + r"pub\s+struct\s+(\w+)\s*\{([^{}]*)\}")
_FROM = re.compile(
    r"\bimpl\s+From\s*<\s*(?:\w+::)*(\w+Ffi)\s*>\s+for\s+(\w+)\s*\{\s*"
    r"fn\s+from\s*\(\s*(\w+)\s*:[^)]*\)\s*->\s*Self\s*\{"
)
_FN = re.compile(r"\bfn\s+(\w+)\s*\(([^;{}]*)\)\s*(?:->\s*[^;{}]*)?\{")
_LITERAL = re.compile(r"\b(\w+Ffi)\s*\{")
_FLAT_INPUTS = {
    "OnboardingOptionsFfi", "ModerationReportConfigFfi", "OpenRankingProviderFfi",
    "RelayEventLimitFfi", "StickerRefFfi",
}


def _members(field, ty, layout=()):
    if ty.startswith("Vec<"):
        return {field, f"{field}_len"}
    if re.fullmatch(r"Option<(?:bool|[uif]\d+)>", ty) or (
        ty.startswith("Option<") and ty.endswith("Ffi>") and f"has_{field}" in layout
    ):
        return {field, f"has_{field}"}
    return {field}


def _layout_errors(name, fields, layout, body, arg):
    """Check generated member types independently of whether From reads the source field."""
    compact = re.sub(r"\s+", "", body)
    optional_strings = set(re.findall(rf"\bowned_opt_c_string\({arg}\.({_IDENT})\b", compact))
    optional_boxes = set(re.findall(rf"\bboxed_opt\({arg}\.({_IDENT})\b", compact))
    # C integer fields alone cannot distinguish enum discriminants and flags from plain scalars.
    flags = set(re.findall(rf"\bu8::from\({arg}\.({_IDENT}),?\)", compact))
    has_flags = set(re.findall(rf"\bu8::from\({arg}\.({_IDENT})\.is_some\(\),?\)", compact))
    discriminants = {field: enum for enum, field in re.findall(
        rf"\bMarmot(\w+)::from\({arg}\.({_IDENT}),?\)asu32\b", compact
    )}
    opt_discriminants = {field: enum for field, enum in re.findall(
        rf"\b{arg}\.({_IDENT})\.map\(\|v\|(?:\w+::)*Marmot(\w+)::from\(v\)asu32\)\.unwrap_or\(0\)",
        compact,
    )}
    vec_discriminants = {field: enum for field, enum in re.findall(
        rf"\b{arg}\.({_IDENT})\.into_iter\(\)\.map\(\|v\|(?:\w+::)*Marmot(\w+)::from\(v\)asu32\)\.collect\(\)",
        compact,
    )}
    members = set(fields)
    for field, source in fields.items():
        ty = re.sub(r"(?:\w+::)+", "", source)
        optional = ty.startswith("Option<")
        if optional:
            ty = ty[7:-1]
        if field in discriminants:
            enum = discriminants[field] + "Ffi"
            if optional or ty != enum:
                yield f"{name}.{field}: stale {enum} discriminant conversion"
            expected = "u32"
        elif field in opt_discriminants:
            enum = opt_discriminants[field] + "Ffi"
            if not optional or ty != enum:
                yield f"{name}.{field}: stale optional {enum} discriminant conversion"
            members.add(f"has_{field}")
            expected_flag = "u8" if field in has_flags else "bool"
            if layout.get(f"has_{field}") != expected_flag:
                yield f"{name}.{field}: expected {expected_flag} presence flag"
            expected = "u32"
        elif field in vec_discriminants:
            enum = vec_discriminants[field] + "Ffi"
            if optional or ty != f"Vec<{enum}>":
                yield f"{name}.{field}: stale {enum} vector discriminant conversion"
            members.add(f"{field}_len")
            if layout.get(f"{field}_len") != "usize":
                yield f"{name}.{field}: expected usize length"
            expected = "*mutu32"
        elif field in flags:
            if optional or ty != "bool":
                yield f"{name}.{field}: stale boolean flag conversion"
            expected = "u8"
        elif ty == "Vec<String>" and optional:
            expected = "*mutMarmotStringList"
        else:
            vector = ty.startswith("Vec<")
            if vector:
                if optional:
                    yield f"{name}.{field}: pointer and length cannot represent an optional vector"
                ty = ty[4:-1]
                members.add(f"{field}_len")
                if layout.get(f"{field}_len") != "usize":
                    yield f"{name}.{field}: expected usize length"
            handle = ty.startswith("Arc<")
            if handle:
                ty = ty[4:-1]
            if ty == "String":
                expected = "*mutc_char"
                if not vector and (field in optional_strings) != optional:
                    yield f"{name}.{field}: wrong string optionality"
            elif ty.endswith("Ffi") or handle:
                expected = "Marmot" + ty.removesuffix("Ffi")
                if handle and not vector and (field in optional_boxes) != optional:
                    yield f"{name}.{field}: wrong handle optionality"
                if handle or (optional and f"has_{field}" not in layout):
                    expected = "*mut" + expected
            else:
                expected = ty
            if vector:
                expected = "*mut" + expected
            elif optional and not expected.startswith("*"):
                members.add(f"has_{field}")
                expected_flag = "u8" if field in has_flags else "bool"
                if layout.get(f"has_{field}") != expected_flag:
                    yield f"{name}.{field}: expected {expected_flag} presence flag"
        actual = layout.get(field, "")
        if actual != expected:
            yield f"{name}.{field}: expected {expected}, found {actual or 'no member'}"
    for extra in sorted(layout.keys() - members):
        yield f"{name}.{extra}: unknown C member"


def _output_fields(name, fields, layout, body, arg, records):
    """Return the UniFFI fields read and the types expected in the C layout."""
    reads = set(re.findall(rf"\b{arg}\s*\.\s*({_IDENT})", body))
    covered = {field for field, ty in fields.items() if field in reads and _members(field, ty) <= layout}
    if name == "RetainedAttachmentSummaryFfi" and fields.get("target") == "AttachmentLocalTargetFfi":
        # The C summary owns the target's members directly, not a nested target.
        target = records.get("AttachmentLocalTargetFfi", {})
        covered.discard("target")
        fields = fields.copy()
        del fields["target"]
        outer_members = {m for k, ty in fields.items() for m in _members(k, ty, layout)}
        target_members = {m for k, ty in target.items() for m in _members(k, ty, layout)}
        if not target_members or not outer_members.isdisjoint(target_members):
            return covered, fields
        fields.update(target)
        nested = set(re.findall(rf"\b{arg}\s*\.\s*target\s*\.\s*({_IDENT})", body))
        if target.keys() <= nested and target_members <= layout:
            covered.add("target")
    return covered, fields


def _shorthand_source(field, prefix):
    # Borrowed readers bind each shorthand once. Another bare occurrence
    # could shadow it in a pattern or closure before the literal.
    bare = re.sub(rf"\.\s*{_IDENT}", " ", prefix)
    if len(re.findall(rf"\b{field}\b", bare)) != 1:
        return ""
    for statement in _items(prefix, separator=";"):
        binding = re.search(rf"(?:^|}})\s*let\s+{field}\s*=\s*([^;]+)$", statement)
        if binding:
            return binding[1]
    return ""


def _input_fields(name, fields, layout, args, prefix, literal):
    initializers = {}
    for item in _items(literal):
        key, _, expr = item.partition(":")
        initializers[key.strip()] = expr.strip()
    for field, ty in fields.items():
        if field not in initializers:
            continue
        expr = re.sub(r"\s+", "", initializers[field])
        if name == "OnboardingOptionsFfi" and ty == "bool":
            if "flags" in args and expr == f"flags&MARMOT_ONBOARDING_{field.upper()}!=0":
                yield field
        elif name == "RelayEventLimitFfi":
            # The setter zips parallel arrays with one shared length.
            if not expr and {"relays" if field == "relay" else field, "len"} <= args:
                yield field
        elif name in _FLAT_INPUTS:
            if _members(field, ty) <= args and (not expr or re.search(rf"\b{field}\b", expr)):
                yield field
        elif (name, field, ty, expr) == ("MediaAttachmentReferenceFfi", "display_name", "String", "String::new()"):
            # Output only. The host may pass NULL here; the output mirror still has to expose it.
            if field in layout:
                yield field
        elif (name, field, ty, expr) == ("CreateGroupOptionsFfi", "initial_admins", "Vec<String>", "Vec::new()"):
            # The existing C options layout cannot supply founding admins. Extending it breaks the ABI.
            yield field
        else:
            source = initializers[field] or _shorthand_source(field, prefix)
            reads = set(re.findall(rf"\bself\s*\.\s*({_IDENT})", source))
            if _members(field, ty) <= layout & reads:
                yield field


def parity_errors(records: dict[str, dict[str, str]], c_src: Path, generated: Path | None = None) -> list[str]:
    """Check each conversion independently so another use of the same record cannot hide drift."""
    if not records:
        return ["no UniFFI records to check"]
    errors = []
    seen = set()
    for name, fields in records.items():
        for field, ty in fields.items():
            for reserved in (_members(field, ty) - {field}) & fields.keys():
                errors.append(f"{name}.{reserved}: C already uses this member for {field}")

    def check(name, covered, where):
        seen.add(name)
        for field in sorted(records[name].keys() - set(covered)):
            errors.append(f"{name}.{field}: missing from {where}")

    files = list(sources(c_src, generated))
    layouts = {}
    for _, src in files:
        for mirror, body in _STRUCT.findall(src):
            layout = {}
            for field, ty in re.findall(rf"\bpub\s+({_IDENT})\s*:\s*([^,]+)", body):
                if field in layout:
                    errors.append(f"{mirror}.{field}: duplicate C member")
                layout[field] = re.sub(r"\s+", "", re.sub(r"(?:::)?(?:\w+::)+", "", ty))
            layouts[mirror] = layout
    mirrors = set()
    deployment = set()
    presets = {"marmot_deployment_white_noise", "marmot_deployment_neutral"}
    for path, src in files:
        enums = set(re.findall(rf"\bpub\s+enum\s+({_IDENT})", src))
        generated = path.relative_to(c_src).as_posix() in {"types/mod.rs", "commands/generated.rs"}
        for conversion in _FROM.finditer(src):
            name, mirror, arg = conversion.groups()
            layout = layouts.get(mirror, {})
            if generated and mirror not in enums and (path.name == "mod.rs" or layout):
                if name in mirrors or name not in records:
                    errors.append(f"{name}: unknown or duplicate C mirror {mirror}")
                    continue
                mirrors.add(name)
            if name in records:
                body = src[conversion.end():_end(src, conversion.end())]
                covered, fields = _output_fields(name, records[name], layout.keys(), body, arg, records)
                if generated:
                    errors.extend(_layout_errors(name, fields, layout, body, arg))
                check(name, covered, mirror)
        for fn in _FN.finditer(src):
            function, params = fn.groups()
            body = src[fn.end():_end(src, fn.end())]
            if function in presets:
                compact = re.sub(r"\s+", "", body).replace(",}", "}")
                if f"out.write(boxed(MarmotDeployment{{inner:marmot_uniffi::{function}()}}))" in compact:
                    presets.remove(function)
            if function.startswith("marmot_deployment_set_") and re.search(
                r'#\[unsafe\(no_mangle\)\]\s*pub\s+unsafe\s+extern\s+"C"\s*$', src[:fn.start()]
            ):
                inputs = set(re.findall(r"\b(\w+)\s*:", params)) - {"deployment"}
                for field, value in re.findall(r"\binner\s*\.\s*(\w+)\s*=\s*([^;]+);", body):
                    if function == f"marmot_deployment_set_{field}" and inputs.intersection(re.findall(r"\b\w+\b", value)):
                        deployment.add(field)
            if function == "marmot_nip46_review_grants" and "Nip46PermissionsFfi" in records:
                check("Nip46PermissionsFfi", re.findall(r'"(\w+)"\s*:\s*permissions\s*\.\s*\1\b', body), function)
            for literal in _LITERAL.finditer(body):
                name = literal[1]
                if name not in records:
                    continue
                mirror = "Marmot" + name.removesuffix("Ffi")
                layout = layouts.get(mirror + "Input", layouts.get(mirror, {})).keys()
                args = set(re.findall(r"\b(\w+)\s*:", params))
                values = body[literal.end():_end(body, literal.end())]
                covered = _input_fields(name, records[name], layout, args, body[:literal.start()], values)
                check(name, covered, f"{function} input")
    if "MarmotDeploymentFfi" in records:
        # C takes push keys from the opaque preset and has no deployment-level setter.
        # Only the existing key triple travels this way. New fields still need review.
        if not presets and records["MarmotDeploymentFfi"].get("push_server_kems") == "Vec<PushServerKemFfi>":
            keys = records.get("PushServerKemFfi", {})
            if keys:
                deployment.add("push_server_kems")
                key_fields = {"server_pubkey_hex", "server_kem_pk_hex", "server_key_id_hex"}
                check("PushServerKemFfi", (k for k in key_fields if keys.get(k) == "String"), "deployment presets")
        check("MarmotDeploymentFfi", deployment, "deployment setters")
    for name in sorted(records.keys() - seen):
        check(name, (), "C (no mirror or conversion)")
    return errors
