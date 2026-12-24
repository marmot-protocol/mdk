#!/usr/bin/env python3
"""Trace marmot-c ABI declarations to Rust definitions and classify their migration paths.

Mechanical means the generator supplies the implementation without a
custom conversion or naming policy. Count physical Rust lines, including
comments and blanks. Test lines include cfg(test) and alloc-audit items.
"""

from __future__ import annotations

import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
import re
import tomllib

from c_record_parity import _ATTRS, _NON_CODE, _end


CRATE = Path(__file__).resolve().parents[1] / "crates/marmot-c"
_SKIP = re.compile(
    r'(?P<template>\bmacro_rules!\s*\w+\s*\{)|'
    r'#\[\s*(?:cfg\(\s*(?:(?:all\(\s*)?test\b[^]]*|feature\s*=\s*"alloc-audit"\s*\))|test)\s*\]'
    r'\s*' + _ATTRS + r'[^;{]*[;{]'
)


def production(raw: str) -> tuple[str, int]:
    """Keep physical line numbers for owners and count the lines in test-only items."""
    def mask(m):
        return m[0] if m['key'] or m[0] == '"alloc-audit"' else ' ' + '\n' * m[0].count('\n')

    src = _NON_CODE.sub(mask, raw)
    parts = []
    start = tests = 0
    while match := _SKIP.search(src, start):
        parts.append(src[start:match.start()])
        start = _end(src, match.end()) + 1 if match[0].endswith('{') else match.end()
        lines = src.count('\n', match.start(), start)
        if not match['template']:
            tests += lines + 1
        parts.append('\n' * lines)
    parts.append(src[start:])
    return ''.join(parts), tests


def definitions(src: str, *, commands: bool, inputs: set[str]):
    """Yield the ABI key, kind, defining syntax, source offset and required policies."""
    mirrors = {}
    for m in re.finditer(r'\bimpl\s+From\s*<([^{}]+?)>\s+for\s+(Marmot\w+)\s*\{', src):
        ffi, name = m.groups()
        body = src[m.end():_end(src, m.end())]
        policies = []
        if 'serde_json::to_string' in body:
            policies.append('JSON strings')
        if 'as u32' in body:
            policies.append('enum_val')
        if not ffi.endswith('Ffi') and not ffi.startswith('Vec<'):
            policies.append('custom conversion')
        if name in inputs:
            policies.append('input conversion')
        mirrors[name] = ('list' if ffi.startswith('Vec<') else 'record', policies)
    for m in re.finditer(r'\bimpl\s+crate::memory::CFree\s+for\s+(Marmot\w+)\s*\{', src):
        if m[1] in mirrors and 'free_secret_c_strings' in src[m.end():_end(src, m.end())]:
            mirrors[m[1]][1].append('secret erasure')
    for m in re.finditer(r'#\[unsafe\(no_mangle\)\]\s*pub\s+(?:unsafe\s+)?extern\s+"C"\s+fn\s+(\w+)', src):
        root = re.compile(r'\s*\(\s*(?:ptr|list)\s*:\s*\*mut\s+(?:\w+::)*(Marmot\w+)').match(src, m.end())
        policies = mirrors.get(root[1], (None, []))[1] if root and m[1].endswith('_free') else ['custom wrapper']
        if commands:
            start = src.index('{', m.end()) + 1
            target = re.search(r'\bclient\s*\.\s*marmot\s*\.\s*(\w+)\s*\(', src[start:_end(src, start)])
            if target:
                policies = [] if m[1] == 'marmot_' + target[1] else ['C name']
        yield m[1], 'function', 'rust', m.start(1), policies
    for m in re.finditer(r'pub\s+const\s+(MARMOT_\w+)\s*:', src):
        yield m[1], 'constant', 'rust', m.start(), ['C constant']
    for m in re.finditer(r'pub\s+type\s+(\w+)\s*=\s*(?:Option\s*<\s*)?(?:unsafe\s+)?extern\s+"C"\s+fn\b', src):
        yield 'typedef ' + m[1], 'callback', 'rust', m.start(), ['callback contract']
    for m in re.finditer('(' + _ATTRS + r')pub\s+(struct|enum)\s+(Marmot\w+)\b', src):
        attrs, kind, name = m.groups()
        if kind == 'struct':
            if 'repr(C)' in attrs:
                shape, policies = mirrors.get(name, ('record', ['custom layout']))
                yield name, shape, 'rust', m.start(3), policies
            else:
                yield 'typedef ' + name, 'handle', 'rust', m.start(3), ['opaque lifetime']
        elif re.search(r'repr\([ui]32\)', attrs):
            yield 'enum ' + name, 'enum', 'rust', m.start(3), ['fixed discriminants']
            yield 'typedef ' + name, 'alias', 'rust', m.start(3), ['fixed discriminants']
        else:
            start = src.index('{', m.end()) + 1
            variants = list(re.compile(r'\b(\w+)\s*\{').finditer(src, start, _end(src, start)))
            if not variants:
                yield name, 'enum', 'rust', m.start(3), mirrors.get(name, (None, ['custom enum']))[1]
                continue
            yield name, 'union', 'rust', m.start(3), ['tagged union']
            yield name + '_Tag', 'tag', 'rust', m.start(3), ['tagged union']
            for variant in variants:
                yield f'{name}_{variant[1]}_Body', 'payload', 'rust', variant.start(), ['tagged union']


def inventory(crate: Path, generated_src: Path | None = None) -> dict:
    abi = json.loads((crate / 'abi.json').read_text())
    include = tomllib.loads((crate / 'cbindgen.toml').read_text())['export']['include']
    errors = [f'unclassified abi.json section: {key}'
              for key in sorted(abi.keys() - {'constants', 'functions', 'types'})]
    for section in ('functions', 'types'):
        if not abi.get(section):
            errors.append(f'empty or missing abi.json {section}')
    functions = abi.get('functions', {})
    types = abi.get('types', {})
    constants = abi.get('constants', {}).keys()
    keys = functions.keys() | types.keys() | constants
    type_names = {key.split()[-1] for key in types}
    referenced = set(include) - constants
    for section in (functions, types):
        for key, decl in section.items():
            names = re.findall(r'\b(?:Marmot|marmot_)\w+', decl)
            if key.split()[-1] not in names:
                errors.append(f'{key}: ABI declaration does not name its key')
            referenced.update(name for name in names if name.startswith('Marmot'))
    for name in sorted(referenced - type_names):
        errors.append(f'{name}: missing from ABI inventory')

    origins = defaultdict(list)
    lines = Counter(handwritten=0, generated=0, tests=0, examples=0)
    build = crate / 'build.rs'
    if build.is_file():
        lines['handwritten'] += len(build.read_text().splitlines())
    roots = [crate / 'src', crate / 'tests', crate / 'examples']
    if generated_src is not None:
        roots.append(generated_src)
    inputs = set()
    files = []
    for directory in roots:
        generated = directory == generated_src
        for path in sorted(directory.rglob('*.rs')):
            rel = path.relative_to(directory)
            owner = ('src/' if generated else directory.name + '/') + rel.as_posix()
            raw = path.read_text()
            size = len(raw.splitlines())
            if directory.name == 'examples':
                lines['examples'] += size
                continue
            if directory.name == 'tests' or 'tests' in rel.parts or path.name == 'tests.rs':
                lines['tests'] += size
                continue
            src, tests = production(raw)
            lines['tests'] += tests
            lines['generated' if generated else 'handwritten'] += size - tests
            inputs.update(re.findall(r'\bimpl\s+(?:\w+::)*(\w+)\s*\{[^{}]*\bfn\s+to_ffi\b', src))
            files.append((owner, generated, src))
    for owner, generated, src in files:
        for key, kind, syntax, offset, policies in definitions(
                src, commands=owner == 'src/commands/generated.rs', inputs=inputs):
            origins[key].append(dict(owner=owner, line=src.count('\n', 0, offset) + 1,
                                     generated=generated, kind=kind, origin=syntax, policies=policies,
                                     migration='explicit_policy' if policies else 'mechanical'))

    for key in sorted(origins.keys() - keys):
        if key.startswith(('marmot_', 'MARMOT_')) or key.split()[-1] in type_names:
            errors.append(f'{key}: missing from ABI inventory')
    rows = {}
    for key in sorted(keys):
        candidates = origins[key]
        if not candidates:
            errors.append(f'{key}: unclassified')
        elif len(candidates) > 1:
            sites = ', '.join(sorted(f"{r['owner']}:{r['line']}" for r in candidates))
            errors.append(f'{key}: ambiguous origins: {sites}')
        elif (key in functions) != (candidates[0]['kind'] == 'function'):
            errors.append(f'{key}: wrong ABI section')
        else:
            rows[key] = candidates[0]
    runtime = crate.parent / 'marmot-ffi-runtime' / 'src'
    for path in runtime.rglob('*.rs'):
        raw = path.read_text()
        _, tests = production(raw)
        lines['runtime'] += len(raw.splitlines()) - tests
        lines['tests'] += tests
    lines['handwritten_total'] = lines['handwritten'] + lines['runtime']
    summary = dict(functions=len(functions), types=len(types), constants=len(constants),
                   classified=len(rows), unclassified=len(keys) - len(rows), rust_lines=lines,
                   generated_declarations=sum(row['generated'] for row in rows.values()))
    for field in ('kind', 'origin', 'migration'):
        summary[field] = Counter(row[field] for row in rows.values())
    return dict(summary=summary, errors=errors, declarations=rows)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--crate', type=Path, default=CRATE, help='marmot-c crate directory')
    parser.add_argument('--json', action='store_true', help='include individual declarations')
    args = parser.parse_args()
    from check_c_binding_parity import generated_src
    crate = args.crate.resolve()
    report = inventory(crate, generated_src() if crate == CRATE else None)
    for key, row in report['declarations'].items():
        if not row['generated']:
            report['errors'].append(f"{key}: handwritten declaration in {row['owner']}")
    if not args.json:
        del report['declarations']
    print(json.dumps(report, indent=2, sort_keys=True))
    return int(bool(report['errors']))


if __name__ == '__main__':
    raise SystemExit(main())
