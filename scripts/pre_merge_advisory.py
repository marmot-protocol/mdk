#!/usr/bin/env python3
"""Advisory local pre-merge screen for clean merges that may break Rust builds (mdk#5355).

Advisory only: never acts as a required CI gate or automatic merge decision, never alters
the caller's worktree or target/, and never executes code unless `--run-check` is passed
locally outside CI.

Usage:
  python3 scripts/pre_merge_advisory.py [--target origin/master] [--head HEAD]
      [--verified-base REV] [--fetch] [--json]
  python3 scripts/pre_merge_advisory.py --run-check [--fetch] [--verified-base REV]
      [--crate PKG ...]
"""

from __future__ import annotations

import argparse
from bisect import bisect_right
import collections
from contextlib import suppress
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import tomllib
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
ROOT = SCRIPT_DIR.parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import dependents_nextest  # noqa: E402
import verify_plan  # noqa: E402
import with_verify_lock  # noqa: E402

FN_DECL_RE = re.compile(
    r'(?m)^[ \t]*(?:pub(?:\([^)]*\))?\s+)?'
    r'(?:(?:const|async|unsafe|extern(?:\s+"[^"]+")?)\s+)*'
    r'fn\s+(\w+)\b(?:\[[^\[\]]*(?:\[[^\[\]]*\][^\[\]]*)*\]|[^;{\[])*[;{]'
)
CALL_RE = re.compile(r'\b(\w+)\s*(?:::\s*<[^;(){}]*>)?\s*\(')
FN_PREFIX_RE = re.compile(r'\bfn\s+$')
HUNK_RE = re.compile(r'^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@')
FEATURE_CFG_RE = re.compile(r'(?:feature|marmot_app_feature)\s*=\s*"([A-Za-z0-9_-]+)"')
TEST_MARKER_RE = re.compile(r'#\[(?:cfg\([^)]*\btest\b[^)]*\)|(?:tokio::)?test\b)')
JUST_TEST_FEATURES_RE = re.compile(r'(?m)^test-features\s*:=\s*"([^"]+)"')
# Matches `.agents/land-change.md` §2 rebase shared build inputs (excludes `.config/nextest.toml`).
REBASE_SHARED_INPUTS = ("Cargo.toml", "Cargo.lock", "rust-toolchain.toml", ".cargo/", "vendor/")
RUST_KEYWORDS = frozenset({
    "as", "break", "continue", "for", "if", "in", "let", "loop", "match",
    "mut", "ref", "return", "where", "while", "yield",
})
COMMON_NAMES = frozenset({
    "as_mut", "as_ref", "build", "clone", "close", "cmp", "default", "deref", "deref_mut",
    "drop", "eq", "err", "expect", "fmt", "from", "get", "hash", "into", "into_iter",
    "is_empty", "iter", "len", "ne", "new", "next", "ok", "open", "partial_cmp", "pop",
    "push", "read", "recv", "run", "send", "set", "start", "stop", "try_from", "try_into",
    "unwrap", "write",
})
HEAVY_CRATES = frozenset({"marmot-app", "marmot-app-tests", "cgka-conformance-simulator"})
CHECK_TIMEOUT_SECS = 600.0
LIMITATIONS = (
    "Text heuristic only (no Rust type, trait, module, or receiver resolution).",
    "Common names (e.g. `new`, `default`, `from`) may collide across unrelated types.",
    "Can miss cross-crate/disjoint-file breaks, traits/types/macros, untested features, bindings, and runtime regressions.",
    "Advisory only: keeps existing conflict, shared-input, signed-head, tree-state, Required CI, and Canary checks.",
)


class AdvisoryError(RuntimeError):
    """Git, manifest, or infrastructure failure leaving the advisory result unknown."""


class _CheckCancelled(BaseException):
    def __init__(self, signum: int) -> None:
        super().__init__(signum)
        self.signum = signum


def _is_rebase_shared_input(rel_path: str) -> bool:
    return rel_path in REBASE_SHARED_INPUTS or any(
        rel_path.startswith(p) for p in REBASE_SHARED_INPUTS if p.endswith("/")
    )


def _is_ci_env() -> bool:
    return any(os.environ.get(k, "").strip().lower() not in ("", "0", "false", "no") for k in ("GITHUB_ACTIONS", "CI"))


def _git(root: Path, *args: str, check: bool = True, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(
        ["git", "--no-optional-locks", "-c", "core.quotepath=false", "-C", str(root), *args],
        capture_output=True, text=True, encoding="utf-8", errors="replace", env=env,
    )
    if check and proc.returncode != 0:
        raise AdvisoryError(f"git {' '.join(args[:3])} failed (exit {proc.returncode}): {(proc.stderr or proc.stdout).strip()}")
    return proc


def _resolve_oid(root: Path, rev: str, kind: str = "commit") -> str | None:
    proc = _git(root, "rev-parse", "--verify", "--quiet", f"{rev}^{{{kind}}}", check=False)
    return proc.stdout.strip() if proc.returncode == 0 and proc.stdout.strip() else None


def _is_ancestor(root: Path, ancestor: str, descendant: str) -> bool:
    proc = _git(root, "merge-base", "--is-ancestor", ancestor, descendant, check=False)
    if proc.returncode in (0, 1):
        return proc.returncode == 0
    raise AdvisoryError(f"git merge-base --is-ancestor failed: {(proc.stderr or proc.stdout).strip()}")


def _merge_tree(root: Path, target_oid: str, head_oid: str, *, merge_base_oid: str | None = None) -> tuple[str | None, list[str]]:
    args = ["merge-tree", "--write-tree", *([f"--merge-base={merge_base_oid}"] if merge_base_oid else []), target_oid, head_oid]
    proc = _git(root, *args, check=False)
    if proc.returncode == 0:
        tree = next((line.strip() for line in proc.stdout.splitlines() if line.strip()), "")
        if not tree:
            raise AdvisoryError("git merge-tree returned empty output")
        return tree, []
    if proc.returncode == 1:
        lines = proc.stdout.splitlines()
        conflicts = sorted({line.split("\t", 1)[1] for line in lines[1:] if line.strip() and "\t" in line})
        return None, conflicts or [line.strip() for line in lines if "CONFLICT" in line]
    raise AdvisoryError(f"git merge-tree failed (exit {proc.returncode}): {(proc.stderr or proc.stdout).strip()}")


def _is_remote_target(root: Path, target: str) -> bool:
    if "/" not in target or not target.split("/", 1)[1]:
        return False
    return target.split("/", 1)[0] in {r.strip() for r in _git(root, "remote").stdout.splitlines() if r.strip()}


def _fetch_target(root: Path, target: str) -> None:
    if _is_remote_target(root, target):
        remote, branch = target.split("/", 1)
        _git(root, "fetch", "--no-tags", remote, branch)


def _changed_files(root: Path, base_oid: str, tip_oid: str) -> list[str]:
    if base_oid == tip_oid:
        return []
    out = _git(root, "diff", "--no-ext-diff", "--no-renames", "--name-only", "-z", base_oid, tip_oid).stdout
    return sorted({p for p in out.split("\0") if p})


def _show_blob(root: Path, rev: str, rel_path: str) -> str:
    return _git(root, "show", f"{rev}:{rel_path}").stdout


def load_workspace_packages(root: Path, tree_oid: str) -> tuple[dict[str, dict[str, Any]], set[str]]:
    """Load Cargo workspace package ownership, targets, and features directly from `tree_oid`."""
    tree_paths = {p for p in _git(root, "ls-tree", "-r", "--name-only", "-z", tree_oid).stdout.split("\0") if p}
    if "Cargo.toml" not in tree_paths:
        return {}, tree_paths
    try:
        root_doc = tomllib.loads(_show_blob(root, tree_oid, "Cargo.toml"))
    except tomllib.TOMLDecodeError as exc:
        raise AdvisoryError(f"failed to parse root Cargo.toml: {exc}") from exc

    ws = root_doc.get("workspace")
    members = [str(m).strip("/") for m in ws["members"] if isinstance(m, str) and m.strip("/")] if isinstance(ws, dict) and isinstance(ws.get("members"), list) else []
    if isinstance(root_doc.get("package"), dict):
        members.append(".")

    raw: dict[str, dict[str, Any]] = {}
    for member in sorted(set(members)):
        manifest_path = "Cargo.toml" if member == "." else f"{member}/Cargo.toml"
        if manifest_path not in tree_paths:
            continue
        try:
            doc = tomllib.loads(_show_blob(root, tree_oid, manifest_path))
        except tomllib.TOMLDecodeError as exc:
            raise AdvisoryError(f"failed to parse {manifest_path}: {exc}") from exc
        pkg = doc.get("package")
        if not isinstance(pkg, dict) or not isinstance(pkg.get("name"), str):
            continue
        deps = {
            spec["package"] if isinstance(spec, dict) and isinstance(spec.get("package"), str) else k
            for sec in (doc.get("dependencies"), doc.get("dev-dependencies"), doc.get("build-dependencies"))
            if isinstance(sec, dict)
            for k, spec in sec.items()
        }
        prefix = "" if member == "." else f"{member}/"
        req_feats_by_path: dict[str, tuple[str, ...]] = {}
        for section, default_dir in (("test", "tests"), ("bench", "benches"), ("example", "examples"), ("bin", "src/bin")):
            for entry in doc.get(section, []):
                if isinstance(entry, dict) and isinstance(entry.get("name"), str) and isinstance(entry.get("required-features"), list):
                    tpath = entry["path"].lstrip("./") if isinstance(entry.get("path"), str) else f"{default_dir}/{entry['name']}.rs"
                    req_feats_by_path[tpath] = tuple(str(f) for f in entry["required-features"] if isinstance(f, str))
        raw[pkg["name"]] = {
            "dir": Path(member),
            "features": frozenset(doc.get("features", {}).keys()) if isinstance(doc.get("features"), dict) else frozenset(),
            "deps": deps,
            "test_targets": {
                (e["path"].lstrip("./") if isinstance(e.get("path"), str) else f"tests/{e['name']}.rs"): e["name"]
                for e in doc.get("test", []) if isinstance(e, dict) and isinstance(e.get("name"), str)
            },
            "required_features": req_feats_by_path,
            "autotests": bool(pkg.get("autotests", True)),
            "has_lib": isinstance(doc.get("lib"), dict) or (bool(pkg.get("autolib", True)) and f"{prefix}src/lib.rs" in tree_paths),
            "has_bins": (isinstance(doc.get("bin"), list) and bool(doc["bin"])) or (
                bool(pkg.get("autobins", True))
                and (f"{prefix}src/main.rs" in tree_paths or any(p.startswith(f"{prefix}src/bin/") and p.endswith(".rs") for p in tree_paths))
            ),
        }
    known = set(raw)
    for info in raw.values():
        info["deps"] = frozenset(info["deps"] & known)
    return raw, tree_paths


def owner_package(rel_path: str, packages: dict[str, dict[str, Any]]) -> str | None:
    path = Path(rel_path)
    matches = [
        (0 if info["dir"] == Path(".") else len(info["dir"].parts), name)
        for name, info in packages.items()
        if info["dir"] == Path(".") or info["dir"] in (path, *path.parents)
    ]
    return max(matches)[1] if matches else None


def resolve_provenance(
    root: Path, *, target_oid: str, head_ref: str, head_oid: str, head_tree_oid: str,
    git_merge_base: str, verified_base_arg: str | None, state_dir: Path | None,
) -> dict[str, Any]:
    """Resolve the last confirmed compilation merge-base without silently trusting a rebased tip."""
    def _prov(status: str, kind: str, vb: str | None, reason: str) -> dict[str, Any]:
        return {"status": status, "kind": kind, "verified_base_oid": vb, "reason": reason}

    if verified_base_arg is not None:
        vb = _resolve_oid(root, verified_base_arg)
        if vb is None:
            return _prov("incomplete", "invalid", None, f"could not resolve --verified-base {verified_base_arg!r}")
        if not (_is_ancestor(root, vb, target_oid) and _is_ancestor(root, vb, head_oid)):
            return _prov("incomplete", "invalid", None, f"--verified-base {vb[:12]} is not a common ancestor of target and head")
        return _prov("confirmed", "explicit_verified_base", vb, f"caller supplied --verified-base {vb[:12]}")

    if head_ref != "HEAD" and state_dir is None:
        return _prov("unavailable", "unavailable", None, "inspecting non-HEAD commit without --verified-base or --state-dir")

    try:
        task_id, resolved_state, _ = verify_plan._resolve_task_context(root, state_dir=state_dir)
    except ValueError as exc:
        return _prov("incomplete", "incomplete", None, f"invalid verify_plan scope: {exc}")

    saved_steps, saved_fps, saved_plan = verify_plan._saved_plan_evaluation(resolved_state, task_id)
    if saved_plan is None:
        return _prov("unavailable", "unavailable", None, "no verify_plan.py plan.json found; pass --verified-base <sha>")

    snap = saved_plan.get("snapshot")
    if not isinstance(snap, dict) or snap.get("working_tree_dirty") is not False:
        return _prov("incomplete", "incomplete", None, "verify_plan.py snapshot is missing or dirty")
    saved_base, saved_head, saved_tree = snap.get("merge_base_oid"), snap.get("head_oid"), snap.get("head_tree_oid")
    if not all(isinstance(v, str) and v for v in (saved_base, saved_head, saved_tree)):
        return _prov("incomplete", "incomplete", None, "verify_plan.py snapshot is missing commit/tree identifiers")

    dep_step = next((s for s in saved_steps if s.get("step_id") == "dependents-nextest"), None)
    if dep_step is None:
        if saved_plan.get("raw_changed_crates") == [] and saved_tree == head_tree_oid and saved_base == git_merge_base:
            return _prov("confirmed", "verify_plan_non_rust", saved_base, "confirmed clean non-crate verify_plan.py snapshot")
        return _prov("incomplete", "incomplete", None, "verify_plan.py has no confirmed dependents-nextest step (fmt-check alone is not compilation proof)")

    dep_fp = saved_fps.get("dependents-nextest")
    ok, step_reason, rec = (
        verify_plan.can_resume_step(state_dir=resolved_state, task_id=task_id, step=dep_step, expected_fingerprint=dep_fp)
        if dep_fp else (False, "missing step fingerprint", None)
    )
    if not ok or rec is None or rec.get("working_tree_dirty") is not False or rec.get("merge_base_oid") != saved_base or rec.get("head_tree_oid") != saved_tree:
        return _prov("incomplete", "incomplete", None, f"verify_plan.py dependents-nextest is not confirmed clean ({step_reason})")
    if _resolve_oid(root, saved_base) != saved_base or not (_is_ancestor(root, saved_base, target_oid) and _is_ancestor(root, saved_base, head_oid)):
        return _prov("incomplete", "incomplete", None, f"verified base {saved_base[:12]} is not a common ancestor of target and head")

    if saved_base == git_merge_base:
        if saved_tree == head_tree_oid:
            return _prov("confirmed", "verify_plan_exact_tree", saved_base, f"confirmed clean dependents-nextest at {saved_base[:12]}")
        return _prov("incomplete", "incomplete", None, f"HEAD tree {head_tree_oid[:12]} changed after verified tree {saved_tree[:12]}")

    if _resolve_oid(root, saved_head) != saved_head or _resolve_oid(root, saved_head, "tree") != saved_tree:
        return _prov("incomplete", "incomplete", None, f"prior verified commit {saved_head[:12]} unavailable; pass --verified-base {saved_base[:12]} if rebase was clean")
    rebased_tree, conflicts = _merge_tree(root, git_merge_base, saved_head, merge_base_oid=saved_base)
    if rebased_tree == head_tree_oid and not conflicts:
        return _prov("confirmed", "verify_plan_clean_rebase", saved_base, f"confirmed clean rebase onto {git_merge_base[:12]} from verified base {saved_base[:12]}")
    return _prov("incomplete", "incomplete", None, "HEAD tree differs from a clean rebase of the verified tree; re-verify or pass --verified-base")


def _scan_touched_decls(root: Path, base_oid: str, tip_oid: str, overlap_files: list[str], fn_cache: dict[tuple[str, str], list[tuple[str, int, int]]]) -> dict[str, set[tuple[str, int]]]:
    if not overlap_files or base_oid == tip_oid:
        return {}
    diff = _git(
        root, "diff", "--no-ext-diff", "--no-renames", "--no-color", "--no-textconv",
        "--src-prefix=a/", "--dst-prefix=b/", "-U0", base_oid, tip_oid, "--", *overlap_files,
    ).stdout
    touched: dict[str, set[tuple[str, int]]] = collections.defaultdict(set)
    before: str | None = None
    in_header = False
    for line in diff.splitlines():
        if line.startswith("diff --git "):
            before = None
            in_header = True
        elif in_header and line.startswith("--- "):
            before = line[4:]
        elif line.startswith("@@ "):
            in_header = False
            if not (before and before.startswith("a/")):
                continue
            m = HUNK_RE.match(line)
            if not m:
                continue
            start, count, rel_path = int(m.group(1)), int(m.group(2)) if m.group(2) is not None else 1, before[2:]
            key = (base_oid, rel_path)
            if key not in fn_cache:
                src = _show_blob(root, base_oid, rel_path)
                starts = [0] + [nl.end() for nl in re.finditer("\n", src)]
                fn_cache[key] = [(fm.group(1), bisect_right(starts, fm.start()), bisect_right(starts, fm.end() - 1)) for fm in FN_DECL_RE.finditer(src)]
            for name, fn_start, fn_end in fn_cache[key]:
                if (count > 0 and fn_start <= start + count - 1 and fn_end >= start) or (count == 0 and fn_start <= start < fn_end):
                    touched[name].add((rel_path, fn_start))
    return touched


def _scan_added_calls(root: Path, base_oid: str, tip_oid: str, crate_dirs: list[str], packages: dict[str, dict[str, Any]], allowed_crates: set[str]) -> dict[str, set[tuple[str, int]]]:
    if not crate_dirs or base_oid == tip_oid:
        return {}
    diff = _git(
        root, "diff", "--no-ext-diff", "--no-renames", "--no-color", "--no-textconv",
        "--src-prefix=a/", "--dst-prefix=b/", "-U0", base_oid, tip_oid, "--", *(crate_dirs or ["."]),
    ).stdout
    calls: dict[str, set[tuple[str, int]]] = collections.defaultdict(set)
    after_path, in_scope, in_header, new_line = None, False, False, 0
    for line in diff.splitlines():
        if line.startswith("diff --git "):
            after_path, in_scope, in_header = None, False, True
        elif in_header and line.startswith("+++ "):
            raw = line[4:]
            after_path = raw[2:] if raw.startswith("b/") and raw.endswith(".rs") else None
            in_scope = bool(after_path and owner_package(after_path, packages) in allowed_crates)
        elif line.startswith("@@ "):
            in_header = False
            m = HUNK_RE.match(line)
            new_line = int(m.group(3)) if m else 0
        elif not in_header and in_scope and after_path and line.startswith("+"):
            body = line[1:]
            for m in CALL_RE.finditer(body):
                name = m.group(1)
                if name not in RUST_KEYWORDS and not FN_PREFIX_RE.search(body[: m.start()]):
                    calls[name].add((after_path, new_line))
            new_line += 1
    return calls


def screen_narrow_hits(
    root: Path, *, master_base: str, target_oid: str, pr_base: str, head_oid: str,
    packages: dict[str, dict[str, Any]], master_files: list[str], pr_files: list[str],
) -> tuple[list[str], list[dict[str, Any]]]:
    overlap_rs = sorted(
        {p for p in master_files if p.endswith(".rs") and owner_package(p, packages)}
        & {p for p in pr_files if p.endswith(".rs") and owner_package(p, packages)}
    )
    if not overlap_rs:
        return [], []
    overlap_crates = {pkg for p in overlap_rs if (pkg := owner_package(p, packages))}
    crate_dirs = sorted({packages[c]["dir"].as_posix() for c in overlap_crates})
    fn_cache: dict[tuple[str, str], list[tuple[str, int, int]]] = {}
    master_decls = _scan_touched_decls(root, master_base, target_oid, overlap_rs, fn_cache)
    pr_decls = _scan_touched_decls(root, pr_base, head_oid, overlap_rs, fn_cache)
    pr_calls = _scan_added_calls(root, pr_base, head_oid, crate_dirs, packages, overlap_crates) if master_decls else {}
    master_calls = _scan_added_calls(root, master_base, target_oid, crate_dirs, packages, overlap_crates) if pr_decls else {}
    hits = [
        {
            "direction": direction, "crate": crate, "symbol": symbol,
            "declaration_path": decl_path, "declaration_line": decl_line,
            "caller_path": call_path, "caller_line": call_line, "common_name": symbol in COMMON_NAMES,
        }
        for direction, decls, calls in (("master_decl_pr_call", master_decls, pr_calls), ("pr_decl_master_call", pr_decls, master_calls))
        for symbol in sorted(decls.keys() & calls.keys())
        for decl_path, decl_line in sorted(decls[symbol])
        if (crate := owner_package(decl_path, packages))
        for call_path, call_line in sorted(calls[symbol])
        if owner_package(call_path, packages) == crate
    ]
    return overlap_rs, hits


def _classify_site(root: Path, tree_oid: str, rel_path: str, line_no: int, pkg: dict[str, Any]) -> tuple[bool, str | None, bool]:
    rel = Path(rel_path) if pkg["dir"] == Path(".") else Path(rel_path).relative_to(pkg["dir"])
    if rel.as_posix() in pkg["test_targets"]:
        return False, pkg["test_targets"][rel.as_posix()], False
    for target_path, target_name in pkg["test_targets"].items():
        if target_path.endswith("/main.rs") and Path(target_path).parent in rel.parents:
            return False, target_name, False
    if rel.parts and rel.parts[0] in ("benches", "examples"):
        return False, None, True
    if rel.parts and rel.parts[0] == "tests":
        return (False, Path(rel.parts[1]).stem, False) if (pkg["autotests"] and len(rel.parts) == 2 and rel.parts[1].endswith(".rs")) else (True, None, False)
    if "tests" in [p.lower() for p in rel.parts] or rel.stem.lower() == "tests" or rel.stem.lower().endswith("_tests"):
        return True, None, False
    prefix = "\n".join(_show_blob(root, tree_oid, rel_path).splitlines()[: max(line_no, 1)])
    return bool(TEST_MARKER_RE.search(prefix)), None, False


def build_check_plans(
    root: Path, *, tree_oid: str, tree_paths: set[str], packages: dict[str, dict[str, Any]],
    hits: list[dict[str, Any]], master_base: str, target_oid: str, pr_base: str, head_oid: str,
) -> list[dict[str, Any]]:
    by_crate: dict[str, list[dict[str, Any]]] = collections.defaultdict(list)
    for hit in hits:
        by_crate[hit["crate"]].append(hit)
    if not by_crate:
        return []
    just_features: list[str] = []
    if "Justfile" in tree_paths:
        m = JUST_TEST_FEATURES_RE.search(_show_blob(root, tree_oid, "Justfile"))
        if m:
            just_features = [f for f in m.group(1).split(",") if f]
    deps_map = {name: set(info["deps"]) for name, info in packages.items()}
    plans: list[dict[str, Any]] = []
    for crate in sorted(by_crate):
        pkg, crate_hits = packages[crate], by_crate[crate]
        needs_unit_tests = needs_all = False
        int_targets: set[str] = set()
        ref_feats: set[str] = set()
        for h in crate_hits:
            decl_rev, call_rev = (master_base, head_oid) if h["direction"] == "master_decl_pr_call" else (pr_base, target_oid)
            for rev, path, line_no in ((decl_rev, h["declaration_path"], h["declaration_line"]), (call_rev, h["caller_path"], h["caller_line"])):
                u, it, a = _classify_site(root, rev, path, line_no, pkg)
                needs_unit_tests |= u
                needs_all |= a
                if it:
                    int_targets.add(it)
                rel_posix = (Path(path) if pkg["dir"] == Path(".") else Path(path).relative_to(pkg["dir"])).as_posix()
                for target_path, req_feats in pkg["required_features"].items():
                    if rel_posix == target_path or (target_path.endswith("/main.rs") and Path(target_path).parent in Path(rel_posix).parents):
                        ref_feats.update(f"{crate}/{f}" for f in req_feats if f in pkg["features"])
                blob_rev = tree_oid if path in tree_paths else rev
                ref_feats.update(f"{crate}/{f}" for f in FEATURE_CFG_RE.findall(_show_blob(root, blob_rev, path)) if f in pkg["features"])
        tests_in_scope = needs_unit_tests or bool(int_targets)
        features = dependents_nextest._kept_features([crate], deps_map, just_features, full=True) if (tests_in_scope and just_features) else []
        features.extend(f for f in sorted(ref_feats) if f not in features)
        base_flags = (["--lib"] if pkg["has_lib"] else []) + (["--bins"] if pkg["has_bins"] else [])
        cmd = ["cargo", "check", "--locked", "-p", crate]
        if needs_all or (not base_flags and not tests_in_scope):
            cmd.append("--all-targets")
            reason = "bench/example or targetless package (--all-targets)"
        elif needs_unit_tests:
            cmd.extend([*base_flags, "--tests"])
            reason = "unit-test or unmapped test site (--tests)"
        elif int_targets:
            cmd.extend([*base_flags, *(arg for t in sorted(int_targets) for arg in ("--test", t))])
            reason = f"integration test target(s): {', '.join(sorted(int_targets))}"
        else:
            cmd.extend(base_flags)
            reason = "non-test src/ sites only"
        if features:
            cmd.extend(["--features", ",".join(features)])
        plans.append({"crate": crate, "command": cmd, "command_shell": shlex.join(cmd), "common_name_only": all(h["common_name"] for h in crate_hits), "reason": reason})
    return plans


def _pick_same_volume_tmp(root: Path) -> Path:
    """Place ephemeral checkouts/targets on the checkout's volume (e.g. RAID, never off-volume /tmp)."""
    root_resolved = root.resolve()
    root_dev = os.stat(root_resolved).st_dev
    override = os.environ.get("MDK_ADVISORY_TMPDIR", "").strip()
    if override:
        base = Path(override).expanduser().resolve()
        try:
            base.mkdir(parents=True, exist_ok=True)
            st = os.stat(base)
        except OSError as exc:
            raise AdvisoryError(f"MDK_ADVISORY_TMPDIR {base} is unusable: {exc}") from exc
        if st.st_dev != root_dev or not os.access(base, os.W_OK):
            raise AdvisoryError(f"MDK_ADVISORY_TMPDIR {base} must be writable and on the same volume as {root_resolved}")
        return base
    for candidate in (Path(tempfile.gettempdir()).resolve(), root_resolved.parent):
        with suppress(OSError):
            if candidate.is_dir() and os.stat(candidate).st_dev == root_dev and os.access(candidate, os.W_OK):
                return candidate
    raise AdvisoryError(
        f"no writable same-volume temp directory found for {root_resolved}; "
        "set MDK_ADVISORY_TMPDIR to a writable directory on the checkout's volume"
    )


def _run_isolated(cmd: list[str], *, cwd: Path, env: dict[str, str]) -> dict[str, Any]:
    sighup = getattr(signal, "SIGHUP", None)
    handled = [signal.SIGTERM, signal.SIGINT] + ([sighup] if sighup and signal.getsignal(sighup) != signal.SIG_IGN else [])
    prev = {s: signal.signal(s, lambda sig, _f: (_ for _ in ()).throw(_CheckCancelled(sig))) for s in handled}
    proc: subprocess.Popen[str] | None = None
    t0, timed_out, cancelled_sig, output, rc = time.monotonic(), False, None, "", 2
    try:
        proc = subprocess.Popen(cmd, cwd=cwd, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, encoding="utf-8", errors="replace", start_new_session=True)
        try:
            output, _ = proc.communicate(timeout=CHECK_TIMEOUT_SECS)
            rc = proc.returncode if proc.returncode is not None else 1
        except subprocess.TimeoutExpired:
            timed_out, rc = True, 124
            for s in handled:
                signal.signal(s, signal.SIG_IGN)
            with_verify_lock._stop_process_group(proc, proc.pid, signal.SIGTERM, grace_secs=5.0)
            with suppress(Exception):
                output, _ = proc.communicate(timeout=2.0)
    except _CheckCancelled as exc:
        cancelled_sig, rc = exc.signum, 128 + exc.signum
        for s in handled:
            signal.signal(s, signal.SIG_IGN)
        if proc is not None:
            with_verify_lock._stop_process_group(proc, proc.pid, signal.SIGTERM if (sighup and exc.signum == sighup) else exc.signum, grace_secs=5.0)
    except OSError as exc:
        output, rc = f"failed to launch {cmd[0]}: {exc}", 127
    finally:
        for s, handler in prev.items():
            signal.signal(s, handler)
    lines = output.splitlines()
    excerpt = output.strip() if len(lines) <= 40 else "\n".join(["... (truncated)", *lines[-40:]]).strip()
    return {"command": cmd, "exit_code": rc, "elapsed_secs": round(time.monotonic() - t0, 2), "timed_out": timed_out, "cancelled_signal": cancelled_sig, "output_excerpt": excerpt}


def run_targeted_checks(root: Path, *, tree_oid: str, plans: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], bool, str | None]:
    """Materialize `tree_oid` into a private 0o700 checkout/target on the same volume and run `cargo check --locked`."""
    work_root: Path | None = None
    results: list[dict[str, Any]] = []
    infra_error: str | None = None
    cleanup_ok = True
    try:
        work_root = Path(tempfile.mkdtemp(prefix=".mdk-pre-merge-advisory-", dir=str(_pick_same_volume_tmp(root)))).resolve()
        os.chmod(work_root, 0o700)
        src_dir, target_dir, build_dir = (work_root / "src").resolve(), (work_root / "target").resolve(), (work_root / "build").resolve()
        for d in (src_dir, target_dir, build_dir):
            d.mkdir(mode=0o700, parents=True, exist_ok=True)
            os.chmod(d, 0o700)
        index_file = (work_root / "git-index").resolve()
        git_env = {**os.environ, "GIT_INDEX_FILE": str(index_file)}
        try:
            _git(root, "read-tree", tree_oid, env=git_env)
            _git(root, "checkout-index", "--all", f"--prefix={src_dir}{os.sep}", env=git_env)
        finally:
            with suppress(OSError):
                index_file.unlink()
        env = {**os.environ, "CARGO_TARGET_DIR": str(target_dir), "CARGO_BUILD_BUILD_DIR": str(build_dir)}
        env.pop("MARMOT_C_PREBUILT_GENERATED_DIR", None)
        for plan in plans:
            res = _run_isolated(plan["command"], cwd=src_dir, env=env)
            res["crate"] = plan["crate"]
            results.append(res)
            if res["cancelled_signal"] is not None:
                infra_error = f"cancelled by signal {res['cancelled_signal']}"
                break
            if res["timed_out"]:
                infra_error = f"timed out after {CHECK_TIMEOUT_SECS:.0f}s for `{plan['crate']}`"
                break
            if res["exit_code"] == 127:
                infra_error = res["output_excerpt"]
                break
    except Exception as exc:  # noqa: BLE001 - report infra failures as advisory unknown
        infra_error = str(exc)
    finally:
        if work_root is not None:
            try:
                shutil.rmtree(work_root)
            except OSError:
                cleanup_ok = False
    return results, cleanup_ok, infra_error


def evaluate_pre_merge(
    root: Path, *, target: str = "origin/master", head: str = "HEAD", verified_base: str | None = None,
    fetch: bool = False, state_dir: Path | None = None, run_check: bool = False, crates: list[str] | None = None,
) -> tuple[dict[str, Any], int]:
    warnings: list[str] = []
    if run_check and _is_ci_env():
        return {"status": "error", "advisory_only": True, "error": "refusing `--run-check` inside CI/GITHUB_ACTIONS", "limitations": list(LIMITATIONS)}, 2
    try:
        if fetch:
            _fetch_target(root, target)
        target_oid, head_oid, head_tree_oid = _resolve_oid(root, target), _resolve_oid(root, head), _resolve_oid(root, head, "tree")
        if not target_oid or not head_oid or not head_tree_oid:
            raise AdvisoryError(f"could not resolve target {target!r} or head {head!r}")
        git_merge_base = _git(root, "merge-base", target_oid, head_oid).stdout.strip()
        if head == "HEAD" and _git(root, "status", "--porcelain=v1", "--untracked-files=normal").stdout.strip():
            warnings.append("working tree has uncommitted changes; merge-tree inspects committed HEAD only")
        merge_tree_oid, conflicts = _merge_tree(root, target_oid, head_oid)
        prov = resolve_provenance(
            root, target_oid=target_oid, head_ref=head, head_oid=head_oid, head_tree_oid=head_tree_oid,
            git_merge_base=git_merge_base, verified_base_arg=verified_base, state_dir=state_dir,
        )
        report: dict[str, Any] = {
            "advisory_only": True, "target": target, "target_oid": target_oid, "head": head, "head_oid": head_oid,
            "git_merge_base_oid": git_merge_base, "merge_tree_oid": merge_tree_oid, "provenance": prov,
            "shared_inputs_changed": [], "shared_inputs_rebased": [], "overlap_rust_files": [], "hits": [],
            "check_plans": [], "check_results": [], "stale": False, "warnings": warnings, "limitations": list(LIMITATIONS),
        }
        if conflicts or merge_tree_oid is None:
            return {**report, "status": "conflict", "conflicts": conflicts, "next_action": "Textual conflict against target; rebase and redo verification/review."}, 1
        if verified_base is not None and prov["status"] != "confirmed":
            return {**report, "status": "error", "error": prov["reason"], "next_action": "Pass a valid --verified-base common ancestor."}, 2
        if prov["status"] == "confirmed" and prov["verified_base_oid"] == target_oid:
            return {**report, "status": "no_drift", "next_action": "No master drift since verified base; proceed with existing step 7 checks."}, 0

        pr_files = _changed_files(root, git_merge_base, head_oid)
        packages, tree_paths = load_workspace_packages(root, merge_tree_oid)
        if not any(p.endswith(".rs") and owner_package(p, packages) for p in pr_files) and not any(_is_rebase_shared_input(p) for p in pr_files):
            return {**report, "status": "no_rust_changes", "next_action": "PR touches no workspace Rust files or shared build inputs."}, 0

        master_base = prov["verified_base_oid"] if prov["status"] == "confirmed" and prov["verified_base_oid"] else git_merge_base
        master_files = _changed_files(root, master_base, target_oid)
        post_base_files = _changed_files(root, git_merge_base, target_oid) if master_base != git_merge_base else master_files
        pre_base_files = _changed_files(root, master_base, git_merge_base) if master_base != git_merge_base else []
        shared_after = sorted(p for p in post_base_files if _is_rebase_shared_input(p))
        shared_before = sorted(p for p in pre_base_files if _is_rebase_shared_input(p))
        overlap_rs, hits = screen_narrow_hits(
            root, master_base=master_base, target_oid=target_oid, pr_base=git_merge_base, head_oid=head_oid,
            packages=packages, master_files=master_files, pr_files=pr_files,
        )
        plans = build_check_plans(
            root, tree_oid=merge_tree_oid, tree_paths=tree_paths, packages=packages, hits=hits,
            master_base=master_base, target_oid=target_oid, pr_base=git_merge_base, head_oid=head_oid,
        )
        report.update(
            shared_inputs_changed=shared_after, shared_inputs_rebased=shared_before,
            overlap_rust_files=overlap_rs, hits=hits, check_plans=plans,
        )
        if prov["status"] != "confirmed":
            warnings.append(f"provenance is {prov['status']} ({prov['reason']}); pre-rebase drift cannot be ruled out")
        if shared_after:
            warnings.append(f"shared build inputs changed after current merge-base ({', '.join(shared_after)}); existing shared-input rebase rule applies")
        if shared_before:
            warnings.append(
                f"shared build inputs changed before current merge-base ({', '.join(shared_before)}); "
                "branch already includes them after rebase — re-verify under land-change.md §3 without rebasing again"
            )

        if run_check and plans:
            selected = plans
            if crates:
                if unknown := sorted(set(crates) - set(packages)):
                    raise AdvisoryError(f"unknown workspace crate(s): {', '.join(unknown)}")
                selected = [p for p in plans if p["crate"] in set(crates)]
                if not selected:
                    raise AdvisoryError(f"none of --crate ({', '.join(crates)}) matched advisory hits")
            results, cleanup_ok, infra_error = run_targeted_checks(root, tree_oid=merge_tree_oid, plans=selected)
            report["check_results"] = results
            if not cleanup_ok:
                warnings.append("failed to remove ephemeral checkout directory cleanly")
            if infra_error:
                return {**report, "status": "error", "error": infra_error, "next_action": "Targeted check hit infra error; advisory result unknown."}, 2
            if fetch:
                _fetch_target(root, target)
            post_target, post_head = _resolve_oid(root, target), _resolve_oid(root, head)
            if not post_target or not post_head:
                raise AdvisoryError("could not re-resolve target or head after targeted check")
            if post_target != target_oid or post_head != head_oid:
                warnings.append(f"refs moved: target {target_oid[:12]}->{post_target[:12]}, head {head_oid[:12]}->{post_head[:12]}")
                return {**report, "status": "stale", "stale": True, "next_action": "Target or head moved during check; re-run against updated refs."}, 2
            if failed := [r["crate"] for r in results if r["exit_code"] != 0]:
                return {**report, "status": "check_failed", "next_action": f"Prospective merge failed `cargo check` for {', '.join(failed)}; investigate before landing."}, 1
            unchecked = [p["crate"] for p in plans if p not in selected]
            if unchecked:
                report["unchecked_crates"] = unchecked
            if shared_after:
                return {**report, "status": "shared_inputs_changed", "next_action": "Targeted check passed, but new shared build inputs landed after merge-base; follow existing rebase rule."}, 0
            if shared_before:
                return {**report, "status": "shared_inputs_reverify", "next_action": "Targeted check passed, but rebase absorbed shared build-input changes since verification; re-verify under land-change.md §3 without rebasing again."}, 0
            if prov["status"] != "confirmed":
                return {**report, "status": "incomplete", "next_action": "Targeted check passed for post-base hits, but provenance was incomplete; pass --verified-base <sha>."}, 0
            if unchecked:
                checked_names = ", ".join(p["crate"] for p in selected)
                return {**report, "status": "check_passed", "next_action": f"Targeted check passed for {checked_names}; unchecked hit crate(s) remain: {', '.join(unchecked)}."}, 0
            return {**report, "status": "check_passed", "next_action": "Targeted prospective-merge check passed and refs stayed unchanged."}, 0

        if shared_after:
            return {**report, "status": "shared_inputs_changed", "next_action": "Shared build inputs changed after current merge-base; follow existing rebase and re-verification rule."}, 0
        if hits:
            cmd = ["python3", "scripts/pre_merge_advisory.py", "--run-check"]
            if _is_remote_target(root, target):
                cmd.append("--fetch")
            for flag, val, default in (("--target", target, "origin/master"), ("--head", head, "HEAD"), ("--verified-base", verified_base, None), ("--state-dir", str(state_dir) if state_dir else None, None)):
                if val and val != default:
                    cmd.extend([flag, val])
            suggested = shlex.join(cmd)
            hit_crates = ", ".join(sorted({h["crate"] for h in hits}))
            reverify_note = " (also re-verify rebased shared build-input changes without rebasing again)" if shared_before else ""
            action = (
                f"Common-name-only hit(s) in {hit_crates}; inspect sites before compiling heavy crates{reverify_note}."
                if all(h["common_name"] for h in hits)
                else f"Potential signature/caller break in {hit_crates}; inspect or run `{suggested}`{reverify_note}."
            )
            return {**report, "status": "advisory_hit", "suggested_command": suggested, "next_action": action}, 0
        if shared_before:
            return {**report, "status": "shared_inputs_reverify", "next_action": "Rebase already absorbed shared build-input changes since verification; re-verify under land-change.md §3 without rebasing again."}, 0
        if prov["status"] != "confirmed":
            return {**report, "status": "incomplete", "next_action": "Provenance unavailable/incomplete (not verified); pass --verified-base <sha> or follow existing rules."}, 0
        return {**report, "status": "no_hits", "next_action": "No shared-input drift or narrow signature/caller hit; proceed with existing step 7 checks."}, 0
    except AdvisoryError as exc:
        return {"status": "error", "advisory_only": True, "error": str(exc), "warnings": warnings, "limitations": list(LIMITATIONS)}, 2


def format_report(report: dict[str, Any]) -> str:
    lines = [f"pre-merge-advisory [advisory-only]: STATUS={report.get('status', 'unknown')}"]
    if "target_oid" in report:
        lines.append(f"  target={report['target']} ({report['target_oid'][:12]}) | head={report['head']} ({report['head_oid'][:12]}) | merge-base={report['git_merge_base_oid'][:12]}")
    if isinstance(prov := report.get("provenance"), dict):
        vb = prov["verified_base_oid"][:12] if prov.get("verified_base_oid") else "none"
        lines.append(f"  provenance={prov['status']} ({prov['kind']}, verified-base={vb}): {prov['reason']}")
    if report.get("error"):
        lines.append(f"  error: {report['error']}")
    lines.extend(f"  warning: {w}" for w in report.get("warnings", []))
    if report.get("conflicts"):
        lines.append(f"  conflicts: {', '.join(report['conflicts'])}")
    if report.get("shared_inputs_changed"):
        lines.append(f"  shared build inputs changed (after merge-base): {', '.join(report['shared_inputs_changed'])}")
    if report.get("shared_inputs_rebased"):
        lines.append(f"  shared build inputs absorbed by rebase (before merge-base): {', '.join(report['shared_inputs_rebased'])}")
    if hits := report.get("hits"):
        lines.append(f"  candidate hits ({len(hits)}; text heuristic, not proof):")
        for h in hits:
            arrow = "master decl -> PR call" if h["direction"] == "master_decl_pr_call" else "PR decl -> master call"
            tag = " [common-name collision risk]" if h["common_name"] else ""
            lines.append(f"    - [{h['crate']}] `{h['symbol']}` ({arrow}){tag}: {h['declaration_path']}:{h['declaration_line']} <-> {h['caller_path']}:{h['caller_line']}")
    if report.get("check_plans") and not report.get("check_results"):
        for p in report["check_plans"]:
            heavy = " [heavy crate — inspect common-name hit first]" if (p["crate"] in HEAVY_CRATES and p["common_name_only"]) else ""
            lines.append(f"  plan [{p['crate']}]: `{p['command_shell']}` ({p['reason']}){heavy}")
        if report.get("suggested_command"):
            lines.append(f"  run isolated check: `{report['suggested_command']}`")
    for r in report.get("check_results", []):
        verdict = "PASS" if r["exit_code"] == 0 else f"FAIL (exit {r['exit_code']})"
        lines.append(f"  check [{r['crate']}]: {verdict} in {r['elapsed_secs']}s (`{shlex.join(r['command'])}`)")
        if r["exit_code"] != 0 and r.get("output_excerpt"):
            lines.extend(f"    | {line}" for line in r["output_excerpt"].splitlines())
    if report.get("next_action"):
        lines.append(f"  next: {report['next_action']}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Advisory local pre-merge screen for clean-merge build breaks (mdk#5355).")
    parser.add_argument("--root", type=Path, default=ROOT, help="Repository root")
    parser.add_argument("--target", default="origin/master", help="Target ref (default: origin/master)")
    parser.add_argument("--head", default="HEAD", help="Head ref (default: HEAD)")
    parser.add_argument("--verified-base", default=None, help="Explicit merge-base from your last confirmed `just dependents-nextest` run")
    parser.add_argument("--fetch", action="store_true", help="Fetch target remote branch before screen and after --run-check")
    parser.add_argument("--state-dir", type=Path, default=None, help="Override verify_plan.py state directory")
    parser.add_argument("--run-check", action="store_true", help="Run targeted `cargo check --locked` in an ephemeral private checkout/target (refused in CI)")
    parser.add_argument("--crate", action="append", default=None, help="Restrict `--run-check` to matched crate(s) (repeatable)")
    parser.add_argument("--json", action="store_true", help="Emit JSON report")
    args = parser.parse_args(argv)
    report, rc = evaluate_pre_merge(
        args.root.resolve(), target=args.target, head=args.head, verified_base=args.verified_base,
        fetch=args.fetch, state_dir=args.state_dir, run_check=args.run_check, crates=args.crate,
    )
    print(json.dumps(report, indent=2, sort_keys=True) if args.json else format_report(report))
    return rc


if __name__ == "__main__":
    sys.exit(main())
