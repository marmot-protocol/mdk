#!/usr/bin/env python3
"""Opt-in local verification planner and resumable whole-command runner for MDK.

Reuses `scripts/dependents_nextest.py` selection logic and `.agents/land-change.md`
rules, delegates crate verification directly to `just dependents-nextest`, keeps both
Clippy profiles and distinct e2e smokes intact, surfaces out-of-scope gates and
unresolved human/agent judgments explicitly, and records private `0o600` per-step
logs and atomic state so interrupted runs resume only confirmed steps when the exact
commit and inputs still match.

Usage:
  python3 scripts/verify_plan.py plan [--base origin/master] [--full] [--intended-path PATH ...] [--json]
  python3 scripts/verify_plan.py run  [--base origin/master] [--full] [--task TASK_ID] [--resume] [--wait-running]
  python3 scripts/verify_plan.py status [--task TASK_ID] [--state-dir DIR] [--json]
  python3 scripts/verify_plan.py metrics [--task TASK_ID] [--state-dir DIR] [--json]
"""

from __future__ import annotations

import argparse
from contextlib import suppress
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import select
import shlex
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
from typing import Any

try:
    import fcntl
except ImportError:  # pragma: no cover - Windows has no fcntl
    fcntl = None  # type: ignore[assignment]

SCRIPT_DIR = Path(__file__).resolve().parent
ROOT = SCRIPT_DIR.parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import dependents_nextest  # noqa: E402
import with_verify_lock  # noqa: E402

SCHEMA_VERSION = 1
SAFE_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
FRAGMENT_PATH_RE = re.compile(r"(?:^|/)changelog\.d/[^/]+\.md$")

CORE_SMOKE_CRATES = frozenset({
    "cgka-traits", "cgka-engine", "marmot-session", "marmot-app", "marmot-account",
    "marmot-pairing", "transport-nostr", "transport-nostr-adapter", "transport-nostr-peeler", "wn-cli",
})
WASM_CRATES = frozenset({"cgka-traits", "cgka-engine", "transport-nostr-peeler"})
PROTOCOL_STORAGE_PREFIX = "crates/storage-sqlite/src/protocol/"
ROOT_FAST_CI_FILES = frozenset({"Cargo.toml", "Cargo.lock", "rust-toolchain.toml", "Justfile"})
ROOT_FAST_CI_PREFIXES = (".cargo/", "vendor/", ".github/workflows/")
CI_POLICY_SCRIPTS = frozenset({
    "scripts/classify_ci_changes.py", "scripts/test_classify_ci_changes.py", "scripts/test_ci_workflow_policy.py",
    "scripts/check_mutants.py", "scripts/test_check_mutants.py", "scripts/dependents_nextest.py",
    "scripts/test_dependents_nextest.py", "scripts/scale_tier.py", "scripts/test_scale_tier.py",
    "scripts/with_verify_lock.py", "scripts/test_with_verify_lock.py", "scripts/verify_plan.py", "scripts/test_verify_plan.py",
})
SIMULATOR_SMOKE_CMD = [
    "cargo", "nextest", "run", "-p", "cgka-conformance-simulator", "--locked",
    "--test", "app_runtime_journeys", "--test", "process_orchestrator",
    "-E", "test(=public_app_03_late_join_and_messaging) | test(=engine_app_runtime_and_process_adapters_reach_equivalent_public_state)",
]
CLI_SMOKE_CMD = [
    "cargo", "nextest", "run", "-p", "wn-cli", "--locked", "--test", "cli", "--features", "test-policy-overrides",
    "-E", "test(=local_group_message_workflow_runs_through_the_dm_contract) | test(=daemon_start_status_execute_and_stop_are_user_facing_commands)",
]
# Relevant build/test environment keys; values are never stored, only hashed into a SHA-256 digest.
RELEVANT_ENV_KEYS = frozenset({
    "ANDROID_HOME", "ANDROID_NDK_HOME", "ANDROID_NDK_ROOT", "ANDROID_SDK_ROOT", "APP_PERFORMANCE_TELEMETRY",
    "CARGO", "CARGO_BUILD_JOBS", "CARGO_BUILD_TARGET", "CARGO_ENCODED_RUSTFLAGS", "CARGO_HOME",
    "CARGO_INCREMENTAL", "CARGO_NET_OFFLINE", "CARGO_TARGET_DIR", "CC", "CC_wasm32_unknown_unknown",
    "CFLAGS", "CXX", "CXXFLAGS", "LDFLAGS", "MARMOT_C_PREBUILT_GENERATED_DIR", "MDK_E2E_REQUIRE_RELAYS",
    "MDK_TEST_TMPDIR", "MDK_VERIFY_LOCK", "MDK_VERIFY_SLOTS", "NEXTEST_PROFILE", "NEXTEST_TEST_THREADS",
    "OPENSSL_DIR", "OPENSSL_NO_VENDOR", "PKG_CONFIG_PATH", "RUSTC", "RUSTC_WORKSPACE_WRAPPER",
    "RUSTC_WRAPPER", "RUSTDOCFLAGS", "RUSTFLAGS", "RUSTUP_TOOLCHAIN", "RUST_MIN_STACK", "SCCACHE_DIR",
    "SCCACHE_DISABLE", "TLA2TOOLS_JAR", "TLA_JOBS", "X86_64_UNKNOWN_LINUX_GNU_OPENSSL_NO_VENDOR",
})
RELEVANT_ENV_PREFIXES = ("AR_", "CARGO_PROFILE_", "CARGO_TARGET_", "CC_", "CFLAGS_", "CXXFLAGS_", "MDK_", "NEXTEST_", "OPENSSL_", "RANLIB_")
PLANNER_SCRIPTS = (
    "scripts/verify_plan.py", "scripts/dependents_nextest.py", "scripts/with_verify_lock.py",
    "scripts/classify_ci_changes.py", "scripts/check_c_binding_parity.py",
)
PLATFORM_CFG_PATTERNS = (
    ("apple", re.compile(r'target_os\s*=\s*"(?:ios|macos)"|target_vendor\s*=\s*"apple"')),
    ("windows", re.compile(r'target_os\s*=\s*"windows"|\bwindows\b(?=\s*\))')),
    ("wasm", re.compile(r'target_arch\s*=\s*"wasm32"|wasm32')),
    ("android", re.compile(r'target_os\s*=\s*"android"')),
)


class _Cancelled(BaseException):
    def __init__(self, signum: int) -> None:
        super().__init__(signum)
        self.signum = signum


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _validate_id(label: str, value: str) -> str:
    if not SAFE_ID_RE.fullmatch(value) or ".." in value or "/" in value or "\\" in value:
        raise ValueError(f"invalid {label}: {value!r}")
    return value


def _safe_filename(step_id: str) -> str:
    return _validate_id("step_id", step_id).replace(":", "__")


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(65536):
            digest.update(chunk)
    return digest.hexdigest()


def _sha256_json(payload: Any) -> str:
    return hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()


def _ensure_private_dir(path: Path) -> Path:
    path.mkdir(parents=True, mode=0o700, exist_ok=True)
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode):
        raise OSError(f"{path} is not a real directory")
    if hasattr(os, "getuid") and info.st_uid != os.getuid():
        raise OSError(f"{path} is not owned by the current user")
    if info.st_mode & 0o077:
        os.chmod(path, 0o700)
        if path.lstat().st_mode & 0o077:
            raise OSError(f"{path} permissions are not private (0o700)")
    return path


def _atomic_write_json(path: Path, payload: dict[str, Any]) -> None:
    _ensure_private_dir(path.parent)
    encoded = (json.dumps(payload, indent=2, sort_keys=True) + "\n").encode("utf-8")
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=path.parent)
    tmp_path = Path(tmp_name)
    try:
        os.fchmod(fd, 0o600)
        view = memoryview(encoded)
        while view:
            view = view[os.write(fd, view) :]
        os.fsync(fd)
        os.close(fd)
        fd = -1
        os.replace(tmp_path, path)
        with suppress(OSError):
            dir_fd = os.open(path.parent, os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
    except BaseException:
        if fd >= 0:
            with suppress(OSError):
                os.close(fd)
        with suppress(OSError):
            tmp_path.unlink()
        raise


def _open_private_lock(path: Path) -> int:
    _ensure_private_dir(path.parent)
    flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags, 0o600)
    os.set_inheritable(fd, False)
    os.fchmod(fd, 0o600)
    return fd


def _try_flock_nb(fd: int) -> bool:
    if fcntl is None:
        return True
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return True
    except OSError as exc:
        if exc.errno in with_verify_lock.CONTENTION_ERRNOS:
            return False
        raise


def _is_lock_held(path: Path) -> bool:
    if fcntl is None or not path.exists():
        return False
    fd = _open_private_lock(path)
    try:
        if _try_flock_nb(fd):
            fcntl.flock(fd, fcntl.LOCK_UN)
            return False
        return True
    finally:
        os.close(fd)


def _target_dir(root: Path) -> Path:
    configured = os.environ.get("CARGO_TARGET_DIR", "").strip()
    if configured:
        path = Path(configured).expanduser()
        return path if path.is_absolute() else (root / path)
    return root / "target"


def _default_state_dir(root: Path, task_id: str) -> Path:
    return _target_dir(root) / "verify-plan" / _validate_id("task_id", task_id)


def _validate_state_dir_not_tracked(root: Path, state_dir: Path) -> None:
    resolved_root, resolved_state = root.resolve(), state_dir.resolve()
    try:
        rel = resolved_state.relative_to(resolved_root)
    except ValueError:
        return
    if rel == Path("."):
        raise ValueError(f"state_dir cannot be the repository root: {state_dir}")
    probe = subprocess.run(
        ["git", "--no-optional-locks", "-C", str(resolved_root), "check-ignore", "-q", str(rel)],
        check=False,
        capture_output=True,
    )
    if probe.returncode != 0:
        raise ValueError(
            f"state_dir {state_dir} is inside the repository and not gitignored; "
            "use target/verify-plan/... or a private directory outside the repo"
        )


def _host_load_1m() -> float | None:
    if hasattr(os, "getloadavg"):
        with suppress(OSError):
            return round(os.getloadavg()[0], 2)
    return None


def _git(root: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "--no-optional-locks", "-C", str(root), *args],
        check=True,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="surrogateescape",
    ).stdout


def _git_bytes(root: Path, *args: str) -> bytes:
    return subprocess.run(["git", "--no-optional-locks", "-C", str(root), *args], check=True, capture_output=True).stdout


def git_changed_files(root: Path, base: str) -> list[str]:
    merge_base = _git(root, "merge-base", base, "HEAD").strip()
    tracked = _git(root, "diff", "--no-renames", "--name-only", "-z", merge_base).split("\0")
    untracked = _git(root, "ls-files", "--others", "--exclude-standard", "-z").split("\0")
    return sorted((set(tracked) | set(untracked)) - {""})


def read_justfile_test_features(root: Path) -> list[str]:
    justfile = root / "Justfile"
    for line in justfile.read_text(encoding="utf-8").splitlines():
        if line.startswith("test-features :="):
            parts = line.split('"', 2)
            if len(parts) >= 2 and parts[1].strip():
                return [item for item in parts[1].split(",") if item]
    raise RuntimeError(f'could not locate `test-features := "..."` in {justfile}')


def cargo_metadata_no_deps(root: Path) -> dict[str, Any]:
    out = subprocess.run(
        ["cargo", "metadata", "--format-version", "1", "--no-deps"], cwd=root, check=True, stdout=subprocess.PIPE, text=True
    ).stdout
    return json.loads(out)


def _hash_disk_entry(root: Path, rel_path: str) -> dict[str, Any]:
    full = root / rel_path
    try:
        info = os.lstat(full)
    except FileNotFoundError:
        return {"kind": "missing"}
    except OSError as exc:
        return {"kind": "error", "errno": exc.errno}
    if stat.S_ISLNK(info.st_mode):
        return {"kind": "symlink", "target": os.readlink(full)}
    if stat.S_ISDIR(info.st_mode):
        return {"kind": "dir", "mode": stat.S_IMODE(info.st_mode)}
    if stat.S_ISREG(info.st_mode):
        return {"kind": "file", "mode": stat.S_IMODE(info.st_mode), "size": info.st_size, "sha256": _sha256_file(full)}
    return {"kind": "other", "mode": info.st_mode}


def compute_worktree_snapshot(root: Path, base: str) -> dict[str, Any]:
    """Capture base ref, merge-base, exact HEAD commit/tree, index, and tracked/untracked contents.

    Intentionally binds to `merge_base_oid` rather than `base`'s moving tip so a routine
    `git fetch` in a sibling worktree never invalidates a live or confirmed run whose
    merge-base, HEAD, and diff are unchanged.
    """
    base_oid = _git(root, "rev-parse", "--verify", f"{base}^{{commit}}").strip()
    head_oid = _git(root, "rev-parse", "--verify", "HEAD^{commit}").strip()
    head_tree_oid = _git(root, "rev-parse", "--verify", "HEAD^{tree}").strip()
    merge_base_oid = _git(root, "merge-base", base_oid, head_oid).strip()

    raw_status = _git_bytes(root, "status", "--porcelain=v1", "-z", "--untracked-files=all", "--no-renames")
    status_entries = sorted(
        (tok[:2].decode("ascii", errors="replace"), tok[3:].decode("utf-8", errors="surrogateescape"))
        for tok in raw_status.split(b"\0")
        if tok
    )
    stage_by_path: dict[str, list[str]] = {}
    if status_entries:
        status_paths = {rel for _, rel in status_entries}
        for entry in _git_bytes(root, "ls-files", "--stage", "-z").split(b"\0"):
            if entry and b"\t" in entry:
                meta, path_b = entry.split(b"\t", 1)
                rel = path_b.decode("utf-8", errors="surrogateescape")
                if rel in status_paths:
                    stage_by_path.setdefault(rel, []).append(meta.decode("ascii", errors="replace"))

    changed_files = git_changed_files(root, base)
    disk_hashes = {rel: _hash_disk_entry(root, rel) for rel in sorted({r for _, r in status_entries} | set(changed_files))}
    return {
        "base_ref": base,
        "merge_base_oid": merge_base_oid,
        "head_oid": head_oid,
        "head_tree_oid": head_tree_oid,
        "working_tree_dirty": bool(status_entries),
        "changed_files": changed_files,
        "worktree_entries_hash": _sha256_json({"status": status_entries, "index": stage_by_path, "disk": disk_hashes}),
    }


def compute_stat_watermark(root: Path) -> dict[str, Any]:
    """Hash inode/size/mtime_ns/ctime_ns across tracked/untracked files, dirs, and worktree `.git` state.

    Catches transient edits reverted to identical bytes while a step is running because POSIX
    `ctime_ns` advances on writes, renames, unlinks, and timestamp resets.
    """
    tracked = _git_bytes(root, "ls-files", "-z").split(b"\0")
    untracked = _git_bytes(root, "ls-files", "--others", "--exclude-standard", "-z").split(b"\0")
    rels = sorted({p.decode("utf-8", errors="surrogateescape") for p in (*tracked, *untracked) if p})

    h_files, dirs = hashlib.sha256(), set()
    for rel in rels:
        full = root / rel
        dirs.add(full.parent)
        try:
            st = os.lstat(full)
            h_files.update(
                f"F:{rel}:{st.st_ino}:{st.st_size}:{st.st_mtime_ns}:{st.st_ctime_ns}\0".encode("utf-8", errors="surrogateescape")
            )
        except OSError:
            h_files.update(f"M:{rel}\0".encode("utf-8", errors="surrogateescape"))

    all_dirs = {root}
    for folder in dirs:
        cur = folder
        while cur not in all_dirs and cur != cur.parent:
            all_dirs.add(cur)
            cur = cur.parent

    h_subdirs, root_dir_stat = hashlib.sha256(), "missing"
    for folder in sorted(all_dirs):
        try:
            st = os.lstat(folder)
            entry = f"{st.st_ino}:{st.st_mtime_ns}:{st.st_ctime_ns}"
        except OSError:
            entry = "missing"
        if folder == root:
            root_dir_stat = entry
        else:
            h_subdirs.update(f"D:{folder.relative_to(root).as_posix()}:{entry}\0".encode("utf-8", errors="surrogateescape"))

    git_dir = Path(_git(root, "rev-parse", "--git-dir").strip())
    if not git_dir.is_absolute():
        git_dir = root / git_dir
    h_git = hashlib.sha256()
    for name in ("HEAD", "index"):
        try:
            st = os.lstat(git_dir / name)
            h_git.update(f"G:{name}:{st.st_ino}:{st.st_size}:{st.st_mtime_ns}:{st.st_ctime_ns}\0".encode())
        except OSError:
            h_git.update(f"GM:{name}\0".encode())

    target_dir = _target_dir(root)
    return {
        "files_hash": h_files.hexdigest(),
        "subdirs_hash": h_subdirs.hexdigest(),
        "root_dir_stat": root_dir_stat,
        "git_state_hash": h_git.hexdigest(),
        "target_in_root": target_dir.resolve().parent == root.resolve(),
        "target_exists": target_dir.exists(),
    }


def _watermarks_drifted(pre: dict[str, Any], post: dict[str, Any]) -> bool:
    if (
        pre["files_hash"] != post["files_hash"]
        or pre["subdirs_hash"] != post["subdirs_hash"]
        or pre["git_state_hash"] != post["git_state_hash"]
    ):
        return True
    target_created_in_root = pre["target_in_root"] and (not pre["target_exists"]) and post["target_exists"]
    return (not target_created_in_root) and pre["root_dir_stat"] != post["root_dir_stat"]


def _cmd_version(cmd: list[str]) -> str:
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False, timeout=10)
    except OSError:
        return "missing"
    return proc.stdout.strip() if proc.returncode == 0 else f"error:{proc.returncode}"


def compute_tools_fingerprint(root: Path) -> str:
    scripts = {}
    for rel in PLANNER_SCRIPTS:
        target = (root / rel) if (root / rel).is_file() else (SCRIPT_DIR / Path(rel).name)
        scripts[rel] = _sha256_file(target) if target.is_file() else "missing"
    justfile = root / "Justfile"
    return _sha256_json({
        "rustc": _cmd_version(["rustc", "--version", "--verbose"]),
        "cargo": _cmd_version(["cargo", "--version"]),
        "cargo_clippy": _cmd_version(["cargo", "clippy", "--version"]),
        "cargo_nextest": _cmd_version(["cargo", "nextest", "--version"]),
        "just": _cmd_version(["just", "--version"]),
        "python_version": list(sys.version_info[:3]),
        "which_cargo": str(Path(shutil.which("cargo")).resolve()) if shutil.which("cargo") else None,
        "which_just": str(Path(shutil.which("just")).resolve()) if shutil.which("just") else None,
        "justfile_sha256": _sha256_file(justfile) if justfile.is_file() else "missing",
        "scripts": scripts,
    })


def compute_env_fingerprint(env: dict[str, str] | None = None) -> tuple[str, list[str]]:
    source = os.environ if env is None else env
    keys = set(RELEVANT_ENV_KEYS) | {k for k in source if any(k.startswith(p) for p in RELEVANT_ENV_PREFIXES)}
    digest, present = hashlib.sha256(), []
    for key in sorted(keys):
        if key in source:
            present.append(key)
            digest.update(f"SET:{key}={source[key]}\0".encode("utf-8", errors="surrogateescape"))
        else:
            digest.update(f"UNSET:{key}\0".encode("utf-8"))
    return digest.hexdigest(), present


def _scan_platform_markers(root: Path, files: list[str]) -> list[str]:
    found: set[str] = set()
    for rel in files:
        if rel.endswith(".rs") and (root / rel).is_file():
            with suppress(OSError):
                text = (root / rel).read_text(encoding="utf-8", errors="replace")
                found.update(label for label, pat in PLATFORM_CFG_PATTERNS if pat.search(text))
    return sorted(found)


def _indicate_test_owners(root: Path, files: list[str], dirs: dict[str, Path]) -> list[dict[str, str]]:
    owners: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for rel in files:
        if not rel.endswith(".rs"):
            continue
        path = Path(rel)
        matching = [name for name, d in dirs.items() if d != Path(".") and d in (path, *path.parents)]
        if not matching:
            continue
        crate = max(matching, key=lambda name: len(dirs[name].parts))
        parts = list(path.relative_to(dirs[crate]).parts)
        has_tests = False
        if (root / rel).is_file():
            with suppress(OSError):
                src = (root / rel).read_text(encoding="utf-8", errors="replace")
                has_tests = any(tok in src for tok in ("#[cfg(test)]", "#[test]", "#[tokio::test]"))
        if parts and parts[0] == "src" and has_tests:
            mod_parts = list(parts[1:])
            if mod_parts:
                mod_parts[-1] = Path(mod_parts[-1]).stem
                if mod_parts[-1] in ("mod", "lib", "main"):
                    mod_parts = mod_parts[:-1]
            mod_filter = "::".join(mod_parts)
            if mod_filter and (crate, mod_filter) not in seen:
                seen.add((crate, mod_filter))
                owners.append({"crate": crate, "owner": f"{mod_filter}::", "source": rel, "suggested_stress": f"just flake-stress {crate} 'test({mod_filter}::)' 5"})
        elif parts and parts[0] == "tests":
            stem = Path(parts[-1]).stem
            if (crate, f"tests/{stem}") not in seen:
                seen.add((crate, f"tests/{stem}"))
                owners.append({"crate": crate, "owner": f"{stem}::", "source": rel, "suggested_stress": f"just flake-stress {crate} 'test({stem}::)' 5"})
    return owners


def build_plan(
    *,
    root: Path,
    files: list[str],
    metadata: dict[str, Any],
    features: list[str],
    full: bool,
    base: str,
    intended_paths: list[str] | None = None,
) -> dict[str, Any]:
    """Build a whole-command verification plan for common crate changes and flag out-of-scope gates."""
    dirs, deps = dependents_nextest.workspace_graph(metadata)
    raw_changed = dependents_nextest.changed_packages(files, dirs)
    direct, dependents_only, _ = dependents_nextest._selected_packages(files, metadata)
    has_shared_input = any(dependents_nextest._is_shared_input(f) for f in files)
    checks = dependents_nextest.check_commands(files, metadata, features, full=full)
    nextest_cmds = dependents_nextest.nextest_commands(files, metadata, features, full=full)
    needs_c_tools = dependents_nextest._needs_c_host_tools(checks, nextest_cmds)

    rdeps_map: dict[str, set[str]] = {name: set() for name in deps}
    for name, its_deps in deps.items():
        for dep in its_deps:
            rdeps_map[dep].add(name)

    steps: list[dict[str, Any]] = []
    if raw_changed or any(f.endswith(".rs") for f in files):
        steps.append({
            "step_id": "fmt-check", "phase": "check", "rule": "AGENTS.md / land-change.md §2",
            "reason": "Check Rust formatting before heavier lint/test steps", "command": ["cargo", "fmt", "--all", "--check"],
        })

    if has_shared_input:
        for sid, extra, why in (
            ("clippy-default:workspace", [], "default features"),
            ("clippy-all-features:workspace", ["--all-features"], "--all-features"),
        ):
            steps.append({
                "step_id": sid, "phase": "build", "rule": "AGENTS.md / land-change.md §2",
                "reason": f"Shared build input changed; lint workspace with {why}",
                "command": ["cargo", "clippy", "--workspace", "--all-targets", *extra, "--locked", "--", "-D", "warnings"],
            })
    else:
        for crate in sorted(raw_changed):
            for sid, extra, why in (
                (f"clippy-default:{crate}", [], "default features"),
                (f"clippy-all-features:{crate}", ["--all-features"], "--all-features (CI second Clippy pass)"),
            ):
                steps.append({
                    "step_id": sid, "phase": "build", "rule": "AGENTS.md / land-change.md §2",
                    "reason": f"Lint directly changed crate `{crate}` with {why}",
                    "command": ["cargo", "clippy", "-p", crate, "--all-targets", *extra, "--locked", "--", "-D", "warnings"],
                })

    if checks or nextest_cmds:
        steps.append({
            "step_id": "dependents-nextest", "phase": "test", "rule": "AGENTS.md / dependents_nextest.py",
            "reason": "Run authoritative `just dependents-nextest` (preserves Justfile test-features, C prep, verify slots, test_tmpdir)",
            "command": ["just", "dependents-nextest", "--base", base] + (["--full"] if full else []),
            "preview_subcommands": {"needs_c_host_tools": needs_c_tools, "check_commands": checks, "nextest_commands": nextest_cmds},
        })

    touches_core_stack = has_shared_input or bool(raw_changed & CORE_SMOKE_CRATES) or any(f.startswith(PROTOCOL_STORAGE_PREFIX) for f in files)
    if touches_core_stack:
        steps.append({
            "step_id": "smoke-simulator", "phase": "test", "rule": "land-change.md §2",
            "reason": "Production-settlement app/process e2e smoke (separate from CLI so test-policy-overrides never unifies)",
            "command": list(SIMULATOR_SMOKE_CMD),
        })
        steps.append({
            "step_id": "smoke-cli", "phase": "test", "rule": "land-change.md §2",
            "reason": "wn/wnd CLI and daemon e2e smoke with test-policy-overrides (separate from simulator)",
            "command": list(CLI_SMOKE_CMD),
        })

    gate_rules = (
        ("cgka-conformance-simulator" in raw_changed, "just simulator-smoke", "crates/cgka-conformance-simulator/AGENTS.md / land-change.md §2", "`dependents-nextest` excludes `cgka-conformance-simulator`; run simulator smoke directly"),
        (any(FRAGMENT_PATH_RE.search(f) or f.endswith("CHANGELOG.md") for f in files), "just changelog-gate", "AGENTS.md", "Changelog fragment or CHANGELOG.md touched"),
        (any(f in CI_POLICY_SCRIPTS or f.startswith(".github/workflows/") for f in files), "just ci-path-classifier-gate", "AGENTS.md", "CI workflow or verification script touched"),
        (bool(raw_changed & {"marmot-c", "marmot-c-bindgen"}) or any(f in {"scripts/check_c_binding_parity.py", "scripts/c_record_parity.py"} for f in files), "just c-parity-gate", "crates/marmot-c/AGENTS.md", "C binding or parity script touched"),
        (bool(raw_changed & {"marmot-c", "marmot-c-bindgen", "marmot-uniffi"}) or any(f in {"crates/marmot-c/API-GUIDE.md", "crates/marmot-uniffi/API-GUIDE.md", "scripts/check_binding_docs.py"} for f in files), "just binding-docs-gate", "land-change.md §2", "Binding crate or API guide touched"),
        (any(f.startswith("formal/liveness/") or f.endswith("lifecycle_model.rs") for f in files), "just tla-liveness tla-liveness-counterexample", "land-change.md §2", "TLA+ liveness model or mirror touched"),
        (any(f.startswith(("formal/tamarin/", "formal/pairing/")) or "policy_cases.json" in f or "cgka-policy-casegen" in f or f.endswith("policy_cases.rs") for f in files), "just tamarin", "land-change.md §2", "Tamarin/pairing formal model, policy_cases, or cgka-policy-casegen touched"),
        (any(f in ROOT_FAST_CI_FILES or f.startswith(ROOT_FAST_CI_PREFIXES) for f in files), "just fast-ci", "AGENTS.md / land-change.md §2", "Shared build input, Justfile, or workflow touched"),
    )
    additional_gates_not_run = [{"gate": g, "rule": r, "reason": why} for cond, g, r, why in gate_rules if cond]

    judgments: list[dict[str, str]] = []
    uniffi_reachable = "marmot-uniffi" in dependents_nextest.closure(raw_changed, rdeps_map)
    if raw_changed and not full and not has_shared_input:
        extras = (["`just wasm-check`"] if (raw_changed & WASM_CRATES) else []) + (["`just android-check`"] if uniffi_reachable else [])
        extra_note = f" Also run {' and '.join(extras)}." if extras else ""
        judgments.append({
            "id": "pub-api-contract", "topic": "Cross-crate public API",
            "question": "Does this change alter any `pub` type, field, variant, trait, signature, or feature used by other crates?",
            "if_yes": f"Run workspace `--all-features` Clippy and re-run with `--full` (`just dependents-nextest --full`).{extra_note}",
            "applies_reason": f"Changed crate(s): {', '.join(sorted(raw_changed))} (fast mode cargo-checks reverse dependents).",
        })
    if touches_core_stack or "storage-sqlite" in raw_changed or "cgka-conformance-simulator" in raw_changed:
        judgments.append({
            "id": "protocol-convergence", "topic": "Protocol, convergence & multi-client behavior",
            "question": "Does this change affect convergence, delivery, branch selection, freeze/settle, recovery, or multi-client behavior?",
            "if_yes": "Run `just simulator-smoke` and/or `just convergence-verification-ci`.",
            "applies_reason": "Core runtime/protocol/storage crate touched.",
        })
        judgments.append({
            "id": "formal-models", "topic": "Formal model correspondence",
            "question": "Does this change affect behavior claimed under `formal/` (lifecycle fairness, freeze/settle, rehydration, device linking, pairing, selector)?",
            "if_yes": "Audit model correspondence per `.agents/skills/formal-verification/SKILL.md`.",
            "applies_reason": "Core protocol/lifecycle/pairing crate touched.",
        })
    platform_markers = _scan_platform_markers(root, files)
    if raw_changed or platform_markers:
        judgments.append({
            "id": "platform-targets", "topic": "Platform targets (WASM / Android / Apple / Windows)",
            "question": "Does this change touch target-specific `cfg(...)` code, FFI/platform dependencies, or Swift/Android/Windows code?",
            "if_yes": "Run `just wasm-check`, `just android-check`, or host/stand-in CI (`ci:apple` / `ci:full`) per `land-change.md §2`.",
            "applies_reason": f"Detected platform `cfg` markers: {', '.join(platform_markers)}." if platform_markers else "No platform `cfg` markers found by static scan; verify target dependencies manually.",
        })
    if raw_changed:
        app_note = " For `marmot-app`, also check `partial_sync_summary::` and `--features otlp-export` when relevant." if "marmot-app" in raw_changed else ""
        judgments.append({
            "id": "flake-stress-and-crate-opt-in", "topic": "Added/edited tests & crate opt-in checks",
            "question": "Did you add or modify any Rust tests, or touch feature-gated crate behavior?",
            "if_yes": f"Run `just flake-stress <crate> 'test(=<name>)' 5` on every added/edited test.{app_note}",
            "applies_reason": f"Direct crate(s): {', '.join(sorted(raw_changed))}.",
        })
    judgments.append({
        "id": "final-commit-and-review", "topic": "Final commit verification & local review",
        "question": "Are all manual/judgment gates resolved, the signed commit clean, and both `review-local` seats at `VERDICT: merge`?",
        "if_yes": "Record `Local-Checks:`, `Local-Review:`, and `Release-Impact:` trailers and run `just pr-trailers-check`.",
        "applies_reason": "Required by `AGENTS.md` and `.agents/land-change.md`; this runner never attests final approval.",
    })

    drift = None
    if intended_paths is not None:
        intended_set, actual_set = set(intended_paths), set(files)
        intended_only, unexpected = sorted(intended_set - actual_set), sorted(actual_set - intended_set)
        drift = {"intended_paths": sorted(intended_set), "actual_paths": sorted(actual_set), "intended_only": intended_only, "unexpected_in_diff": unexpected, "drifted": bool(intended_only or unexpected)}

    return {
        "schema_version": SCHEMA_VERSION, "base_ref": base, "full": full, "files": list(files),
        "raw_changed_crates": sorted(raw_changed), "direct_test_crates": direct, "reverse_dependent_check_crates": dependents_only,
        "needs_c_host_tools": needs_c_tools, "touches_core_stack": touches_core_stack,
        "indicated_test_owners": _indicate_test_owners(root, files, dirs), "path_drift": drift,
        "steps": steps, "additional_gates_not_run": additional_gates_not_run, "judgments": judgments,
    }


def compute_step_fingerprint(
    *, task_id: str, step: dict[str, Any], snapshot: dict[str, Any], tools_fingerprint: str, env_fingerprint: str, full: bool, cwd: Path
) -> str:
    """Bind step reuse to the exact commit (`head_oid`), tree, merge-base, inputs, flags, tools, and relevant env."""
    return _sha256_json({
        "schema_version": SCHEMA_VERSION, "task_id": task_id,
        "base_ref": snapshot["base_ref"], "merge_base_oid": snapshot["merge_base_oid"],
        "head_oid": snapshot["head_oid"], "head_tree_oid": snapshot["head_tree_oid"],
        "working_tree_dirty": snapshot["working_tree_dirty"], "worktree_entries_hash": snapshot["worktree_entries_hash"],
        "tools_fingerprint": tools_fingerprint, "env_fingerprint": env_fingerprint, "full": full,
        "cwd": str(cwd.resolve()), "step_id": step["step_id"], "phase": step["phase"], "command": list(step["command"]),
    })


def _resolve_contained_path(state_dir: Path, relpath: Any) -> Path | None:
    if not isinstance(relpath, str) or not relpath or os.path.isabs(relpath):
        return None
    base = state_dir.resolve()
    candidate = (base / relpath).resolve()
    try:
        candidate.relative_to(base)
    except ValueError:
        return None
    return candidate


def inspect_step_state(state_dir: Path, step_id: str) -> dict[str, Any]:
    """Classify a step as `running`, `interrupted`, `failed`, `uncertain`, `succeeded`, or `missing`."""
    safe = _safe_filename(step_id)
    lock_held = _is_lock_held(state_dir / "steps" / f"{safe}.lock")
    path = state_dir / "steps" / f"{safe}.json"
    if not path.exists():
        return {"step_id": step_id, "effective_status": "running" if lock_held else "missing", "lock_held": lock_held, "reason": "no prior record", "record": None}
    if path.is_symlink() or not path.is_file():
        return {"step_id": step_id, "effective_status": "running" if lock_held else "uncertain", "lock_held": lock_held, "reason": "step record is not a regular file", "record": None}
    try:
        record = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return {"step_id": step_id, "effective_status": "running" if lock_held else "uncertain", "lock_held": lock_held, "reason": f"corrupt step record: {exc}", "record": None}
    if not isinstance(record, dict) or record.get("schema_version") != SCHEMA_VERSION:
        return {"step_id": step_id, "effective_status": "running" if lock_held else "uncertain", "lock_held": lock_held, "reason": "invalid or unsupported step record", "record": None}

    recorded = record.get("status")
    if lock_held:
        effective, reason = "running", "step lock held by a live process"
    elif recorded == "running":
        effective, reason = "interrupted", "step ended without writing a confirmed completion record"
    elif recorded in ("succeeded", "failed", "interrupted", "uncertain"):
        effective, reason = recorded, record.get("uncertain_reason")
    else:
        effective, reason = "uncertain", f"unknown recorded status: {recorded!r}"
    return {"step_id": step_id, "effective_status": effective, "lock_held": lock_held, "reason": reason, "record": record}


def can_resume_step(*, state_dir: Path, task_id: str, step: dict[str, Any], expected_fingerprint: str) -> tuple[bool, str, dict[str, Any] | None]:
    """Return `(resumable, reason, record)` strictly failing closed on any mismatch or uncertainty."""
    inspected = inspect_step_state(state_dir, step["step_id"])
    if inspected["lock_held"]:
        return False, "step is currently running", None
    record = inspected["record"]
    if record is None:
        return False, inspected["reason"] or "missing step record", None
    if inspected["effective_status"] != "succeeded":
        return False, f"prior status is {inspected['effective_status']}", None
    if record.get("task_id") != task_id or record.get("step_id") != step["step_id"]:
        return False, "task_id or step_id mismatch", None
    if record.get("cleanup_confirmed") is not True or record.get("drift_detected") is not False:
        return False, "cleanup or drift check was not confirmed", None
    if record.get("signal") is not None or record.get("exit_code") != 0:
        return False, f"prior step did not exit cleanly (rc={record.get('exit_code')}, sig={record.get('signal')})", None
    if record.get("input_fingerprint") != expected_fingerprint:
        return False, "commit or input fingerprint changed", None
    log_path = _resolve_contained_path(state_dir, record.get("log_path"))
    expected_sha = record.get("log_sha256")
    if log_path is None or log_path.is_symlink() or not log_path.is_file() or not isinstance(expected_sha, str):
        return False, "private step log evidence missing", None
    if _sha256_file(log_path) != expected_sha:
        return False, "private step log checksum mismatch", None
    return True, "confirmed completed with matching commit, inputs, and log evidence", record


def _run_process(
    cmd: list[str],
    *,
    cwd: Path,
    log_path: Path,
    env: dict[str, str],
    pass_fds: tuple[int, ...] = (),
    on_spawn: Any = None,
    grace_secs: float = 12.0,
) -> dict[str, Any]:
    """Run `cmd` in its own process group with private `0o600` log, signal teardown, and inherited lock fds."""
    _ensure_private_dir(log_path.parent)
    log_flags = os.O_CREAT | os.O_TRUNC | os.O_WRONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    log_fd = os.open(log_path, log_flags, 0o600)
    os.fchmod(log_fd, 0o600)

    proc: subprocess.Popen[bytes] | None = None
    sighup = getattr(signal, "SIGHUP", None)
    handled_sigs = [signal.SIGTERM, signal.SIGINT]
    if sighup is not None and signal.getsignal(sighup) != signal.SIG_IGN:
        handled_sigs.append(sighup)
    prev_handlers = {sig: signal.getsignal(sig) for sig in handled_sigs}
    cancelled_sig: int | None = None
    wrapper_signal_killed = False
    usage: Any = None
    pidfd: int | None = None
    pgid: int | None = None

    def _on_cancel(signum: int, _frame: object) -> None:
        raise _Cancelled(signum)

    def _ignore_cancel_signals() -> None:
        for sig in handled_sigs:
            signal.signal(sig, signal.SIG_IGN)

    t0 = time.monotonic()
    try:
        for sig in handled_sigs:
            signal.signal(sig, _on_cancel)
        proc = subprocess.Popen(
            cmd, cwd=cwd, stdout=log_fd, stderr=subprocess.STDOUT, start_new_session=True, env=env, pass_fds=pass_fds
        )
        pgid = proc.pid
        os.close(log_fd)
        log_fd = -1
        if on_spawn is not None:
            on_spawn(proc.pid, pgid)
        if hasattr(os, "pidfd_open"):
            with suppress(OSError):
                pidfd = os.pidfd_open(proc.pid, 0)

        exit_code: int
        term_signal: int | None = None
        while True:
            if hasattr(os, "wait4"):
                wpid, status, rusage = os.wait4(proc.pid, os.WNOHANG)
                if wpid:
                    usage = rusage
                    rc = os.waitstatus_to_exitcode(status)
                    proc.returncode = rc
                    term_signal = -rc if rc < 0 else None
                    exit_code = 128 + term_signal if term_signal is not None else rc
                    break
            else:  # pragma: no cover - non-POSIX fallback
                rc_poll = proc.poll()
                if rc_poll is not None:
                    term_signal = -rc_poll if rc_poll < 0 else None
                    exit_code = 128 + term_signal if term_signal is not None else rc_poll
                    break
            if pidfd is not None:
                select.select([pidfd], [], [], 0.25)
            else:
                time.sleep(0.1)

        if term_signal is not None and hasattr(os, "killpg"):
            # Outer wrapper died directly from a signal (e.g. SIGKILL/OOM) without running its own teardown.
            wrapper_signal_killed = True
            _ignore_cancel_signals()
            with_verify_lock._stop_process_group(proc, pgid, signal.SIGTERM, grace_secs)
    except _Cancelled as exc:
        cancelled_sig = exc.signum
        _ignore_cancel_signals()
        # Translate SIGHUP to SIGTERM for teardown so nested wrappers (like `with_verify_lock.run_command`,
        # which traps SIGTERM/SIGINT only) run their own session teardown before exiting.
        teardown_sig = signal.SIGTERM if (sighup is not None and exc.signum == sighup) else exc.signum
        if proc is not None and pgid is not None and hasattr(os, "killpg"):
            with_verify_lock._stop_process_group(proc, pgid, teardown_sig, grace_secs)
            rc = proc.returncode
            if rc == -signal.SIGKILL:
                wrapper_signal_killed = True
            exit_code = 128 + exc.signum if (rc is None or rc == 0) else (128 + (-rc) if rc < 0 else rc)
        else:
            exit_code = 128 + exc.signum
        term_signal = exc.signum
    except BaseException:
        _ignore_cancel_signals()
        if proc is not None and pgid is not None and hasattr(os, "killpg"):
            with_verify_lock._stop_process_group(proc, pgid, signal.SIGTERM, grace_secs)
        raise
    finally:
        if log_fd >= 0:
            with suppress(OSError):
                os.close(log_fd)
        if pidfd is not None:
            with suppress(OSError):
                os.close(pidfd)
        for sig, prev in prev_handlers.items():
            signal.signal(sig, prev)

    pgrp_gone = True
    if pgid is not None and hasattr(os, "killpg"):
        pgrp_gone = not with_verify_lock._pgrp_alive(pgid)
    return {
        "exit_code": exit_code, "signal": term_signal, "cancelled": cancelled_sig is not None,
        "pgrp_gone": pgrp_gone, "wrapper_signal_killed": wrapper_signal_killed,
        "wall_secs": round(time.monotonic() - t0, 3),
        "cpu_secs": round(usage.ru_utime + usage.ru_stime, 3) if usage is not None else None,
        "maxrss_kib": int(usage.ru_maxrss) if usage is not None else None,
    }


def _collect_all_step_statuses(state_dir: Path) -> list[dict[str, Any]]:
    step_ids: list[str] = []
    if (state_dir / "plan.json").is_file():
        with suppress(OSError, json.JSONDecodeError):
            step_ids = [s["step_id"] for s in json.loads((state_dir / "plan.json").read_text(encoding="utf-8")).get("steps", []) if isinstance(s, dict) and "step_id" in s]
    if (state_dir / "steps").is_dir():
        for path in sorted((state_dir / "steps").glob("*.json")):
            with suppress(OSError, json.JSONDecodeError):
                sid = json.loads(path.read_text(encoding="utf-8")).get("step_id")
                if isinstance(sid, str) and sid not in step_ids:
                    step_ids.append(sid)
    return [inspect_step_state(state_dir, sid) for sid in step_ids]


def _load_saved_intended_paths(state_dir: Path) -> list[str] | None:
    if not (state_dir / "plan.json").is_file():
        return None
    with suppress(OSError, json.JSONDecodeError):
        data = json.loads((state_dir / "plan.json").read_text(encoding="utf-8"))
        drift = data.get("path_drift")
        if isinstance(drift, dict) and isinstance(drift.get("intended_paths"), list):
            return [str(p) for p in drift["intended_paths"]]
        if isinstance(data.get("intended_paths"), list):
            return [str(p) for p in data["intended_paths"]]
    return None


def _compute_metrics_summary(
    state_dir: Path,
    *,
    task_id: str,
    steps: list[dict[str, Any]],
    expected_fingerprints: dict[str, str],
) -> dict[str, Any]:
    """Count only steps that pass strict `can_resume_step` verification for the current inputs."""
    totals = {"build": 0.0, "test": 0.0, "check": 0.0}
    seen_phase = {"build": False, "test": False, "check": False}
    cpu_total, has_cpu, confirmed, all_confirmed = 0.0, False, 0, bool(steps)
    for step in steps:
        sid = step["step_id"]
        fp = expected_fingerprints.get(sid)
        if not fp:
            all_confirmed = False
            continue
        ok, _reason, rec = can_resume_step(state_dir=state_dir, task_id=task_id, step=step, expected_fingerprint=fp)
        if not ok or rec is None:
            all_confirmed = False
            continue
        confirmed += 1
        wall = rec.get("wall_secs")
        if isinstance(wall, (int, float)):
            phase = rec.get("phase") if rec.get("phase") in totals else "check"
            totals[phase] += float(wall)
            seen_phase[phase] = True
        if isinstance(rec.get("cpu_secs"), (int, float)):
            cpu_total += float(rec["cpu_secs"])
            has_cpu = True

    mdk_metrics = {
        "tier": "0a",
        "build_secs": int(round(totals["build"])) if seen_phase["build"] else None,
        "test_secs": int(round(totals["test"])) if seen_phase["test"] else None,
        "review_rounds": None, "review_secs": None, "total_secs": None,
    }
    return {
        "completed_planned_steps": confirmed, "planned_steps": len(steps),
        "all_planned_steps_succeeded": all_confirmed,
        "check_secs": int(round(totals["check"])) if seen_phase["check"] else None,
        "build_secs": mdk_metrics["build_secs"], "test_secs": mdk_metrics["test_secs"],
        "cpu_secs": round(cpu_total, 2) if has_cpu else None,
        "mdk_metrics": mdk_metrics,
        "mdk_metrics_comment": f"<!-- mdk-metrics: {json.dumps(mdk_metrics, separators=(',', ':'))} -->",
    }


def _acquire_run_lock(state_dir: Path, *, wait_running: bool) -> tuple[int | None, float]:
    fd = _open_private_lock(state_dir / "run.lock")
    if _try_flock_nb(fd):
        return fd, 0.0
    if not wait_running:
        os.close(fd)
        return None, 0.0
    t0 = time.monotonic()
    print(f"verify-plan: another runner is active in {state_dir}; waiting to reattach...", file=sys.stderr, flush=True)
    while not _try_flock_nb(fd):
        time.sleep(0.25)
    waited = round(time.monotonic() - t0, 3)
    print(f"verify-plan: reattached after {waited:.1f}s", file=sys.stderr, flush=True)
    return fd, waited


def execute_plan(
    *,
    root: Path, base: str, full: bool, task_id: str, state_dir: Path,
    resume: bool, require_clean: bool, wait_running: bool,
    only_steps: list[str] | None = None, emit_json: bool = False,
) -> int:
    _validate_id("task_id", task_id)
    _validate_state_dir_not_tracked(root, state_dir)
    for sub in (state_dir, state_dir / "steps", state_dir / "logs"):
        _ensure_private_dir(sub)

    run_lock_fd, reattach_wait_secs = _acquire_run_lock(state_dir, wait_running=wait_running)
    if run_lock_fd is None:
        running = [s["step_id"] for s in _collect_all_step_statuses(state_dir) if s["effective_status"] == "running"]
        print(
            f"verify-plan: task {task_id!r} already has a live runner"
            + (f" (active: {', '.join(running)})" if running else "")
            + "; pass --wait-running (implies --resume) to reattach instead of duplicating work",
            file=sys.stderr, flush=True,
        )
        return 2

    effective_resume = resume or wait_running
    try:
        snapshot = compute_worktree_snapshot(root, base)
        if require_clean and snapshot["working_tree_dirty"]:
            print("verify-plan: refusing --require-clean run on a dirty working tree", file=sys.stderr, flush=True)
            return 2

        plan = build_plan(
            root=root, files=snapshot["changed_files"], metadata=cargo_metadata_no_deps(root),
            features=read_justfile_test_features(root), full=full, base=base, intended_paths=_load_saved_intended_paths(state_dir),
        )
        tools_fp = compute_tools_fingerprint(root)
        env_fp, env_keys_present = compute_env_fingerprint()
        expected_fps = {
            s["step_id"]: compute_step_fingerprint(
                task_id=task_id, step=s, snapshot=snapshot, tools_fingerprint=tools_fp, env_fingerprint=env_fp, full=full, cwd=root
            )
            for s in plan["steps"]
        }
        _atomic_write_json(state_dir / "plan.json", {
            **plan, "task_id": task_id, "snapshot": {k: v for k, v in snapshot.items() if k != "changed_files"},
            "tools_fingerprint": tools_fp, "env_fingerprint": env_fp, "env_keys_hashed": env_keys_present,
            "step_fingerprints": expected_fps, "updated_at": _utc_now(),
        })

        steps = plan["steps"]
        if only_steps:
            unknown = sorted(set(only_steps) - {s["step_id"] for s in steps})
            if unknown:
                print(f"verify-plan: unknown --only step(s): {', '.join(unknown)}", file=sys.stderr, flush=True)
                return 2
            steps = [s for s in steps if s["step_id"] in set(only_steps)]

        results, overall_rc, drift_aborted = [], 0, False
        for idx, step in enumerate(steps, 1):
            step_id = step["step_id"]
            pre_snapshot = compute_worktree_snapshot(root, base)
            if pre_snapshot != snapshot:
                drift_aborted, overall_rc = True, 1
                results.append({"step_id": step_id, "action": "aborted_drift", "status": "uncertain", "reason": "inputs changed before step started"})
                if not emit_json:
                    print(f"[{idx}/{len(steps)}] ABORTED {step_id}: inputs changed mid-run", flush=True)
                break

            step_fp = expected_fps[step_id]
            if effective_resume:
                ok, reason, prior = can_resume_step(state_dir=state_dir, task_id=task_id, step=step, expected_fingerprint=step_fp)
                if ok and prior is not None:
                    if not emit_json:
                        print(f"[{idx}/{len(steps)}] RESUMED (skipped) {step_id} (prior wall={prior.get('wall_secs')}s)", flush=True)
                    results.append({"step_id": step_id, "action": "resumed", "status": "succeeded", "reason": reason, "prior_wall_secs": prior.get("wall_secs"), "prior_cpu_secs": prior.get("cpu_secs")})
                    continue
                if not emit_json:
                    print(f"[{idx}/{len(steps)}] rerun {step_id} ({reason})", flush=True)

            safe = _safe_filename(step_id)
            log_rel, log_path = f"logs/{safe}.log", state_dir / f"logs/{safe}.log"
            state_path = state_dir / "steps" / f"{safe}.json"
            step_lock_path = state_dir / "steps" / f"{safe}.lock"
            step_lock_fd = _open_private_lock(step_lock_path)
            acquired = False
            for _ in range(5):
                if _try_flock_nb(step_lock_fd):
                    acquired = True
                    break
                time.sleep(0.02)
            if not acquired:
                os.close(step_lock_fd)
                print(f"verify-plan: step {step_id} lock is still held by a live process", file=sys.stderr, flush=True)
                return 2

            pre_watermark = compute_stat_watermark(root)
            base_record: dict[str, Any] = {
                "schema_version": SCHEMA_VERSION, "task_id": task_id, "step_id": step_id, "phase": step["phase"],
                "rule": step["rule"], "reason": step["reason"], "command": list(step["command"]),
                "status": "running", "exit_code": None, "signal": None, "cleanup_confirmed": False,
                "drift_detected": False, "uncertain_reason": None, "started_at": _utc_now(), "finished_at": None,
                "wall_secs": None, "cpu_secs": None, "maxrss_kib": None,
                "host_load_1m_before": _host_load_1m(), "host_load_1m_after": None,
                "log_path": log_rel, "log_sha256": None, "log_bytes": None, "input_fingerprint": step_fp,
                "base_ref": pre_snapshot["base_ref"], "merge_base_oid": pre_snapshot["merge_base_oid"],
                "head_oid": pre_snapshot["head_oid"], "head_tree_oid": pre_snapshot["head_tree_oid"],
                "working_tree_dirty": pre_snapshot["working_tree_dirty"],
                "child_pid": None, "child_pgid": None,
            }
            _atomic_write_json(state_path, base_record)
            if not emit_json:
                print(f"[{idx}/{len(steps)}] RUNNING {step_id} -> {log_path}", flush=True)

            child_env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}
            try:
                def _on_spawn(pid: int, pgid: int) -> None:
                    base_record["child_pid"], base_record["child_pgid"] = pid, pgid
                    _atomic_write_json(state_path, base_record)

                # Inherit both lock fds into the child without ever calling LOCK_UN on them:
                # if the runner is SIGKILLed, the direct child (and any descendant that inherits
                # the fds) keeps both flocks held until exit. Descendants launched with
                # `close_fds=True` in a nested session rely on the wrapper's own graceful teardown,
                # so abnormal wrapper termination leaves `cleanup_confirmed=False`.
                run_metrics = _run_process(
                    step["command"], cwd=root, log_path=log_path, env=child_env,
                    pass_fds=(run_lock_fd, step_lock_fd), on_spawn=_on_spawn,
                )
            finally:
                os.close(step_lock_fd)

            lock_released = False
            for _ in range(5):
                if not _is_lock_held(step_lock_path):
                    lock_released = True
                    break
                time.sleep(0.02)
            cleanup_confirmed = bool(
                run_metrics["pgrp_gone"] and lock_released and not run_metrics["wrapper_signal_killed"]
            )
            post_snapshot = compute_worktree_snapshot(root, base)
            post_watermark = compute_stat_watermark(root)
            drifted = (post_snapshot != pre_snapshot) or _watermarks_drifted(pre_watermark, post_watermark)

            rc, sig, uncertain_reason = run_metrics["exit_code"], run_metrics["signal"], None
            if run_metrics["cancelled"] or sig is not None:
                status = "interrupted"
            elif not cleanup_confirmed:
                status = "uncertain"
                uncertain_reason = "child process group or descendant processes survived after command exit"
            elif drifted:
                status, drift_aborted = "uncertain", True
                uncertain_reason = "repository inputs or file metadata changed while step was running"
            elif rc == 0:
                status = "succeeded"
            else:
                status = "failed"

            final_record = {
                **base_record, "status": status, "exit_code": rc, "signal": sig,
                "cleanup_confirmed": cleanup_confirmed, "drift_detected": drifted,
                "uncertain_reason": uncertain_reason, "finished_at": _utc_now(),
                "wall_secs": run_metrics["wall_secs"], "cpu_secs": run_metrics["cpu_secs"],
                "maxrss_kib": run_metrics["maxrss_kib"], "host_load_1m_after": _host_load_1m(),
                "log_sha256": _sha256_file(log_path) if log_path.is_file() else None,
                "log_bytes": log_path.stat().st_size if log_path.is_file() else None,
            }
            _atomic_write_json(state_path, final_record)

            results.append({
                "step_id": step_id, "action": "ran", "status": final_record["status"],
                "exit_code": final_record["exit_code"], "signal": final_record["signal"],
                "cleanup_confirmed": final_record["cleanup_confirmed"],
                "drift_detected": final_record["drift_detected"], "wall_secs": final_record["wall_secs"],
                "cpu_secs": final_record["cpu_secs"], "log_path": str(log_path),
            })
            if not emit_json:
                cpu_str = f", cpu={final_record['cpu_secs']}s" if final_record["cpu_secs"] is not None else ""
                print(f"[{idx}/{len(steps)}] {final_record['status'].upper()} {step_id} (rc={final_record['exit_code']}, wall={final_record['wall_secs']}s{cpu_str})", flush=True)

            if final_record["status"] != "succeeded":
                overall_rc = final_record["exit_code"] or (130 if final_record["status"] == "interrupted" else 1)
                break

        metrics_summary = _compute_metrics_summary(state_dir, task_id=task_id, steps=plan["steps"], expected_fingerprints=expected_fps)
        summary = {
            "task_id": task_id, "state_dir": str(state_dir), "reattach_wait_secs": reattach_wait_secs,
            "drift_aborted": drift_aborted, "clean_worktree": not snapshot["working_tree_dirty"],
            "head_oid": snapshot["head_oid"], "head_tree_oid": snapshot["head_tree_oid"],
            "all_planned_steps_succeeded": overall_rc == 0 and not drift_aborted and metrics_summary["all_planned_steps_succeeded"] and not only_steps,
            "final_approval_attested": False,
            "additional_gates_not_run": plan["additional_gates_not_run"],
            "unresolved_judgments": [j["id"] for j in plan["judgments"]],
            "exit_code": overall_rc, "results": results, "metrics": metrics_summary,
        }
        if emit_json:
            print(json.dumps(summary, indent=2, sort_keys=True))
        else:
            print(
                f"\nverify-plan: exit={overall_rc} | completed={metrics_summary['completed_planned_steps']}/{metrics_summary['planned_steps']} "
                f"| clean_worktree={summary['clean_worktree']} | additional_gates_not_run={len(plan['additional_gates_not_run'])} "
                f"| unresolved_judgments={len(plan['judgments'])} | final_approval_attested=False\n"
                f"  {metrics_summary['mdk_metrics_comment']}"
            )
        return overall_rc
    finally:
        # Close without LOCK_UN so any surviving descendant holding the inherited fd keeps run.lock held.
        os.close(run_lock_fd)


def _format_plan_text(plan: dict[str, Any], snapshot: dict[str, Any]) -> str:
    mode = "full" if plan["full"] else "fast"
    source_note = " [preview from intended paths; will recompute against actual diff]" if plan.get("plan_source") == "intended_paths" else ""
    lines = [
        f"verify-plan ({mode} mode, base={plan['base_ref']}){source_note}",
        f"  head={snapshot['head_oid'][:10]} tree={snapshot['head_tree_oid'][:10]} merge-base={snapshot['merge_base_oid'][:10]} worktree={'DIRTY' if snapshot['working_tree_dirty'] else 'clean'}",
        f"  changed files: {len(plan['files'])} | direct crates: {', '.join(plan['raw_changed_crates']) or 'none'} | rdep checks: {', '.join(plan['reverse_dependent_check_crates']) or 'none'}",
    ]
    drift = plan.get("path_drift")
    if drift is not None:
        if drift["drifted"]:
            lines.append("  PATH DRIFT DETECTED (plan recomputed against actual diff):")
            if drift["intended_only"]:
                lines.append(f"    planned but not in diff: {', '.join(drift['intended_only'])}")
            if drift["unexpected_in_diff"]:
                lines.append(f"    unexpected in diff: {', '.join(drift['unexpected_in_diff'])}")
        else:
            lines.append("  intended paths match actual diff exactly")
    lines.append("\nPlanned whole commands:")
    if not plan["steps"]:
        lines.append("  (none)")
    for idx, step in enumerate(plan["steps"], 1):
        lines.append(f"  {idx}. [{step['phase']}] {step['step_id']} ({step['rule']})\n     reason: {step['reason']}\n     cmd:    {shlex.join(step['command'])}")
    if plan["additional_gates_not_run"]:
        lines.append("\nAdditional gates NOT executed by this runner (run separately):")
        lines.extend(f"  - {g['gate']} ({g['rule']}): {g['reason']}" for g in plan["additional_gates_not_run"])
    if plan["indicated_test_owners"]:
        lines.append("\nIndicated focused test owners (for iteration / flake-stress):")
        lines.extend(f"  - {o['source']} -> {o['suggested_stress']}" for o in plan["indicated_test_owners"])
    lines.append("\nDecisions requiring human or agent judgment:")
    lines.extend(f"  - [{j['id']}] {j['topic']}: {j['question']}\n    context: {j['applies_reason']}\n    if yes:  {j['if_yes']}" for j in plan["judgments"])
    return "\n".join(lines)


def cmd_plan(args: argparse.Namespace) -> int:
    root = args.root.resolve()
    snapshot = compute_worktree_snapshot(root, args.base)
    state_dir = args.state_dir.resolve() if args.state_dir else (_default_state_dir(root, args.task) if args.task else None)
    intended = list(args.intended_path) if args.intended_path else (_load_saved_intended_paths(state_dir) if state_dir else None)
    files_for_plan, plan_source = (snapshot["changed_files"], "actual_diff") if snapshot["changed_files"] else ((sorted(set(intended)), "intended_paths") if intended else ([], "actual_diff"))
    plan = build_plan(
        root=root, files=files_for_plan, metadata=cargo_metadata_no_deps(root),
        features=read_justfile_test_features(root), full=args.full, base=args.base,
        intended_paths=intended if plan_source == "actual_diff" else None,
    )
    plan["plan_source"] = plan_source
    if intended is not None:
        plan["intended_paths"] = sorted(set(intended))
    if state_dir is not None:
        _validate_state_dir_not_tracked(root, state_dir)
        _ensure_private_dir(state_dir)
        tools_fp = compute_tools_fingerprint(root)
        env_fp, env_keys_present = compute_env_fingerprint()
        task_id = args.task or "default"
        expected_fps = {
            s["step_id"]: compute_step_fingerprint(
                task_id=task_id, step=s, snapshot=snapshot, tools_fingerprint=tools_fp, env_fingerprint=env_fp, full=args.full, cwd=root
            )
            for s in plan["steps"]
        }
        _atomic_write_json(state_dir / "plan.json", {
            **plan, "task_id": task_id, "snapshot": {k: v for k, v in snapshot.items() if k != "changed_files"},
            "tools_fingerprint": tools_fp, "env_fingerprint": env_fp, "env_keys_hashed": env_keys_present,
            "step_fingerprints": expected_fps, "updated_at": _utc_now(),
        })
    print(json.dumps({"plan": plan, "snapshot": {k: v for k, v in snapshot.items() if k != "changed_files"}}, indent=2, sort_keys=True) if args.json else _format_plan_text(plan, snapshot))
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    root, task_id = args.root.resolve(), args.task or "default"
    return execute_plan(
        root=root, base=args.base, full=args.full, task_id=task_id,
        state_dir=args.state_dir.resolve() if args.state_dir else _default_state_dir(root, task_id),
        resume=args.resume, require_clean=args.require_clean, wait_running=args.wait_running,
        only_steps=args.only, emit_json=args.json,
    )


def _live_plan_evaluation(root: Path, state_dir: Path, task_id: str) -> tuple[list[dict[str, Any]], dict[str, str], dict[str, Any] | None]:
    """Recompute expected fingerprints against the live repo for the saved plan (fail closed if missing)."""
    plan_file = state_dir / "plan.json"
    if not plan_file.is_file():
        return [], {}, None
    try:
        saved = json.loads(plan_file.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return [], {}, None
    steps = [s for s in saved.get("steps", []) if isinstance(s, dict) and "step_id" in s and "command" in s]
    base_ref = saved.get("base_ref") or "origin/master"
    full = bool(saved.get("full"))
    try:
        live_snapshot = compute_worktree_snapshot(root, base_ref)
        live_tools = compute_tools_fingerprint(root)
        live_env, _ = compute_env_fingerprint()
    except (OSError, subprocess.CalledProcessError):
        return steps, {}, None
    expected_fps = {
        s["step_id"]: compute_step_fingerprint(
            task_id=task_id, step=s, snapshot=live_snapshot, tools_fingerprint=live_tools, env_fingerprint=live_env, full=full, cwd=root
        )
        for s in steps
    }
    return steps, expected_fps, live_snapshot


def cmd_status(args: argparse.Namespace) -> int:
    root, task_id = args.root.resolve(), args.task or "default"
    state_dir = args.state_dir.resolve() if args.state_dir else _default_state_dir(root, task_id)
    if not state_dir.is_dir():
        print(json.dumps({"state_dir": str(state_dir), "exists": False, "runner_active": False, "steps": []}, indent=2) if args.json else f"verify-plan: no recorded state in {state_dir}")
        return 0
    runner_active, statuses = _is_lock_held(state_dir / "run.lock"), _collect_all_step_statuses(state_dir)
    planned_steps, expected_fps, live_snapshot = _live_plan_evaluation(root, state_dir, task_id)
    planned_by_id = {s["step_id"]: s for s in planned_steps}
    metrics = _compute_metrics_summary(state_dir, task_id=task_id, steps=planned_steps, expected_fingerprints=expected_fps)
    step_rows = []
    for s in statuses:
        sid = s["step_id"]
        fresh, stale_reason = False, None
        if sid in planned_by_id and sid in expected_fps:
            fresh, stale_reason, _ = can_resume_step(state_dir=state_dir, task_id=task_id, step=planned_by_id[sid], expected_fingerprint=expected_fps[sid])
        step_rows.append({
            "step_id": sid, "status": s["effective_status"], "fresh_for_current_inputs": fresh,
            "stale_reason": None if fresh else stale_reason, "lock_held": s["lock_held"], "reason": s["reason"],
            "exit_code": s["record"].get("exit_code") if s["record"] else None,
            "signal": s["record"].get("signal") if s["record"] else None,
            "wall_secs": s["record"].get("wall_secs") if s["record"] else None,
            "cpu_secs": s["record"].get("cpu_secs") if s["record"] else None,
            "cleanup_confirmed": s["record"].get("cleanup_confirmed") if s["record"] else False,
            "drift_detected": s["record"].get("drift_detected") if s["record"] else False,
            "log_path": str(state_dir / s["record"]["log_path"]) if (s["record"] and s["record"].get("log_path")) else None,
        })
    payload = {
        "state_dir": str(state_dir), "exists": True, "runner_active": runner_active,
        "live_head_oid": live_snapshot["head_oid"] if live_snapshot else None,
        "steps": step_rows, "metrics": metrics,
    }
    if args.json:
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        print(f"verify-plan status ({state_dir}) | runner_active={runner_active}")
        for row in step_rows:
            fresh_tag = "fresh" if row["fresh_for_current_inputs"] else f"stale: {row['stale_reason'] or row['status']}"
            detail = f"rc={row['exit_code']} wall={row['wall_secs']}s, {fresh_tag}" if row["exit_code"] is not None else (row["reason"] or "")
            print(f"  - {row['step_id']}: {row['status']} ({detail})")
        print(f"  {metrics['mdk_metrics_comment']}")
    return 0


def cmd_metrics(args: argparse.Namespace) -> int:
    root, task_id = args.root.resolve(), args.task or "default"
    state_dir = args.state_dir.resolve() if args.state_dir else _default_state_dir(root, task_id)
    planned_steps, expected_fps, _ = _live_plan_evaluation(root, state_dir, task_id)
    summary = _compute_metrics_summary(state_dir, task_id=task_id, steps=planned_steps, expected_fingerprints=expected_fps)
    print(json.dumps(summary, indent=2, sort_keys=True) if args.json else summary["mdk_metrics_comment"])
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Opt-in local verification planner and resumable whole-command runner for MDK.")
    sub = parser.add_subparsers(dest="subcommand", required=True)
    for name, fn, help_text in (
        ("plan", cmd_plan, "Show planned whole commands, reasons, out-of-scope gates, and judgment decisions."),
        ("run", cmd_run, "Run planned whole commands with private logs and atomic fail-closed resume state."),
        ("status", cmd_status, "Inspect running, interrupted, failed, uncertain, and confirmed steps."),
        ("metrics", cmd_metrics, "Emit mdk-metrics summary from confirmed step records."),
    ):
        p = sub.add_parser(name, help=help_text)
        p.add_argument("--root", type=Path, default=ROOT)
        p.add_argument("--task", default=None if name == "plan" else "default")
        p.add_argument("--state-dir", type=Path, default=None)
        p.add_argument("--json", action="store_true")
        if name in ("plan", "run"):
            p.add_argument("--base", default="origin/master")
            p.add_argument("--full", action="store_true")
        if name == "plan":
            p.add_argument("--intended-path", action="append", default=None)
        if name == "run":
            p.add_argument("--resume", action="store_true")
            p.add_argument("--require-clean", action="store_true")
            p.add_argument("--wait-running", action="store_true")
            p.add_argument("--only", action="append", default=None)
        p.set_defaults(func=fn)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
