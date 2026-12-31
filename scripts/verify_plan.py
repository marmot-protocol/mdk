#!/usr/bin/env python3
"""Opt-in local verification planner and resumable whole-command runner for MDK.

Reuses `scripts/dependents_nextest.py` selection logic and `.agents/land-change.md`
rules, delegates crate verification directly to `just dependents-nextest`, keeps both
Clippy profiles and distinct e2e smokes intact, surfaces out-of-scope gates and
unresolved human/agent judgments explicitly, and records private `0o600` per-step
logs and atomic state so interrupted runs resume only confirmed steps when the exact
commit and inputs still match.

Usage:
  python3 scripts/verify_plan.py plan [--start] [--base origin/master] [--full] [--intended-path PATH ...] [--json]
  python3 scripts/verify_plan.py run  [--base origin/master] [--full] [--task TASK_ID | --branch BRANCH] [--resume] [--wait-running]
  python3 scripts/verify_plan.py record --phase plan|edit|verify|review|ci|merge|cleanup|queue [--begin | --end | --cancel] [--key KEY] ...
  python3 scripts/verify_plan.py status [--task TASK_ID | --branch BRANCH] [--state-dir DIR] [--json]
  python3 scripts/verify_plan.py metrics [--task TASK_ID | --branch BRANCH] [--state-dir DIR] [--post-merge] [--body-file PATH | --pr NUM [--apply]] [--json]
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
import workflow_metrics  # noqa: E402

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
    "scripts/workflow_metrics.py", "scripts/test_workflow_metrics.py",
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
    "scripts/classify_ci_changes.py", "scripts/check_c_binding_parity.py", "scripts/workflow_metrics.py",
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
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _append_private_jsonl(path: Path, payload: dict[str, Any]) -> None:
    _ensure_private_dir(path.parent)
    encoded = (json.dumps(payload, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
    flags = os.O_CREAT | os.O_APPEND | os.O_RDWR | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags, 0o600)
    try:
        os.fchmod(fd, 0o600)
        # If an interrupted previous write left an unterminated fragment at EOF, start
        # this record on a new line so the next complete JSONL record is preserved.
        size = os.fstat(fd).st_size
        if size > 0 and os.pread(fd, 1, size - 1) != b"\n":
            encoded = b"\n" + encoded
        view = memoryview(encoded)
        while view:
            view = view[os.write(fd, view) :]
        os.fsync(fd)
    finally:
        os.close(fd)


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.is_file() or path.is_symlink():
        return []
    out: list[dict[str, Any]] = []
    with suppress(OSError):
        for raw_line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            line = raw_line.strip()
            if not line:
                continue
            with suppress(json.JSONDecodeError):
                obj = json.loads(line)
                if isinstance(obj, dict):
                    out.append(obj)
    return out


def _measure_target_bytes(target_dir: Path) -> int | None:
    if not target_dir.exists():
        return 0
    try:
        proc = subprocess.run(["du", "-sk", str(target_dir)], capture_output=True, text=True, check=False, timeout=10)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if proc.returncode != 0 or not proc.stdout.strip():
        return None
    parts = proc.stdout.split()
    return int(parts[0]) * 1024 if parts and parts[0].isdigit() else None


def _detect_cache_state(target_dir: Path) -> str:
    if (target_dir / ".rustc_info.json").is_file() or (target_dir / "debug").is_dir():
        return "warm"
    return "cold"


def _observe_verify_concurrency() -> int | None:
    """Count busy `mdk-verify.lock*` slots passively via Linux `/proc/locks` without opening or locking files.

    Note: on btrfs subvolumes where `os.stat().st_dev` differs from the filesystem device ID
    reported in `/proc/locks`, slots will not match and concurrency degrades cleanly to `None`.
    """
    if sys.platform != "linux" or os.environ.get("MDK_VERIFY_LOCK") == "0":
        return None
    locks_path = Path("/proc/locks")
    if not locks_path.is_file():
        return None
    try:
        lock_path = with_verify_lock._resolve_lock_path()
        if lock_path is None:
            return None
        slots = with_verify_lock.slot_count("verify-plan-probe")
        slot_ids: set[tuple[int, int, int]] = set()
        for slot in range(slots):
            slot_file = with_verify_lock._slot_path(lock_path, slot)
            try:
                st = os.stat(slot_file)
            except OSError:
                continue
            slot_ids.add((os.major(st.st_dev), os.minor(st.st_dev), st.st_ino))
        if not slot_ids:
            return None
        held_slots: set[tuple[int, int, int]] = set()
        for line in locks_path.read_text(encoding="utf-8", errors="replace").splitlines():
            parts = line.split()
            # Format: <id>: FLOCK ADVISORY WRITE <pid> <maj>:<min>:<ino> <start> <end>
            if len(parts) < 6:
                continue
            dev_ino = parts[5].split(":")
            if len(dev_ino) != 3:
                continue
            try:
                key = (int(dev_ino[0], 16), int(dev_ino[1], 16), int(dev_ino[2], 10))
            except ValueError:
                continue
            if key in slot_ids:
                held_slots.add(key)
        return len(held_slots) if held_slots else None
    except OSError:
        return None


def _sample_proc_tree_memory(root_pid: int) -> tuple[int | None, int | None]:
    """Return `(tree_pss_kib, tree_rss_kib)` across `root_pid` and all descendants on Linux.

    Uses `/proc/<pid>/smaps_rollup` PSS so shared pages across rustc/nextest workers are
    not double-counted (falling back to `None` when PSS cannot be read cleanly).
    """
    proc_root = Path("/proc")
    if sys.platform != "linux" or not proc_root.is_dir():
        return None, None
    children: dict[int, list[int]] = {}
    live_pids: set[int] = set()
    with suppress(OSError):
        for entry in os.listdir(proc_root):
            if not entry.isdigit():
                continue
            pid = int(entry)
            try:
                stat_text = (proc_root / entry / "stat").read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            rparen = stat_text.rfind(")")
            if rparen < 0:
                continue
            fields = stat_text[rparen + 2 :].split()
            if len(fields) < 2 or not fields[1].lstrip("-").isdigit():
                continue
            ppid = int(fields[1])
            live_pids.add(pid)
            children.setdefault(ppid, []).append(pid)
    if root_pid not in live_pids:
        return None, None

    tree: list[int] = []
    stack = [root_pid]
    seen: set[int] = set()
    while stack:
        cur = stack.pop()
        if cur in seen:
            continue
        seen.add(cur)
        tree.append(cur)
        stack.extend(children.get(cur, ()))

    pss_total = 0
    pss_complete = True
    pss_seen = False
    rss_total = 0
    rss_seen = False
    for pid in tree:
        p_dir = proc_root / str(pid)
        try:
            rollup = (p_dir / "smaps_rollup").read_text(encoding="utf-8", errors="replace")
            matched_pss = False
            for line in rollup.splitlines():
                if line.startswith("Pss:"):
                    toks = line.split()
                    if len(toks) >= 2 and toks[1].isdigit():
                        pss_total += int(toks[1])
                        pss_seen = True
                        matched_pss = True
                    break
            if not matched_pss:
                pss_complete = False
        except OSError:
            pss_complete = False
        with suppress(OSError):
            status_txt = (p_dir / "status").read_text(encoding="utf-8", errors="replace")
            for line in status_txt.splitlines():
                if line.startswith("VmRSS:"):
                    toks = line.split()
                    if len(toks) >= 2 and toks[1].isdigit():
                        rss_total += int(toks[1])
                        rss_seen = True
                    break
    return (pss_total if (pss_seen and pss_complete) else None), (rss_total if rss_seen else None)


def _scan_log_queue_secs(log_path: Path) -> tuple[float | None, bool]:
    """Return `(queue_secs, queue_unmeasured)` parsed from a step log.

    If `with_verify_lock.py` logged a slot wait (`all N slot(s) ... waiting...`) that never
    reached `acquired slot ... after X.Ys` (e.g., canceled mid-wait), returns `(None, True)`
    so unmeasured wait time is never reported as `0.0s` queue / 100% active.
    """
    if not log_path.is_file() or log_path.is_symlink():
        return None, False
    total = 0.0
    waiting_count = 0
    acquired_count = 0
    try:
        with log_path.open("r", encoding="utf-8", errors="replace") as handle:
            for line in handle:
                if "verify-lock" not in line:
                    continue
                if workflow_metrics.VERIFY_LOCK_WAITING_RE.search(line):
                    waiting_count += 1
                matches = list(workflow_metrics.VERIFY_LOCK_WAIT_RE.finditer(line))
                if matches:
                    acquired_count += len(matches)
                    total += sum(float(m.group(1)) for m in matches)
    except OSError:
        return None, False
    if waiting_count > acquired_count:
        return None, True
    return round(total, 3), False


def _load_or_init_task_meta(
    state_dir: Path,
    *,
    task_id: str,
    target_dir: Path,
    workload: str | None = None,
    concurrency: int | None = None,
    tier: str | None = None,
    branch: str | None = None,
    pr_number: int | None = None,
) -> dict[str, Any]:
    meta_path = state_dir / "task_meta.json"
    meta: dict[str, Any] = {}
    if meta_path.is_file() and not meta_path.is_symlink():
        with suppress(OSError, json.JSONDecodeError):
            loaded = json.loads(meta_path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                meta = loaded
    changed = False
    if meta.get("schema_version") != SCHEMA_VERSION:
        meta["schema_version"] = SCHEMA_VERSION
        changed = True
    if meta.get("task_id") != task_id:
        meta["task_id"] = task_id
        changed = True
    if "initial_cache_state" not in meta:
        meta["initial_cache_state"] = _detect_cache_state(target_dir)
        meta["created_at"] = _utc_now()
        changed = True
    if branch and not meta.get("branch"):
        meta["branch"] = branch
        changed = True
    if workload and meta.get("workload") != workload:
        meta["workload"] = workload
        changed = True
    if isinstance(concurrency, int) and not isinstance(concurrency, bool) and concurrency >= 1:
        if meta.get("concurrency") != concurrency:
            meta["concurrency"] = concurrency
            changed = True
    if tier in workflow_metrics.KNOWN_TIERS and meta.get("tier") != tier:
        meta["tier"] = tier
        changed = True
    if isinstance(pr_number, int) and not isinstance(pr_number, bool) and pr_number >= 1:
        if meta.get("pr_number") != pr_number:
            meta["pr_number"] = pr_number
            changed = True
    if changed:
        _atomic_write_json(meta_path, meta)
    return meta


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


def _external_state_root() -> Path:
    configured = os.environ.get("XDG_STATE_HOME", "").strip()
    base = Path(configured).expanduser() if configured else (Path.home() / ".local" / "state")
    return base / "mdk-verify-plan"


def _normalize_remote_url(raw: str) -> str:
    url = raw.strip().rstrip("/")
    if url.endswith(".git"):
        url = url[:-4]
    scheme_match = re.match(r"^(?:https?|ssh)://(?:[^@/]+@)?([^/:]+)(?::\d+)?/(.+)$", url)
    if scheme_match:
        return f"{scheme_match.group(1).lower()}/{scheme_match.group(2)}"
    scp_match = re.match(r"^(?:[^@/]+@)?([^:/]+):(.+)$", url)
    if scp_match and "://" not in url:
        return f"{scp_match.group(1).lower()}/{scp_match.group(2)}"
    return url


def _repo_key(root: Path) -> str:
    """Stable key identifying this repository across linked worktrees, ovnfs checkouts, and post-merge cleanup."""
    origin_proc = subprocess.run(
        ["git", "--no-optional-locks", "-C", str(root), "remote", "get-url", "origin"],
        check=False,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="surrogateescape",
    )
    origin = origin_proc.stdout.strip() if origin_proc.returncode == 0 else ""
    if origin:
        source = f"origin:{_normalize_remote_url(origin)}"
    else:
        common_proc = subprocess.run(
            ["git", "--no-optional-locks", "-C", str(root), "rev-parse", "--git-common-dir"],
            check=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="surrogateescape",
        )
        if common_proc.returncode == 0 and common_proc.stdout.strip():
            common_path = Path(common_proc.stdout.strip())
            if not common_path.is_absolute():
                common_path = root / common_path
            source = f"common:{common_path.resolve()}"
        else:
            source = f"root:{root.resolve()}"
    return hashlib.sha256(source.encode("utf-8", errors="surrogateescape")).hexdigest()[:12]


def _current_branch(root: Path) -> str | None:
    proc = subprocess.run(
        ["git", "--no-optional-locks", "-C", str(root), "symbolic-ref", "--quiet", "--short", "HEAD"],
        check=False,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="surrogateescape",
    )
    if proc.returncode != 0:
        return None
    branch = proc.stdout.strip()
    return branch or None


def _branch_task_id(branch: str) -> str:
    cleaned = branch.strip()
    if not cleaned:
        raise ValueError("branch name cannot be empty")
    slug = re.sub(r"[^A-Za-z0-9._-]+", "-", cleaned)
    slug = re.sub(r"\.\.+", "-", slug).strip(".-")[:48] or "branch"
    digest = hashlib.sha256(cleaned.encode("utf-8", errors="surrogateescape")).hexdigest()[:10]
    return f"br-{slug}-{digest}"


def _checkout_task_id(root: Path) -> str:
    digest = hashlib.sha256(str(root.resolve()).encode("utf-8", errors="surrogateescape")).hexdigest()[:12]
    return f"wt-{digest}"


def _default_state_dir(root: Path, task_id: str) -> Path:
    return _external_state_root() / _repo_key(root) / _validate_id("task_id", task_id)


def _resolve_task_context(
    root: Path,
    *,
    task: str | None = None,
    branch: str | None = None,
    state_dir: Path | None = None,
) -> tuple[str, Path, str | None]:
    """Resolve `(task_id, state_dir, branch_name)` consistently across worktrees and post-merge cleanup."""
    if task is not None and branch is not None:
        raise ValueError("pass either --task or --branch, not both")
    if branch is not None:
        branch_name: str | None = branch.strip()
        if not branch_name:
            raise ValueError("--branch cannot be empty")
        task_id = _branch_task_id(branch_name)
    elif task is not None:
        task_id = _validate_id("task_id", task)
        cur = _current_branch(root)
        branch_name = cur if (cur and cur not in ("master", "main")) else None
    else:
        cur = _current_branch(root)
        if cur and cur not in ("master", "main"):
            task_id = _branch_task_id(cur)
            branch_name = cur
        else:
            task_id = _checkout_task_id(root)
            branch_name = cur
    resolved_state = state_dir.resolve() if state_dir is not None else _default_state_dir(root, task_id)
    return task_id, resolved_state, branch_name


def _acquire_record_lock(state_dir: Path) -> int:
    fd = _open_private_lock(state_dir / "record.lock")
    if fcntl is not None:
        fcntl.flock(fd, fcntl.LOCK_EX)
    return fd


def _release_lock_fd(fd: int) -> None:
    try:
        if fcntl is not None:
            with suppress(OSError):
                fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        os.close(fd)


def _load_open_phases(state_dir: Path) -> dict[str, dict[str, Any]]:
    path = state_dir / "open_phases.json"
    if not path.is_file() or path.is_symlink():
        return {}
    try:
        loaded = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    if not isinstance(loaded, dict):
        return {}
    entries = loaded.get("open_phases")
    if not isinstance(entries, dict):
        return {}
    return {str(k): v for k, v in entries.items() if isinstance(v, dict)}


def _save_open_phases(state_dir: Path, entries: dict[str, dict[str, Any]]) -> None:
    _atomic_write_json(
        state_dir / "open_phases.json",
        {"schema_version": SCHEMA_VERSION, "open_phases": entries, "updated_at": _utc_now()},
    )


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
        (any(f in {"scripts/morning_digest.py", "scripts/test_morning_digest.py", "scripts/workflow_metrics.py", "scripts/test_workflow_metrics.py"} for f in files), "just morning-digest-contract", "AGENTS.md", "Morning digest or workflow metrics script touched"),
        (any(f.startswith("scripts/agent_rules/") or f == "AGENTS.md" or f.endswith("/AGENTS.md") or (f.startswith(".agents/") and f.endswith(".md")) for f in files), "just agent-rules-gate", "AGENTS.md", "Agent instructions, skill rules, or agent-rule module touched"),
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
        "workload": workflow_metrics.classify_workload(raw_changed, full=full, has_shared_input=has_shared_input),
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
    started_epoch = time.time()
    peak_pss_kib: int | None = None
    peak_rss_kib: int | None = None
    peak_concurrency: int | None = None
    next_sample_at = t0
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
            now_mono = time.monotonic()
            if now_mono >= next_sample_at:
                with suppress(OSError):
                    pss_kib, rss_kib = _sample_proc_tree_memory(proc.pid)
                    if pss_kib is not None:
                        peak_pss_kib = pss_kib if peak_pss_kib is None else max(peak_pss_kib, pss_kib)
                    if rss_kib is not None:
                        peak_rss_kib = rss_kib if peak_rss_kib is None else max(peak_rss_kib, rss_kib)
                    c_obs = _observe_verify_concurrency()
                    if c_obs is not None:
                        peak_concurrency = c_obs if peak_concurrency is None else max(peak_concurrency, c_obs)
                next_sample_at = now_mono + 1.0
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
    maxrss_kib: int | None = None
    if usage is not None:
        raw_rss = int(usage.ru_maxrss)
        maxrss_kib = raw_rss // 1024 if sys.platform == "darwin" else raw_rss
    return {
        "exit_code": exit_code, "signal": term_signal, "cancelled": cancelled_sig is not None,
        "pgrp_gone": pgrp_gone, "wrapper_signal_killed": wrapper_signal_killed,
        "started_epoch": round(started_epoch, 3), "finished_epoch": round(time.time(), 3),
        "wall_secs": round(time.monotonic() - t0, 3),
        "cpu_secs": round(usage.ru_utime + usage.ru_stime, 3) if usage is not None else None,
        "maxrss_kib": maxrss_kib,
        "peak_pss_kib": peak_pss_kib,
        "peak_rss_kib": peak_rss_kib,
        "concurrency_observed": peak_concurrency,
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


def _load_all_attempts(state_dir: Path) -> list[dict[str, Any]]:
    attempts = _read_jsonl(state_dir / "attempts.jsonl")
    seen_ids = {a.get("attempt_id") for a in attempts if a.get("attempt_id") is not None}
    seen_keys = {(a.get("step_id"), a.get("started_at")) for a in attempts}
    # Include any interrupted/SIGKILLed step records whose completion was never appended to attempts.jsonl.
    for inspected in _collect_all_step_statuses(state_dir):
        rec = inspected.get("record")
        if not isinstance(rec, dict):
            continue
        aid = rec.get("attempt_id")
        if aid is not None and aid in seen_ids:
            continue
        if aid is None and (rec.get("step_id"), rec.get("started_at")) in seen_keys:
            continue
        if inspected["effective_status"] in ("interrupted", "failed", "uncertain", "succeeded"):
            entry = {**rec, "status": inspected["effective_status"]}
            if entry["status"] == "interrupted" and entry.get("wall_secs") is None:
                entry["queue_unmeasured"] = True
            attempts.append(entry)
    return attempts


def _load_target_samples(state_dir: Path) -> list[tuple[float, int]]:
    samples: list[tuple[float, int]] = []
    for row in _read_jsonl(state_dir / "target_samples.jsonl"):
        ts = row.get("ts")
        size_b = row.get("bytes")
        if isinstance(ts, (int, float)) and isinstance(size_b, int) and not isinstance(size_b, bool):
            samples.append((float(ts), size_b))
    return samples


def _compute_metrics_summary(
    state_dir: Path,
    *,
    task_id: str,
    steps: list[dict[str, Any]],
    expected_fingerprints: dict[str, str],
    workload: str | None = None,
    concurrency_override: int | None = None,
    tier_override: str | None = None,
) -> dict[str, Any]:
    """Derive passing + spent + lifecycle metrics via `workflow_metrics.summarize_task_metrics`."""
    confirmed_records: dict[str, dict[str, Any]] = {}
    for step in steps:
        sid = step["step_id"]
        fp = expected_fingerprints.get(sid)
        if not fp:
            continue
        ok, _reason, rec = can_resume_step(state_dir=state_dir, task_id=task_id, step=step, expected_fingerprint=fp)
        if ok and rec is not None:
            confirmed_records[sid] = rec

    meta: dict[str, Any] = {}
    meta_path = state_dir / "task_meta.json"
    if meta_path.is_file() and not meta_path.is_symlink():
        with suppress(OSError, json.JSONDecodeError):
            loaded = json.loads(meta_path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                meta = loaded

    eff_workload = workload or meta.get("workload")
    if not eff_workload and (state_dir / "plan.json").is_file():
        with suppress(OSError, json.JSONDecodeError):
            plan_doc = json.loads((state_dir / "plan.json").read_text(encoding="utf-8"))
            if isinstance(plan_doc, dict):
                eff_workload = plan_doc.get("workload")

    summary = workflow_metrics.summarize_task_metrics(
        planned_steps=steps,
        confirmed_records=confirmed_records,
        attempts=_load_all_attempts(state_dir),
        events=_read_jsonl(state_dir / "events.jsonl"),
        target_samples=_load_target_samples(state_dir),
        workload=eff_workload,
        cache_state=meta.get("initial_cache_state"),
        concurrency=concurrency_override if concurrency_override is not None else meta.get("concurrency"),
        tier=tier_override or meta.get("tier") or "0a",
    )
    confirmed_cmds = [
        shlex.join(confirmed_records[step["step_id"]]["command"])
        for step in steps
        if step["step_id"] in confirmed_records and isinstance(confirmed_records[step["step_id"]].get("command"), list)
    ]
    summary["confirmed_commands"] = confirmed_cmds
    summary["local_checks"] = "; ".join(confirmed_cmds) if confirmed_cmds else None
    return summary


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
    concurrency: int | None = None, tier: str | None = None,
    branch: str | None = None,
) -> int:
    _validate_id("task_id", task_id)
    _validate_state_dir_not_tracked(root, state_dir)
    for sub in (state_dir, state_dir / "steps", state_dir / "logs"):
        _ensure_private_dir(sub)

    reattach_start_epoch = time.time()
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
        if reattach_wait_secs > 0:
            _append_private_jsonl(
                state_dir / "events.jsonl",
                {
                    "schema_version": SCHEMA_VERSION,
                    "kind": "reattach_wait",
                    "wait_secs": reattach_wait_secs,
                    "started_epoch": round(reattach_start_epoch, 3),
                    "finished_epoch": round(time.time(), 3),
                    "recorded_at": _utc_now(),
                },
            )
        snapshot = compute_worktree_snapshot(root, base)
        if require_clean and snapshot["working_tree_dirty"]:
            print("verify-plan: refusing --require-clean run on a dirty working tree", file=sys.stderr, flush=True)
            return 2

        plan = build_plan(
            root=root, files=snapshot["changed_files"], metadata=cargo_metadata_no_deps(root),
            features=read_justfile_test_features(root), full=full, base=base, intended_paths=_load_saved_intended_paths(state_dir),
        )
        target_dir = _target_dir(root)
        _load_or_init_task_meta(
            state_dir,
            task_id=task_id,
            target_dir=target_dir,
            workload=plan.get("workload"),
            concurrency=concurrency,
            tier=tier,
            branch=branch,
        )
        init_target_bytes = _measure_target_bytes(target_dir)
        if init_target_bytes is not None:
            _append_private_jsonl(
                state_dir / "target_samples.jsonl",
                {"ts": round(time.time(), 3), "bytes": init_target_bytes, "tag": "run_start"},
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
            **plan, "task_id": task_id, "cwd": str(root.resolve()),
            "snapshot": {k: v for k, v in snapshot.items() if k != "changed_files"},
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

        # Reconcile ALL unjournaled step records (both stale `running` records from SIGKILL
        # and terminal records written just before a crash ahead of `attempts.jsonl` append)
        # under `run.lock` before allocating any new `attempt_id`. Narrow error suppression
        # strictly to reading/decoding prior records so recovery write failures propagate.
        existing_attempts = _read_jsonl(state_dir / "attempts.jsonl")
        seen_attempt_ids = {int(a["attempt_id"]) for a in existing_attempts if isinstance(a.get("attempt_id"), int)}
        seen_fallback_keys = {(a.get("step_id"), a.get("started_at")) for a in existing_attempts}
        next_attempt_id = max(seen_attempt_ids, default=0) + 1
        steps_dir = state_dir / "steps"
        if steps_dir.is_dir():
            for rec_path in sorted(steps_dir.glob("*.json")):
                if rec_path.is_symlink() or not rec_path.is_file():
                    continue
                try:
                    prior_rec = json.loads(rec_path.read_text(encoding="utf-8"))
                except (OSError, json.JSONDecodeError):
                    continue
                if not isinstance(prior_rec, dict):
                    continue
                prior_status = prior_rec.get("status")
                if prior_status not in ("running", "succeeded", "failed", "interrupted", "uncertain"):
                    continue
                prior_sid = prior_rec.get("step_id")
                if prior_status == "running" and isinstance(prior_sid, str) and _is_lock_held(
                    steps_dir / f"{_safe_filename(prior_sid)}.lock"
                ):
                    continue
                prior_aid = prior_rec.get("attempt_id")
                already_logged = (
                    (isinstance(prior_aid, int) and prior_aid in seen_attempt_ids)
                    or (prior_aid is None and (prior_sid, prior_rec.get("started_at")) in seen_fallback_keys)
                )
                if already_logged:
                    continue
                if not isinstance(prior_aid, int):
                    prior_aid = next_attempt_id
                    next_attempt_id += 1
                else:
                    next_attempt_id = max(next_attempt_id, prior_aid + 1)
                seen_attempt_ids.add(prior_aid)
                seen_fallback_keys.add((prior_sid, prior_rec.get("started_at")))
                if prior_status == "running":
                    reconciled_rec = {
                        **prior_rec,
                        "attempt_id": prior_aid,
                        "status": "interrupted",
                        "cleanup_confirmed": False,
                        "queue_secs": None,
                        "queue_unmeasured": True,
                        "uncertain_reason": prior_rec.get("uncertain_reason")
                        or "prior runner exited abnormally before writing completion record",
                    }
                    _append_private_jsonl(state_dir / "attempts.jsonl", reconciled_rec)
                    _atomic_write_json(rec_path, reconciled_rec)
                else:
                    reconciled_rec = {**prior_rec, "attempt_id": prior_aid}
                    _append_private_jsonl(state_dir / "attempts.jsonl", reconciled_rec)
                    if prior_rec.get("attempt_id") != prior_aid:
                        _atomic_write_json(rec_path, reconciled_rec)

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
                    _append_private_jsonl(
                        state_dir / "events.jsonl",
                        {
                            "schema_version": SCHEMA_VERSION,
                            "kind": "resumed",
                            "step_id": step_id,
                            "prior_wall_secs": prior.get("wall_secs"),
                            "recorded_at": _utc_now(),
                        },
                    )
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

            attempt_id = next_attempt_id
            next_attempt_id += 1
            seen_attempt_ids.add(attempt_id)
            target_before_bytes = _measure_target_bytes(target_dir)
            pre_watermark = compute_stat_watermark(root)
            base_record: dict[str, Any] = {
                "schema_version": SCHEMA_VERSION, "attempt_id": attempt_id, "task_id": task_id,
                "step_id": step_id, "phase": step["phase"],
                "rule": step["rule"], "reason": step["reason"], "command": list(step["command"]),
                "status": "running", "exit_code": None, "signal": None, "cleanup_confirmed": False,
                "drift_detected": False, "uncertain_reason": None, "started_at": _utc_now(), "finished_at": None,
                "started_epoch": round(time.time(), 3), "finished_epoch": None,
                "wall_secs": None, "cpu_secs": None, "maxrss_kib": None,
                "peak_pss_kib": None, "peak_rss_kib": None, "queue_secs": None,
                "concurrency_observed": concurrency,
                "target_before_bytes": target_before_bytes, "target_after_bytes": None,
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
            target_after_bytes = _measure_target_bytes(target_dir)
            if target_after_bytes is not None:
                _append_private_jsonl(
                    state_dir / "target_samples.jsonl",
                    {"ts": run_metrics["finished_epoch"], "bytes": target_after_bytes, "tag": step_id},
                )
            step_queue_secs, step_queue_unmeasured = _scan_log_queue_secs(log_path)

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
                "started_epoch": run_metrics["started_epoch"], "finished_epoch": run_metrics["finished_epoch"],
                "wall_secs": run_metrics["wall_secs"], "cpu_secs": run_metrics["cpu_secs"],
                "maxrss_kib": run_metrics["maxrss_kib"],
                "peak_pss_kib": run_metrics["peak_pss_kib"], "peak_rss_kib": run_metrics["peak_rss_kib"],
                "queue_secs": step_queue_secs, "queue_unmeasured": step_queue_unmeasured,
                "concurrency_observed": concurrency if concurrency is not None else run_metrics["concurrency_observed"],
                "target_after_bytes": target_after_bytes,
                "host_load_1m_after": _host_load_1m(),
                "log_sha256": _sha256_file(log_path) if log_path.is_file() else None,
                "log_bytes": log_path.stat().st_size if log_path.is_file() else None,
            }
            _atomic_write_json(state_path, final_record)
            _append_private_jsonl(state_dir / "attempts.jsonl", final_record)

            results.append({
                "step_id": step_id, "action": "ran", "status": final_record["status"],
                "exit_code": final_record["exit_code"], "signal": final_record["signal"],
                "cleanup_confirmed": final_record["cleanup_confirmed"],
                "drift_detected": final_record["drift_detected"], "wall_secs": final_record["wall_secs"],
                "cpu_secs": final_record["cpu_secs"], "queue_secs": final_record["queue_secs"],
                "log_path": str(log_path),
            })
            if not emit_json:
                cpu_str = f", cpu={final_record['cpu_secs']}s" if final_record["cpu_secs"] is not None else ""
                print(f"[{idx}/{len(steps)}] {final_record['status'].upper()} {step_id} (rc={final_record['exit_code']}, wall={final_record['wall_secs']}s{cpu_str})", flush=True)

            if final_record["status"] != "succeeded":
                overall_rc = final_record["exit_code"] or (130 if final_record["status"] == "interrupted" else 1)
                break

        metrics_summary = _compute_metrics_summary(
            state_dir,
            task_id=task_id,
            steps=plan["steps"],
            expected_fingerprints=expected_fps,
            workload=plan.get("workload"),
            concurrency_override=concurrency,
            tier_override=tier,
        )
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


def _has_confirmed_clean_plan(state_dir: Path, task_id: str) -> tuple[bool, dict[str, Any] | None]:
    saved_steps, saved_fps, saved_plan = _saved_plan_evaluation(state_dir, task_id)
    if saved_plan is None or not saved_steps or not saved_fps:
        return False, None
    saved_snap = saved_plan.get("snapshot")
    if not isinstance(saved_snap, dict) or saved_snap.get("working_tree_dirty") is not False:
        return False, None
    for step in saved_steps:
        fp = saved_fps.get(step["step_id"])
        if fp and can_resume_step(state_dir=state_dir, task_id=task_id, step=step, expected_fingerprint=fp)[0]:
            return True, saved_plan
    return False, None


VERIFY_PLAN_ROOT_FILES = (
    "plan.json",
    "task_meta.json",
    "events.jsonl",
    "attempts.jsonl",
    "target_samples.jsonl",
    "open_phases.json",
)


def _reset_task_state(state_dir: Path, expected_task_id: str) -> None:
    """Remove only verify-plan-owned artifacts inside `state_dir` after verifying task ownership.

    Caller must hold `record.lock` and an exclusive `run.lock` across reset and re-init.
    """
    meta_path = state_dir / "task_meta.json"
    existing_entries = [p.name for p in state_dir.iterdir() if p.name not in ("record.lock", "run.lock")]
    if existing_entries:
        if not meta_path.is_file() or meta_path.is_symlink():
            raise RuntimeError(
                f"refusing to --reset {state_dir}: directory contains existing files without verify-plan task_meta.json"
            )
        try:
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise RuntimeError(f"refusing to --reset {state_dir}: unreadable task_meta.json ({exc})") from exc
        if (
            not isinstance(meta, dict)
            or meta.get("schema_version") != SCHEMA_VERSION
            or meta.get("task_id") != expected_task_id
        ):
            raise RuntimeError(
                f"refusing to --reset {state_dir}: task_meta.json does not belong to task {expected_task_id!r}"
            )
    for rel in VERIFY_PLAN_ROOT_FILES:
        target = state_dir / rel
        if target.is_file() and not target.is_symlink():
            target.unlink()
    for sub, suffixes in (("steps", (".json", ".lock")), ("logs", (".log",))):
        sub_dir = state_dir / sub
        if not sub_dir.is_dir() or sub_dir.is_symlink():
            continue
        for child in list(sub_dir.iterdir()):
            if child.is_file() and not child.is_symlink() and child.suffix in suffixes:
                child.unlink()
        with suppress(OSError):
            sub_dir.rmdir()


def cmd_plan(args: argparse.Namespace) -> int:
    if args.concurrency is not None and args.concurrency < 1:
        print("verify-plan: --concurrency must be >= 1", file=sys.stderr)
        return 2
    if args.reset and not args.start:
        print("verify-plan: --reset requires --start", file=sys.stderr)
        return 2
    plan_start_epoch = time.time()
    root = args.root.resolve()
    persist = bool(args.start or args.task is not None or args.branch is not None or args.state_dir is not None)
    task_id: str | None = None
    state_dir: Path | None = None
    branch_name: str | None = None
    if persist:
        try:
            task_id, state_dir, branch_name = _resolve_task_context(
                root, task=args.task, branch=args.branch, state_dir=args.state_dir
            )
            _validate_state_dir_not_tracked(root, state_dir)
        except ValueError as exc:
            print(f"verify-plan: {exc}", file=sys.stderr)
            return 2

    snapshot = compute_worktree_snapshot(root, args.base)
    intended = list(args.intended_path) if args.intended_path else (
        None if args.reset else (_load_saved_intended_paths(state_dir) if state_dir else None)
    )
    files_for_plan, plan_source = (snapshot["changed_files"], "actual_diff") if snapshot["changed_files"] else ((sorted(set(intended)), "intended_paths") if intended else ([], "actual_diff"))
    plan = build_plan(
        root=root, files=files_for_plan, metadata=cargo_metadata_no_deps(root),
        features=read_justfile_test_features(root), full=args.full, base=args.base,
        intended_paths=intended if plan_source == "actual_diff" else None,
    )
    plan["plan_source"] = plan_source
    if intended is not None:
        plan["intended_paths"] = sorted(set(intended))

    start_recorded: bool | None = None
    if state_dir is not None and task_id is not None:
        _ensure_private_dir(state_dir)
        reset_run_lock_fd: int | None = None
        if args.reset:
            # Hold `run.lock` exclusively across both reset and re-init so no runner can race in.
            reset_run_lock_fd, _ = _acquire_run_lock(state_dir, wait_running=False)
            if reset_run_lock_fd is None:
                print(
                    f"verify-plan: cannot --reset {state_dir}: a verification runner is currently active",
                    file=sys.stderr,
                )
                return 2
        lock_fd = _acquire_record_lock(state_dir)
        try:
            if args.start:
                existing_events = _read_jsonl(state_dir / "events.jsonl")
                if workflow_metrics._has_valid_terminal_boundary(existing_events):
                    _, _, prev_plan = _saved_plan_evaluation(state_dir, task_id)
                    prev_snap = prev_plan.get("snapshot", {}) if isinstance(prev_plan, dict) else {}
                    same_tree_retry = bool(
                        isinstance(prev_snap, dict)
                        and prev_snap.get("head_tree_oid") == snapshot["head_tree_oid"]
                        and prev_snap.get("merge_base_oid") == snapshot["merge_base_oid"]
                    )
                    if args.reset:
                        try:
                            _reset_task_state(state_dir, task_id)
                        except RuntimeError as exc:
                            print(f"verify-plan: {exc}", file=sys.stderr)
                            return 2
                        existing_events = []
                    elif not same_tree_retry:
                        print(
                            f"verify-plan: task {task_id!r} already has a completed merge/cleanup boundary; "
                            "pass --start --reset to start a fresh task on this branch or pass --task <new-id>",
                            file=sys.stderr,
                        )
                        return 2
                elif args.reset:
                    try:
                        _reset_task_state(state_dir, task_id)
                    except RuntimeError as exc:
                        print(f"verify-plan: {exc}", file=sys.stderr)
                        return 2
                    existing_events = []
            target_dir = _target_dir(root)
            _load_or_init_task_meta(
                state_dir,
                task_id=task_id,
                target_dir=target_dir,
                workload=plan.get("workload"),
                concurrency=args.concurrency,
                tier=args.tier,
                branch=branch_name,
            )
            plan_end_epoch = time.time()
            tb = _measure_target_bytes(target_dir)
            if args.start:
                has_plan_start = any(
                    isinstance(ev, dict)
                    and str(ev.get("kind") or "phase").strip().lower() == "phase"
                    and str(ev.get("phase") or "").strip().lower() == "plan"
                    and workflow_metrics._start_boundary_ts(ev) is not None
                    for ev in existing_events
                )
                if not has_plan_start:
                    _append_private_jsonl(
                        state_dir / "events.jsonl",
                        {
                            "schema_version": SCHEMA_VERSION,
                            "kind": "phase",
                            "phase": "plan",
                            "started_epoch": round(plan_start_epoch, 3),
                            "finished_epoch": None,
                            "duration_secs": None,
                            "round": None,
                            "queue_secs": None,
                            "concurrency": args.concurrency,
                            "tier": args.tier,
                            "target_bytes": tb,
                            "idempotency_key": "phase:plan:start",
                            "recorded_at": _utc_now(),
                        },
                    )
                    start_recorded = True
                else:
                    start_recorded = False
            else:
                _append_private_jsonl(
                    state_dir / "events.jsonl",
                    {
                        "schema_version": SCHEMA_VERSION,
                        "kind": "plan_invocation",
                        "phase": "verify",
                        "started_epoch": round(plan_start_epoch, 3),
                        "finished_epoch": round(plan_end_epoch, 3),
                        "duration_secs": round(max(0.0, plan_end_epoch - plan_start_epoch), 3),
                        "target_bytes": tb,
                        "recorded_at": _utc_now(),
                    },
                )
                if tb is not None:
                    _append_private_jsonl(
                        state_dir / "target_samples.jsonl",
                        {"ts": round(plan_end_epoch, 3), "bytes": tb, "tag": "plan"},
                    )

            # Never clobber an already confirmed clean `plan.json` snapshot when previewing on a
            # dirty tree or after a same-tree signed trailer amend (preserves metrics & post-merge).
            has_confirmed, saved_plan = _has_confirmed_clean_plan(state_dir, task_id)
            saved_snap = saved_plan.get("snapshot", {}) if isinstance(saved_plan, dict) else {}
            preserve_plan = bool(
                has_confirmed
                and (
                    snapshot["working_tree_dirty"]
                    or (
                        saved_snap.get("head_tree_oid") == snapshot["head_tree_oid"]
                        and saved_snap.get("merge_base_oid") == snapshot["merge_base_oid"]
                    )
                )
            )
            if not preserve_plan:
                tools_fp = compute_tools_fingerprint(root)
                env_fp, env_keys_present = compute_env_fingerprint()
                expected_fps = {
                    s["step_id"]: compute_step_fingerprint(
                        task_id=task_id, step=s, snapshot=snapshot, tools_fingerprint=tools_fp, env_fingerprint=env_fp, full=args.full, cwd=root
                    )
                    for s in plan["steps"]
                }
                _atomic_write_json(state_dir / "plan.json", {
                    **plan, "task_id": task_id, "cwd": str(root.resolve()),
                    "snapshot": {k: v for k, v in snapshot.items() if k != "changed_files"},
                    "tools_fingerprint": tools_fp, "env_fingerprint": env_fp, "env_keys_hashed": env_keys_present,
                    "step_fingerprints": expected_fps, "updated_at": _utc_now(),
                })
        finally:
            _release_lock_fd(lock_fd)
            if reset_run_lock_fd is not None:
                _release_lock_fd(reset_run_lock_fd)

    if args.json:
        payload: dict[str, Any] = {
            "plan": plan,
            "snapshot": {k: v for k, v in snapshot.items() if k != "changed_files"},
        }
        if task_id is not None and state_dir is not None:
            payload["task_id"] = task_id
            payload["state_dir"] = str(state_dir)
            if start_recorded is not None:
                payload["start_recorded"] = start_recorded
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        print(_format_plan_text(plan, snapshot))
        if task_id is not None and state_dir is not None:
            suffix = ""
            if start_recorded is True:
                suffix = " | start boundary recorded"
            elif start_recorded is False:
                suffix = " | start boundary already recorded"
            print(f"\nTask state: task_id={task_id} | state_dir={state_dir}{suffix}")
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    if args.concurrency is not None and args.concurrency < 1:
        print("verify-plan: --concurrency must be >= 1", file=sys.stderr)
        return 2
    root = args.root.resolve()
    try:
        task_id, state_dir, branch_name = _resolve_task_context(
            root, task=args.task, branch=args.branch, state_dir=args.state_dir
        )
    except ValueError as exc:
        print(f"verify-plan: {exc}", file=sys.stderr)
        return 2
    return execute_plan(
        root=root, base=args.base, full=args.full, task_id=task_id,
        state_dir=state_dir,
        resume=args.resume, require_clean=args.require_clean, wait_running=args.wait_running,
        only_steps=args.only, emit_json=args.json,
        concurrency=args.concurrency, tier=args.tier, branch=branch_name,
    )


def _find_duplicate_record_event(
    existing_events: list[dict[str, Any]],
    *,
    phase: str,
    idem_key: str | None,
    bare_start: bool,
    bare_end: bool,
    started_epoch: float | None,
    finished_epoch: float | None,
    round_num: int | None,
) -> dict[str, Any] | None:
    for ev in existing_events:
        if not isinstance(ev, dict):
            continue
        if str(ev.get("kind") or "phase").strip().lower() != "phase":
            continue
        if idem_key is not None and ev.get("idempotency_key") == idem_key:
            return ev
        if str(ev.get("phase") or "").strip().lower() != phase:
            continue
        if bare_start and workflow_metrics._start_boundary_ts(ev) is not None:
            return ev
        if bare_end and workflow_metrics._end_boundary_ts(ev) is not None:
            return ev
        if (
            not bare_start
            and not bare_end
            and idem_key is None
            and ev.get("started_epoch") == started_epoch
            and ev.get("finished_epoch") == finished_epoch
            and ev.get("round") == round_num
        ):
            return ev
    return None


def cmd_record(args: argparse.Namespace) -> int:
    root = args.root.resolve()
    try:
        task_id, state_dir, branch_name = _resolve_task_context(
            root, task=args.task, branch=args.branch, state_dir=args.state_dir
        )
        _validate_state_dir_not_tracked(root, state_dir)
        if args.key is not None:
            _validate_id("key", args.key)
    except ValueError as exc:
        print(f"verify-plan: {exc}", file=sys.stderr)
        return 2

    mode_flags = sum(1 for flag in (args.begin, args.end, args.cancel) if flag)
    if mode_flags > 1:
        print("verify-plan: pass at most one of --begin, --end, or --cancel", file=sys.stderr)
        return 2
    if args.begin and (args.finished_at or args.duration_secs is not None or args.queue_secs is not None):
        print("verify-plan: --begin cannot be combined with --finished-at, --duration-secs, or --queue-secs", file=sys.stderr)
        return 2
    if args.end and (args.started_at or args.duration_secs is not None):
        print("verify-plan: --end cannot be combined with --started-at or --duration-secs", file=sys.stderr)
        return 2
    if args.cancel and (
        args.started_at
        or args.finished_at
        or args.duration_secs is not None
        or args.queue_secs is not None
        or args.target_mib is not None
        or args.measure_target
    ):
        print("verify-plan: --cancel cannot be combined with timestamp, duration, queue, or target flags", file=sys.stderr)
        return 2

    started_dt = workflow_metrics.parse_iso_utc(args.started_at) if args.started_at else None
    finished_dt = workflow_metrics.parse_iso_utc(args.finished_at) if args.finished_at else None
    if args.started_at and started_dt is None:
        print(f"verify-plan: invalid --started-at timestamp: {args.started_at!r}", file=sys.stderr)
        return 2
    if args.finished_at and finished_dt is None:
        print(f"verify-plan: invalid --finished-at timestamp: {args.finished_at!r}", file=sys.stderr)
        return 2
    if args.duration_secs is not None and (args.duration_secs < 0 or not workflow_metrics._is_nonneg_number(args.duration_secs)):
        print("verify-plan: --duration-secs must be a non-negative finite number", file=sys.stderr)
        return 2
    if args.queue_secs is not None and not workflow_metrics._is_nonneg_number(args.queue_secs):
        print("verify-plan: --queue-secs must be a non-negative finite number", file=sys.stderr)
        return 2
    if args.round is not None and args.round < 1:
        print("verify-plan: --round must be >= 1", file=sys.stderr)
        return 2
    if args.concurrency is not None and args.concurrency < 1:
        print("verify-plan: --concurrency must be >= 1", file=sys.stderr)
        return 2
    if args.target_mib is not None and not workflow_metrics._is_nonneg_number(args.target_mib):
        print("verify-plan: --target-mib must be a non-negative finite number", file=sys.stderr)
        return 2

    now_epoch = time.time()
    timer_key = f"timer:{args.phase}:r{args.round or ''}:k{args.key or ''}"

    if args.cancel:
        if not state_dir.is_dir():
            if args.json:
                print(json.dumps({"cancelled": False, "phase": args.phase, "round": args.round, "key": args.key}, indent=2, sort_keys=True))
            else:
                print(f"verify-plan: no open {args.phase} timer to cancel")
            return 0
        lock_fd = _acquire_record_lock(state_dir)
        try:
            open_phases = _load_open_phases(state_dir)
            existed = timer_key in open_phases
            if existed:
                open_phases.pop(timer_key, None)
                _save_open_phases(state_dir, open_phases)
        finally:
            _release_lock_fd(lock_fd)
        if args.json:
            print(json.dumps({"cancelled": existed, "phase": args.phase, "round": args.round, "key": args.key}, indent=2, sort_keys=True))
        else:
            print(f"verify-plan: {'cancelled open' if existed else 'no open'} {args.phase} timer")
        return 0

    if args.begin:
        _ensure_private_dir(state_dir)
        lock_fd = _acquire_record_lock(state_dir)
        try:
            target_dir = _target_dir(root)
            _load_or_init_task_meta(
                state_dir,
                task_id=task_id,
                target_dir=target_dir,
                concurrency=args.concurrency,
                tier=args.tier,
                branch=branch_name,
            )
            existing_closed = _find_duplicate_record_event(
                _read_jsonl(state_dir / "events.jsonl"),
                phase=args.phase,
                idem_key=timer_key,
                bare_start=False,
                bare_end=False,
                started_epoch=None,
                finished_epoch=None,
                round_num=args.round,
            )
            if existing_closed is not None:
                if args.json:
                    print(json.dumps({**existing_closed, "already_recorded": True}, indent=2, sort_keys=True))
                else:
                    print(f"verify-plan: {args.phase} timer already completed (idempotent no-op)")
                return 0
            open_phases = _load_open_phases(state_dir)
            if timer_key in open_phases:
                entry = open_phases[timer_key]
                already_open = True
            else:
                s_epoch = round(started_dt.timestamp() if started_dt is not None else now_epoch, 3)
                target_bytes = _resolve_target_bytes(args, target_dir)
                entry = {
                    "schema_version": SCHEMA_VERSION,
                    "phase": args.phase,
                    "round": args.round,
                    "key": args.key,
                    "started_epoch": s_epoch,
                    "concurrency": args.concurrency,
                    "tier": args.tier,
                    "target_bytes": target_bytes,
                    "recorded_at": _utc_now(),
                }
                open_phases[timer_key] = entry
                _save_open_phases(state_dir, open_phases)
                if target_bytes is not None:
                    _append_private_jsonl(
                        state_dir / "target_samples.jsonl",
                        {"ts": s_epoch, "bytes": target_bytes, "tag": f"{args.phase}_begin"},
                    )
                already_open = False
        finally:
            _release_lock_fd(lock_fd)
        if args.json:
            print(json.dumps({**entry, "already_open": already_open}, indent=2, sort_keys=True))
        else:
            print(f"verify-plan: {'kept existing' if already_open else 'started'} {args.phase} timer")
        return 0

    if args.end:
        if not state_dir.is_dir():
            print(
                f"verify-plan: no open {args.phase} timer found in {state_dir}; start with --begin first",
                file=sys.stderr,
            )
            return 2
        lock_fd = _acquire_record_lock(state_dir)
        try:
            open_phases = _load_open_phases(state_dir)
            existing_closed = _find_duplicate_record_event(
                _read_jsonl(state_dir / "events.jsonl"),
                phase=args.phase,
                idem_key=timer_key,
                bare_start=False,
                bare_end=False,
                started_epoch=None,
                finished_epoch=None,
                round_num=args.round,
            )
            if existing_closed is not None:
                if timer_key in open_phases:
                    open_phases.pop(timer_key, None)
                    _save_open_phases(state_dir, open_phases)
                if args.json:
                    print(json.dumps({**existing_closed, "deduplicated": True}, indent=2, sort_keys=True))
                else:
                    print(f"verify-plan: {args.phase} event already recorded (duration={existing_closed.get('duration_secs')}s)")
                return 0
            entry = open_phases.get(timer_key)
            if entry is None or not isinstance(entry.get("started_epoch"), (int, float)):
                print(
                    f"verify-plan: no open {args.phase} timer found for round={args.round} key={args.key}; start with --begin first",
                    file=sys.stderr,
                )
                return 2
            s_epoch = float(entry["started_epoch"])
            e_epoch = finished_dt.timestamp() if finished_dt is not None else now_epoch
            if e_epoch < s_epoch:
                print("verify-plan: --finished-at cannot be earlier than timer start", file=sys.stderr)
                return 2
            target_dir = _target_dir(root)
            eff_conc = args.concurrency if args.concurrency is not None else entry.get("concurrency")
            eff_tier = args.tier if args.tier is not None else entry.get("tier")
            _load_or_init_task_meta(
                state_dir,
                task_id=task_id,
                target_dir=target_dir,
                concurrency=eff_conc,
                tier=eff_tier,
                branch=branch_name,
            )
            target_bytes = _resolve_target_bytes(args, target_dir)
            event = {
                "schema_version": SCHEMA_VERSION,
                "kind": "phase",
                "phase": args.phase,
                "started_epoch": round(s_epoch, 3),
                "finished_epoch": round(e_epoch, 3),
                "duration_secs": round(e_epoch - s_epoch, 3),
                "round": args.round,
                "queue_secs": args.queue_secs,
                "concurrency": eff_conc,
                "tier": eff_tier,
                "target_bytes": target_bytes,
                "idempotency_key": timer_key,
                "recorded_at": _utc_now(),
            }
            _append_private_jsonl(state_dir / "events.jsonl", event)
            open_phases.pop(timer_key, None)
            _save_open_phases(state_dir, open_phases)
        finally:
            _release_lock_fd(lock_fd)
        if args.json:
            print(json.dumps(event, indent=2, sort_keys=True))
        else:
            print(f"verify-plan: recorded {args.phase} event (duration={event['duration_secs']}s)")
        return 0

    bare_call = args.started_at is None and args.finished_at is None and args.duration_secs is None
    s_epoch = started_dt.timestamp() if started_dt is not None else None
    e_epoch = finished_dt.timestamp() if finished_dt is not None else None
    if s_epoch is not None and e_epoch is None and args.duration_secs is not None:
        e_epoch = s_epoch + float(args.duration_secs)
    elif e_epoch is not None and s_epoch is None and args.duration_secs is not None:
        s_epoch = e_epoch - float(args.duration_secs)
    elif s_epoch is None and e_epoch is None and args.duration_secs is not None:
        e_epoch = now_epoch
        s_epoch = now_epoch - float(args.duration_secs)
    elif s_epoch is None and e_epoch is None:
        # Phase-specific contract for bare calls (no timestamps and no duration):
        # - Start boundary (`plan`/`edit`) records a start-only marker at `now` (never a 0s interval).
        # - Terminal boundary (`merge`/`cleanup`) records a finish-only marker at `now` (never a 0s interval).
        # - Non-boundary phases (`review`/`verify`/`ci`/`queue`) require a complete interval.
        if args.phase in workflow_metrics.START_BOUNDARY_PHASES:
            s_epoch = now_epoch
        elif args.phase in workflow_metrics.END_BOUNDARY_PHASES:
            e_epoch = now_epoch
        else:
            print(
                f"verify-plan: phase {args.phase!r} requires a complete interval "
                "(--started-at and --finished-at, or --duration-secs, or --begin/--end)",
                file=sys.stderr,
            )
            return 2

    # Enforce phase-specific one-sided timestamp rules so malformed inputs fail at the CLI boundary.
    if args.phase in workflow_metrics.START_BOUNDARY_PHASES:
        if s_epoch is None:
            print(
                f"verify-plan: start boundary phase {args.phase!r} cannot use bare --finished-at "
                "without --started-at or --duration-secs",
                file=sys.stderr,
            )
            return 2
    elif args.phase in workflow_metrics.END_BOUNDARY_PHASES:
        if e_epoch is None:
            print(
                f"verify-plan: terminal boundary phase {args.phase!r} cannot use bare --started-at "
                "without --finished-at or --duration-secs",
                file=sys.stderr,
            )
            return 2
    else:
        if s_epoch is None or e_epoch is None:
            print(
                f"verify-plan: phase {args.phase!r} requires a complete interval "
                "(--started-at and --finished-at, or --duration-secs, or --begin/--end)",
                file=sys.stderr,
            )
            return 2

    if s_epoch is not None and e_epoch is not None and e_epoch < s_epoch:
        print("verify-plan: --finished-at cannot be earlier than --started-at", file=sys.stderr)
        return 2

    _ensure_private_dir(state_dir)
    lock_fd = _acquire_record_lock(state_dir)
    try:
        target_dir = _target_dir(root)
        _load_or_init_task_meta(
            state_dir,
            task_id=task_id,
            target_dir=target_dir,
            concurrency=args.concurrency,
            tier=args.tier,
            branch=branch_name,
        )

        target_bytes = _resolve_target_bytes(args, target_dir)

        s_rounded = round(s_epoch, 3) if s_epoch is not None else None
        e_rounded = round(e_epoch, 3) if e_epoch is not None else None
        duration_only = args.started_at is None and args.finished_at is None and args.duration_secs is not None
        if args.key is not None:
            idem_key: str | None = f"key:{args.phase}:r{args.round or ''}:k{args.key}"
        elif duration_only:
            idem_key = f"dur:{args.phase}:r{args.round or ''}:d{round(float(args.duration_secs), 3)}"
        else:
            idem_key = None
        existing = _find_duplicate_record_event(
            _read_jsonl(state_dir / "events.jsonl"),
            phase=args.phase,
            idem_key=idem_key,
            bare_start=bare_call and args.phase in workflow_metrics.START_BOUNDARY_PHASES,
            bare_end=bare_call and args.phase in workflow_metrics.END_BOUNDARY_PHASES,
            started_epoch=s_rounded,
            finished_epoch=e_rounded,
            round_num=args.round,
        )
        if existing is not None:
            if args.json:
                print(json.dumps({**existing, "deduplicated": True}, indent=2, sort_keys=True))
            else:
                dur_txt = f"duration={existing['duration_secs']}s" if existing.get("duration_secs") is not None else "point marker"
                key_hint = " (pass --key <id> or --round <n> to record a distinct interval)" if duration_only and args.key is None else ""
                print(f"verify-plan: {args.phase} event already recorded ({dur_txt}){key_hint}")
            return 0

        event: dict[str, Any] = {
            "schema_version": SCHEMA_VERSION,
            "kind": "phase",
            "phase": args.phase,
            "started_epoch": s_rounded,
            "finished_epoch": e_rounded,
            "duration_secs": round(e_epoch - s_epoch, 3) if (s_epoch is not None and e_epoch is not None) else args.duration_secs,
            "round": args.round,
            "queue_secs": args.queue_secs,
            "concurrency": args.concurrency,
            "tier": args.tier,
            "target_bytes": target_bytes,
            "recorded_at": _utc_now(),
        }
        if idem_key is not None:
            event["idempotency_key"] = idem_key
        _append_private_jsonl(state_dir / "events.jsonl", event)
    finally:
        _release_lock_fd(lock_fd)

    if args.json:
        print(json.dumps(event, indent=2, sort_keys=True))
    else:
        dur_txt = f"duration={event['duration_secs']}s" if event["duration_secs"] is not None else "point marker"
        print(f"verify-plan: recorded {args.phase} event ({dur_txt})")
    return 0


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
    root = args.root.resolve()
    try:
        task_id, state_dir, _ = _resolve_task_context(
            root, task=args.task, branch=args.branch, state_dir=args.state_dir
        )
    except ValueError as exc:
        print(f"verify-plan: {exc}", file=sys.stderr)
        return 2
    if not state_dir.is_dir():
        print(json.dumps({"task_id": task_id, "state_dir": str(state_dir), "exists": False, "runner_active": False, "steps": []}, indent=2) if args.json else f"verify-plan: no recorded state in {state_dir}")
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


def _saved_plan_evaluation(
    state_dir: Path, task_id: str
) -> tuple[list[dict[str, Any]], dict[str, str], dict[str, Any] | None]:
    """Load planned steps and saved step fingerprints from `plan.json` (fail closed if mismatched)."""
    plan_file = state_dir / "plan.json"
    if not plan_file.is_file() or plan_file.is_symlink():
        return [], {}, None
    try:
        saved = json.loads(plan_file.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return [], {}, None
    if not isinstance(saved, dict) or saved.get("schema_version") != SCHEMA_VERSION:
        return [], {}, None
    if saved.get("task_id") != task_id:
        return [], {}, None
    steps = [s for s in saved.get("steps", []) if isinstance(s, dict) and "step_id" in s and "command" in s]
    raw_fps = saved.get("step_fingerprints")
    fps = {str(k): str(v) for k, v in raw_fps.items() if isinstance(k, str) and isinstance(v, str)} if isinstance(raw_fps, dict) else {}
    return steps, fps, saved


def _metrics_plan_evaluation(
    root: Path, state_dir: Path, task_id: str, *, post_merge: bool = False
) -> tuple[list[dict[str, Any]], dict[str, str], dict[str, Any] | None]:
    """Evaluate step fingerprints for `cmd_metrics`, supporting same-tree trailer amends and `--post-merge`.

    - Default mode keeps strict live evaluation (`_live_plan_evaluation`), with one narrow
      reporting-only exception matching `.agents/land-change.md` §3: when the live worktree
      is clean and `head_tree_oid`, `merge_base_oid`, `worktree_entries_hash`, tools, env,
      and checkout path all match `plan.json` (a signed trailer amend that only changed commit
      message / `head_oid`), saved `step_fingerprints` remain eligible for reporting while
      still requiring `can_resume_step` checks (status, cleanup, drift, log SHA-256).
    - `--post-merge` mode validates against `plan.json["step_fingerprints"]` without requiring
      the original worktree to still exist, so post-cleanup reporting works from another checkout.
    """
    saved_steps, saved_fps, saved_plan = _saved_plan_evaluation(state_dir, task_id)
    if post_merge:
        saved_snap = saved_plan.get("snapshot") if isinstance(saved_plan, dict) else None
        if not isinstance(saved_snap, dict) or saved_snap.get("working_tree_dirty") is not False:
            return saved_steps, {}, None
        return saved_steps, saved_fps, None

    steps, expected_fps, live_snapshot = _live_plan_evaluation(root, state_dir, task_id)
    if saved_plan is None or live_snapshot is None or not saved_fps:
        return steps, expected_fps, live_snapshot

    saved_snap = saved_plan.get("snapshot")
    if not isinstance(saved_snap, dict):
        return steps, expected_fps, live_snapshot

    if (
        not live_snapshot["working_tree_dirty"]
        and saved_snap.get("working_tree_dirty") is False
        and saved_snap.get("head_oid") != live_snapshot["head_oid"]
        and saved_snap.get("head_tree_oid") == live_snapshot["head_tree_oid"]
        and saved_snap.get("merge_base_oid") == live_snapshot["merge_base_oid"]
        and saved_snap.get("worktree_entries_hash") == live_snapshot["worktree_entries_hash"]
    ):
        try:
            live_tools = compute_tools_fingerprint(root)
            live_env, _ = compute_env_fingerprint()
        except (OSError, subprocess.CalledProcessError):
            return steps, expected_fps, live_snapshot
        saved_cwd = saved_plan.get("cwd")
        cwd_ok = (saved_cwd is None) or (saved_cwd == str(root.resolve()))
        if cwd_ok and saved_plan.get("tools_fingerprint") == live_tools and saved_plan.get("env_fingerprint") == live_env:
            return saved_steps, saved_fps, live_snapshot

    return steps, expected_fps, live_snapshot


def _atomic_write_text_preserve_mode(path: Path, text: str) -> None:
    mode = stat.S_IMODE(path.stat().st_mode)
    encoded = text.encode("utf-8")
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=path.parent)
    tmp_path = Path(tmp_name)
    try:
        os.fchmod(fd, mode)
        view = memoryview(encoded)
        while view:
            view = view[os.write(fd, view) :]
        os.fsync(fd)
        os.close(fd)
        fd = -1
        os.replace(tmp_path, path)
    except BaseException:
        if fd >= 0:
            with suppress(OSError):
                os.close(fd)
        with suppress(OSError):
            tmp_path.unlink()
        raise


PR_METRICS_GRAPHQL_QUERY = (
    "query($owner:String!,$repo:String!,$n:Int!){"
    "repository(owner:$owner,name:$repo){"
    "pullRequest(number:$n){"
    "number url state body headRefName headRefOid viewerDidAuthor "
    "commits(last:1){nodes{commit{oid tree{oid}}}}"
    "}}}"
)


def _fetch_pr_for_metrics(root: Path, pr_number: int) -> dict[str, Any]:
    proc = subprocess.run(
        [
            "gh",
            "api",
            "graphql",
            "-F",
            "owner={owner}",
            "-F",
            "repo={repo}",
            "-F",
            f"n={pr_number}",
            "-f",
            f"query={PR_METRICS_GRAPHQL_QUERY}",
        ],
        cwd=root,
        check=False,
        capture_output=True,
        text=True,
        encoding="utf-8",
    )
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.strip() or f"gh api graphql for PR #{pr_number} failed (exit {proc.returncode})")
    envelope = json.loads(proc.stdout)
    if not isinstance(envelope, dict):
        raise RuntimeError(f"unexpected gh api graphql response for PR #{pr_number}")
    if envelope.get("errors"):
        raise RuntimeError(f"gh api graphql returned errors for PR #{pr_number}: {envelope['errors']}")
    repo_obj = (envelope.get("data") or {}).get("repository") if isinstance(envelope.get("data"), dict) else None
    pr = repo_obj.get("pullRequest") if isinstance(repo_obj, dict) else None
    if not isinstance(pr, dict):
        raise RuntimeError(f"PR #{pr_number} not found in repository")
    head_tree_oid: str | None = None
    commits = pr.get("commits")
    nodes = commits.get("nodes") if isinstance(commits, dict) else None
    if isinstance(nodes, list) and nodes:
        commit = nodes[-1].get("commit") if isinstance(nodes[-1], dict) else None
        tree = commit.get("tree") if isinstance(commit, dict) else None
        if (
            isinstance(commit, dict)
            and isinstance(tree, dict)
            and commit.get("oid") == pr.get("headRefOid")
            and isinstance(tree.get("oid"), str)
        ):
            head_tree_oid = tree["oid"]
    return {
        "number": pr.get("number"),
        "url": pr.get("url"),
        "state": pr.get("state"),
        "body": pr.get("body") if isinstance(pr.get("body"), str) else "",
        "headRefName": pr.get("headRefName"),
        "headRefOid": pr.get("headRefOid"),
        "headTreeOid": head_tree_oid,
        "viewerDidAuthor": pr.get("viewerDidAuthor"),
    }


def _apply_pr_body_update(root: Path, state_dir: Path, pr_number: int, new_body: str) -> None:
    _ensure_private_dir(state_dir)
    fd, tmp_name = tempfile.mkstemp(prefix=".pr-body-", suffix=".md", dir=state_dir)
    tmp_path = Path(tmp_name)
    try:
        os.fchmod(fd, 0o600)
        encoded = new_body.encode("utf-8")
        view = memoryview(encoded)
        while view:
            view = view[os.write(fd, view) :]
        os.fsync(fd)
        os.close(fd)
        fd = -1
        proc = subprocess.run(
            ["gh", "pr", "edit", str(pr_number), "--body-file", str(tmp_path)],
            cwd=root,
            check=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
        )
        if proc.returncode != 0:
            raise RuntimeError(proc.stderr.strip() or f"gh pr edit {pr_number} failed (exit {proc.returncode})")
    finally:
        if fd >= 0:
            with suppress(OSError):
                os.close(fd)
        with suppress(OSError):
            tmp_path.unlink()


def _resolve_target_bytes(args: argparse.Namespace, target_dir: Path) -> int | None:
    if args.target_mib is not None:
        return int(round(float(args.target_mib) * 1024 * 1024))
    if args.measure_target:
        return _measure_target_bytes(target_dir)
    return None


def _sync_pr_metrics(
    *,
    root: Path,
    state_dir: Path,
    task_id: str,
    branch_name: str | None,
    pr_number: int,
    comment: str,
    has_confirmed_steps: bool,
    post_merge: bool,
    apply: bool,
) -> tuple[int, dict[str, Any]]:
    meta_path = state_dir / "task_meta.json"
    meta: dict[str, Any] = {}
    if meta_path.is_file() and not meta_path.is_symlink():
        with suppress(OSError, json.JSONDecodeError):
            loaded = json.loads(meta_path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                meta = loaded
    _, _, saved_plan = _saved_plan_evaluation(state_dir, task_id)
    if not meta and saved_plan is None:
        print(
            f"verify-plan: refusing to update PR #{pr_number}: no recorded task evidence in {state_dir}",
            file=sys.stderr,
        )
        return 2, {"pr": pr_number, "changed": False, "applied": False, "reason": "missing_task_evidence"}

    expected_branch = meta.get("branch") or (branch_name if not post_merge else None)
    if not isinstance(expected_branch, str) or not expected_branch:
        print(
            f"verify-plan: refusing to update PR #{pr_number}: task has no recorded branch identity (pass --branch or record inside feature branch)",
            file=sys.stderr,
        )
        return 2, {"pr": pr_number, "changed": False, "applied": False, "reason": "missing_branch_identity"}

    saved_pr = meta.get("pr_number")
    if isinstance(saved_pr, int) and saved_pr != pr_number:
        print(
            f"verify-plan: refusing to update PR #{pr_number}: task is already bound to PR #{saved_pr}",
            file=sys.stderr,
        )
        return 2, {"pr": pr_number, "changed": False, "applied": False, "reason": "pr_number_mismatch"}

    try:
        pr = _fetch_pr_for_metrics(root, pr_number)
    except (OSError, RuntimeError, json.JSONDecodeError) as exc:
        print(f"verify-plan: could not inspect PR #{pr_number}: {exc}", file=sys.stderr)
        return 1, {"pr": pr_number, "changed": False, "applied": False, "reason": "gh_view_failed"}

    if pr.get("viewerDidAuthor") is not True:
        print(
            f"verify-plan: refusing to update PR #{pr_number}: authenticated viewer is not the PR author",
            file=sys.stderr,
        )
        return 2, {"pr": pr_number, "changed": False, "applied": False, "reason": "not_pr_author"}

    pr_branch = pr.get("headRefName")
    if pr_branch != expected_branch:
        print(
            f"verify-plan: refusing to update PR #{pr_number}: PR head branch {pr_branch!r} != task branch {expected_branch!r}",
            file=sys.stderr,
        )
        return 2, {"pr": pr_number, "changed": False, "applied": False, "reason": "branch_mismatch"}

    if post_merge and pr.get("state") != "MERGED":
        print(
            f"verify-plan: refusing --post-merge update on PR #{pr_number}: PR state is {pr.get('state')!r}, expected 'MERGED'",
            file=sys.stderr,
        )
        return 2, {"pr": pr_number, "changed": False, "applied": False, "reason": "pr_not_merged"}

    saved_snap = saved_plan.get("snapshot") if isinstance(saved_plan, dict) else None
    saved_tree = saved_snap.get("head_tree_oid") if isinstance(saved_snap, dict) else None
    pr_head_oid = pr.get("headRefOid")
    if has_confirmed_steps:
        if not isinstance(saved_tree, str) or not saved_tree:
            print(
                f"verify-plan: refusing to update PR #{pr_number}: saved plan has no verified tree OID",
                file=sys.stderr,
            )
            return 2, {"pr": pr_number, "changed": False, "applied": False, "reason": "tree_unverified"}
        resolved_pr_tree = pr.get("headTreeOid") if isinstance(pr.get("headTreeOid"), str) and pr.get("headTreeOid") else None
        if resolved_pr_tree is None and isinstance(pr_head_oid, str) and pr_head_oid:
            probe = subprocess.run(
                ["git", "--no-optional-locks", "-C", str(root), "rev-parse", "--verify", "--quiet", f"{pr_head_oid}^{{tree}}"],
                check=False,
                capture_output=True,
                text=True,
            )
            if probe.returncode == 0 and probe.stdout.strip():
                resolved_pr_tree = probe.stdout.strip()
        if resolved_pr_tree is None:
            print(
                f"verify-plan: refusing to update PR #{pr_number}: could not verify PR head tree OID from GitHub or local git",
                file=sys.stderr,
            )
            return 2, {"pr": pr_number, "changed": False, "applied": False, "reason": "tree_unverified"}
        if resolved_pr_tree != saved_tree:
            print(
                f"verify-plan: refusing to update PR #{pr_number}: PR head tree does not match verified plan tree",
                file=sys.stderr,
            )
            return 2, {"pr": pr_number, "changed": False, "applied": False, "reason": "tree_mismatch"}

    current_body = pr.get("body") if isinstance(pr.get("body"), str) else ""
    existing_live = workflow_metrics.parse_mdk_metrics(current_body, live_only=True)
    proposed_live = workflow_metrics.parse_mdk_metrics(comment, live_only=True) or {}
    if existing_live:
        protected_keys = (
            "build_secs",
            "test_secs",
            "check_secs",
            "review_rounds",
            "review_secs",
            "local_elapsed_secs",
            "total_secs",
            "active_secs",
            "queue_secs",
            "first_feedback_secs",
            "spent_wall_secs",
            "cpu_secs",
            "spent_cpu_secs",
            "peak_mem_mib",
            "target_peak_mib",
            "target_growth_mib",
            "target_lifetime_secs",
            "target_gib_hours",
        )
        erased = [k for k in protected_keys if existing_live.get(k) is not None and proposed_live.get(k) is None]
        if erased:
            print(
                f"verify-plan: refusing to update PR #{pr_number}: proposed metrics would erase previously measured field(s): {', '.join(erased)}",
                file=sys.stderr,
            )
            return 2, {
                "pr": pr_number,
                "changed": False,
                "applied": False,
                "reason": "would_erase_measured_metrics",
                "erased_fields": erased,
            }

    new_body, changed = workflow_metrics.upsert_mdk_metrics_comment(current_body, comment)
    if not changed:
        _load_or_init_task_meta(state_dir, task_id=task_id, target_dir=_target_dir(root), pr_number=pr_number)
        return 0, {"pr": pr_number, "changed": False, "applied": False, "reason": "already_up_to_date"}

    if not apply:
        return 0, {"pr": pr_number, "changed": True, "applied": False, "reason": "dry_run_pass_apply"}

    try:
        _apply_pr_body_update(root, state_dir, pr_number, new_body)
    except (OSError, RuntimeError) as exc:
        print(f"verify-plan: failed to update PR #{pr_number}: {exc}", file=sys.stderr)
        return 1, {"pr": pr_number, "changed": True, "applied": False, "reason": "gh_edit_failed"}

    _load_or_init_task_meta(state_dir, task_id=task_id, target_dir=_target_dir(root), pr_number=pr_number)
    return 0, {"pr": pr_number, "changed": True, "applied": True, "reason": "updated"}


def cmd_metrics(args: argparse.Namespace) -> int:
    if args.concurrency is not None and args.concurrency < 1:
        print("verify-plan: --concurrency must be >= 1", file=sys.stderr)
        return 2
    if args.apply and args.pr is None:
        print("verify-plan: --apply requires --pr <number>", file=sys.stderr)
        return 2
    if args.body_file is not None and args.pr is not None:
        print("verify-plan: pass either --body-file or --pr, not both", file=sys.stderr)
        return 2
    if args.pr is not None and args.pr < 1:
        print("verify-plan: --pr must be >= 1", file=sys.stderr)
        return 2

    root = args.root.resolve()
    try:
        task_id, state_dir, branch_name = _resolve_task_context(
            root, task=args.task, branch=args.branch, state_dir=args.state_dir
        )
    except ValueError as exc:
        print(f"verify-plan: {exc}", file=sys.stderr)
        return 2

    if args.post_merge:
        events = _read_jsonl(state_dir / "events.jsonl")
        if not workflow_metrics._has_valid_terminal_boundary(events):
            print(
                "verify-plan: --post-merge requires a recorded `merge` or `cleanup` terminal boundary in events.jsonl",
                file=sys.stderr,
            )
            return 2

    planned_steps, expected_fps, _ = _metrics_plan_evaluation(root, state_dir, task_id, post_merge=args.post_merge)
    summary = _compute_metrics_summary(
        state_dir,
        task_id=task_id,
        steps=planned_steps,
        expected_fingerprints=expected_fps,
        concurrency_override=args.concurrency,
        tier_override=args.tier,
    )

    if args.body_file is not None:
        body_path = args.body_file.expanduser()
        if body_path.is_symlink() or not body_path.is_file():
            print(f"verify-plan: --body-file must point to an existing regular file: {body_path}", file=sys.stderr)
            return 2
        old_body = body_path.read_bytes().decode("utf-8")
        new_body, changed = workflow_metrics.upsert_mdk_metrics_comment(old_body, summary["mdk_metrics_comment"])
        if changed:
            _atomic_write_text_preserve_mode(body_path, new_body)
        summary["body_file_update"] = {"changed": changed}

    if args.pr is not None:
        rc, pr_update = _sync_pr_metrics(
            root=root,
            state_dir=state_dir,
            task_id=task_id,
            branch_name=branch_name,
            pr_number=args.pr,
            comment=summary["mdk_metrics_comment"],
            has_confirmed_steps=summary["completed_planned_steps"] > 0,
            post_merge=args.post_merge,
            apply=args.apply,
        )
        summary["pr_update"] = pr_update
        if args.json:
            print(json.dumps(summary, indent=2, sort_keys=True))
        elif rc == 0:
            print(summary["mdk_metrics_comment"])
            print(f"verify-plan: PR #{args.pr} ({pr_update['reason']})", file=sys.stderr)
        return rc

    print(json.dumps(summary, indent=2, sort_keys=True) if args.json else summary["mdk_metrics_comment"])
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Opt-in local verification planner and resumable whole-command runner for MDK.")
    sub = parser.add_subparsers(dest="subcommand", required=True)
    for name, fn, help_text in (
        ("plan", cmd_plan, "Show planned whole commands, reasons, out-of-scope gates, and judgment decisions."),
        ("run", cmd_run, "Run planned whole commands with private logs and atomic fail-closed resume state."),
        ("record", cmd_record, "Record a lifecycle phase, review round, queue wait, or target-size boundary."),
        ("status", cmd_status, "Inspect running, interrupted, failed, uncertain, and confirmed steps."),
        ("metrics", cmd_metrics, "Emit mdk-metrics summary from confirmed steps, attempts, and lifecycle events."),
    ):
        p = sub.add_parser(name, help=help_text)
        p.add_argument("--root", type=Path, default=ROOT)
        p.add_argument("--task", default=None)
        p.add_argument("--branch", default=None, help="Derive task identity from this branch name (for post-merge lookup after worktree removal).")
        p.add_argument("--state-dir", type=Path, default=None)
        p.add_argument("--json", action="store_true")
        if name in ("plan", "run"):
            p.add_argument("--base", default="origin/master")
            p.add_argument("--full", action="store_true")
        if name == "plan":
            p.add_argument("--intended-path", action="append", default=None)
            p.add_argument("--start", action="store_true", help="Initialize external task state and record an idempotent `plan` start boundary.")
            p.add_argument("--reset", action="store_true", help="Reset prior state for this task/branch when reusing a branch name (requires --start).")
            p.add_argument("--concurrency", type=int, default=None)
            p.add_argument("--tier", choices=workflow_metrics.KNOWN_TIERS, default=None)
        if name == "run":
            p.add_argument("--resume", action="store_true")
            p.add_argument("--require-clean", action="store_true")
            p.add_argument("--wait-running", action="store_true")
            p.add_argument("--only", action="append", default=None)
            p.add_argument("--concurrency", type=int, default=None)
            p.add_argument("--tier", choices=workflow_metrics.KNOWN_TIERS, default=None)
        if name == "record":
            p.add_argument("--phase", required=True, choices=workflow_metrics.LIFECYCLE_PHASES)
            p.add_argument("--started-at", default=None)
            p.add_argument("--finished-at", default=None)
            p.add_argument(
                "--duration-secs",
                type=float,
                default=None,
                help="Duration in seconds (without timestamps, retries with identical phase/round/duration collapse unless --key is set).",
            )
            p.add_argument("--begin", action="store_true", help="Start a private phase timer (idempotent; writes nothing to events.jsonl until --end).")
            p.add_argument("--end", action="store_true", help="Stop a phase timer started with --begin and record the complete interval once.")
            p.add_argument("--cancel", action="store_true", help="Discard an open phase timer started with --begin without recording a duration.")
            p.add_argument("--key", default=None, help="Optional idempotency/seat key to deduplicate retries or separate parallel review seats.")
            p.add_argument("--round", type=int, default=None)
            p.add_argument("--queue-secs", type=float, default=None)
            p.add_argument("--concurrency", type=int, default=None)
            p.add_argument("--tier", choices=workflow_metrics.KNOWN_TIERS, default=None)
            p.add_argument("--target-mib", type=float, default=None)
            p.add_argument("--measure-target", action="store_true")
        if name == "metrics":
            p.add_argument("--concurrency", type=int, default=None)
            p.add_argument("--tier", choices=workflow_metrics.KNOWN_TIERS, default=None)
            p.add_argument(
                "--post-merge",
                action="store_true",
                help=(
                    "Validate confirmed steps against the saved clean plan.json fingerprints and log "
                    "checksums after merge/cleanup (works after worktree removal; does not re-verify "
                    "against the deleted checkout, so run verification on the final commit before merging)."
                ),
            )
            p.add_argument(
                "--body-file",
                type=Path,
                default=None,
                help="Insert or update the single `<!-- mdk-metrics: ... -->` comment in a local PR body Markdown file.",
            )
            p.add_argument(
                "--pr",
                type=int,
                default=None,
                help="Inspect (or with --apply, update) the `<!-- mdk-metrics: ... -->` comment on your own GitHub PR.",
            )
            p.add_argument(
                "--apply",
                action="store_true",
                help="Explicitly authorize updating the PR body via `gh pr edit` when combined with --pr (default is dry-run).",
            )
        p.set_defaults(func=fn)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
