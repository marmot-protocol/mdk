#!/usr/bin/env python3
"""Cap concurrent heavy local test runs across worktrees with a pool of flock slots.

Only the test-execution phase of `just dependents-nextest` and `just simulator-smoke`
should hold a slot; build the test binaries before taking one, and keep lightweight
checks, targeted tests, clippy, and reviews outside the pool entirely.

Slot 0 is the lock file itself; slot `i` > 0 is `<lock file>.<i>`.

Controls:
  MDK_VERIFY_LOCK=0        Bypass locking locally.
  MDK_VERIFY_LOCK_PATH     Override the lock file path (slot 0).
  MDK_VERIFY_SLOTS         Number of runs allowed at once (default: CPUs // 5, at least 1).
"""

from __future__ import annotations

import argparse
from contextlib import contextmanager
import errno
import os
from pathlib import Path
import signal
import subprocess
import sys
import time
from typing import Iterator

try:
    import fcntl
except ImportError:  # pragma: no cover - Windows has no fcntl
    fcntl = None  # type: ignore[assignment]


CONTENTION_ERRNOS = frozenset({errno.EACCES, errno.EAGAIN, getattr(errno, "EWOULDBLOCK", errno.EAGAIN)})
CPUS_PER_SLOT = 5
POLL_SECS = 0.5


def _resolve_lock_path() -> Path | None:
    explicit = os.environ.get("MDK_VERIFY_LOCK_PATH", "").strip()
    if explicit:
        return Path(explicit).expanduser()
    xdg = os.environ.get("XDG_CACHE_HOME", "").strip()
    if xdg:
        return Path(xdg).expanduser() / "mdk-verify.lock"
    home = os.environ.get("HOME", "").strip()
    if home:
        return Path(home).expanduser() / ".cache" / "mdk-verify.lock"
    return None


def _cpu_count() -> int:
    if hasattr(os, "process_cpu_count"):
        return os.process_cpu_count() or 1
    if hasattr(os, "sched_getaffinity"):
        return len(os.sched_getaffinity(0)) or 1
    return os.cpu_count() or 1


def slot_count(label: str = "verify") -> int:
    """Concurrent runs allowed: `MDK_VERIFY_SLOTS`, else one per `CPUS_PER_SLOT` CPUs (at least 1)."""
    raw = os.environ.get("MDK_VERIFY_SLOTS", "").strip()
    if raw:
        try:
            value = int(raw)
        except ValueError:
            value = 0
        if value >= 1:
            return value
        print(f"verify-lock ({label}): ignoring invalid MDK_VERIFY_SLOTS={raw!r}", file=sys.stderr, flush=True)
    return max(1, _cpu_count() // CPUS_PER_SLOT)


def _slot_path(lock_path: Path, slot: int) -> Path:
    return lock_path if slot == 0 else lock_path.with_name(f"{lock_path.name}.{slot}")


def _try_lock(fd: int) -> bool:
    """Take `fd`'s exclusive flock without blocking; False when another process holds it."""
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return True
    except OSError as exc:
        if exc.errno in CONTENTION_ERRNOS:
            return False
        raise


@contextmanager
def acquire_verify_lock(label: str = "verify") -> Iterator[None]:
    """Hold one slot of the machine's verification pool for the wrapped block when enabled."""
    if fcntl is None or os.environ.get("MDK_VERIFY_LOCK") == "0":
        yield
        return

    lock_path = _resolve_lock_path()
    if lock_path is None:
        print(f"verify-lock ({label}): HOME and XDG_CACHE_HOME are unset; running unlocked", file=sys.stderr, flush=True)
        yield
        return

    slots = slot_count(label)
    fds: list[int] = []
    held = -1
    try:
        try:
            lock_path.parent.mkdir(parents=True, exist_ok=True)
            for slot in range(slots):
                fd = os.open(_slot_path(lock_path, slot), os.O_CREAT | os.O_RDWR | getattr(os, "O_CLOEXEC", 0), 0o600)
                fds.append(fd)
                os.set_inheritable(fd, False)
            held = next((i for i, fd in enumerate(fds) if _try_lock(fd)), -1)
            if held < 0:
                print(
                    f"verify-lock ({label}): all {slots} slot(s) at {lock_path} busy; waiting...",
                    file=sys.stderr,
                    flush=True,
                )
                wait_start = time.monotonic()
                while held < 0:
                    time.sleep(POLL_SECS)
                    held = next((i for i, fd in enumerate(fds) if _try_lock(fd)), -1)
                print(
                    f"verify-lock ({label}): acquired slot {held + 1}/{slots} after {time.monotonic() - wait_start:.1f}s",
                    file=sys.stderr,
                    flush=True,
                )
        except OSError as exc:
            print(f"verify-lock ({label}): cannot lock {lock_path}: {exc}; running unlocked", file=sys.stderr, flush=True)
            held = -1
        yield
    finally:
        if held >= 0:
            try:
                fcntl.flock(fds[held], fcntl.LOCK_UN)
            except OSError:
                pass
        for fd in fds:
            try:
                os.close(fd)
            except OSError:
                pass


class _Cancelled(BaseException):
    def __init__(self, signum: int) -> None:
        super().__init__(signum)
        self.signum = signum


def _pgrp_alive(pgid: int) -> bool:
    try:
        os.killpg(pgid, 0)
        return True
    except ProcessLookupError:
        return False


def _wait_pgrp_exit(proc: subprocess.Popen[bytes], pgid: int, timeout: float) -> bool:
    """Wait until `proc` and every process in `pgid` have exited; return True if gone."""
    deadline = time.monotonic() + timeout
    if proc.poll() is None:
        try:
            proc.wait(timeout=max(0.0, deadline - time.monotonic()))
        except subprocess.TimeoutExpired:
            return False
    while time.monotonic() < deadline and _pgrp_alive(pgid):
        time.sleep(0.02)
    return not _pgrp_alive(pgid)


def _stop_process_group(proc: subprocess.Popen[bytes], pgid: int, sig: int, grace_secs: float) -> None:
    """Signal the process group and wait for it (escalating to SIGKILL) before returning."""
    try:
        os.killpg(pgid, sig)
    except ProcessLookupError:
        pass
    if _wait_pgrp_exit(proc, pgid, grace_secs):
        return
    try:
        os.killpg(pgid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    _wait_pgrp_exit(proc, pgid, 1.0)


def run_command(cmd: list[str], *, cwd: Path | None = None, grace_secs: float = 5.0) -> tuple[int, int | None]:
    """Run `cmd` in its own process group so cancellation tears down children before unlocking."""
    if not hasattr(os, "killpg"):  # pragma: no cover - Windows fallback
        return subprocess.run(cmd, cwd=cwd).returncode, None

    proc: subprocess.Popen[bytes] | None = None
    prev_sigterm = signal.getsignal(signal.SIGTERM)
    prev_sigint = signal.getsignal(signal.SIGINT)

    def _on_cancel(signum: int, _frame: object) -> None:
        raise _Cancelled(signum)

    signal.signal(signal.SIGTERM, _on_cancel)
    signal.signal(signal.SIGINT, _on_cancel)
    try:
        proc = subprocess.Popen(cmd, cwd=cwd, start_new_session=True)
        rc = proc.wait()
        if rc < 0:
            signal.signal(signal.SIGTERM, signal.SIG_IGN)
            signal.signal(signal.SIGINT, signal.SIG_IGN)
            _stop_process_group(proc, proc.pid, signal.SIGTERM, grace_secs)
            return 128 + (-rc), None
        return rc, None
    except _Cancelled as exc:
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        signal.signal(signal.SIGINT, signal.SIG_IGN)
        if proc is None:
            return 128 + exc.signum, exc.signum
        _stop_process_group(proc, proc.pid, exc.signum, grace_secs)
        rc = proc.returncode
        if rc is None or rc == 0:
            return 128 + exc.signum, exc.signum
        if rc < 0:
            return 128 + (-rc), exc.signum
        return rc, exc.signum
    finally:
        signal.signal(signal.SIGTERM, prev_sigterm)
        signal.signal(signal.SIGINT, prev_sigint)


def main(argv: list[str] | None = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--label", default="verify", help="Short label shown in lock wait messages")
    if "--" not in raw_argv:
        parser.parse_args(raw_argv)
        parser.error("missing '-- <command>'")
    sep = raw_argv.index("--")
    args = parser.parse_args(raw_argv[:sep])
    cmd = raw_argv[sep + 1 :]
    if not cmd:
        parser.error("missing command after '--'")

    with acquire_verify_lock(args.label):
        rc, _ = run_command(cmd)
    return rc


if __name__ == "__main__":
    sys.exit(main())
