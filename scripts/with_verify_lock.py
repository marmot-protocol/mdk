#!/usr/bin/env python3
"""Serialize heavy local verification runs across worktrees using an exclusive flock.

Only `just dependents-nextest` and `just simulator-smoke` should hold this lock so
lightweight checks, targeted tests, clippy, and reviews stay concurrent.

Controls:
  MDK_VERIFY_LOCK=0        Bypass locking locally.
  MDK_VERIFY_LOCK_PATH     Override the lock file path.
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


@contextmanager
def acquire_verify_lock(label: str = "verify") -> Iterator[None]:
    """Hold the shared machine verification lock for the wrapped block when enabled."""
    if fcntl is None or os.environ.get("MDK_VERIFY_LOCK") == "0":
        yield
        return

    lock_path = _resolve_lock_path()
    if lock_path is None:
        print(f"verify-lock ({label}): HOME and XDG_CACHE_HOME are unset; running unlocked", file=sys.stderr, flush=True)
        yield
        return

    fd = -1
    try:
        lock_path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(lock_path, os.O_CREAT | os.O_RDWR | getattr(os, "O_CLOEXEC", 0), 0o600)
        os.set_inheritable(fd, False)
    except OSError as exc:
        if fd >= 0:
            os.close(fd)
        print(f"verify-lock ({label}): cannot open {lock_path}: {exc}; running unlocked", file=sys.stderr, flush=True)
        yield
        return

    locked = False
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            locked = True
        except OSError as exc:
            if exc.errno not in CONTENTION_ERRNOS:
                print(
                    f"verify-lock ({label}): cannot lock {lock_path}: {exc}; running unlocked",
                    file=sys.stderr,
                    flush=True,
                )
            else:
                print(f"verify-lock ({label}): waiting for {lock_path}...", file=sys.stderr, flush=True)
                wait_start = time.monotonic()
                fcntl.flock(fd, fcntl.LOCK_EX)
                waited = time.monotonic() - wait_start
                locked = True
                print(
                    f"verify-lock ({label}): acquired {lock_path} after {waited:.1f}s",
                    file=sys.stderr,
                    flush=True,
                )
        yield
    finally:
        if locked:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError:
                pass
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
