#!/usr/bin/env python3
"""Unit and process tests for `scripts/with_verify_lock.py`."""

from __future__ import annotations

import fcntl
import os
from pathlib import Path
import signal
import stat
import subprocess
import sys
import tempfile
import unittest


SCRIPT_DIR = Path(__file__).resolve().parent
SCRIPT = str(SCRIPT_DIR / "with_verify_lock.py")


def _base_env(lock_path: Path | None = None, **overrides: str | None) -> dict[str, str]:
    env = os.environ.copy()
    for key in ("MDK_VERIFY_LOCK", "MDK_VERIFY_LOCK_PATH"):
        env.pop(key, None)
    if lock_path is not None:
        env["MDK_VERIFY_LOCK_PATH"] = str(lock_path)
    for key, val in overrides.items():
        if val is None:
            env.pop(key, None)
        else:
            env[key] = val
    return env


def _assert_pid_gone(test: unittest.TestCase, pid: int) -> None:
    with test.assertRaises(ProcessLookupError):
        os.kill(pid, 0)


def _assert_lock_free(lock_path: Path) -> None:
    probe = os.open(lock_path, os.O_RDWR)
    try:
        fcntl.flock(probe, fcntl.LOCK_EX | fcntl.LOCK_NB)
        fcntl.flock(probe, fcntl.LOCK_UN)
    finally:
        os.close(probe)


class WithVerifyLockTests(unittest.TestCase):
    def test_mutual_exclusion_across_subprocesses(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            lock_path = root / "verify.lock"
            trace_path = root / "trace.txt"
            env = _base_env(lock_path)

            holder_code = (
                "import pathlib, sys; "
                "p = pathlib.Path(sys.argv[1]); "
                "p.write_text('A_START\\n'); "
                "sys.stdout.write('LOCKED\\n'); sys.stdout.flush(); "
                "sys.stdin.read(); "
                "p.write_text(p.read_text() + 'A_END\\n')"
            )
            contender_code = (
                "import pathlib, sys; "
                "p = pathlib.Path(sys.argv[1]); "
                "p.write_text(p.read_text() + 'B_START\\nB_END\\n')"
            )

            with subprocess.Popen(
                [sys.executable, SCRIPT, "--label", "first", "--", sys.executable, "-c", holder_code, str(trace_path)],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                env=env,
            ) as proc_a:
                try:
                    assert proc_a.stdout is not None and proc_a.stdin is not None
                    self.assertEqual(proc_a.stdout.readline().strip(), "LOCKED")

                    with subprocess.Popen(
                        [
                            sys.executable,
                            SCRIPT,
                            "--label",
                            "second",
                            "--",
                            sys.executable,
                            "-c",
                            contender_code,
                            str(trace_path),
                        ],
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        text=True,
                        env=env,
                    ) as proc_b:
                        try:
                            assert proc_b.stderr is not None
                            wait_line = proc_b.stderr.readline()
                            self.assertIn("verify-lock (second):", wait_line)
                            self.assertIn("waiting for", wait_line)

                            # Release holder only once contender is proven blocked on the lock.
                            proc_a.stdin.close()
                            proc_a.stdin = None
                            proc_a_out, proc_a_err = proc_a.communicate(timeout=10)
                            proc_b_out, proc_b_err = proc_b.communicate(timeout=10)

                            self.assertEqual(proc_a.returncode, 0, proc_a_err)
                            self.assertEqual(proc_b.returncode, 0, proc_b_err)
                            self.assertEqual(proc_a_out, "")
                            self.assertEqual(proc_b_out, "")
                            self.assertIn("acquired", proc_b_err)
                            self.assertEqual(
                                trace_path.read_text().splitlines(),
                                ["A_START", "A_END", "B_START", "B_END"],
                            )
                        finally:
                            if proc_b.poll() is None:
                                proc_b.kill()
                                proc_b.wait(timeout=5)
                finally:
                    if proc_a.poll() is None:
                        proc_a.kill()
                        proc_a.wait(timeout=5)

    def test_opt_out_bypasses_lock(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            lock_path = Path(tmp) / "verify.lock"
            holder_fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
            try:
                fcntl.flock(holder_fd, fcntl.LOCK_EX)
                run = subprocess.run(
                    [sys.executable, SCRIPT, "--label", "opt_out", "--", sys.executable, "-c", "print('fast')"],
                    env=_base_env(lock_path, MDK_VERIFY_LOCK="0"),
                    capture_output=True,
                    text=True,
                    timeout=5,
                    check=False,
                )
                self.assertEqual(run.returncode, 0, run.stderr)
                self.assertEqual(run.stdout.strip(), "fast")
                self.assertNotIn("waiting for", run.stderr)
            finally:
                fcntl.flock(holder_fd, fcntl.LOCK_UN)
                os.close(holder_fd)

    def test_unopenable_lock_warns_and_runs_unlocked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            blocker = root / "not-a-dir"
            blocker.write_text("file blocking mkdir")
            bad_lock = blocker / "mdk-verify.lock"
            run = subprocess.run(
                [sys.executable, SCRIPT, "--label", "warn", "--", sys.executable, "-c", "print('ran')"],
                env=_base_env(bad_lock),
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            self.assertEqual(run.returncode, 0, run.stderr)
            self.assertEqual(run.stdout.strip(), "ran")
            self.assertIn("running unlocked", run.stderr)

    def test_missing_separator_is_rejected(self) -> None:
        run = subprocess.run(
            [sys.executable, SCRIPT, "--label", "bad", "echo", "hi"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        self.assertEqual(run.returncode, 2)

    def test_cloexec_mode_0600_and_exit_code_propagation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            lock_path = Path(tmp) / "verify.lock"
            inspect_code = (
                "import os, pathlib, sys; "
                "target = (lambda s: (s.st_dev, s.st_ino))(os.stat(sys.argv[1])); "
                "fd_dir = next((p for p in (pathlib.Path('/dev/fd'), pathlib.Path('/proc/self/fd')) if p.is_dir()), None); "
                "leaks = []; "
                "\nfor name in (os.listdir(fd_dir) if fd_dir else []): "
                "\n  try: fd = int(name); st = os.fstat(fd)"
                "\n  except Exception: continue"
                "\n  if (st.st_dev, st.st_ino) == target: leaks.append(fd)"
                "\nassert not leaks, f'leaked fds: {leaks}'; sys.exit(42)"
            )
            run = subprocess.run(
                [sys.executable, SCRIPT, "--label", "cloexec", "--", sys.executable, "-c", inspect_code, str(lock_path)],
                env=_base_env(lock_path),
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            self.assertEqual(run.returncode, 42, run.stderr)
            self.assertEqual(stat.S_IMODE(lock_path.stat().st_mode), 0o600)

    def test_cancellation_stops_shell_grandchildren_before_releasing_lock(self) -> None:
        grandchild_code = (
            "import fcntl, os, pathlib, signal, sys, time; "
            "got_sig = False\n"
            "def handler(_sig, _frame):\n"
            "  global got_sig\n"
            "  got_sig = True\n"
            "for s in (signal.SIGTERM, signal.SIGINT):\n"
            "  signal.signal(s, handler)\n"
            "sys.stdout.write(f'{os.getpid()}\\n'); sys.stdout.flush()\n"
            "while not got_sig:\n"
            "  signal.pause()\n"
            # Wait briefly so bash would already have exited if only bash were signalled.
            "time.sleep(0.15)\n"
            "probe = os.open(sys.argv[2], os.O_RDWR)\n"
            "try:\n"
            "  fcntl.flock(probe, fcntl.LOCK_EX | fcntl.LOCK_NB)\n"
            "  pathlib.Path(sys.argv[1]).write_text('unlocked-early')\n"
            "except BlockingIOError:\n"
            "  pathlib.Path(sys.argv[1]).write_text('still-locked')\n"
            "finally:\n"
            "  os.close(probe)\n"
        )
        for sig in (signal.SIGTERM, signal.SIGINT):
            with self.subTest(signal=sig.name):
                with tempfile.TemporaryDirectory() as tmp:
                    root = Path(tmp)
                    lock_path = root / "verify.lock"
                    marker = root / "grandchild-state"
                    bash_cmd = [
                        "bash",
                        "-euo",
                        "pipefail",
                        "-c",
                        '"$1" -c "$2" "$3" "$4"; true',
                        "_",
                        sys.executable,
                        grandchild_code,
                        str(marker),
                        str(lock_path),
                    ]
                    with subprocess.Popen(
                        [sys.executable, SCRIPT, "--label", "sim", "--", *bash_cmd],
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        text=True,
                        env=_base_env(lock_path),
                    ) as proc:
                        try:
                            assert proc.stdout is not None
                            grandchild_pid = int(proc.stdout.readline().strip())
                            os.kill(proc.pid, sig)
                            _out, err = proc.communicate(timeout=10)
                            self.assertNotEqual(proc.returncode, 0, err)
                            self.assertEqual(marker.read_text(), "still-locked")
                            _assert_pid_gone(self, grandchild_pid)
                        finally:
                            if proc.poll() is None:
                                proc.kill()
                                proc.wait(timeout=5)
                    _assert_lock_free(lock_path)

    def test_cancellation_escalates_to_sigkill_for_stubborn_grandchild(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            lock_path = root / "verify.lock"
            stubborn_code = (
                "import os, signal, sys; "
                "signal.signal(signal.SIGTERM, signal.SIG_IGN); "
                "sys.stdout.write(f'{os.getpid()}\\n'); sys.stdout.flush(); "
                "signal.pause()"
            )
            runner_code = (
                "import sys\n"
                "sys.path.insert(0, sys.argv[1])\n"
                "from with_verify_lock import acquire_verify_lock, run_command\n"
                "cmd = ['bash', '-euo', 'pipefail', '-c', '\"$1\" -c \"$2\"; true', '_', sys.executable, sys.argv[2]]\n"
                "with acquire_verify_lock('stubborn'):\n"
                "    rc, _ = run_command(cmd, grace_secs=0.2)\n"
                "sys.exit(rc)\n"
            )
            with subprocess.Popen(
                [sys.executable, "-c", runner_code, str(SCRIPT_DIR), stubborn_code],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                env=_base_env(lock_path),
            ) as proc:
                try:
                    assert proc.stdout is not None
                    grandchild_pid = int(proc.stdout.readline().strip())
                    os.kill(proc.pid, signal.SIGTERM)
                    _out, err = proc.communicate(timeout=5)
                    self.assertNotEqual(proc.returncode, 0, err)
                    _assert_pid_gone(self, grandchild_pid)
                finally:
                    if proc.poll() is None:
                        proc.kill()
                        proc.wait(timeout=5)
            _assert_lock_free(lock_path)


if __name__ == "__main__":
    unittest.main()
