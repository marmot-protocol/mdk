#!/usr/bin/env python3
"""Unit and process tests for `scripts/with_verify_lock.py`."""

from __future__ import annotations

import fcntl
import io
import os
from pathlib import Path
import select
import signal
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock


SCRIPT_DIR = Path(__file__).resolve().parent
SCRIPT = str(SCRIPT_DIR / "with_verify_lock.py")
sys.path.insert(0, str(SCRIPT_DIR))

import with_verify_lock  # noqa: E402


def _base_env(lock_path: Path | None = None, **overrides: str | None) -> dict[str, str]:
    env = os.environ.copy()
    for key in ("MDK_VERIFY_LOCK", "MDK_VERIFY_LOCK_PATH", "MDK_VERIFY_SLOTS", "MDK_TEST_TMPDIR"):
        env.pop(key, None)
    if lock_path is not None:
        env["MDK_VERIFY_LOCK_PATH"] = str(lock_path)
    for key, val in overrides.items():
        if val is None:
            env.pop(key, None)
        else:
            env[key] = val
    return env


def _readline(stream, timeout: float = 10.0) -> str:
    """Read one line, or fail instead of hanging when the writer is blocked."""
    ready, _, _ = select.select([stream], [], [], timeout)
    if not ready:
        raise AssertionError(f"no output within {timeout}s")
    return stream.readline()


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
    def test_pool_runs_up_to_slot_count_at_once_and_queues_the_next(self) -> None:
        holder_code = "import sys; print('LOCKED', flush=True); sys.stdin.read()"
        with tempfile.TemporaryDirectory() as tmp:
            lock_path = Path(tmp) / "verify.lock"
            env = _base_env(lock_path, MDK_VERIFY_SLOTS="2")
            procs: list[subprocess.Popen[str]] = []

            def start(label: str, code: str) -> subprocess.Popen[str]:
                proc = subprocess.Popen(
                    [sys.executable, SCRIPT, "--label", label, "--", sys.executable, "-c", code],
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    env=env,
                )
                procs.append(proc)
                return proc

            try:
                first = start("first", holder_code)
                second = start("second", holder_code)
                # Both holders reach their command while the other still holds a slot.
                for proc in (first, second):
                    assert proc.stdout is not None
                    self.assertEqual(_readline(proc.stdout).strip(), "LOCKED")

                third = start("third", "print('RAN')")
                assert third.stderr is not None
                wait_line = _readline(third.stderr)
                self.assertIn("verify-lock (third):", wait_line)
                self.assertIn("waiting", wait_line)
                self.assertIsNone(third.poll())

                # Freeing one slot lets the queued run through while the other holder keeps its own.
                first_out, first_err = first.communicate("", timeout=10)
                self.assertEqual(first.returncode, 0, first_err)
                third_out, third_err = third.communicate(timeout=10)
                self.assertEqual(third.returncode, 0, third_err)
                self.assertEqual(third_out.strip(), "RAN")
                self.assertRegex(third_err, r"acquired slot [12]/2")
                self.assertIsNone(second.poll())
                second.communicate("", timeout=10)
                self.assertEqual(second.returncode, 0)
                self.assertEqual(sorted(p.name for p in Path(tmp).iterdir()), ["verify.lock", "verify.lock.1"])
            finally:
                for proc in procs:
                    if proc.poll() is None:
                        proc.kill()
                        proc.wait(timeout=5)

    def test_slot_count_defaults_to_one_per_five_cpus(self) -> None:
        cases = [("", 20, 4), ("", 4, 1), ("7", 20, 7), ("0", 20, 4), ("many", 20, 4)]
        for slots, cpus, expected in cases:
            with self.subTest(slots=slots, cpus=cpus):
                with (
                    mock.patch.dict(os.environ, {"MDK_VERIFY_SLOTS": slots}),
                    mock.patch.object(with_verify_lock, "_cpu_count", return_value=cpus),
                    mock.patch("sys.stderr", new_callable=io.StringIO),
                ):
                    self.assertEqual(with_verify_lock.slot_count(), expected)

    def test_opt_out_bypasses_lock(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            lock_path = Path(tmp) / "verify.lock"
            holder_fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
            try:
                fcntl.flock(holder_fd, fcntl.LOCK_EX)
                run = subprocess.run(
                    [sys.executable, SCRIPT, "--label", "opt_out", "--", sys.executable, "-c", "print('fast')"],
                    env=_base_env(lock_path, MDK_VERIFY_LOCK="0", MDK_VERIFY_SLOTS="1"),
                    capture_output=True,
                    text=True,
                    timeout=5,
                    check=False,
                )
                self.assertEqual(run.returncode, 0, run.stderr)
                self.assertEqual(run.stdout.strip(), "fast")
                self.assertNotIn("waiting", run.stderr)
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


@unittest.skipUnless(sys.platform == "linux", "test runs get their own TMPDIR on Linux only")
class TestTmpdirTests(unittest.TestCase):
    # Prints its directory, then waits for the end of its input.
    HOLDER = "import os, sys; print(os.environ['TMPDIR'], os.getpid(), flush=True); sys.stdin.read()"

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.runs = self.root / f"mdk-test-{os.getuid()}"

    def _start(self, code: str, *args: str) -> subprocess.Popen[str]:
        proc = subprocess.Popen(
            [sys.executable, SCRIPT, "--test-tmpdir", "--", sys.executable, "-c", code, *args],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=_base_env(MDK_VERIFY_LOCK="0", MDK_TEST_TMPDIR=str(self.root)),
        )
        self.addCleanup(proc.communicate)
        self.addCleanup(proc.kill)
        return proc

    def _start_holder(self) -> tuple[subprocess.Popen[str], Path, int]:
        proc = self._start(self.HOLDER)
        assert proc.stdout is not None
        path, pid = _readline(proc.stdout).split()
        return proc, Path(path), int(pid)

    def test_a_finished_run_deletes_its_private_directory_and_reports_what_was_left(self) -> None:
        code = (
            "import os, pathlib, sys\n"
            "tmp = pathlib.Path(os.environ['TMPDIR'])\n"
            "print(tmp, oct(tmp.stat().st_mode & 0o777))\n"
            "(tmp / 'leaked.db').write_bytes(b'x' * 2_000_000)\n"
            # What a test leaves when it fails before restoring a mode it took away.
            "(tmp / 'locked').mkdir()\n"
            "(tmp / 'locked' / 'file').touch()\n"
            "(tmp / 'locked').chmod(0)\n"
            "sys.exit(int(sys.argv[1]))\n"
        )
        paths = set()
        for exit_code in (0, 3):
            with self.subTest(exit_code=exit_code):
                proc = self._start(code, str(exit_code))
                out, err = proc.communicate(timeout=10)
                self.assertEqual(proc.returncode, exit_code, err)
                path, mode = out.split()
                self.assertEqual((Path(path).parent, mode), (self.runs, "0o700"))
                self.assertIn(f"tests left 2 entries (2 MB) in {path}, deleted", err)
                self.assertEqual(list(self.runs.iterdir()), [])
                paths.add(path)
        self.assertEqual(len(paths), 2)

    def test_a_cancelled_run_deletes_its_directory(self) -> None:
        for sig in (signal.SIGTERM, signal.SIGINT):
            with self.subTest(signal=sig.name):
                proc, path, _pid = self._start_holder()
                self.assertTrue(path.is_dir())
                proc.send_signal(sig)
                _out, err = proc.communicate(timeout=10)
                self.assertNotEqual(proc.returncode, 0, err)
                self.assertEqual(list(self.runs.iterdir()), [])

    def test_a_later_run_deletes_only_the_directories_of_killed_runs(self) -> None:
        def later_run() -> str:
            proc = self._start("")
            _out, err = proc.communicate(timeout=10)
            self.assertEqual(proc.returncode, 0, err)
            return err

        unrelated = self.root / "mdk-test-results"
        unrelated.mkdir()
        live, live_path, _pid = self._start_holder()
        killed, killed_path, orphan = self._start_holder()
        killed.kill()
        killed.wait(timeout=10)
        # The tests of the killed run are still going, in their own process group.
        later_run()
        self.assertEqual(set(self.runs.iterdir()), {live_path, killed_path})

        os.kill(orphan, signal.SIGKILL)
        assert killed.stdout is not None
        self.assertEqual(_readline(killed.stdout), "")  # Its end of the pipe closes with the process.
        self.assertIn(f"a killed run left 0 entries (0 MB) in {killed_path}, deleted", later_run())
        self.assertEqual(list(self.runs.iterdir()), [live_path])
        live.communicate("", timeout=10)
        self.assertEqual(list(self.runs.iterdir()), [])
        self.assertEqual(set(self.root.iterdir()), {self.runs, unrelated})

    def test_tmpdir_stays_the_callers_without_a_usable_in_memory_filesystem(self) -> None:
        def tmpdir_options(
            room: int = 0, free: int = 1 << 60, flags: int = 0, platform: str = "linux", configured: str = ""
        ) -> dict:
            stats = mock.Mock(f_flag=flags, f_bavail=free, f_frsize=1)
            with (
                mock.patch.dict(os.environ, {"MDK_TEST_TMPDIR": configured}),
                mock.patch.object(with_verify_lock, "TEST_TMPDIR_ROOT", self.root),
                mock.patch.object(with_verify_lock, "TEST_TMPDIR_ROOM", room),
                mock.patch.object(sys, "platform", platform),
                mock.patch.object(os, "statvfs", return_value=stats),
                mock.patch("sys.stderr", new_callable=io.StringIO),
                with_verify_lock.test_tmpdir("verify") as options,
            ):
                return options

        self.assertEqual(Path(tmpdir_options()["env"]["TMPDIR"]).parent, self.runs)
        for case in (
            {"configured": "0"},
            {"configured": str(self.root / "missing")},
            {"platform": "darwin"},
            {"flags": os.ST_NOEXEC},
            {"room": 1, "free": 0},
            {"room": 1 << 60},  # Within the filesystem's limit, but more than the memory of any machine.
        ):
            with self.subTest(**case):
                self.assertEqual(tmpdir_options(**case), {})
        self.runs.chmod(0o755)  # Others could have put something in it.
        self.assertEqual(tmpdir_options(), {})


if __name__ == "__main__":
    unittest.main()
