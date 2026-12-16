"""Plan affected suites on a merged tree and run them outside the trusted checkout."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import tempfile

from classify_ci_changes import classify
from dependents_nextest import changed_packages, closure, nextest_commands, workspace_graph


METADATA = ["cargo", "metadata", "--format-version", "1", "--locked", "--all-features"]
SIMULATOR = "cgka-conformance-simulator"


class UnsupportedInput(ValueError):
    """This tree needs standalone CI rather than the batch runner."""


def tool_env() -> dict[str, str]:
    # Only gh receives the workflow token. Git needs neither credentials nor runner filters.
    return {"PATH": os.environ["PATH"], "HOME": os.environ["HOME"],
            "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1", "GIT_ATTR_NOSYSTEM": "1"}


def git_output(*args: str) -> bytes:
    return subprocess.check_output(["git", *args], env=tool_env())


def commands(files: list[str], metadata: dict, settings: dict[str, str]) -> list[list[str]]:
    dirs, _ = workspace_graph(metadata)
    if not dirs:
        raise ValueError("empty workspace")
    # A manifest or unknown path can affect crates missing from the new dependency graph.
    all_crates = any(path.endswith("Cargo.toml") or
                     (classify([path])["run_full"] and not changed_packages([path], dirs)) for path in files)
    paths = [str(d / "Cargo.toml") for d in dirs.values()] if all_crates else files
    lanes = classify(files)
    result = nextest_commands(paths, metadata, settings["test-features"].split(","))
    if SIMULATOR in dirs and (lanes["run_conformance"] or all_crates):
        smoke = ["cargo", "nextest", "run", "-p", SIMULATOR, "--locked", "--profile", "ci"]
        result += [smoke + ["-E", settings["simulator-smoke-filter"]],
                   smoke + ["--test", "process_orchestrator", "-E", settings["simulator-process-filter"]]]
    if not result and lanes["run_full"]:
        raise ValueError("no test suite covers this change")
    return [["cargo", "fmt", "--all", "--check"],
            *(cmd + ["--retries", "0", "--flaky-result", "fail", "--no-tests", "fail"] for cmd in result)]


def fingerprint(command: list[str], environment: str, entries: list[bytes], metadata: dict) -> str:
    """Keep every shared input, fixture and manifest. Narrow only Rust sources owned by Cargo."""
    dirs, deps = workspace_graph(metadata)
    selected = {command[i + 1] for i, arg in enumerate(command) if arg == "-p"}
    scope = closure(selected, deps) if selected and selected <= dirs.keys() else set(dirs)
    other = tuple(bytes(d / "src") + b"/" for name, d in dirs.items() if name not in scope)
    needed = tuple(bytes(d) + b"/" for name, d in dirs.items() if name in scope)
    digest = hashlib.sha256(json.dumps([environment, command]).encode())
    for entry in entries:
        info, path = entry.split(b"\t", 1)
        if (path.endswith(b".rs") and path.startswith(other) and not path.startswith(needed)
                and info.startswith(b"100644 ")):
            # Keep the path and mode: adding a file can create an implicit Cargo target.
            entry = b"100644\t" + path
        digest.update(b"\0" + entry)
    return digest.hexdigest()


def materialize(entries: list[bytes], directory: Path) -> Path:
    """Read raw blobs. Checkout filters can rewrite the bytes or run a host process."""
    source = directory / "src"
    links = []
    with subprocess.Popen(["git", "cat-file", "--batch=%(objectsize)"], stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE, env=tool_env()) as blobs:
        for entry in entries:
            info, raw = entry.split(b"\t", 1)
            mode, _, oid = info.split()
            path = Path(os.fsdecode(raw))
            if path.is_absolute() or ".." in path.parts or ".git" in path.parts:
                raise ValueError("unsafe Git path")
            target = source / path
            target.parent.mkdir(parents=True, exist_ok=True)
            blobs.stdin.write(oid + b"\n")
            blobs.stdin.flush()
            size = int(blobs.stdout.readline())
            if mode == b"120000":
                links.append((target, blobs.stdout.read(size)))
            else:
                with target.open("xb") as file:
                    while size:
                        chunk = blobs.stdout.read(min(size, 1024 * 1024))
                        if not chunk:
                            raise ValueError("truncated Git blob")
                        file.write(chunk)
                        size -= len(chunk)
                if mode == b"100755":
                    target.chmod(0o755)
            if blobs.stdout.read(1) != b"\n":
                raise ValueError("invalid Git batch response")
    if blobs.returncode:
        raise RuntimeError("git cat-file failed")
    # Never follow a candidate symlink when creating files on the host.
    for target, link in links:
        target.symlink_to(os.fsdecode(link))
    return source


def execute(prefix: list[str], command: list[str], stdout=None) -> tuple[int, bytes]:
    # Never stream candidate output to the Actions command parser or keep a full test log in RAM.
    with tempfile.TemporaryFile() as log:
        result = subprocess.run([*prefix, *command], stdout=stdout or log, stderr=log, env=tool_env())
        if not result.returncode:
            return 0, b""
        if result.returncode < 0 or result.returncode in (125, 126, 127, 137, 143):
            raise RuntimeError(f"container failed ({result.returncode}): {shlex.join(command)}")
        length = log.tell()
        if length > 16384:
            log.seek(0)
            head = log.read(4096)
            log.seek(-12288, os.SEEK_END)
            return result.returncode, head + b"\n...\n" + log.read()
        log.seek(0)
        return result.returncode, log.read()


def check(prefix: list[str], command: list[str], *, stdout=None) -> dict:
    row = {"command": shlex.join(command)}
    code, output = execute(prefix, command, stdout)
    if code == 0:
        return dict(row, status="passed")
    # Disable nextest's own retries. A second run can diagnose a flake but never clear a failure.
    diagnostic, _ = execute(prefix, command)
    return dict(row, status="failed" if diagnostic else "flaky", exit=code, diagnostic_exit=diagnostic,
                output=output.decode(errors="replace"))


def cached_check(prefix: list[str], command: list[str], key: str, prior: dict[str, str]) -> dict:
    if key in prior:
        return {"command": shlex.join(command), "key": key, "status": "reused", "source": prior[key]}
    return dict(check(prefix, command), key=key)


def metadata(prefix: list[str]) -> tuple[dict, dict | None]:
    with tempfile.TemporaryFile() as output:
        row = check(prefix, METADATA, stdout=output)
        if row["status"] != "passed":
            return row, None
        if output.tell() > 64 * 1024 * 1024:
            raise ValueError("Cargo metadata exceeds 64 MiB")
        output.seek(0)
        return row, json.load(output)


def trial_inputs(base: str, tree: str) -> tuple[list[str], list[bytes]]:
    files = git_output("diff", "--no-renames", "--name-only", "-z", base, tree).decode().split("\0")[:-1]
    # Cargo can execute a configured compiler wrapper even while resolving dependencies.
    trusted = {"Justfile", "rust-toolchain.toml", "rust-toolchain", ".cargo"}
    if any(p in trusted or p.startswith(".cargo/") for p in files):
        raise UnsupportedInput("batch checks require the base toolchain, Cargo configuration and Justfile")
    entries = git_output("ls-tree", "-rz", tree).split(b"\0")[:-1]
    if any(entry.startswith(b"160000 ") for entry in entries):
        raise UnsupportedInput("batch checks do not support submodules")
    return files, entries


class Checks:
    def __init__(self, prior: dict[str, str]):
        self.prior = prior
        self.settings = {key: subprocess.check_output(["just", "--evaluate", key], text=True, env=tool_env()).strip()
                         for key in ("test-features", "simulator-smoke-filter", "simulator-process-filter")}
        self.nextest = Path(shutil.which("cargo-nextest")).resolve()
        with self.nextest.open("rb") as binary:
            nextest_digest = hashlib.file_digest(binary, "sha256").hexdigest()
        inputs = git_output("ls-tree", "-r", "HEAD", "--", ".github/workflows/ci-batch.yml",
                            "scripts/ci_batch.py", "scripts/ci_batch_checks.py", "scripts/dependents_nextest.py",
                            "scripts/classify_ci_changes.py", "Dockerfile.convergence-campaign", "Justfile")
        platform = (os.uname().machine, os.uname().release, os.getenv("ImageVersion"))
        self.environment = hashlib.sha256(inputs + nextest_digest.encode() + json.dumps(platform).encode()).hexdigest()
        self.channel = re.search(r'^channel = "([^"]+)"', Path("rust-toolchain.toml").read_text(), re.M)[1]

    def run(self, base: str, tree: str) -> list[dict]:
        files, entries = trial_inputs(base, tree)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = materialize(entries, root)
            (root / "cargo").mkdir()
            (root / "target").mkdir()
            # Each trial gets a fresh Cargo home and target. No Git directory, token, controller,
            # host Docker socket, report or cross-candidate writable cache enters the container.
            docker = ["docker", "run", "--rm", "--init", "--cap-drop=ALL", "--security-opt=no-new-privileges",
                      "--user", f"{os.getuid()}:{os.getgid()}", "-w", "/src", "-v", f"{source}:/src:ro",
                      "-v", f"{root}/target:/target", "-e", "CARGO_TARGET_DIR=/target", "-v", f"{root}/cargo:/cargo",
                      "-v", f"{self.nextest}:/usr/local/bin/cargo-nextest:ro", "-e", "CARGO_HOME=/cargo",
                      "-e", "HOME=/tmp", "-e", f"RUSTUP_TOOLCHAIN={self.channel}", "-e", "CI=true", "-e", "CARGO_BUILD_JOBS=3",
                      "-e", "CARGO_PROFILE_DEV_DEBUG=0", "-e", "CARGO_PROFILE_TEST_DEBUG=0", "-e", "CARGO_INCREMENTAL=0"]
            # Resolve and download locked dependencies before switching off external networking.
            resolution, workspace = metadata([*docker, "batch-checks"])
            if workspace is None:
                return [resolution]
            offline = [*docker, "--network=none", "-e", "CARGO_NET_OFFLINE=true", "batch-checks"]
            rows = []
            for command in commands(files, workspace, self.settings):
                key = fingerprint(command, self.environment, entries, workspace)
                row = cached_check(offline, command, key, self.prior)
                rows.append(row)
                print(f"{tree}: {row['status']} {json.dumps(row['command'])}", flush=True)
                if row["status"] not in ("passed", "reused"):
                    break
            return rows
