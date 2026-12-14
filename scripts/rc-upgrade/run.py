#!/usr/bin/env python3
"""Exercise work retained by stable through the shipped Linux Marmot C API."""

import argparse
import asyncio
from contextlib import AsyncExitStack, asynccontextmanager
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import tempfile
import time
from zipfile import ZipFile

from relay import Relay
from signer import Signer

CASES = ("queued-send", "owed-welcome", "owed-unsealed-welcome", "unsettled-commit")
TRANSIENT = {12, 25, 36, 42, 43, 48, 59, 101}
WAIT = 75


class ScenarioFailure(RuntimeError):
    pass


class PeerEffectMissing(ScenarioFailure):
    pass


def require(condition, reason):
    if not condition:
        raise ScenarioFailure(reason)


@dataclass(frozen=True)
class Bundle:
    driver: Path
    library: Path
    identity: dict


def compile_driver(bundle, expected_sha, directory):
    directory.mkdir(mode=0o700)
    with bundle.open("rb") as snapshot:
        digest = hashlib.file_digest(snapshot, "sha256").hexdigest()
        snapshot.seek(0)
        version = extract_driver_inputs(snapshot, directory, expected_sha)
    driver = directory / "driver"
    command = ["cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-I", str(directory),
               str(Path(__file__).with_name("driver.c")), "-L", str(directory), "-lmarmot_c",
               "-pthread", "-o", str(driver)]
    subprocess.run(command, check=True, timeout=45)
    return Bundle(driver, directory, {
        "sha": expected_sha, "bundle_sha256": digest, "version": version,
        "driver_sha256": hashlib.sha256(driver.read_bytes()).hexdigest(),
        "driver_build": ["cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-I", "<bundle>",
                         "driver.c", "-L", "<bundle>", "-lmarmot_c", "-pthread", "-o", "<driver>"],
    })


def extract_driver_inputs(snapshot, directory, expected_sha):
    with ZipFile(snapshot) as archive:
        manifests = [name for name in archive.namelist()
                     if re.fullmatch(r"marmot-c-[^/]+/manifest\.json", name)]
        require(len(manifests) == 1, "bundle manifest missing or ambiguous")
        manifest = json.loads(archive.read(manifests[0]))
        version = manifest["version"]
        prefix = f"marmot-c-{version}"
        require(
            re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:-rc\.[1-9][0-9]*)?", version)
            and manifests == [f"{prefix}/manifest.json"]
            and manifest["artifact"] == "marmot-c"
            and manifest["target"] == "x86_64-unknown-linux-gnu"
            and manifest["commit"] == expected_sha
            and manifest["release_tag"] == f"marmotc-v{version}",
            "wrong C bundle identity",
        )
        for member in ("include/marmot.h", "lib/libmarmot_c.so"):
            name = f"{prefix}/{member}"
            require(archive.namelist().count(name) == 1, "bundle member missing or ambiguous")
            output = directory / Path(member).name
            with archive.open(name) as source, output.open("xb") as destination:
                shutil.copyfileobj(source, destination)
    return version


class Driver:
    def __init__(self, process):
        self.process = process

    async def call(self, name, *args, allow=()):
        request = "\t".join((name, *args))
        async with asyncio.timeout(WAIT):
            self.process.stdin.write(request.encode("ascii") + b"\n")
            await self.process.stdin.drain()
            reply = await self.process.stdout.readline()
        fields = reply.decode("ascii").rstrip("\n").split("\t")
        if fields[0] == "OK":
            return fields[1:]
        if len(fields) == 2 and fields[0] == "ERR" and fields[1].isdigit():
            status = int(fields[1])
            if status in allow:
                return None
            raise ScenarioFailure(f"{name}: public C status {status}")
        raise ScenarioFailure(f"{name}: invalid driver result")

    async def crash(self):
        require(self.process.returncode is None, "writer exited before stop")
        self.process.kill()
        async with asyncio.timeout(10):
            require(await self.process.wait() == -signal.SIGKILL, "writer was not reaped after SIGKILL")


@asynccontextmanager
async def client(bundle, root, relay):
    env = os.environ | {"LD_LIBRARY_PATH": str(bundle.library), "RUST_LOG": "off"}
    # Use only the bundle's library and the run-owned loopback relay.
    for name in ("LD_PRELOAD", "LD_AUDIT", "WN_SOCKS5_PROXY", "WN_SOCKS5_USERNAME",
                 "WN_SOCKS5_PASSWORD", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY",
                 "http_proxy", "https_proxy", "all_proxy"):
        env.pop(name, None)
    child = await asyncio.create_subprocess_exec(
        bundle.driver, root, relay.url, env=env, stdin=subprocess.PIPE,
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
    )
    driver = Driver(child)
    try:
        yield driver
    except BaseException:
        if child.returncode is None:
            child.kill()
            async with asyncio.timeout(10):
                await child.wait()
        raise
    else:
        if child.returncode is None:
            try:
                async with asyncio.timeout(5):
                    await driver.call("close")
                    require(await child.wait() == 0, "driver shutdown failed")
            finally:
                if child.returncode is None:
                    child.kill()
                    async with asyncio.timeout(10):
                        await child.wait()


@dataclass(frozen=True)
class Group:
    title: str
    epoch: int | None
    route: str
    member: bool
    stable: bool
    incoming: bool


async def group(driver, group_id):
    result = await driver.call("group", group_id, allow=TRANSIENT)
    if result is None or result == ["absent"]:
        return None
    title, epoch, route, member, lifecycle, pending = result
    return Group(title, None if epoch == "-" else int(epoch), route,
                 member == "0", lifecycle == "0", pending == "1")


async def observe(read, accepts, reason, *, timeout=WAIT, failure=ScenarioFailure):
    deadline = time.monotonic() + timeout
    while True:
        value = await read()
        if accepts(value):
            return value
        if time.monotonic() >= deadline:
            raise failure(reason)
        await asyncio.sleep(0.15)


def active(state, title):
    return state is not None and state.title == title and state.member and state.stable and not state.incoming


async def joined(peer, group_id, title, timeout=WAIT):
    await observe(lambda: group(peer, group_id), lambda state: state is not None and state.incoming,
                  "peer did not see the original invitation", timeout=timeout, failure=PeerEffectMissing)
    await peer.call("join", group_id)
    return await observe(lambda: group(peer, group_id), lambda state: active(state, title),
                         "peer did not join the original group")


async def expect_message(driver, group_id, text):
    async def count():
        result = await driver.call("count", group_id, text, allow=TRANSIENT)
        if result is None:
            return False
        count = int(result[0])
        require(count <= 1, "peer projection contains duplicate messages")
        return count == 1

    await observe(count, bool, "peer did not receive the message exactly once", failure=PeerEffectMissing)


async def exchange(writer, peer, group_id):
    await writer.call("send", group_id, "candidate-fresh", "fresh from resumed writer")
    await expect_message(peer, group_id, "fresh from resumed writer")
    await peer.call("send", group_id, "peer-reply", "fresh reply from unchanged peer")
    await expect_message(writer, group_id, "fresh reply from unchanged peer")


async def run_case(case, mode, stable, candidate, relay_bin, root, result):
    title = "release upgrade group"
    writer_root = root / "writer"
    writer_root.mkdir(mode=0o700)
    peer_root = root / "peer"
    peer_root.mkdir(mode=0o700)
    async with AsyncExitStack() as stack:
        relay = await stack.enter_async_context(Relay(relay_bin))
        signer = (await stack.enter_async_context(Signer(relay.url))
                  if case == "owed-unsealed-welcome" else None)
        peer = await stack.enter_async_context(client(stable, peer_root, relay))
        result["phase"] = "prepare-peer"
        await peer.call("start")
        (peer_id,) = await peer.call("setup")
        async with client(stable, writer_root, relay) as writer:
            result["phase"] = "prepare-writer"
            await writer.call("start")
            (writer_id,) = (await writer.call("setup-external", signer.uri)
                            if signer else await writer.call("setup"))
            result["phase"] = "create-group"
            if case in ("owed-welcome", "owed-unsealed-welcome"):
                fault = relay.arm("welcome", recipient=peer_id)
                if signer:
                    signer.refuse_welcome(peer_id)
            (group_id,) = await writer.call("create", title, peer_id)
            result["phase"] = "stage-old-work"
            if signer:
                await asyncio.wait_for(signer.refusal.wait(), WAIT)
                require(not fault.attempts, "stable sealed the rejected Welcome")
                require(await group(peer, group_id) is None, "peer saw the unsealed invitation")
                require(active(await group(writer, group_id), title), "founding group was not retained")
                result["staged"] = "unsealed-owed"
            elif case == "owed-welcome":
                original = await fault.wait(timeout=WAIT)
                await observe(lambda: writer.call("welcome", group_id, peer_id, allow=TRANSIENT),
                              lambda debt: debt is not None and debt[0] == original.event_id,
                              "stable did not retain the sealed Welcome as owed")
                require(not await relay.retained(original.event_id), "blocked Welcome reached the relay")
                require(await group(peer, group_id) is None, "peer saw the invitation before the upgrade")
                result["staged"] = "sealed-owed"
            else:
                result["phase"] = "join-initial-group"
                await joined(peer, group_id, title)
                before = await observe(lambda: group(writer, group_id), lambda state: active(state, title),
                                       "writer group never became stable")
                result["phase"] = "stage-old-work"
                if case == "queued-send":
                    fault = relay.arm("group", route=before.route)
                    message_id, _ = await writer.call("send", group_id, "queued-token", "left in old outbox")
                    original = await fault.wait(timeout=WAIT)
                    send = await writer.call("send-status", group_id, "queued-token")
                    require(send[:2] in (["0", message_id], ["1", message_id]),
                            "stable did not retain a pending local send")
                    require(not await relay.retained(original.event_id), "blocked send reached the relay")
                    require(await peer.call("count", group_id, "left in old outbox") == ["0"],
                            "peer received the message before the upgrade")
                    result["staged"] = "durable-local-send"
                else:
                    fault = relay.arm("commit", route=before.route)
                    disposition = await writer.call("rename", group_id, "original pending rename")
                    require(disposition == ["2"], "stable did not return completion unknown")
                    original = await fault.wait(timeout=WAIT)
                    require(await relay.retained(original.event_id), "commit was not queryable on the relay")
                    pending = await writer.call("pending", group_id)
                    require(len(pending) == 3 and pending[0] == original.event_id
                            and pending[1] != "-" and int(pending[2]) > 0,
                            "stable did not owe settlement for the retained event")
                    result["staged"] = "retained-commit-unacknowledged"
            result["phase"] = "stop-old-writer"
            await writer.crash()

        async with client(candidate, writer_root, relay) as resumed:
            result["phase"] = "reopen-encrypted-account"
            require(await resumed.call("open") == [writer_id], "wrong account after upgrade")
            require(await group(resumed, group_id) is not None, "original group missing after encrypted open")
            if signer:
                require(not fault.attempts, "stable published a gift wrap before handoff")
            await relay.release()
            if signer:
                signer.release()
                (approved,) = await resumed.call("restore-signer")
                result["signer_grants_renewed"] = approved == "1"
            if mode != "resume-disabled":
                await resumed.call("start")
            result["phase"] = "verify-peer-effect"
            if case in ("owed-welcome", "owed-unsealed-welcome"):
                if mode == "resume-disabled":
                    try:
                        await joined(peer, group_id, title, timeout=5)
                    except PeerEffectMissing:
                        result["status"] = "rejected"
                        return
                    raise ScenarioFailure("peer joined without starting candidate recovery")
                await joined(peer, group_id, title)
                if signer:
                    require(signer.resumed.is_set(), "candidate did not seal the original Welcome payload")
                await exchange(resumed, peer, group_id)
                require(active(await group(peer, group_id), title), "peer membership was not retained")
            elif case == "queued-send":
                await expect_message(peer, group_id, "left in old outbox")
                await exchange(resumed, peer, group_id)
                require(await peer.call("count", group_id, "left in old outbox") == ["1"],
                        "peer did not keep exactly one copy after replying")
            else:
                async def settled():
                    return (await group(resumed, group_id), await group(peer, group_id),
                            await resumed.call("pending", group_id, allow=TRANSIENT))

                def original_settled(state):
                    writer, observer, pending = state
                    result["settlement"] = {
                        "writer_epoch_delta": writer.epoch - before.epoch if writer and writer.epoch is not None else None,
                        "peer_epoch_delta": observer.epoch - before.epoch if observer and observer.epoch is not None else None,
                        "writer_stable": bool(writer and writer.stable),
                        "peer_stable": bool(observer and observer.stable),
                        "outstanding": pending != ["absent"],
                    }
                    return (active(writer, "original pending rename")
                            and active(observer, "original pending rename")
                            and writer.epoch == observer.epoch == before.epoch + 1
                            and pending == ["absent"])

                await observe(settled, original_settled, "original retained commit did not settle")
                require(all(attempt.frame == original.frame for attempt in fault.attempts),
                        "commit retry did not preserve original bytes")
                result["commit_resends"] = len(fault.attempts) - 1
                await resumed.call("rename", group_id, "next rename after upgrade")
                await observe(lambda: group(peer, group_id),
                              lambda state: active(state, "next rename after upgrade")
                              and state.epoch == before.epoch + 2,
                              "peer did not apply the next group mutation")
    result["status"] = "passed"


async def verify(args, report, root):
    asyncio.get_running_loop().add_signal_handler(signal.SIGTERM, asyncio.current_task().cancel)
    stable = compile_driver(args.stable_bundle, args.stable_sha, root / "stable")
    candidate = compile_driver(args.candidate_bundle, args.candidate_sha, root / "candidate")
    report.update(stable=stable.identity, candidate=candidate.identity, storage="SQLCipher default settings")
    require(stable.identity["sha"] != candidate.identity["sha"] and "-rc." not in stable.identity["version"]
            and "-rc." in candidate.identity["version"], "expected distinct stable and candidate releases")
    jobs = [(case, mode) for case in args.case or CASES for mode in ("same-version", "upgrade")]
    if not args.case or "owed-welcome" in args.case:
        jobs.append(("owed-welcome", "resume-disabled"))
    for case, mode in jobs:
        case_root = root / f"{case}-{mode}"
        case_root.mkdir(mode=0o700)
        result = {"case": case, "mode": mode, "status": "failed", "phase": "start-relay"}
        report["results"].append(result)
        try:
            async with asyncio.timeout(180):
                await run_case(case, mode, stable, stable if mode == "same-version" else candidate,
                               args.relay_bin, case_root, result)
        except ScenarioFailure as error:
            result.update(status="failed", error=str(error))
        except (TimeoutError, ValueError, OSError, RuntimeError) as error:
            result.update(status="failed", error=type(error).__name__)
        error = f": {result['error']}" if "error" in result else ""
        print(f"{case} {mode}: {result['status']} ({result['phase']}){error}", flush=True)
    passed = [row["status"] for row in report["results"]]
    if passed == ["rejected" if mode == "resume-disabled" else "passed" for _, mode in jobs]:
        report["status"] = "passed"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for argument in ("stable-bundle", "candidate-bundle", "relay-bin", "evidence"):
        parser.add_argument(f"--{argument}", type=Path, required=True)
    for argument in ("stable-sha", "candidate-sha"):
        parser.add_argument(f"--{argument}", required=True)
    parser.add_argument("--case", choices=CASES, action="append", help="Run only this case and its controls")
    args = parser.parse_args()
    if args.case and len(args.case) != len(set(args.case)):
        parser.error("--case may select each case once")
    if any(not re.fullmatch(r"[0-9a-f]{40}", sha) for sha in (args.stable_sha, args.candidate_sha)):
        parser.error("release SHAs must be full 40-digit lowercase commits")
    args.relay_bin = args.relay_bin.resolve(strict=True)
    os.umask(0o077)
    report = {"schema": 1, "status": "failed", "results": []}
    with args.evidence.open("x") as evidence, tempfile.TemporaryDirectory(prefix="mdk-rc-upgrade-") as tmp:
        try:
            asyncio.run(verify(args, report, Path(tmp)))
        except asyncio.CancelledError:
            report["error"] = "cancelled"
        except ScenarioFailure as error:
            report["error"] = str(error)
        except (TimeoutError, ValueError, OSError, KeyError, subprocess.SubprocessError) as error:
            report["error"] = type(error).__name__
        finally:
            json.dump(report, evidence, indent=2, sort_keys=True)
            evidence.write("\n")
    return 0 if report["status"] == "passed" else 1


if __name__ == "__main__":
    raise SystemExit(main())
