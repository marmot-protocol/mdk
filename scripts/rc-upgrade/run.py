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
import sys
import tempfile
import time
from zipfile import ZipFile

from relay import DEFAULT_MAX_MESSAGE_LENGTH, Relay

# v0.23.0 predates 0x8014. Newer peers can bypass the NIP-46 signer
# even with a classical MLS suite because Welcome wrapping is independent.
LEGACY_PEER_SHA = "64d29df981a28d20c9280ecf49edb779ec225d73"
LEGACY_PEER_DIGEST = "4850633bf852fd53aad6d49d2b806a098dd1a5b1c4c9f5e955ce369fe22a7afa"

CORE_CASES = ("queued-send", "owed-welcome", "owed-unsealed-welcome", "unsettled-commit")
EXTENDED_CASES = ("two-peer-upgrade", "linked-device-upgrade")
ALL_CASES = CORE_CASES + EXTENDED_CASES
CASES = ALL_CASES
SUITES = {
    "core": CORE_CASES,
    "extended": EXTENDED_CASES,
    "all": ALL_CASES,
}
TRANSIENT = {12, 25, 36, 42, 43, 48, 59, 101}
WAIT = 75
CLASSICAL_CIPHERSUITE_ID = 0x0001
PQ_CIPHERSUITE_ID = 0x0020
ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID = 0x8011
MIN_PQ_MAX_MESSAGE_LENGTH = DEFAULT_MAX_MESSAGE_LENGTH
_HEX64 = re.compile(r"[0-9a-f]{64}")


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


def detect_header_capabilities(header_text: str) -> dict[str, bool]:
    return {
        "device_security_status": (
            "marmot_device_security_status(" in header_text
            and "MarmotDeviceSecurityStatus" in header_text
        ),
        "reinit_fields": (
            "bool reinitialized;" in header_text
            and "char *successor_group_id_hex;" in header_text
        ),
        "selected_relays_only": "uint8_t selected_relays_only," in header_text,
    }


def driver_defines(capabilities: dict[str, bool]) -> list[str]:
    return [f"-DMARMOT_DRIVER_HAS_{name.upper()}={int(present)}" for name, present in capabilities.items()]


def compile_driver_from_dir(include_dir: Path, lib_dir: Path, directory: Path, identity: dict) -> Bundle:
    directory.mkdir(mode=0o700, exist_ok=True)
    header_text = (include_dir / "marmot.h").read_text(encoding="utf-8")
    capabilities = detect_header_capabilities(header_text)
    defines = driver_defines(capabilities)
    driver = directory / "driver"
    command = [
        "cc", "-std=c11", "-Wall", "-Wextra", "-Werror", *defines,
        "-I", str(include_dir), str(Path(__file__).with_name("driver.c")),
        "-L", str(lib_dir), "-lmarmot_c", "-pthread", "-o", str(driver),
    ]
    subprocess.run(command, check=True, timeout=45)
    return Bundle(driver, lib_dir, {
        **identity,
        "capabilities": capabilities,
        "driver_sha256": hashlib.sha256(driver.read_bytes()).hexdigest(),
        "driver_build": [
            "cc", "-std=c11", "-Wall", "-Wextra", "-Werror", *defines,
            "-I", "<bundle>", "driver.c", "-L", "<bundle>", "-lmarmot_c", "-pthread", "-o", "<driver>",
        ],
    })


def compile_driver(bundle, expected_sha, directory, *, expected_digest=None):
    directory.mkdir(mode=0o700)
    with bundle.open("rb") as snapshot:
        digest = hashlib.file_digest(snapshot, "sha256").hexdigest()
        if expected_digest is not None:
            require(digest == expected_digest, "legacy peer checksum mismatch")
        snapshot.seek(0)
        version = extract_driver_inputs(snapshot, directory, expected_sha)
    return compile_driver_from_dir(directory, directory, directory, {
        "sha": expected_sha, "bundle_sha256": digest, "version": version,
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
        self._lock = asyncio.Lock()

    async def call(self, name, *args, allow=()):
        request = "\t".join((name, *args))
        async with self._lock:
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
    lib_path_var = "DYLD_LIBRARY_PATH" if sys.platform == "darwin" else "LD_LIBRARY_PATH"
    env = os.environ | {lib_path_var: str(bundle.library), "RUST_LOG": "off"}
    # Use only the bundle's library and the run-owned loopback relay.
    for name in ("LD_PRELOAD", "LD_AUDIT", "DYLD_INSERT_LIBRARIES", "WN_SOCKS5_PROXY", "WN_SOCKS5_USERNAME",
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


async def exchange(writer, peer, group_id, *, prefix="candidate"):
    msg_a = f"fresh from resumed writer ({prefix})"
    msg_b = f"fresh reply from unchanged peer ({prefix})"
    await writer.call("send", group_id, f"{prefix}-fresh", msg_a)
    await expect_message(peer, group_id, msg_a)
    await peer.call("send", group_id, f"{prefix}-reply", msg_b)
    await expect_message(writer, group_id, msg_b)
    return (msg_a, msg_b)


def _generate_nsec() -> tuple[object, str]:
    from nostr_sdk import Keys

    keys = Keys.generate()
    return keys, keys.secret_key().to_bech32()


def _is_hex64(value) -> bool:
    return isinstance(value, str) and bool(_HEX64.fullmatch(value))


def assert_nip11_pq_ready(relay) -> int:
    info = relay.information()
    limitation = info.get("limitation") if isinstance(info, dict) else None
    limit = limitation.get("max_message_length") if isinstance(limitation, dict) else None
    require(
        isinstance(limit, int) and not isinstance(limit, bool) and limit >= MIN_PQ_MAX_MESSAGE_LENGTH,
        "relay NIP-11 did not advertise PQ-safe max_message_length",
    )
    return limit


async def group_mls(driver, group_id):
    result = await driver.call("group-mls", group_id, allow=TRANSIENT)
    if result is None or result == ["absent"]:
        return None
    return json.loads(result[0])


async def run_maintenance(driver) -> dict[str, int]:
    published, deferred, ambiguous, failures = await driver.call("maintenance")
    return {
        "published": int(published),
        "deferred": int(deferred),
        "ambiguous_exposure": int(ambiguous),
        "failures": int(failures),
    }


async def driver_capabilities(driver) -> dict[str, bool]:
    (payload,) = await driver.call("capabilities")
    return json.loads(payload)


async def security_status(driver):
    result = await driver.call("security-status", allow=TRANSIENT)
    return None if result is None else json.loads(result[0])


async def linked_devices(driver):
    result = await driver.call("linked-devices", allow=TRANSIENT)
    return None if result is None else json.loads(result[0])


async def link_snapshot(driver):
    result = await driver.call("link-snapshot", allow=TRANSIENT)
    return None if result is None else json.loads(result[0])


def _own_device_group_leaf_matches_pq_key(status: dict, account_hash: str) -> bool:
    dg = status.get("device_group")
    if not isinstance(dg, dict):
        return False
    devices = dg.get("devices")
    if not isinstance(devices, list):
        return False
    own = [d for d in devices if isinstance(d, dict) and d.get("is_this_device") is True]
    return len(own) == 1 and own[0].get("account_pq_key_hash_hex") == account_hash


def _secondary_pq_slot_published(status: dict | None) -> bool:
    if not isinstance(status, dict):
        return False
    slots = status.get("key_package_slots")
    if not isinstance(slots, list):
        return False
    return any(
        isinstance(slot, dict)
        and slot.get("ciphersuite") == PQ_CIPHERSUITE_ID
        and slot.get("primary") is False
        and slot.get("published") is True
        for slot in slots
    )


def pq_key_package_slots_ready(status: dict | None, *, allow_secondary_dwell: bool = False) -> bool:
    if not isinstance(status, dict) or not status.get("supported"):
        return False
    account_hash = status.get("account_pq_key_hash_hex")
    if not _is_hex64(account_hash):
        return False
    slots = status.get("key_package_slots")
    if not isinstance(slots, list):
        return False
    by_suite = {slot.get("ciphersuite"): slot for slot in slots if isinstance(slot, dict)}
    primary = by_suite.get(CLASSICAL_CIPHERSUITE_ID)
    pq = by_suite.get(PQ_CIPHERSUITE_ID)
    if not (
        primary
        and primary.get("primary") is True
        and primary.get("published") is True
        and primary.get("account_pq_key_hash_hex") == account_hash
    ):
        return False
    if not (pq and pq.get("primary") is False):
        return False
    if pq.get("published") is True:
        return _is_hex64(pq.get("account_pq_key_hash_hex"))
    if not allow_secondary_dwell:
        return False
    # Upgrading a device in a classical (0x0001) device group intentionally holds its
    # first 0x0020 KeyPackage for SECONDARY_ADVERTISEMENT_DWELL_SECS (15 min) after
    # its own device-group leaf advertises 0x0020, so older or lagging siblings do not
    # flag the derived 0x0020 slot as an unrecognized sign-in.
    dg = status.get("device_group")
    return bool(
        isinstance(dg, dict)
        and dg.get("ciphersuite") == CLASSICAL_CIPHERSUITE_ID
        and dg.get("post_quantum") is False
        and _own_device_group_leaf_matches_pq_key(status, account_hash)
    )


async def wait_pq_key_packages_ready(driver, label: str, *, allow_secondary_dwell: bool = False) -> dict:
    async def read():
        status = await security_status(driver)
        if pq_key_package_slots_ready(status, allow_secondary_dwell=allow_secondary_dwell):
            return status
        await driver.call("maintenance", allow=TRANSIENT)
        return await security_status(driver)

    reason = (
        f"{label} did not publish PQ-ready key packages (or refreshed 0x0001 + device-group leaf during classical 0x0020 dwell)"
        if allow_secondary_dwell
        else f"{label} did not publish 0x0001 and 0x0020 key packages with a PQ account key hash"
    )
    return await observe(
        read,
        lambda status: pq_key_package_slots_ready(status, allow_secondary_dwell=allow_secondary_dwell),
        reason,
    )


def inspect_welcome_rumor_kind(
    events: list[dict], recipient_secret_key, sender_pubkey_hex: str, *, decrypt=None
) -> dict | None:
    if decrypt is None:
        from nostr_sdk import PublicKey, nip44_decrypt

        def decrypt(secret_key, pubkey_hex, payload):
            return nip44_decrypt(secret_key, PublicKey.parse(pubkey_hex), payload)

    for event in events:
        if not isinstance(event, dict) or event.get("kind") != 1059:
            continue
        wrap_pubkey = event.get("pubkey")
        content = event.get("content")
        if not isinstance(wrap_pubkey, str) or not isinstance(content, str):
            continue
        try:
            seal = json.loads(decrypt(recipient_secret_key, wrap_pubkey, content))
        except Exception:
            continue
        if not isinstance(seal, dict) or seal.get("kind") != 13:
            continue
        seal_pubkey = seal.get("pubkey")
        seal_content = seal.get("content")
        if not isinstance(seal_pubkey, str) or not isinstance(seal_content, str):
            continue
        try:
            rumor = json.loads(decrypt(recipient_secret_key, seal_pubkey, seal_content))
        except Exception:
            continue
        if not isinstance(rumor, dict):
            continue
        kind = rumor.get("kind")
        if kind == 442:
            require("sig" not in rumor, "kind 442 PQ Welcome rumor must be unsigned")
            require(rumor.get("tags") == [], "kind 442 PQ Welcome rumor must carry empty tags")
            require(seal_pubkey != sender_pubkey_hex, "kind 442 seal must use an ephemeral key")
            require(wrap_pubkey != sender_pubkey_hex, "kind 1059 gift wrap must use an ephemeral key")
            return {"rumor_kind": 442, "ephemeral_seal": True}
        if kind == 444:
            return {"rumor_kind": 444, "ephemeral_seal": seal_pubkey != sender_pubkey_hex}
    return None


def active_device_slots(devices: list[dict] | None) -> set[str] | None:
    if not isinstance(devices, list):
        return None
    active_slots: set[str] = set()
    for device in devices:
        if (
            isinstance(device, dict)
            and _is_hex64(device.get("slot_id_hex"))
            and device.get("status") == 0
            and device.get("inactive") is False
            and device.get("removal_pending") is False
        ):
            active_slots.add(device["slot_id_hex"])
    return active_slots


def assert_device_security_converged(
    sec_a: dict,
    sec_b: dict,
    expected_slots: set[str],
    expected_group_id: str | None = None,
    *,
    allow_secondary_dwell: bool = False,
) -> dict:
    require(
        pq_key_package_slots_ready(sec_a, allow_secondary_dwell=allow_secondary_dwell),
        "device A PQ key packages are not ready",
    )
    require(
        pq_key_package_slots_ready(sec_b, allow_secondary_dwell=allow_secondary_dwell),
        "device B PQ key packages are not ready",
    )
    dg_a = sec_a.get("device_group")
    dg_b = sec_b.get("device_group")
    require(isinstance(dg_a, dict) and isinstance(dg_b, dict), "device group missing from security status")
    require(
        dg_a.get("group_id_hex") and dg_a.get("group_id_hex") == dg_b.get("group_id_hex"),
        "linked devices disagreed on device group identity",
    )
    if expected_group_id is not None:
        require(dg_a["group_id_hex"] == expected_group_id, "device group identity changed across upgrade")
    ciphersuite = dg_a.get("ciphersuite")
    post_quantum = dg_a.get("post_quantum")
    require(ciphersuite == dg_b.get("ciphersuite"), "linked devices disagreed on device group ciphersuite")
    require(post_quantum == dg_b.get("post_quantum"), "linked devices disagreed on device group PQ state")
    require(
        post_quantum == (ciphersuite == PQ_CIPHERSUITE_ID),
        "device group post_quantum flag disagreed with its ciphersuite",
    )
    require(
        dg_a.get("required_app_components") == dg_b.get("required_app_components"),
        "linked devices disagreed on device group required_app_components",
    )
    slots_a = {d["slot_id_hex"] for d in dg_a.get("devices", [])}
    slots_b = {d["slot_id_hex"] for d in dg_b.get("devices", [])}
    require(
        len(dg_a.get("devices", [])) == len(expected_slots)
        and len(dg_b.get("devices", [])) == len(expected_slots)
        and slots_a == expected_slots
        and slots_b == expected_slots,
        "device group security roster did not match linked device slots",
    )
    this_a = [d["slot_id_hex"] for d in dg_a["devices"] if d.get("is_this_device")]
    this_b = [d["slot_id_hex"] for d in dg_b["devices"] if d.get("is_this_device")]
    require(
        len(this_a) == 1 and len(this_b) == 1 and this_a[0] != this_b[0],
        "linked devices did not identify distinct self slots",
    )
    leaf_keys_a = {d["slot_id_hex"]: d.get("account_pq_key_hash_hex") for d in dg_a["devices"]}
    leaf_keys_b = {d["slot_id_hex"]: d.get("account_pq_key_hash_hex") for d in dg_b["devices"]}
    require(
        leaf_keys_a == leaf_keys_b,
        "linked devices disagreed on device group leaf PQ key hashes",
    )
    hashes_match = sec_a["account_pq_key_hash_hex"] == sec_b["account_pq_key_hash_hex"]
    if post_quantum:
        account_hash = sec_a["account_pq_key_hash_hex"]
        require(hashes_match, "PQ linked devices did not converge on the same account PQ key hash")
        require(
            all(_is_hex64(leaf_hash) for leaf_hash in leaf_keys_a.values()),
            "PQ device group leaf was missing a verified account PQ key hash",
        )
        for label, status in (("device A", sec_a), ("device B", sec_b)):
            for slot in status["key_package_slots"]:
                require(
                    slot.get("account_pq_key_hash_hex") == account_hash,
                    f"{label} KeyPackage slot {slot.get('ciphersuite')} did not carry the converged account PQ key hash",
                )
    else:
        require(
            leaf_keys_a.get(this_a[0]) == sec_a["account_pq_key_hash_hex"]
            and leaf_keys_b.get(this_b[0]) == sec_b["account_pq_key_hash_hex"],
            "classical device group leaves did not carry each upgraded device's verified account PQ key hash",
        )
        for label, status in (("device A", sec_a), ("device B", sec_b)):
            own_hash = status["account_pq_key_hash_hex"]
            for slot in status["key_package_slots"]:
                if slot.get("published") is True:
                    require(
                        slot.get("account_pq_key_hash_hex") == own_hash,
                        f"{label} KeyPackage slot {slot.get('ciphersuite')} did not carry its account PQ key hash",
                    )
    return {
        "device_group_ciphersuite": ciphersuite,
        "device_group_post_quantum": post_quantum,
        "device_group_required_components": dg_a.get("required_app_components", []),
        "pq_key_hashes_match": hashes_match,
        "pq_secondary_key_packages_published": (
            _secondary_pq_slot_published(sec_a) and _secondary_pq_slot_published(sec_b)
        ),
    }


async def upgrade_client(client_stack, target_bundle, root, relay, expected_account_id):
    await client_stack.aclose()
    resumed = await client_stack.enter_async_context(client(target_bundle, root, relay))
    require(await resumed.call("open") == [expected_account_id], "wrong account after upgrade")
    await resumed.call("start")
    return resumed


async def require_driver_capabilities(drivers: list[Driver], *, require_pq: bool) -> dict[str, bool]:
    caps_list = await asyncio.gather(*(driver_capabilities(driver) for driver in drivers))
    device_security = all(bool(caps.get("device_security_status")) for caps in caps_list)
    reinit_fields = all(bool(caps.get("reinit_fields")) for caps in caps_list)
    if require_pq:
        require(device_security, "candidate driver is missing device_security_status capability")
        require(reinit_fields, "candidate driver is missing ReInit group fields")
    return {"device_security_status": device_security, "reinit_fields": reinit_fields}


async def verify_preserved_messages(
    driver, group_id: str, messages: list[str], label: str, *, timeout: float | None = None
) -> None:
    for text in messages:
        async def check(t=text):
            result = await driver.call("count", group_id, t, allow=TRANSIENT)
            if result is None:
                return False
            count = int(result[0])
            require(count <= 1, f"{label} projection contains duplicate pre-upgrade messages")
            return count == 1

        await observe(
            check, bool,
            f"{label} did not preserve pre-upgrade message history exactly once",
            timeout=WAIT if timeout is None else timeout,
        )


async def run_two_peer_upgrade(stable, candidate, relay_bin, root, result, *, mode="upgrade", reinit_wait_secs=0):
    title = "two-peer upgrade group"
    writer_root = root / "writer"
    writer_root.mkdir(mode=0o700)
    peer_root = root / "peer"
    peer_root.mkdir(mode=0o700)
    peer_keys, peer_nsec = _generate_nsec()
    require_pq = mode != "same-version"

    async with AsyncExitStack() as stack:
        relay = await stack.enter_async_context(Relay(relay_bin))
        result["relay_max_message_length"] = assert_nip11_pq_ready(relay)
        peer_stack = AsyncExitStack()
        writer_stack = AsyncExitStack()
        stack.push_async_exit(peer_stack.__aexit__)
        stack.push_async_exit(writer_stack.__aexit__)

        result["phase"] = "prepare-stable-peers"
        peer = await peer_stack.enter_async_context(client(stable, peer_root, relay))
        await peer.call("start")
        (peer_id,) = await peer.call("login", peer_nsec)
        writer = await writer_stack.enter_async_context(client(stable, writer_root, relay))
        await writer.call("start")
        (writer_id,) = await writer.call("setup")

        result["phase"] = "establish-initial-group"
        (group_id,) = await writer.call("create", title, peer_id)
        await joined(peer, group_id, title)
        await observe(
            lambda: asyncio.gather(group(writer, group_id), group(peer, group_id)),
            lambda pair: active(pair[0], title) and active(pair[1], title) and pair[0].epoch == pair[1].epoch,
            "initial group did not converge on stable",
        )
        history = list(await exchange(writer, peer, group_id, prefix="stable-initial"))

        result["phase"] = "upgrade-writer-mixed"
        writer = await upgrade_client(writer_stack, candidate, writer_root, relay, writer_id)
        await require_driver_capabilities([writer], require_pq=require_pq)
        await observe(
            lambda: asyncio.gather(group(writer, group_id), group(peer, group_id)),
            lambda pair: active(pair[0], title) and active(pair[1], title) and pair[0].epoch == pair[1].epoch,
            "group diverged after upgrading writer to candidate",
        )
        await verify_preserved_messages(writer, group_id, history, "upgraded writer")
        history.extend(await exchange(writer, peer, group_id, prefix="mixed-candidate-stable"))
        result["mixed_interop"] = True

        result["phase"] = "upgrade-peer-dual-candidate"
        peer = await upgrade_client(peer_stack, candidate, peer_root, relay, peer_id)
        caps = await require_driver_capabilities([writer, peer], require_pq=require_pq)
        await run_maintenance(writer)
        await run_maintenance(peer)
        await verify_preserved_messages(peer, group_id, history, "upgraded peer")
        await verify_preserved_messages(writer, group_id, history, "writer after peer upgrade")
        await exchange(writer, peer, group_id, prefix="dual-candidate")
        writer_mls, peer_mls = await observe(
            lambda: asyncio.gather(group_mls(writer, group_id), group_mls(peer, group_id)),
            lambda pair: (
                pair[0] is not None and pair[1] is not None
                and pair[0]["epoch"] == pair[1]["epoch"]
                and pair[0]["member_count"] == pair[1]["member_count"] == 2
                and pair[0]["required_app_components"] == pair[1]["required_app_components"]
            ),
            "dual-candidate peers disagreed on original group MLS state",
        )

        def reinit_converged(w_mls, p_mls):
            w_succ = w_mls.get("successor_group_id_hex")
            p_succ = p_mls.get("successor_group_id_hex")
            if w_succ and p_succ:
                require(w_succ == p_succ, "peers disagreed on ReInit successor group id")
            return bool(w_mls.get("reinitialized") and p_mls.get("reinitialized") and w_succ and w_succ == p_succ)

        both_reinitialized = reinit_converged(writer_mls, peer_mls)
        if reinit_wait_secs > 0 and caps["reinit_fields"] and not both_reinitialized:
            deadline = time.monotonic() + reinit_wait_secs
            while not both_reinitialized and time.monotonic() < deadline:
                await run_maintenance(writer)
                await run_maintenance(peer)
                writer_mls = await group_mls(writer, group_id) or writer_mls
                peer_mls = await group_mls(peer, group_id) or peer_mls
                both_reinitialized = reinit_converged(writer_mls, peer_mls)
                if not both_reinitialized:
                    await asyncio.sleep(0.5)
        writer_succ = writer_mls.get("successor_group_id_hex")
        peer_succ = peer_mls.get("successor_group_id_hex")
        if writer_succ and peer_succ:
            require(writer_succ == peer_succ, "peers disagreed on ReInit successor group id")
        successor_id = writer_succ if both_reinitialized else (writer_succ or peer_succ)
        successor_active = False
        if reinit_wait_secs > 0 and both_reinitialized and successor_id:
            await observe(
                lambda: asyncio.gather(group(writer, successor_id), group(peer, successor_id)),
                lambda pair: active(pair[0], title) and active(pair[1], title) and pair[0].epoch == pair[1].epoch,
                "peers did not converge on ReInit successor group",
            )
            await exchange(writer, peer, successor_id, prefix="reinit-successor")
            successor_active = True
        result["original_group"] = {
            "epoch": writer_mls["epoch"],
            "member_count": writer_mls["member_count"],
            "required_app_components": writer_mls["required_app_components"],
            "reinitialized": bool(writer_mls.get("reinitialized") and peer_mls.get("reinitialized"))
            if caps["reinit_fields"] else None,
            "has_successor": bool(successor_id),
            "successor_active": successor_active,
        }

        result["phase"] = "verify-pq-readiness-and-fresh-group"
        pq_supported = caps["device_security_status"]
        writer_sec = None
        peer_sec = None
        if pq_supported:
            writer_sec = await wait_pq_key_packages_ready(writer, "writer")
            peer_sec = await wait_pq_key_packages_ready(peer, "peer")

        before_welcomes = {
            ev["id"] for ev in await relay.query({"kinds": [1059], "#p": [peer_id]})
            if isinstance(ev.get("id"), str)
        }
        pq_title = "candidate pq group"
        (pq_group_id,) = await writer.call("create", pq_title, peer_id)
        await joined(peer, pq_group_id, pq_title)
        await exchange(writer, peer, pq_group_id, prefix="fresh-candidate-group")
        pq_writer_mls, pq_peer_mls = await observe(
            lambda: asyncio.gather(group_mls(writer, pq_group_id), group_mls(peer, pq_group_id)),
            lambda pair: (
                pair[0] is not None and pair[1] is not None
                and pair[0]["epoch"] == pair[1]["epoch"]
                and pair[0]["member_count"] == pair[1]["member_count"] == 2
                and pair[0]["required_app_components"] == pair[1]["required_app_components"]
            ),
            "dual-candidate peers disagreed on fresh group MLS state",
        )
        new_welcomes = [
            ev for ev in await relay.query({"kinds": [1059], "#p": [peer_id]})
            if isinstance(ev.get("id"), str) and ev["id"] not in before_welcomes
        ]
        welcome_info = inspect_welcome_rumor_kind(new_welcomes, peer_keys.secret_key(), writer_id)
        require(welcome_info is not None, "fresh group Welcome was not observed on loopback relay")
        if pq_supported:
            require(
                ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID in pq_writer_mls["required_app_components"],
                "fresh candidate-founded group did not require 0x8011 PQ account identity proof",
            )
            require(
                welcome_info["rumor_kind"] == 442,
                f"expected kind 442 PQ Welcome for fresh candidate group, observed kind {welcome_info['rumor_kind']}",
            )
        result["fresh_group"] = {
            "pq_supported": pq_supported,
            "pq_key_ready": pq_supported and pq_key_package_slots_ready(writer_sec) and pq_key_package_slots_ready(peer_sec),
            "required_app_components": pq_writer_mls["required_app_components"],
            "welcome_rumor_kind": welcome_info["rumor_kind"],
        }
    result["status"] = "passed"


async def run_linked_device_upgrade(stable, candidate, relay_bin, root, result, *, mode="upgrade"):
    title = "linked device upgrade chat"
    dev_a_root = root / "device-a"
    dev_a_root.mkdir(mode=0o700)
    dev_b_root = root / "device-b"
    dev_b_root.mkdir(mode=0o700)
    peer_root = root / "peer"
    peer_root.mkdir(mode=0o700)
    _, account_nsec = _generate_nsec()
    require_pq = mode != "same-version"
    allow_classical_secondary_dwell = not bool(
        stable.identity.get("capabilities", {}).get("device_security_status")
    )

    async with AsyncExitStack() as stack:
        relay = await stack.enter_async_context(Relay(relay_bin))
        result["relay_max_message_length"] = assert_nip11_pq_ready(relay)
        peer_stack = AsyncExitStack()
        dev_a_stack = AsyncExitStack()
        dev_b_stack = AsyncExitStack()
        stack.push_async_exit(peer_stack.__aexit__)
        stack.push_async_exit(dev_a_stack.__aexit__)
        stack.push_async_exit(dev_b_stack.__aexit__)

        result["phase"] = "prepare-stable-devices"
        peer = await peer_stack.enter_async_context(client(stable, peer_root, relay))
        await peer.call("start")
        (peer_id,) = await peer.call("setup")
        dev_a = await dev_a_stack.enter_async_context(client(stable, dev_a_root, relay))
        await dev_a.call("start")
        (account_id,) = await dev_a.call("login", account_nsec)
        (group_id,) = await dev_a.call("create", title, peer_id)
        await joined(peer, group_id, title)
        dev_a_history = list(await exchange(dev_a, peer, group_id, prefix="pre-link"))

        dev_b = await dev_b_stack.enter_async_context(client(stable, dev_b_root, relay))
        await dev_b.call("start")
        (account_id_b,) = await dev_b.call("login", account_nsec)
        require(account_id_b == account_id, "device B logged into a different account")

        result["phase"] = "pair-devices-on-stable"
        await dev_b.call("link-start")

        async def read_comparing():
            snap_a, snap_b = await asyncio.gather(link_snapshot(dev_a), link_snapshot(dev_b))
            if not snap_a or not snap_b:
                return None
            nd = snap_b.get("new_device")
            if not isinstance(nd, dict) or nd.get("state") != "comparing":
                return None
            for prompt in snap_a.get("prompts", []):
                if prompt.get("state") == "comparing":
                    return (prompt["prompt_id"], prompt.get("code"), nd.get("code"))
            return None

        prompt_id, code_a, code_b = await observe(
            read_comparing, lambda value: value is not None,
            "linked devices did not reach comparing state with verification codes",
        )
        require(isinstance(code_a, list) and len(code_a) == 7 and code_a == code_b,
                "device link verification codes did not match")
        await dev_b.call("link-confirm")
        await dev_a.call("link-approve", prompt_id, "device-b")

        async def read_linked():
            snap_a, snap_b = await asyncio.gather(link_snapshot(dev_a), link_snapshot(dev_b))
            if not snap_a or not snap_b:
                return None
            linked_a = any(p.get("state") == "linked" for p in snap_a.get("prompts", []))
            linked_b = isinstance(snap_b.get("new_device"), dict) and snap_b["new_device"].get("state") == "linked"
            if not (linked_a and linked_b):
                return None
            list_a, list_b = await asyncio.gather(linked_devices(dev_a), linked_devices(dev_b))
            slots_a = active_device_slots(list_a)
            slots_b = active_device_slots(list_b)
            if slots_a and slots_b and len(slots_a) == 2 and slots_a == slots_b:
                return slots_a
            return None

        initial_slots = await observe(
            read_linked, lambda slots: slots is not None,
            "linked devices did not converge on a 2-device active roster",
        )

        # Wait for Device B to join the existing shared chat via add_to_all_chats.
        state_b = await observe(
            lambda: group(dev_b, group_id),
            lambda st: active(st, title) or (st is not None and st.incoming),
            "device B did not receive the shared chat after linking",
        )
        if state_b.incoming:
            await dev_b.call("join", group_id)
            await observe(lambda: group(dev_b, group_id), lambda st: active(st, title),
                          "device B did not join the shared chat")
        await observe(
            lambda: asyncio.gather(group(dev_a, group_id), group(dev_b, group_id), group(peer, group_id)),
            lambda states: all(active(s, title) for s in states) and len({s.epoch for s in states}) == 1,
            "shared chat did not converge across both linked devices and peer on stable",
        )
        stable_dev_b_msg = "hello from stable device B"
        await dev_b.call("send", group_id, "stable-dev-b", stable_dev_b_msg)
        await expect_message(dev_a, group_id, stable_dev_b_msg)
        await expect_message(peer, group_id, stable_dev_b_msg)
        dev_a_history.append(stable_dev_b_msg)
        dev_b_history = [stable_dev_b_msg]

        result["phase"] = "upgrade-device-a-mixed"
        dev_a = await upgrade_client(dev_a_stack, candidate, dev_a_root, relay, account_id)
        caps_a = await require_driver_capabilities([dev_a], require_pq=require_pq)
        await run_maintenance(dev_a)
        await verify_preserved_messages(dev_a, group_id, dev_a_history, "upgraded device A")
        await observe(
            lambda: asyncio.gather(linked_devices(dev_a), linked_devices(dev_b)),
            lambda pair: active_device_slots(pair[0]) == initial_slots and active_device_slots(pair[1]) == initial_slots,
            "linked device roster did not survive upgrading device A",
        )
        expected_device_group_id = None
        if caps_a["device_security_status"]:
            sec_a_mixed = await wait_pq_key_packages_ready(
                dev_a, "device A", allow_secondary_dwell=allow_classical_secondary_dwell
            )
            dg_mixed = sec_a_mixed.get("device_group")
            require(isinstance(dg_mixed, dict) and bool(dg_mixed.get("group_id_hex")),
                    "device A lost trusted device group after upgrade")
            require(
                {d["slot_id_hex"] for d in dg_mixed.get("devices", [])} == initial_slots,
                "device A security roster did not match linked slots after upgrade",
            )
            expected_device_group_id = dg_mixed["group_id_hex"]

        mixed_msgs = [
            ("mixed-dev-a", dev_a, "mixed message from candidate device A", (dev_b, peer)),
            ("mixed-dev-b", dev_b, "mixed message from stable device B", (dev_a, peer)),
            ("mixed-peer", peer, "mixed reply from stable peer", (dev_a, dev_b)),
        ]
        for token, sender, text, recipients in mixed_msgs:
            await sender.call("send", group_id, token, text)
            for recipient in recipients:
                await expect_message(recipient, group_id, text)
            dev_a_history.append(text)
            dev_b_history.append(text)
        result["mixed_interop"] = True

        result["phase"] = "upgrade-device-b-dual-candidate"
        dev_b = await upgrade_client(dev_b_stack, candidate, dev_b_root, relay, account_id)
        caps = await require_driver_capabilities([dev_a, dev_b], require_pq=require_pq)
        await run_maintenance(dev_a)
        await run_maintenance(dev_b)
        await verify_preserved_messages(dev_b, group_id, dev_b_history, "upgraded device B")
        await verify_preserved_messages(dev_a, group_id, dev_a_history, "device A after device B upgrade")
        await observe(
            lambda: asyncio.gather(linked_devices(dev_a), linked_devices(dev_b)),
            lambda pair: active_device_slots(pair[0]) == initial_slots and active_device_slots(pair[1]) == initial_slots,
            "linked device roster did not converge after upgrading device B",
        )

        security_summary = {"supported": False}
        if caps["device_security_status"]:
            await wait_pq_key_packages_ready(
                dev_a, "device A", allow_secondary_dwell=allow_classical_secondary_dwell
            )
            await wait_pq_key_packages_ready(
                dev_b, "device B", allow_secondary_dwell=allow_classical_secondary_dwell
            )
            last_mismatch = "linked devices did not converge on device security status"

            async def read_converged_security():
                nonlocal last_mismatch
                cur_a, cur_b = await asyncio.gather(security_status(dev_a), security_status(dev_b))
                if not (cur_a and cur_b):
                    return None
                try:
                    return assert_device_security_converged(
                        cur_a,
                        cur_b,
                        initial_slots,
                        expected_device_group_id,
                        allow_secondary_dwell=allow_classical_secondary_dwell,
                    )
                except ScenarioFailure as error:
                    last_mismatch = str(error)
                    await dev_a.call("maintenance", allow=TRANSIENT)
                    await dev_b.call("maintenance", allow=TRANSIENT)
                    return None

            try:
                converged = await observe(
                    read_converged_security, lambda summary: summary is not None,
                    "linked devices did not converge on device security status",
                )
            except ScenarioFailure:
                raise ScenarioFailure(last_mismatch) from None
            security_summary = {"supported": True, **converged}

        await dev_a.call("send", group_id, "dual-dev-a", "post-upgrade from candidate device A")
        await expect_message(dev_b, group_id, "post-upgrade from candidate device A")
        await expect_message(peer, group_id, "post-upgrade from candidate device A")
        await dev_b.call("send", group_id, "dual-dev-b", "post-upgrade from candidate device B")
        await expect_message(dev_a, group_id, "post-upgrade from candidate device B")
        await expect_message(peer, group_id, "post-upgrade from candidate device B")
        await observe(
            lambda: asyncio.gather(group(dev_a, group_id), group(dev_b, group_id), group(peer, group_id)),
            lambda states: all(active(s, title) for s in states) and len({s.epoch for s in states}) == 1,
            "shared chat diverged after upgrading both linked devices",
        )
        result["linked_devices"] = {
            "count": len(initial_slots),
            "slots_preserved": True,
            **security_summary,
        }
    result["status"] = "passed"


async def run_case(case, mode, stable, candidate, relay_bin, root, result, *, peer_bundle, reinit_wait_secs=0):
    if case == "two-peer-upgrade":
        await run_two_peer_upgrade(
            stable, candidate, relay_bin, root, result, mode=mode, reinit_wait_secs=reinit_wait_secs
        )
        return
    if case == "linked-device-upgrade":
        await run_linked_device_upgrade(stable, candidate, relay_bin, root, result, mode=mode)
        return
    title = "release upgrade group"
    writer_root = root / "writer"
    writer_root.mkdir(mode=0o700)
    peer_root = root / "peer"
    peer_root.mkdir(mode=0o700)
    async with AsyncExitStack() as stack:
        relay = await stack.enter_async_context(Relay(relay_bin))
        if case == "owed-unsealed-welcome":
            from signer import Signer

            signer = await stack.enter_async_context(Signer(relay.url))
        else:
            signer = None
        peer = await stack.enter_async_context(client(peer_bundle, peer_root, relay))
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


def select_jobs(cases: list[str] | None, suite: str | None) -> list[tuple[str, str]]:
    selected = tuple(cases) if cases else SUITES[suite or "all"]
    jobs = [(case, mode) for case in selected for mode in ("same-version", "upgrade")]
    if "owed-welcome" in selected:
        jobs.append(("owed-welcome", "resume-disabled"))
    return jobs


async def verify(args, report, root):
    asyncio.get_running_loop().add_signal_handler(signal.SIGTERM, asyncio.current_task().cancel)
    stable = compile_driver(args.stable_bundle, args.stable_sha, root / "stable")
    candidate = compile_driver(args.candidate_bundle, args.candidate_sha, root / "candidate")
    report.update(stable=stable.identity, candidate=candidate.identity, storage="SQLCipher default settings")
    require(stable.identity["sha"] != candidate.identity["sha"] and "-rc." not in stable.identity["version"]
            and "-rc." in candidate.identity["version"], "expected distinct stable and candidate releases")
    jobs = select_jobs(args.case, args.suite)
    legacy_peer = None
    if any(case == "owed-unsealed-welcome" for case, _ in jobs):
        legacy_peer = compile_driver(
            args.stable_bundle.with_name("marmot-c-linux-x86_64-0.23.0.zip"),
            LEGACY_PEER_SHA, root / "legacy-peer", expected_digest=LEGACY_PEER_DIGEST,
        )
        report["legacy_peer"] = legacy_peer.identity
    for case, mode in jobs:
        case_root = root / f"{case}-{mode}"
        case_root.mkdir(mode=0o700)
        result = {"case": case, "mode": mode, "status": "failed", "phase": "start-relay"}
        report["results"].append(result)
        case_timeout = 180 + (args.reinit_wait_secs if case == "two-peer-upgrade" else 0)
        try:
            async with asyncio.timeout(case_timeout):
                await run_case(
                    case, mode, stable, stable if mode == "same-version" else candidate,
                    args.relay_bin, case_root, result, reinit_wait_secs=args.reinit_wait_secs,
                    peer_bundle=legacy_peer if case == "owed-unsealed-welcome" else stable,
                )
        except ScenarioFailure as error:
            result.update(status="failed", error=str(error))
        except (TimeoutError, ValueError, OSError, RuntimeError) as error:
            result.update(status="failed", error=type(error).__name__)
        error = f": {result['error']}" if "error" in result else ""
        print(f"{case} {mode}: {result['status']} ({result['phase']}){error}", flush=True)
    passed = [row["status"] for row in report["results"]]
    if passed == ["rejected" if mode == "resume-disabled" else "passed" for _, mode in jobs]:
        report["status"] = "passed"


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for argument in ("stable-bundle", "candidate-bundle", "relay-bin", "evidence"):
        parser.add_argument(f"--{argument}", type=Path, required=True)
    for argument in ("stable-sha", "candidate-sha"):
        parser.add_argument(f"--{argument}", required=True)
    parser.add_argument("--case", choices=ALL_CASES, action="append", help="Run only this case and its controls")
    parser.add_argument(
        "--suite", choices=tuple(SUITES), default=None,
        help="Select a predefined case suite (default: all)",
    )
    parser.add_argument(
        "--reinit-wait-secs", type=int, default=0,
        help="Optional bounded wait in seconds for automatic ReInit during two-peer-upgrade (default: 0)",
    )
    args = parser.parse_args(argv)
    if args.case and args.suite:
        parser.error("--case and --suite are mutually exclusive")
    if args.case and len(args.case) != len(set(args.case)):
        parser.error("--case may select each case once")
    if args.reinit_wait_secs < 0:
        parser.error("--reinit-wait-secs must be non-negative")
    if any(not re.fullmatch(r"[0-9a-f]{40}", sha) for sha in (args.stable_sha, args.candidate_sha)):
        parser.error("release SHAs must be full 40-digit lowercase commits")
    return args


def main(argv=None):
    args = parse_args(argv)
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
