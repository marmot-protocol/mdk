#!/usr/bin/env python3
"""Unit tests for scripts/rc-upgrade CLI, bundle/header guards, NIP-11, and PQ assertions."""

from __future__ import annotations

import asyncio
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
from zipfile import ZipFile

RC_UPGRADE_DIR = Path(__file__).resolve().parent
SCRIPTS_DIR = RC_UPGRADE_DIR.parent
REPO_ROOT = SCRIPTS_DIR.parent
sys.path.insert(0, str(RC_UPGRADE_DIR))
sys.path.insert(0, str(SCRIPTS_DIR))

import rc_release  # noqa: E402
import relay as rc_relay  # noqa: E402
import run as rc_run  # noqa: E402


class FakeRelayInfo:
    def __init__(self, doc: dict):
        self._doc = doc

    def information(self) -> dict:
        return self._doc


def _make_bundle_zip(
    path: Path,
    *,
    version: str = "0.23.0",
    sha: str = "a" * 40,
    target: str = "x86_64-unknown-linux-gnu",
    header: str = "typedef struct MarmotClient MarmotClient;\n",
    include_lib: bool = True,
) -> None:
    prefix = f"marmot-c-{version}"
    manifest = {
        "artifact": "marmot-c",
        "version": version,
        "release_tag": f"marmotc-v{version}",
        "workspace_version": version,
        "commit": sha,
        "target": target,
    }
    with ZipFile(path, "w") as archive:
        archive.writestr(f"{prefix}/manifest.json", json.dumps(manifest))
        archive.writestr(f"{prefix}/include/marmot.h", header)
        if include_lib:
            archive.writestr(f"{prefix}/lib/libmarmot_c.so", b"\x7fELF")


def _slot(
    ciphersuite: int, *, primary: bool, published: bool = True, slot_id: str | None = None, pq_hash: str = "aa" * 32
) -> dict:
    return {
        "ciphersuite": ciphersuite,
        "primary": primary,
        "slot_id_hex": slot_id or ("11" * 32),
        "published": published,
        "event_id_hex": "22" * 32 if published else None,
        "replacement_pending": False,
        "account_pq_key_hash_hex": pq_hash if published else None,
    }


def _security_status(
    *,
    group_id: str = "01" * 16,
    ciphersuite: int = rc_run.PQ_CIPHERSUITE_ID,
    post_quantum: bool = True,
    own_slot: str,
    other_slot: str,
    pq_hash: str = "aa" * 32,
    own_leaf_hash: str | None = None,
    other_leaf_hash: str | None = "aa" * 32,
    required_components: list[int] | None = None,
    slots: list[dict] | None = None,
) -> dict:
    return {
        "supported": True,
        "account_pq_key_hash_hex": pq_hash,
        "device_group": {
            "group_id_hex": group_id,
            "ciphersuite": ciphersuite,
            "post_quantum": post_quantum,
            "required_app_components": required_components if required_components is not None else [0x800D, 0x800E, 0x8011],
            "devices": [
                {
                    "slot_id_hex": own_slot,
                    "is_this_device": True,
                    "account_pq_key_hash_hex": pq_hash if own_leaf_hash is None else own_leaf_hash,
                },
                {"slot_id_hex": other_slot, "is_this_device": False, "account_pq_key_hash_hex": other_leaf_hash},
            ],
        },
        "key_package_slots": slots if slots is not None else [
            _slot(rc_run.CLASSICAL_CIPHERSUITE_ID, primary=True, slot_id=own_slot, pq_hash=pq_hash),
            _slot(rc_run.PQ_CIPHERSUITE_ID, primary=False, slot_id=own_slot, pq_hash=pq_hash),
        ],
    }


class CliAndJobsTest(unittest.TestCase):
    def _base_argv(self) -> list[str]:
        return [
            "--stable-bundle", "stable.zip",
            "--candidate-bundle", "candidate.zip",
            "--relay-bin", "relay",
            "--evidence", "evidence.json",
            "--stable-sha", "a" * 40,
            "--candidate-sha", "b" * 40,
        ]

    def test_default_cli_preserves_exact_rc_gate_jobs(self) -> None:
        args = rc_run.parse_args(self._base_argv())
        self.assertIsNone(args.case)
        self.assertIsNone(args.suite)
        self.assertEqual(args.reinit_wait_secs, 0)
        jobs = rc_run.select_jobs(args.case, args.suite)
        expected = [
            (case, mode)
            for case in rc_release.UPGRADE_CASES
            for mode in ("same-version", "upgrade")
        ] + [("owed-welcome", "resume-disabled")]
        self.assertEqual(rc_release.UPGRADE_CASES, rc_run.ALL_CASES)
        self.assertEqual(jobs, expected)
        self.assertEqual(rc_run.select_jobs(None, "all"), expected)
        core_expected = [
            (case, mode)
            for case in rc_run.CORE_CASES
            for mode in ("same-version", "upgrade")
        ] + [("owed-welcome", "resume-disabled")]
        self.assertEqual(rc_run.select_jobs(None, "core"), core_expected)

    def test_extended_and_all_suites(self) -> None:
        ext_args = rc_run.parse_args(self._base_argv() + ["--suite", "extended", "--reinit-wait-secs", "15"])
        self.assertEqual(ext_args.reinit_wait_secs, 15)
        self.assertEqual(
            rc_run.select_jobs(ext_args.case, ext_args.suite),
            [
                ("two-peer-upgrade", "same-version"),
                ("two-peer-upgrade", "upgrade"),
                ("linked-device-upgrade", "same-version"),
                ("linked-device-upgrade", "upgrade"),
            ],
        )
        all_jobs = rc_run.select_jobs(None, "all")
        self.assertEqual(len(all_jobs), len(rc_run.ALL_CASES) * 2 + 1)
        self.assertIn(("two-peer-upgrade", "upgrade"), all_jobs)
        self.assertIn(("linked-device-upgrade", "upgrade"), all_jobs)
        self.assertIn(("owed-welcome", "resume-disabled"), all_jobs)

    def test_case_selection_and_validation(self) -> None:
        args = rc_run.parse_args(self._base_argv() + ["--case", "two-peer-upgrade"])
        self.assertEqual(
            rc_run.select_jobs(args.case, args.suite),
            [("two-peer-upgrade", "same-version"), ("two-peer-upgrade", "upgrade")],
        )
        with self.assertRaises(SystemExit), mock.patch("sys.stderr", new=io.StringIO()):
            rc_run.parse_args(self._base_argv() + ["--suite", "extended", "--case", "two-peer-upgrade"])
        with self.assertRaises(SystemExit), mock.patch("sys.stderr", new=io.StringIO()):
            rc_run.parse_args(self._base_argv() + ["--case", "two-peer-upgrade", "--case", "two-peer-upgrade"])
        with self.assertRaises(SystemExit), mock.patch("sys.stderr", new=io.StringIO()):
            rc_run.parse_args(self._base_argv() + ["--reinit-wait-secs", "-1"])


class BundleAndHeaderTest(unittest.TestCase):
    def test_detect_header_capabilities(self) -> None:
        old_header = """
        typedef struct MarmotAppGroupRecord {
            bool disbanded;
            char *welcomer_account_id_hex;
        } MarmotAppGroupRecord;
        MarmotStatus marmot_login(const struct MarmotClient *client, const char *identity,
            struct MarmotAccountSummary **out);
        """
        self.assertEqual(
            rc_run.detect_header_capabilities(old_header),
            {"device_security_status": False, "reinit_fields": False, "selected_relays_only": False},
        )
        new_header = """
        typedef struct MarmotAppGroupRecord {
            bool disbanded;
            bool reinitialized;
            char *successor_group_id_hex;
        } MarmotAppGroupRecord;
        typedef struct MarmotDeviceSecurityStatus {
            char *account_pq_key_hash_hex;
        } MarmotDeviceSecurityStatus;
        MarmotStatus marmot_device_security_status(const struct MarmotClient *client,
            const char *account_ref, struct MarmotDeviceSecurityStatus **out);
        MarmotStatus marmot_login(const struct MarmotClient *client, const char *identity,
            uint8_t selected_relays_only, struct MarmotAccountSummary **out);
        """
        self.assertEqual(
            rc_run.detect_header_capabilities(new_header),
            {"device_security_status": True, "reinit_fields": True, "selected_relays_only": True},
        )

    def test_extract_driver_inputs_validates_bundle_contract(self) -> None:
        sha = "a" * 40
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            good = root / "good.zip"
            _make_bundle_zip(good, version="0.23.0", sha=sha)
            out = root / "out"
            out.mkdir()
            with good.open("rb") as fh:
                self.assertEqual(rc_run.extract_driver_inputs(fh, out, sha), "0.23.0")
            self.assertTrue((out / "marmot.h").is_file())
            self.assertTrue((out / "libmarmot_c.so").is_file())

            bad_target = root / "bad-target.zip"
            _make_bundle_zip(bad_target, version="0.23.0", sha=sha, target="aarch64-apple-darwin")
            with bad_target.open("rb") as fh, self.assertRaisesRegex(rc_run.ScenarioFailure, "wrong C bundle identity"):
                rc_run.extract_driver_inputs(fh, root / "out2", sha)

            missing_lib = root / "missing-lib.zip"
            _make_bundle_zip(missing_lib, version="0.23.0", sha=sha, include_lib=False)
            (root / "out3").mkdir()
            with missing_lib.open("rb") as fh, self.assertRaisesRegex(rc_run.ScenarioFailure, "bundle member missing"):
                rc_run.extract_driver_inputs(fh, root / "out3", sha)

    def test_driver_c_compiles_with_and_without_pq_header_guards(self) -> None:
        include_dir = REPO_ROOT / "crates/marmot-c/include"
        if not (include_dir / "marmot.h").is_file():
            self.skipTest("crates/marmot-c/include/marmot.h not generated; run `just c-header`")
        driver_c = RC_UPGRADE_DIR / "driver.c"
        capabilities = rc_run.detect_header_capabilities((include_dir / "marmot.h").read_text(encoding="utf-8"))
        self.assertTrue(all(capabilities.values()), f"the driver would skip part of the current API: {capabilities}")
        without_pq = {**capabilities, "device_security_status": False, "reinit_fields": False}
        with tempfile.TemporaryDirectory() as tmp:
            for idx, defines in enumerate([
                [],
                rc_run.driver_defines(capabilities),
                rc_run.driver_defines(without_pq),
            ]):
                obj = Path(tmp) / f"driver_{idx}.o"
                subprocess.run(
                    ["cc", "-std=c11", "-Wall", "-Wextra", "-Werror", *defines,
                     "-I", str(include_dir), "-c", str(driver_c), "-o", str(obj)],
                    check=True,
                )


class RelayNip11Test(unittest.TestCase):
    def test_augment_relay_information_injects_and_raises_max_message_length(self) -> None:
        base = b'{"name":"cgka-conformance relay","supported_nips":[1,9,11,40,77],"limitation":{"max_limit":500}}'
        augmented = json.loads(rc_relay._augment_relay_information(base))
        self.assertEqual(augmented["name"], "cgka-conformance relay")
        self.assertEqual(augmented["limitation"]["max_limit"], 500)
        self.assertEqual(augmented["limitation"]["max_message_length"], rc_relay.DEFAULT_MAX_MESSAGE_LENGTH)

        clamped = b'{"limitation":{"max_message_length":131072}}'
        raised = json.loads(rc_relay._augment_relay_information(clamped))
        self.assertEqual(raised["limitation"]["max_message_length"], rc_relay.DEFAULT_MAX_MESSAGE_LENGTH)

        roomy = b'{"limitation":{"max_message_length":4194304}}'
        preserved = json.loads(rc_relay._augment_relay_information(roomy))
        self.assertEqual(preserved["limitation"]["max_message_length"], 4_194_304)

        for invalid in (b"not json", b"[]", b'{"limitation":"bad"}'):
            with self.assertRaisesRegex(RuntimeError, "invalid NIP-11"):
                rc_relay._augment_relay_information(invalid)

    def test_assert_nip11_pq_ready(self) -> None:
        self.assertEqual(
            rc_run.assert_nip11_pq_ready(FakeRelayInfo({"limitation": {"max_message_length": 2 * 1024 * 1024}})),
            2 * 1024 * 1024,
        )
        for bad in (
            {},
            {"limitation": {}},
            {"limitation": {"max_message_length": 131072}},
            {"limitation": {"max_message_length": True}},
        ):
            with self.assertRaises(rc_run.ScenarioFailure):
                rc_run.assert_nip11_pq_ready(FakeRelayInfo(bad))


class PqAndLinkedDeviceAssertionsTest(unittest.TestCase):
    def test_inspect_welcome_rumor_kind_442_and_444(self) -> None:
        sender = "11" * 32
        wrap_pk = "22" * 32
        seal_pk = "33" * 32

        def passthrough(_sk, _pk, payload):
            return payload

        rumor_442 = {"kind": 442, "pubkey": seal_pk, "tags": [], "content": "pq-bytes"}
        seal_442 = {"kind": 13, "pubkey": seal_pk, "tags": [], "content": json.dumps(rumor_442)}
        wrap_442 = {"id": "aa" * 32, "kind": 1059, "pubkey": wrap_pk, "content": json.dumps(seal_442)}
        self.assertEqual(
            rc_run.inspect_welcome_rumor_kind([wrap_442], object(), sender, decrypt=passthrough),
            {"rumor_kind": 442, "ephemeral_seal": True},
        )

        # Signed kind 442 rumor must be rejected.
        bad_signed = dict(rumor_442, sig="00" * 64)
        bad_wrap = {**wrap_442, "content": json.dumps({**seal_442, "content": json.dumps(bad_signed)})}
        with self.assertRaisesRegex(rc_run.ScenarioFailure, "unsigned"):
            rc_run.inspect_welcome_rumor_kind([bad_wrap], object(), sender, decrypt=passthrough)

        # Non-empty tags on kind 442 must be rejected.
        bad_tags = dict(rumor_442, tags=[["relays", "ws://127.0.0.1:1"]])
        bad_wrap_tags = {**wrap_442, "content": json.dumps({**seal_442, "content": json.dumps(bad_tags)})}
        with self.assertRaisesRegex(rc_run.ScenarioFailure, "empty tags"):
            rc_run.inspect_welcome_rumor_kind([bad_wrap_tags], object(), sender, decrypt=passthrough)

        # Seal signed by sender's real key must be rejected for kind 442.
        bad_seal = {**seal_442, "pubkey": sender}
        bad_wrap_seal = {**wrap_442, "content": json.dumps(bad_seal)}
        with self.assertRaisesRegex(rc_run.ScenarioFailure, "ephemeral key"):
            rc_run.inspect_welcome_rumor_kind([bad_wrap_seal], object(), sender, decrypt=passthrough)

        # Legacy kind 444 rumor is reported as 444.
        rumor_444 = {"kind": 444, "pubkey": sender, "tags": [["relays", "ws://127.0.0.1:1"]], "content": "mls"}
        seal_444 = {"kind": 13, "pubkey": sender, "tags": [], "content": json.dumps(rumor_444)}
        wrap_444 = {"id": "bb" * 32, "kind": 1059, "pubkey": wrap_pk, "content": json.dumps(seal_444)}
        self.assertEqual(
            rc_run.inspect_welcome_rumor_kind([wrap_444], object(), sender, decrypt=passthrough),
            {"rumor_kind": 444, "ephemeral_seal": False},
        )

    def test_pq_key_package_slots_ready(self) -> None:
        slot_a = "aa" * 32
        slot_b = "bb" * 32
        ready = _security_status(own_slot=slot_a, other_slot=slot_b)
        self.assertTrue(rc_run.pq_key_package_slots_ready(ready))
        self.assertFalse(rc_run.pq_key_package_slots_ready({"supported": False}))
        self.assertFalse(rc_run.pq_key_package_slots_ready({**ready, "account_pq_key_hash_hex": None}))
        self.assertFalse(rc_run.pq_key_package_slots_ready({
            **ready,
            "key_package_slots": [_slot(rc_run.CLASSICAL_CIPHERSUITE_ID, primary=True)],
        }))
        self.assertFalse(rc_run.pq_key_package_slots_ready({
            **ready,
            "key_package_slots": [
                _slot(rc_run.CLASSICAL_CIPHERSUITE_ID, primary=True),
                _slot(rc_run.PQ_CIPHERSUITE_ID, primary=False, published=False),
            ],
        }))
        # Stale pre-PQ 0x0001 primary without a PQ account key hash must fail.
        self.assertFalse(rc_run.pq_key_package_slots_ready({
            **ready,
            "key_package_slots": [
                {**_slot(rc_run.CLASSICAL_CIPHERSUITE_ID, primary=True), "account_pq_key_hash_hex": None},
                _slot(rc_run.PQ_CIPHERSUITE_ID, primary=False),
            ],
        }))

        # Classical device group upgrading from pre-PQ stable intentionally holds its first
        # 0x0020 KeyPackage for SECONDARY_ADVERTISEMENT_DWELL_SECS (15 min) while primary 0x0001
        # and own device-group leaf already carry the upgraded device's PQ account key hash.
        classical_dwell = _security_status(
            ciphersuite=rc_run.CLASSICAL_CIPHERSUITE_ID,
            post_quantum=False,
            own_slot=slot_a,
            other_slot=slot_b,
            pq_hash="aa" * 32,
            own_leaf_hash="aa" * 32,
            other_leaf_hash=None,
            required_components=[0x800D, 0x800E],
            slots=[
                _slot(rc_run.CLASSICAL_CIPHERSUITE_ID, primary=True, slot_id=slot_a, pq_hash="aa" * 32),
                _slot(rc_run.PQ_CIPHERSUITE_ID, primary=False, published=False),
            ],
        )
        self.assertFalse(rc_run.pq_key_package_slots_ready(classical_dwell))
        self.assertTrue(rc_run.pq_key_package_slots_ready(classical_dwell, allow_secondary_dwell=True))
        # Dwell is never allowed for single-device accounts or PQ device groups.
        self.assertFalse(
            rc_run.pq_key_package_slots_ready({**classical_dwell, "device_group": None}, allow_secondary_dwell=True)
        )
        self.assertFalse(rc_run.pq_key_package_slots_ready({
            **ready,
            "key_package_slots": [
                _slot(rc_run.CLASSICAL_CIPHERSUITE_ID, primary=True, slot_id=slot_a),
                _slot(rc_run.PQ_CIPHERSUITE_ID, primary=False, published=False),
            ],
        }, allow_secondary_dwell=True))
        # Dwell still requires own device-group leaf and primary 0x0001 slot to carry the PQ key hash,
        # and the 0x0020 slot to be configured.
        missing_own_leaf = {
            **classical_dwell,
            "device_group": {
                **classical_dwell["device_group"],
                "devices": [
                    {**d, "account_pq_key_hash_hex": None} if d["is_this_device"] else d
                    for d in classical_dwell["device_group"]["devices"]
                ],
            },
        }
        self.assertFalse(rc_run.pq_key_package_slots_ready(missing_own_leaf, allow_secondary_dwell=True))
        self.assertFalse(rc_run.pq_key_package_slots_ready({
            **classical_dwell,
            "key_package_slots": [
                _slot(rc_run.CLASSICAL_CIPHERSUITE_ID, primary=True, slot_id=slot_a, pq_hash="aa" * 32),
            ],
        }, allow_secondary_dwell=True))

    def test_assert_device_security_converged_pq_and_classical_and_failures(self) -> None:
        slot_a = "10" * 32
        slot_b = "20" * 32
        expected_slots = {slot_a, slot_b}
        # Device B may still carry its pre-seed leaf hash until leaf refresh, while both
        # devices agree on the exact per-slot leaf map and converged account/KP hash.
        pq_a = _security_status(
            own_slot=slot_a, other_slot=slot_b, pq_hash="cc" * 32,
            own_leaf_hash="cc" * 32, other_leaf_hash="ee" * 32,
        )
        pq_b = _security_status(
            own_slot=slot_b, other_slot=slot_a, pq_hash="cc" * 32,
            own_leaf_hash="ee" * 32, other_leaf_hash="cc" * 32,
        )
        summary = rc_run.assert_device_security_converged(pq_a, pq_b, expected_slots, expected_group_id="01" * 16)
        self.assertEqual(summary["device_group_ciphersuite"], rc_run.PQ_CIPHERSUITE_ID)
        self.assertTrue(summary["device_group_post_quantum"])
        self.assertTrue(summary["pq_key_hashes_match"])
        self.assertTrue(summary["pq_secondary_key_packages_published"])

        # Classical device group inherited from pre-PQ stable still passes continuity + KP readiness.
        cl_a = _security_status(
            ciphersuite=rc_run.CLASSICAL_CIPHERSUITE_ID, post_quantum=False,
            own_slot=slot_a, other_slot=slot_b, pq_hash="aa" * 32,
            own_leaf_hash="aa" * 32, other_leaf_hash="bb" * 32,
            required_components=[0x800D, 0x800E],
        )
        cl_b = _security_status(
            ciphersuite=rc_run.CLASSICAL_CIPHERSUITE_ID, post_quantum=False,
            own_slot=slot_b, other_slot=slot_a, pq_hash="bb" * 32,
            own_leaf_hash="bb" * 32, other_leaf_hash="aa" * 32,
            required_components=[0x800D, 0x800E],
        )
        cl_summary = rc_run.assert_device_security_converged(cl_a, cl_b, expected_slots, expected_group_id="01" * 16)
        self.assertEqual(cl_summary["device_group_ciphersuite"], rc_run.CLASSICAL_CIPHERSUITE_ID)
        self.assertFalse(cl_summary["device_group_post_quantum"])
        self.assertFalse(cl_summary["pq_key_hashes_match"])
        self.assertTrue(cl_summary["pq_secondary_key_packages_published"])

        # Classical device group with both upgraded devices holding 0x0020 in the 15-min
        # secondary advertisement dwell passes when allow_secondary_dwell=True and fails otherwise.
        cl_dwell_a = _security_status(
            ciphersuite=rc_run.CLASSICAL_CIPHERSUITE_ID, post_quantum=False,
            own_slot=slot_a, other_slot=slot_b, pq_hash="aa" * 32,
            own_leaf_hash="aa" * 32, other_leaf_hash="bb" * 32,
            required_components=[0x800D, 0x800E],
            slots=[
                _slot(rc_run.CLASSICAL_CIPHERSUITE_ID, primary=True, slot_id=slot_a, pq_hash="aa" * 32),
                _slot(rc_run.PQ_CIPHERSUITE_ID, primary=False, published=False),
            ],
        )
        cl_dwell_b = _security_status(
            ciphersuite=rc_run.CLASSICAL_CIPHERSUITE_ID, post_quantum=False,
            own_slot=slot_b, other_slot=slot_a, pq_hash="bb" * 32,
            own_leaf_hash="bb" * 32, other_leaf_hash="aa" * 32,
            required_components=[0x800D, 0x800E],
            slots=[
                _slot(rc_run.CLASSICAL_CIPHERSUITE_ID, primary=True, slot_id=slot_b, pq_hash="bb" * 32),
                _slot(rc_run.PQ_CIPHERSUITE_ID, primary=False, published=False),
            ],
        )
        with self.assertRaisesRegex(rc_run.ScenarioFailure, "device A PQ key packages are not ready"):
            rc_run.assert_device_security_converged(cl_dwell_a, cl_dwell_b, expected_slots)
        dwell_summary = rc_run.assert_device_security_converged(
            cl_dwell_a, cl_dwell_b, expected_slots, expected_group_id="01" * 16, allow_secondary_dwell=True
        )
        self.assertEqual(dwell_summary["device_group_ciphersuite"], rc_run.CLASSICAL_CIPHERSUITE_ID)
        self.assertFalse(dwell_summary["device_group_post_quantum"])
        self.assertFalse(dwell_summary["pq_key_hashes_match"])
        self.assertFalse(dwell_summary["pq_secondary_key_packages_published"])

        # Classical device group with a published 0x0020 slot carrying a mismatched PQ hash must fail.
        cl_mismatched_kp_b = _security_status(
            ciphersuite=rc_run.CLASSICAL_CIPHERSUITE_ID, post_quantum=False,
            own_slot=slot_b, other_slot=slot_a, pq_hash="bb" * 32,
            own_leaf_hash="bb" * 32, other_leaf_hash="aa" * 32,
            required_components=[0x800D, 0x800E],
            slots=[
                _slot(rc_run.CLASSICAL_CIPHERSUITE_ID, primary=True, slot_id=slot_b, pq_hash="bb" * 32),
                _slot(rc_run.PQ_CIPHERSUITE_ID, primary=False, slot_id=slot_b, pq_hash="ee" * 32),
            ],
        )
        with self.assertRaisesRegex(rc_run.ScenarioFailure, "did not carry its account PQ key hash"):
            rc_run.assert_device_security_converged(cl_a, cl_mismatched_kp_b, expected_slots)

        # Classical device group whose leaves do not match each upgraded device's PQ hash must fail.
        cl_stale_leaf_a = _security_status(
            ciphersuite=rc_run.CLASSICAL_CIPHERSUITE_ID, post_quantum=False,
            own_slot=slot_a, other_slot=slot_b, pq_hash="aa" * 32,
            own_leaf_hash="ff" * 32, other_leaf_hash="bb" * 32,
            required_components=[0x800D, 0x800E],
        )
        cl_stale_leaf_b = _security_status(
            ciphersuite=rc_run.CLASSICAL_CIPHERSUITE_ID, post_quantum=False,
            own_slot=slot_b, other_slot=slot_a, pq_hash="bb" * 32,
            own_leaf_hash="bb" * 32, other_leaf_hash="ff" * 32,
            required_components=[0x800D, 0x800E],
        )
        with self.assertRaisesRegex(rc_run.ScenarioFailure, "classical device group leaves"):
            rc_run.assert_device_security_converged(cl_stale_leaf_a, cl_stale_leaf_b, expected_slots)

        # Divergent PQ account key hash on a PQ device group must fail.
        bad_pq_b = _security_status(
            own_slot=slot_b, other_slot=slot_a, pq_hash="dd" * 32,
            own_leaf_hash="ee" * 32, other_leaf_hash="cc" * 32,
        )
        with self.assertRaisesRegex(rc_run.ScenarioFailure, "same account PQ key hash"):
            rc_run.assert_device_security_converged(pq_a, bad_pq_b, expected_slots)

        # Disagreement on per-slot leaf hashes must fail.
        mismatched_leaf_b = _security_status(
            own_slot=slot_b, other_slot=slot_a, pq_hash="cc" * 32,
            own_leaf_hash="ff" * 32, other_leaf_hash="cc" * 32,
        )
        with self.assertRaisesRegex(rc_run.ScenarioFailure, "leaf PQ key hashes"):
            rc_run.assert_device_security_converged(pq_a, mismatched_leaf_b, expected_slots)

        # KeyPackage slot still carrying stale pre-seed PQ hash must fail.
        stale_slot_b = _security_status(
            own_slot=slot_b, other_slot=slot_a, pq_hash="cc" * 32,
            own_leaf_hash="ee" * 32, other_leaf_hash="cc" * 32,
            slots=[
                _slot(rc_run.CLASSICAL_CIPHERSUITE_ID, primary=True, slot_id=slot_b, pq_hash="cc" * 32),
                _slot(rc_run.PQ_CIPHERSUITE_ID, primary=False, slot_id=slot_b, pq_hash="ee" * 32),
            ],
        )
        with self.assertRaisesRegex(rc_run.ScenarioFailure, "converged account PQ key hash"):
            rc_run.assert_device_security_converged(pq_a, stale_slot_b, expected_slots)

        # Changed device group ID across upgrade must fail.
        with self.assertRaisesRegex(rc_run.ScenarioFailure, "changed across upgrade"):
            rc_run.assert_device_security_converged(pq_a, pq_b, expected_slots, expected_group_id="99" * 16)

        # Missing/mismatched slot in roster must fail.
        with self.assertRaisesRegex(rc_run.ScenarioFailure, "linked device slots"):
            rc_run.assert_device_security_converged(pq_a, pq_b, {slot_a, "30" * 32})

    def test_require_driver_capabilities_blocks_unsupported_candidate_and_allows_stable_control(self) -> None:
        class FakeDriver:
            def __init__(self, caps: dict[str, bool]):
                self._caps = caps

            async def call(self, name, *_args, **_kwargs):
                assert name == "capabilities"
                return [json.dumps(self._caps)]

        full = FakeDriver({"device_security_status": True, "reinit_fields": True})
        missing_sec = FakeDriver({"device_security_status": False, "reinit_fields": True})
        missing_reinit = FakeDriver({"device_security_status": True, "reinit_fields": False})
        old_stable = FakeDriver({"device_security_status": False, "reinit_fields": False})

        self.assertEqual(
            asyncio.run(rc_run.require_driver_capabilities([full], require_pq=True)),
            {"device_security_status": True, "reinit_fields": True},
        )
        with self.assertRaisesRegex(rc_run.ScenarioFailure, "device_security_status"):
            asyncio.run(rc_run.require_driver_capabilities([full, missing_sec], require_pq=True))
        with self.assertRaisesRegex(rc_run.ScenarioFailure, "ReInit group fields"):
            asyncio.run(rc_run.require_driver_capabilities([missing_reinit], require_pq=True))
        self.assertEqual(
            asyncio.run(rc_run.require_driver_capabilities([old_stable, old_stable], require_pq=False)),
            {"device_security_status": False, "reinit_fields": False},
        )

    def test_verify_preserved_messages_rejects_loss_and_duplicates(self) -> None:
        class FakeHistoryDriver:
            def __init__(self, counts: dict[str, int]):
                self._counts = counts

            async def call(self, name, _group_id, text, **_kwargs):
                assert name == "count"
                return [str(self._counts.get(text, 0))]

        asyncio.run(
            rc_run.verify_preserved_messages(
                FakeHistoryDriver({"m1": 1, "m2": 1}), "g", ["m1", "m2"], "writer"
            )
        )
        with self.assertRaisesRegex(rc_run.ScenarioFailure, "duplicate"):
            asyncio.run(
                rc_run.verify_preserved_messages(
                    FakeHistoryDriver({"m1": 2}), "g", ["m1"], "writer"
                )
            )
        with self.assertRaisesRegex(rc_run.ScenarioFailure, "did not preserve pre-upgrade message history"):
            asyncio.run(
                rc_run.verify_preserved_messages(
                    FakeHistoryDriver({"m1": 0}), "g", ["m1"], "writer", timeout=0.05
                )
            )


class ReportSchemaCompatibilityTest(unittest.TestCase):
    def test_wrong_legacy_peer_archive_rejected_before_extraction(self):
        with tempfile.TemporaryDirectory() as tmp:
            archive = Path(tmp) / "wrong.zip"
            archive.write_bytes(b"wrong release")
            with self.assertRaisesRegex(rc_run.ScenarioFailure, "legacy peer checksum"):
                rc_run.compile_driver(archive, rc_run.LEGACY_PEER_SHA, Path(tmp) / "peer",
                                      expected_digest=rc_run.LEGACY_PEER_DIGEST)

    def test_default_verify_report_accepted_by_rc_release_publish_gate(self) -> None:
        stable_sha = "a" * 40
        candidate_sha = "b" * 40
        stable_digest = "c" * 64
        candidate_digest = "d" * 64
        stable_bundle = rc_run.Bundle(
            Path("/tmp/s"), Path("/tmp"),
            {
                "sha": stable_sha, "bundle_sha256": stable_digest, "version": "0.23.0",
                "capabilities": {"device_security_status": False, "reinit_fields": False},
            },
        )
        candidate_bundle = rc_run.Bundle(
            Path("/tmp/c"), Path("/tmp"),
            {
                "sha": candidate_sha, "bundle_sha256": candidate_digest, "version": "0.24.0-rc.1",
                "capabilities": {"device_security_status": True, "reinit_fields": True},
            },
        )

        legacy = rc_run.Bundle(Path("/tmp/legacy"), Path("/tmp"), {"version": "0.23.0"})

        async def fake_run_case(case, mode, _s, _c, _relay, _root, result, *, peer_bundle, **_kw):
            self.assertIs(_s, stable_bundle)
            self.assertIs(_c, stable_bundle if mode == "same-version" else candidate_bundle)
            self.assertIs(peer_bundle, legacy if case == "owed-unsealed-welcome" else stable_bundle)
            result["status"] = "rejected" if mode == "resume-disabled" else "passed"

        args = rc_run.parse_args([
            "--stable-bundle", "s.zip", "--candidate-bundle", "c.zip",
            "--relay-bin", "relay", "--evidence", "ev.json",
            "--stable-sha", stable_sha, "--candidate-sha", candidate_sha,
        ])
        report = {"schema": 1, "status": "failed", "results": []}
        with (
            tempfile.TemporaryDirectory() as tmp,
            mock.patch.object(rc_run, "compile_driver", side_effect=[stable_bundle, candidate_bundle, legacy]),
            mock.patch.object(rc_run, "run_case", side_effect=fake_run_case),
            mock.patch("sys.stdout", new=io.StringIO()),
        ):
            asyncio.run(rc_run.verify(args, report, Path(tmp)))

        self.assertEqual(report["legacy_peer"], legacy.identity)
        self.assertEqual(report["status"], "passed")
        inputs = {
            "stable": {"version": "0.23.0", "sha": stable_sha, "bundle_sha256": stable_digest},
            "candidate": {"version": "0.24.0-rc.1", "sha": candidate_sha},
        }
        self.assertEqual(
            rc_release.upgrade_candidate_digest(inputs, report, "0.24.0-rc.1", candidate_sha),
            candidate_digest,
        )

        core_only_report = {
            **report,
            "results": [
                row for row in report["results"] if row["case"] in rc_run.CORE_CASES
            ],
        }
        with self.assertRaisesRegex(rc_release.ReleaseError, "every required case"):
            rc_release.upgrade_candidate_digest(inputs, core_only_report, "0.24.0-rc.1", candidate_sha)


if __name__ == "__main__":
    unittest.main()
