#!/usr/bin/env python3
"""Check every pairing lemma and thirteen falsifications from twelve model mutations."""

import argparse
import datetime
import json
import os
from pathlib import Path
import re
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tamarin"))
from prover_check import check, print_receipt, replace_once, run_controls  # noqa: E402


def mutations(source):
    without_mac_sender = replace_once(source, "<gid,pk(leaf_key)>)", "gid)")
    without_mac_sender = replace_once(without_mac_sender, "<gid,sender_key>)", "gid)")
    without_welcome_guard = replace_once(
        source,
        "Eq(actual_sender,expected_sender),\n      Eq(roster_tag_key,new_leaf_pk),\n      Eq(req_v3,'req_0x8011'),",
        "Eq(roster_tag_key,new_leaf_pk),\n      Eq(req_v3,'req_0x8011'),",
    )
    early = """rule NewConfirmBeforePeerVerification:
  let reply = mac(kdf(shared,<'mac','new',sid,a,ref,slot,'key_package_ref'>),ref)
  in
  [ NewApproved(sid,a,event,ref,nx,slot,ekey,shared),
    !ExistingIdentity(a,slot,gid,leaf_key) ]
  --[ NewConfirmSent(sid,a,event,ref,slot,gid,pk(leaf_key)) ]->
  [ Out(<'new_confirm',sid,reply>) ]

"""
    without_confirmation_order = replace_once(
        source, "rule NewVerifyAndConfirm:", early + "rule NewVerifyAndConfirm:"
    )
    without_indirect_conf_tag = replace_once(
        source,
        "Eq(req_devices,'req_0x800d'),\n"
        "      Eq(conf_tag,confirm_tag(joiner_secret,group_context)),",
        "Eq(req_devices,'req_0x800d'),",
    )
    without_roster_key_binding = replace_once(
        source,
        "Eq(roster_tag_key,new_leaf_pk),\n"
        "      Eq(req_v3,'req_0x8011'),",
        "Eq(req_v3,'req_0x8011'),",
    )
    without_pq_link_profile_v3 = replace_once(
        source,
        "Eq(req_v3,'req_0x8011'),\n"
        "      Eq(req_devices,'req_0x800d'),",
        "Eq(req_devices,'req_0x800d'),",
    )
    without_pq_link_profile_devices = replace_once(
        source,
        "Eq(req_v3,'req_0x8011'),\n"
        "      Eq(req_devices,'req_0x800d'),",
        "Eq(req_v3,'req_0x8011'),",
    )
    without_pq_seed_linker_sender = replace_once(
        source,
        "Eq(msg_sender_pk,expected_linker_key),\n"
        "      Eq(verify(seed_sig,payload,msg_sender_pk),true),",
        "Eq(verify(seed_sig,payload,msg_sender_pk),true),",
    )
    without_pq_seed_leaf_key = replace_once(
        source,
        "Eq(verify(seed_sig,payload,msg_sender_pk),true),\n"
        "      Eq(pq_pk(seed),linker_pq_pk),",
        "Eq(verify(seed_sig,payload,msg_sender_pk),true),",
    )
    accept_unauthenticated_pq_seed = replace_once(
        source,
        "rule NewAcceptPqSeed:\n"
        "  let sealed_seed = aenc(seed,pk(kp_init))\n"
        "      payload = <'kind_478',gid,new_slot,sealed_seed>\n"
        "  in\n"
        "  [ LinkedDeviceMember(sid,a,gid,new_slot,kp_init,slot,expected_linker_key,linker_pq_pk),\n"
        "    In(<'mls_kind_478',sealed_seed,seed_sig>),\n"
        "    In(msg_sender_pk) ]\n"
        "  --[ Eq(msg_sender_pk,expected_linker_key),\n"
        "      Eq(verify(seed_sig,payload,msg_sender_pk),true),\n"
        "      Eq(pq_pk(seed),linker_pq_pk),\n"
        "      PqSeedAccepted(sid,a,gid,slot,new_slot,expected_linker_key,seed,pq_pk(seed)) ]->",
        "rule NewAcceptPqSeed:\n"
        "  [ LinkedDeviceMember(sid,a,gid,new_slot,kp_init,slot,expected_linker_key,linker_pq_pk),\n"
        "    In(<'forged_kind_478',gid,seed>) ]\n"
        "  --[ PqSeedAccepted(sid,a,gid,slot,new_slot,expected_linker_key,seed,pq_pk(seed)) ]->",
    )
    without_d41_reservation = replace_once(
        source,
        "[ ReleasedKeyPackage(sid,gid,ref,new_slot,kp_init,new_leaf_pk),\n    In(<'other_welcome',",
        "[ ReservedKeyPackage(sid,a,event,ref,new_slot,kp_init,new_leaf_pk,slot,gid,expected_sender),\n    In(<'other_welcome',",
    )
    accept_after_withdrawal = """rule AcceptWelcomeAfterWithdrawal:
  let link_profile = <req_v3,req_devices>
      group_context = <'group_context',gid,epoch,new_leaf_pk,
                       new_slot,ref,roster_tag_key,link_profile,linker_pq_pk>
  in
  [ WithdrawnReservedKeyPackage(sid,a,event,ref,new_slot,kp_init,new_leaf_pk,slot,gid,expected_sender),
    In(aenc(joiner_secret,pk(kp_init))),
    In(<'welcome',epoch,conf_tag,gi_sig>),
    In(<actual_sender,roster_tag_key,req_v3,req_devices,linker_pq_pk>) ]
  --[ Eq(actual_sender,expected_sender),
      Eq(roster_tag_key,new_leaf_pk),
      Eq(req_v3,'req_0x8011'),
      Eq(req_devices,'req_0x800d'),
      Eq(conf_tag,confirm_tag(joiner_secret,group_context)),
      Eq(verify(gi_sig,<'group_info',group_context,conf_tag>,actual_sender),true),
      WelcomeAccepted(sid,a,event,ref,slot,gid,expected_sender,actual_sender),
      WelcomeAcceptedLinkProfile(sid,a,event,ref,slot,gid,expected_sender,actual_sender,link_profile,linker_pq_pk),
      WelcomeAcceptedWithSecrets(sid,a,event,ref,slot,gid,expected_sender,actual_sender,pk(kp_init),joiner_secret),
      WelcomeDeviceIdentity(sid,new_slot,gid,ref) ]->
  [ Trusted(sid,a,event,ref,slot,gid,actual_sender) ]

"""
    allow_welcome_after_withdrawal = replace_once(
        source,
        "[ ReservedKeyPackage(sid,a,event,ref,new_slot,kp_init,new_leaf_pk,slot,gid,expected_sender) ]\n"
        "  --[ LinkWithdrawn(sid,ref) ]->\n"
        "  [ ReleasedKeyPackage(sid,gid,ref,new_slot,kp_init,new_leaf_pk) ]",
        "[ ReservedKeyPackage(sid,a,event,ref,new_slot,kp_init,new_leaf_pk,slot,gid,expected_sender) ]\n"
        "  --[ LinkWithdrawn(sid,ref) ]->\n"
        "  [ WithdrawnReservedKeyPackage(sid,a,event,ref,new_slot,kp_init,new_leaf_pk,slot,gid,expected_sender),\n"
        "    ReleasedKeyPackage(sid,gid,ref,new_slot,kp_init,new_leaf_pk) ]",
    )
    allow_welcome_after_withdrawal = replace_once(
        allow_welcome_after_withdrawal,
        "rule AcceptWelcome:",
        accept_after_withdrawal + "rule AcceptWelcome:",
    )
    return (
        (
            "omit-confirmation-signer",
            without_mac_sender,
            "pairing_confirmed_group_and_sender_agree",
        ),
        (
            "omit-welcome-sender-guard",
            without_welcome_guard,
            "pairing_welcome_sender_matches_confirmation",
        ),
        (
            "omit-welcome-sender-guard-authenticated-link",
            without_welcome_guard,
            "pairing_welcome_requires_authenticated_existing_link",
        ),
        (
            "send-new-confirmation-early",
            without_confirmation_order,
            "pairing_new_confirmation_follows_existing_confirmation",
        ),
        (
            "omit-indirect-conf-tag-check",
            without_indirect_conf_tag,
            "pairing_welcome_indirect_kp_binding",
        ),
        (
            "omit-roster-key-binding",
            without_roster_key_binding,
            "pairing_welcome_binds_roster_key",
        ),
        (
            "omit-pq-link-profile-v3",
            without_pq_link_profile_v3,
            "pairing_welcome_requires_pq_link_profile",
        ),
        (
            "omit-pq-link-profile-devices",
            without_pq_link_profile_devices,
            "pairing_welcome_requires_pq_link_profile",
        ),
        (
            "omit-pq-seed-linker-sender-check",
            without_pq_seed_linker_sender,
            "pairing_pq_seed_requires_authenticated_linker",
        ),
        (
            "omit-pq-seed-leaf-key-check",
            without_pq_seed_leaf_key,
            "pairing_pq_seed_requires_authenticated_linker",
        ),
        (
            "accept-unauthenticated-pq-seed",
            accept_unauthenticated_pq_seed,
            "pairing_pq_seed_requires_authenticated_linker",
        ),
        (
            "omit-d41-kp-reservation",
            without_d41_reservation,
            "pairing_d41_reserved_kp_blocks_other_group",
        ),
        (
            "allow-welcome-after-withdrawal",
            allow_welcome_after_withdrawal,
            "pairing_withdrawn_link_rejects_welcome",
        ),
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--tamarin", default=os.environ.get("TAMARIN", "tamarin-prover"))
    parser.add_argument("--timeout-seconds", type=int, default=900)
    parser.add_argument("--control-timeout-seconds", type=int, default=360)
    parser.add_argument("--control-jobs", type=int, choices=range(1, 5), default=2,
                        help="maximum concurrent controls (default: 2, serial: 1)")
    args = parser.parse_args()
    if min(args.timeout_seconds, args.control_timeout_seconds) <= 0:
        parser.error("timeouts must be positive")
    os.umask(0o077)
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%S.%fZ")
    output = args.out / stamp
    output.mkdir(parents=True)
    model = Path(__file__).with_name("device_pairing_v1.spthy")
    source = model.read_text()
    names = re.findall(r"^lemma\s+(\w+)", source, re.M)
    if not names or len(names) != len(set(names)):
        raise ValueError("model needs a nonempty, uniquely named lemma inventory")
    version = subprocess.run(
        [args.tamarin, "--version"], capture_output=True, text=True, check=True
    )
    (output / "tool-version.txt").write_text(version.stdout + version.stderr)
    baseline = output / "baseline"
    baseline.mkdir()
    results = {}

    def record(label, result):
        results[label] = result
        print_receipt(label, result)

    record(
        "baseline",
        check(
            [args.tamarin],
            model,
            baseline,
            None,
            dict.fromkeys(names, "verified"),
            args.timeout_seconds,
        ),
    )
    selected_mutations = mutations(source)

    if results["baseline"]["passed"]:
        for label, result in run_controls(
            [args.tamarin],
            selected_mutations,
            output,
            model.name,
            args.control_timeout_seconds,
            args.control_jobs,
        ):
            record(label, result)
    passed = (
        len(results) == 1 + len(selected_mutations)
        and all(result["passed"] for result in results.values())
    )
    report = {"passed": passed, "model": str(model), "results": results}
    (output / "report.json").write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps({"passed": passed, "evidence": str(output)}))
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
