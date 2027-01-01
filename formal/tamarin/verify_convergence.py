#!/usr/bin/env python3
"""Check that weakening one guard of the convergence model falsifies the lemma that owns it.

usage: verify_convergence.py [--jobs N] [--timeout-seconds N] -- <tamarin-command>

`prove_tamarin.py` proves every lemma; this shows that those proofs depend on the guards.
"""

import argparse
import os
from pathlib import Path
import re
import sys
import tempfile
from typing import NamedTuple

from prover_check import print_receipt, replace_once, run_controls

MODEL = Path(__file__).with_name("distributed_convergence_v0.spthy")
DEFINITION_RE = re.compile(r"^(?=(?:rule|lemma) \w+:|end$)", re.M)
FACT_RE = re.compile(r"!?\b[A-Z]\w*(?=\()")


class Control(NamedTuple):
    label: str
    rule: str
    before: str
    after: str
    scenario: str  # the Init_ rule whose trace is the counterexample
    lemma: str


CONTROLS = (
    Control(
        "omit-digest-order",
        "Derive_Better_By_Digest_Tie",
        ",\n    !DigestLtState(run, digest_w, digest_l)",
        "",
        "Init_Digest_Tie",
        "same_input_set_converges",
    ),
    Control(
        "omit-effective-depth-order",
        "Derive_Better_By_Effective_Depth",
        ",\n    !GtState(run, effective_w, effective_l)",
        "",
        "Init_Raw_Depth_Lead",
        "no_conflicting_better_for_same_run",
    ),
    Control(
        "omit-selection-policy",
        "Select_Left",
        "    !PolicyLoadedState(run),\n",
        "",
        "Init_Policy_Not_Loaded",
        "selected_branches_require_loaded_policy",
    ),
    Control(
        "omit-selection-eligibility",
        "Select_Left",
        ",\n    !EligibleState(run, left)",
        "",
        "Init_Stale_Rewind",
        "stale_branches_are_never_selected",
    ),
    Control(
        "apply-unselected-branch",
        "Apply_Selected_Canonical_Branch",
        "Done(run, client, branch)",
        "View(run, client, branch, other)",
        "Init_Raw_Depth_Lead",
        "applied_branch_requires_prior_selection",
    ),
    Control(
        "omit-app-branch-match",
        "Emit_Accepted_App_Output",
        ",\n    !AppDecryptsOnBranchState(run, app, branch)",
        "",
        "Init_Commit_Application_App_Output",
        "invalidated_apps_are_never_application_visible",
    ),
    Control(
        "requeue-duplicate-delivery",
        "Ignore_Duplicate_Delivery",
        "]->\n  []",
        "]->\n  [ PendingDeliveryInputToken(run, input) ]",
        "Init_Delivery_Order_Robustness",
        "delivery_pending_input_is_deduplicated",
    ),
    Control(
        "omit-pending-losing-commit",
        "Release_Delivery_View_After_Pending_Inputs",
        "    !DeliveryPendingInputState(run, 'losing_commit'),\n",
        "",
        "Init_Delivery_Order_Robustness",
        "delivery_selection_requires_normalized_pending_inputs",
    ),
    Control(
        "join-welcome-at-source-epoch",
        "Accept_Welcome_For_Post_Commit_Epoch",
        "branch, source_epoch, post_epoch, client)",
        "branch, post_epoch, source_epoch, client)",
        "Init_Welcome_Before_Commit_Handoff",
        "welcome_acceptance_requires_matching_commit_context",
    ),
    Control(
        "omit-fork-local-commit",
        "Detect_Fork_On_Own_Stale_Commit",
        ",\n    !ClientCommittedFromState(run, group, client, source_epoch)",
        "",
        "Init_Welcome_Before_Commit_Handoff",
        "fork_detection_requires_prior_local_commit",
    ),
    Control(
        "defer-ineligible-proposal",
        "Defer_Eligible_Losing_Branch_Proposal",
        ",\n    !EligibleState(run, losing)",
        "",
        "Init_Stale_Rewind",
        "deferred_proposal_requires_applied_different_branch",
    ),
    Control(
        "drop-eligible-proposal",
        "Drop_Permanently_Ineligible_Branch_Proposal",
        ",\n    !StaleState(run, stale)",
        "",
        "Init_Proposal_Canonical_Consumption",
        "dropped_proposal_requires_applied_ineligible_branch",
    ),
    Control(
        "omit-rewind-limit",
        "Derive_Stale_Beyond_Rewind",
        ",\n    !RewindTooDeepState(run, distance, limit)",
        "",
        "Init_Retained_Anchor_Within_Horizon",
        "stale_rewind_is_derived_from_anchor_and_distance",
    ),
    Control(
        "report-available-anchor-missing",
        "Report_Missing_Retained_Anchor",
        "    !RetainedAnchorMissingState(run, group, anchor),\n",
        "",
        "Init_Retained_Anchor_Within_Horizon",
        "missing_retained_anchor_does_not_apply",
    ),
    Control(
        "invalidate-commit-at-anchor",
        "Invalidate_Commit_Beyond_Anchor",
        ",\n    !SourceEpochBeforeAnchorState(run, branch, source_epoch, anchor)",
        "",
        "Init_Retained_Anchor_Within_Horizon",
        "beyond_anchor_invalidated_commits_are_never_applied",
    ),
    Control(
        "publish-while-syncing",
        "Publish_Outbound_When_Stable",
        ",\n    StableState(run, client)",
        "",
        "Init_Outbound_While_Syncing",
        "syncing_outbound_is_never_published_directly",
    ),
)


def definitions(source):
    """Split a theory into its preamble and its rule and lemma texts by name."""
    source = re.sub(r"/\*.*?\*/", "", source, flags=re.S)
    preamble, *blocks, _end = DEFINITION_RE.split(source)
    named = {block.split(":", 1)[0]: block for block in blocks}
    if len(named) != len(blocks):
        raise ValueError("model needs uniquely named rules and lemmas")
    return preamble, named


def mutant(source, control):
    """Weaken one rule, then keep only the control's scenario and lemma.

    Tamarin precomputes sources for the whole theory before it proves anything, over a CPU
    minute here, so a control runs on a slice. Removing rules only removes traces: a
    counterexample in the slice is one in the full mutant, and the full proof of the
    unmutated model covers the unmutated slice, so the mutation is what broke the lemma.
    """
    preamble, blocks = definitions(source)
    changed = f"rule {control.rule}"
    blocks[changed] = replace_once(blocks[changed], control.before, control.after)
    scenario, lemma = blocks[f"rule {control.scenario}"], blocks[f"lemma {control.lemma}"]
    rules = [
        block
        for name, block in blocks.items()
        if name.startswith("rule ") and (block is scenario or not name.startswith("rule Init_"))
    ]
    # Drop the rules this scenario can never enable: Tamarin warns about premises nothing produces.
    while True:
        produced = {"Fr"}.union(*(FACT_RE.findall(rule.split("]->", 1)[1]) for rule in rules))
        enabled = [
            rule for rule in rules if produced.issuperset(FACT_RE.findall(rule.split("--[", 1)[0]))
        ]
        if enabled == rules:
            return preamble + "".join(rules) + lemma + "end\n"
        rules = enabled


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--jobs", type=int, default=4, help="maximum concurrent controls (default: 4)")
    parser.add_argument("--timeout-seconds", type=int, default=180, help="budget per control")
    parser.add_argument("tamarin", nargs="+", help="Tamarin command")
    args = parser.parse_args(argv)
    if min(args.jobs, args.timeout_seconds) <= 0:
        parser.error("jobs and timeout must be positive")
    # Each prover otherwise takes every core, and concurrent ones then starve each other.
    os.environ.setdefault("GHCRTS", "-N1")
    source = MODEL.read_text()
    controls = [(control.label, mutant(source, control), control.lemma) for control in CONTROLS]
    failed = []
    with tempfile.TemporaryDirectory() as temporary:
        output = Path(temporary)
        for label, result in run_controls(
            args.tamarin, controls, output, MODEL.name, args.timeout_seconds, args.jobs
        ):
            print_receipt(label, result)
            if not result["passed"]:
                failed.append(label)
                sys.stdout.write((output / label / "prover.log").read_text(errors="replace"))
    if failed:
        print("error: controls did not falsify their lemma: " + ", ".join(failed))
        return 1
    print(f"{len(controls)} negative controls each falsified their lemma")
    return 0


if __name__ == "__main__":
    sys.exit(main())
