#!/usr/bin/env python3
"""Run pinned TLC on SiblingRecovery.tla and require named defects & witnesses."""

from pathlib import Path

from _tlc_runner import run_suite


def apply_replacements(source: str, replacements: list[tuple[str, str]], name: str) -> str:
    mutated = source
    for old, new in replacements:
        assert mutated.count(old) == 1, (name, mutated.count(old), old)
        mutated = mutated.replace(old, new, 1)
    return mutated


def build_cases(worktree: Path, model: str) -> list[tuple]:
    fair_cfg = (worktree / "formal/liveness/SiblingRecovery.fair.cfg").read_text()
    unfair_cfg = (worktree / "formal/liveness/SiblingRecovery.unfair.cfg").read_text()

    cases = [
        ("positive", model, fair_cfg, "Model checking completed. No error has been found.", False),
        ("unfair", model, unfair_cfg, "Temporal properties were violated.", True),
    ]

    safety_mutations = [
        (
            "461-replaces-usable",
            [
                (
                    '    /\\ IF copyState \\in {"unrecoverable", "removed"}',
                    '    /\\ IF copyState \\in {"usable", "unrecoverable", "removed"}',
                )
            ],
            "NoUnsolicitedUsableReplace",
        ),
        (
            "grant-skip-group-check",
            [
                (
                    "GrantMatchesWelcome(grantSlot, grp, reqId, tok, coordSlot, kpRef) ==\n"
                    "    /\\ grantState[grantSlot] = \"live\"\n"
                    "    /\\ grp = TargetGroup\n"
                    "    /\\ grp = grantGroup[grantSlot]",
                    "GrantMatchesWelcome(grantSlot, grp, reqId, tok, coordSlot, kpRef) ==\n"
                    "    /\\ grantState[grantSlot] = \"live\"",
                )
            ],
            "UsableReplaceRequiresMatchingGrant",
        ),
        (
            "grant-skip-req-id-check",
            [
                (
                    "GrantMatchesWelcome(grantSlot, grp, reqId, tok, coordSlot, kpRef) ==\n"
                    "    /\\ grantState[grantSlot] = \"live\"\n"
                    "    /\\ grp = TargetGroup\n"
                    "    /\\ grp = grantGroup[grantSlot]\n"
                    "    /\\ reqId = grantReqId[grantSlot]\n"
                    "    /\\ tok = grantToken[grantSlot]",
                    "GrantMatchesWelcome(grantSlot, grp, reqId, tok, coordSlot, kpRef) ==\n"
                    "    /\\ grantState[grantSlot] = \"live\"\n"
                    "    /\\ grp = TargetGroup\n"
                    "    /\\ grp = grantGroup[grantSlot]\n"
                    "    /\\ tok = grantToken[grantSlot]",
                )
            ],
            "UsableReplaceRequiresMatchingGrant",
        ),
        (
            "grant-skip-token-check",
            [
                (
                    "GrantMatchesWelcome(grantSlot, grp, reqId, tok, coordSlot, kpRef) ==\n"
                    "    /\\ grantState[grantSlot] = \"live\"\n"
                    "    /\\ grp = TargetGroup\n"
                    "    /\\ grp = grantGroup[grantSlot]\n"
                    "    /\\ reqId = grantReqId[grantSlot]\n"
                    "    /\\ tok = grantToken[grantSlot]\n"
                    "    /\\ tok = localStateToken\n"
                    "    /\\ coordSlot = grantSlot",
                    "GrantMatchesWelcome(grantSlot, grp, reqId, tok, coordSlot, kpRef) ==\n"
                    "    /\\ grantState[grantSlot] = \"live\"\n"
                    "    /\\ grp = TargetGroup\n"
                    "    /\\ grp = grantGroup[grantSlot]\n"
                    "    /\\ reqId = grantReqId[grantSlot]\n"
                    "    /\\ tok = grantToken[grantSlot]\n"
                    "    /\\ coordSlot = grantSlot",
                )
            ],
            "UsableReplaceRequiresMatchingGrant",
        ),
        (
            "grant-skip-coord-slot-check",
            [
                (
                    "    /\\ tok = localStateToken\n"
                    "    /\\ coordSlot = grantSlot\n"
                    "    /\\ kpRef = grantKpRef[grantSlot]",
                    "    /\\ tok = localStateToken\n"
                    "    /\\ kpRef = grantKpRef[grantSlot]",
                )
            ],
            "UsableReplaceRequiresMatchingGrant",
        ),
        (
            "grant-skip-kp-ref-check",
            [
                (
                    "    /\\ tok = localStateToken\n"
                    "    /\\ coordSlot = grantSlot\n"
                    "    /\\ kpRef = grantKpRef[grantSlot]\n"
                    "    /\\ <<reqId, grantSlot, kpRef>> \\notin consumedGrants",
                    "    /\\ tok = localStateToken\n"
                    "    /\\ coordSlot = grantSlot\n"
                    "    /\\ <<reqId, grantSlot, kpRef>> \\notin consumedGrants",
                )
            ],
            "UsableReplaceRequiresMatchingGrant",
        ),
        (
            "grant-allow-expired",
            [
                (
                    "GrantMatchesWelcome(grantSlot, grp, reqId, tok, coordSlot, kpRef) ==\n"
                    "    /\\ grantState[grantSlot] = \"live\"",
                    "GrantMatchesWelcome(grantSlot, grp, reqId, tok, coordSlot, kpRef) ==\n"
                    "    /\\ grantState[grantSlot] \\in {\"live\", \"expired\"}",
                )
            ],
            "UsableReplaceRequiresMatchingGrant",
        ),
        (
            "grant-allow-replay",
            [
                (
                    "GrantMatchesWelcome(grantSlot, grp, reqId, tok, coordSlot, kpRef) ==\n"
                    "    /\\ grantState[grantSlot] = \"live\"\n"
                    "    /\\ grp = TargetGroup\n"
                    "    /\\ grp = grantGroup[grantSlot]\n"
                    "    /\\ reqId = grantReqId[grantSlot]\n"
                    "    /\\ tok = grantToken[grantSlot]\n"
                    "    /\\ tok = localStateToken\n"
                    "    /\\ coordSlot = grantSlot\n"
                    "    /\\ kpRef = grantKpRef[grantSlot]\n"
                    "    /\\ <<reqId, grantSlot, kpRef>> \\notin consumedGrants",
                    "GrantMatchesWelcome(grantSlot, grp, reqId, tok, coordSlot, kpRef) ==\n"
                    "    /\\ grantState[grantSlot] \\in {\"live\", \"consumed\"}\n"
                    "    /\\ grp = TargetGroup\n"
                    "    /\\ grp = grantGroup[grantSlot]\n"
                    "    /\\ reqId = grantReqId[grantSlot]\n"
                    "    /\\ tok = grantToken[grantSlot]\n"
                    "    /\\ tok = localStateToken\n"
                    "    /\\ coordSlot = grantSlot\n"
                    "    /\\ kpRef = grantKpRef[grantSlot]",
                )
            ],
            "UsableReplaceRequiresMatchingGrant",
        ),
        (
            "confirm-stale-branch",
            [
                (
                    "UserConfirm ==\n"
                    "    /\\ Live\n"
                    "    /\\ epPhase = \"pending_confirm\"\n"
                    "    /\\ ~pendingOfferExpired\n"
                    "    /\\ pendingOfferToken = localStateToken",
                    "UserConfirm ==\n"
                    "    /\\ Live\n"
                    "    /\\ epPhase = \"pending_confirm\"\n"
                    "    /\\ ~pendingOfferExpired",
                )
            ],
            "UsableReplaceRequiresMatchingGrant",
        ),
        (
            "confirm-expired-offer",
            [
                (
                    "UserConfirm ==\n"
                    "    /\\ Live\n"
                    "    /\\ epPhase = \"pending_confirm\"\n"
                    "    /\\ ~pendingOfferExpired\n"
                    "    /\\ pendingOfferToken = localStateToken",
                    "UserConfirm ==\n"
                    "    /\\ Live\n"
                    "    /\\ epPhase = \"pending_confirm\"\n"
                    "    /\\ pendingOfferToken = localStateToken",
                )
            ],
            "UsableReplaceRequiresMatchingGrant",
        ),
        (
            "restart-resets-offer-expiry",
            [
                (
                    "Restart ==\n"
                    "    /\\ crashed\n"
                    "    /\\ crashed' = FALSE\n"
                    "    /\\ sawExhaustedRestart' =\n"
                    "          IF TrackWitnesses /\\ epPhase = \"exhausted\" THEN TRUE ELSE sawExhaustedRestart\n"
                    "    /\\ sawExpiredOfferRestarted' =\n"
                    "          IF TrackWitnesses /\\ epPhase = \"pending_confirm\" /\\ pendingOfferExpired\n"
                    "          THEN TRUE ELSE sawExpiredOfferRestarted\n"
                    "    /\\ UNCHANGED <<reqVars, grantVars, netSibVars,",
                    "Restart ==\n"
                    "    /\\ crashed\n"
                    "    /\\ crashed' = FALSE\n"
                    "    /\\ pendingOfferExpired' = FALSE\n"
                    "    /\\ sawExhaustedRestart' =\n"
                    "          IF TrackWitnesses /\\ epPhase = \"exhausted\" THEN TRUE ELSE sawExhaustedRestart\n"
                    "    /\\ sawExpiredOfferRestarted' =\n"
                    "          IF TrackWitnesses /\\ epPhase = \"pending_confirm\" /\\ pendingOfferExpired\n"
                    "          THEN TRUE ELSE sawExpiredOfferRestarted\n"
                    "    /\\ UNCHANGED <<reqVars, grantState, grantGroup, grantReqId, grantToken, grantKpRef,\n"
                    "                   pendingOfferValid, pendingOfferSlot, pendingOfferToken, netSibVars,",
                )
            ],
            "UsableReplaceRequiresMatchingGrant",
        ),
        (
            "restart-loses-local-token",
            [
                (
                    "Restart ==\n"
                    "    /\\ crashed\n"
                    "    /\\ crashed' = FALSE\n"
                    "    /\\ sawExhaustedRestart' =\n"
                    "          IF TrackWitnesses /\\ epPhase = \"exhausted\" THEN TRUE ELSE sawExhaustedRestart\n"
                    "    /\\ sawExpiredOfferRestarted' =\n"
                    "          IF TrackWitnesses /\\ epPhase = \"pending_confirm\" /\\ pendingOfferExpired\n"
                    "          THEN TRUE ELSE sawExpiredOfferRestarted\n"
                    "    /\\ UNCHANGED <<reqVars, grantVars, netSibVars,",
                    "Restart ==\n"
                    "    /\\ crashed\n"
                    "    /\\ crashed' = FALSE\n"
                    "    /\\ localStateToken' = 1\n"
                    "    /\\ sawExhaustedRestart' =\n"
                    "          IF TrackWitnesses /\\ epPhase = \"exhausted\" THEN TRUE ELSE sawExhaustedRestart\n"
                    "    /\\ sawExpiredOfferRestarted' =\n"
                    "          IF TrackWitnesses /\\ epPhase = \"pending_confirm\" /\\ pendingOfferExpired\n"
                    "          THEN TRUE ELSE sawExpiredOfferRestarted\n"
                    "    /\\ UNCHANGED <<copyState, reqEpoch, reqBranch, forkStatus, episode, attemptsUsed, epPhase, grantVars, netSibVars,",
                )
            ],
            "UsableReplaceRequiresMatchingGrant",
        ),
        (
            "racing-grants",
            [
                (
                    "IssueGrant(s) ==\n"
                    "    /\\ Live\n"
                    "    /\\ epPhase = \"probing\"\n"
                    "    /\\ settleClosed\n"
                    "    /\\ BestCandidate(s)\n"
                    "    /\\ ~(\\E other \\in Siblings : grantState[other] = \"live\")",
                    "IssueGrant(s) ==\n"
                    "    /\\ Live\n"
                    "    /\\ epPhase \\in {\"probing\", \"granted\"}\n"
                    "    /\\ settleClosed\n"
                    "    /\\ s \\in EligibleResponders\n"
                    "    /\\ grantState[s] # \"live\"",
                )
            ],
            "AtMostOneLiveGrant",
        ),
        (
            "duplicate-commit-same-coord",
            [
                (
                    "CoordinatorCommit(ep, s, tok) ==\n"
                    "    /\\ SibOnline(s)\n"
                    "    /\\ <<ep, s, tok>> \\in wireGrants\n"
                    "    /\\ <<ep, s>> \\notin committedRecovers\n"
                    "    /\\ ~SibConvergedWithProbe(s)\n"
                    "    /\\ sibHasLeaf[s]",
                    "CoordinatorCommit(ep, s, tok) ==\n"
                    "    /\\ SibOnline(s)\n"
                    "    /\\ <<ep, s, tok>> \\in wireGrants\n"
                    "    /\\ commitsInEp[ep] < 2\n"
                    "    /\\ ~SibConvergedWithProbe(s)\n"
                    "    /\\ sibHasLeaf[s]",
                )
            ],
            "AtMostOneLiveGrant",
        ),
        (
            "commit-when-converged",
            [
                (
                    "            IF SibConvergedWithProbe(s) THEN \"already_converged\"\n"
                    "            ELSE IF ~sibHasLeaf[s] THEN \"ineligible\"\n"
                    "            ELSE \"eligible\"",
                    "            IF ~sibHasLeaf[s] THEN \"ineligible\"\n"
                    "            ELSE \"eligible\"",
                ),
                (
                    "CoordinatorCommit(ep, s, tok) ==\n"
                    "    /\\ SibOnline(s)\n"
                    "    /\\ <<ep, s, tok>> \\in wireGrants\n"
                    "    /\\ <<ep, s>> \\notin committedRecovers\n"
                    "    /\\ ~SibConvergedWithProbe(s)\n"
                    "    /\\ sibHasLeaf[s]",
                    "CoordinatorCommit(ep, s, tok) ==\n"
                    "    /\\ SibOnline(s)\n"
                    "    /\\ <<ep, s, tok>> \\in wireGrants\n"
                    "    /\\ <<ep, s>> \\notin committedRecovers\n"
                    "    /\\ sibHasLeaf[s]",
                ),
            ],
            "NoCommitWhenConverged",
        ),
        (
            "auto-install-uncorroborated",
            [
                (
                    "CanAutoInstallUsable(s) == SibCorroborated(s) /\\ CleanFork",
                    "CanAutoInstallUsable(s) == CleanFork",
                )
            ],
            "AutoInstallRequiresCorroboratedAndCleanFork",
        ),
        (
            "auto-install-truncated",
            [
                (
                    "CleanFork == ~Truncated /\\ SiblingHistoryCovers /\\ ~HasMissingOwnMsgs",
                    "CleanFork == SiblingHistoryCovers /\\ ~HasMissingOwnMsgs",
                )
            ],
            "AutoInstallRequiresCorroboratedAndCleanFork",
        ),
        (
            "auto-install-history-gap",
            [
                (
                    "CleanFork == ~Truncated /\\ SiblingHistoryCovers /\\ ~HasMissingOwnMsgs",
                    "CleanFork == ~Truncated /\\ ~HasMissingOwnMsgs",
                )
            ],
            "AutoInstallRequiresCorroboratedAndCleanFork",
        ),
        (
            "auto-install-missing-own",
            [
                (
                    "CleanFork == ~Truncated /\\ SiblingHistoryCovers /\\ ~HasMissingOwnMsgs",
                    "CleanFork == ~Truncated /\\ SiblingHistoryCovers",
                )
            ],
            "AutoInstallRequiresCorroboratedAndCleanFork",
        ),
        (
            "commit-without-leaf-toctou",
            [
                (
                    "CoordinatorCommit(ep, s, tok) ==\n"
                    "    /\\ SibOnline(s)\n"
                    "    /\\ <<ep, s, tok>> \\in wireGrants\n"
                    "    /\\ <<ep, s>> \\notin committedRecovers\n"
                    "    /\\ ~SibConvergedWithProbe(s)\n"
                    "    /\\ sibHasLeaf[s]",
                    "CoordinatorCommit(ep, s, tok) ==\n"
                    "    /\\ SibOnline(s)\n"
                    "    /\\ <<ep, s, tok>> \\in wireGrants\n"
                    "    /\\ <<ep, s>> \\notin committedRecovers\n"
                    "    /\\ ~SibConvergedWithProbe(s)",
                )
            ],
            "NoResurrectRemovedLeaf",
        ),
        (
            "restart-rearms-budget",
            [
                (
                    "Restart ==\n"
                    "    /\\ crashed\n"
                    "    /\\ crashed' = FALSE\n"
                    "    /\\ sawExhaustedRestart' =\n"
                    "          IF TrackWitnesses /\\ epPhase = \"exhausted\" THEN TRUE ELSE sawExhaustedRestart\n"
                    "    /\\ sawExpiredOfferRestarted' =\n"
                    "          IF TrackWitnesses /\\ epPhase = \"pending_confirm\" /\\ pendingOfferExpired\n"
                    "          THEN TRUE ELSE sawExpiredOfferRestarted\n"
                    "    /\\ UNCHANGED <<reqVars, grantVars, netSibVars,",
                    "Restart ==\n"
                    "    /\\ crashed\n"
                    "    /\\ crashed' = FALSE\n"
                    "    /\\ attemptsUsed' = 0\n"
                    "    /\\ epPhase' = IF epPhase = \"exhausted\" THEN \"idle\" ELSE epPhase\n"
                    "    /\\ sawExhaustedRestart' =\n"
                    "          IF TrackWitnesses /\\ epPhase = \"exhausted\" THEN TRUE ELSE sawExhaustedRestart\n"
                    "    /\\ sawExpiredOfferRestarted' =\n"
                    "          IF TrackWitnesses /\\ epPhase = \"pending_confirm\" /\\ pendingOfferExpired\n"
                    "          THEN TRUE ELSE sawExpiredOfferRestarted\n"
                    "    /\\ UNCHANGED <<copyState, reqEpoch, reqBranch, localStateToken, forkStatus, episode, grantVars, netSibVars,",
                )
            ],
            "NoBudgetRearmOnRestart",
        ),
        (
            "crash-loses-grant",
            [
                (
                    "Crash ==\n"
                    "    /\\ Live\n"
                    "    /\\ ~crashUsed\n"
                    "    /\\ epPhase \\in {\"probing\", \"granted\", \"pending_confirm\", \"exhausted\"}\n"
                    "    /\\ crashed' = TRUE\n"
                    "    /\\ crashUsed' = TRUE\n"
                    "    /\\ sibProbeReply' = [s \\in Siblings |-> \"none\"]\n"
                    "    /\\ settleClosed' = FALSE\n"
                    "    /\\ sawCrashedInGranted' =\n"
                    "          IF TrackWitnesses /\\ epPhase = \"granted\" THEN TRUE ELSE sawCrashedInGranted\n"
                    "    /\\ UNCHANGED <<reqVars, grantVars, sibKind, sibHasLeaf, wireGrants,",
                    "Crash ==\n"
                    "    /\\ Live\n"
                    "    /\\ ~crashUsed\n"
                    "    /\\ epPhase \\in {\"probing\", \"granted\", \"pending_confirm\", \"exhausted\"}\n"
                    "    /\\ crashed' = TRUE\n"
                    "    /\\ crashUsed' = TRUE\n"
                    "    /\\ epPhase' = IF epPhase = \"granted\" THEN \"probing\" ELSE epPhase\n"
                    "    /\\ grantState' = IF epPhase = \"granted\" THEN [s \\in Siblings |-> \"none\"] ELSE grantState\n"
                    "    /\\ sibProbeReply' = [s \\in Siblings |-> \"none\"]\n"
                    "    /\\ settleClosed' = FALSE\n"
                    "    /\\ sawCrashedInGranted' =\n"
                    "          IF TrackWitnesses /\\ epPhase = \"granted\" THEN TRUE ELSE sawCrashedInGranted\n"
                    "    /\\ UNCHANGED <<copyState, reqEpoch, reqBranch, localStateToken, forkStatus, episode, attemptsUsed,\n"
                    "                   grantGroup, grantReqId, grantToken, grantKpRef,\n"
                    "                   pendingOfferValid, pendingOfferSlot, pendingOfferToken,\n"
                    "                   pendingOfferExpired,\n"
                    "                   sibKind, sibHasLeaf, wireGrants,",
                )
            ],
            "NoDuplicateGrantAfterCrash",
        ),
    ]

    for name, replacements, prop in safety_mutations:
        mutated = apply_replacements(model, replacements, name)
        config = (
            "CONSTANTS\n"
            "    FairRun = FALSE\n"
            "    TrackWitnesses = FALSE\n"
            "SPECIFICATION Spec\n"
            f"INVARIANT {prop}\n"
        )
        cases.append(("mutant-" + name, mutated, config, f"Invariant {prop} is violated.", True))

    liveness_mutations = [
        (
            "drop-commit-fairness",
            [
                (
                    "    /\\ WF_vars(AnyCoordinatorCommit)\n",
                    "",
                )
            ],
            "EventuallyHealsOrAwaitsConfirm",
        ),
        (
            "drop-stale-grant-retire-fairness",
            [
                (
                    "    /\\ WF_vars(AnyRetireStaleGrant)\n",
                    "",
                )
            ],
            "EventuallyHealsOrAwaitsConfirm",
        ),
        (
            "drop-stale-offer-retire-fairness",
            [
                (
                    "    /\\ WF_vars(RetireStalePendingOffer)\n",
                    "",
                )
            ],
            "StalePendingOfferEventuallyRetires",
        ),
        (
            "ignore-corroboration-ranking",
            [
                (
                    "BestCandidate(s) ==\n"
                    "    /\\ s \\in EligibleResponders\n"
                    "    /\\ IF CorrobResponders # {}\n"
                    "       THEN s \\in CorrobResponders /\\ (\\A other \\in CorrobResponders : s <= other)\n"
                    "       ELSE (\\A other \\in EligibleResponders : s <= other)",
                    "BestCandidate(s) ==\n"
                    "    /\\ s \\in EligibleResponders\n"
                    "    /\\ (\\A other \\in EligibleResponders : s <= other)",
                )
            ],
            "CleanCorroboratedEventuallyHeals",
        ),
    ]

    for name, replacements, prop in liveness_mutations:
        mutated = apply_replacements(model, replacements, name)
        config = (
            "CONSTANTS\n"
            "    FairRun = TRUE\n"
            "    TrackWitnesses = FALSE\n"
            "SPECIFICATION Spec\n"
            f"PROPERTY {prop}\n"
        )
        cases.append(("mutant-" + name, mutated, config, "Temporal properties were violated.", True))

    witnesses = [
        ("usable-auto-heal", "NoUsableAutoHeal"),
        ("two-sibling-race-single-winner", "NoTwoSibRaceHeal"),
        ("corroborated-beats-uncorroborated", "NoCorrobBeatUncorrob"),
        ("uncorroborated-pending-confirm", "NoUncorrobConfirm"),
        ("fork-local-pending-confirm", "NoForkLocalConfirm"),
        ("already-converged-spam", "NoAlreadyConvergedSpam"),
        ("461-held-on-usable", "No461HeldUsable"),
        ("461-installs-on-unrecoverable", "No461InstalledUnrecoverable"),
        ("461-installs-on-removed", "No461InstalledRemoved"),
        ("unrecoverable-479-fast-path", "NoUnrecoverable479FastPath"),
        ("branch-move-refuses-stale-then-heals", "NoBranchMoveRefuseThenHeal"),
        ("grant-expire-refuses-stale-then-heals", "NoExpireRefuseThenHeal"),
        ("toctou-leaf-removal-blocks-commit", "NoToctouLeafRefuse"),
        ("crash-during-granted-heals", "NoCrashGrantedHeal"),
        ("exhausted-survives-restart", "NoExhaustedRestart"),
        ("expired-offer-survives-restart", "NoExpiredOfferRetiredAfterRestart"),
        ("offline-sibling-still-heals", "NoOfflineSibStillHeals"),
    ]
    for name, prop in witnesses:
        config = (
            "CONSTANTS\n"
            "    FairRun = FALSE\n"
            "    TrackWitnesses = TRUE\n"
            "SPECIFICATION Spec\n"
            f"INVARIANT {prop}\n"
        )
        cases.append(("witness-" + name, model, config, f"Invariant {prop} is violated.", True))

    return cases


if __name__ == "__main__":
    run_suite(
        "SiblingRecovery",
        "Check bounded sibling device-group healing safety, liveness and sensitivity.",
        build_cases,
        default_timeout=600,
        extra_tlc_args=("-lncheck", "final"),
        temporal_cases={
            "unfair",
            "mutant-drop-commit-fairness",
            "mutant-drop-stale-grant-retire-fairness",
            "mutant-drop-stale-offer-retire-fairness",
            "mutant-ignore-corroboration-ranking",
        },
    )
