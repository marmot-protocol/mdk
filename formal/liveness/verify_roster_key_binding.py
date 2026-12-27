#!/usr/bin/env python3
"""Run pinned TLC on RosterKeyBinding.tla and require named defects & witnesses."""

from pathlib import Path

from _tlc_runner import run_suite


def apply_replacements(source: str, replacements: list[tuple[str, str]], name: str) -> str:
    mutated = source
    for old, new in replacements:
        assert mutated.count(old) == 1, (name, mutated.count(old), old)
        mutated = mutated.replace(old, new, 1)
    return mutated


def build_cases(worktree: Path, model: str) -> list[tuple]:
    fair_cfg = (worktree / "formal/liveness/RosterKeyBinding.fair.cfg").read_text()
    unfair_cfg = (worktree / "formal/liveness/RosterKeyBinding.unfair.cfg").read_text()

    cases = [
        ("positive", model, fair_cfg, "Model checking completed. No error has been found.", False),
        ("unfair", model, unfair_cfg, "Temporal properties were violated.", True),
    ]

    safety_mutations = [
        (
            "add-leaf-without-inline-entry",
            [
                (
                    "    /\\ leaf2' = 2\n    /\\ roster2' = 2\n    /\\ bound2' = 2",
                    "    /\\ leaf2' = 2\n    /\\ roster2' = 0\n    /\\ bound2' = 2",
                )
            ],
            "LeafKeyMatchesRoster",
        ),
        (
            "standalone-set-new-slot",
            [
                (
                    "StandaloneSetDeviceExisting ==\n"
                    "    /\\ Live\n"
                    "    /\\ roster2 # 0\n"
                    "    /\\ ~storedRemoved\n"
                    "    /\\ ~accountUnlinked\n"
                    "    /\\ roster2' = roster2",
                    "StandaloneSetDeviceExisting ==\n"
                    "    /\\ Live\n"
                    "    /\\ roster2 = 0\n"
                    "    /\\ ~storedRemoved\n"
                    "    /\\ ~accountUnlinked\n"
                    "    /\\ roster2' = 2",
                )
            ],
            "LeafKeyMatchesRoster",
        ),
        (
            "remove-entry-keeps-leaf",
            [
                (
                    "CommitRemoveInlineAsUnlink ==\n"
                    "    /\\ Live\n"
                    "    /\\ trustedGroup = \"orig\"\n"
                    "    /\\ leaf2 = 2\n"
                    "    /\\ roster2 = 2\n"
                    "    /\\ ~storedRemoved\n"
                    "    /\\ ~accountUnlinked\n"
                    "    /\\ leaf2' = 0\n"
                    "    /\\ roster2' = 0",
                    "CommitRemoveInlineAsUnlink ==\n"
                    "    /\\ Live\n"
                    "    /\\ trustedGroup = \"orig\"\n"
                    "    /\\ leaf2 = 2\n"
                    "    /\\ roster2 = 2\n"
                    "    /\\ ~storedRemoved\n"
                    "    /\\ ~accountUnlinked\n"
                    "    /\\ leaf2' = leaf2\n"
                    "    /\\ roster2' = 0",
                )
            ],
            "LeafKeyMatchesRoster",
        ),
        (
            "mutate-leaf-key",
            [
                (
                    "CommitLeafUpdate ==\n"
                    "    /\\ Live\n"
                    "    /\\ leaf2 # 0\n"
                    "    /\\ ~storedRemoved\n"
                    "    /\\ ~accountUnlinked\n"
                    "    /\\ leaf2' = leaf2",
                    "CommitLeafUpdate ==\n"
                    "    /\\ Live\n"
                    "    /\\ leaf2 # 0\n"
                    "    /\\ ~storedRemoved\n"
                    "    /\\ ~accountUnlinked\n"
                    "    /\\ leaf2' = 1",
                )
            ],
            "SlotKeyImmutable",
        ),
        (
            "mutate-roster-key",
            [
                (
                    "StandaloneSetDeviceExisting ==\n"
                    "    /\\ Live\n"
                    "    /\\ roster2 # 0\n"
                    "    /\\ ~storedRemoved\n"
                    "    /\\ ~accountUnlinked\n"
                    "    /\\ roster2' = roster2",
                    "StandaloneSetDeviceExisting ==\n"
                    "    /\\ Live\n"
                    "    /\\ roster2 # 0\n"
                    "    /\\ ~storedRemoved\n"
                    "    /\\ ~accountUnlinked\n"
                    "    /\\ roster2' = 1",
                )
            ],
            "SlotKeyImmutable",
        ),
        (
            "not-me-record-attaches-key",
            [
                (
                    "CommitSetRejectedNotMe ==\n"
                    "    /\\ Live\n"
                    "    /\\ leaf2 = 0\n"
                    "    /\\ roster2 = 0\n"
                    "    /\\ bound2 = 0\n"
                    "    /\\ rejected2Reason = \"none\"\n"
                    "    /\\ rejected2Reason' = \"not_me\"\n"
                    "    /\\ rejected2Key' = 0",
                    "CommitSetRejectedNotMe ==\n"
                    "    /\\ Live\n"
                    "    /\\ leaf2 = 0\n"
                    "    /\\ roster2 = 0\n"
                    "    /\\ bound2 = 0\n"
                    "    /\\ rejected2Reason = \"none\"\n"
                    "    /\\ rejected2Reason' = \"not_me\"\n"
                    "    /\\ rejected2Key' = 1",
                )
            ],
            "RemovedRecordPreservesSlotKey",
        ),
        (
            "removed-record-foreign-key",
            [
                (
                    "CommitRefreshRemovedRecord ==\n"
                    "    /\\ Live\n"
                    "    /\\ rejected2Reason = \"removed\"\n"
                    "    /\\ rejected2Key = 2\n"
                    "    /\\ rejected2Key' = rejected2Key",
                    "CommitRefreshRemovedRecord ==\n"
                    "    /\\ Live\n"
                    "    /\\ rejected2Reason = \"removed\"\n"
                    "    /\\ rejected2Key = 2\n"
                    "    /\\ rejected2Key' = 1",
                )
            ],
            "RemovedRecordPreservesSlotKey",
        ),
        (
            "move-cuts-trust-on-join",
            [
                (
                    "JoinDestMove ==\n"
                    "    /\\ Live\n"
                    "    /\\ ~RealUnlinked\n"
                    "    /\\ movePhase = \"waiting\"\n"
                    "    /\\ movePhase' = \"joined\"\n"
                    "    /\\ trustedGroup' = trustedGroup",
                    "JoinDestMove ==\n"
                    "    /\\ Live\n"
                    "    /\\ ~RealUnlinked\n"
                    "    /\\ movePhase = \"waiting\"\n"
                    "    /\\ movePhase' = \"joined\"\n"
                    "    /\\ trustedGroup' = \"dest\"",
                )
            ],
            "MoveTrustCutRequiresMade",
        ),
        (
            "move-made-without-first-commit",
            [
                (
                    "CommitMoveMade ==\n"
                    "    /\\ Live\n"
                    "    /\\ ~RealUnlinked\n"
                    "    /\\ movePhase = \"joined\"\n"
                    "    /\\ destFirstCommit",
                    "CommitMoveMade ==\n"
                    "    /\\ Live\n"
                    "    /\\ ~RealUnlinked\n"
                    "    /\\ movePhase = \"joined\"",
                )
            ],
            "MoveMadeRequiresFirstCommit",
        ),
        (
            "move-carries-foreign-key",
            [
                (
                    "CarryRejectionToDest ==\n"
                    "    /\\ Live\n"
                    "    /\\ ~RealUnlinked\n"
                    "    /\\ movePhase \\in {\"made\", \"finished\"}\n"
                    "    /\\ trustedGroup = \"dest\"\n"
                    "    /\\ ~destCarriedRejected\n"
                    "    /\\ destCarriedRejected' = TRUE\n"
                    "    /\\ destCarriedKey' = 0",
                    "CarryRejectionToDest ==\n"
                    "    /\\ Live\n"
                    "    /\\ ~RealUnlinked\n"
                    "    /\\ movePhase \\in {\"made\", \"finished\"}\n"
                    "    /\\ trustedGroup = \"dest\"\n"
                    "    /\\ ~destCarriedRejected\n"
                    "    /\\ destCarriedRejected' = TRUE\n"
                    "    /\\ destCarriedKey' = OrigRemovedKey",
                )
            ],
            "CarriedRejectionStripsForeignKey",
        ),
        (
            "publish-ignores-stop",
            [
                (
                    "AttemptOrdinaryPublish ==\n"
                    "    /\\ Live\n"
                    "    /\\ gateChecked\n"
                    "    /\\ ~gateStop",
                    "AttemptOrdinaryPublish ==\n"
                    "    /\\ Live\n"
                    "    /\\ gateChecked",
                )
            ],
            "NoOrdinaryPublishAfterUnlink",
        ),
        (
            "sign-out-step-lifts-shared-stop",
            [
                (
                    "BeginSignOutStep ==\n"
                    "    /\\ Live\n"
                    "    /\\ gateChecked\n"
                    "    /\\ gateStop\n"
                    "    /\\ ~signOutStepActive\n"
                    "    /\\ signOutStepActive' = TRUE\n"
                    "    /\\ gateStop' = gateStop",
                    "BeginSignOutStep ==\n"
                    "    /\\ Live\n"
                    "    /\\ gateChecked\n"
                    "    /\\ gateStop\n"
                    "    /\\ ~signOutStepActive\n"
                    "    /\\ signOutStepActive' = TRUE\n"
                    "    /\\ gateStop' = FALSE",
                )
            ],
            "NoOrdinaryPublishAfterUnlink",
        ),
        (
            "ordinary-publish-inherits-sign-out-bypass",
            [
                (
                    "AttemptOrdinaryPublish ==\n"
                    "    /\\ Live\n"
                    "    /\\ gateChecked\n"
                    "    /\\ ~gateStop",
                    "AttemptOrdinaryPublish ==\n"
                    "    /\\ Live\n"
                    "    /\\ gateChecked\n"
                    "    /\\ (~gateStop \\/ signOutStepActive)",
                )
            ],
            "NoOrdinaryPublishAfterUnlink",
        ),
        (
            "restart-ignores-stored-removal",
            [
                (
                    "       ELSE IF accountUnlinked \\/ storedRemoved\n"
                    "            THEN /\\ gateExplicitStop' = TRUE",
                    "       ELSE IF accountUnlinked\n"
                    "            THEN /\\ gateExplicitStop' = TRUE",
                )
            ],
            "NoOrdinaryPublishAfterUnlink",
        ),
        (
            "transient-error-fails-open",
            [
                (
                    "    /\\ IF transientStorageErr\n"
                    "       THEN /\\ gatePendingRecheck' = TRUE\n"
                    "            /\\ gateStop' = TRUE",
                    "    /\\ IF transientStorageErr\n"
                    "       THEN /\\ gatePendingRecheck' = TRUE\n"
                    "            /\\ gateStop' = FALSE",
                )
            ],
            "TransientErrorFailsClosed",
        ),
        (
            "lift-stop-clears-real-unlink",
            [
                (
                    "LiftFailedLinkPublishStop ==\n"
                    "    /\\ Live\n"
                    "    /\\ IsFailedLinkUndo",
                    "LiftFailedLinkPublishStop ==\n"
                    "    /\\ Live\n"
                    "    /\\ (storedRemoved \\/ accountUnlinked)",
                )
            ],
            "FailedLinkUndoNeverLiftsRealUnlink",
        ),
        (
            "dest-undo-after-made-lifts-stop",
            [
                (
                    "LiftFailedLinkPublishStop ==\n"
                    "    /\\ Live\n"
                    "    /\\ IsFailedLinkUndo",
                    "LiftFailedLinkPublishStop ==\n"
                    "    /\\ Live\n"
                    "    /\\ storedRemoved /\\ rejected2Reason = \"none\" /\\ ~accountUnlinked",
                )
            ],
            "FailedLinkUndoNeverLiftsRealUnlink",
        ),
    ]
    for name, replacements, prop in safety_mutations:
        config = (
            "CONSTANTS\n"
            "    FairRun = FALSE\n"
            "    TrackWitnesses = FALSE\n"
            "SPECIFICATION Spec\n"
            f"INVARIANT {prop}\n"
        )
        cases.append(
            (
                "mutant-" + name,
                apply_replacements(model, replacements, name),
                config,
                f"Invariant {prop} is violated.",
                True,
            )
        )

    liveness_mutations = [
        (
            "transient-gate-no-recheck-liveness",
            [
                (
                    "    /\\ WF_vars(RetryGatePublish)\n"
                    "    /\\ WF_vars(NoteNoStoredRemovalLive)\n",
                    "",
                )
            ],
            "TransientGateEventuallyResolves",
        ),
        (
            "move-no-cleanup-liveness",
            [
                (
                    "    /\\ WF_vars(FinishMoveCleanup)\n",
                    "",
                )
            ],
            "MoveEventuallyResolves",
        ),
        (
            "move-no-carry-liveness",
            [
                (
                    "    /\\ WF_vars(CarryRejectionToDest)\n",
                    "",
                )
            ],
            "MoveCarryEventuallySettles",
        ),
    ]
    for name, replacements, prop in liveness_mutations:
        config = (
            "CONSTANTS\n"
            "    FairRun = TRUE\n"
            "    TrackWitnesses = FALSE\n"
            "SPECIFICATION Spec\n"
            f"PROPERTY {prop}\n"
        )
        cases.append(
            (
                "mutant-" + name,
                apply_replacements(model, replacements, name),
                config,
                "Temporal properties were violated.",
                True,
            )
        )

    for name, prop in [
        ("inline-add-and-remove", "NoInlineAddAndRemove"),
        ("move-made-and-finished", "NoMoveMadeAndFinished"),
        ("finished-with-pending-carry", "NoFinishedWithPendingCarry"),
        ("move-failed-keeps-orig", "NoMoveFailedKeepsOrig"),
        ("crash-between-removal-and-mark", "NoCrashBetweenRemovalAndMark"),
        ("transient-error-recovery", "NoTransientErrorRecovery"),
        ("sign-out-step-publish", "NoSignOutStepPublish"),
        ("failed-link-undo-lifted", "NoFailedLinkUndoLifted"),
        ("dest-undo-after-made-unlinked", "NoDestUndoAfterMadeUnlinked"),
    ]:
        cases.append(
            (
                "witness-" + name,
                model,
                (
                    "CONSTANTS\n"
                    "    FairRun = FALSE\n"
                    "    TrackWitnesses = TRUE\n"
                    "SPECIFICATION Spec\n"
                    f"INVARIANT {prop}\n"
                ),
                f"Invariant {prop} is violated.",
                True,
            )
        )
    return cases


if __name__ == "__main__":
    run_suite(
        "RosterKeyBinding",
        "Check RosterKeyBinding safety, liveness, defect mutants, and witnesses.",
        build_cases,
        default_timeout=600,
        extra_tlc_args=("-lncheck", "final"),
        temporal_cases={
            "unfair",
            "mutant-transient-gate-no-recheck-liveness",
            "mutant-move-no-cleanup-liveness",
            "mutant-move-no-carry-liveness",
        },
    )
