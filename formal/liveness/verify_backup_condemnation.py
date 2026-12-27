#!/usr/bin/env python3
"""Run pinned TLC on BackupCondemnation.tla and require named defects & witnesses."""

from pathlib import Path

from _tlc_runner import run_suite


def apply_replacements(source: str, replacements: list[tuple[str, str]], name: str) -> str:
    mutated = source
    for old, new in replacements:
        assert mutated.count(old) == 1, (name, mutated.count(old), old)
        mutated = mutated.replace(old, new, 1)
    return mutated


def build_cases(worktree: Path, model: str) -> list[tuple]:
    fair_cfg = (worktree / "formal/liveness/BackupCondemnation.fair.cfg").read_text()
    unfair_cfg = (worktree / "formal/liveness/BackupCondemnation.unfair.cfg").read_text()

    cases = [
        ("positive", model, fair_cfg, "Model checking completed. No error has been found.", False),
        ("unfair", model, unfair_cfg, "Temporal properties were violated.", True),
    ]

    safety_mutations = [
        (
            "delete-listed-blob",
            [
                (
                    "DeleteCondemnedBlobSuccess(b) ==\n"
                    "    /\\ Live\n"
                    "    /\\ passState = \"fetched_deleting\"\n"
                    "    /\\ condemned[b] = \"pending\"\n"
                    "    /\\ condemnedKey[b] = passKey\n"
                    "    /\\ graceElapsed[b]\n"
                    "    /\\ b \\notin passObservedListed\n"
                    "    /\\ ~signerStopped",
                    "DeleteCondemnedBlobSuccess(b) ==\n"
                    "    /\\ Live\n"
                    "    /\\ passState = \"fetched_deleting\"\n"
                    "    /\\ condemned[b] = \"pending\"\n"
                    "    /\\ condemnedKey[b] = passKey\n"
                    "    /\\ graceElapsed[b]\n"
                    "    /\\ ~signerStopped",
                )
            ],
            "NoDeleteWhileListed",
        ),
        (
            "partial-discovery-allows-writer",
            [
                (
                    "FetchPointerPartialRefused ==\n"
                    "    /\\ Live\n"
                    "    /\\ passState = \"prepared\"\n"
                    "    /\\ relaysPartial\n"
                    "    /\\ passState' = \"idle\"\n"
                    "    /\\ passKey' = 0\n"
                    "    /\\ passWriter' = 0\n"
                    "    /\\ passDiscoveryComplete' = FALSE\n"
                    "    /\\ passObservedListed' = {}\n"
                    "    /\\ passReplaces' = 0",
                    "FetchPointerPartialRefused ==\n"
                    "    /\\ Live\n"
                    "    /\\ passState = \"prepared\"\n"
                    "    /\\ relaysPartial\n"
                    "    /\\ passState' = \"fetched_deleting\"\n"
                    "    /\\ passKey' = passKey\n"
                    "    /\\ passWriter' = passWriter\n"
                    "    /\\ passDiscoveryComplete' = FALSE\n"
                    "    /\\ passObservedListed' = {}\n"
                    "    /\\ passReplaces' = 0",
                )
            ],
            "NoDeleteWhileListed",
        ),
        (
            "resurrect-deleted-backup",
            [
                (
                    "WriteBackupUploadBlob ==\n"
                    "    /\\ Live\n"
                    "    /\\ passState = \"fetched_ready\"\n"
                    "    /\\ passKey = 1\n"
                    "    /\\ passWriter = 1\n"
                    "    /\\ runState = \"none\"\n"
                    "    /\\ blobState[2] = \"absent\"",
                    "WriteBackupUploadBlob ==\n"
                    "    /\\ Live\n"
                    "    /\\ passState = \"fetched_ready\"\n"
                    "    /\\ passKey = 1\n"
                    "    /\\ passWriter = 1\n"
                    "    /\\ runState = \"none\"\n"
                    "    /\\ blobState[2] \\in {\"absent\", \"deleted\"}",
                )
            ],
            "CondemnedBackupNeverResurrects",
        ),
        (
            "delete-before-grace",
            [
                (
                    "DeleteCondemnedBlobSuccess(b) ==\n"
                    "    /\\ Live\n"
                    "    /\\ passState = \"fetched_deleting\"\n"
                    "    /\\ condemned[b] = \"pending\"\n"
                    "    /\\ condemnedKey[b] = passKey\n"
                    "    /\\ graceElapsed[b]\n"
                    "    /\\ b \\notin passObservedListed\n"
                    "    /\\ ~signerStopped",
                    "DeleteCondemnedBlobSuccess(b) ==\n"
                    "    /\\ Live\n"
                    "    /\\ passState = \"fetched_deleting\"\n"
                    "    /\\ condemned[b] = \"pending\"\n"
                    "    /\\ condemnedKey[b] = passKey\n"
                    "    /\\ b \\notin passObservedListed\n"
                    "    /\\ ~signerStopped",
                )
            ],
            "NoDeleteBeforeGrace",
        ),
        (
            "cross-key-delete",
            [
                (
                    "               ELSE IF condemned[b] = \"pending\" /\\ condemnedKey[b] # activeKey\n"
                    "                    THEN \"forgotten\"\n"
                    "                    ELSE condemned[b]]",
                    "               ELSE condemned[b]]",
                ),
                (
                    "DeleteCondemnedBlobSuccess(b) ==\n"
                    "    /\\ Live\n"
                    "    /\\ passState = \"fetched_deleting\"\n"
                    "    /\\ condemned[b] = \"pending\"\n"
                    "    /\\ condemnedKey[b] = passKey\n"
                    "    /\\ graceElapsed[b]",
                    "DeleteCondemnedBlobSuccess(b) ==\n"
                    "    /\\ Live\n"
                    "    /\\ passState = \"fetched_deleting\"\n"
                    "    /\\ condemned[b] = \"pending\"\n"
                    "    /\\ graceElapsed[b]",
                ),
            ],
            "NoCrossKeyDelete",
        ),
        (
            "publish-after-key-or-role-change",
            [
                (
                    "FinishPassPublishSuccess ==\n"
                    "    /\\ Live\n"
                    "    /\\ passState = \"pending_publish\"\n"
                    "    /\\ passKey = activeKey\n"
                    "    /\\ passWriter = writer",
                    "FinishPassPublishSuccess ==\n"
                    "    /\\ Live\n"
                    "    /\\ passState = \"pending_publish\"",
                )
            ],
            "NoPublishAfterRoleOrKeyChange",
        ),
        (
            "takeover-before-quiet-week",
            [
                (
                    "TakeOverQuietWriter ==\n"
                    "    /\\ Live\n"
                    "    /\\ writer = 1\n"
                    "    /\\ seenWriter = 1\n"
                    "    /\\ quietWeekElapsed",
                    "TakeOverQuietWriter ==\n"
                    "    /\\ Live\n"
                    "    /\\ writer = 1\n"
                    "    /\\ seenWriter = 1",
                )
            ],
            "TakeoverRequiresGoneOrQuietWeek",
        ),
        (
            "forget-skipped-delete-past-week",
            [
                (
                    "ExpireCondemnedBlobAfterWeek(b) ==\n"
                    "    /\\ Live\n"
                    "    /\\ passState = \"fetched_deleting\"\n"
                    "    /\\ condemned[b] = \"pending\"\n"
                    "    /\\ condemnedKey[b] = passKey\n"
                    "    /\\ graceElapsed[b]\n"
                    "    /\\ b \\notin passObservedListed\n"
                    "    /\\ ~signerStopped\n"
                    "    /\\ deleteWindowElapsed[b]",
                    "ExpireCondemnedBlobAfterWeek(b) ==\n"
                    "    /\\ Live\n"
                    "    /\\ passState = \"fetched_deleting\"\n"
                    "    /\\ condemned[b] = \"pending\"\n"
                    "    /\\ condemnedKey[b] = passKey\n"
                    "    /\\ graceElapsed[b]\n"
                    "    /\\ b \\notin passObservedListed\n"
                    "    /\\ deleteWindowElapsed[b]",
                )
            ],
            "SkippedDeletePreservedPastWindow",
        ),
        (
            "restore-imports-non-member",
            [
                (
                    "FinishRestoreBlobImport ==\n"
                    "    /\\ Live\n"
                    "    /\\ restorePhase = \"restoring\"\n"
                    "    /\\ memberActive",
                    "FinishRestoreBlobImport ==\n"
                    "    /\\ Live\n"
                    "    /\\ restorePhase = \"restoring\"",
                )
            ],
            "NoImportWithoutCurrentMembership",
        ),
        (
            "partial-discovery-prunes-catalog",
            [
                (
                    "FinishRestoreDiscoveryPartialWithPointer ==\n"
                    "    /\\ Live\n"
                    "    /\\ restorePhase = \"discovering\"\n"
                    "    /\\ relaysPartial\n"
                    "    /\\ restoreDiscoveryComplete' = FALSE\n"
                    "    /\\ restoreCatalog' = restoreCatalog",
                    "FinishRestoreDiscoveryPartialWithPointer ==\n"
                    "    /\\ Live\n"
                    "    /\\ restorePhase = \"discovering\"\n"
                    "    /\\ relaysPartial\n"
                    "    /\\ restoreDiscoveryComplete' = FALSE\n"
                    "    /\\ restoreCatalog' = {}",
                )
            ],
            "NoCatalogPruneOnPartialDiscovery",
        ),
        (
            "restore-leaks-secrets-on-finish",
            [
                (
                    "FinishRestoreBlobImport ==\n"
                    "    /\\ Live\n"
                    "    /\\ restorePhase = \"restoring\"\n"
                    "    /\\ memberActive\n"
                    "    /\\ restorePhase' = IF restoreDiscoveryComplete /\\ ~restoreSkipped THEN \"complete\" ELSE \"partial\"\n"
                    "    /\\ restoreSecretsHeld' = FALSE",
                    "FinishRestoreBlobImport ==\n"
                    "    /\\ Live\n"
                    "    /\\ restorePhase = \"restoring\"\n"
                    "    /\\ memberActive\n"
                    "    /\\ restorePhase' = IF restoreDiscoveryComplete /\\ ~restoreSkipped THEN \"complete\" ELSE \"partial\"\n"
                    "    /\\ restoreSecretsHeld' = restoreSecretsHeld",
                )
            ],
            "RestoreSecretsClearedWhenInactive",
        ),
        (
            "partial-discovery-claims-complete",
            [
                (
                    "    /\\ restorePhase' = IF restoreDiscoveryComplete /\\ ~restoreSkipped THEN \"complete\" ELSE \"partial\"",
                    "    /\\ restorePhase' = \"complete\"",
                )
            ],
            "PartialDiscoveryNeverComplete",
        ),
    ]
    for name, replacements, prop in safety_mutations:
        config = f"CONSTANT FairRun = FALSE\nSPECIFICATION Spec\nINVARIANT {prop}\n"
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
            "no-quiet-takeover-liveness",
            [
                (
                    "    /\\ WF_vars(TakeOverQuietWriter)\n",
                    "",
                )
            ],
            "QuietWriterEventuallyTakenOverOrRefreshed",
        ),
        (
            "no-condemned-delete-liveness",
            [
                (
                    "        /\\ WF_vars(DeleteCondemnedBlobSuccess(b) \\/ ExpireCondemnedBlobAfterWeek(b))\n",
                    "",
                )
            ],
            "CondemnedEventuallySettles",
        ),
    ]
    for name, replacements, prop in liveness_mutations:
        config = f"CONSTANT FairRun = TRUE\nSPECIFICATION Spec\nPROPERTY {prop}\n"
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
        ("replacement-and-condemned-delete", "NoReplacementAndCondemnedDelete"),
        ("re-listed-not-deleted", "NoReListedNotDeleted"),
        ("partial-blocked-writer", "NoPartialBlockedWriter"),
        ("signer-stopped-kept-past-week", "NoSignerStoppedKeptPastWeek"),
        ("mid-pass-key-rotation-abandon", "NoMidPassKeyRotationAbandon"),
        ("gone-takeover", "NoGoneTakeover"),
        ("quiet-week-takeover", "NoQuietWeekTakeover"),
        ("restore-partial-catalog-kept", "NoRestorePartialCatalogKept"),
        ("restore-skipped-lost-member", "NoRestoreSkippedLostMember"),
        ("headless-crash-abandon", "NoHeadlessCrashAbandon"),
    ]:
        cases.append(
            (
                "witness-" + name,
                model,
                f"CONSTANT FairRun = FALSE\nSPECIFICATION Spec\nINVARIANT {prop}\n",
                f"Invariant {prop} is violated.",
                True,
            )
        )
    return cases


if __name__ == "__main__":
    run_suite(
        "BackupCondemnation",
        "Check BackupCondemnation safety, liveness, defect mutants, and witnesses.",
        build_cases,
        default_timeout=600,
        extra_tlc_args=("-lncheck", "final"),
        temporal_cases={
            "unfair",
            "mutant-no-quiet-takeover-liveness",
            "mutant-no-condemned-delete-liveness",
        },
    )
