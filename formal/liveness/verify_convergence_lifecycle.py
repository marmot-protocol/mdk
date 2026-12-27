#!/usr/bin/env python3
"""Run pinned TLC on ConvergenceLifecycle.tla and require named defects & witnesses."""

from pathlib import Path

from _tlc_runner import run_suite


def build_cases(worktree: Path, model: str) -> list[tuple]:
    fair_cfg = (worktree / "formal/liveness/ConvergenceLifecycle.fair.cfg").read_text()
    reinit_losing_cfg = (worktree / "formal/liveness/ConvergenceLifecycle.reinit-losing.cfg").read_text()
    unfair_cfg = (worktree / "formal/liveness/ConvergenceLifecycle.unfair.cfg").read_text()

    cases = [
        ("positive", model, fair_cfg, "Model checking completed. No error has been found.", False),
        ("positive-reinit-losing", model, reinit_losing_cfg, "Model checking completed. No error has been found.", False),
        ("unfair", model, unfair_cfg, "Temporal properties were violated.", True),
    ]

    def extract_constants_spec(cfg: str, *, fair_run: bool | None = None) -> str:
        marker = "\nSPECIFICATION Spec\n"
        idx = cfg.find(marker)
        assert idx != -1, "missing SPECIFICATION Spec header in .cfg"
        block = cfg[: idx + len(marker)]
        if fair_run is not None:
            target = "FairRun = TRUE" if fair_run else "FairRun = FALSE"
            other = "FairRun = FALSE" if fair_run else "FairRun = TRUE"
            if other in block:
                block = block.replace(other, target, 1)
            assert target in block, f"missing {target} in extracted CONSTANTS block"
        return block

    CONSTANTS_BLOCK = extract_constants_spec(unfair_cfg)
    REINIT_LOSING_CONSTANTS_BLOCK = extract_constants_spec(reinit_losing_cfg, fair_run=False)
    FAIR_CONSTANTS_BLOCK = extract_constants_spec(fair_cfg)

    def apply_replacements(source: str, replacements: list[tuple[str, str]], name: str) -> str:
        mutated = source
        for old, new in replacements:
            assert mutated.count(old) == 1, (name, mutated.count(old), old)
            mutated = mutated.replace(old, new, 1)
        return mutated


    safety_mutations = [
        (
            "skip-rehydrate-on-restart",
            [
                (
                    "    /\\ stagedRevision' = IF phase = \"frozen\" THEN frozenRevision ELSE stagedRevision",
                    "    /\\ stagedRevision' = stagedRevision",
                )
            ],
            "FrozenRevisionPartitioned",
        ),
        (
            "settle-without-synced-history",
            [
                (
                    "FreezePass ==\n"
                    "    /\\ ~crashed /\\ resourceAvailable /\\ ~removed /\\ ~Reinitialized\n"
                    "    /\\ historySynced /\\ phase = \"collecting\" /\\ (~inputOpen \\/ cutoffDue)",
                    "FreezePass ==\n"
                    "    /\\ ~crashed /\\ resourceAvailable /\\ ~removed /\\ ~Reinitialized\n"
                    "    /\\ phase = \"collecting\" /\\ (~inputOpen \\/ cutoffDue)",
                ),
                (
                    "SettlePass ==\n"
                    "    /\\ ~crashed /\\ resourceAvailable /\\ ~removed /\\ ~Reinitialized\n"
                    "    /\\ phase = \"frozen\" /\\ ~passParked\n"
                    "    /\\ frozenRevision = revision /\\ stagedRevision = frozenRevision /\\ historySynced",
                    "SettlePass ==\n"
                    "    /\\ ~crashed /\\ resourceAvailable /\\ ~removed /\\ ~Reinitialized\n"
                    "    /\\ phase = \"frozen\" /\\ ~passParked\n"
                    "    /\\ frozenRevision = revision /\\ stagedRevision = frozenRevision",
                ),
            ],
            "SettledHistoriesEqual",
            CONSTANTS_BLOCK,
        ),
        (
            "park-before-budget",
            [
                (
                    "          /\\ passParked' = (nextFailures >= MaxPassFailures)",
                    "          /\\ passParked' = (nextFailures >= 1)",
                )
            ],
            "ParkedPassRequiresBudget",
        ),
        (
            "omit-backward-clock-cutoff",
            [
                (
                    "RestartWithBackwardClock ==\n"
                    "    /\\ crashed /\\ phase = \"collecting\"\n"
                    "    /\\ crashed' = FALSE\n"
                    "    /\\ cutoffDue' = TRUE",
                    "RestartWithBackwardClock ==\n"
                    "    /\\ crashed /\\ phase = \"collecting\"\n"
                    "    /\\ crashed' = FALSE\n"
                    "    /\\ cutoffDue' = cutoffDue",
                )
            ],
            "BackwardClockFailsClosed",
        ),
        (
            "allow-extra-reissue",
            [
                (
                    "    /\\ IF reissueAttempts < MaxOwnCommitReissues",
                    "    /\\ IF reissueAttempts <= MaxOwnCommitReissues",
                )
            ],
            "OwnCommitReissueBounded",
        ),
        (
            "drop-self-remove-wake-on-settle",
            [
                (
                    "SettlePass ==\n"
                    "    /\\ ~crashed /\\ resourceAvailable /\\ ~removed /\\ ~Reinitialized\n"
                    "    /\\ phase = \"frozen\" /\\ ~passParked\n"
                    "    /\\ frozenRevision = revision /\\ stagedRevision = frozenRevision /\\ historySynced\n"
                    "    /\\ phase' = \"settled\"\n"
                    "    /\\ adminApplied' = (adminApplied \\/ adminPending)\n"
                    "    /\\ adminPending' = FALSE\n"
                    "    /\\ joiner' = IF joiner = \"pending_losing\" THEN \"stranded\" ELSE joiner\n"
                    "    /\\ selfRemoveWakeArmed' = IF leavePending THEN TRUE ELSE selfRemoveWakeArmed",
                    "SettlePass ==\n"
                    "    /\\ ~crashed /\\ resourceAvailable /\\ ~removed /\\ ~Reinitialized\n"
                    "    /\\ phase = \"frozen\" /\\ ~passParked\n"
                    "    /\\ frozenRevision = revision /\\ stagedRevision = frozenRevision /\\ historySynced\n"
                    "    /\\ phase' = \"settled\"\n"
                    "    /\\ adminApplied' = (adminApplied \\/ adminPending)\n"
                    "    /\\ adminPending' = FALSE\n"
                    "    /\\ joiner' = IF joiner = \"pending_losing\" THEN \"stranded\" ELSE joiner\n"
                    "    /\\ selfRemoveWakeArmed' = selfRemoveWakeArmed",
                )
            ],
            "SelfRemoveWakePreserved",
            CONSTANTS_BLOCK,
        ),
        (
            "allow-direct-removal-while-frozen",
            [
                (
                    "RealizeDirectRemoval ==\n"
                    "    /\\ ~crashed /\\ resourceAvailable /\\ ~removed /\\ ~Reinitialized /\\ ~removalOccurred /\\ phase = \"collecting\"",
                    "RealizeDirectRemoval ==\n"
                    "    /\\ ~crashed /\\ resourceAvailable /\\ ~removed /\\ ~Reinitialized /\\ ~removalOccurred /\\ phase \\in {\"collecting\", \"frozen\"}",
                )
            ],
            "NoFrozenPassWhileRemoved",
            CONSTANTS_BLOCK,
        ),
        (
            "allow-reinit-reissue",
            [
                (
                    "    /\\ IF reissueAttempts < MaxOwnCommitReissues",
                    "    /\\ IF reissueAttempts <= MaxOwnCommitReissues",
                )
            ],
            "OwnCommitReissueBounded",
            REINIT_LOSING_CONSTANTS_BLOCK,
        ),
        (
            "keep-frozen-pass-on-reinit",
            [
                (
                    "SettleReInitPass ==\n"
                    "    /\\ ~crashed /\\ resourceAvailable /\\ ~removed /\\ ~Reinitialized\n"
                    "    /\\ phase = \"frozen\" /\\ ~passParked\n"
                    "    /\\ frozenRevision = revision /\\ stagedRevision = frozenRevision /\\ historySynced\n"
                    "    /\\ adminPending /\\ ~adminApplied\n"
                    "    /\\ phase' = \"settled\"\n"
                    "    /\\ reinitPhase' = \"tombstone\"",
                    "SettleReInitPass ==\n"
                    "    /\\ ~crashed /\\ resourceAvailable /\\ ~removed /\\ ~Reinitialized\n"
                    "    /\\ phase = \"frozen\" /\\ ~passParked\n"
                    "    /\\ frozenRevision = revision /\\ stagedRevision = frozenRevision /\\ historySynced\n"
                    "    /\\ adminPending /\\ ~adminApplied\n"
                    "    /\\ phase' = phase\n"
                    "    /\\ reinitPhase' = \"tombstone\"",
                )
            ],
            "NoFrozenPassWhileReinitialized",
            CONSTANTS_BLOCK,
        ),
        (
            "phase2-before-reinit-terminal",
            [
                (
                    "CompleteReInitPhase2 ==\n"
                    "    /\\ ~crashed /\\ resourceAvailable /\\ ~removed\n"
                    "    /\\ phase = \"settled\" /\\ reinitPhase = \"tombstone\"",
                    "CompleteReInitPhase2 ==\n"
                    "    /\\ ~crashed /\\ resourceAvailable /\\ ~removed\n"
                    "    /\\ phase = \"collecting\" /\\ reinitPhase = \"none\"",
                )
            ],
            "ReInitContinuityRequiresTerminalPredecessor",
            CONSTANTS_BLOCK,
        ),
    ]
    for entry in safety_mutations:
        if len(entry) == 3:
            name, replacements, prop = entry
            constants_block = CONSTANTS_BLOCK
        else:
            name, replacements, prop, constants_block = entry
        config = f"{constants_block}INVARIANT {prop}\n"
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
            "drop-self-remove-fairness",
            [
                (
                    "    /\\ SF_vars(RepairJoiner)\n    /\\ SF_vars(DriveSelfRemoveWake)",
                    "    /\\ SF_vars(RepairJoiner)",
                )
            ],
            "PendingLeaveEventuallyDrives",
        ),
        (
            "drop-reinit-stitch-fairness",
            [
                (
                    "    /\\ SF_vars(DriveSelfRemoveWake)\n    /\\ WF_vars(StitchReInitContinuity)",
                    "    /\\ SF_vars(DriveSelfRemoveWake)",
                )
            ],
            "ReInitSuccessorEventuallyStitches",
        ),
    ]
    for name, replacements, prop in liveness_mutations:
        config = f"{FAIR_CONSTANTS_BLOCK}PROPERTY {prop}\n"
        cases.append(
            (
                "mutant-" + name,
                apply_replacements(model, replacements, name),
                config,
                "Temporal properties were violated.",
                True,
            )
        )

    for name, prop, constants_block in [
        ("fair-settlement", "NoFairSettlement", CONSTANTS_BLOCK),
        ("parked-pass", "NoParkedPass", CONSTANTS_BLOCK),
        ("removal", "NoRemoval", CONSTANTS_BLOCK),
        ("admin-abandoned", "NoAdminAbandoned", CONSTANTS_BLOCK),
        ("reinit-losing-abandoned", "NoReInitImmediateAbandonment", REINIT_LOSING_CONSTANTS_BLOCK),
        ("backward-clock", "NoBackwardClock", CONSTANTS_BLOCK),
        ("slice-yield", "NoSliceYield", CONSTANTS_BLOCK),
        ("superseded-removal", "NoSupersededRemoval", CONSTANTS_BLOCK),
        ("self-remove-wake", "NoSelfRemoveWake", CONSTANTS_BLOCK),
        ("reinit-phase2-stitched", "NoReInitStitched", CONSTANTS_BLOCK),
        ("reinit-crash-before-stitch", "NoReInitCrashBeforeStitch", CONSTANTS_BLOCK),
    ]:
        cases.append(
            (
                "witness-" + name,
                model,
                f"{constants_block}INVARIANT {prop}\n",
                f"Invariant {prop} is violated.",
                True,
            )
        )
    return cases


if __name__ == "__main__":
    run_suite(
        "ConvergenceLifecycle",
        "Check ConvergenceLifecycle safety, liveness, defect mutants, and witnesses.",
        build_cases,
        default_timeout=600,
        extra_tlc_args=("-lncheck", "final"),
        temporal_cases={"unfair", "mutant-drop-self-remove-fairness", "mutant-drop-reinit-stitch-fairness"},
    )
