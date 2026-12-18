#!/usr/bin/env python3
"""Run pinned TLC on OutboundFanout.tla and require named defects & witnesses."""

from pathlib import Path

from _tlc_runner import run_suite


def build_cases(worktree: Path, model: str) -> list[tuple]:
    fair_cfg = (worktree / "formal/liveness/OutboundFanout.fair.cfg").read_text()
    unfair_cfg = (worktree / "formal/liveness/OutboundFanout.unfair.cfg").read_text()

    cases = [
        ("positive", model, fair_cfg, "Model checking completed. No error has been found.", False),
        ("unfair", model, unfair_cfg, "Temporal properties were violated.", True),
    ]

    # Safety sensitivity mutants: each relaxes one real protocol guard and MUST
    # violate its named safety invariant.
    safety_mutations = [
        (
            "rollback-exposed",
            "        /\\ ~exposed[r]\n        /\\ ~tailOwned[r]\n        /\\ inFlight[r] = \"None\"\n        /\\ status[r] = \"TerminalFailed\"",
            "        /\\ ~tailOwned[r]\n        /\\ inFlight[r] = \"None\"\n        /\\ status[r] \\in {\"TerminalFailed\", \"PossiblyExposed\"}",
            "NoRollbackAfterExposure",
        ),
        (
            "concurrent-retry-while-detached",
            "StartForegroundAttempt(r) ==\n    /\\ Live\n    /\\ ~tailOwned[r]\n    /\\ inFlight[r] = \"None\"",
            "StartForegroundAttempt(r) ==\n    /\\ Live\n    /\\ inFlight[r] \\in {\"None\", \"Detached\"}",
            "NoConcurrentRetryWhileDetached",
        ),
        (
            "detach-before-quorum",
            "YieldConfirmedForegroundToDetached ==\n    /\\ Live\n    /\\ mls = \"Confirmed\"\n    /\\ \\E r \\in Relays : inFlight[r] = \"Foreground\"",
            "YieldConfirmedForegroundToDetached ==\n    /\\ Live\n    /\\ mls \\in {\"Pending\", \"Confirmed\"}\n    /\\ \\E r \\in Relays : inFlight[r] = \"Foreground\"",
            "DetachedOnlyAfterQuorum",
        ),
        (
            "expire-pending-commit",
            "ExpireSecondaryTarget(r) ==\n    /\\ Live\n    /\\ mls = \"Confirmed\"",
            "ExpireSecondaryTarget(r) ==\n    /\\ Live\n    /\\ mls \\in {\"Pending\", \"Confirmed\"}",
            "AbandonedOnlyAfterQuorum",
        ),
        (
            "retire-while-tail-owned",
            "        /\\ status[r] \\in {\"Accepted\", \"TerminalFailed\", \"Abandoned\"}\n        /\\ ~tailOwned[r]\n        /\\ inFlight[r] = \"None\"",
            "        /\\ status[r] \\in {\"Accepted\", \"TerminalFailed\", \"Abandoned\", \"Attempting\"}",
            "RetireOnlyWhenSettled",
        ),
    ]
    for name, old, new, prop in safety_mutations:
        assert model.count(old) == 1, (name, model.count(old))
        config = f"SPECIFICATION Spec\nCONSTANT FairRun = FALSE\nINVARIANT {prop}\n"
        cases.append(
            ("mutant-" + name, model.replace(old, new), config, f"Invariant {prop} is violated.", True)
        )

    # Safety sensitivity mutant: leaking tailOwned on DetachedTailAck leaves
    # tailOwned[r] = TRUE after status[r] transitions to Accepted and MUST violate
    # NoConcurrentRetryWhileDetached (exit 12).
    leak_old = "    /\\ tailOwned' = [tailOwned EXCEPT ![r] = FALSE]\n    /\\ detachedCompleted' = TRUE"
    assert model.count(leak_old) == 1
    leaked_model = model.replace(
        leak_old,
        "    /\\ tailOwned' = tailOwned\n    /\\ detachedCompleted' = TRUE",
    )
    cases.append(
        (
            "mutant-leak-tail-reservation",
            leaked_model,
            fair_cfg,
            "Invariant NoConcurrentRetryWhileDetached is violated.",
            True,
        )
    )

    # Pure liveness sensitivity mutant: removing fairness from detached tail
    # resolution preserves every safety invariant and MUST violate
    # DetachedTailEventuallyReleases (exit 13).
    tail_fairness_old = (
        "        /\\ WF_vars(DetachedTailAck(r) \\/ DetachedTailFailNothingSent(r) "
        "\\/ DetachedTailFailAmbiguous(r) \\/ DetachedTailFailTerminal(r) \\/ AbandonDetachedTail(r))"
    )
    assert model.count(tail_fairness_old) == 1
    stalled_tail_model = model.replace(tail_fairness_old, "        /\\ TRUE")
    stalled_tail_cfg = (
        "SPECIFICATION Spec\n"
        "CONSTANT FairRun = TRUE\n"
        "INVARIANT TypeOK\n"
        "INVARIANT NoRollbackAfterExposure\n"
        "INVARIANT ConfirmRequiresQuorum\n"
        "INVARIANT NoConcurrentRetryWhileDetached\n"
        "INVARIANT DetachedOnlyAfterQuorum\n"
        "INVARIANT AbandonedOnlyAfterQuorum\n"
        "INVARIANT RetireOnlyWhenSettled\n"
        "PROPERTY DetachedTailEventuallyReleases\n"
    )
    cases.append(
        (
            "mutant-stalled-detached-tail-liveness",
            stalled_tail_model,
            stalled_tail_cfg,
            "Temporal properties were violated.",
            True,
        )
    )

    # Liveness sensitivity mutant: refusing to retry durable `Attempting` targets
    # after abandonment/crash must violate SecondaryEventuallySettlesOrBounds and
    # ConfirmedFanoutEventuallyRetires (exit 13, temporal property violation, while
    # safety invariants still hold).
    recovery_old = '    /\\ status[r] \\in {"NotAttempted", "Attempting", "RetryableUnavailable", "PossiblyExposed"}'
    assert model.count(recovery_old) == 2, model.count(recovery_old)
    no_recovery_model = model.replace(
        recovery_old,
        '    /\\ status[r] \\in {"NotAttempted", "RetryableUnavailable", "PossiblyExposed"}',
    )
    cases.append(
        (
            "mutant-no-attempting-recovery",
            no_recovery_model,
            fair_cfg,
            "Temporal properties were violated.",
            True,
        )
    )

    # Reachability witnesses (negated invariants that MUST be violated, proving
    # the desired scenarios are genuinely reachable in the model).
    for name, prop in [
        ("single-attempt-detached-completion", "NoSingleAttemptDetachedCompletion"),
        ("crash-during-detached-tail-recovery", "NoCrashDuringDetachedTailRecovery"),
        ("secondary-ttl-expiry-retirement", "NoSecondaryTtlExpiryRetirement"),
    ]:
        cases.append(
            (
                "witness-" + name,
                model,
                f"SPECIFICATION Spec\nCONSTANT FairRun = FALSE\nINVARIANT {prop}\n",
                f"Invariant {prop} is violated.",
                True,
            )
        )
    return cases


if __name__ == "__main__":
    run_suite(
        "OutboundFanout",
        "Check OutboundFanout safety, liveness, and sensitivity.",
        build_cases,
        temporal_cases={"unfair", "mutant-no-attempting-recovery", "mutant-stalled-detached-tail-liveness"},
    )
