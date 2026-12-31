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
        # 1. D72 structural isolation (kind 461)
        (
            "461-replaces-usable",
            [
                (
                    '    /\\ IF copyState \\in {"unrecoverable", "removed"} /\\ localGate = "none"',
                    '    /\\ IF copyState \\in {"usable", "unrecoverable", "removed"} /\\ localGate = "none"',
                )
            ],
            "NoUnsolicitedUsableReplace",
        ),
        # 2. Matching grant binding, single-use, KP expiry & chat signer preservation
        (
            "grant-skip-group-check",
            [
                (
                    "GrantMatchesWelcome(grp, reqId, coordSlot, kpRef, reinitPsk, wrongSigner) ==\n"
                    "    /\\ activeGrantId # 0\n"
                    "    /\\ ~activeGrantKpExpired\n"
                    "    /\\ leafRemoved # \"unrelated\"\n"
                    "    /\\ copyState # \"removed\"\n"
                    "    /\\ grp = TargetGroup\n"
                    "    /\\ reqId = activeGrantEp",
                    "GrantMatchesWelcome(grp, reqId, coordSlot, kpRef, reinitPsk, wrongSigner) ==\n"
                    "    /\\ activeGrantId # 0\n"
                    "    /\\ ~activeGrantKpExpired\n"
                    "    /\\ leafRemoved # \"unrelated\"\n"
                    "    /\\ copyState # \"removed\"\n"
                    "    /\\ reqId = activeGrantEp",
                )
            ],
            "UsableReplaceRequiresMatchingGrant",
        ),
        (
            "grant-skip-req-id-check",
            [
                (
                    "GrantMatchesWelcome(grp, reqId, coordSlot, kpRef, reinitPsk, wrongSigner) ==\n"
                    "    /\\ activeGrantId # 0\n"
                    "    /\\ ~activeGrantKpExpired\n"
                    "    /\\ leafRemoved # \"unrelated\"\n"
                    "    /\\ copyState # \"removed\"\n"
                    "    /\\ grp = TargetGroup\n"
                    "    /\\ reqId = activeGrantEp\n"
                    "    /\\ coordSlot = activeGrantCoord",
                    "GrantMatchesWelcome(grp, reqId, coordSlot, kpRef, reinitPsk, wrongSigner) ==\n"
                    "    /\\ activeGrantId # 0\n"
                    "    /\\ ~activeGrantKpExpired\n"
                    "    /\\ leafRemoved # \"unrelated\"\n"
                    "    /\\ copyState # \"removed\"\n"
                    "    /\\ grp = TargetGroup\n"
                    "    /\\ coordSlot = activeGrantCoord",
                )
            ],
            "UsableReplaceRequiresMatchingGrant",
        ),
        (
            "grant-skip-coord-slot-check",
            [
                (
                    "GrantMatchesWelcome(grp, reqId, coordSlot, kpRef, reinitPsk, wrongSigner) ==\n"
                    "    /\\ activeGrantId # 0\n"
                    "    /\\ ~activeGrantKpExpired\n"
                    "    /\\ leafRemoved # \"unrelated\"\n"
                    "    /\\ copyState # \"removed\"\n"
                    "    /\\ grp = TargetGroup\n"
                    "    /\\ reqId = activeGrantEp\n"
                    "    /\\ coordSlot = activeGrantCoord\n"
                    "    /\\ kpRef = activeGrantId",
                    "GrantMatchesWelcome(grp, reqId, coordSlot, kpRef, reinitPsk, wrongSigner) ==\n"
                    "    /\\ activeGrantId # 0\n"
                    "    /\\ ~activeGrantKpExpired\n"
                    "    /\\ leafRemoved # \"unrelated\"\n"
                    "    /\\ copyState # \"removed\"\n"
                    "    /\\ grp = TargetGroup\n"
                    "    /\\ reqId = activeGrantEp\n"
                    "    /\\ kpRef = activeGrantId",
                )
            ],
            "UsableReplaceRequiresMatchingGrant",
        ),
        (
            "grant-skip-kp-ref-check",
            [
                (
                    "GrantMatchesWelcome(grp, reqId, coordSlot, kpRef, reinitPsk, wrongSigner) ==\n"
                    "    /\\ activeGrantId # 0\n"
                    "    /\\ ~activeGrantKpExpired\n"
                    "    /\\ leafRemoved # \"unrelated\"\n"
                    "    /\\ copyState # \"removed\"\n"
                    "    /\\ grp = TargetGroup\n"
                    "    /\\ reqId = activeGrantEp\n"
                    "    /\\ coordSlot = activeGrantCoord\n"
                    "    /\\ kpRef = activeGrantId\n"
                    "    /\\ kpRef \\in livePrivKeys",
                    "GrantMatchesWelcome(grp, reqId, coordSlot, kpRef, reinitPsk, wrongSigner) ==\n"
                    "    /\\ activeGrantId # 0\n"
                    "    /\\ ~activeGrantKpExpired\n"
                    "    /\\ leafRemoved # \"unrelated\"\n"
                    "    /\\ copyState # \"removed\"\n"
                    "    /\\ grp = TargetGroup\n"
                    "    /\\ reqId = activeGrantEp\n"
                    "    /\\ coordSlot = activeGrantCoord",
                )
            ],
            "UsableReplaceRequiresMatchingGrant",
        ),
        (
            "grant-allow-reinit-psk",
            [
                (
                    "    /\\ kpRef \\notin consumedGrants\n"
                    "    /\\ ~reinitPsk\n"
                    "    /\\ ~wrongSigner\n\n"
                    "(* Specification oracle",
                    "    /\\ kpRef \\notin consumedGrants\n"
                    "    /\\ ~wrongSigner\n\n"
                    "(* Specification oracle",
                )
            ],
            "UsableReplaceRequiresMatchingGrant",
        ),
        (
            "grant-allow-wrong-signer",
            [
                (
                    "    /\\ kpRef \\notin consumedGrants\n"
                    "    /\\ ~reinitPsk\n"
                    "    /\\ ~wrongSigner\n\n"
                    "(* Specification oracle",
                    "    /\\ kpRef \\notin consumedGrants\n"
                    "    /\\ ~reinitPsk\n\n"
                    "(* Specification oracle",
                )
            ],
            "UsableReplaceRequiresMatchingGrant",
        ),
        (
            "grant-allow-kp-expired",
            [
                (
                    "GrantMatchesWelcome(grp, reqId, coordSlot, kpRef, reinitPsk, wrongSigner) ==\n"
                    "    /\\ activeGrantId # 0\n"
                    "    /\\ ~activeGrantKpExpired\n"
                    "    /\\ leafRemoved # \"unrelated\"",
                    "GrantMatchesWelcome(grp, reqId, coordSlot, kpRef, reinitPsk, wrongSigner) ==\n"
                    "    /\\ activeGrantId # 0\n"
                    "    /\\ leafRemoved # \"unrelated\"",
                )
            ],
            "UsableReplaceRequiresMatchingGrant",
        ),
        (
            "grant-allow-replay",
            [
                (
                    "GrantMatchesWelcome(grp, reqId, coordSlot, kpRef, reinitPsk, wrongSigner) ==\n"
                    "    /\\ activeGrantId # 0\n"
                    "    /\\ ~activeGrantKpExpired\n"
                    "    /\\ leafRemoved # \"unrelated\"\n"
                    "    /\\ copyState # \"removed\"\n"
                    "    /\\ grp = TargetGroup\n"
                    "    /\\ reqId = activeGrantEp\n"
                    "    /\\ coordSlot = activeGrantCoord\n"
                    "    /\\ kpRef = activeGrantId\n"
                    "    /\\ kpRef \\in livePrivKeys\n"
                    "    /\\ kpRef \\notin supersededGrants\n"
                    "    /\\ kpRef \\notin consumedGrants",
                    "GrantMatchesWelcome(grp, reqId, coordSlot, kpRef, reinitPsk, wrongSigner) ==\n"
                    "    /\\ ~activeGrantKpExpired\n"
                    "    /\\ leafRemoved # \"unrelated\"\n"
                    "    /\\ copyState # \"removed\"\n"
                    "    /\\ grp = TargetGroup\n"
                    "    /\\ (kpRef \\in consumedGrants \\/ (activeGrantId # 0 /\\ reqId = activeGrantEp /\\ coordSlot = activeGrantCoord /\\ kpRef = activeGrantId /\\ kpRef \\in livePrivKeys /\\ kpRef \\notin supersededGrants))",
                )
            ],
            "UsableReplaceRequiresMatchingGrant",
        ),
        (
            "confirm-kp-expired-install",
            [
                (
                    "UserConfirmInstall ==\n"
                    "    /\\ Live\n"
                    "    /\\ epPhase = \"pending_install_confirm\"\n"
                    "    /\\ activeGrantId # 0\n"
                    "    /\\ ~activeGrantKpExpired",
                    "UserConfirmInstall ==\n"
                    "    /\\ Live\n"
                    "    /\\ epPhase = \"pending_install_confirm\"\n"
                    "    /\\ activeGrantId # 0",
                )
            ],
            "UsableReplaceRequiresMatchingGrant",
        ),
        (
            "confirm-stale-install-baseline",
            [
                (
                    "    /\\ activeGrantId \\notin consumedGrants\n"
                    "    /\\ pendingInstallBaseline = localBaseline\n"
                    "    /\\ ApplyInstall(activeGrantId)",
                    "    /\\ activeGrantId \\notin consumedGrants\n"
                    "    /\\ ApplyInstall(activeGrantId)",
                )
            ],
            "UsableReplaceRequiresMatchingGrant",
        ),
        (
            "restart-clears-kp-expiry",
            [
                (
                    "Restart ==\n"
                    "    /\\ crashed\n"
                    "    /\\ crashed' = FALSE\n"
                    "    /\\ sawExhaustedRestart' =\n"
                    "          IF TrackWitnesses /\\ epPhase = \"exhausted\" THEN TRUE ELSE sawExhaustedRestart\n"
                    "    /\\ UNCHANGED <<reqVars, grantVars, netSibVars,",
                    "Restart ==\n"
                    "    /\\ crashed\n"
                    "    /\\ crashed' = FALSE\n"
                    "    /\\ activeGrantKpExpired' = FALSE\n"
                    "    /\\ sawExhaustedRestart' =\n"
                    "          IF TrackWitnesses /\\ epPhase = \"exhausted\" THEN TRUE ELSE sawExhaustedRestart\n"
                    "    /\\ UNCHANGED <<reqVars,\n"
                    "                   chosenOfferSlot, chosenOfferExpired, nextGrantId,\n"
                    "                   activeGrantId, activeGrantCoord, activeGrantEp,\n"
                    "                   activeGrantAuto, activeGrantConfirmed, activeGrantOfferCorrob,\n"
                    "                   activeGrantReuseSigner, activeGrantCancelled,\n"
                    "                   activeGrantStagingExpired,\n"
                    "                   liveGrantSlots, livePrivKeys, retainedPairs,\n"
                    "                   supersededGrants, consumedGrants,\n"
                    "                   welcomeHeld, pendingInstallValid, pendingInstallBaseline,\n"
                    "                   netSibVars,",
                )
            ],
            "UsableReplaceRequiresMatchingGrant",
        ),
        (
            "discard-grant-deletes-chat-signer",
            [
                (
                    "             ELSE /\\ UNCHANGED <<copyState, chatSignerAlive, localGate, gateOutcome>>\n"
                    "                  /\\ epPhase' = IF attemptsUsed = MaxEpisodes \\/ localGate # \"none\"\n"
                    "                                THEN \"exhausted\" ELSE \"idle\"\n"
                    "                  /\\ wasExhausted' = (wasExhausted \\/ (attemptsUsed = MaxEpisodes))\n"
                    "                  /\\ sawGateOutcomeAUnchanged' =",
                    "             ELSE /\\ chatSignerAlive' = IF activeGrantReuseSigner THEN FALSE ELSE chatSignerAlive\n"
                    "                  /\\ UNCHANGED <<copyState, localGate, gateOutcome>>\n"
                    "                  /\\ epPhase' = IF attemptsUsed = MaxEpisodes \\/ localGate # \"none\"\n"
                    "                                THEN \"exhausted\" ELSE \"idle\"\n"
                    "                  /\\ wasExhausted' = (wasExhausted \\/ (attemptsUsed = MaxEpisodes))\n"
                    "                  /\\ sawGateOutcomeAUnchanged' =",
                )
            ],
            "UsableReplaceRequiresMatchingGrant",
        ),
        # 3. Pre-grant consent & probe-time baseline continuity
        (
            "auto-grant-uncorroborated",
            [
                (
                    "CanAutoGrant(s) ==\n"
                    "    /\\ localGate = \"none\"\n"
                    "    /\\ leafRemoved = \"none\"\n"
                    "    /\\ localBaseline = probeBaseline\n"
                    "    /\\ IF copyState = \"usable\"\n"
                    "       THEN /\\ SibOfferAhead(s)\n"
                    "            /\\ OfferReportedCorrob(s)\n"
                    "            /\\ localClean",
                    "CanAutoGrant(s) ==\n"
                    "    /\\ localGate = \"none\"\n"
                    "    /\\ leafRemoved = \"none\"\n"
                    "    /\\ localBaseline = probeBaseline\n"
                    "    /\\ IF copyState = \"usable\"\n"
                    "       THEN /\\ SibOfferAhead(s)\n"
                    "            /\\ localClean",
                )
            ],
            "PreGrantConsentEnforced",
        ),
        (
            "auto-grant-not-ahead",
            [
                (
                    "CanAutoGrant(s) ==\n"
                    "    /\\ localGate = \"none\"\n"
                    "    /\\ leafRemoved = \"none\"\n"
                    "    /\\ localBaseline = probeBaseline\n"
                    "    /\\ IF copyState = \"usable\"\n"
                    "       THEN /\\ SibOfferAhead(s)\n"
                    "            /\\ OfferReportedCorrob(s)\n"
                    "            /\\ localClean",
                    "CanAutoGrant(s) ==\n"
                    "    /\\ localGate = \"none\"\n"
                    "    /\\ leafRemoved = \"none\"\n"
                    "    /\\ localBaseline = probeBaseline\n"
                    "    /\\ IF copyState = \"usable\"\n"
                    "       THEN /\\ OfferReportedCorrob(s)\n"
                    "            /\\ localClean",
                )
            ],
            "PreGrantConsentEnforced",
        ),
        (
            "auto-grant-unclean-local",
            [
                (
                    "CanAutoGrant(s) ==\n"
                    "    /\\ localGate = \"none\"\n"
                    "    /\\ leafRemoved = \"none\"\n"
                    "    /\\ localBaseline = probeBaseline\n"
                    "    /\\ IF copyState = \"usable\"\n"
                    "       THEN /\\ SibOfferAhead(s)\n"
                    "            /\\ OfferReportedCorrob(s)\n"
                    "            /\\ localClean",
                    "CanAutoGrant(s) ==\n"
                    "    /\\ localGate = \"none\"\n"
                    "    /\\ leafRemoved = \"none\"\n"
                    "    /\\ localBaseline = probeBaseline\n"
                    "    /\\ IF copyState = \"usable\"\n"
                    "       THEN /\\ SibOfferAhead(s)\n"
                    "            /\\ OfferReportedCorrob(s)",
                )
            ],
            "PreGrantConsentEnforced",
        ),
        (
            "auto-grant-broken-baseline",
            [
                (
                    "CanAutoGrant(s) ==\n"
                    "    /\\ localGate = \"none\"\n"
                    "    /\\ leafRemoved = \"none\"\n"
                    "    /\\ localBaseline = probeBaseline\n"
                    "    /\\ IF copyState = \"usable\"",
                    "CanAutoGrant(s) ==\n"
                    "    /\\ localGate = \"none\"\n"
                    "    /\\ leafRemoved = \"none\"\n"
                    "    /\\ IF copyState = \"usable\"",
                )
            ],
            "PreGrantConsentEnforced",
        ),
        (
            "confirm-expired-pre-grant-offer",
            [
                (
                    "UserConfirmGrant(reuseSigner) ==\n"
                    "    /\\ Live\n"
                    "    /\\ epPhase = \"awaiting_grant_confirm\"\n"
                    "    /\\ chosenOfferSlot \\in Siblings\n"
                    "    /\\ ~chosenOfferExpired",
                    "UserConfirmGrant(reuseSigner) ==\n"
                    "    /\\ Live\n"
                    "    /\\ epPhase = \"awaiting_grant_confirm\"\n"
                    "    /\\ chosenOfferSlot \\in Siblings",
                )
            ],
            "PreGrantConsentEnforced",
        ),
        (
            "restart-clears-pre-grant-expiry",
            [
                (
                    "Restart ==\n"
                    "    /\\ crashed\n"
                    "    /\\ crashed' = FALSE\n"
                    "    /\\ sawExhaustedRestart' =\n"
                    "          IF TrackWitnesses /\\ epPhase = \"exhausted\" THEN TRUE ELSE sawExhaustedRestart\n"
                    "    /\\ UNCHANGED <<reqVars, grantVars, netSibVars,",
                    "Restart ==\n"
                    "    /\\ crashed\n"
                    "    /\\ crashed' = FALSE\n"
                    "    /\\ chosenOfferExpired' = FALSE\n"
                    "    /\\ sawExhaustedRestart' =\n"
                    "          IF TrackWitnesses /\\ epPhase = \"exhausted\" THEN TRUE ELSE sawExhaustedRestart\n"
                    "    /\\ UNCHANGED <<reqVars,\n"
                    "                   chosenOfferSlot, nextGrantId,\n"
                    "                   activeGrantId, activeGrantCoord, activeGrantEp,\n"
                    "                   activeGrantAuto, activeGrantConfirmed, activeGrantOfferCorrob,\n"
                    "                   activeGrantReuseSigner, activeGrantCancelled,\n"
                    "                   activeGrantStagingExpired, activeGrantKpExpired,\n"
                    "                   liveGrantSlots, livePrivKeys, retainedPairs,\n"
                    "                   supersededGrants, consumedGrants,\n"
                    "                   welcomeHeld, pendingInstallValid, pendingInstallBaseline,\n"
                    "                   netSibVars,",
                )
            ],
            "PreGrantConsentEnforced",
        ),
        # 4. Installation consent, baseline continuity, corroboration downgrade, cancellation & retained pair
        (
            "reset-baseline-on-grant",
            [
                (
                    "    /\\ SignAndSendGrant(chosenOfferSlot, FALSE, reuseSigner)\n"
                    "    /\\ badPreGrantAuto' = (badPreGrantAuto \\/ chosenOfferExpiredLatch)\n"
                    "    /\\ UNCHANGED <<copyState, reqEpoch, reqBranch, localClean, chatSignerAlive,\n"
                    "                   localBaseline, probeBaseline, probeCopyState,",
                    "    /\\ SignAndSendGrant(chosenOfferSlot, FALSE, reuseSigner)\n"
                    "    /\\ probeBaseline' = localBaseline\n"
                    "    /\\ badPreGrantAuto' = (badPreGrantAuto \\/ chosenOfferExpiredLatch)\n"
                    "    /\\ UNCHANGED <<copyState, reqEpoch, reqBranch, localClean, chatSignerAlive,\n"
                    "                   localBaseline, probeCopyState,",
                )
            ],
            "InstallConsentAndDowngradeEnforced",
        ),
        (
            "reset-baseline-on-restart",
            [
                (
                    "Restart ==\n"
                    "    /\\ crashed\n"
                    "    /\\ crashed' = FALSE\n"
                    "    /\\ sawExhaustedRestart' =\n"
                    "          IF TrackWitnesses /\\ epPhase = \"exhausted\" THEN TRUE ELSE sawExhaustedRestart\n"
                    "    /\\ UNCHANGED <<reqVars, grantVars, netSibVars,",
                    "Restart ==\n"
                    "    /\\ crashed\n"
                    "    /\\ crashed' = FALSE\n"
                    "    /\\ localBaseline' = 1\n"
                    "    /\\ sawExhaustedRestart' =\n"
                    "          IF TrackWitnesses /\\ epPhase = \"exhausted\" THEN TRUE ELSE sawExhaustedRestart\n"
                    "    /\\ UNCHANGED <<copyState, reqEpoch, reqBranch, localClean, chatSignerAlive,\n"
                    "                   probeBaseline, probeCopyState,\n"
                    "                   episode, attemptsUsed, epPhase,\n"
                    "                   leafRemoved, localGate, gateOutcome,\n"
                    "                   chatReopenedActive, postJoinSelfUpdate,\n"
                    "                   grantVars, netSibVars,",
                )
            ],
            "InstallConsentAndDowngradeEnforced",
        ),
        (
            "auto-install-ignores-baseline-break",
            [
                (
                    "(* Implementation guard for automatic installation (#574). *)\n"
                    "CanAutoInstall(welCorrob, welAhead) ==\n"
                    "    /\\ (activeGrantAuto \\/ activeGrantConfirmed)\n"
                    "    /\\ ~activeGrantCancelled\n"
                    "    /\\ localBaseline = probeBaseline\n"
                    "    /\\ localGate = \"none\"",
                    "(* Implementation guard for automatic installation (#574). *)\n"
                    "CanAutoInstall(welCorrob, welAhead) ==\n"
                    "    /\\ (activeGrantAuto \\/ activeGrantConfirmed)\n"
                    "    /\\ ~activeGrantCancelled\n"
                    "    /\\ localGate = \"none\"",
                )
            ],
            "InstallConsentAndDowngradeEnforced",
        ),
        (
            "welcome-downgrade-auto-installs",
            [
                (
                    "(* Implementation guard for automatic installation (#574). *)\n"
                    "CanAutoInstall(welCorrob, welAhead) ==\n"
                    "    /\\ (activeGrantAuto \\/ activeGrantConfirmed)\n"
                    "    /\\ ~activeGrantCancelled\n"
                    "    /\\ localBaseline = probeBaseline\n"
                    "    /\\ localGate = \"none\"\n"
                    "    /\\ leafRemoved # \"retained_covered\"\n"
                    "    /\\ ~CorrobDowngraded(welCorrob)",
                    "(* Implementation guard for automatic installation (#574). *)\n"
                    "CanAutoInstall(welCorrob, welAhead) ==\n"
                    "    /\\ (activeGrantAuto \\/ activeGrantConfirmed)\n"
                    "    /\\ ~activeGrantCancelled\n"
                    "    /\\ localBaseline = probeBaseline\n"
                    "    /\\ localGate = \"none\"\n"
                    "    /\\ leafRemoved # \"retained_covered\"",
                )
            ],
            "InstallConsentAndDowngradeEnforced",
        ),
        (
            "cancel-allows-auto-install",
            [
                (
                    "(* Implementation guard for automatic installation (#574). *)\n"
                    "CanAutoInstall(welCorrob, welAhead) ==\n"
                    "    /\\ (activeGrantAuto \\/ activeGrantConfirmed)\n"
                    "    /\\ ~activeGrantCancelled\n"
                    "    /\\ localBaseline = probeBaseline",
                    "(* Implementation guard for automatic installation (#574). *)\n"
                    "CanAutoInstall(welCorrob, welAhead) ==\n"
                    "    /\\ (activeGrantAuto \\/ activeGrantConfirmed)\n"
                    "    /\\ localBaseline = probeBaseline",
                )
            ],
            "InstallConsentAndDowngradeEnforced",
        ),
        (
            "retained-pair-auto-installs",
            [
                (
                    "(* Implementation guard for automatic installation (#574). *)\n"
                    "CanAutoInstall(welCorrob, welAhead) ==\n"
                    "    /\\ (activeGrantAuto \\/ activeGrantConfirmed)\n"
                    "    /\\ ~activeGrantCancelled\n"
                    "    /\\ localBaseline = probeBaseline\n"
                    "    /\\ localGate = \"none\"\n"
                    "    /\\ leafRemoved # \"retained_covered\"\n"
                    "    /\\ ~CorrobDowngraded(welCorrob)",
                    "(* Implementation guard for automatic installation (#574). *)\n"
                    "CanAutoInstall(welCorrob, welAhead) ==\n"
                    "    /\\ (activeGrantAuto \\/ activeGrantConfirmed)\n"
                    "    /\\ ~activeGrantCancelled\n"
                    "    /\\ localBaseline = probeBaseline\n"
                    "    /\\ localGate = \"none\"\n"
                    "    /\\ ~CorrobDowngraded(welCorrob)",
                )
            ],
            "InstallConsentAndDowngradeEnforced",
        ),
        # 5. Coordinator actual-parent recheck, context requirement, staging expiry & durable refusal
        (
            "coord-stage-after-corrob-loss",
            [
                (
                    "    /\\ sibHasLeaf[s]\n"
                    "    /\\ ~(coordCtxProbeUsable[s] /\\ coordCtxOfferCorrob[s] /\\ ~sibActualCorrob[s])\n"
                    "    /\\ committedGrants' = committedGrants \\cup {gId}",
                    "    /\\ sibHasLeaf[s]\n"
                    "    /\\ committedGrants' = committedGrants \\cup {gId}",
                )
            ],
            "CoordinatorRecheckAndRefusalDurable",
        ),
        (
            "coord-stage-without-context",
            [
                (
                    "    /\\ GrantStagingOpen(gId)\n"
                    "    /\\ coordCtxEp[s] = ep\n"
                    "    /\\ coordRefusedEp[s] # ep",
                    "    /\\ GrantStagingOpen(gId)\n"
                    "    /\\ coordRefusedEp[s] # ep",
                )
            ],
            "CoordinatorRecheckAndRefusalDurable",
        ),
        (
            "coord-replay-revives-refusal",
            [
                (
                    "    /\\ coordCtxEp[s] = ep\n"
                    "    /\\ coordRefusedEp[s] # ep\n"
                    "    /\\ ~SibConvergedWithProbe(s, coordCtxProbeUsable[s])",
                    "    /\\ coordCtxEp[s] = ep\n"
                    "    /\\ ~SibConvergedWithProbe(s, coordCtxProbeUsable[s])",
                )
            ],
            "CoordinatorRecheckAndRefusalDurable",
        ),
        (
            "coord-restart-loses-refusal",
            [
                (
                    "Restart ==\n"
                    "    /\\ crashed\n"
                    "    /\\ crashed' = FALSE\n"
                    "    /\\ sawExhaustedRestart' =\n"
                    "          IF TrackWitnesses /\\ epPhase = \"exhausted\" THEN TRUE ELSE sawExhaustedRestart\n"
                    "    /\\ UNCHANGED <<reqVars, grantVars, netSibVars,",
                    "Restart ==\n"
                    "    /\\ crashed\n"
                    "    /\\ crashed' = FALSE\n"
                    "    /\\ coordRefusedEp' = [s \\in Siblings |-> 0]\n"
                    "    /\\ sawExhaustedRestart' =\n"
                    "          IF TrackWitnesses /\\ epPhase = \"exhausted\" THEN TRUE ELSE sawExhaustedRestart\n"
                    "    /\\ UNCHANGED <<reqVars, grantVars,\n"
                    "                   sibKind, sibHasLeaf, sibActualCorrob, sibOffer, settleClosed,\n"
                    "                   coordCtxEp, coordCtxProbeUsable, coordCtxOfferCorrob,\n"
                    "                   wireGrants, committedGrants, emittedWelcomes, receivedWelcomes,",
                )
            ],
            "CoordinatorRecheckAndRefusalDurable",
        ),
        (
            "coord-stage-after-grant-expiry",
            [
                (
                    "    /\\ GrantStagingOpen(gId)\n"
                    "    /\\ coordCtxEp[s] = ep\n"
                    "    /\\ coordRefusedEp[s] # ep",
                    "    /\\ gId = activeGrantId\n"
                    "    /\\ ~activeGrantKpExpired\n"
                    "    /\\ coordCtxEp[s] = ep\n"
                    "    /\\ coordRefusedEp[s] # ep",
                )
            ],
            "CoordinatorRecheckAndRefusalDurable",
        ),
        # 6. Timeout supersession & retained public pairs
        (
            "supersede-skips-pre-grant-consent",
            [
                (
                    "    /\\ activeGrantReuseSigner => userConfirmed\n"
                    "    /\\ userConfirmed \\/ CanAutoGrant(newCoord)\n"
                    "    /\\ (userConfirmed => (activeGrantReuseSigner \\/ ~CanAutoGrant(newCoord)))",
                    "    /\\ activeGrantReuseSigner => userConfirmed\n"
                    "    /\\ (~activeGrantReuseSigner => ~userConfirmed)",
                )
            ],
            "PreGrantConsentEnforced",
        ),
        (
            "supersede-before-staging-expiry",
            [
                (
                    "    /\\ ~epKillUsed\n"
                    "    /\\ activeGrantStagingExpired\n"
                    "    /\\ ~activeGrantKpExpired\n"
                    "    /\\ leafRemoved = \"none\"",
                    "    /\\ ~epKillUsed\n"
                    "    /\\ ~activeGrantKpExpired\n"
                    "    /\\ leafRemoved = \"none\"",
                )
            ],
            "SupersessionSafety",
        ),
        (
            "silent-supersede-reused-signer",
            [
                (
                    "    /\\ coordRefusedEp[newCoord] # episode\n"
                    "    /\\ activeGrantReuseSigner => userConfirmed",
                    "    /\\ coordRefusedEp[newCoord] # episode",
                )
            ],
            "SupersessionSafety",
        ),
        (
            "supersede-drops-retained-pairs",
            [
                (
                    "       IN IF mustRetain /\\ ~retainOk\n"
                    "          THEN /\\ sawRefusedSupersedeNoRetain' =",
                    "       IN IF FALSE\n"
                    "          THEN /\\ sawRefusedSupersedeNoRetain' =",
                ),
                (
                    "                  /\\ retainedPairs' = nextRetained\n",
                    "                  /\\ retainedPairs' = IF retainOk THEN nextRetained ELSE {}\n",
                ),
            ],
            "SupersessionSafety",
        ),
        (
            "supersede-drops-older-pair",
            [
                (
                    "    /\\ LET nextRetained ==\n"
                    "               IF activeGrantReuseSigner\n"
                    "               THEN retainedPairs \\cup {<<activeGrantCoord, activeGrantId>>}\n"
                    "               ELSE retainedPairs",
                    "    /\\ LET nextRetained ==\n"
                    "               IF activeGrantReuseSigner\n"
                    "               THEN {<<activeGrantCoord, activeGrantId>>}\n"
                    "               ELSE retainedPairs",
                )
            ],
            "SupersessionSafety",
        ),
        (
            "restart-loses-retained-pairs",
            [
                (
                    "Restart ==\n"
                    "    /\\ crashed\n"
                    "    /\\ crashed' = FALSE\n"
                    "    /\\ sawExhaustedRestart' =\n"
                    "          IF TrackWitnesses /\\ epPhase = \"exhausted\" THEN TRUE ELSE sawExhaustedRestart\n"
                    "    /\\ UNCHANGED <<reqVars, grantVars, netSibVars,",
                    "Restart ==\n"
                    "    /\\ crashed\n"
                    "    /\\ crashed' = FALSE\n"
                    "    /\\ retainedPairs' = {}\n"
                    "    /\\ sawExhaustedRestart' =\n"
                    "          IF TrackWitnesses /\\ epPhase = \"exhausted\" THEN TRUE ELSE sawExhaustedRestart\n"
                    "    /\\ UNCHANGED <<reqVars,\n"
                    "                   chosenOfferSlot, chosenOfferExpired, nextGrantId,\n"
                    "                   activeGrantId, activeGrantCoord, activeGrantEp,\n"
                    "                   activeGrantAuto, activeGrantConfirmed, activeGrantOfferCorrob,\n"
                    "                   activeGrantReuseSigner, activeGrantCancelled,\n"
                    "                   activeGrantStagingExpired, activeGrantKpExpired,\n"
                    "                   liveGrantSlots, livePrivKeys,\n"
                    "                   supersededGrants, consumedGrants,\n"
                    "                   welcomeHeld, pendingInstallValid, pendingInstallBaseline,\n"
                    "                   netSibVars,",
                )
            ],
            "SupersessionSafety",
        ),
        (
            "supersede-keeps-old-priv-keys",
            [
                (
                    "                  /\\ livePrivKeys' = (livePrivKeys \\ {activeGrantId}) \\cup {newId}",
                    "                  /\\ livePrivKeys' = livePrivKeys \\cup {newId}",
                )
            ],
            "SupersessionSafety",
        ),
        (
            "install-superseded-welcome",
            [
                (
                    "GrantMatchesWelcome(grp, reqId, coordSlot, kpRef, reinitPsk, wrongSigner) ==\n"
                    "    /\\ activeGrantId # 0\n"
                    "    /\\ ~activeGrantKpExpired\n"
                    "    /\\ leafRemoved # \"unrelated\"\n"
                    "    /\\ copyState # \"removed\"\n"
                    "    /\\ grp = TargetGroup\n"
                    "    /\\ reqId = activeGrantEp\n"
                    "    /\\ coordSlot = activeGrantCoord\n"
                    "    /\\ kpRef = activeGrantId\n"
                    "    /\\ kpRef \\in livePrivKeys\n"
                    "    /\\ kpRef \\notin supersededGrants",
                    "GrantMatchesWelcome(grp, reqId, coordSlot, kpRef, reinitPsk, wrongSigner) ==\n"
                    "    /\\ activeGrantId # 0\n"
                    "    /\\ ~activeGrantKpExpired\n"
                    "    /\\ leafRemoved # \"unrelated\"\n"
                    "    /\\ copyState # \"removed\"\n"
                    "    /\\ grp = TargetGroup\n"
                    "    /\\ reqId = activeGrantEp\n"
                    "    /\\ (kpRef \\in supersededGrants \\/ (coordSlot = activeGrantCoord /\\ kpRef = activeGrantId /\\ kpRef \\in livePrivKeys))",
                )
            ],
            "SupersessionSafety",
        ),
        # 7. Cancellation key retention, staging expiry key retention & unrelated removal
        (
            "cancel-deletes-priv-keys",
            [
                (
                    "CancelGrant ==\n"
                    "    /\\ Live\n"
                    "    /\\ episode = 1\n"
                    "    /\\ epPhase = \"granted\"\n"
                    "    /\\ activeGrantId # 0\n"
                    "    /\\ localGate = \"none\"\n"
                    "    /\\ supersedeUsed = 0\n"
                    "    /\\ ~welcomeHeld\n"
                    "    /\\ ~activeGrantCancelled\n"
                    "    /\\ ~activeGrantKpExpired\n"
                    "    /\\ faultCount < MaxFaults\n"
                    "    /\\ activeGrantCancelled' = TRUE\n"
                    "    /\\ faultCount' = faultCount + 1\n"
                    "    /\\ UNCHANGED <<reqVars,\n"
                    "                   chosenOfferSlot, chosenOfferExpired, nextGrantId,\n"
                    "                   activeGrantId, activeGrantCoord, activeGrantEp,\n"
                    "                   activeGrantAuto, activeGrantConfirmed, activeGrantOfferCorrob,\n"
                    "                   activeGrantReuseSigner,\n"
                    "                   activeGrantStagingExpired, activeGrantKpExpired,\n"
                    "                   liveGrantSlots, livePrivKeys, retainedPairs,",
                    "CancelGrant ==\n"
                    "    /\\ Live\n"
                    "    /\\ episode = 1\n"
                    "    /\\ epPhase = \"granted\"\n"
                    "    /\\ activeGrantId # 0\n"
                    "    /\\ localGate = \"none\"\n"
                    "    /\\ supersedeUsed = 0\n"
                    "    /\\ ~welcomeHeld\n"
                    "    /\\ ~activeGrantCancelled\n"
                    "    /\\ ~activeGrantKpExpired\n"
                    "    /\\ faultCount < MaxFaults\n"
                    "    /\\ activeGrantCancelled' = TRUE\n"
                    "    /\\ livePrivKeys' = livePrivKeys \\ {activeGrantId}\n"
                    "    /\\ faultCount' = faultCount + 1\n"
                    "    /\\ UNCHANGED <<reqVars,\n"
                    "                   chosenOfferSlot, chosenOfferExpired, nextGrantId,\n"
                    "                   activeGrantId, activeGrantCoord, activeGrantEp,\n"
                    "                   activeGrantAuto, activeGrantConfirmed, activeGrantOfferCorrob,\n"
                    "                   activeGrantReuseSigner,\n"
                    "                   activeGrantStagingExpired, activeGrantKpExpired,\n"
                    "                   liveGrantSlots, retainedPairs,",
                )
            ],
            "CommitFirstAndRemovalSafety",
        ),
        (
            "staging-expiry-deletes-priv-keys",
            [
                (
                    "    /\\ activeGrantStagingExpired' = TRUE\n"
                    "    /\\ faultCount' = IF faultCount < MaxFaults THEN faultCount + 1 ELSE faultCount\n"
                    "    /\\ UNCHANGED <<reqVars,\n"
                    "                   chosenOfferSlot, chosenOfferExpired, nextGrantId,\n"
                    "                   activeGrantId, activeGrantCoord, activeGrantEp,\n"
                    "                   activeGrantAuto, activeGrantConfirmed, activeGrantOfferCorrob,\n"
                    "                   activeGrantReuseSigner, activeGrantCancelled,\n"
                    "                   activeGrantKpExpired,\n"
                    "                   liveGrantSlots, livePrivKeys, retainedPairs,",
                    "    /\\ activeGrantStagingExpired' = TRUE\n"
                    "    /\\ livePrivKeys' = livePrivKeys \\ {activeGrantId}\n"
                    "    /\\ faultCount' = IF faultCount < MaxFaults THEN faultCount + 1 ELSE faultCount\n"
                    "    /\\ UNCHANGED <<reqVars,\n"
                    "                   chosenOfferSlot, chosenOfferExpired, nextGrantId,\n"
                    "                   activeGrantId, activeGrantCoord, activeGrantEp,\n"
                    "                   activeGrantAuto, activeGrantConfirmed, activeGrantOfferCorrob,\n"
                    "                   activeGrantReuseSigner, activeGrantCancelled,\n"
                    "                   activeGrantKpExpired,\n"
                    "                   liveGrantSlots, retainedPairs,",
                )
            ],
            "CommitFirstAndRemovalSafety",
        ),
        (
            "commit-first-discards-grant",
            [
                (
                    "          /\\ leafRemoved' = IF isActive THEN \"active_covered\" ELSE \"retained_covered\"\n"
                    "          /\\ UNCHANGED <<activeGrantId, livePrivKeys, retainedPairs>>\n"
                    "          /\\ badCommitFirstOrRemoval' =",
                    "          /\\ leafRemoved' = IF isActive THEN \"active_covered\" ELSE \"retained_covered\"\n"
                    "          /\\ activeGrantId' = 0\n"
                    "          /\\ livePrivKeys' = {}\n"
                    "          /\\ UNCHANGED retainedPairs\n"
                    "          /\\ badCommitFirstOrRemoval' =",
                )
            ],
            "CommitFirstAndRemovalSafety",
        ),
        (
            "unrelated-removal-keeps-grant",
            [
                (
                    "    /\\ epPhase' = \"exhausted\"\n"
                    "    /\\ activeGrantId' = 0\n"
                    "    /\\ activeGrantCoord' = 0\n"
                    "    /\\ activeGrantEp' = 0\n"
                    "    /\\ liveGrantSlots' = {}\n"
                    "    /\\ livePrivKeys' = {}\n"
                    "    /\\ retainedPairs' = {}",
                    "    /\\ epPhase' = \"exhausted\"\n"
                    "    /\\ UNCHANGED <<activeGrantId, activeGrantCoord, activeGrantEp, liveGrantSlots, livePrivKeys, retainedPairs>>",
                )
            ],
            "CommitFirstAndRemovalSafety",
        ),
        # 8. Withdrawn held carrier vs post-install withdrawal
        (
            "withdraw-held-discards-grant",
            [
                (
                    "WithdrawHeldWelcome ==\n"
                    "    /\\ Live\n"
                    "    /\\ epPhase = \"granted\"\n"
                    "    /\\ welcomeHeld\n"
                    "    /\\ welcomeHeld' = FALSE\n"
                    "    /\\ UNCHANGED <<copyState, activeGrantId, livePrivKeys>>",
                    "WithdrawHeldWelcome ==\n"
                    "    /\\ Live\n"
                    "    /\\ epPhase = \"granted\"\n"
                    "    /\\ welcomeHeld\n"
                    "    /\\ welcomeHeld' = FALSE\n"
                    "    /\\ activeGrantId' = 0\n"
                    "    /\\ livePrivKeys' = {}\n"
                    "    /\\ UNCHANGED copyState",
                )
            ],
            "WithdrawnCarrierSafety",
        ),
        (
            "withdraw-undoes-install",
            [
                (
                    "WithdrawAfterInstall ==\n"
                    "    /\\ Live\n"
                    "    /\\ epPhase = \"healed\"\n"
                    "    /\\ sawWithdrawAfterInstallStood' =\n"
                    "          IF TrackWitnesses THEN TRUE ELSE sawWithdrawAfterInstallStood\n"
                    "    /\\ UNCHANGED <<reqVars, grantVars, netSibVars, monitorVars,",
                    "WithdrawAfterInstall ==\n"
                    "    /\\ Live\n"
                    "    /\\ epPhase = \"healed\"\n"
                    "    /\\ epPhase' = \"idle\"\n"
                    "    /\\ sawWithdrawAfterInstallStood' =\n"
                    "          IF TrackWitnesses THEN TRUE ELSE sawWithdrawAfterInstallStood\n"
                    "    /\\ UNCHANGED <<copyState, reqEpoch, reqBranch, localClean, chatSignerAlive,\n"
                    "                   localBaseline, probeBaseline, probeCopyState,\n"
                    "                   episode, attemptsUsed, leafRemoved, localGate, gateOutcome,\n"
                    "                   chatReopenedActive, postJoinSelfUpdate,\n"
                    "                   grantVars, netSibVars, monitorVars,",
                )
            ],
            "WithdrawnCarrierSafety",
        ),
        # 9. Post-grant Disbanding / Leaving / Reinitializing gate outcomes (a), (b), (c)
        (
            "gate-outcome-a-clears-gate",
            [
                (
                    "             ELSE /\\ UNCHANGED <<copyState, chatSignerAlive, localGate, gateOutcome>>\n"
                    "                  /\\ epPhase' = IF attemptsUsed = MaxEpisodes \\/ localGate # \"none\"\n"
                    "                                THEN \"exhausted\" ELSE \"idle\"\n"
                    "                  /\\ wasExhausted' = (wasExhausted \\/ (attemptsUsed = MaxEpisodes))\n"
                    "                  /\\ sawGateOutcomeAUnchanged' =",
                    "             ELSE /\\ localGate' = \"none\"\n"
                    "                  /\\ UNCHANGED <<copyState, chatSignerAlive, gateOutcome>>\n"
                    "                  /\\ epPhase' = IF attemptsUsed = MaxEpisodes \\/ localGate # \"none\"\n"
                    "                                THEN \"exhausted\" ELSE \"idle\"\n"
                    "                  /\\ wasExhausted' = (wasExhausted \\/ (attemptsUsed = MaxEpisodes))\n"
                    "                  /\\ sawGateOutcomeAUnchanged' =",
                )
            ],
            "PostGrantGateOutcomesSafe",
        ),
        (
            "gate-outcome-b-reopens-chat",
            [
                (
                    "    /\\ IF localGate = \"disbanding\"\n"
                    "       THEN /\\ gateOutcome' = \"preserved_disbanding\"\n"
                    "            /\\ chatReopenedActive' = FALSE\n"
                    "            /\\ postJoinSelfUpdate' = FALSE",
                    "    /\\ IF localGate = \"disbanding\"\n"
                    "       THEN /\\ gateOutcome' = \"preserved_disbanding\"\n"
                    "            /\\ chatReopenedActive' = TRUE\n"
                    "            /\\ postJoinSelfUpdate' = TRUE",
                )
            ],
            "PostGrantGateOutcomesSafe",
        ),
        (
            "gate-outcome-b-keeps-reinit",
            [
                (
                    "       ELSE IF localGate = \"reinitializing\"\n"
                    "       THEN /\\ gateOutcome' = \"reinit_cleared\"\n"
                    "            /\\ localGate' = \"none\"\n"
                    "            /\\ chatReopenedActive' = TRUE\n"
                    "            /\\ postJoinSelfUpdate' = TRUE",
                    "       ELSE IF localGate = \"reinitializing\"\n"
                    "       THEN /\\ gateOutcome' = \"reinit_cleared\"\n"
                    "            /\\ UNCHANGED localGate\n"
                    "            /\\ chatReopenedActive' = TRUE\n"
                    "            /\\ postJoinSelfUpdate' = TRUE",
                )
            ],
            "PostGrantGateOutcomesSafe",
        ),
        (
            "gate-outcome-c-keeps-disband-leaving",
            [
                (
                    "                  /\\ gateOutcome' =\n"
                    "                        IF localGate = \"disbanding\" THEN \"disband_failed\"\n"
                    "                        ELSE IF localGate = \"leaving\" THEN \"leave_ended\"\n"
                    "                        ELSE gateOutcome\n"
                    "                  /\\ localGate' = \"none\"\n"
                    "                  /\\ wasExhausted' = TRUE\n"
                    "                  /\\ sawGateOutcomeCDisbandFailed' =",
                    "                  /\\ UNCHANGED <<localGate, gateOutcome>>\n"
                    "                  /\\ wasExhausted' = TRUE\n"
                    "                  /\\ sawGateOutcomeCDisbandFailed' =",
                )
            ],
            "PostGrantGateOutcomesSafe",
        ),
        # 10. Single-winner selection & commit uniqueness
        (
            "racing-grants",
            [
                (
                    "AutoIssueGrant(s, reuseSigner) ==\n"
                    "    /\\ Live\n"
                    "    /\\ epPhase = \"probing\"\n"
                    "    /\\ settleClosed\n"
                    "    /\\ BestOffer(s)\n"
                    "    /\\ activeGrantId = 0\n"
                    "    /\\ liveGrantSlots = {}",
                    "AutoIssueGrant(s, reuseSigner) ==\n"
                    "    /\\ Live\n"
                    "    /\\ epPhase \\in {\"probing\", \"granted\"}\n"
                    "    /\\ (epPhase = \"probing\" => (settleClosed /\\ BestOffer(s)))\n"
                    "    /\\ s \\notin liveGrantSlots",
                )
            ],
            "AtMostOneLiveGrant",
        ),
        (
            "duplicate-commit-same-grant",
            [
                (
                    "CoordinatorCommit(gId, ep, s) ==\n"
                    "    /\\ SibOnline(s)\n"
                    "    /\\ <<gId, ep, s>> \\in wireGrants\n"
                    "    /\\ gId \\notin committedGrants",
                    "CoordinatorCommit(gId, ep, s) ==\n"
                    "    /\\ SibOnline(s)\n"
                    "    /\\ <<gId, ep, s>> \\in wireGrants\n"
                    "    /\\ commitsPerGrant[gId] < 2",
                )
            ],
            "AtMostOneLiveGrant",
        ),
        # 11. Already-converged spam guard
        (
            "commit-when-converged",
            [
                (
                    "               IF ~sibHasLeaf[s] THEN \"ineligible\"\n"
                    "               ELSE IF SibConvergedWithProbe(s, isUsable) THEN \"already_converged\"\n"
                    "               ELSE \"eligible\"",
                    "               IF ~sibHasLeaf[s] THEN \"ineligible\"\n"
                    "               ELSE \"eligible\"",
                ),
                (
                    "    /\\ coordRefusedEp[s] # ep\n"
                    "    /\\ ~SibConvergedWithProbe(s, coordCtxProbeUsable[s])\n"
                    "    /\\ sibHasLeaf[s]",
                    "    /\\ coordRefusedEp[s] # ep\n"
                    "    /\\ sibHasLeaf[s]",
                ),
            ],
            "NoCommitWhenConverged",
        ),
        # 12. No resurrection of removed leaf (TOCTOU)
        (
            "commit-without-leaf-toctou",
            [
                (
                    "    /\\ ~SibConvergedWithProbe(s, coordCtxProbeUsable[s])\n"
                    "    /\\ sibHasLeaf[s]\n"
                    "    /\\ ~(coordCtxProbeUsable[s] /\\ coordCtxOfferCorrob[s] /\\ ~sibActualCorrob[s])",
                    "    /\\ ~SibConvergedWithProbe(s, coordCtxProbeUsable[s])\n"
                    "    /\\ ~(coordCtxProbeUsable[s] /\\ coordCtxOfferCorrob[s] /\\ ~sibActualCorrob[s])",
                )
            ],
            "NoResurrectRemovedLeaf",
        ),
        # 13. Crash/restart durability: budget & grant deduplication
        (
            "restart-rearms-budget",
            [
                (
                    "Restart ==\n"
                    "    /\\ crashed\n"
                    "    /\\ crashed' = FALSE\n"
                    "    /\\ sawExhaustedRestart' =\n"
                    "          IF TrackWitnesses /\\ epPhase = \"exhausted\" THEN TRUE ELSE sawExhaustedRestart\n"
                    "    /\\ UNCHANGED <<reqVars, grantVars, netSibVars,",
                    "Restart ==\n"
                    "    /\\ crashed\n"
                    "    /\\ crashed' = FALSE\n"
                    "    /\\ attemptsUsed' = 0\n"
                    "    /\\ epPhase' = IF epPhase = \"exhausted\" THEN \"idle\" ELSE epPhase\n"
                    "    /\\ sawExhaustedRestart' =\n"
                    "          IF TrackWitnesses /\\ epPhase = \"exhausted\" THEN TRUE ELSE sawExhaustedRestart\n"
                    "    /\\ UNCHANGED <<copyState, reqEpoch, reqBranch, localClean, chatSignerAlive,\n"
                    "                   localBaseline, probeBaseline, probeCopyState, episode,\n"
                    "                   leafRemoved, localGate, gateOutcome,\n"
                    "                   chatReopenedActive, postJoinSelfUpdate,\n"
                    "                   grantVars, netSibVars,",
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
                    "    /\\ epPhase \\in {\"probing\", \"awaiting_grant_confirm\", \"granted\", \"pending_install_confirm\", \"exhausted\"}\n"
                    "    /\\ crashed' = TRUE\n"
                    "    /\\ crashUsed' = TRUE\n"
                    "    /\\ sibOffer' = [s \\in Siblings |-> \"none\"]\n"
                    "    /\\ settleClosed' = FALSE\n"
                    "    /\\ sawCrashedInGranted' =\n"
                    "          IF TrackWitnesses /\\ epPhase = \"granted\" THEN TRUE ELSE sawCrashedInGranted\n"
                    "    /\\ UNCHANGED <<reqVars, grantVars,",
                    "Crash ==\n"
                    "    /\\ Live\n"
                    "    /\\ ~crashUsed\n"
                    "    /\\ epPhase \\in {\"probing\", \"awaiting_grant_confirm\", \"granted\", \"pending_install_confirm\", \"exhausted\"}\n"
                    "    /\\ crashed' = TRUE\n"
                    "    /\\ crashUsed' = TRUE\n"
                    "    /\\ epPhase' = IF epPhase = \"granted\" THEN \"probing\" ELSE epPhase\n"
                    "    /\\ activeGrantId' = IF epPhase = \"granted\" THEN 0 ELSE activeGrantId\n"
                    "    /\\ liveGrantSlots' = IF epPhase = \"granted\" THEN {} ELSE liveGrantSlots\n"
                    "    /\\ sibOffer' = [s \\in Siblings |-> \"none\"]\n"
                    "    /\\ settleClosed' = FALSE\n"
                    "    /\\ sawCrashedInGranted' =\n"
                    "          IF TrackWitnesses /\\ epPhase = \"granted\" THEN TRUE ELSE sawCrashedInGranted\n"
                    "    /\\ UNCHANGED <<copyState, reqEpoch, reqBranch, localClean, chatSignerAlive,\n"
                    "                   localBaseline, probeBaseline, probeCopyState, episode, attemptsUsed,\n"
                    "                   leafRemoved, localGate, gateOutcome,\n"
                    "                   chatReopenedActive, postJoinSelfUpdate,\n"
                    "                   chosenOfferSlot, chosenOfferExpired, nextGrantId,\n"
                    "                   activeGrantCoord, activeGrantEp,\n"
                    "                   activeGrantAuto, activeGrantConfirmed, activeGrantOfferCorrob,\n"
                    "                   activeGrantReuseSigner, activeGrantCancelled,\n"
                    "                   activeGrantStagingExpired, activeGrantKpExpired,\n"
                    "                   livePrivKeys, retainedPairs, supersededGrants, consumedGrants,\n"
                    "                   welcomeHeld, pendingInstallValid, pendingInstallBaseline,",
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
            [("    /\\ WF_vars(AnyCoordinatorCommit)\n", "")],
            "EventuallyHealsOrAwaitsConfirm",
        ),
        (
            "drop-silent-refusal-expiry-fairness",
            [("    /\\ WF_vars(ExpireSilentRefusedStaging)\n", "")],
            "EventuallyHealsOrAwaitsConfirm",
        ),
        (
            "drop-withdraw-held-fairness",
            [("    /\\ WF_vars(WithdrawHeldWelcome)\n", "")],
            "EventuallyHealsOrAwaitsConfirm",
        ),
        (
            "drop-retire-expired-fairness",
            [("    /\\ WF_vars(RetireExpiredOrStaleGrant)\n", "")],
            "StalePendingOfferEventuallyRetires",
        ),
        (
            "ignore-corroboration-ranking",
            [
                (
                    "BestOffer(s) ==\n"
                    "    /\\ s \\in EligibleOffers\n"
                    "    /\\ IF CorrobAheadOffers # {}\n"
                    "       THEN s \\in CorrobAheadOffers /\\ (\\A o \\in CorrobAheadOffers : s <= o)\n"
                    "       ELSE IF CorrobOffers # {}\n"
                    "       THEN s \\in CorrobOffers /\\ (\\A o \\in CorrobOffers : s <= o)\n"
                    "       ELSE IF AheadOffers # {}\n"
                    "       THEN s \\in AheadOffers /\\ (\\A o \\in AheadOffers : s <= o)\n"
                    "       ELSE (\\A o \\in EligibleOffers : s <= o)",
                    "BestOffer(s) ==\n"
                    "    /\\ s \\in EligibleOffers\n"
                    "    /\\ (\\A o \\in EligibleOffers : s <= o)",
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
        ("already-converged-spam", "NoAlreadyConvergedSpam"),
        ("unrecoverable-quiet-chat-heals", "NoUnrecoverableQuietHeal"),
        ("461-held-on-usable", "No461HeldUsable"),
        ("461-installs-on-unrecoverable", "No461InstalledUnrecoverable"),
        ("461-installs-on-removed", "No461InstalledRemoved"),
        ("pre-grant-confirm-uncorroborated", "NoPreGrantConfirmUncorrob"),
        ("pre-grant-confirm-not-ahead", "NoPreGrantConfirmNotAhead"),
        ("pre-grant-confirm-unclean-local", "NoPreGrantConfirmUnclean"),
        ("pre-grant-blocked-by-intervening-commit", "NoPreGrantBlockedByInterveningCommit"),
        ("pre-grant-blocked-by-same-epoch-send", "NoPreGrantBlockedBySameEpochSend"),
        ("post-grant-baseline-break-confirms", "NoPostGrantBaselineBreakConfirm"),
        ("post-grant-same-epoch-send-confirms", "NoPostGrantSameEpochSendConfirm"),
        ("coord-switch-downgrade-refused", "NoCoordSwitchDowngradeRefused"),
        ("coord-lost-context-refused", "NoCoordLostContextRefused"),
        ("coord-refusal-survives-replay", "NoCoordRefusalSurvivesReplay"),
        ("welcome-downgrade-auto-confirms", "NoWelcomeDowngradeAutoConfirm"),
        ("welcome-downgrade-pre-confirmed", "NoWelcomeDowngradePreConfirm"),
        ("welcome-downgrade-commit-first", "NoWelcomeDowngradeCommitFirst"),
        ("cancel-keeps-keys-and-confirms", "NoCancelKeepsKeysAndConfirms"),
        ("staging-expiry-allows-install", "NoStagingExpireAllowsInstall"),
        ("chained-supersede-retained-commit-install", "NoChainedSupersedeRetainedCommitInstall"),
        ("confirmed-uncorroborated-supersede", "NoConfirmedUncorrobSupersede"),
        ("refused-supersede-no-retain", "NoRefusedSupersedeNoRetain"),
        ("commit-first-auto-heal", "NoCommitFirstAutoHeal"),
        ("unrelated-removal-discards", "NoUnrelatedRemovalDiscards"),
        ("held-welcome-withdrawn", "NoHeldWelcomeWithdrawn"),
        ("withdrawn-then-resend-healed", "NoWithdrawnThenResendHealed"),
        ("withdraw-after-install-stood", "NoWithdrawAfterInstallStood"),
        ("gate-outcome-a-unchanged", "NoGateOutcomeAUnchanged"),
        ("gate-outcome-b-disband-preserved", "NoGateOutcomeBDisbandPreserved"),
        ("gate-outcome-b-leave-preserved", "NoGateOutcomeBLeavePreserved"),
        ("gate-outcome-b-reinit-cleared", "NoGateOutcomeBReinitCleared"),
        ("gate-outcome-c-disband-failed", "NoGateOutcomeCDisbandFailed"),
        ("gate-outcome-c-leave-ended", "NoGateOutcomeCLeaveEnded"),
        ("toctou-leaf-removal-blocks-commit", "NoToctouLeafRefuse"),
        ("crash-during-granted-heals", "NoCrashGrantedHeal"),
        ("exhausted-survives-restart", "NoExhaustedRestart"),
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
        "Check bounded sibling chat recovery (marmot#574) safety, liveness and sensitivity.",
        build_cases,
        default_timeout=600,
        extra_tlc_args=("-lncheck", "final"),
        temporal_cases={
            "unfair",
            "mutant-drop-commit-fairness",
            "mutant-drop-silent-refusal-expiry-fairness",
            "mutant-drop-withdraw-held-fairness",
            "mutant-drop-retire-expired-fairness",
            "mutant-ignore-corroboration-ranking",
        },
    )
