------------------------ MODULE SiblingRecovery ------------------------
(* Bounded TLA+ model of Sibling Chat Recovery (mdk#5252, marmot#574
   0fb60c8c7f2a96866d492932c5ed08b1538cc005, KIND_SIBLING_RECOVERY = 479).

   Models one requester device and two sibling devices (Siblings = {1, 2}) in
   the account's trusted device group across finite epochs/branches, up to
   MaxEpisodes = 2 probe episodes and up to MaxGrantId = 3 grant generations
   (supporting chained timeout supersession A -> B -> C), covering:
   - Strict 4-message handshake (probe -> offer -> grant -> recovery_welcome)
     and D72 structural isolation for unsolicited kind 461 (SiblingWelcome).
   - Probe-time durable baseline binding (lifecycle, local leaf, canonical
     epoch/authenticator, local gates, locally authored messages / same-epoch
     sends), never reset on grant or restart, with Commit-first exception
     scoped strictly to the active grant's own matching replacement Commit.
   - Pre-grant consent on usable (Stable) copies: automatic grant requires
     intact baseline, offer.epoch > probe.epoch, offer.corroborated == TRUE,
     and local assurance of no uncorroborated local changes; otherwise explicit
     user confirmation is required before signing grant.
   - Durable coordinator (probe, offer) context through probe.expires_at,
     actual-parent corroboration recheck before staging, durable refusal on
     usable-copy true -> false downgrade or missing context across restart and
     replay, and requester-side Welcome corroboration downgrade guard across
     all paths (automatic grant, pre-confirmed grant, Commit-first delivery).
   - Separate grant staging expiry (grant.expires_at) vs Welcome eligibility
     (Lifetime.not_after / available_until), cancellation without discarding
     active_grant private keys (withdrawing prior consent), timeout
     supersession after grant.expires_at with explicit confirmation when old
     grant reused the signer, durable retention of public
     (coordinator_key_hash, key_package_ref) pairs across chained supersessions
     and restarts (refusing supersession if retention fails), deletion of
     unused superseded private keys (preserving shared chat signer), and
     rejection of superseded Welcomes.
   - Commit-first delivery (active-grant covered vs retained-pair covered vs
     unrelated removal), withdrawn unconsumed held recovery_welcome carrier
     (awaiting external ratchet tree) vs post-install withdrawal, and all three
     post-grant Disbanding / Leaving / Reinitializing gate outcomes.
   - Preserved invariants: single-winner selection (AtMostOneLiveGrant),
     already-converged spam guard (NoCommitWhenConverged), removed-leaf
     non-resurrection including TOCTOU (NoResurrectRemovedLeaf), and
     crash/restart budget and grant durability.

   Crypto verification of device tags, Ed25519 / ML-DSA-44 SiblingRecoveryGrantTBS
   signatures, Blossom ratchet-tree blob transfer, numeric clocks/cooldowns,
   and optional scoped delta kind 473 history delivery belong to engine,
   session, and simulator tests rather than this abstract state machine.
*)
EXTENDS Naturals, FiniteSets, TLC

CONSTANTS FairRun, TrackWitnesses

TargetGroup == 1
Siblings == {1, 2}
MaxEpisodes == 2
MaxGrantId == 3
MaxFaults == 2
ProbeEpoch == 1
ProbeBranch == "fork"

CopyStates == {"usable", "unrecoverable", "removed"}
SibKinds == {"converged", "ahead_corrob", "ahead_uncorrob", "not_ahead_corrob", "removed_leaf", "offline"}
EpPhases == {"idle", "probing", "awaiting_grant_confirm", "granted", "pending_install_confirm", "healed", "exhausted"}
OfferReplies == {"none", "eligible", "already_converged", "ineligible"}
LeafRemovedStates == {"none", "active_covered", "retained_covered", "unrelated"}
LocalGates == {"none", "disbanding", "leaving", "reinitializing"}
GateOutcomes == {"none", "preserved_disbanding", "preserved_leaving", "disband_failed", "leave_ended", "reinit_cleared"}
MismatchFields == {"group", "req_id", "coord_slot", "kp_ref", "reinit_psk", "wrong_signer"}

\* Canonical sibling pairs covering every asymmetric tie-break, race, mixed
\* reply, pre-grant consent reason, offline sibling, and failure mode without
\* redundant symmetric permutations.
UsableInitSibPairs == {
    <<"ahead_corrob", "ahead_corrob">>,
    <<"ahead_uncorrob", "ahead_corrob">>,
    <<"not_ahead_corrob", "ahead_corrob">>,
    <<"ahead_corrob", "offline">>,
    <<"ahead_corrob", "converged">>,
    <<"converged", "converged">>,
    <<"ahead_uncorrob", "offline">>,
    <<"not_ahead_corrob", "offline">>,
    <<"removed_leaf", "offline">>,
    <<"offline", "offline">>
}

UnrecInitSibPairs == {
    <<"ahead_corrob", "ahead_corrob">>,
    <<"ahead_corrob", "offline">>,
    <<"converged", "offline">>,
    <<"removed_leaf", "offline">>,
    <<"offline", "offline">>
}

VARIABLES
    \* Requester durable copy, baseline continuity, episode, removal, and gate state.
    copyState, reqEpoch, reqBranch, localClean, chatSignerAlive,
    localBaseline, probeBaseline, probeCopyState,
    episode, attemptsUsed, epPhase,
    leafRemoved, localGate, gateOutcome,
    chatReopenedActive, postJoinSelfUpdate,
    \* Durable requester offer/grant ledger, key inventory, and retained pairs.
    chosenOfferSlot, chosenOfferExpired,
    nextGrantId, activeGrantId, activeGrantCoord, activeGrantEp,
    activeGrantAuto, activeGrantConfirmed, activeGrantOfferCorrob,
    activeGrantReuseSigner, activeGrantCancelled,
    activeGrantStagingExpired, activeGrantKpExpired,
    liveGrantSlots, livePrivKeys, retainedPairs,
    supersededGrants, consumedGrants,
    welcomeHeld, pendingInstallValid, pendingInstallBaseline,
    \* Sibling state, volatile probe settle buffer, durable coordinator context, and wire state.
    sibKind, sibHasLeaf, sibActualCorrob,
    sibOffer, settleClosed,
    coordCtxEp, coordCtxProbeUsable, coordCtxOfferCorrob, coordRefusedEp,
    wireGrants, committedGrants, emittedWelcomes, receivedWelcomes,
    \* Bounded faults and specification monitors (never read by enabling guards).
    crashed, crashUsed, faultCount, epKillUsed, supersedeUsed,
    replacedUsableVia461, usableReplacedWithoutValidGrant,
    badPreGrantAuto, badInstallConsent, badCoordStaging, badSupersession,
    badCommitFirstOrRemoval, badWithdrawnCarrier, badPostGrantGate,
    grantsIssuedNoSupersedeInEp, commitsInEpNoSupersede, commitsPerGrant,
    committedWhileConverged, committedWithoutLeaf,
    maxAttemptsSeen, wasExhausted, maxLocalBaselineSeen, trueBaselineBroken,
    everRefusedEp, everHealed, expectedRetainedPairs,
    chosenOfferExpiredLatch, grantKpExpiredLatch,
    corrobMissedWindow, downgradedWelcomeSeen,
    \* Reachability monitors (latched only when TrackWitnesses = TRUE).
    sawUsableAutoHeal, sawTwoSibRaceHeal, sawCorrobBeatUncorrob,
    sawAlreadyConvergedSpam, sawUnrecoverableQuietHeal,
    saw461HeldUsable, saw461InstalledUnrecoverable, saw461InstalledRemoved,
    sawPreGrantConfirmUncorrob, sawPreGrantConfirmNotAhead, sawPreGrantConfirmUnclean,
    sawPreGrantCommitBreak, sawPreGrantSameEpochBreak,
    sawPreGrantBlockedByInterveningCommit, sawPreGrantBlockedBySameEpochSend,
    sawPostGrantSameEpochBreak,
    sawPostGrantBaselineBreakConfirm, sawPostGrantSameEpochSendConfirm,
    sawCoordSwitchDowngradeRefused, sawCoordLostContextRefused,
    sawCoordRefusalSurvivesReplay,
    sawWelcomeDowngradeAutoConfirm, sawWelcomeDowngradePreConfirm,
    sawWelcomeDowngradeCommitFirst,
    sawCancelKeepsKeysAndConfirms, sawStagingExpireAllowsInstall,
    sawChainedGrant1Commit, sawChainedSupersedeRetainedCommitInstall,
    sawConfirmedUncorrobSupersede, sawRefusedSupersedeNoRetain,
    sawCommitFirstAutoHeal, sawUnrelatedRemovalDiscards,
    sawHeldWelcomeWithdrawn, sawWithdrawnThenResendHealed, sawWithdrawAfterInstallStood,
    sawGateOutcomeAUnchanged, sawGateOutcomeBDisbandPreserved,
    sawGateOutcomeBLeavePreserved, sawGateOutcomeBReinitCleared,
    sawGateOutcomeCDisbandFailed, sawGateOutcomeCLeaveEnded,
    sawToctouLeafRefuse, sawCrashedInGranted, sawCrashGrantedHeal,
    sawExhaustedRestart, sawOfflineSibStillHeals

reqVars == <<copyState, reqEpoch, reqBranch, localClean, chatSignerAlive,
             localBaseline, probeBaseline, probeCopyState,
             episode, attemptsUsed, epPhase,
             leafRemoved, localGate, gateOutcome,
             chatReopenedActive, postJoinSelfUpdate>>
grantVars == <<chosenOfferSlot, chosenOfferExpired,
               nextGrantId, activeGrantId, activeGrantCoord, activeGrantEp,
               activeGrantAuto, activeGrantConfirmed, activeGrantOfferCorrob,
               activeGrantReuseSigner, activeGrantCancelled,
               activeGrantStagingExpired, activeGrantKpExpired,
               liveGrantSlots, livePrivKeys, retainedPairs,
               supersededGrants, consumedGrants,
               welcomeHeld, pendingInstallValid, pendingInstallBaseline>>
netSibVars == <<sibKind, sibHasLeaf, sibActualCorrob,
                sibOffer, settleClosed,
                coordCtxEp, coordCtxProbeUsable, coordCtxOfferCorrob, coordRefusedEp,
                wireGrants, committedGrants, emittedWelcomes, receivedWelcomes>>
monitorVars == <<crashed, crashUsed, faultCount, epKillUsed, supersedeUsed,
                 replacedUsableVia461, usableReplacedWithoutValidGrant,
                 badPreGrantAuto, badInstallConsent, badCoordStaging, badSupersession,
                 badCommitFirstOrRemoval, badWithdrawnCarrier, badPostGrantGate,
                 grantsIssuedNoSupersedeInEp, commitsInEpNoSupersede, commitsPerGrant,
                 committedWhileConverged, committedWithoutLeaf,
                 maxAttemptsSeen, wasExhausted, maxLocalBaselineSeen, trueBaselineBroken,
                 everRefusedEp, everHealed, expectedRetainedPairs,
                 chosenOfferExpiredLatch, grantKpExpiredLatch,
                 corrobMissedWindow, downgradedWelcomeSeen>>
witnessVars == <<sawUsableAutoHeal, sawTwoSibRaceHeal, sawCorrobBeatUncorrob,
                 sawAlreadyConvergedSpam, sawUnrecoverableQuietHeal,
                 saw461HeldUsable, saw461InstalledUnrecoverable, saw461InstalledRemoved,
                 sawPreGrantConfirmUncorrob, sawPreGrantConfirmNotAhead, sawPreGrantConfirmUnclean,
                 sawPreGrantCommitBreak, sawPreGrantSameEpochBreak,
                 sawPreGrantBlockedByInterveningCommit, sawPreGrantBlockedBySameEpochSend,
                 sawPostGrantSameEpochBreak,
                 sawPostGrantBaselineBreakConfirm, sawPostGrantSameEpochSendConfirm,
                 sawCoordSwitchDowngradeRefused, sawCoordLostContextRefused,
                 sawCoordRefusalSurvivesReplay,
                 sawWelcomeDowngradeAutoConfirm, sawWelcomeDowngradePreConfirm,
                 sawWelcomeDowngradeCommitFirst,
                 sawCancelKeepsKeysAndConfirms, sawStagingExpireAllowsInstall,
                 sawChainedGrant1Commit, sawChainedSupersedeRetainedCommitInstall,
                 sawConfirmedUncorrobSupersede, sawRefusedSupersedeNoRetain,
                 sawCommitFirstAutoHeal, sawUnrelatedRemovalDiscards,
                 sawHeldWelcomeWithdrawn, sawWithdrawnThenResendHealed, sawWithdrawAfterInstallStood,
                 sawGateOutcomeAUnchanged, sawGateOutcomeBDisbandPreserved,
                 sawGateOutcomeBLeavePreserved, sawGateOutcomeBReinitCleared,
                 sawGateOutcomeCDisbandFailed, sawGateOutcomeCLeaveEnded,
                 sawToctouLeafRefuse, sawCrashedInGranted, sawCrashGrantedHeal,
                 sawExhaustedRestart, sawOfflineSibStillHeals>>

vars == <<reqVars, grantVars, netSibVars, monitorVars, witnessVars>>

Live == ~crashed

SibOnline(s) == sibKind[s] # "offline"
SibOfferEpoch(s) == IF sibKind[s] \in {"ahead_corrob", "ahead_uncorrob"} THEN 2 ELSE 1
SibOfferAhead(s) == SibOfferEpoch(s) > ProbeEpoch
SibOfferCorroborated(s) == sibKind[s] \in {"ahead_corrob", "not_ahead_corrob"}
\* Offer's reported corroboration for the current episode (captured at RespondToProbe).
OfferReportedCorrob(s) == coordCtxEp[s] = episode /\ coordCtxOfferCorrob[s]
\* Already converged ONLY when probe carried non-null (epoch, auth) (i.e. usable copy)
\* and sibling's settled tip matches it; Unrecoverable sends epoch = null.
SibConvergedWithProbe(s, isUsableProbe) ==
    isUsableProbe /\ sibKind[s] = "converged"

HealthyCorroboratedSib(s) ==
    sibKind[s] = "ahead_corrob" /\ sibHasLeaf[s] /\ sibActualCorrob[s]
HasHealthyCorroboratedSibling == \E s \in Siblings : HealthyCorroboratedSib(s)

AllOnlineReplied == \A s \in Siblings : SibOnline(s) => sibOffer[s] # "none"
EligibleOffers == {s \in Siblings : sibOffer[s] = "eligible"}
CorrobAheadOffers == {s \in EligibleOffers : OfferReportedCorrob(s) /\ SibOfferAhead(s)}
CorrobOffers == {s \in EligibleOffers : OfferReportedCorrob(s)}
AheadOffers == {s \in EligibleOffers : SibOfferAhead(s)}

BestOffer(s) ==
    /\ s \in EligibleOffers
    /\ IF CorrobAheadOffers # {}
       THEN s \in CorrobAheadOffers /\ (\A o \in CorrobAheadOffers : s <= o)
       ELSE IF CorrobOffers # {}
       THEN s \in CorrobOffers /\ (\A o \in CorrobOffers : s <= o)
       ELSE IF AheadOffers # {}
       THEN s \in AheadOffers /\ (\A o \in AheadOffers : s <= o)
       ELSE (\A o \in EligibleOffers : s <= o)

(* Pre-grant automatic authorization predicate (#574):
   - Recheck initiation eligibility (no local gate, no removal).
   - Usable (Stable) copy requires intact probe baseline, offer.epoch > probe.epoch,
     offer.corroborated == TRUE, and local assurance of no uncorroborated local changes.
   - Unrecoverable copy requires intact probe baseline.
   (Offer expiry is modeled in awaiting_grant_confirm via ExpirePreGrantOffer.) *)
CanAutoGrant(s) ==
    /\ localGate = "none"
    /\ leafRemoved = "none"
    /\ localBaseline = probeBaseline
    /\ IF copyState = "usable"
       THEN /\ SibOfferAhead(s)
            /\ OfferReportedCorrob(s)
            /\ localClean
       ELSE copyState = "unrecoverable"

(* Specification oracle for pre-grant automatic authorization (never mutated). *)
TrueCanAutoGrant(s) ==
    /\ localGate = "none"
    /\ leafRemoved = "none"
    /\ localBaseline = probeBaseline
    /\ ~trueBaselineBroken
    /\ IF copyState = "usable"
       THEN /\ SibOfferAhead(s)
            /\ OfferReportedCorrob(s)
            /\ localClean
       ELSE copyState = "unrecoverable"

(* Implementation guard checked on kind 479 recovery_welcome tentative validation
   and refusal checks (never bypassable by confirmation). *)
GrantMatchesWelcome(grp, reqId, coordSlot, kpRef, reinitPsk, wrongSigner) ==
    /\ activeGrantId # 0
    /\ ~activeGrantKpExpired
    /\ leafRemoved # "unrelated"
    /\ copyState # "removed"
    /\ grp = TargetGroup
    /\ reqId = activeGrantEp
    /\ coordSlot = activeGrantCoord
    /\ kpRef = activeGrantId
    /\ kpRef \in livePrivKeys
    /\ kpRef \notin supersededGrants
    /\ kpRef \notin consumedGrants
    /\ ~reinitPsk
    /\ ~wrongSigner

(* Specification oracle for matching valid grant (never mutated). *)
TrueGrantMatchesWelcome(grp, reqId, coordSlot, kpRef, reinitPsk, wrongSigner) ==
    /\ activeGrantId # 0
    /\ ~activeGrantKpExpired
    /\ ~grantKpExpiredLatch
    /\ leafRemoved # "unrelated"
    /\ copyState # "removed"
    /\ grp = TargetGroup
    /\ reqId = activeGrantEp
    /\ coordSlot = activeGrantCoord
    /\ kpRef = activeGrantId
    /\ kpRef \in livePrivKeys
    /\ kpRef \notin supersededGrants
    /\ kpRef \notin consumedGrants
    /\ ~reinitPsk
    /\ ~wrongSigner

(* Corroboration downgrade check (#574): applies on ALL paths (automatic grant,
   pre-confirmed grant, and Commit-first delivery). *)
CorrobDowngraded(welCorrob) == activeGrantOfferCorrob /\ ~welCorrob

(* Implementation guard for automatic installation (#574). *)
CanAutoInstall(welCorrob, welAhead) ==
    /\ (activeGrantAuto \/ activeGrantConfirmed)
    /\ ~activeGrantCancelled
    /\ localBaseline = probeBaseline
    /\ localGate = "none"
    /\ leafRemoved # "retained_covered"
    /\ ~CorrobDowngraded(welCorrob)
    /\ (activeGrantAuto /\ probeCopyState = "usable") => (welAhead /\ welCorrob /\ localClean)

(* Specification oracle for automatic installation (never mutated). *)
TrueCanAutoInstall(welCorrob, welAhead) ==
    /\ (activeGrantAuto \/ activeGrantConfirmed)
    /\ ~activeGrantCancelled
    /\ localBaseline = probeBaseline
    /\ ~trueBaselineBroken
    /\ localGate = "none"
    /\ leafRemoved # "retained_covered"
    /\ ~(activeGrantOfferCorrob /\ ~welCorrob)
    /\ (activeGrantAuto /\ probeCopyState = "usable") => (welAhead /\ welCorrob /\ localClean)

Init ==
    /\ copyState \in CopyStates
    /\ reqEpoch = ProbeEpoch
    /\ reqBranch = ProbeBranch
    /\ chatSignerAlive = (copyState # "removed")
    /\ localBaseline = 1
    /\ probeBaseline = 0
    /\ probeCopyState = "none"
    /\ IF copyState = "usable"
       THEN \/ /\ localClean = TRUE
               /\ \E pair \in UsableInitSibPairs :
                    sibKind = [s \in Siblings |-> IF s = 1 THEN pair[1] ELSE pair[2]]
            \/ /\ localClean = FALSE
               /\ \E pair \in {<<"ahead_corrob", "offline">>, <<"ahead_corrob", "ahead_corrob">>} :
                    sibKind = [s \in Siblings |-> IF s = 1 THEN pair[1] ELSE pair[2]]
       ELSE IF copyState = "unrecoverable"
            THEN /\ localClean = TRUE
                 /\ \E pair \in UnrecInitSibPairs :
                      sibKind = [s \in Siblings |-> IF s = 1 THEN pair[1] ELSE pair[2]]
            ELSE /\ localClean = TRUE
                 /\ sibKind = [s \in Siblings |-> "ahead_corrob"]
    /\ sibHasLeaf = [s \in Siblings |-> sibKind[s] \notin {"removed_leaf", "offline"}]
    /\ sibActualCorrob = [s \in Siblings |-> SibOfferCorroborated(s)]
    /\ episode = 0
    /\ attemptsUsed = 0
    /\ epPhase = "idle"
    /\ leafRemoved = "none"
    /\ localGate = "none"
    /\ gateOutcome = "none"
    /\ chatReopenedActive = FALSE
    /\ postJoinSelfUpdate = FALSE
    /\ chosenOfferSlot = 0
    /\ chosenOfferExpired = FALSE
    /\ nextGrantId = 1
    /\ activeGrantId = 0
    /\ activeGrantCoord = 0
    /\ activeGrantEp = 0
    /\ activeGrantAuto = FALSE
    /\ activeGrantConfirmed = FALSE
    /\ activeGrantOfferCorrob = FALSE
    /\ activeGrantReuseSigner = FALSE
    /\ activeGrantCancelled = FALSE
    /\ activeGrantStagingExpired = FALSE
    /\ activeGrantKpExpired = FALSE
    /\ liveGrantSlots = {}
    /\ livePrivKeys = {}
    /\ retainedPairs = {}
    /\ supersededGrants = {}
    /\ consumedGrants = {}
    /\ welcomeHeld = FALSE
    /\ pendingInstallValid = FALSE
    /\ pendingInstallBaseline = 0
    /\ sibOffer = [s \in Siblings |-> "none"]
    /\ settleClosed = FALSE
    /\ coordCtxEp = [s \in Siblings |-> 0]
    /\ coordCtxProbeUsable = [s \in Siblings |-> FALSE]
    /\ coordCtxOfferCorrob = [s \in Siblings |-> FALSE]
    /\ coordRefusedEp = [s \in Siblings |-> 0]
    /\ wireGrants = {}
    /\ committedGrants = {}
    /\ emittedWelcomes = {}
    /\ receivedWelcomes = {}
    /\ crashed = FALSE
    /\ crashUsed = FALSE
    /\ faultCount = 0
    /\ epKillUsed = FALSE
    /\ supersedeUsed = 0
    /\ replacedUsableVia461 = FALSE
    /\ usableReplacedWithoutValidGrant = FALSE
    /\ badPreGrantAuto = FALSE
    /\ badInstallConsent = FALSE
    /\ badCoordStaging = FALSE
    /\ badSupersession = FALSE
    /\ badCommitFirstOrRemoval = FALSE
    /\ badWithdrawnCarrier = FALSE
    /\ badPostGrantGate = FALSE
    /\ grantsIssuedNoSupersedeInEp = [ep \in 1..MaxEpisodes |-> 0]
    /\ commitsInEpNoSupersede = [ep \in 1..MaxEpisodes |-> 0]
    /\ commitsPerGrant = [g \in 1..MaxGrantId |-> 0]
    /\ committedWhileConverged = FALSE
    /\ committedWithoutLeaf = FALSE
    /\ maxAttemptsSeen = 0
    /\ wasExhausted = FALSE
    /\ maxLocalBaselineSeen = 1
    /\ trueBaselineBroken = FALSE
    /\ everRefusedEp = [s \in Siblings |-> 0]
    /\ everHealed = FALSE
    /\ expectedRetainedPairs = {}
    /\ chosenOfferExpiredLatch = FALSE
    /\ grantKpExpiredLatch = FALSE
    /\ corrobMissedWindow = FALSE
    /\ downgradedWelcomeSeen = FALSE
    /\ sawUsableAutoHeal = FALSE
    /\ sawTwoSibRaceHeal = FALSE
    /\ sawCorrobBeatUncorrob = FALSE
    /\ sawAlreadyConvergedSpam = FALSE
    /\ sawUnrecoverableQuietHeal = FALSE
    /\ saw461HeldUsable = FALSE
    /\ saw461InstalledUnrecoverable = FALSE
    /\ saw461InstalledRemoved = FALSE
    /\ sawPreGrantConfirmUncorrob = FALSE
    /\ sawPreGrantConfirmNotAhead = FALSE
    /\ sawPreGrantConfirmUnclean = FALSE
    /\ sawPreGrantCommitBreak = FALSE
    /\ sawPreGrantSameEpochBreak = FALSE
    /\ sawPreGrantBlockedByInterveningCommit = FALSE
    /\ sawPreGrantBlockedBySameEpochSend = FALSE
    /\ sawPostGrantSameEpochBreak = FALSE
    /\ sawPostGrantBaselineBreakConfirm = FALSE
    /\ sawPostGrantSameEpochSendConfirm = FALSE
    /\ sawCoordSwitchDowngradeRefused = FALSE
    /\ sawCoordLostContextRefused = FALSE
    /\ sawCoordRefusalSurvivesReplay = FALSE
    /\ sawWelcomeDowngradeAutoConfirm = FALSE
    /\ sawWelcomeDowngradePreConfirm = FALSE
    /\ sawWelcomeDowngradeCommitFirst = FALSE
    /\ sawCancelKeepsKeysAndConfirms = FALSE
    /\ sawStagingExpireAllowsInstall = FALSE
    /\ sawChainedGrant1Commit = FALSE
    /\ sawChainedSupersedeRetainedCommitInstall = FALSE
    /\ sawConfirmedUncorrobSupersede = FALSE
    /\ sawRefusedSupersedeNoRetain = FALSE
    /\ sawCommitFirstAutoHeal = FALSE
    /\ sawUnrelatedRemovalDiscards = FALSE
    /\ sawHeldWelcomeWithdrawn = FALSE
    /\ sawWithdrawnThenResendHealed = FALSE
    /\ sawWithdrawAfterInstallStood = FALSE
    /\ sawGateOutcomeAUnchanged = FALSE
    /\ sawGateOutcomeBDisbandPreserved = FALSE
    /\ sawGateOutcomeBLeavePreserved = FALSE
    /\ sawGateOutcomeBReinitCleared = FALSE
    /\ sawGateOutcomeCDisbandFailed = FALSE
    /\ sawGateOutcomeCLeaveEnded = FALSE
    /\ sawToctouLeafRefuse = FALSE
    /\ sawCrashedInGranted = FALSE
    /\ sawCrashGrantedHeal = FALSE
    /\ sawExhaustedRestart = FALSE
    /\ sawOfflineSibStillHeals = FALSE

(* ---------------- 1. Probe & Offer Settle Phase ---------------- *)

StartEpisode ==
    /\ Live
    /\ copyState \in {"usable", "unrecoverable"}
    /\ localGate = "none"
    /\ leafRemoved = "none"
    /\ epPhase = "idle"
    /\ attemptsUsed < MaxEpisodes
    /\ nextGrantId <= MaxGrantId
    /\ episode' = episode + 1
    /\ attemptsUsed' = attemptsUsed + 1
    /\ maxAttemptsSeen' = IF attemptsUsed + 1 > maxAttemptsSeen
                          THEN attemptsUsed + 1 ELSE maxAttemptsSeen
    /\ probeCopyState' = copyState
    /\ probeBaseline' = localBaseline
    /\ trueBaselineBroken' = FALSE
    /\ epPhase' = "probing"
    /\ sibOffer' = [s \in Siblings |-> "none"]
    /\ settleClosed' = FALSE
    /\ UNCHANGED <<copyState, reqEpoch, reqBranch, localClean, chatSignerAlive,
                   localBaseline, leafRemoved, localGate, gateOutcome,
                   chatReopenedActive, postJoinSelfUpdate,
                   grantVars,
                   sibKind, sibHasLeaf, sibActualCorrob,
                   coordCtxEp, coordCtxProbeUsable, coordCtxOfferCorrob, coordRefusedEp,
                   wireGrants, committedGrants, emittedWelcomes, receivedWelcomes,
                   crashed, crashUsed, faultCount, epKillUsed, supersedeUsed,
                   replacedUsableVia461, usableReplacedWithoutValidGrant,
                   badPreGrantAuto, badInstallConsent, badCoordStaging, badSupersession,
                   badCommitFirstOrRemoval, badWithdrawnCarrier, badPostGrantGate,
                   grantsIssuedNoSupersedeInEp, commitsInEpNoSupersede, commitsPerGrant,
                   committedWhileConverged, committedWithoutLeaf,
                   wasExhausted, maxLocalBaselineSeen, everRefusedEp, everHealed, expectedRetainedPairs,
                   chosenOfferExpiredLatch, grantKpExpiredLatch, corrobMissedWindow,
                   downgradedWelcomeSeen, witnessVars>>

RespondToProbe(s) ==
    /\ Live
    /\ epPhase = "probing"
    /\ ~settleClosed
    /\ SibOnline(s)
    /\ sibOffer[s] = "none"
    /\ LET isUsable == (probeCopyState = "usable")
           reply ==
               IF ~sibHasLeaf[s] THEN "ineligible"
               ELSE IF SibConvergedWithProbe(s, isUsable) THEN "already_converged"
               ELSE "eligible"
       IN /\ sibOffer' = [sibOffer EXCEPT ![s] = reply]
          /\ IF reply \in {"eligible", "already_converged"}
             THEN /\ coordCtxEp' = [coordCtxEp EXCEPT ![s] = episode]
                  /\ coordCtxProbeUsable' = [coordCtxProbeUsable EXCEPT ![s] = isUsable]
                  /\ coordCtxOfferCorrob' = [coordCtxOfferCorrob EXCEPT ![s] = sibActualCorrob[s]]
             ELSE UNCHANGED <<coordCtxEp, coordCtxProbeUsable, coordCtxOfferCorrob>>
          /\ sawAlreadyConvergedSpam' =
                IF TrackWitnesses /\ reply = "already_converged"
                THEN TRUE ELSE sawAlreadyConvergedSpam
    /\ UNCHANGED <<reqVars, grantVars,
                   sibKind, sibHasLeaf, sibActualCorrob, settleClosed,
                   coordRefusedEp, wireGrants, committedGrants, emittedWelcomes, receivedWelcomes,
                   monitorVars,
                   sawUsableAutoHeal, sawTwoSibRaceHeal, sawCorrobBeatUncorrob,
                   sawUnrecoverableQuietHeal,
                   saw461HeldUsable, saw461InstalledUnrecoverable, saw461InstalledRemoved,
                   sawPreGrantConfirmUncorrob, sawPreGrantConfirmNotAhead, sawPreGrantConfirmUnclean,
                   sawPreGrantCommitBreak, sawPreGrantSameEpochBreak,
                   sawPreGrantBlockedByInterveningCommit, sawPreGrantBlockedBySameEpochSend,
                   sawPostGrantSameEpochBreak,
                   sawPostGrantBaselineBreakConfirm, sawPostGrantSameEpochSendConfirm,
                   sawCoordSwitchDowngradeRefused, sawCoordLostContextRefused,
                   sawCoordRefusalSurvivesReplay,
                   sawWelcomeDowngradeAutoConfirm, sawWelcomeDowngradePreConfirm,
                   sawWelcomeDowngradeCommitFirst,
                   sawCancelKeepsKeysAndConfirms, sawStagingExpireAllowsInstall,
                   sawChainedGrant1Commit, sawChainedSupersedeRetainedCommitInstall,
                   sawConfirmedUncorrobSupersede, sawRefusedSupersedeNoRetain,
                   sawCommitFirstAutoHeal, sawUnrelatedRemovalDiscards,
                   sawHeldWelcomeWithdrawn, sawWithdrawnThenResendHealed, sawWithdrawAfterInstallStood,
                   sawGateOutcomeAUnchanged, sawGateOutcomeBDisbandPreserved,
                   sawGateOutcomeBLeavePreserved, sawGateOutcomeBReinitCleared,
                   sawGateOutcomeCDisbandFailed, sawGateOutcomeCLeaveEnded,
                   sawToctouLeafRefuse, sawCrashedInGranted, sawCrashGrantedHeal,
                   sawExhaustedRestart, sawOfflineSibStillHeals>>

CloseSettleWindow ==
    /\ Live
    /\ epPhase = "probing"
    /\ ~settleClosed
    /\ (AllOnlineReplied \/ EligibleOffers # {})
    /\ settleClosed' = TRUE
    /\ corrobMissedWindow' =
          (corrobMissedWindow \/ (HasHealthyCorroboratedSibling /\ CorrobAheadOffers = {}))
    /\ UNCHANGED <<reqVars, grantVars,
                   sibKind, sibHasLeaf, sibActualCorrob, sibOffer,
                   coordCtxEp, coordCtxProbeUsable, coordCtxOfferCorrob, coordRefusedEp,
                   wireGrants, committedGrants, emittedWelcomes, receivedWelcomes,
                   crashed, crashUsed, faultCount, epKillUsed, supersedeUsed,
                   replacedUsableVia461, usableReplacedWithoutValidGrant,
                   badPreGrantAuto, badInstallConsent, badCoordStaging, badSupersession,
                   badCommitFirstOrRemoval, badWithdrawnCarrier, badPostGrantGate,
                   grantsIssuedNoSupersedeInEp, commitsInEpNoSupersede, commitsPerGrant,
                   committedWhileConverged, committedWithoutLeaf,
                   maxAttemptsSeen, wasExhausted, maxLocalBaselineSeen, trueBaselineBroken,
                   everRefusedEp, everHealed, expectedRetainedPairs, chosenOfferExpiredLatch, grantKpExpiredLatch,
                   downgradedWelcomeSeen, witnessVars>>

FinishProbeNoEligible ==
    /\ Live
    /\ epPhase = "probing"
    /\ settleClosed
    /\ EligibleOffers = {}
    /\ epPhase' = IF attemptsUsed = MaxEpisodes THEN "exhausted" ELSE "idle"
    /\ wasExhausted' = (wasExhausted \/ (attemptsUsed = MaxEpisodes))
    /\ sibOffer' = [x \in Siblings |-> "none"]
    /\ settleClosed' = FALSE
    /\ UNCHANGED <<copyState, reqEpoch, reqBranch, localClean, chatSignerAlive,
                   localBaseline, probeBaseline, probeCopyState,
                   episode, attemptsUsed, leafRemoved, localGate, gateOutcome,
                   chatReopenedActive, postJoinSelfUpdate,
                   grantVars,
                   sibKind, sibHasLeaf, sibActualCorrob,
                   coordCtxEp, coordCtxProbeUsable, coordCtxOfferCorrob, coordRefusedEp,
                   wireGrants, committedGrants, emittedWelcomes, receivedWelcomes,
                   crashed, crashUsed, faultCount, epKillUsed, supersedeUsed,
                   replacedUsableVia461, usableReplacedWithoutValidGrant,
                   badPreGrantAuto, badInstallConsent, badCoordStaging, badSupersession,
                   badCommitFirstOrRemoval, badWithdrawnCarrier, badPostGrantGate,
                   grantsIssuedNoSupersedeInEp, commitsInEpNoSupersede, commitsPerGrant,
                   committedWhileConverged, committedWithoutLeaf,
                   maxAttemptsSeen, maxLocalBaselineSeen, trueBaselineBroken,
                   everRefusedEp, everHealed, expectedRetainedPairs, chosenOfferExpiredLatch, grantKpExpiredLatch,
                   corrobMissedWindow, downgradedWelcomeSeen, witnessVars>>

(* ---------------- 2. Pre-Grant Consent & Grant Issuance ---------------- *)

SignAndSendGrant(s, isAuto, reuseSigner) ==
    LET gId == nextGrantId
    IN /\ epPhase' = "granted"
       /\ sibOffer' = [x \in Siblings |-> "none"]
       /\ settleClosed' = FALSE
       /\ chosenOfferSlot' = 0
       /\ chosenOfferExpired' = FALSE
       /\ chosenOfferExpiredLatch' = FALSE
       /\ nextGrantId' = nextGrantId + 1
       /\ activeGrantId' = gId
       /\ activeGrantCoord' = s
       /\ activeGrantEp' = episode
       /\ activeGrantAuto' = isAuto
       /\ activeGrantConfirmed' = ~isAuto
       /\ activeGrantOfferCorrob' = OfferReportedCorrob(s)
       /\ activeGrantReuseSigner' = reuseSigner
       /\ activeGrantCancelled' = FALSE
       /\ activeGrantStagingExpired' = FALSE
       /\ activeGrantKpExpired' = FALSE
       /\ grantKpExpiredLatch' = FALSE
       /\ liveGrantSlots' = liveGrantSlots \cup {s}
       /\ livePrivKeys' = livePrivKeys \cup {gId}
       /\ retainedPairs' = {}
       /\ expectedRetainedPairs' = {}
       /\ welcomeHeld' = FALSE
       /\ pendingInstallValid' = FALSE
       /\ pendingInstallBaseline' = 0
       /\ wireGrants' = wireGrants \cup {<<gId, episode, s>>}
       /\ grantsIssuedNoSupersedeInEp' = [grantsIssuedNoSupersedeInEp EXCEPT ![episode] = @ + 1]

AutoIssueGrant(s, reuseSigner) ==
    /\ Live
    /\ epPhase = "probing"
    /\ settleClosed
    /\ BestOffer(s)
    /\ activeGrantId = 0
    /\ liveGrantSlots = {}
    /\ nextGrantId <= MaxGrantId
    /\ ((episode = 2 \/ copyState # "usable" \/ ~localClean) => reuseSigner = TRUE)
    /\ CanAutoGrant(s)
    /\ SignAndSendGrant(s, TRUE, reuseSigner)
    /\ badPreGrantAuto' = (badPreGrantAuto \/ ~TrueCanAutoGrant(s))
    /\ UNCHANGED <<copyState, reqEpoch, reqBranch, localClean, chatSignerAlive,
                   localBaseline, probeBaseline, probeCopyState,
                   episode, attemptsUsed, leafRemoved, localGate, gateOutcome,
                   chatReopenedActive, postJoinSelfUpdate,
                   supersededGrants, consumedGrants,
                   sibKind, sibHasLeaf, sibActualCorrob,
                   coordCtxEp, coordCtxProbeUsable, coordCtxOfferCorrob, coordRefusedEp,
                   committedGrants, emittedWelcomes, receivedWelcomes,
                   crashed, crashUsed, faultCount, epKillUsed, supersedeUsed,
                   replacedUsableVia461, usableReplacedWithoutValidGrant,
                   badInstallConsent, badCoordStaging, badSupersession,
                   badCommitFirstOrRemoval, badWithdrawnCarrier, badPostGrantGate,
                   commitsInEpNoSupersede, commitsPerGrant,
                   committedWhileConverged, committedWithoutLeaf,
                   maxAttemptsSeen, wasExhausted, maxLocalBaselineSeen, trueBaselineBroken,
                   everRefusedEp, everHealed, corrobMissedWindow, downgradedWelcomeSeen, witnessVars>>

HoldOfferForPreGrantConfirm(s) ==
    /\ Live
    /\ epPhase = "probing"
    /\ settleClosed
    /\ BestOffer(s)
    /\ activeGrantId = 0
    /\ ~CanAutoGrant(s)
    /\ epPhase' = "awaiting_grant_confirm"
    /\ sibOffer' = [x \in Siblings |-> "none"]
    /\ settleClosed' = FALSE
    /\ chosenOfferSlot' = s
    /\ chosenOfferExpired' = FALSE
    /\ chosenOfferExpiredLatch' = FALSE
    /\ sawPreGrantConfirmUncorrob' =
          IF TrackWitnesses /\ copyState = "usable" /\ ~OfferReportedCorrob(s)
          THEN TRUE ELSE sawPreGrantConfirmUncorrob
    /\ sawPreGrantConfirmNotAhead' =
          IF TrackWitnesses /\ copyState = "usable" /\ OfferReportedCorrob(s) /\ ~SibOfferAhead(s)
          THEN TRUE ELSE sawPreGrantConfirmNotAhead
    /\ sawPreGrantConfirmUnclean' =
          IF TrackWitnesses /\ copyState = "usable" /\ OfferReportedCorrob(s) /\ SibOfferAhead(s) /\ ~localClean
          THEN TRUE ELSE sawPreGrantConfirmUnclean
    /\ sawPreGrantBlockedByInterveningCommit' =
          IF TrackWitnesses /\ sawPreGrantCommitBreak
             /\ copyState = "usable" /\ OfferReportedCorrob(s) /\ SibOfferAhead(s) /\ localClean
          THEN TRUE ELSE sawPreGrantBlockedByInterveningCommit
    /\ sawPreGrantBlockedBySameEpochSend' =
          IF TrackWitnesses /\ sawPreGrantSameEpochBreak
             /\ copyState = "usable" /\ OfferReportedCorrob(s) /\ SibOfferAhead(s) /\ localClean
          THEN TRUE ELSE sawPreGrantBlockedBySameEpochSend
    /\ UNCHANGED <<copyState, reqEpoch, reqBranch, localClean, chatSignerAlive,
                   localBaseline, probeBaseline, probeCopyState,
                   episode, attemptsUsed, leafRemoved, localGate, gateOutcome,
                   chatReopenedActive, postJoinSelfUpdate,
                   nextGrantId, activeGrantId, activeGrantCoord, activeGrantEp,
                   activeGrantAuto, activeGrantConfirmed, activeGrantOfferCorrob,
                   activeGrantReuseSigner, activeGrantCancelled,
                   activeGrantStagingExpired, activeGrantKpExpired,
                   liveGrantSlots, livePrivKeys, retainedPairs,
                   supersededGrants, consumedGrants,
                   welcomeHeld, pendingInstallValid, pendingInstallBaseline,
                   sibKind, sibHasLeaf, sibActualCorrob,
                   coordCtxEp, coordCtxProbeUsable, coordCtxOfferCorrob, coordRefusedEp,
                   wireGrants, committedGrants, emittedWelcomes, receivedWelcomes,
                   crashed, crashUsed, faultCount, epKillUsed, supersedeUsed,
                   replacedUsableVia461, usableReplacedWithoutValidGrant,
                   badPreGrantAuto, badInstallConsent, badCoordStaging, badSupersession,
                   badCommitFirstOrRemoval, badWithdrawnCarrier, badPostGrantGate,
                   grantsIssuedNoSupersedeInEp, commitsInEpNoSupersede, commitsPerGrant,
                   committedWhileConverged, committedWithoutLeaf,
                   maxAttemptsSeen, wasExhausted, maxLocalBaselineSeen, trueBaselineBroken,
                   everRefusedEp, everHealed, expectedRetainedPairs, grantKpExpiredLatch, corrobMissedWindow,
                   downgradedWelcomeSeen,
                   sawUsableAutoHeal, sawTwoSibRaceHeal, sawCorrobBeatUncorrob,
                   sawAlreadyConvergedSpam, sawUnrecoverableQuietHeal,
                   saw461HeldUsable, saw461InstalledUnrecoverable, saw461InstalledRemoved,
                   sawPreGrantCommitBreak, sawPreGrantSameEpochBreak,
                   sawPostGrantSameEpochBreak,
                   sawPostGrantBaselineBreakConfirm, sawPostGrantSameEpochSendConfirm,
                   sawCoordSwitchDowngradeRefused, sawCoordLostContextRefused,
                   sawCoordRefusalSurvivesReplay,
                   sawWelcomeDowngradeAutoConfirm, sawWelcomeDowngradePreConfirm,
                   sawWelcomeDowngradeCommitFirst,
                   sawCancelKeepsKeysAndConfirms, sawStagingExpireAllowsInstall,
                   sawChainedGrant1Commit, sawChainedSupersedeRetainedCommitInstall,
                   sawConfirmedUncorrobSupersede, sawRefusedSupersedeNoRetain,
                   sawCommitFirstAutoHeal, sawUnrelatedRemovalDiscards,
                   sawHeldWelcomeWithdrawn, sawWithdrawnThenResendHealed, sawWithdrawAfterInstallStood,
                   sawGateOutcomeAUnchanged, sawGateOutcomeBDisbandPreserved,
                   sawGateOutcomeBLeavePreserved, sawGateOutcomeBReinitCleared,
                   sawGateOutcomeCDisbandFailed, sawGateOutcomeCLeaveEnded,
                   sawToctouLeafRefuse, sawCrashedInGranted, sawCrashGrantedHeal,
                   sawExhaustedRestart, sawOfflineSibStillHeals>>

UserConfirmGrant(reuseSigner) ==
    /\ Live
    /\ epPhase = "awaiting_grant_confirm"
    /\ chosenOfferSlot \in Siblings
    /\ ~chosenOfferExpired
    /\ localGate = "none"
    /\ leafRemoved = "none"
    /\ copyState \in {"usable", "unrecoverable"}
    /\ activeGrantId = 0
    /\ liveGrantSlots = {}
    /\ nextGrantId <= MaxGrantId
    /\ reuseSigner = TRUE
    /\ SignAndSendGrant(chosenOfferSlot, FALSE, reuseSigner)
    /\ badPreGrantAuto' = (badPreGrantAuto \/ chosenOfferExpiredLatch)
    /\ UNCHANGED <<copyState, reqEpoch, reqBranch, localClean, chatSignerAlive,
                   localBaseline, probeBaseline, probeCopyState,
                   episode, attemptsUsed, leafRemoved, localGate, gateOutcome,
                   chatReopenedActive, postJoinSelfUpdate,
                   supersededGrants, consumedGrants,
                   sibKind, sibHasLeaf, sibActualCorrob,
                   coordCtxEp, coordCtxProbeUsable, coordCtxOfferCorrob, coordRefusedEp,
                   committedGrants, emittedWelcomes, receivedWelcomes,
                   crashed, crashUsed, faultCount, epKillUsed, supersedeUsed,
                   replacedUsableVia461, usableReplacedWithoutValidGrant,
                   badInstallConsent, badCoordStaging, badSupersession,
                   badCommitFirstOrRemoval, badWithdrawnCarrier, badPostGrantGate,
                   commitsInEpNoSupersede, commitsPerGrant,
                   committedWhileConverged, committedWithoutLeaf,
                   maxAttemptsSeen, wasExhausted, maxLocalBaselineSeen, trueBaselineBroken,
                   everRefusedEp, everHealed, corrobMissedWindow, downgradedWelcomeSeen, witnessVars>>

ExpirePreGrantOffer ==
    /\ Live
    /\ episode = 1
    /\ epPhase = "awaiting_grant_confirm"
    /\ ~chosenOfferExpired
    /\ ~epKillUsed
    /\ faultCount < MaxFaults
    /\ chosenOfferExpired' = TRUE
    /\ chosenOfferExpiredLatch' = TRUE
    /\ faultCount' = faultCount + 1
    /\ epKillUsed' = TRUE
    /\ UNCHANGED <<reqVars,
                   chosenOfferSlot,
                   nextGrantId, activeGrantId, activeGrantCoord, activeGrantEp,
                   activeGrantAuto, activeGrantConfirmed, activeGrantOfferCorrob,
                   activeGrantReuseSigner, activeGrantCancelled,
                   activeGrantStagingExpired, activeGrantKpExpired,
                   liveGrantSlots, livePrivKeys, retainedPairs,
                   supersededGrants, consumedGrants,
                   welcomeHeld, pendingInstallValid, pendingInstallBaseline,
                   netSibVars,
                   crashed, crashUsed, supersedeUsed,
                   replacedUsableVia461, usableReplacedWithoutValidGrant,
                   badPreGrantAuto, badInstallConsent, badCoordStaging, badSupersession,
                   badCommitFirstOrRemoval, badWithdrawnCarrier, badPostGrantGate,
                   grantsIssuedNoSupersedeInEp, commitsInEpNoSupersede, commitsPerGrant,
                   committedWhileConverged, committedWithoutLeaf,
                   maxAttemptsSeen, wasExhausted, maxLocalBaselineSeen, trueBaselineBroken,
                   everRefusedEp, everHealed, expectedRetainedPairs, grantKpExpiredLatch, corrobMissedWindow,
                   downgradedWelcomeSeen, witnessVars>>

RetirePreGrantOffer ==
    /\ Live
    /\ epPhase = "awaiting_grant_confirm"
    /\ (chosenOfferExpired \/ localGate # "none" \/ leafRemoved # "none")
    /\ epPhase' = IF attemptsUsed = MaxEpisodes THEN "exhausted" ELSE "idle"
    /\ wasExhausted' = (wasExhausted \/ (attemptsUsed = MaxEpisodes))
    /\ chosenOfferSlot' = 0
    /\ chosenOfferExpired' = FALSE
    /\ chosenOfferExpiredLatch' = FALSE
    /\ UNCHANGED <<copyState, reqEpoch, reqBranch, localClean, chatSignerAlive,
                   localBaseline, probeBaseline, probeCopyState,
                   episode, attemptsUsed, leafRemoved, localGate, gateOutcome,
                   chatReopenedActive, postJoinSelfUpdate,
                   nextGrantId, activeGrantId, activeGrantCoord, activeGrantEp,
                   activeGrantAuto, activeGrantConfirmed, activeGrantOfferCorrob,
                   activeGrantReuseSigner, activeGrantCancelled,
                   activeGrantStagingExpired, activeGrantKpExpired,
                   liveGrantSlots, livePrivKeys, retainedPairs,
                   supersededGrants, consumedGrants,
                   welcomeHeld, pendingInstallValid, pendingInstallBaseline,
                   netSibVars,
                   crashed, crashUsed, faultCount, epKillUsed, supersedeUsed,
                   replacedUsableVia461, usableReplacedWithoutValidGrant,
                   badPreGrantAuto, badInstallConsent, badCoordStaging, badSupersession,
                   badCommitFirstOrRemoval, badWithdrawnCarrier, badPostGrantGate,
                   grantsIssuedNoSupersedeInEp, commitsInEpNoSupersede, commitsPerGrant,
                   committedWhileConverged, committedWithoutLeaf,
                   maxAttemptsSeen, maxLocalBaselineSeen, trueBaselineBroken,
                   everRefusedEp, everHealed, expectedRetainedPairs, grantKpExpiredLatch, corrobMissedWindow,
                   downgradedWelcomeSeen, witnessVars>>

(* ---------------- 3. Coordinator Staging, Actual-Parent Recheck & Durable Refusal ---------------- *)

GrantStagingOpen(gId) ==
    /\ gId = activeGrantId
    /\ ~activeGrantStagingExpired
    /\ ~activeGrantKpExpired

CoordinatorCommit(gId, ep, s) ==
    /\ SibOnline(s)
    /\ <<gId, ep, s>> \in wireGrants
    /\ gId \notin committedGrants
    /\ GrantStagingOpen(gId)
    /\ coordCtxEp[s] = ep
    /\ coordRefusedEp[s] # ep
    /\ ~SibConvergedWithProbe(s, coordCtxProbeUsable[s])
    /\ sibHasLeaf[s]
    /\ ~(coordCtxProbeUsable[s] /\ coordCtxOfferCorrob[s] /\ ~sibActualCorrob[s])
    /\ committedGrants' = committedGrants \cup {gId}
    /\ commitsPerGrant' = [commitsPerGrant EXCEPT ![gId] = @ + 1]
    /\ commitsInEpNoSupersede' =
          IF supersedeUsed = 0
          THEN [commitsInEpNoSupersede EXCEPT ![ep] = @ + 1]
          ELSE commitsInEpNoSupersede
    /\ emittedWelcomes' = emittedWelcomes \cup {<<gId, s, sibActualCorrob[s], SibOfferAhead(s)>>}
    /\ committedWhileConverged' =
          (committedWhileConverged \/ SibConvergedWithProbe(s, coordCtxProbeUsable[s]))
    /\ committedWithoutLeaf' = (committedWithoutLeaf \/ ~sibHasLeaf[s])
    /\ badCoordStaging' =
          (badCoordStaging
           \/ (coordCtxEp[s] # ep)
           \/ (coordRefusedEp[s] = ep)
           \/ (everRefusedEp[s] = ep)
           \/ (coordCtxProbeUsable[s] /\ coordCtxOfferCorrob[s] /\ ~sibActualCorrob[s])
           \/ ~GrantStagingOpen(gId))
    /\ UNCHANGED <<reqVars, grantVars,
                   sibKind, sibHasLeaf, sibActualCorrob, sibOffer, settleClosed,
                   coordCtxEp, coordCtxProbeUsable, coordCtxOfferCorrob, coordRefusedEp,
                   wireGrants, receivedWelcomes,
                   crashed, crashUsed, faultCount, epKillUsed, supersedeUsed,
                   replacedUsableVia461, usableReplacedWithoutValidGrant,
                   badPreGrantAuto, badInstallConsent, badSupersession,
                   badCommitFirstOrRemoval, badWithdrawnCarrier, badPostGrantGate,
                   grantsIssuedNoSupersedeInEp,
                   maxAttemptsSeen, wasExhausted, maxLocalBaselineSeen, trueBaselineBroken,
                   everRefusedEp, everHealed, expectedRetainedPairs, chosenOfferExpiredLatch, grantKpExpiredLatch,
                   corrobMissedWindow, downgradedWelcomeSeen, witnessVars>>

(* Coordinator refuses staging on missing (probe, offer) context, usable-copy
   actual-parent corroboration downgrade (true -> false), or TOCTOU leaf removal,
   recording durable refusal coordRefusedEp[s] = ep through probe.expires_at. *)
CoordinatorRefuseStaging(s) ==
    /\ epPhase = "granted"
    /\ activeGrantId # 0
    /\ activeGrantCoord = s
    /\ activeGrantId \notin committedGrants
    /\ coordRefusedEp[s] # activeGrantEp
    /\ <<activeGrantId, activeGrantEp, s>> \in wireGrants
    /\ LET missingCtx == (coordCtxEp[s] # activeGrantEp)
           corrobLost == (coordCtxEp[s] = activeGrantEp /\ coordCtxProbeUsable[s]
                          /\ coordCtxOfferCorrob[s] /\ ~sibActualCorrob[s])
           leafGone == ~sibHasLeaf[s]
       IN /\ (missingCtx \/ corrobLost \/ leafGone)
          /\ coordRefusedEp' = [coordRefusedEp EXCEPT ![s] = activeGrantEp]
          /\ everRefusedEp' = [everRefusedEp EXCEPT ![s] = activeGrantEp]
          /\ sawCoordSwitchDowngradeRefused' =
                IF TrackWitnesses /\ corrobLost THEN TRUE ELSE sawCoordSwitchDowngradeRefused
          /\ sawCoordLostContextRefused' =
                IF TrackWitnesses /\ missingCtx THEN TRUE ELSE sawCoordLostContextRefused
          /\ sawToctouLeafRefuse' =
                IF TrackWitnesses /\ leafGone THEN TRUE ELSE sawToctouLeafRefuse
    /\ UNCHANGED <<reqVars, grantVars,
                   sibKind, sibHasLeaf, sibActualCorrob, sibOffer, settleClosed,
                   coordCtxEp, coordCtxProbeUsable, coordCtxOfferCorrob,
                   wireGrants, committedGrants, emittedWelcomes, receivedWelcomes,
                   crashed, crashUsed, faultCount, epKillUsed, supersedeUsed,
                   replacedUsableVia461, usableReplacedWithoutValidGrant,
                   badPreGrantAuto, badInstallConsent, badCoordStaging, badSupersession,
                   badCommitFirstOrRemoval, badWithdrawnCarrier, badPostGrantGate,
                   grantsIssuedNoSupersedeInEp, commitsInEpNoSupersede, commitsPerGrant,
                   committedWhileConverged, committedWithoutLeaf,
                   maxAttemptsSeen, wasExhausted, maxLocalBaselineSeen, trueBaselineBroken,
                   everHealed, expectedRetainedPairs, chosenOfferExpiredLatch, grantKpExpiredLatch,
                   corrobMissedWindow, downgradedWelcomeSeen,
                   sawUsableAutoHeal, sawTwoSibRaceHeal, sawCorrobBeatUncorrob,
                   sawAlreadyConvergedSpam, sawUnrecoverableQuietHeal,
                   saw461HeldUsable, saw461InstalledUnrecoverable, saw461InstalledRemoved,
                   sawPreGrantConfirmUncorrob, sawPreGrantConfirmNotAhead, sawPreGrantConfirmUnclean,
                   sawPreGrantCommitBreak, sawPreGrantSameEpochBreak,
                   sawPreGrantBlockedByInterveningCommit, sawPreGrantBlockedBySameEpochSend,
                   sawPostGrantSameEpochBreak,
                   sawPostGrantBaselineBreakConfirm, sawPostGrantSameEpochSendConfirm,
                   sawCoordRefusalSurvivesReplay,
                   sawWelcomeDowngradeAutoConfirm, sawWelcomeDowngradePreConfirm,
                   sawWelcomeDowngradeCommitFirst,
                   sawCancelKeepsKeysAndConfirms, sawStagingExpireAllowsInstall,
                   sawChainedGrant1Commit, sawChainedSupersedeRetainedCommitInstall,
                   sawConfirmedUncorrobSupersede, sawRefusedSupersedeNoRetain,
                   sawCommitFirstAutoHeal, sawUnrelatedRemovalDiscards,
                   sawHeldWelcomeWithdrawn, sawWithdrawnThenResendHealed, sawWithdrawAfterInstallStood,
                   sawGateOutcomeAUnchanged, sawGateOutcomeBDisbandPreserved,
                   sawGateOutcomeBLeavePreserved, sawGateOutcomeBReinitCleared,
                   sawGateOutcomeCDisbandFailed, sawGateOutcomeCLeaveEnded,
                   sawCrashedInGranted, sawCrashGrantedHeal,
                   sawExhaustedRestart, sawOfflineSibStillHeals>>

(* Replay an already-refused grant to the coordinator: durable coordRefusedEp
   prevents revival (even if the coordinator later regains corroboration or restarts). *)
CoordinatorRegainCorrob(s) ==
    /\ epPhase = "granted"
    /\ activeGrantId # 0
    /\ activeGrantCoord = s
    /\ coordRefusedEp[s] = activeGrantEp
    /\ ~sibActualCorrob[s]
    /\ sibActualCorrob' = [sibActualCorrob EXCEPT ![s] = TRUE]
    /\ UNCHANGED <<reqVars, grantVars,
                   sibKind, sibHasLeaf, sibOffer, settleClosed,
                   coordCtxEp, coordCtxProbeUsable, coordCtxOfferCorrob, coordRefusedEp,
                   wireGrants, committedGrants, emittedWelcomes, receivedWelcomes,
                   monitorVars, witnessVars>>

CoordinatorReplayRefusedGrant(gId, ep, s) ==
    /\ SibOnline(s)
    /\ <<gId, ep, s>> \in wireGrants
    /\ coordRefusedEp[s] = ep
    /\ gId \notin committedGrants
    /\ sawCoordRefusalSurvivesReplay' =
          IF TrackWitnesses THEN TRUE ELSE sawCoordRefusalSurvivesReplay
    /\ UNCHANGED <<reqVars, grantVars, netSibVars, monitorVars,
                   sawUsableAutoHeal, sawTwoSibRaceHeal, sawCorrobBeatUncorrob,
                   sawAlreadyConvergedSpam, sawUnrecoverableQuietHeal,
                   saw461HeldUsable, saw461InstalledUnrecoverable, saw461InstalledRemoved,
                   sawPreGrantConfirmUncorrob, sawPreGrantConfirmNotAhead, sawPreGrantConfirmUnclean,
                   sawPreGrantCommitBreak, sawPreGrantSameEpochBreak,
                   sawPreGrantBlockedByInterveningCommit, sawPreGrantBlockedBySameEpochSend,
                   sawPostGrantSameEpochBreak,
                   sawPostGrantBaselineBreakConfirm, sawPostGrantSameEpochSendConfirm,
                   sawCoordSwitchDowngradeRefused, sawCoordLostContextRefused,
                   sawWelcomeDowngradeAutoConfirm, sawWelcomeDowngradePreConfirm,
                   sawWelcomeDowngradeCommitFirst,
                   sawCancelKeepsKeysAndConfirms, sawStagingExpireAllowsInstall,
                   sawChainedGrant1Commit, sawChainedSupersedeRetainedCommitInstall,
                   sawConfirmedUncorrobSupersede, sawRefusedSupersedeNoRetain,
                   sawCommitFirstAutoHeal, sawUnrelatedRemovalDiscards,
                   sawHeldWelcomeWithdrawn, sawWithdrawnThenResendHealed, sawWithdrawAfterInstallStood,
                   sawGateOutcomeAUnchanged, sawGateOutcomeBDisbandPreserved,
                   sawGateOutcomeBLeavePreserved, sawGateOutcomeBReinitCleared,
                   sawGateOutcomeCDisbandFailed, sawGateOutcomeCLeaveEnded,
                   sawToctouLeafRefuse, sawCrashedInGranted, sawCrashGrantedHeal,
                   sawExhaustedRestart, sawOfflineSibStillHeals>>

(* ---------------- 4. Commit-First Delivery & Unrelated Removal ---------------- *)

DeliverCommitFirst(gId, s) ==
    /\ Live
    /\ epPhase = "granted"
    /\ activeGrantId # 0
    /\ leafRemoved = "none"
    /\ gId \in committedGrants
    /\ \E ep \in 1..MaxEpisodes : <<gId, ep, s>> \in wireGrants
    /\ LET isActive == (gId = activeGrantId /\ s = activeGrantCoord)
           isRetained == (<<s, gId>> \in retainedPairs)
       IN /\ (isActive \/ isRetained)
          /\ leafRemoved' = IF isActive THEN "active_covered" ELSE "retained_covered"
          /\ UNCHANGED <<activeGrantId, livePrivKeys, retainedPairs>>
          /\ badCommitFirstOrRemoval' =
                (badCommitFirstOrRemoval
                 \/ (activeGrantId' # activeGrantId)
                 \/ (activeGrantId \notin livePrivKeys'))
          /\ sawChainedGrant1Commit' =
                IF TrackWitnesses /\ gId = 1 /\ activeGrantId = 3 /\ supersedeUsed = 2 /\ ~isActive
                THEN TRUE ELSE sawChainedGrant1Commit
    /\ UNCHANGED <<copyState, reqEpoch, reqBranch, localClean, chatSignerAlive,
                   localBaseline, probeBaseline, probeCopyState,
                   episode, attemptsUsed, epPhase, localGate, gateOutcome,
                   chatReopenedActive, postJoinSelfUpdate,
                   chosenOfferSlot, chosenOfferExpired, nextGrantId,
                   activeGrantCoord, activeGrantEp,
                   activeGrantAuto, activeGrantConfirmed, activeGrantOfferCorrob,
                   activeGrantReuseSigner, activeGrantCancelled,
                   activeGrantStagingExpired, activeGrantKpExpired,
                   liveGrantSlots, supersededGrants, consumedGrants,
                   welcomeHeld, pendingInstallValid, pendingInstallBaseline,
                   netSibVars,
                   crashed, crashUsed, faultCount, epKillUsed, supersedeUsed,
                   replacedUsableVia461, usableReplacedWithoutValidGrant,
                   badPreGrantAuto, badInstallConsent, badCoordStaging, badSupersession,
                   badWithdrawnCarrier, badPostGrantGate,
                   grantsIssuedNoSupersedeInEp, commitsInEpNoSupersede, commitsPerGrant,
                   committedWhileConverged, committedWithoutLeaf,
                   maxAttemptsSeen, wasExhausted, maxLocalBaselineSeen, trueBaselineBroken,
                   everRefusedEp, everHealed, expectedRetainedPairs,
                   chosenOfferExpiredLatch, grantKpExpiredLatch,
                   corrobMissedWindow, downgradedWelcomeSeen,
                   sawUsableAutoHeal, sawTwoSibRaceHeal, sawCorrobBeatUncorrob,
                   sawAlreadyConvergedSpam, sawUnrecoverableQuietHeal,
                   saw461HeldUsable, saw461InstalledUnrecoverable, saw461InstalledRemoved,
                   sawPreGrantConfirmUncorrob, sawPreGrantConfirmNotAhead, sawPreGrantConfirmUnclean,
                   sawPreGrantCommitBreak, sawPreGrantSameEpochBreak,
                   sawPreGrantBlockedByInterveningCommit, sawPreGrantBlockedBySameEpochSend,
                   sawPostGrantSameEpochBreak,
                   sawPostGrantBaselineBreakConfirm, sawPostGrantSameEpochSendConfirm,
                   sawCoordSwitchDowngradeRefused, sawCoordLostContextRefused,
                   sawCoordRefusalSurvivesReplay,
                   sawWelcomeDowngradeAutoConfirm, sawWelcomeDowngradePreConfirm,
                   sawWelcomeDowngradeCommitFirst,
                   sawCancelKeepsKeysAndConfirms, sawStagingExpireAllowsInstall,
                   sawChainedSupersedeRetainedCommitInstall,
                   sawConfirmedUncorrobSupersede, sawRefusedSupersedeNoRetain,
                   sawCommitFirstAutoHeal, sawUnrelatedRemovalDiscards,
                   sawHeldWelcomeWithdrawn, sawWithdrawnThenResendHealed, sawWithdrawAfterInstallStood,
                   sawGateOutcomeAUnchanged, sawGateOutcomeBDisbandPreserved,
                   sawGateOutcomeBLeavePreserved, sawGateOutcomeBReinitCleared,
                   sawGateOutcomeCDisbandFailed, sawGateOutcomeCLeaveEnded,
                   sawToctouLeafRefuse, sawCrashedInGranted, sawCrashGrantedHeal,
                   sawExhaustedRestart, sawOfflineSibStillHeals>>

DeliverUnrelatedRemoval ==
    /\ Live
    /\ epPhase \in {"granted", "pending_install_confirm"}
    /\ activeGrantId # 0
    /\ leafRemoved = "none"
    /\ (faultCount < MaxFaults \/ supersedeUsed > 0)
    /\ leafRemoved' = "unrelated"
    /\ copyState' = "removed"
    /\ chatSignerAlive' = FALSE
    /\ epPhase' = "exhausted"
    /\ activeGrantId' = 0
    /\ activeGrantCoord' = 0
    /\ activeGrantEp' = 0
    /\ liveGrantSlots' = {}
    /\ livePrivKeys' = {}
    /\ retainedPairs' = {}
    /\ expectedRetainedPairs' = {}
    /\ welcomeHeld' = FALSE
    /\ pendingInstallValid' = FALSE
    /\ pendingInstallBaseline' = 0
    /\ gateOutcome' =
          IF localGate = "disbanding" THEN "disband_failed"
          ELSE IF localGate = "leaving" THEN "leave_ended"
          ELSE gateOutcome
    /\ localGate' = "none"
    /\ faultCount' = IF faultCount < MaxFaults THEN faultCount + 1 ELSE faultCount
    /\ sawUnrelatedRemovalDiscards' =
          IF TrackWitnesses THEN TRUE ELSE sawUnrelatedRemovalDiscards
    /\ UNCHANGED <<reqEpoch, reqBranch, localClean,
                   localBaseline, probeBaseline, probeCopyState,
                   episode, attemptsUsed,
                   chatReopenedActive, postJoinSelfUpdate,
                   chosenOfferSlot, chosenOfferExpired, nextGrantId,
                   activeGrantAuto, activeGrantConfirmed, activeGrantOfferCorrob,
                   activeGrantReuseSigner, activeGrantCancelled,
                   activeGrantStagingExpired, activeGrantKpExpired,
                   supersededGrants, consumedGrants,
                   netSibVars,
                   crashed, crashUsed, epKillUsed, supersedeUsed,
                   replacedUsableVia461, usableReplacedWithoutValidGrant,
                   badPreGrantAuto, badInstallConsent, badCoordStaging, badSupersession,
                   badCommitFirstOrRemoval, badWithdrawnCarrier, badPostGrantGate,
                   grantsIssuedNoSupersedeInEp, commitsInEpNoSupersede, commitsPerGrant,
                   committedWhileConverged, committedWithoutLeaf,
                   maxAttemptsSeen, wasExhausted, maxLocalBaselineSeen, trueBaselineBroken,
                   everRefusedEp, everHealed, chosenOfferExpiredLatch, grantKpExpiredLatch,
                   corrobMissedWindow, downgradedWelcomeSeen,
                   sawUsableAutoHeal, sawTwoSibRaceHeal, sawCorrobBeatUncorrob,
                   sawAlreadyConvergedSpam, sawUnrecoverableQuietHeal,
                   saw461HeldUsable, saw461InstalledUnrecoverable, saw461InstalledRemoved,
                   sawPreGrantConfirmUncorrob, sawPreGrantConfirmNotAhead, sawPreGrantConfirmUnclean,
                   sawPreGrantCommitBreak, sawPreGrantSameEpochBreak,
                   sawPreGrantBlockedByInterveningCommit, sawPreGrantBlockedBySameEpochSend,
                   sawPostGrantSameEpochBreak,
                   sawPostGrantBaselineBreakConfirm, sawPostGrantSameEpochSendConfirm,
                   sawCoordSwitchDowngradeRefused, sawCoordLostContextRefused,
                   sawCoordRefusalSurvivesReplay,
                   sawWelcomeDowngradeAutoConfirm, sawWelcomeDowngradePreConfirm,
                   sawWelcomeDowngradeCommitFirst,
                   sawCancelKeepsKeysAndConfirms, sawStagingExpireAllowsInstall,
                   sawChainedGrant1Commit, sawChainedSupersedeRetainedCommitInstall,
                   sawConfirmedUncorrobSupersede, sawRefusedSupersedeNoRetain,
                   sawCommitFirstAutoHeal,
                   sawHeldWelcomeWithdrawn, sawWithdrawnThenResendHealed, sawWithdrawAfterInstallStood,
                   sawGateOutcomeAUnchanged, sawGateOutcomeBDisbandPreserved,
                   sawGateOutcomeBLeavePreserved, sawGateOutcomeBReinitCleared,
                   sawGateOutcomeCDisbandFailed, sawGateOutcomeCLeaveEnded,
                   sawToctouLeafRefuse, sawCrashedInGranted, sawCrashGrantedHeal,
                   sawExhaustedRestart, sawOfflineSibStillHeals>>

(* ---------------- 5. Welcome Admission, Corroboration Downgrade & Installation ---------------- *)

ApplyInstall(kpRef) ==
    /\ copyState' = "usable"
    /\ reqEpoch' = 2
    /\ reqBranch' = "canon"
    /\ epPhase' = "healed"
    /\ everHealed' = TRUE
    /\ consumedGrants' = consumedGrants \cup {kpRef}
    /\ livePrivKeys' = livePrivKeys \ {kpRef}
    /\ activeGrantId' = 0
    /\ activeGrantCoord' = 0
    /\ activeGrantEp' = 0
    /\ liveGrantSlots' = {}
    /\ retainedPairs' = {}
    /\ expectedRetainedPairs' = {}
    /\ welcomeHeld' = FALSE
    /\ pendingInstallValid' = FALSE
    /\ pendingInstallBaseline' = 0
    /\ IF localGate = "disbanding"
       THEN /\ gateOutcome' = "preserved_disbanding"
            /\ chatReopenedActive' = FALSE
            /\ postJoinSelfUpdate' = FALSE
            /\ UNCHANGED localGate
       ELSE IF localGate = "leaving"
       THEN /\ gateOutcome' = "preserved_leaving"
            /\ chatReopenedActive' = FALSE
            /\ postJoinSelfUpdate' = FALSE
            /\ UNCHANGED localGate
       ELSE IF localGate = "reinitializing"
       THEN /\ gateOutcome' = "reinit_cleared"
            /\ localGate' = "none"
            /\ chatReopenedActive' = TRUE
            /\ postJoinSelfUpdate' = TRUE
       ELSE /\ gateOutcome' = gateOutcome
            /\ chatReopenedActive' = TRUE
            /\ postJoinSelfUpdate' = TRUE
            /\ UNCHANGED localGate

AdmitRecoveryWelcome(grp, reqId, coordSlot, kpRef, welCorrob, welAhead, reinitPsk, wrongSigner, newReceived) ==
    IF GrantMatchesWelcome(grp, reqId, coordSlot, kpRef, reinitPsk, wrongSigner)
    THEN LET validGrant == TrueGrantMatchesWelcome(grp, reqId, coordSlot, kpRef, reinitPsk, wrongSigner)
             autoInstall == CanAutoInstall(welCorrob, welAhead)
         IN /\ receivedWelcomes' = newReceived
            /\ IF autoInstall
               THEN /\ ApplyInstall(kpRef)
                    /\ usableReplacedWithoutValidGrant' =
                          (usableReplacedWithoutValidGrant \/ ~validGrant)
                    /\ badInstallConsent' =
                          (badInstallConsent \/ ~TrueCanAutoInstall(welCorrob, welAhead))
                    /\ badSupersession' =
                          (badSupersession \/ (kpRef \in supersededGrants))
                    /\ badCommitFirstOrRemoval' =
                          (badCommitFirstOrRemoval \/ (leafRemoved = "unrelated") \/ (leafRemoved = "retained_covered"))
                    /\ sawUsableAutoHeal' =
                          IF TrackWitnesses /\ probeCopyState = "usable" /\ activeGrantAuto THEN TRUE ELSE sawUsableAutoHeal
                    /\ sawTwoSibRaceHeal' =
                          IF TrackWitnesses /\ probeCopyState = "usable" /\ sibKind[1] = "ahead_corrob" /\ sibKind[2] = "ahead_corrob"
                          THEN TRUE ELSE sawTwoSibRaceHeal
                    /\ sawCorrobBeatUncorrob' =
                          IF TrackWitnesses /\ probeCopyState = "usable" /\ sibKind[1] = "ahead_uncorrob" /\ sibKind[2] = "ahead_corrob" /\ coordSlot = 2
                          THEN TRUE ELSE sawCorrobBeatUncorrob
                    /\ sawUnrecoverableQuietHeal' =
                          IF TrackWitnesses /\ probeCopyState = "unrecoverable" /\ sibKind[coordSlot] = "converged"
                          THEN TRUE ELSE sawUnrecoverableQuietHeal
                    /\ sawStagingExpireAllowsInstall' =
                          IF TrackWitnesses /\ activeGrantStagingExpired THEN TRUE ELSE sawStagingExpireAllowsInstall
                    /\ sawCommitFirstAutoHeal' =
                          IF TrackWitnesses /\ leafRemoved = "active_covered" /\ activeGrantAuto THEN TRUE ELSE sawCommitFirstAutoHeal
                    /\ sawWithdrawnThenResendHealed' =
                          IF TrackWitnesses /\ sawHeldWelcomeWithdrawn THEN TRUE ELSE sawWithdrawnThenResendHealed
                    /\ sawCrashGrantedHeal' =
                          IF TrackWitnesses /\ sawCrashedInGranted /\ probeCopyState = "usable" THEN TRUE ELSE sawCrashGrantedHeal
                    /\ sawOfflineSibStillHeals' =
                          IF TrackWitnesses /\ probeCopyState = "usable" /\ (\E off \in Siblings : sibKind[off] = "offline")
                          THEN TRUE ELSE sawOfflineSibStillHeals
                    /\ sawConfirmedUncorrobSupersede' =
                          IF TrackWitnesses /\ activeGrantConfirmed /\ ~activeGrantOfferCorrob /\ supersedeUsed > 0
                          THEN TRUE ELSE sawConfirmedUncorrobSupersede
                    /\ UNCHANGED <<sawWelcomeDowngradeAutoConfirm, sawWelcomeDowngradePreConfirm,
                                   sawWelcomeDowngradeCommitFirst>>
               ELSE /\ epPhase' = "pending_install_confirm"
                    /\ pendingInstallValid' = validGrant
                    /\ pendingInstallBaseline' = localBaseline
                    /\ welcomeHeld' = FALSE
                    /\ sawWelcomeDowngradeAutoConfirm' =
                          IF TrackWitnesses /\ CorrobDowngraded(welCorrob) /\ activeGrantAuto /\ leafRemoved = "none"
                          THEN TRUE ELSE sawWelcomeDowngradeAutoConfirm
                    /\ sawWelcomeDowngradePreConfirm' =
                          IF TrackWitnesses /\ CorrobDowngraded(welCorrob) /\ ~activeGrantAuto /\ leafRemoved = "none"
                          THEN TRUE ELSE sawWelcomeDowngradePreConfirm
                    /\ sawWelcomeDowngradeCommitFirst' =
                          IF TrackWitnesses /\ CorrobDowngraded(welCorrob) /\ leafRemoved = "active_covered"
                          THEN TRUE ELSE sawWelcomeDowngradeCommitFirst
                    /\ UNCHANGED <<copyState, reqEpoch, reqBranch, localGate, gateOutcome,
                                   chatReopenedActive, postJoinSelfUpdate,
                                   activeGrantId, activeGrantCoord, activeGrantEp,
                                   liveGrantSlots, livePrivKeys, retainedPairs, consumedGrants,
                                   everHealed, expectedRetainedPairs,
                                   usableReplacedWithoutValidGrant, badInstallConsent,
                                   badSupersession, badCommitFirstOrRemoval,
                                   sawUsableAutoHeal, sawTwoSibRaceHeal, sawCorrobBeatUncorrob,
                                   sawUnrecoverableQuietHeal, sawStagingExpireAllowsInstall,
                                   sawCommitFirstAutoHeal, sawWithdrawnThenResendHealed,
                                   sawCrashGrantedHeal, sawOfflineSibStillHeals,
                                   sawConfirmedUncorrobSupersede>>
            /\ UNCHANGED <<localClean, chatSignerAlive, localBaseline, probeBaseline, probeCopyState,
                           episode, attemptsUsed, leafRemoved,
                           chosenOfferSlot, chosenOfferExpired, nextGrantId,
                           activeGrantAuto, activeGrantConfirmed, activeGrantOfferCorrob,
                           activeGrantReuseSigner, activeGrantCancelled,
                           activeGrantStagingExpired, activeGrantKpExpired,
                           supersededGrants,
                           sibKind, sibHasLeaf, sibActualCorrob, sibOffer, settleClosed,
                           coordCtxEp, coordCtxProbeUsable, coordCtxOfferCorrob, coordRefusedEp,
                           wireGrants, committedGrants, emittedWelcomes,
                           crashed, crashUsed, faultCount, epKillUsed, supersedeUsed,
                           replacedUsableVia461, badPreGrantAuto, badCoordStaging,
                           badWithdrawnCarrier, badPostGrantGate,
                           grantsIssuedNoSupersedeInEp, commitsInEpNoSupersede, commitsPerGrant,
                           committedWhileConverged, committedWithoutLeaf,
                           maxAttemptsSeen, wasExhausted, maxLocalBaselineSeen, trueBaselineBroken,
                           everRefusedEp, chosenOfferExpiredLatch, grantKpExpiredLatch,
                           corrobMissedWindow, downgradedWelcomeSeen,
                           sawAlreadyConvergedSpam,
                           saw461HeldUsable, saw461InstalledUnrecoverable, saw461InstalledRemoved,
                           sawPreGrantConfirmUncorrob, sawPreGrantConfirmNotAhead, sawPreGrantConfirmUnclean,
                           sawPreGrantCommitBreak, sawPreGrantSameEpochBreak,
                           sawPreGrantBlockedByInterveningCommit, sawPreGrantBlockedBySameEpochSend,
                           sawPostGrantSameEpochBreak,
                           sawPostGrantBaselineBreakConfirm, sawPostGrantSameEpochSendConfirm,
                           sawCoordSwitchDowngradeRefused, sawCoordLostContextRefused,
                           sawCoordRefusalSurvivesReplay,
                           sawCancelKeepsKeysAndConfirms,
                           sawChainedGrant1Commit, sawChainedSupersedeRetainedCommitInstall,
                           sawRefusedSupersedeNoRetain,
                           sawUnrelatedRemovalDiscards,
                           sawHeldWelcomeWithdrawn, sawWithdrawAfterInstallStood,
                           sawGateOutcomeAUnchanged, sawGateOutcomeBDisbandPreserved,
                           sawGateOutcomeBLeavePreserved, sawGateOutcomeBReinitCleared,
                           sawGateOutcomeCDisbandFailed, sawGateOutcomeCLeaveEnded,
                           sawToctouLeafRefuse, sawCrashedInGranted, sawExhaustedRestart>>
    ELSE /\ UNCHANGED <<reqVars, grantVars,
                        sibKind, sibHasLeaf, sibActualCorrob, sibOffer, settleClosed,
                        coordCtxEp, coordCtxProbeUsable, coordCtxOfferCorrob, coordRefusedEp,
                        wireGrants, committedGrants, emittedWelcomes, receivedWelcomes,
                        crashed, crashUsed, faultCount, epKillUsed, supersedeUsed,
                        replacedUsableVia461, usableReplacedWithoutValidGrant,
                        badPreGrantAuto, badInstallConsent, badCoordStaging, badSupersession,
                        badCommitFirstOrRemoval, badWithdrawnCarrier, badPostGrantGate,
                        grantsIssuedNoSupersedeInEp, commitsInEpNoSupersede, commitsPerGrant,
                        committedWhileConverged, committedWithoutLeaf,
                        maxAttemptsSeen, wasExhausted, maxLocalBaselineSeen, trueBaselineBroken,
                        everRefusedEp, everHealed, expectedRetainedPairs, chosenOfferExpiredLatch, grantKpExpiredLatch,
                        corrobMissedWindow, downgradedWelcomeSeen, witnessVars>>

ReceiveEmittedWelcome(gId, s, welCorrob, welAhead) ==
    /\ Live
    /\ ~welcomeHeld
    /\ <<gId, s, welCorrob, welAhead>> \in emittedWelcomes
    /\ gId \notin receivedWelcomes
    /\ LET reqEp == IF \E ep \in 1..MaxEpisodes : <<gId, ep, s>> \in wireGrants
                    THEN CHOOSE ep \in 1..MaxEpisodes : <<gId, ep, s>> \in wireGrants
                    ELSE 0
       IN AdmitRecoveryWelcome(
              TargetGroup, reqEp, s, gId, welCorrob, welAhead,
              FALSE, FALSE,
              receivedWelcomes \cup {gId})

DeliverDowngradedWelcome(gId, s, welAhead) ==
    /\ Live
    /\ episode = 1
    /\ epPhase = "granted"
    /\ ~welcomeHeld
    /\ localGate = "none"
    /\ ~activeGrantCancelled
    /\ supersedeUsed = 0
    /\ gId = activeGrantId
    /\ activeGrantOfferCorrob
    /\ <<gId, s, TRUE, welAhead>> \in emittedWelcomes
    /\ gId \notin receivedWelcomes
    /\ faultCount < MaxFaults
    /\ faultCount' = faultCount + 1
    /\ downgradedWelcomeSeen' = TRUE
    /\ IF GrantMatchesWelcome(TargetGroup, activeGrantEp, s, gId, FALSE, FALSE)
       THEN LET validGrant == TrueGrantMatchesWelcome(TargetGroup, activeGrantEp, s, gId, FALSE, FALSE)
                autoInstall == CanAutoInstall(FALSE, welAhead)
            IN /\ receivedWelcomes' = receivedWelcomes \cup {gId}
               /\ IF autoInstall
                  THEN /\ ApplyInstall(gId)
                       /\ usableReplacedWithoutValidGrant' =
                             (usableReplacedWithoutValidGrant \/ ~validGrant)
                       /\ badInstallConsent' =
                             (badInstallConsent \/ ~TrueCanAutoInstall(FALSE, welAhead))
                       /\ UNCHANGED <<sawWelcomeDowngradeAutoConfirm, sawWelcomeDowngradePreConfirm,
                                      sawWelcomeDowngradeCommitFirst>>
                  ELSE /\ epPhase' = "pending_install_confirm"
                       /\ pendingInstallValid' = validGrant
                       /\ pendingInstallBaseline' = localBaseline
                       /\ welcomeHeld' = FALSE
                       /\ sawWelcomeDowngradeAutoConfirm' =
                             IF TrackWitnesses /\ activeGrantAuto /\ leafRemoved = "none"
                             THEN TRUE ELSE sawWelcomeDowngradeAutoConfirm
                       /\ sawWelcomeDowngradePreConfirm' =
                             IF TrackWitnesses /\ ~activeGrantAuto /\ leafRemoved = "none"
                             THEN TRUE ELSE sawWelcomeDowngradePreConfirm
                       /\ sawWelcomeDowngradeCommitFirst' =
                             IF TrackWitnesses /\ leafRemoved = "active_covered"
                             THEN TRUE ELSE sawWelcomeDowngradeCommitFirst
                       /\ UNCHANGED <<copyState, reqEpoch, reqBranch, localGate, gateOutcome,
                                      chatReopenedActive, postJoinSelfUpdate,
                                      activeGrantId, activeGrantCoord, activeGrantEp,
                                      liveGrantSlots, livePrivKeys, retainedPairs, consumedGrants,
                                      everHealed, expectedRetainedPairs,
                                      usableReplacedWithoutValidGrant, badInstallConsent>>
       ELSE /\ receivedWelcomes' = receivedWelcomes \cup {gId}
            /\ UNCHANGED <<copyState, reqEpoch, reqBranch, epPhase, localGate, gateOutcome,
                           chatReopenedActive, postJoinSelfUpdate,
                           activeGrantId, activeGrantCoord, activeGrantEp,
                           liveGrantSlots, livePrivKeys, retainedPairs, consumedGrants,
                           welcomeHeld, pendingInstallValid, pendingInstallBaseline,
                           everHealed, expectedRetainedPairs,
                           usableReplacedWithoutValidGrant, badInstallConsent,
                           sawWelcomeDowngradeAutoConfirm, sawWelcomeDowngradePreConfirm,
                           sawWelcomeDowngradeCommitFirst>>
    /\ UNCHANGED <<localClean, chatSignerAlive, localBaseline, probeBaseline, probeCopyState,
                   episode, attemptsUsed, leafRemoved,
                   chosenOfferSlot, chosenOfferExpired, nextGrantId,
                   activeGrantAuto, activeGrantConfirmed, activeGrantOfferCorrob,
                   activeGrantReuseSigner, activeGrantCancelled,
                   activeGrantStagingExpired, activeGrantKpExpired,
                   supersededGrants,
                   sibKind, sibHasLeaf, sibActualCorrob, sibOffer, settleClosed,
                   coordCtxEp, coordCtxProbeUsable, coordCtxOfferCorrob, coordRefusedEp,
                   wireGrants, committedGrants, emittedWelcomes,
                   crashed, crashUsed, epKillUsed, supersedeUsed,
                   replacedUsableVia461, badPreGrantAuto, badCoordStaging, badSupersession,
                   badCommitFirstOrRemoval, badWithdrawnCarrier, badPostGrantGate,
                   grantsIssuedNoSupersedeInEp, commitsInEpNoSupersede, commitsPerGrant,
                   committedWhileConverged, committedWithoutLeaf,
                   maxAttemptsSeen, wasExhausted, maxLocalBaselineSeen, trueBaselineBroken,
                   everRefusedEp, chosenOfferExpiredLatch, grantKpExpiredLatch,
                   corrobMissedWindow,
                   sawUsableAutoHeal, sawTwoSibRaceHeal, sawCorrobBeatUncorrob,
                   sawAlreadyConvergedSpam, sawUnrecoverableQuietHeal,
                   saw461HeldUsable, saw461InstalledUnrecoverable, saw461InstalledRemoved,
                   sawPreGrantConfirmUncorrob, sawPreGrantConfirmNotAhead, sawPreGrantConfirmUnclean,
                   sawPreGrantCommitBreak, sawPreGrantSameEpochBreak,
                   sawPreGrantBlockedByInterveningCommit, sawPreGrantBlockedBySameEpochSend,
                   sawPostGrantSameEpochBreak,
                   sawPostGrantBaselineBreakConfirm, sawPostGrantSameEpochSendConfirm,
                   sawCoordSwitchDowngradeRefused, sawCoordLostContextRefused,
                   sawCoordRefusalSurvivesReplay,
                   sawCancelKeepsKeysAndConfirms, sawStagingExpireAllowsInstall,
                   sawChainedGrant1Commit, sawChainedSupersedeRetainedCommitInstall,
                   sawConfirmedUncorrobSupersede, sawRefusedSupersedeNoRetain,
                   sawCommitFirstAutoHeal, sawUnrelatedRemovalDiscards,
                   sawHeldWelcomeWithdrawn, sawWithdrawnThenResendHealed, sawWithdrawAfterInstallStood,
                   sawGateOutcomeAUnchanged, sawGateOutcomeBDisbandPreserved,
                   sawGateOutcomeBLeavePreserved, sawGateOutcomeBReinitCleared,
                   sawGateOutcomeCDisbandFailed, sawGateOutcomeCLeaveEnded,
                   sawToctouLeafRefuse, sawCrashedInGranted, sawCrashGrantedHeal,
                   sawExhaustedRestart, sawOfflineSibStillHeals>>

(* Replay an already-consumed recovery_welcome (pure self-loop in positive run;
   triggers usableReplacedWithoutValidGrant in mutant-grant-allow-replay). *)
ReplayEmittedWelcome(gId, s, welCorrob, welAhead) ==
    /\ Live
    /\ gId \in consumedGrants
    /\ <<gId, s, welCorrob, welAhead>> \in emittedWelcomes
    /\ LET reqEp == IF \E ep \in 1..MaxEpisodes : <<gId, ep, s>> \in wireGrants
                    THEN CHOOSE ep \in 1..MaxEpisodes : <<gId, ep, s>> \in wireGrants
                    ELSE 0
       IN AdmitRecoveryWelcome(
              TargetGroup, reqEp, s, gId, welCorrob, welAhead,
              FALSE, FALSE,
              receivedWelcomes)

ReceiveMismatched479(badField) ==
    /\ Live
    /\ activeGrantId # 0
    /\ LET grp == IF badField = "group" THEN 2 ELSE TargetGroup
           reqId == IF badField = "req_id"
                    THEN (IF activeGrantEp = 1 THEN 2 ELSE 1)
                    ELSE activeGrantEp
           coordSlot == IF badField = "coord_slot"
                        THEN (IF activeGrantCoord = 1 THEN 2 ELSE 1)
                        ELSE activeGrantCoord
           kpRef == IF badField = "kp_ref"
                    THEN (IF activeGrantId = 1 THEN 2 ELSE 1)
                    ELSE activeGrantId
           reinitPsk == (badField = "reinit_psk")
           wrongSigner == (badField = "wrong_signer")
       IN AdmitRecoveryWelcome(
              grp, reqId, coordSlot, kpRef, TRUE, TRUE,
              reinitPsk, wrongSigner,
              receivedWelcomes)

UserConfirmInstall ==
    /\ Live
    /\ epPhase = "pending_install_confirm"
    /\ activeGrantId # 0
    /\ ~activeGrantKpExpired
    /\ leafRemoved # "unrelated"
    /\ copyState # "removed"
    /\ activeGrantId \in livePrivKeys
    /\ activeGrantId \notin supersededGrants
    /\ activeGrantId \notin consumedGrants
    /\ pendingInstallBaseline = localBaseline
    /\ ApplyInstall(activeGrantId)
    /\ usableReplacedWithoutValidGrant' =
          (usableReplacedWithoutValidGrant
           \/ ~(pendingInstallValid
                /\ ~activeGrantKpExpired
                /\ ~grantKpExpiredLatch
                /\ leafRemoved # "unrelated"
                /\ activeGrantId \in livePrivKeys
                /\ activeGrantId \notin supersededGrants
                /\ pendingInstallBaseline = localBaseline
                /\ pendingInstallBaseline = maxLocalBaselineSeen))
    /\ badPostGrantGate' =
          (badPostGrantGate
           \/ (localGate = "disbanding" /\ (gateOutcome' # "preserved_disbanding" \/ chatReopenedActive' \/ postJoinSelfUpdate'))
           \/ (localGate = "leaving" /\ (gateOutcome' # "preserved_leaving" \/ chatReopenedActive' \/ postJoinSelfUpdate'))
           \/ (localGate = "reinitializing" /\ (gateOutcome' # "reinit_cleared" \/ localGate' # "none")))
    /\ sawCancelKeepsKeysAndConfirms' =
          IF TrackWitnesses /\ activeGrantCancelled THEN TRUE ELSE sawCancelKeepsKeysAndConfirms
    /\ sawChainedSupersedeRetainedCommitInstall' =
          IF TrackWitnesses /\ sawChainedGrant1Commit
          THEN TRUE ELSE sawChainedSupersedeRetainedCommitInstall
    /\ sawPostGrantBaselineBreakConfirm' =
          IF TrackWitnesses /\ trueBaselineBroken THEN TRUE ELSE sawPostGrantBaselineBreakConfirm
    /\ sawPostGrantSameEpochSendConfirm' =
          IF TrackWitnesses /\ sawPostGrantSameEpochBreak THEN TRUE ELSE sawPostGrantSameEpochSendConfirm
    /\ sawGateOutcomeBDisbandPreserved' =
          IF TrackWitnesses /\ localGate = "disbanding" /\ leafRemoved \in {"active_covered", "retained_covered"}
          THEN TRUE ELSE sawGateOutcomeBDisbandPreserved
    /\ sawGateOutcomeBLeavePreserved' =
          IF TrackWitnesses /\ localGate = "leaving" /\ leafRemoved \in {"active_covered", "retained_covered"}
          THEN TRUE ELSE sawGateOutcomeBLeavePreserved
    /\ sawGateOutcomeBReinitCleared' =
          IF TrackWitnesses /\ localGate = "reinitializing"
          THEN TRUE ELSE sawGateOutcomeBReinitCleared
    /\ UNCHANGED <<localClean, chatSignerAlive, localBaseline, probeBaseline, probeCopyState,
                   episode, attemptsUsed, leafRemoved,
                   chosenOfferSlot, chosenOfferExpired, nextGrantId,
                   activeGrantAuto, activeGrantConfirmed, activeGrantOfferCorrob,
                   activeGrantReuseSigner, activeGrantCancelled,
                   activeGrantStagingExpired, activeGrantKpExpired,
                   supersededGrants,
                   netSibVars,
                   crashed, crashUsed, faultCount, epKillUsed, supersedeUsed,
                   replacedUsableVia461, badPreGrantAuto, badInstallConsent,
                   badCoordStaging, badSupersession, badCommitFirstOrRemoval, badWithdrawnCarrier,
                   grantsIssuedNoSupersedeInEp, commitsInEpNoSupersede, commitsPerGrant,
                   committedWhileConverged, committedWithoutLeaf,
                   maxAttemptsSeen, wasExhausted, maxLocalBaselineSeen, trueBaselineBroken,
                   everRefusedEp, chosenOfferExpiredLatch, grantKpExpiredLatch,
                   corrobMissedWindow, downgradedWelcomeSeen,
                   sawUsableAutoHeal, sawTwoSibRaceHeal, sawCorrobBeatUncorrob,
                   sawAlreadyConvergedSpam, sawUnrecoverableQuietHeal,
                   saw461HeldUsable, saw461InstalledUnrecoverable, saw461InstalledRemoved,
                   sawPreGrantConfirmUncorrob, sawPreGrantConfirmNotAhead, sawPreGrantConfirmUnclean,
                   sawPreGrantCommitBreak, sawPreGrantSameEpochBreak,
                   sawPreGrantBlockedByInterveningCommit, sawPreGrantBlockedBySameEpochSend,
                   sawPostGrantSameEpochBreak,
                   sawCoordSwitchDowngradeRefused, sawCoordLostContextRefused,
                   sawCoordRefusalSurvivesReplay,
                   sawWelcomeDowngradeAutoConfirm, sawWelcomeDowngradePreConfirm,
                   sawWelcomeDowngradeCommitFirst,
                   sawStagingExpireAllowsInstall, sawChainedGrant1Commit,
                   sawConfirmedUncorrobSupersede, sawRefusedSupersedeNoRetain,
                   sawCommitFirstAutoHeal, sawUnrelatedRemovalDiscards,
                   sawHeldWelcomeWithdrawn, sawWithdrawnThenResendHealed, sawWithdrawAfterInstallStood,
                   sawGateOutcomeAUnchanged,
                   sawGateOutcomeCDisbandFailed, sawGateOutcomeCLeaveEnded,
                   sawToctouLeafRefuse, sawCrashedInGranted, sawCrashGrantedHeal,
                   sawExhaustedRestart, sawOfflineSibStillHeals>>

(* ---------------- 6. Cancellation, Expiry, Supersession & Withdrawn Carriers ---------------- *)

CancelGrant ==
    /\ Live
    /\ episode = 1
    /\ epPhase = "granted"
    /\ activeGrantId # 0
    /\ localGate = "none"
    /\ supersedeUsed = 0
    /\ ~welcomeHeld
    /\ ~activeGrantCancelled
    /\ ~activeGrantKpExpired
    /\ faultCount < MaxFaults
    /\ activeGrantCancelled' = TRUE
    /\ faultCount' = faultCount + 1
    /\ UNCHANGED <<reqVars,
                   chosenOfferSlot, chosenOfferExpired, nextGrantId,
                   activeGrantId, activeGrantCoord, activeGrantEp,
                   activeGrantAuto, activeGrantConfirmed, activeGrantOfferCorrob,
                   activeGrantReuseSigner,
                   activeGrantStagingExpired, activeGrantKpExpired,
                   liveGrantSlots, livePrivKeys, retainedPairs,
                   supersededGrants, consumedGrants,
                   welcomeHeld, pendingInstallValid, pendingInstallBaseline,
                   netSibVars,
                   crashed, crashUsed, epKillUsed, supersedeUsed,
                   replacedUsableVia461, usableReplacedWithoutValidGrant,
                   badPreGrantAuto, badInstallConsent, badCoordStaging, badSupersession,
                   badCommitFirstOrRemoval, badWithdrawnCarrier, badPostGrantGate,
                   grantsIssuedNoSupersedeInEp, commitsInEpNoSupersede, commitsPerGrant,
                   committedWhileConverged, committedWithoutLeaf,
                   maxAttemptsSeen, wasExhausted, maxLocalBaselineSeen, trueBaselineBroken,
                   everRefusedEp, everHealed, expectedRetainedPairs, chosenOfferExpiredLatch, grantKpExpiredLatch,
                   corrobMissedWindow, downgradedWelcomeSeen, witnessVars>>

ExpireGrantStaging ==
    /\ Live
    /\ episode = 1
    /\ epPhase = "granted"
    /\ activeGrantId # 0
    /\ (activeGrantId < MaxGrantId \/ activeGrantId \in committedGrants)
    /\ ~activeGrantStagingExpired
    /\ ~activeGrantKpExpired
    /\ (faultCount < MaxFaults \/ supersedeUsed = 1 \/ epKillUsed)
    /\ activeGrantStagingExpired' = TRUE
    /\ faultCount' = IF faultCount < MaxFaults THEN faultCount + 1 ELSE faultCount
    /\ UNCHANGED <<reqVars,
                   chosenOfferSlot, chosenOfferExpired, nextGrantId,
                   activeGrantId, activeGrantCoord, activeGrantEp,
                   activeGrantAuto, activeGrantConfirmed, activeGrantOfferCorrob,
                   activeGrantReuseSigner, activeGrantCancelled,
                   activeGrantKpExpired,
                   liveGrantSlots, livePrivKeys, retainedPairs,
                   supersededGrants, consumedGrants,
                   welcomeHeld, pendingInstallValid, pendingInstallBaseline,
                   netSibVars,
                   crashed, crashUsed, epKillUsed, supersedeUsed,
                   replacedUsableVia461, usableReplacedWithoutValidGrant,
                   badPreGrantAuto, badInstallConsent, badCoordStaging, badSupersession,
                   badCommitFirstOrRemoval, badWithdrawnCarrier, badPostGrantGate,
                   grantsIssuedNoSupersedeInEp, commitsInEpNoSupersede, commitsPerGrant,
                   committedWhileConverged, committedWithoutLeaf,
                   maxAttemptsSeen, wasExhausted, maxLocalBaselineSeen, trueBaselineBroken,
                   everRefusedEp, everHealed, expectedRetainedPairs, chosenOfferExpiredLatch, grantKpExpiredLatch,
                   corrobMissedWindow, downgradedWelcomeSeen, witnessVars>>

ExpireGrantKp ==
    /\ Live
    /\ epPhase \in {"granted", "pending_install_confirm"}
    /\ activeGrantId # 0
    /\ activeGrantStagingExpired
    /\ ~activeGrantKpExpired
    /\ (nextGrantId <= MaxGrantId \/ leafRemoved # "none" \/ localGate # "none")
    /\ (~epKillUsed \/ activeGrantId \notin committedGrants)
    /\ activeGrantKpExpired' = TRUE
    /\ grantKpExpiredLatch' = TRUE
    /\ epKillUsed' = TRUE
    /\ UNCHANGED <<reqVars,
                   chosenOfferSlot, chosenOfferExpired, nextGrantId,
                   activeGrantId, activeGrantCoord, activeGrantEp,
                   activeGrantAuto, activeGrantConfirmed, activeGrantOfferCorrob,
                   activeGrantReuseSigner, activeGrantCancelled,
                   activeGrantStagingExpired,
                   liveGrantSlots, livePrivKeys, retainedPairs,
                   supersededGrants, consumedGrants,
                   welcomeHeld, pendingInstallValid, pendingInstallBaseline,
                   netSibVars,
                   crashed, crashUsed, faultCount, supersedeUsed,
                   replacedUsableVia461, usableReplacedWithoutValidGrant,
                   badPreGrantAuto, badInstallConsent, badCoordStaging, badSupersession,
                   badCommitFirstOrRemoval, badWithdrawnCarrier, badPostGrantGate,
                   grantsIssuedNoSupersedeInEp, commitsInEpNoSupersede, commitsPerGrant,
                   committedWhileConverged, committedWithoutLeaf,
                   maxAttemptsSeen, wasExhausted, maxLocalBaselineSeen, trueBaselineBroken,
                   everRefusedEp, everHealed, expectedRetainedPairs, chosenOfferExpiredLatch, corrobMissedWindow,
                   downgradedWelcomeSeen, witnessVars>>

RetireExpiredOrStaleGrant ==
    /\ Live
    /\ \/ (epPhase = "granted" /\ activeGrantKpExpired)
       \/ (epPhase = "pending_install_confirm"
           /\ (activeGrantKpExpired \/ pendingInstallBaseline # localBaseline \/ leafRemoved = "unrelated"))
    /\ LET coveredRemoved == (leafRemoved \in {"active_covered", "retained_covered"})
           oldLeafPresent == (leafRemoved = "none")
       IN /\ activeGrantId' = 0
          /\ activeGrantCoord' = 0
          /\ activeGrantEp' = 0
          /\ liveGrantSlots' = {}
          /\ livePrivKeys' = {}
          /\ retainedPairs' = {}
          /\ expectedRetainedPairs' = {}
          /\ activeGrantStagingExpired' = FALSE
          /\ activeGrantKpExpired' = FALSE
          /\ grantKpExpiredLatch' = FALSE
          /\ welcomeHeld' = FALSE
          /\ pendingInstallValid' = FALSE
          /\ pendingInstallBaseline' = 0
          /\ IF coveredRemoved
             THEN /\ copyState' = "removed"
                  /\ chatSignerAlive' = FALSE
                  /\ epPhase' = "exhausted"
                  /\ gateOutcome' =
                        IF localGate = "disbanding" THEN "disband_failed"
                        ELSE IF localGate = "leaving" THEN "leave_ended"
                        ELSE gateOutcome
                  /\ localGate' = "none"
                  /\ wasExhausted' = TRUE
                  /\ sawGateOutcomeCDisbandFailed' =
                        IF TrackWitnesses /\ localGate = "disbanding" THEN TRUE ELSE sawGateOutcomeCDisbandFailed
                  /\ sawGateOutcomeCLeaveEnded' =
                        IF TrackWitnesses /\ localGate = "leaving" THEN TRUE ELSE sawGateOutcomeCLeaveEnded
                  /\ UNCHANGED sawGateOutcomeAUnchanged
             ELSE /\ UNCHANGED <<copyState, chatSignerAlive, localGate, gateOutcome>>
                  /\ epPhase' = IF attemptsUsed = MaxEpisodes \/ localGate # "none"
                                THEN "exhausted" ELSE "idle"
                  /\ wasExhausted' = (wasExhausted \/ (attemptsUsed = MaxEpisodes))
                  /\ sawGateOutcomeAUnchanged' =
                        IF TrackWitnesses /\ oldLeafPresent /\ localGate \in {"disbanding", "leaving"}
                        THEN TRUE ELSE sawGateOutcomeAUnchanged
                  /\ UNCHANGED <<sawGateOutcomeCDisbandFailed, sawGateOutcomeCLeaveEnded>>
          /\ badPostGrantGate' =
                (badPostGrantGate
                 \/ (oldLeafPresent /\ localGate \in {"disbanding", "leaving"} /\ localGate' # localGate)
                 \/ (coveredRemoved /\ localGate = "disbanding" /\ (gateOutcome' # "disband_failed" \/ localGate' # "none"))
                 \/ (coveredRemoved /\ localGate = "leaving" /\ (gateOutcome' # "leave_ended" \/ localGate' # "none")))
    /\ UNCHANGED <<reqEpoch, reqBranch, localClean, localBaseline, probeBaseline, probeCopyState,
                   episode, attemptsUsed, leafRemoved,
                   chatReopenedActive, postJoinSelfUpdate,
                   chosenOfferSlot, chosenOfferExpired, nextGrantId,
                   activeGrantAuto, activeGrantConfirmed, activeGrantOfferCorrob,
                   activeGrantReuseSigner, activeGrantCancelled,
                   supersededGrants, consumedGrants,
                   netSibVars,
                   crashed, crashUsed, faultCount, epKillUsed, supersedeUsed,
                   replacedUsableVia461, usableReplacedWithoutValidGrant,
                   badPreGrantAuto, badInstallConsent, badCoordStaging, badSupersession,
                   badCommitFirstOrRemoval, badWithdrawnCarrier,
                   grantsIssuedNoSupersedeInEp, commitsInEpNoSupersede, commitsPerGrant,
                   committedWhileConverged, committedWithoutLeaf,
                   maxAttemptsSeen, maxLocalBaselineSeen, trueBaselineBroken,
                   everRefusedEp, everHealed, chosenOfferExpiredLatch, corrobMissedWindow,
                   downgradedWelcomeSeen,
                   sawUsableAutoHeal, sawTwoSibRaceHeal, sawCorrobBeatUncorrob,
                   sawAlreadyConvergedSpam, sawUnrecoverableQuietHeal,
                   saw461HeldUsable, saw461InstalledUnrecoverable, saw461InstalledRemoved,
                   sawPreGrantConfirmUncorrob, sawPreGrantConfirmNotAhead, sawPreGrantConfirmUnclean,
                   sawPreGrantCommitBreak, sawPreGrantSameEpochBreak,
                   sawPreGrantBlockedByInterveningCommit, sawPreGrantBlockedBySameEpochSend,
                   sawPostGrantSameEpochBreak,
                   sawPostGrantBaselineBreakConfirm, sawPostGrantSameEpochSendConfirm,
                   sawCoordSwitchDowngradeRefused, sawCoordLostContextRefused,
                   sawCoordRefusalSurvivesReplay,
                   sawWelcomeDowngradeAutoConfirm, sawWelcomeDowngradePreConfirm,
                   sawWelcomeDowngradeCommitFirst,
                   sawCancelKeepsKeysAndConfirms, sawStagingExpireAllowsInstall,
                   sawChainedGrant1Commit, sawChainedSupersedeRetainedCommitInstall,
                   sawConfirmedUncorrobSupersede, sawRefusedSupersedeNoRetain,
                   sawCommitFirstAutoHeal, sawUnrelatedRemovalDiscards,
                   sawHeldWelcomeWithdrawn, sawWithdrawnThenResendHealed, sawWithdrawAfterInstallStood,
                   sawGateOutcomeBDisbandPreserved, sawGateOutcomeBLeavePreserved,
                   sawGateOutcomeBReinitCleared,
                   sawToctouLeafRefuse, sawCrashedInGranted, sawCrashGrantedHeal,
                   sawExhaustedRestart, sawOfflineSibStillHeals>>

SupersedeGrant(newCoord, newReuseSigner, userConfirmed, retainOk) ==
    /\ Live
    /\ episode = 1
    /\ epPhase = "granted"
    /\ activeGrantId # 0
    /\ nextGrantId <= MaxGrantId
    /\ supersedeUsed < 2
    /\ ~epKillUsed
    /\ activeGrantStagingExpired
    /\ ~activeGrantKpExpired
    /\ leafRemoved = "none"
    /\ ~welcomeHeld
    /\ ~activeGrantCancelled
    /\ localBaseline = probeBaseline
    /\ activeGrantId \notin receivedWelcomes
    /\ localGate = "none"
    /\ (nextGrantId = MaxGrantId => newReuseSigner = FALSE)
    /\ (supersedeUsed = 0 => newReuseSigner = activeGrantReuseSigner)
    /\ SibOnline(newCoord)
    /\ sibHasLeaf[newCoord]
    /\ ~SibConvergedWithProbe(newCoord, probeCopyState = "usable")
    /\ coordCtxEp[newCoord] = episode
    /\ coordRefusedEp[newCoord] # episode
    /\ activeGrantReuseSigner => userConfirmed
    /\ userConfirmed \/ CanAutoGrant(newCoord)
    /\ (userConfirmed => (activeGrantReuseSigner \/ ~CanAutoGrant(newCoord)))
    /\ LET nextRetained ==
               IF activeGrantReuseSigner
               THEN retainedPairs \cup {<<activeGrantCoord, activeGrantId>>}
               ELSE retainedPairs
           mustRetain == (nextRetained # {})
       IN IF mustRetain /\ ~retainOk
          THEN /\ sawRefusedSupersedeNoRetain' =
                     IF TrackWitnesses THEN TRUE ELSE sawRefusedSupersedeNoRetain
               /\ UNCHANGED <<reqVars, grantVars, netSibVars, monitorVars,
                              sawUsableAutoHeal, sawTwoSibRaceHeal, sawCorrobBeatUncorrob,
                              sawAlreadyConvergedSpam, sawUnrecoverableQuietHeal,
                              saw461HeldUsable, saw461InstalledUnrecoverable, saw461InstalledRemoved,
                              sawPreGrantConfirmUncorrob, sawPreGrantConfirmNotAhead, sawPreGrantConfirmUnclean,
                              sawPreGrantCommitBreak, sawPreGrantSameEpochBreak,
                              sawPreGrantBlockedByInterveningCommit, sawPreGrantBlockedBySameEpochSend,
                              sawPostGrantSameEpochBreak,
                              sawPostGrantBaselineBreakConfirm, sawPostGrantSameEpochSendConfirm,
                              sawCoordSwitchDowngradeRefused, sawCoordLostContextRefused,
                              sawCoordRefusalSurvivesReplay,
                              sawWelcomeDowngradeAutoConfirm, sawWelcomeDowngradePreConfirm,
                              sawWelcomeDowngradeCommitFirst,
                              sawCancelKeepsKeysAndConfirms, sawStagingExpireAllowsInstall,
                              sawChainedGrant1Commit, sawChainedSupersedeRetainedCommitInstall,
                              sawConfirmedUncorrobSupersede,
                              sawCommitFirstAutoHeal, sawUnrelatedRemovalDiscards,
                              sawHeldWelcomeWithdrawn, sawWithdrawnThenResendHealed, sawWithdrawAfterInstallStood,
                              sawGateOutcomeAUnchanged, sawGateOutcomeBDisbandPreserved,
                              sawGateOutcomeBLeavePreserved, sawGateOutcomeBReinitCleared,
                              sawGateOutcomeCDisbandFailed, sawGateOutcomeCLeaveEnded,
                              sawToctouLeafRefuse, sawCrashedInGranted, sawCrashGrantedHeal,
                              sawExhaustedRestart, sawOfflineSibStillHeals>>
          ELSE LET newId == nextGrantId
               IN /\ supersededGrants' = supersededGrants \cup {activeGrantId}
                  /\ retainedPairs' = nextRetained
                  /\ expectedRetainedPairs' =
                        IF activeGrantReuseSigner
                        THEN expectedRetainedPairs \cup {<<activeGrantCoord, activeGrantId>>}
                        ELSE expectedRetainedPairs
                  /\ livePrivKeys' = (livePrivKeys \ {activeGrantId}) \cup {newId}
                  /\ nextGrantId' = nextGrantId + 1
                  /\ activeGrantId' = newId
                  /\ activeGrantCoord' = newCoord
                  /\ activeGrantEp' = episode
                  /\ activeGrantAuto' = ~userConfirmed
                  /\ activeGrantConfirmed' = userConfirmed
                  /\ activeGrantOfferCorrob' = OfferReportedCorrob(newCoord)
                  /\ activeGrantReuseSigner' = newReuseSigner
                  /\ activeGrantCancelled' = FALSE
                  /\ activeGrantStagingExpired' = FALSE
                  /\ activeGrantKpExpired' = FALSE
                  /\ liveGrantSlots' = {newCoord}
                  /\ wireGrants' = wireGrants \cup {<<newId, episode, newCoord>>}
                  /\ supersedeUsed' = supersedeUsed + 1
                  /\ badPreGrantAuto' =
                        (badPreGrantAuto \/ (~userConfirmed /\ ~TrueCanAutoGrant(newCoord)))
                  /\ badSupersession' =
                        (badSupersession
                         \/ ~activeGrantStagingExpired
                         \/ (activeGrantReuseSigner /\ ~userConfirmed)
                         \/ (leafRemoved # "none")
                         \/ (activeGrantId \in receivedWelcomes)
                         \/ (activeGrantId \in livePrivKeys'))
                  /\ UNCHANGED <<reqVars,
                                 chosenOfferSlot, chosenOfferExpired,
                                 consumedGrants, welcomeHeld,
                                 pendingInstallValid, pendingInstallBaseline,
                                 sibKind, sibHasLeaf, sibActualCorrob, sibOffer, settleClosed,
                                 coordCtxEp, coordCtxProbeUsable, coordCtxOfferCorrob, coordRefusedEp,
                                 committedGrants, emittedWelcomes, receivedWelcomes,
                                 crashed, crashUsed, faultCount, epKillUsed,
                                 replacedUsableVia461, usableReplacedWithoutValidGrant,
                                 badInstallConsent, badCoordStaging,
                                 badCommitFirstOrRemoval, badWithdrawnCarrier, badPostGrantGate,
                                 grantsIssuedNoSupersedeInEp, commitsInEpNoSupersede, commitsPerGrant,
                                 committedWhileConverged, committedWithoutLeaf,
                                 maxAttemptsSeen, wasExhausted, maxLocalBaselineSeen, trueBaselineBroken,
                                 everRefusedEp, everHealed, chosenOfferExpiredLatch, grantKpExpiredLatch,
                                 corrobMissedWindow, downgradedWelcomeSeen, witnessVars>>

HoldWelcomeCarrier(gId, s, welCorrob, welAhead) ==
    /\ Live
    /\ episode = 1
    /\ epPhase = "granted"
    /\ ~welcomeHeld
    /\ localGate = "none"
    /\ ~activeGrantCancelled
    /\ supersedeUsed = 0
    /\ gId = activeGrantId
    /\ ~activeGrantKpExpired
    /\ <<gId, s, welCorrob, welAhead>> \in emittedWelcomes
    /\ gId \notin receivedWelcomes
    /\ faultCount < MaxFaults
    /\ welcomeHeld' = TRUE
    /\ faultCount' = faultCount + 1
    /\ UNCHANGED <<reqVars,
                   chosenOfferSlot, chosenOfferExpired, nextGrantId,
                   activeGrantId, activeGrantCoord, activeGrantEp,
                   activeGrantAuto, activeGrantConfirmed, activeGrantOfferCorrob,
                   activeGrantReuseSigner, activeGrantCancelled,
                   activeGrantStagingExpired, activeGrantKpExpired,
                   liveGrantSlots, livePrivKeys, retainedPairs,
                   supersededGrants, consumedGrants,
                   pendingInstallValid, pendingInstallBaseline,
                   netSibVars,
                   crashed, crashUsed, epKillUsed, supersedeUsed,
                   replacedUsableVia461, usableReplacedWithoutValidGrant,
                   badPreGrantAuto, badInstallConsent, badCoordStaging, badSupersession,
                   badCommitFirstOrRemoval, badWithdrawnCarrier, badPostGrantGate,
                   grantsIssuedNoSupersedeInEp, commitsInEpNoSupersede, commitsPerGrant,
                   committedWhileConverged, committedWithoutLeaf,
                   maxAttemptsSeen, wasExhausted, maxLocalBaselineSeen, trueBaselineBroken,
                   everRefusedEp, everHealed, expectedRetainedPairs, chosenOfferExpiredLatch, grantKpExpiredLatch,
                   corrobMissedWindow, downgradedWelcomeSeen, witnessVars>>

WithdrawHeldWelcome ==
    /\ Live
    /\ epPhase = "granted"
    /\ welcomeHeld
    /\ welcomeHeld' = FALSE
    /\ UNCHANGED <<copyState, activeGrantId, livePrivKeys>>
    /\ badWithdrawnCarrier' =
          (badWithdrawnCarrier
           \/ (activeGrantId' # activeGrantId)
           \/ (activeGrantId \notin livePrivKeys')
           \/ (copyState' # copyState))
    /\ sawHeldWelcomeWithdrawn' =
          IF TrackWitnesses THEN TRUE ELSE sawHeldWelcomeWithdrawn
    /\ UNCHANGED <<reqEpoch, reqBranch, localClean, chatSignerAlive,
                   localBaseline, probeBaseline, probeCopyState,
                   episode, attemptsUsed, epPhase, leafRemoved, localGate, gateOutcome,
                   chatReopenedActive, postJoinSelfUpdate,
                   chosenOfferSlot, chosenOfferExpired, nextGrantId,
                   activeGrantCoord, activeGrantEp,
                   activeGrantAuto, activeGrantConfirmed, activeGrantOfferCorrob,
                   activeGrantReuseSigner, activeGrantCancelled,
                   activeGrantStagingExpired, activeGrantKpExpired,
                   liveGrantSlots, retainedPairs,
                   supersededGrants, consumedGrants,
                   pendingInstallValid, pendingInstallBaseline,
                   netSibVars,
                   crashed, crashUsed, faultCount, epKillUsed, supersedeUsed,
                   replacedUsableVia461, usableReplacedWithoutValidGrant,
                   badPreGrantAuto, badInstallConsent, badCoordStaging, badSupersession,
                   badCommitFirstOrRemoval, badPostGrantGate,
                   grantsIssuedNoSupersedeInEp, commitsInEpNoSupersede, commitsPerGrant,
                   committedWhileConverged, committedWithoutLeaf,
                   maxAttemptsSeen, wasExhausted, maxLocalBaselineSeen, trueBaselineBroken,
                   everRefusedEp, everHealed, expectedRetainedPairs, chosenOfferExpiredLatch, grantKpExpiredLatch,
                   corrobMissedWindow, downgradedWelcomeSeen,
                   sawUsableAutoHeal, sawTwoSibRaceHeal, sawCorrobBeatUncorrob,
                   sawAlreadyConvergedSpam, sawUnrecoverableQuietHeal,
                   saw461HeldUsable, saw461InstalledUnrecoverable, saw461InstalledRemoved,
                   sawPreGrantConfirmUncorrob, sawPreGrantConfirmNotAhead, sawPreGrantConfirmUnclean,
                   sawPreGrantCommitBreak, sawPreGrantSameEpochBreak,
                   sawPreGrantBlockedByInterveningCommit, sawPreGrantBlockedBySameEpochSend,
                   sawPostGrantSameEpochBreak,
                   sawPostGrantBaselineBreakConfirm, sawPostGrantSameEpochSendConfirm,
                   sawCoordSwitchDowngradeRefused, sawCoordLostContextRefused,
                   sawCoordRefusalSurvivesReplay,
                   sawWelcomeDowngradeAutoConfirm, sawWelcomeDowngradePreConfirm,
                   sawWelcomeDowngradeCommitFirst,
                   sawCancelKeepsKeysAndConfirms, sawStagingExpireAllowsInstall,
                   sawChainedGrant1Commit, sawChainedSupersedeRetainedCommitInstall,
                   sawConfirmedUncorrobSupersede, sawRefusedSupersedeNoRetain,
                   sawCommitFirstAutoHeal, sawUnrelatedRemovalDiscards,
                   sawWithdrawnThenResendHealed, sawWithdrawAfterInstallStood,
                   sawGateOutcomeAUnchanged, sawGateOutcomeBDisbandPreserved,
                   sawGateOutcomeBLeavePreserved, sawGateOutcomeBReinitCleared,
                   sawGateOutcomeCDisbandFailed, sawGateOutcomeCLeaveEnded,
                   sawToctouLeafRefuse, sawCrashedInGranted, sawCrashGrantedHeal,
                   sawExhaustedRestart, sawOfflineSibStillHeals>>

WithdrawAfterInstall ==
    /\ Live
    /\ epPhase = "healed"
    /\ sawWithdrawAfterInstallStood' =
          IF TrackWitnesses THEN TRUE ELSE sawWithdrawAfterInstallStood
    /\ UNCHANGED <<reqVars, grantVars, netSibVars, monitorVars,
                   sawUsableAutoHeal, sawTwoSibRaceHeal, sawCorrobBeatUncorrob,
                   sawAlreadyConvergedSpam, sawUnrecoverableQuietHeal,
                   saw461HeldUsable, saw461InstalledUnrecoverable, saw461InstalledRemoved,
                   sawPreGrantConfirmUncorrob, sawPreGrantConfirmNotAhead, sawPreGrantConfirmUnclean,
                   sawPreGrantCommitBreak, sawPreGrantSameEpochBreak,
                   sawPreGrantBlockedByInterveningCommit, sawPreGrantBlockedBySameEpochSend,
                   sawPostGrantSameEpochBreak,
                   sawPostGrantBaselineBreakConfirm, sawPostGrantSameEpochSendConfirm,
                   sawCoordSwitchDowngradeRefused, sawCoordLostContextRefused,
                   sawCoordRefusalSurvivesReplay,
                   sawWelcomeDowngradeAutoConfirm, sawWelcomeDowngradePreConfirm,
                   sawWelcomeDowngradeCommitFirst,
                   sawCancelKeepsKeysAndConfirms, sawStagingExpireAllowsInstall,
                   sawChainedGrant1Commit, sawChainedSupersedeRetainedCommitInstall,
                   sawConfirmedUncorrobSupersede, sawRefusedSupersedeNoRetain,
                   sawCommitFirstAutoHeal, sawUnrelatedRemovalDiscards,
                   sawHeldWelcomeWithdrawn, sawWithdrawnThenResendHealed,
                   sawGateOutcomeAUnchanged, sawGateOutcomeBDisbandPreserved,
                   sawGateOutcomeBLeavePreserved, sawGateOutcomeBReinitCleared,
                   sawGateOutcomeCDisbandFailed, sawGateOutcomeCLeaveEnded,
                   sawToctouLeafRefuse, sawCrashedInGranted, sawCrashGrantedHeal,
                   sawExhaustedRestart, sawOfflineSibStillHeals>>

(* ---------------- 7. D72 Structural Isolation: Unsolicited kind 461 ---------------- *)

ReceiveUnsolicited461 ==
    /\ Live
    /\ epPhase # "healed"
    /\ IF copyState \in {"unrecoverable", "removed"} /\ localGate = "none"
       THEN /\ copyState' = "usable"
            /\ reqEpoch' = 2
            /\ reqBranch' = "canon"
            /\ chatSignerAlive' = TRUE
            /\ epPhase' = "healed"
            /\ everHealed' = TRUE
            /\ activeGrantId' = 0
            /\ activeGrantCoord' = 0
            /\ activeGrantEp' = 0
            /\ liveGrantSlots' = {}
            /\ livePrivKeys' = {}
            /\ retainedPairs' = {}
            /\ expectedRetainedPairs' = {}
            /\ welcomeHeld' = FALSE
            /\ pendingInstallValid' = FALSE
            /\ pendingInstallBaseline' = 0
            /\ replacedUsableVia461' = (replacedUsableVia461 \/ (copyState = "usable"))
            /\ saw461InstalledUnrecoverable' =
                  IF TrackWitnesses /\ copyState = "unrecoverable"
                  THEN TRUE ELSE saw461InstalledUnrecoverable
            /\ saw461InstalledRemoved' =
                  IF TrackWitnesses /\ copyState = "removed"
                  THEN TRUE ELSE saw461InstalledRemoved
            /\ UNCHANGED <<localClean, localBaseline, probeBaseline, probeCopyState,
                           episode, attemptsUsed, leafRemoved, localGate, gateOutcome,
                           chatReopenedActive, postJoinSelfUpdate,
                           chosenOfferSlot, chosenOfferExpired, nextGrantId,
                           activeGrantAuto, activeGrantConfirmed, activeGrantOfferCorrob,
                           activeGrantReuseSigner, activeGrantCancelled,
                           activeGrantStagingExpired, activeGrantKpExpired,
                           supersededGrants, consumedGrants,
                           netSibVars,
                           crashed, crashUsed, faultCount, epKillUsed, supersedeUsed,
                           usableReplacedWithoutValidGrant,
                           badPreGrantAuto, badInstallConsent, badCoordStaging, badSupersession,
                           badCommitFirstOrRemoval, badWithdrawnCarrier, badPostGrantGate,
                           grantsIssuedNoSupersedeInEp, commitsInEpNoSupersede, commitsPerGrant,
                           committedWhileConverged, committedWithoutLeaf,
                           maxAttemptsSeen, wasExhausted, maxLocalBaselineSeen, trueBaselineBroken,
                           everRefusedEp, chosenOfferExpiredLatch, grantKpExpiredLatch,
                           corrobMissedWindow, downgradedWelcomeSeen,
                           sawUsableAutoHeal, sawTwoSibRaceHeal, sawCorrobBeatUncorrob,
                           sawAlreadyConvergedSpam, sawUnrecoverableQuietHeal,
                           saw461HeldUsable,
                           sawPreGrantConfirmUncorrob, sawPreGrantConfirmNotAhead, sawPreGrantConfirmUnclean,
                           sawPreGrantCommitBreak, sawPreGrantSameEpochBreak,
                           sawPreGrantBlockedByInterveningCommit, sawPreGrantBlockedBySameEpochSend,
                           sawPostGrantSameEpochBreak,
                           sawPostGrantBaselineBreakConfirm, sawPostGrantSameEpochSendConfirm,
                           sawCoordSwitchDowngradeRefused, sawCoordLostContextRefused,
                           sawCoordRefusalSurvivesReplay,
                           sawWelcomeDowngradeAutoConfirm, sawWelcomeDowngradePreConfirm,
                           sawWelcomeDowngradeCommitFirst,
                           sawCancelKeepsKeysAndConfirms, sawStagingExpireAllowsInstall,
                           sawChainedGrant1Commit, sawChainedSupersedeRetainedCommitInstall,
                   sawConfirmedUncorrobSupersede, sawRefusedSupersedeNoRetain,
                           sawCommitFirstAutoHeal, sawUnrelatedRemovalDiscards,
                           sawHeldWelcomeWithdrawn, sawWithdrawnThenResendHealed, sawWithdrawAfterInstallStood,
                           sawGateOutcomeAUnchanged, sawGateOutcomeBDisbandPreserved,
                           sawGateOutcomeBLeavePreserved, sawGateOutcomeBReinitCleared,
                           sawGateOutcomeCDisbandFailed, sawGateOutcomeCLeaveEnded,
                           sawToctouLeafRefuse, sawCrashedInGranted, sawCrashGrantedHeal,
                           sawExhaustedRestart, sawOfflineSibStillHeals>>
       ELSE /\ saw461HeldUsable' =
                  IF TrackWitnesses /\ copyState = "usable" THEN TRUE ELSE saw461HeldUsable
            /\ UNCHANGED <<reqVars, grantVars, netSibVars, monitorVars,
                           sawUsableAutoHeal, sawTwoSibRaceHeal, sawCorrobBeatUncorrob,
                           sawAlreadyConvergedSpam, sawUnrecoverableQuietHeal,
                           saw461InstalledUnrecoverable, saw461InstalledRemoved,
                           sawPreGrantConfirmUncorrob, sawPreGrantConfirmNotAhead, sawPreGrantConfirmUnclean,
                           sawPreGrantCommitBreak, sawPreGrantSameEpochBreak,
                           sawPreGrantBlockedByInterveningCommit, sawPreGrantBlockedBySameEpochSend,
                           sawPostGrantSameEpochBreak,
                           sawPostGrantBaselineBreakConfirm, sawPostGrantSameEpochSendConfirm,
                           sawCoordSwitchDowngradeRefused, sawCoordLostContextRefused,
                           sawCoordRefusalSurvivesReplay,
                           sawWelcomeDowngradeAutoConfirm, sawWelcomeDowngradePreConfirm,
                           sawWelcomeDowngradeCommitFirst,
                           sawCancelKeepsKeysAndConfirms, sawStagingExpireAllowsInstall,
                           sawChainedGrant1Commit, sawChainedSupersedeRetainedCommitInstall,
                   sawConfirmedUncorrobSupersede, sawRefusedSupersedeNoRetain,
                           sawCommitFirstAutoHeal, sawUnrelatedRemovalDiscards,
                           sawHeldWelcomeWithdrawn, sawWithdrawnThenResendHealed, sawWithdrawAfterInstallStood,
                           sawGateOutcomeAUnchanged, sawGateOutcomeBDisbandPreserved,
                           sawGateOutcomeBLeavePreserved, sawGateOutcomeBReinitCleared,
                           sawGateOutcomeCDisbandFailed, sawGateOutcomeCLeaveEnded,
                           sawToctouLeafRefuse, sawCrashedInGranted, sawCrashGrantedHeal,
                           sawExhaustedRestart, sawOfflineSibStillHeals>>

(* ---------------- 8. Bounded Disruptions: Baseline, Gates, Coordinator Faults, Crash/Restart ---------------- *)

BreakLocalBaseline(kind) ==
    /\ Live
    /\ episode = 1
    /\ copyState = "usable"
    /\ localGate = "none"
    /\ ~activeGrantCancelled
    /\ supersedeUsed = 0
    /\ epPhase \in {"probing", "granted", "pending_install_confirm"}
    /\ localBaseline = 1
    /\ faultCount < MaxFaults
    /\ localBaseline' = 2
    /\ maxLocalBaselineSeen' = 2
    /\ trueBaselineBroken' = TRUE
    /\ faultCount' = faultCount + 1
    /\ sawPreGrantCommitBreak' =
          IF TrackWitnesses /\ epPhase = "probing" /\ kind = "commit"
          THEN TRUE ELSE sawPreGrantCommitBreak
    /\ sawPreGrantSameEpochBreak' =
          IF TrackWitnesses /\ epPhase = "probing" /\ kind = "same_epoch_send"
          THEN TRUE ELSE sawPreGrantSameEpochBreak
    /\ sawPostGrantSameEpochBreak' =
          IF TrackWitnesses /\ epPhase = "granted" /\ kind = "same_epoch_send"
          THEN TRUE ELSE sawPostGrantSameEpochBreak
    /\ UNCHANGED <<copyState, reqEpoch, reqBranch, localClean, chatSignerAlive,
                   probeBaseline, probeCopyState,
                   episode, attemptsUsed, epPhase, leafRemoved, localGate, gateOutcome,
                   chatReopenedActive, postJoinSelfUpdate,
                   grantVars, netSibVars,
                   crashed, crashUsed, epKillUsed, supersedeUsed,
                   replacedUsableVia461, usableReplacedWithoutValidGrant,
                   badPreGrantAuto, badInstallConsent, badCoordStaging, badSupersession,
                   badCommitFirstOrRemoval, badWithdrawnCarrier, badPostGrantGate,
                   grantsIssuedNoSupersedeInEp, commitsInEpNoSupersede, commitsPerGrant,
                   committedWhileConverged, committedWithoutLeaf,
                   maxAttemptsSeen, wasExhausted, everRefusedEp, everHealed, expectedRetainedPairs,
                   chosenOfferExpiredLatch, grantKpExpiredLatch, corrobMissedWindow,
                   downgradedWelcomeSeen,
                   sawUsableAutoHeal, sawTwoSibRaceHeal, sawCorrobBeatUncorrob,
                   sawAlreadyConvergedSpam, sawUnrecoverableQuietHeal,
                   saw461HeldUsable, saw461InstalledUnrecoverable, saw461InstalledRemoved,
                   sawPreGrantConfirmUncorrob, sawPreGrantConfirmNotAhead, sawPreGrantConfirmUnclean,
                   sawPreGrantBlockedByInterveningCommit, sawPreGrantBlockedBySameEpochSend,
                   sawPostGrantBaselineBreakConfirm, sawPostGrantSameEpochSendConfirm,
                   sawCoordSwitchDowngradeRefused, sawCoordLostContextRefused,
                   sawCoordRefusalSurvivesReplay,
                   sawWelcomeDowngradeAutoConfirm, sawWelcomeDowngradePreConfirm,
                   sawWelcomeDowngradeCommitFirst,
                   sawCancelKeepsKeysAndConfirms, sawStagingExpireAllowsInstall,
                   sawChainedGrant1Commit, sawChainedSupersedeRetainedCommitInstall,
                   sawConfirmedUncorrobSupersede, sawRefusedSupersedeNoRetain,
                   sawCommitFirstAutoHeal, sawUnrelatedRemovalDiscards,
                   sawHeldWelcomeWithdrawn, sawWithdrawnThenResendHealed, sawWithdrawAfterInstallStood,
                   sawGateOutcomeAUnchanged, sawGateOutcomeBDisbandPreserved,
                   sawGateOutcomeBLeavePreserved, sawGateOutcomeBReinitCleared,
                   sawGateOutcomeCDisbandFailed, sawGateOutcomeCLeaveEnded,
                   sawToctouLeafRefuse, sawCrashedInGranted, sawCrashGrantedHeal,
                   sawExhaustedRestart, sawOfflineSibStillHeals>>

StartPostGrantGate(g) ==
    /\ Live
    /\ episode = 1
    /\ epPhase = "granted"
    /\ activeGrantId # 0
    /\ localGate = "none"
    /\ ~activeGrantCancelled
    /\ ~welcomeHeld
    /\ supersedeUsed = 0
    /\ ~activeGrantStagingExpired
    /\ ~activeGrantKpExpired
    /\ g \in {"disbanding", "leaving", "reinitializing"}
    /\ faultCount < MaxFaults
    /\ localGate' = g
    /\ faultCount' = faultCount + 1
    /\ UNCHANGED <<copyState, reqEpoch, reqBranch, localClean, chatSignerAlive,
                   localBaseline, probeBaseline, probeCopyState,
                   episode, attemptsUsed, epPhase, leafRemoved, gateOutcome,
                   chatReopenedActive, postJoinSelfUpdate,
                   grantVars, netSibVars,
                   crashed, crashUsed, epKillUsed, supersedeUsed,
                   replacedUsableVia461, usableReplacedWithoutValidGrant,
                   badPreGrantAuto, badInstallConsent, badCoordStaging, badSupersession,
                   badCommitFirstOrRemoval, badWithdrawnCarrier, badPostGrantGate,
                   grantsIssuedNoSupersedeInEp, commitsInEpNoSupersede, commitsPerGrant,
                   committedWhileConverged, committedWithoutLeaf,
                   maxAttemptsSeen, wasExhausted, maxLocalBaselineSeen, trueBaselineBroken,
                   everRefusedEp, everHealed, expectedRetainedPairs, chosenOfferExpiredLatch, grantKpExpiredLatch,
                   corrobMissedWindow, downgradedWelcomeSeen, witnessVars>>

CoordinatorSwitchToUncorrob(s) ==
    /\ episode = 1
    /\ epPhase = "granted"
    /\ supersedeUsed = 0
    /\ localGate = "none"
    /\ activeGrantId # 0
    /\ activeGrantCoord = s
    /\ activeGrantId \notin committedGrants
    /\ coordCtxEp[s] = activeGrantEp
    /\ coordCtxProbeUsable[s]
    /\ coordCtxOfferCorrob[s]
    /\ sibActualCorrob[s]
    /\ ~epKillUsed
    /\ faultCount < MaxFaults
    /\ sibActualCorrob' = [sibActualCorrob EXCEPT ![s] = FALSE]
    /\ faultCount' = faultCount + 1
    /\ epKillUsed' = TRUE
    /\ UNCHANGED <<reqVars, grantVars,
                   sibKind, sibHasLeaf, sibOffer, settleClosed,
                   coordCtxEp, coordCtxProbeUsable, coordCtxOfferCorrob, coordRefusedEp,
                   wireGrants, committedGrants, emittedWelcomes, receivedWelcomes,
                   crashed, crashUsed, supersedeUsed,
                   replacedUsableVia461, usableReplacedWithoutValidGrant,
                   badPreGrantAuto, badInstallConsent, badCoordStaging, badSupersession,
                   badCommitFirstOrRemoval, badWithdrawnCarrier, badPostGrantGate,
                   grantsIssuedNoSupersedeInEp, commitsInEpNoSupersede, commitsPerGrant,
                   committedWhileConverged, committedWithoutLeaf,
                   maxAttemptsSeen, wasExhausted, maxLocalBaselineSeen, trueBaselineBroken,
                   everRefusedEp, everHealed, expectedRetainedPairs, chosenOfferExpiredLatch, grantKpExpiredLatch,
                   corrobMissedWindow, downgradedWelcomeSeen, witnessVars>>

CoordinatorLoseOfferContext(s) ==
    /\ episode = 1
    /\ epPhase = "granted"
    /\ supersedeUsed = 0
    /\ localGate = "none"
    /\ activeGrantId # 0
    /\ activeGrantCoord = s
    /\ activeGrantId \notin committedGrants
    /\ coordCtxEp[s] = activeGrantEp
    /\ ~epKillUsed
    /\ faultCount < MaxFaults
    /\ coordCtxEp' = [coordCtxEp EXCEPT ![s] = 0]
    /\ faultCount' = faultCount + 1
    /\ epKillUsed' = TRUE
    /\ UNCHANGED <<reqVars, grantVars,
                   sibKind, sibHasLeaf, sibActualCorrob, sibOffer, settleClosed,
                   coordCtxProbeUsable, coordCtxOfferCorrob, coordRefusedEp,
                   wireGrants, committedGrants, emittedWelcomes, receivedWelcomes,
                   crashed, crashUsed, supersedeUsed,
                   replacedUsableVia461, usableReplacedWithoutValidGrant,
                   badPreGrantAuto, badInstallConsent, badCoordStaging, badSupersession,
                   badCommitFirstOrRemoval, badWithdrawnCarrier, badPostGrantGate,
                   grantsIssuedNoSupersedeInEp, commitsInEpNoSupersede, commitsPerGrant,
                   committedWhileConverged, committedWithoutLeaf,
                   maxAttemptsSeen, wasExhausted, maxLocalBaselineSeen, trueBaselineBroken,
                   everRefusedEp, everHealed, expectedRetainedPairs, chosenOfferExpiredLatch, grantKpExpiredLatch,
                   corrobMissedWindow, downgradedWelcomeSeen, witnessVars>>

RemoveRequesterLeaf(s) ==
    /\ episode = 1
    /\ epPhase = "granted"
    /\ supersedeUsed = 0
    /\ localGate = "none"
    /\ activeGrantId # 0
    /\ activeGrantCoord = s
    /\ sibHasLeaf[s]
    /\ activeGrantId \notin committedGrants
    /\ ~epKillUsed
    /\ faultCount < MaxFaults
    /\ sibHasLeaf' = [sibHasLeaf EXCEPT ![s] = FALSE]
    /\ faultCount' = faultCount + 1
    /\ epKillUsed' = TRUE
    /\ UNCHANGED <<reqVars, grantVars,
                   sibKind, sibActualCorrob, sibOffer, settleClosed,
                   coordCtxEp, coordCtxProbeUsable, coordCtxOfferCorrob, coordRefusedEp,
                   wireGrants, committedGrants, emittedWelcomes, receivedWelcomes,
                   crashed, crashUsed, supersedeUsed,
                   replacedUsableVia461, usableReplacedWithoutValidGrant,
                   badPreGrantAuto, badInstallConsent, badCoordStaging, badSupersession,
                   badCommitFirstOrRemoval, badWithdrawnCarrier, badPostGrantGate,
                   grantsIssuedNoSupersedeInEp, commitsInEpNoSupersede, commitsPerGrant,
                   committedWhileConverged, committedWithoutLeaf,
                   maxAttemptsSeen, wasExhausted, maxLocalBaselineSeen, trueBaselineBroken,
                   everRefusedEp, everHealed, expectedRetainedPairs, chosenOfferExpiredLatch, grantKpExpiredLatch,
                   corrobMissedWindow, downgradedWelcomeSeen, witnessVars>>

Crash ==
    /\ Live
    /\ ~crashUsed
    /\ epPhase \in {"probing", "awaiting_grant_confirm", "granted", "pending_install_confirm", "exhausted"}
    /\ crashed' = TRUE
    /\ crashUsed' = TRUE
    /\ sibOffer' = [s \in Siblings |-> "none"]
    /\ settleClosed' = FALSE
    /\ sawCrashedInGranted' =
          IF TrackWitnesses /\ epPhase = "granted" THEN TRUE ELSE sawCrashedInGranted
    /\ UNCHANGED <<reqVars, grantVars,
                   sibKind, sibHasLeaf, sibActualCorrob,
                   coordCtxEp, coordCtxProbeUsable, coordCtxOfferCorrob, coordRefusedEp,
                   wireGrants, committedGrants, emittedWelcomes, receivedWelcomes,
                   faultCount, epKillUsed, supersedeUsed,
                   replacedUsableVia461, usableReplacedWithoutValidGrant,
                   badPreGrantAuto, badInstallConsent, badCoordStaging, badSupersession,
                   badCommitFirstOrRemoval, badWithdrawnCarrier, badPostGrantGate,
                   grantsIssuedNoSupersedeInEp, commitsInEpNoSupersede, commitsPerGrant,
                   committedWhileConverged, committedWithoutLeaf,
                   maxAttemptsSeen, wasExhausted, maxLocalBaselineSeen, trueBaselineBroken,
                   everRefusedEp, everHealed, expectedRetainedPairs, chosenOfferExpiredLatch, grantKpExpiredLatch,
                   corrobMissedWindow, downgradedWelcomeSeen,
                   sawUsableAutoHeal, sawTwoSibRaceHeal, sawCorrobBeatUncorrob,
                   sawAlreadyConvergedSpam, sawUnrecoverableQuietHeal,
                   saw461HeldUsable, saw461InstalledUnrecoverable, saw461InstalledRemoved,
                   sawPreGrantConfirmUncorrob, sawPreGrantConfirmNotAhead, sawPreGrantConfirmUnclean,
                   sawPreGrantCommitBreak, sawPreGrantSameEpochBreak,
                   sawPreGrantBlockedByInterveningCommit, sawPreGrantBlockedBySameEpochSend,
                   sawPostGrantSameEpochBreak,
                   sawPostGrantBaselineBreakConfirm, sawPostGrantSameEpochSendConfirm,
                   sawCoordSwitchDowngradeRefused, sawCoordLostContextRefused,
                   sawCoordRefusalSurvivesReplay,
                   sawWelcomeDowngradeAutoConfirm, sawWelcomeDowngradePreConfirm,
                   sawWelcomeDowngradeCommitFirst,
                   sawCancelKeepsKeysAndConfirms, sawStagingExpireAllowsInstall,
                   sawChainedGrant1Commit, sawChainedSupersedeRetainedCommitInstall,
                   sawConfirmedUncorrobSupersede, sawRefusedSupersedeNoRetain,
                   sawCommitFirstAutoHeal, sawUnrelatedRemovalDiscards,
                   sawHeldWelcomeWithdrawn, sawWithdrawnThenResendHealed, sawWithdrawAfterInstallStood,
                   sawGateOutcomeAUnchanged, sawGateOutcomeBDisbandPreserved,
                   sawGateOutcomeBLeavePreserved, sawGateOutcomeBReinitCleared,
                   sawGateOutcomeCDisbandFailed, sawGateOutcomeCLeaveEnded,
                   sawToctouLeafRefuse, sawCrashGrantedHeal,
                   sawExhaustedRestart, sawOfflineSibStillHeals>>

Restart ==
    /\ crashed
    /\ crashed' = FALSE
    /\ sawExhaustedRestart' =
          IF TrackWitnesses /\ epPhase = "exhausted" THEN TRUE ELSE sawExhaustedRestart
    /\ UNCHANGED <<reqVars, grantVars, netSibVars,
                   crashUsed, faultCount, epKillUsed, supersedeUsed,
                   replacedUsableVia461, usableReplacedWithoutValidGrant,
                   badPreGrantAuto, badInstallConsent, badCoordStaging, badSupersession,
                   badCommitFirstOrRemoval, badWithdrawnCarrier, badPostGrantGate,
                   grantsIssuedNoSupersedeInEp, commitsInEpNoSupersede, commitsPerGrant,
                   committedWhileConverged, committedWithoutLeaf,
                   maxAttemptsSeen, wasExhausted, maxLocalBaselineSeen, trueBaselineBroken,
                   everRefusedEp, everHealed, expectedRetainedPairs, chosenOfferExpiredLatch, grantKpExpiredLatch,
                   corrobMissedWindow, downgradedWelcomeSeen,
                   sawUsableAutoHeal, sawTwoSibRaceHeal, sawCorrobBeatUncorrob,
                   sawAlreadyConvergedSpam, sawUnrecoverableQuietHeal,
                   saw461HeldUsable, saw461InstalledUnrecoverable, saw461InstalledRemoved,
                   sawPreGrantConfirmUncorrob, sawPreGrantConfirmNotAhead, sawPreGrantConfirmUnclean,
                   sawPreGrantCommitBreak, sawPreGrantSameEpochBreak,
                   sawPreGrantBlockedByInterveningCommit, sawPreGrantBlockedBySameEpochSend,
                   sawPostGrantSameEpochBreak,
                   sawPostGrantBaselineBreakConfirm, sawPostGrantSameEpochSendConfirm,
                   sawCoordSwitchDowngradeRefused, sawCoordLostContextRefused,
                   sawCoordRefusalSurvivesReplay,
                   sawWelcomeDowngradeAutoConfirm, sawWelcomeDowngradePreConfirm,
                   sawWelcomeDowngradeCommitFirst,
                   sawCancelKeepsKeysAndConfirms, sawStagingExpireAllowsInstall,
                   sawChainedGrant1Commit, sawChainedSupersedeRetainedCommitInstall,
                   sawConfirmedUncorrobSupersede, sawRefusedSupersedeNoRetain,
                   sawCommitFirstAutoHeal, sawUnrelatedRemovalDiscards,
                   sawHeldWelcomeWithdrawn, sawWithdrawnThenResendHealed, sawWithdrawAfterInstallStood,
                   sawGateOutcomeAUnchanged, sawGateOutcomeBDisbandPreserved,
                   sawGateOutcomeBLeavePreserved, sawGateOutcomeBReinitCleared,
                   sawGateOutcomeCDisbandFailed, sawGateOutcomeCLeaveEnded,
                   sawToctouLeafRefuse, sawCrashedInGranted, sawCrashGrantedHeal,
                   sawOfflineSibStillHeals>>

(* ---------------- Next-State Relation & Fairness ---------------- *)

AnyRespondToProbe == \E s \in Siblings : RespondToProbe(s)
AnyAutoIssueGrant == \E s \in Siblings, rs \in BOOLEAN : AutoIssueGrant(s, rs)
AnyHoldOfferForPreGrantConfirm == \E s \in Siblings : HoldOfferForPreGrantConfirm(s)
AnyCoordinatorCommit ==
    \E gId \in 1..MaxGrantId, ep \in 1..MaxEpisodes, s \in Siblings :
        CoordinatorCommit(gId, ep, s)
AnyCoordinatorRefuseStaging == \E s \in Siblings : CoordinatorRefuseStaging(s)
AnyReceiveEmittedWelcome ==
    \E gId \in 1..MaxGrantId, s \in Siblings, wc \in BOOLEAN, wa \in BOOLEAN :
        ReceiveEmittedWelcome(gId, s, wc, wa)

Next ==
    \/ StartEpisode
    \/ AnyRespondToProbe
    \/ CloseSettleWindow
    \/ FinishProbeNoEligible
    \/ AnyAutoIssueGrant
    \/ AnyHoldOfferForPreGrantConfirm
    \/ (\E rs \in BOOLEAN : UserConfirmGrant(rs))
    \/ ExpirePreGrantOffer
    \/ RetirePreGrantOffer
    \/ AnyCoordinatorCommit
    \/ AnyCoordinatorRefuseStaging
    \/ (\E s \in Siblings : CoordinatorRegainCorrob(s))
    \/ (\E gId \in 1..MaxGrantId, ep \in 1..MaxEpisodes, s \in Siblings :
            CoordinatorReplayRefusedGrant(gId, ep, s))
    \/ (\E gId \in 1..MaxGrantId, s \in Siblings : DeliverCommitFirst(gId, s))
    \/ DeliverUnrelatedRemoval
    \/ AnyReceiveEmittedWelcome
    \/ (\E gId \in 1..MaxGrantId, s \in Siblings, wa \in BOOLEAN :
            DeliverDowngradedWelcome(gId, s, wa))
    \/ (\E gId \in 1..MaxGrantId, s \in Siblings, wc \in BOOLEAN, wa \in BOOLEAN :
            ReplayEmittedWelcome(gId, s, wc, wa))
    \/ (\E badField \in MismatchFields : ReceiveMismatched479(badField))
    \/ UserConfirmInstall
    \/ CancelGrant
    \/ ExpireGrantStaging
    \/ ExpireGrantKp
    \/ RetireExpiredOrStaleGrant
    \/ (\E s \in Siblings, rs \in BOOLEAN, conf \in BOOLEAN, ret \in BOOLEAN :
            SupersedeGrant(s, rs, conf, ret))
    \/ (\E gId \in 1..MaxGrantId, s \in Siblings, wc \in BOOLEAN, wa \in BOOLEAN :
            HoldWelcomeCarrier(gId, s, wc, wa))
    \/ WithdrawHeldWelcome
    \/ WithdrawAfterInstall
    \/ ReceiveUnsolicited461
    \/ (\E kind \in {"commit", "same_epoch_send"} : BreakLocalBaseline(kind))
    \/ (\E g \in {"disbanding", "leaving", "reinitializing"} : StartPostGrantGate(g))
    \/ (\E s \in Siblings : CoordinatorSwitchToUncorrob(s))
    \/ (\E s \in Siblings : CoordinatorLoseOfferContext(s))
    \/ (\E s \in Siblings : RemoveRequesterLeaf(s))
    \/ Crash
    \/ Restart

ExpireSilentRefusedStaging ==
    /\ activeGrantId # 0
    /\ activeGrantId \notin committedGrants
    /\ coordRefusedEp[activeGrantCoord] = activeGrantEp
    /\ ExpireGrantStaging

ExpireUncommittedStagingExpired ==
    /\ activeGrantId # 0
    /\ activeGrantStagingExpired
    /\ activeGrantId \notin committedGrants
    /\ ExpireGrantKp

Fairness ==
    /\ WF_vars(Restart)
    /\ WF_vars(StartEpisode)
    /\ WF_vars(AnyRespondToProbe)
    /\ WF_vars(CloseSettleWindow)
    /\ WF_vars(FinishProbeNoEligible)
    /\ WF_vars(AnyAutoIssueGrant)
    /\ WF_vars(AnyHoldOfferForPreGrantConfirm)
    /\ WF_vars(RetirePreGrantOffer)
    /\ WF_vars(AnyCoordinatorCommit)
    /\ WF_vars(AnyCoordinatorRefuseStaging)
    /\ WF_vars(ExpireSilentRefusedStaging)
    /\ WF_vars(ExpireUncommittedStagingExpired)
    /\ WF_vars(WithdrawHeldWelcome)
    /\ WF_vars(AnyReceiveEmittedWelcome)
    /\ WF_vars(RetireExpiredOrStaleGrant)

Spec == Init /\ [][Next]_vars /\ (FairRun => Fairness)

(* ---------------- Safety Invariants ---------------- *)

TypeOK ==
    /\ copyState \in CopyStates
    /\ reqEpoch \in {1, 2}
    /\ reqBranch \in {"fork", "canon"}
    /\ localClean \in BOOLEAN
    /\ chatSignerAlive \in BOOLEAN
    /\ localBaseline \in {1, 2}
    /\ probeBaseline \in 0..2
    /\ probeCopyState \in {"none", "usable", "unrecoverable"}
    /\ episode \in 0..MaxEpisodes
    /\ attemptsUsed \in 0..MaxEpisodes
    /\ epPhase \in EpPhases
    /\ leafRemoved \in LeafRemovedStates
    /\ localGate \in LocalGates
    /\ gateOutcome \in GateOutcomes
    /\ chatReopenedActive \in BOOLEAN
    /\ postJoinSelfUpdate \in BOOLEAN
    /\ chosenOfferSlot \in 0..2
    /\ chosenOfferExpired \in BOOLEAN
    /\ nextGrantId \in 1..(MaxGrantId + 1)
    /\ activeGrantId \in 0..MaxGrantId
    /\ activeGrantCoord \in 0..2
    /\ activeGrantEp \in 0..MaxEpisodes
    /\ activeGrantAuto \in BOOLEAN
    /\ activeGrantConfirmed \in BOOLEAN
    /\ activeGrantOfferCorrob \in BOOLEAN
    /\ activeGrantReuseSigner \in BOOLEAN
    /\ activeGrantCancelled \in BOOLEAN
    /\ activeGrantStagingExpired \in BOOLEAN
    /\ activeGrantKpExpired \in BOOLEAN
    /\ liveGrantSlots \subseteq Siblings
    /\ livePrivKeys \subseteq (1..MaxGrantId)
    /\ retainedPairs \subseteq (Siblings \X (1..MaxGrantId))
    /\ supersededGrants \subseteq (1..MaxGrantId)
    /\ consumedGrants \subseteq (1..MaxGrantId)
    /\ welcomeHeld \in BOOLEAN
    /\ pendingInstallValid \in BOOLEAN
    /\ pendingInstallBaseline \in 0..2
    /\ sibKind \in [Siblings -> SibKinds]
    /\ sibHasLeaf \in [Siblings -> BOOLEAN]
    /\ sibActualCorrob \in [Siblings -> BOOLEAN]
    /\ sibOffer \in [Siblings -> OfferReplies]
    /\ settleClosed \in BOOLEAN
    /\ coordCtxEp \in [Siblings -> 0..MaxEpisodes]
    /\ coordCtxProbeUsable \in [Siblings -> BOOLEAN]
    /\ coordCtxOfferCorrob \in [Siblings -> BOOLEAN]
    /\ coordRefusedEp \in [Siblings -> 0..MaxEpisodes]
    /\ wireGrants \subseteq ((1..MaxGrantId) \X (1..MaxEpisodes) \X Siblings)
    /\ committedGrants \subseteq (1..MaxGrantId)
    /\ emittedWelcomes \subseteq ((1..MaxGrantId) \X Siblings \X BOOLEAN \X BOOLEAN)
    /\ receivedWelcomes \subseteq (1..MaxGrantId)
    /\ crashed \in BOOLEAN
    /\ crashUsed \in BOOLEAN
    /\ faultCount \in 0..MaxFaults
    /\ epKillUsed \in BOOLEAN
    /\ supersedeUsed \in 0..2
    /\ replacedUsableVia461 \in BOOLEAN
    /\ usableReplacedWithoutValidGrant \in BOOLEAN
    /\ badPreGrantAuto \in BOOLEAN
    /\ badInstallConsent \in BOOLEAN
    /\ badCoordStaging \in BOOLEAN
    /\ badSupersession \in BOOLEAN
    /\ badCommitFirstOrRemoval \in BOOLEAN
    /\ badWithdrawnCarrier \in BOOLEAN
    /\ badPostGrantGate \in BOOLEAN
    /\ grantsIssuedNoSupersedeInEp \in [1..MaxEpisodes -> 0..4]
    /\ commitsInEpNoSupersede \in [1..MaxEpisodes -> 0..4]
    /\ commitsPerGrant \in [1..MaxGrantId -> 0..4]
    /\ committedWhileConverged \in BOOLEAN
    /\ committedWithoutLeaf \in BOOLEAN
    /\ maxAttemptsSeen \in 0..MaxEpisodes
    /\ wasExhausted \in BOOLEAN
    /\ maxLocalBaselineSeen \in {1, 2}
    /\ trueBaselineBroken \in BOOLEAN
    /\ everRefusedEp \in [Siblings -> 0..MaxEpisodes]
    /\ everHealed \in BOOLEAN
    /\ expectedRetainedPairs \subseteq (Siblings \X (1..MaxGrantId))
    /\ chosenOfferExpiredLatch \in BOOLEAN
    /\ grantKpExpiredLatch \in BOOLEAN
    /\ corrobMissedWindow \in BOOLEAN
    /\ downgradedWelcomeSeen \in BOOLEAN

NoUnsolicitedUsableReplace == ~replacedUsableVia461

UsableReplaceRequiresMatchingGrant ==
    /\ ~usableReplacedWithoutValidGrant
    /\ (copyState \in {"usable", "unrecoverable"} /\ leafRemoved = "none") => chatSignerAlive

PreGrantConsentEnforced == ~badPreGrantAuto

InstallConsentAndDowngradeEnforced == ~badInstallConsent

CoordinatorRecheckAndRefusalDurable == ~badCoordStaging

SupersessionSafety ==
    /\ ~badSupersession
    /\ (activeGrantId # 0) => (retainedPairs = expectedRetainedPairs)
    /\ supersededGrants \cap livePrivKeys = {}
    /\ supersededGrants \cap consumedGrants = {}

CommitFirstAndRemovalSafety ==
    /\ ~badCommitFirstOrRemoval
    /\ (leafRemoved = "unrelated") => (activeGrantId = 0 /\ livePrivKeys = {} /\ retainedPairs = {})
    /\ (activeGrantId # 0 /\ ~activeGrantKpExpired) => (activeGrantId \in livePrivKeys)

WithdrawnCarrierSafety ==
    /\ ~badWithdrawnCarrier
    /\ everHealed => (epPhase = "healed")

PostGrantGateOutcomesSafe ==
    /\ ~badPostGrantGate
    /\ (gateOutcome \in {"preserved_disbanding", "preserved_leaving"})
       => (~chatReopenedActive /\ ~postJoinSelfUpdate)
    /\ (gateOutcome = "reinit_cleared") => (localGate = "none")

AtMostOneLiveGrant ==
    /\ Cardinality(liveGrantSlots) <= 1
    /\ \A ep \in 1..MaxEpisodes : commitsInEpNoSupersede[ep] <= 1
    /\ \A g \in 1..MaxGrantId : commitsPerGrant[g] <= 1

NoCommitWhenConverged == ~committedWhileConverged

NoResurrectRemovedLeaf == ~committedWithoutLeaf

NoBudgetRearmOnRestart ==
    /\ attemptsUsed >= maxAttemptsSeen
    /\ attemptsUsed <= MaxEpisodes
    /\ (wasExhausted => epPhase \in {"exhausted", "healed"})

NoDuplicateGrantAfterCrash ==
    \A ep \in 1..MaxEpisodes : grantsIssuedNoSupersedeInEp[ep] <= 1

(* ---------------- Conditional Liveness Properties ---------------- *)

EventuallyHealsOrAwaitsConfirm ==
    ([](copyState \in {"usable", "unrecoverable"}
        /\ localGate = "none"
        /\ HasHealthyCorroboratedSibling))
    => <>(epPhase \in {"healed", "awaiting_grant_confirm", "pending_install_confirm"})

CleanCorroboratedEventuallyHeals ==
    ([](copyState \in {"usable", "unrecoverable"}
        /\ localGate = "none"
        /\ HasHealthyCorroboratedSibling
        /\ localClean
        /\ ~corrobMissedWindow
        /\ ~trueBaselineBroken
        /\ ~activeGrantCancelled
        /\ ~downgradedWelcomeSeen
        /\ supersedeUsed = 0))
    => <>(epPhase = "healed")

StalePendingOfferEventuallyRetires ==
    /\ []((epPhase = "awaiting_grant_confirm" /\ (chosenOfferExpired \/ localGate # "none" \/ leafRemoved # "none"))
          => <>(epPhase # "awaiting_grant_confirm"))
    /\ []((epPhase = "pending_install_confirm" /\ (activeGrantKpExpired \/ pendingInstallBaseline # localBaseline \/ leafRemoved = "unrelated"))
          => <>(epPhase # "pending_install_confirm"))
    /\ []((epPhase = "granted" /\ (activeGrantKpExpired \/ (activeGrantId # 0 /\ activeGrantId \notin committedGrants /\ coordRefusedEp[activeGrantCoord] = activeGrantEp)))
          => <>(epPhase # "granted"))

CrashEventuallyRecovers ==
    [](crashed => <>~crashed)

(* ---------------- Expected-Failure Reachability Probes ---------------- *)

NoUsableAutoHeal == ~sawUsableAutoHeal
NoTwoSibRaceHeal == ~sawTwoSibRaceHeal
NoCorrobBeatUncorrob == ~sawCorrobBeatUncorrob
NoAlreadyConvergedSpam == ~sawAlreadyConvergedSpam
NoUnrecoverableQuietHeal == ~sawUnrecoverableQuietHeal
No461HeldUsable == ~saw461HeldUsable
No461InstalledUnrecoverable == ~saw461InstalledUnrecoverable
No461InstalledRemoved == ~saw461InstalledRemoved
NoPreGrantConfirmUncorrob == ~sawPreGrantConfirmUncorrob
NoPreGrantConfirmNotAhead == ~sawPreGrantConfirmNotAhead
NoPreGrantConfirmUnclean == ~sawPreGrantConfirmUnclean
NoPreGrantBlockedByInterveningCommit == ~sawPreGrantBlockedByInterveningCommit
NoPreGrantBlockedBySameEpochSend == ~sawPreGrantBlockedBySameEpochSend
NoPostGrantBaselineBreakConfirm == ~sawPostGrantBaselineBreakConfirm
NoPostGrantSameEpochSendConfirm == ~sawPostGrantSameEpochSendConfirm
NoCoordSwitchDowngradeRefused == ~sawCoordSwitchDowngradeRefused
NoCoordLostContextRefused == ~sawCoordLostContextRefused
NoCoordRefusalSurvivesReplay == ~sawCoordRefusalSurvivesReplay
NoWelcomeDowngradeAutoConfirm == ~sawWelcomeDowngradeAutoConfirm
NoWelcomeDowngradePreConfirm == ~sawWelcomeDowngradePreConfirm
NoWelcomeDowngradeCommitFirst == ~sawWelcomeDowngradeCommitFirst
NoCancelKeepsKeysAndConfirms == ~sawCancelKeepsKeysAndConfirms
NoStagingExpireAllowsInstall == ~sawStagingExpireAllowsInstall
NoChainedSupersedeRetainedCommitInstall == ~sawChainedSupersedeRetainedCommitInstall
NoConfirmedUncorrobSupersede == ~sawConfirmedUncorrobSupersede
NoRefusedSupersedeNoRetain == ~sawRefusedSupersedeNoRetain
NoCommitFirstAutoHeal == ~sawCommitFirstAutoHeal
NoUnrelatedRemovalDiscards == ~sawUnrelatedRemovalDiscards
NoHeldWelcomeWithdrawn == ~sawHeldWelcomeWithdrawn
NoWithdrawnThenResendHealed == ~sawWithdrawnThenResendHealed
NoWithdrawAfterInstallStood == ~sawWithdrawAfterInstallStood
NoGateOutcomeAUnchanged == ~sawGateOutcomeAUnchanged
NoGateOutcomeBDisbandPreserved == ~sawGateOutcomeBDisbandPreserved
NoGateOutcomeBLeavePreserved == ~sawGateOutcomeBLeavePreserved
NoGateOutcomeBReinitCleared == ~sawGateOutcomeBReinitCleared
NoGateOutcomeCDisbandFailed == ~sawGateOutcomeCDisbandFailed
NoGateOutcomeCLeaveEnded == ~sawGateOutcomeCLeaveEnded
NoToctouLeafRefuse == ~sawToctouLeafRefuse
NoCrashGrantedHeal == ~sawCrashGrantedHeal
NoExhaustedRestart == ~sawExhaustedRestart
NoOfflineSibStillHeals == ~sawOfflineSibStillHeals
=============================================================================
