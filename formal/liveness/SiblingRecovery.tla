------------------------ MODULE SiblingRecovery ------------------------
(* Bounded TLA+ model of Sibling Device-Group Healing (mdk#5252,
   marmot#571 KIND_SIBLING_RECOVERY = 479).

   Models one requester device and two sibling devices (Siblings = {1, 2}) in
   the account's trusted device group across finite epochs/branches, up to
   MaxEpisodes = 2 recovery episodes, silent/offline siblings and partial-reply
   settle-window closing, process crash/restart, unsolicited kind 461
   (SiblingWelcome) arrivals, already-converged spam/false-stall probes,
   fork-local own messages (missing, truncated, or outside sibling history
   coverage), static and mid-episode (TOCTOU) requester leaf removal, local
   branch advancement, grant expiry, and pending confirmation offer expiry.

   Safety properties checked (SiblingRecovery.fair.cfg):
   - NoUnsolicitedUsableReplace (D72 structural isolation for kind 461)
   - UsableReplaceRequiresMatchingGrant (durable single-use self-signed Grant
     bound to (group, request_id, local_state_token, coordinator_slot, kp_ref),
     plus non-expired and branch-current confirmation on pending_confirm)
   - AtMostOneLiveGrant (single-winner selection across 2 healthy siblings,
     at most one wire grant and one RecoverMembers commit per episode)
   - NoCommitWhenConverged (AlreadyConverged spam guard, zero RecoverMembers)
   - AutoInstallRequiresCorroboratedAndCleanFork (canonicality & hybrid consent)
   - NoResurrectRemovedLeaf (exact active leaf required at commit time)
   - NoBudgetRearmOnRestart (durable finite episode budget across crash/restart)
   - NoDuplicateGrantAfterCrash (durable grant prevents duplicate grant per ep)

   Conditional liveness properties checked under FairRun = TRUE:
   - EventuallyHealsOrAwaitsConfirm (genuinely diverged requester with a
     persistent healthy corroborated sibling reaches healed or pending_confirm,
     even when the other sibling is offline or a corroborated reply misses a
     partial settle window)
   - CleanCorroboratedEventuallyHeals (when the fork is also clean and a
     corroborated reply arrives before the settle window closes, corroboration-
     first ranking reaches healed automatically)
   - StalePendingOfferEventuallyRetires (a pending_confirm offer invalidated by
     local branch movement or offer expiry eventually retires)
   - CrashEventuallyRecovers

   Crypto verification of device tags, Ed25519/MLS signatures, Blossom ratchet
   tree transfer, and post-heal delta KIND_HISTORY_DELIVERY belong to engine,
   session, and simulator tests rather than this abstract state machine.
*)
EXTENDS Naturals, FiniteSets, TLC

CONSTANTS FairRun, TrackWitnesses

TargetGroup == 1
Siblings == {1, 2}
MaxEpisodes == 2
ProbeEpoch == 1
ProbeBranch == "fork"

CopyStates == {"usable", "unrecoverable", "removed"}
SibKinds == {"converged", "ahead_corrob", "ahead_uncorrob", "removed_leaf", "offline"}
ForkStatuses == {"clean", "missing_own", "truncated", "history_gap"}
EpPhases == {"idle", "probing", "granted", "pending_confirm", "healed", "exhausted"}
GrantStates == {"none", "live", "consumed", "expired"}
ProbeReplies == {"none", "eligible", "already_converged", "ineligible"}
MismatchFields == {"group", "req_id", "token", "coord_slot", "kp_ref"}

VARIABLES
    \* Requester durable copy, fork metadata, and episode state.
    copyState, reqEpoch, reqBranch, localStateToken, forkStatus,
    episode, attemptsUsed, epPhase,
    \* Durable per-sibling self-signed Grant ledger and pending confirmation offer.
    grantState, grantGroup, grantReqId, grantToken, grantKpRef,
    pendingOfferValid, pendingOfferSlot, pendingOfferToken, pendingOfferExpired,
    \* Sibling state, volatile probe settle buffer, and durable device-group wire state.
    sibKind, sibHasLeaf, sibProbeReply, settleClosed,
    wireGrants, committedRecovers, emittedWelcomes, receivedWelcomes, consumedGrants,
    \* Bounded faults and specification monitors (never read by enabling guards).
    crashed, crashUsed, epDisruptionUsed, replayChecked,
    replacedUsableVia461, usableReplacedWithoutValidGrant,
    grantsIssuedInEp, commitsInEp, committedWhileConverged, badAutoInstall,
    committedWithoutLeaf, maxAttemptsSeen, wasExhausted, maxLocalTokenSeen,
    pendingOfferExpiredLatch, corrobMissedWindow,
    \* Reachability monitors (latched only when TrackWitnesses = TRUE).
    sawUsableAutoHeal, sawTwoSibRaceHeal, sawCorrobBeatUncorrob,
    sawUncorrobConfirm, sawForkLocalConfirm, sawAlreadyConvergedSpam,
    saw461HeldUsable, saw461InstalledUnrecoverable, saw461InstalledRemoved,
    sawUnrecoverable479FastPath, sawStaleRefusedForBranchMove,
    sawBranchMoveRefuseThenHeal, sawStaleRefusedForExpire,
    sawExpireRefuseThenHeal, sawToctouLeafRefuse,
    sawCrashedInGranted, sawCrashGrantedHeal, sawExhaustedRestart,
    sawExpiredOfferRestarted, sawExpiredOfferRetiredAfterRestart,
    sawOfflineSibStillHeals

reqVars == <<copyState, reqEpoch, reqBranch, localStateToken, forkStatus,
             episode, attemptsUsed, epPhase>>
grantVars == <<grantState, grantGroup, grantReqId, grantToken, grantKpRef,
               pendingOfferValid, pendingOfferSlot, pendingOfferToken,
               pendingOfferExpired>>
netSibVars == <<sibKind, sibHasLeaf, sibProbeReply, settleClosed,
                wireGrants, committedRecovers, emittedWelcomes,
                receivedWelcomes, consumedGrants>>
monitorVars == <<crashed, crashUsed, epDisruptionUsed, replayChecked,
                 replacedUsableVia461, usableReplacedWithoutValidGrant,
                 grantsIssuedInEp, commitsInEp, committedWhileConverged,
                 badAutoInstall, committedWithoutLeaf, maxAttemptsSeen,
                 wasExhausted, maxLocalTokenSeen, pendingOfferExpiredLatch,
                 corrobMissedWindow>>
witnessVars == <<sawUsableAutoHeal, sawTwoSibRaceHeal, sawCorrobBeatUncorrob,
                 sawUncorrobConfirm, sawForkLocalConfirm, sawAlreadyConvergedSpam,
                 saw461HeldUsable, saw461InstalledUnrecoverable, saw461InstalledRemoved,
                 sawUnrecoverable479FastPath, sawStaleRefusedForBranchMove,
                 sawBranchMoveRefuseThenHeal, sawStaleRefusedForExpire,
                 sawExpireRefuseThenHeal, sawToctouLeafRefuse,
                 sawCrashedInGranted, sawCrashGrantedHeal, sawExhaustedRestart,
                 sawExpiredOfferRestarted, sawExpiredOfferRetiredAfterRestart,
                 sawOfflineSibStillHeals>>

vars == <<reqVars, grantVars, netSibVars, monitorVars, witnessVars>>

Live == ~crashed

SibOnline(s) == sibKind[s] # "offline"
SibEpoch(s) == IF sibKind[s] = "converged" THEN 1 ELSE 2
SibBranch(s) == IF sibKind[s] = "converged" THEN "fork" ELSE "canon"
SibCorroborated(s) == sibKind[s] = "ahead_corrob"
SibConvergedWithProbe(s) == SibEpoch(s) = ProbeEpoch /\ SibBranch(s) = ProbeBranch

Truncated == forkStatus = "truncated"
SiblingHistoryCovers == forkStatus # "history_gap"
HasMissingOwnMsgs == forkStatus = "missing_own"
CleanFork == ~Truncated /\ SiblingHistoryCovers /\ ~HasMissingOwnMsgs
CanAutoInstallUsable(s) == SibCorroborated(s) /\ CleanFork

HealthyCorroboratedSib(s) == sibKind[s] = "ahead_corrob" /\ sibHasLeaf[s]
HasHealthyCorroboratedSibling == \E s \in Siblings : HealthyCorroboratedSib(s)

AllOnlineReplied == \A s \in Siblings : SibOnline(s) => sibProbeReply[s] # "none"
EligibleResponders == {s \in Siblings : sibProbeReply[s] = "eligible"}
CorrobResponders == {s \in EligibleResponders : SibCorroborated(s)}

BestCandidate(s) ==
    /\ s \in EligibleResponders
    /\ IF CorrobResponders # {}
       THEN s \in CorrobResponders /\ (\A other \in CorrobResponders : s <= other)
       ELSE (\A other \in EligibleResponders : s <= other)

(* Implementation guard checked on kind 479 RecoveryWelcome admission. *)
GrantMatchesWelcome(grantSlot, grp, reqId, tok, coordSlot, kpRef) ==
    /\ grantState[grantSlot] = "live"
    /\ grp = TargetGroup
    /\ grp = grantGroup[grantSlot]
    /\ reqId = grantReqId[grantSlot]
    /\ tok = grantToken[grantSlot]
    /\ tok = localStateToken
    /\ coordSlot = grantSlot
    /\ kpRef = grantKpRef[grantSlot]
    /\ <<reqId, grantSlot, kpRef>> \notin consumedGrants

(* Specification oracle for UsableReplaceRequiresMatchingGrant (never mutated). *)
TrueGrantValid(grantSlot, grp, reqId, tok, coordSlot, kpRef) ==
    /\ grantState[grantSlot] = "live"
    /\ grp = TargetGroup
    /\ grp = grantGroup[grantSlot]
    /\ reqId = grantReqId[grantSlot]
    /\ tok = grantToken[grantSlot]
    /\ tok = localStateToken
    /\ tok = maxLocalTokenSeen
    /\ coordSlot = grantSlot
    /\ kpRef = grantKpRef[grantSlot]
    /\ <<reqId, grantSlot, kpRef>> \notin consumedGrants

Init ==
    /\ copyState \in CopyStates
    /\ reqEpoch = ProbeEpoch
    /\ reqBranch = ProbeBranch
    /\ localStateToken = 1
    /\ IF copyState = "usable"
       THEN /\ forkStatus \in ForkStatuses
            /\ sibKind \in [Siblings -> SibKinds]
       ELSE IF copyState = "unrecoverable"
            THEN /\ forkStatus = "clean"
                 /\ sibKind \in [Siblings -> SibKinds]
            ELSE /\ forkStatus = "clean"
                 /\ sibKind = [s \in Siblings |-> "ahead_corrob"]
    /\ sibHasLeaf = [s \in Siblings |-> sibKind[s] \notin {"removed_leaf", "offline"}]
    /\ episode = 0
    /\ attemptsUsed = 0
    /\ epPhase = "idle"
    /\ grantState = [s \in Siblings |-> "none"]
    /\ grantGroup = [s \in Siblings |-> 0]
    /\ grantReqId = [s \in Siblings |-> 0]
    /\ grantToken = [s \in Siblings |-> 0]
    /\ grantKpRef = [s \in Siblings |-> 0]
    /\ pendingOfferValid = FALSE
    /\ pendingOfferSlot = 0
    /\ pendingOfferToken = 0
    /\ pendingOfferExpired = FALSE
    /\ sibProbeReply = [s \in Siblings |-> "none"]
    /\ settleClosed = FALSE
    /\ wireGrants = {}
    /\ committedRecovers = {}
    /\ emittedWelcomes = {}
    /\ receivedWelcomes = {}
    /\ consumedGrants = {}
    /\ crashed = FALSE
    /\ crashUsed = FALSE
    /\ epDisruptionUsed = FALSE
    /\ replayChecked = FALSE
    /\ replacedUsableVia461 = FALSE
    /\ usableReplacedWithoutValidGrant = FALSE
    /\ grantsIssuedInEp = [ep \in 1..MaxEpisodes |-> 0]
    /\ commitsInEp = [ep \in 1..MaxEpisodes |-> 0]
    /\ committedWhileConverged = FALSE
    /\ badAutoInstall = FALSE
    /\ committedWithoutLeaf = FALSE
    /\ maxAttemptsSeen = 0
    /\ wasExhausted = FALSE
    /\ maxLocalTokenSeen = 1
    /\ pendingOfferExpiredLatch = FALSE
    /\ corrobMissedWindow = FALSE
    /\ sawUsableAutoHeal = FALSE
    /\ sawTwoSibRaceHeal = FALSE
    /\ sawCorrobBeatUncorrob = FALSE
    /\ sawUncorrobConfirm = FALSE
    /\ sawForkLocalConfirm = FALSE
    /\ sawAlreadyConvergedSpam = FALSE
    /\ saw461HeldUsable = FALSE
    /\ saw461InstalledUnrecoverable = FALSE
    /\ saw461InstalledRemoved = FALSE
    /\ sawUnrecoverable479FastPath = FALSE
    /\ sawStaleRefusedForBranchMove = FALSE
    /\ sawBranchMoveRefuseThenHeal = FALSE
    /\ sawStaleRefusedForExpire = FALSE
    /\ sawExpireRefuseThenHeal = FALSE
    /\ sawToctouLeafRefuse = FALSE
    /\ sawCrashedInGranted = FALSE
    /\ sawCrashGrantedHeal = FALSE
    /\ sawExhaustedRestart = FALSE
    /\ sawExpiredOfferRestarted = FALSE
    /\ sawExpiredOfferRetiredAfterRestart = FALSE
    /\ sawOfflineSibStillHeals = FALSE

(* ---------------- Episode Lifecycle: Probe -> Settle -> Grant -> Commit -> Welcome ---------------- *)

(* Start a new sibling-recovery episode within the finite A21 budget. *)
StartEpisode ==
    /\ Live
    /\ copyState \in {"usable", "unrecoverable"}
    /\ epPhase = "idle"
    /\ attemptsUsed < MaxEpisodes
    /\ episode' = episode + 1
    /\ attemptsUsed' = attemptsUsed + 1
    /\ maxAttemptsSeen' = IF attemptsUsed + 1 > maxAttemptsSeen
                          THEN attemptsUsed + 1 ELSE maxAttemptsSeen
    /\ epPhase' = "probing"
    /\ sibProbeReply' = [s \in Siblings |-> "none"]
    /\ settleClosed' = FALSE
    /\ UNCHANGED <<copyState, reqEpoch, reqBranch, localStateToken, forkStatus,
                   grantVars, sibKind, sibHasLeaf, wireGrants, committedRecovers,
                   emittedWelcomes, receivedWelcomes, consumedGrants,
                   crashed, crashUsed, epDisruptionUsed, replayChecked,
                   replacedUsableVia461, usableReplacedWithoutValidGrant,
                   grantsIssuedInEp, commitsInEp, committedWhileConverged,
                   badAutoInstall, committedWithoutLeaf, wasExhausted,
                   maxLocalTokenSeen, pendingOfferExpiredLatch, corrobMissedWindow,
                   witnessVars>>

(* Each online sibling answers the active Probe before the settle window closes:
   - AlreadyConverged if its settled (epoch, branch) matches the Probe;
   - Ineligible if requester's active leaf is absent / removed;
   - Eligible otherwise. *)
RespondToProbe(s) ==
    /\ Live
    /\ epPhase = "probing"
    /\ ~settleClosed
    /\ SibOnline(s)
    /\ sibProbeReply[s] = "none"
    /\ LET reply ==
            IF SibConvergedWithProbe(s) THEN "already_converged"
            ELSE IF ~sibHasLeaf[s] THEN "ineligible"
            ELSE "eligible"
       IN /\ sibProbeReply' = [sibProbeReply EXCEPT ![s] = reply]
          /\ sawAlreadyConvergedSpam' =
                IF TrackWitnesses /\ reply = "already_converged"
                THEN TRUE ELSE sawAlreadyConvergedSpam
    /\ UNCHANGED <<reqVars, grantVars, sibKind, sibHasLeaf, settleClosed,
                   wireGrants, committedRecovers, emittedWelcomes, receivedWelcomes,
                   consumedGrants, monitorVars,
                   sawUsableAutoHeal, sawTwoSibRaceHeal, sawCorrobBeatUncorrob,
                   sawUncorrobConfirm, sawForkLocalConfirm,
                   saw461HeldUsable, saw461InstalledUnrecoverable, saw461InstalledRemoved,
                   sawUnrecoverable479FastPath, sawStaleRefusedForBranchMove,
                   sawBranchMoveRefuseThenHeal, sawStaleRefusedForExpire,
                   sawExpireRefuseThenHeal, sawToctouLeafRefuse,
                   sawCrashedInGranted, sawCrashGrantedHeal, sawExhaustedRestart,
                   sawExpiredOfferRestarted, sawExpiredOfferRetiredAfterRestart,
                   sawOfflineSibStillHeals>>

(* Close the probe settle window once all online siblings have replied or after
   at least one eligible response arrives (modeling both offline siblings and
   partial-reply / late-corroborated window closes). *)
CloseSettleWindow ==
    /\ Live
    /\ epPhase = "probing"
    /\ ~settleClosed
    /\ (AllOnlineReplied \/ EligibleResponders # {})
    /\ settleClosed' = TRUE
    /\ corrobMissedWindow' =
          (corrobMissedWindow \/ (HasHealthyCorroboratedSibling /\ CorrobResponders = {}))
    /\ UNCHANGED <<reqVars, grantVars, sibKind, sibHasLeaf, sibProbeReply,
                   wireGrants, committedRecovers, emittedWelcomes, receivedWelcomes,
                   consumedGrants,
                   crashed, crashUsed, epDisruptionUsed, replayChecked,
                   replacedUsableVia461, usableReplacedWithoutValidGrant,
                   grantsIssuedInEp, commitsInEp, committedWhileConverged,
                   badAutoInstall, committedWithoutLeaf, maxAttemptsSeen,
                   wasExhausted, maxLocalTokenSeen, pendingOfferExpiredLatch,
                   witnessVars>>

(* When the settle window closes with no eligible responder (e.g., all online
   siblings answered AlreadyConverged/ineligible, or all siblings are offline),
   close the probe episode with zero grants and zero commits. *)
FinishProbeNoEligible ==
    /\ Live
    /\ epPhase = "probing"
    /\ settleClosed
    /\ EligibleResponders = {}
    /\ epPhase' = IF attemptsUsed = MaxEpisodes THEN "exhausted" ELSE "idle"
    /\ wasExhausted' = (wasExhausted \/ (attemptsUsed = MaxEpisodes))
    /\ UNCHANGED <<copyState, reqEpoch, reqBranch, localStateToken, forkStatus,
                   episode, attemptsUsed, grantVars, netSibVars,
                   crashed, crashUsed, epDisruptionUsed, replayChecked,
                   replacedUsableVia461, usableReplacedWithoutValidGrant,
                   grantsIssuedInEp, commitsInEp, committedWhileConverged,
                   badAutoInstall, committedWithoutLeaf, maxAttemptsSeen,
                   maxLocalTokenSeen, pendingOfferExpiredLatch, corrobMissedWindow,
                   witnessVars>>

(* Single-winner selection after settle window closes: issue at most ONE durable
   self-signed Grant per episode, ranked by (corroborated > uncorroborated,
   lowest DeviceSlotId). *)
IssueGrant(s) ==
    /\ Live
    /\ epPhase = "probing"
    /\ settleClosed
    /\ BestCandidate(s)
    /\ ~(\E other \in Siblings : grantState[other] = "live")
    /\ epPhase' = "granted"
    /\ grantState' = [grantState EXCEPT ![s] = "live"]
    /\ grantGroup' = [grantGroup EXCEPT ![s] = TargetGroup]
    /\ grantReqId' = [grantReqId EXCEPT ![s] = episode]
    /\ grantToken' = [grantToken EXCEPT ![s] = localStateToken]
    /\ grantKpRef' = [grantKpRef EXCEPT ![s] = episode]
    /\ wireGrants' = wireGrants \cup {<<episode, s, localStateToken>>}
    /\ grantsIssuedInEp' = [grantsIssuedInEp EXCEPT ![episode] = @ + 1]
    /\ UNCHANGED <<copyState, reqEpoch, reqBranch, localStateToken, forkStatus,
                   episode, attemptsUsed,
                   pendingOfferValid, pendingOfferSlot, pendingOfferToken,
                   pendingOfferExpired,
                   sibKind, sibHasLeaf, sibProbeReply, settleClosed,
                   committedRecovers, emittedWelcomes, receivedWelcomes, consumedGrants,
                   crashed, crashUsed, epDisruptionUsed, replayChecked,
                   replacedUsableVia461, usableReplacedWithoutValidGrant,
                   commitsInEp, committedWhileConverged, badAutoInstall,
                   committedWithoutLeaf, maxAttemptsSeen, wasExhausted,
                   maxLocalTokenSeen, pendingOfferExpiredLatch, corrobMissedWindow,
                   witnessVars>>

(* Coordinator validates the received Grant against its settled tree:
   - Never commits RecoverMembers if already converged with Probe (spam guard).
   - Never commits RecoverMembers if requester's active leaf is absent (no resurrection).
   - Commits atomic RecoverMembers once per (episode, coordinator) and emits
     RecoveryWelcome (kind 479). *)
CoordinatorCommit(ep, s, tok) ==
    /\ SibOnline(s)
    /\ <<ep, s, tok>> \in wireGrants
    /\ <<ep, s>> \notin committedRecovers
    /\ ~SibConvergedWithProbe(s)
    /\ sibHasLeaf[s]
    /\ committedRecovers' = committedRecovers \cup {<<ep, s>>}
    /\ commitsInEp' = [commitsInEp EXCEPT ![ep] = @ + 1]
    /\ emittedWelcomes' = emittedWelcomes \cup {<<ep, s, tok>>}
    /\ committedWhileConverged' = (committedWhileConverged \/ SibConvergedWithProbe(s))
    /\ committedWithoutLeaf' = (committedWithoutLeaf \/ ~sibHasLeaf[s])
    /\ UNCHANGED <<reqVars, grantVars, sibKind, sibHasLeaf, sibProbeReply, settleClosed,
                   wireGrants, receivedWelcomes, consumedGrants,
                   crashed, crashUsed, epDisruptionUsed, replayChecked,
                   replacedUsableVia461, usableReplacedWithoutValidGrant,
                   grantsIssuedInEp, badAutoInstall,
                   maxAttemptsSeen, wasExhausted, maxLocalTokenSeen,
                   pendingOfferExpiredLatch, corrobMissedWindow, witnessVars>>

(* If requester's leaf was removed on coordinator s after Grant issuance (TOCTOU),
   coordinator refuses to commit RecoverMembers and the active grant fails closed. *)
CoordinatorRefuseRemovedLeaf(s) ==
    /\ Live
    /\ epPhase = "granted"
    /\ grantState[s] = "live"
    /\ <<episode, s, grantToken[s]>> \in wireGrants
    /\ <<episode, s>> \notin committedRecovers
    /\ ~sibHasLeaf[s]
    /\ grantState' = [grantState EXCEPT ![s] = "expired"]
    /\ epPhase' = IF attemptsUsed = MaxEpisodes THEN "exhausted" ELSE "idle"
    /\ wasExhausted' = (wasExhausted \/ (attemptsUsed = MaxEpisodes))
    /\ sawToctouLeafRefuse' = IF TrackWitnesses THEN TRUE ELSE sawToctouLeafRefuse
    /\ UNCHANGED <<copyState, reqEpoch, reqBranch, localStateToken, forkStatus,
                   episode, attemptsUsed,
                   grantGroup, grantReqId, grantToken, grantKpRef,
                   pendingOfferValid, pendingOfferSlot, pendingOfferToken,
                   pendingOfferExpired,
                   netSibVars,
                   crashed, crashUsed, epDisruptionUsed, replayChecked,
                   replacedUsableVia461, usableReplacedWithoutValidGrant,
                   grantsIssuedInEp, commitsInEp, committedWhileConverged,
                   badAutoInstall, committedWithoutLeaf, maxAttemptsSeen,
                   maxLocalTokenSeen, pendingOfferExpiredLatch, corrobMissedWindow,
                   sawUsableAutoHeal, sawTwoSibRaceHeal, sawCorrobBeatUncorrob,
                   sawUncorrobConfirm, sawForkLocalConfirm, sawAlreadyConvergedSpam,
                   saw461HeldUsable, saw461InstalledUnrecoverable, saw461InstalledRemoved,
                   sawUnrecoverable479FastPath, sawStaleRefusedForBranchMove,
                   sawBranchMoveRefuseThenHeal, sawStaleRefusedForExpire,
                   sawExpireRefuseThenHeal, sawCrashedInGranted,
                   sawCrashGrantedHeal, sawExhaustedRestart,
                   sawExpiredOfferRestarted, sawExpiredOfferRetiredAfterRestart,
                   sawOfflineSibStillHeals>>

(* Shared kind 479 RecoveryWelcome admission logic (used by legitimate emitted
   welcomes, replayed welcomes, and single-field mismatched welcomes). *)
AdmitRecoveryWelcome(grantSlot, grp, reqId, tok, coordSlot, kpRef, newReceived, newReplayChecked) ==
    IF GrantMatchesWelcome(grantSlot, grp, reqId, tok, coordSlot, kpRef)
    THEN LET validGrant == TrueGrantValid(grantSlot, grp, reqId, tok, coordSlot, kpRef)
             autoInstall == (copyState # "usable") \/ CanAutoInstallUsable(grantSlot)
         IN /\ grantState' = [grantState EXCEPT ![grantSlot] = "consumed"]
            /\ consumedGrants' = consumedGrants \cup {<<reqId, grantSlot, kpRef>>}
            /\ receivedWelcomes' = newReceived
            /\ replayChecked' = newReplayChecked
            /\ IF autoInstall
               THEN /\ copyState' = "usable"
                    /\ reqEpoch' = 2
                    /\ reqBranch' = "canon"
                    /\ epPhase' = "healed"
                    /\ pendingOfferValid' = FALSE
                    /\ pendingOfferSlot' = 0
                    /\ pendingOfferToken' = 0
                    /\ pendingOfferExpired' = FALSE
                    /\ pendingOfferExpiredLatch' = FALSE
                    /\ usableReplacedWithoutValidGrant' =
                          (usableReplacedWithoutValidGrant \/ (copyState = "usable" /\ ~validGrant))
                    /\ badAutoInstall' =
                          (badAutoInstall \/ (copyState = "usable" /\ ~(SibCorroborated(grantSlot) /\ ~Truncated /\ SiblingHistoryCovers /\ ~HasMissingOwnMsgs)))
                    /\ sawUsableAutoHeal' =
                          IF TrackWitnesses /\ copyState = "usable" THEN TRUE ELSE sawUsableAutoHeal
                    /\ sawTwoSibRaceHeal' =
                          IF TrackWitnesses /\ copyState = "usable" /\ sibKind[1] = "ahead_corrob" /\ sibKind[2] = "ahead_corrob"
                          THEN TRUE ELSE sawTwoSibRaceHeal
                    /\ sawCorrobBeatUncorrob' =
                          IF TrackWitnesses /\ copyState = "usable" /\ sibKind[1] = "ahead_uncorrob" /\ sibKind[2] = "ahead_corrob" /\ grantSlot = 2
                          THEN TRUE ELSE sawCorrobBeatUncorrob
                    /\ sawUnrecoverable479FastPath' =
                          IF TrackWitnesses /\ copyState = "unrecoverable" THEN TRUE ELSE sawUnrecoverable479FastPath
                    /\ sawBranchMoveRefuseThenHeal' =
                          IF TrackWitnesses /\ sawStaleRefusedForBranchMove /\ episode = 2 /\ localStateToken = 2
                          THEN TRUE ELSE sawBranchMoveRefuseThenHeal
                    /\ sawExpireRefuseThenHeal' =
                          IF TrackWitnesses /\ sawStaleRefusedForExpire /\ episode = 2
                          THEN TRUE ELSE sawExpireRefuseThenHeal
                    /\ sawCrashGrantedHeal' =
                          IF TrackWitnesses /\ sawCrashedInGranted /\ copyState = "usable" THEN TRUE ELSE sawCrashGrantedHeal
                    /\ sawOfflineSibStillHeals' =
                          IF TrackWitnesses /\ copyState = "usable" /\ (\E off \in Siblings : sibKind[off] = "offline")
                          THEN TRUE ELSE sawOfflineSibStillHeals
               ELSE /\ epPhase' = "pending_confirm"
                    /\ pendingOfferValid' = validGrant
                    /\ pendingOfferSlot' = grantSlot
                    /\ pendingOfferToken' = localStateToken
                    /\ pendingOfferExpired' = FALSE
                    /\ pendingOfferExpiredLatch' = FALSE
                    /\ UNCHANGED <<copyState, reqEpoch, reqBranch,
                                   usableReplacedWithoutValidGrant, badAutoInstall,
                                   sawUsableAutoHeal, sawTwoSibRaceHeal, sawCorrobBeatUncorrob,
                                   sawUnrecoverable479FastPath, sawBranchMoveRefuseThenHeal,
                                   sawExpireRefuseThenHeal, sawCrashGrantedHeal,
                                   sawOfflineSibStillHeals>>
            /\ UNCHANGED <<localStateToken, forkStatus, episode, attemptsUsed,
                           grantGroup, grantReqId, grantToken, grantKpRef,
                           sibKind, sibHasLeaf, sibProbeReply, settleClosed,
                           wireGrants, committedRecovers, emittedWelcomes,
                           crashed, crashUsed, epDisruptionUsed,
                           replacedUsableVia461, grantsIssuedInEp, commitsInEp,
                           committedWhileConverged, committedWithoutLeaf,
                           maxAttemptsSeen, wasExhausted, maxLocalTokenSeen,
                           corrobMissedWindow,
                           sawUncorrobConfirm, sawForkLocalConfirm, sawAlreadyConvergedSpam,
                           saw461HeldUsable, saw461InstalledUnrecoverable, saw461InstalledRemoved,
                           sawStaleRefusedForBranchMove, sawStaleRefusedForExpire,
                           sawToctouLeafRefuse, sawCrashedInGranted, sawExhaustedRestart,
                           sawExpiredOfferRestarted, sawExpiredOfferRetiredAfterRestart>>
    ELSE /\ receivedWelcomes' = newReceived
         /\ replayChecked' = newReplayChecked
         /\ sawStaleRefusedForBranchMove' =
               IF TrackWitnesses
                  /\ grantState[grantSlot] = "live"
                  /\ grp = grantGroup[grantSlot]
                  /\ reqId = grantReqId[grantSlot]
                  /\ coordSlot = grantSlot
                  /\ kpRef = grantKpRef[grantSlot]
                  /\ tok = grantToken[grantSlot]
                  /\ tok # localStateToken
               THEN TRUE ELSE sawStaleRefusedForBranchMove
         /\ sawStaleRefusedForExpire' =
               IF TrackWitnesses
                  /\ grantState[grantSlot] = "expired"
                  /\ grp = grantGroup[grantSlot]
                  /\ reqId = grantReqId[grantSlot]
                  /\ coordSlot = grantSlot
                  /\ kpRef = grantKpRef[grantSlot]
                  /\ tok = grantToken[grantSlot]
               THEN TRUE ELSE sawStaleRefusedForExpire
         /\ UNCHANGED <<reqVars, grantVars, sibKind, sibHasLeaf, sibProbeReply, settleClosed,
                        wireGrants, committedRecovers, emittedWelcomes, consumedGrants,
                        crashed, crashUsed, epDisruptionUsed,
                        replacedUsableVia461, usableReplacedWithoutValidGrant,
                        grantsIssuedInEp, commitsInEp, committedWhileConverged,
                        badAutoInstall, committedWithoutLeaf, maxAttemptsSeen,
                        wasExhausted, maxLocalTokenSeen, pendingOfferExpiredLatch,
                        corrobMissedWindow,
                        sawUsableAutoHeal, sawTwoSibRaceHeal, sawCorrobBeatUncorrob,
                        sawUncorrobConfirm, sawForkLocalConfirm, sawAlreadyConvergedSpam,
                        saw461HeldUsable, saw461InstalledUnrecoverable, saw461InstalledRemoved,
                        sawUnrecoverable479FastPath, sawBranchMoveRefuseThenHeal,
                        sawExpireRefuseThenHeal, sawToctouLeafRefuse,
                        sawCrashedInGranted, sawCrashGrantedHeal, sawExhaustedRestart,
                        sawExpiredOfferRestarted, sawExpiredOfferRetiredAfterRestart,
                        sawOfflineSibStillHeals>>

(* Deliver a genuinely emitted kind 479 RecoveryWelcome (first arrival). *)
ReceiveEmittedWelcome(ep, s, tok) ==
    /\ Live
    /\ <<ep, s, tok>> \in emittedWelcomes
    /\ <<ep, s, tok>> \notin receivedWelcomes
    /\ AdmitRecoveryWelcome(
            s, TargetGroup, ep, tok, s, ep,
            receivedWelcomes \cup {<<ep, s, tok>>},
            replayChecked)

(* Replay an already-received/consumed kind 479 RecoveryWelcome to verify
   single-use grant enforcement (at most once per trace to avoid loops). *)
ReplayEmittedWelcome(ep, s, tok) ==
    /\ Live
    /\ <<ep, s, tok>> \in receivedWelcomes
    /\ ~replayChecked
    /\ AdmitRecoveryWelcome(
            s, TargetGroup, ep, tok, s, ep,
            receivedWelcomes,
            TRUE)

(* Adversarial / corrupted kind 479 RecoveryWelcome mismatching exactly one
   bound field of a live grant: group, request_id, local_state_token,
   coordinator_slot, or kp_ref. *)
ReceiveMismatched479(s, badField) ==
    /\ Live
    /\ grantState[s] = "live"
    /\ LET grp == IF badField = "group" THEN 2 ELSE TargetGroup
           reqId == IF badField = "req_id"
                    THEN (IF grantReqId[s] = 1 THEN 2 ELSE 1)
                    ELSE grantReqId[s]
           tok == IF badField = "token"
                  THEN (IF grantToken[s] = 1 THEN 2 ELSE 1)
                  ELSE grantToken[s]
           coordSlot == IF badField = "coord_slot"
                        THEN (IF s = 1 THEN 2 ELSE 1)
                        ELSE s
           kpRef == IF badField = "kp_ref"
                    THEN (IF grantKpRef[s] = 1 THEN 2 ELSE 1)
                    ELSE grantKpRef[s]
       IN AdmitRecoveryWelcome(
              s, grp, reqId, tok, coordSlot, kpRef,
              receivedWelcomes, replayChecked)

(* Explicit user confirmation of a pending_confirm RecoveryWelcome offer.
   Verifies both offer non-expiry and current local_state_token match
   (matching Engine::confirm_group_rejoin). *)
UserConfirm ==
    /\ Live
    /\ epPhase = "pending_confirm"
    /\ ~pendingOfferExpired
    /\ pendingOfferToken = localStateToken
    /\ copyState' = "usable"
    /\ reqEpoch' = 2
    /\ reqBranch' = "canon"
    /\ epPhase' = "healed"
    /\ pendingOfferValid' = FALSE
    /\ pendingOfferSlot' = 0
    /\ pendingOfferToken' = 0
    /\ pendingOfferExpired' = FALSE
    /\ pendingOfferExpiredLatch' = FALSE
    /\ usableReplacedWithoutValidGrant' =
          (usableReplacedWithoutValidGrant \/ (copyState = "usable" /\ ~(pendingOfferValid /\ ~pendingOfferExpired /\ ~pendingOfferExpiredLatch /\ pendingOfferToken = localStateToken /\ pendingOfferToken = maxLocalTokenSeen)))
    /\ sawUncorrobConfirm' =
          IF TrackWitnesses /\ pendingOfferSlot \in Siblings /\ ~SibCorroborated(pendingOfferSlot)
          THEN TRUE ELSE sawUncorrobConfirm
    /\ sawForkLocalConfirm' =
          IF TrackWitnesses /\ pendingOfferSlot \in Siblings /\ SibCorroborated(pendingOfferSlot) /\ ~CleanFork
          THEN TRUE ELSE sawForkLocalConfirm
    /\ UNCHANGED <<localStateToken, forkStatus, episode, attemptsUsed,
                   grantState, grantGroup, grantReqId, grantToken, grantKpRef,
                   netSibVars,
                   crashed, crashUsed, epDisruptionUsed, replayChecked,
                   replacedUsableVia461, grantsIssuedInEp, commitsInEp,
                   committedWhileConverged, badAutoInstall, committedWithoutLeaf,
                   maxAttemptsSeen, wasExhausted, maxLocalTokenSeen,
                   corrobMissedWindow,
                   sawUsableAutoHeal, sawTwoSibRaceHeal, sawCorrobBeatUncorrob,
                   sawAlreadyConvergedSpam, saw461HeldUsable,
                   saw461InstalledUnrecoverable, saw461InstalledRemoved,
                   sawUnrecoverable479FastPath, sawStaleRefusedForBranchMove,
                   sawBranchMoveRefuseThenHeal, sawStaleRefusedForExpire,
                   sawExpireRefuseThenHeal, sawToctouLeafRefuse,
                   sawCrashedInGranted, sawCrashGrantedHeal, sawExhaustedRestart,
                   sawExpiredOfferRestarted, sawExpiredOfferRetiredAfterRestart,
                   sawOfflineSibStillHeals>>

(* A waiting pending_confirm offer can expire before the user confirms it;
   expiry is durable across Crash/Restart so old offers cannot be confirmed. *)
ExpirePendingOffer ==
    /\ Live
    /\ epPhase = "pending_confirm"
    /\ ~pendingOfferExpired
    /\ pendingOfferExpired' = TRUE
    /\ pendingOfferExpiredLatch' = TRUE
    /\ UNCHANGED <<reqVars,
                   grantState, grantGroup, grantReqId, grantToken, grantKpRef,
                   pendingOfferValid, pendingOfferSlot, pendingOfferToken,
                   netSibVars,
                   crashed, crashUsed, epDisruptionUsed, replayChecked,
                   replacedUsableVia461, usableReplacedWithoutValidGrant,
                   grantsIssuedInEp, commitsInEp, committedWhileConverged,
                   badAutoInstall, committedWithoutLeaf, maxAttemptsSeen,
                   wasExhausted, maxLocalTokenSeen, corrobMissedWindow,
                   witnessVars>>

(* If the local branch moved or the offer expired while a pending_confirm offer
   waited, retire the stale/expired offer without installing. *)
RetireStalePendingOffer ==
    /\ Live
    /\ epPhase = "pending_confirm"
    /\ (pendingOfferToken # localStateToken \/ pendingOfferExpired)
    /\ epPhase' = IF attemptsUsed = MaxEpisodes THEN "exhausted" ELSE "idle"
    /\ wasExhausted' = (wasExhausted \/ (attemptsUsed = MaxEpisodes))
    /\ pendingOfferValid' = FALSE
    /\ pendingOfferSlot' = 0
    /\ pendingOfferToken' = 0
    /\ pendingOfferExpired' = FALSE
    /\ pendingOfferExpiredLatch' = FALSE
    /\ sawExpiredOfferRetiredAfterRestart' =
          IF TrackWitnesses /\ sawExpiredOfferRestarted /\ pendingOfferExpired
          THEN TRUE ELSE sawExpiredOfferRetiredAfterRestart
    /\ UNCHANGED <<copyState, reqEpoch, reqBranch, localStateToken, forkStatus,
                   episode, attemptsUsed,
                   grantState, grantGroup, grantReqId, grantToken, grantKpRef,
                   netSibVars,
                   crashed, crashUsed, epDisruptionUsed, replayChecked,
                   replacedUsableVia461, usableReplacedWithoutValidGrant,
                   grantsIssuedInEp, commitsInEp, committedWhileConverged,
                   badAutoInstall, committedWithoutLeaf, maxAttemptsSeen,
                   maxLocalTokenSeen, corrobMissedWindow,
                   sawUsableAutoHeal, sawTwoSibRaceHeal, sawCorrobBeatUncorrob,
                   sawUncorrobConfirm, sawForkLocalConfirm, sawAlreadyConvergedSpam,
                   saw461HeldUsable, saw461InstalledUnrecoverable, saw461InstalledRemoved,
                   sawUnrecoverable479FastPath, sawStaleRefusedForBranchMove,
                   sawBranchMoveRefuseThenHeal, sawStaleRefusedForExpire,
                   sawExpireRefuseThenHeal, sawToctouLeafRefuse,
                   sawCrashedInGranted, sawCrashGrantedHeal, sawExhaustedRestart,
                   sawExpiredOfferRestarted, sawOfflineSibStillHeals>>

(* ---------------- D72 Structural Isolation: Unsolicited kind 461 ---------------- *)

(* An unsolicited kind 461 SiblingWelcome can auto-install ONLY on a removed or
   unrecoverable copy; on an active usable copy it is held untouched (D72). *)
ReceiveUnsolicited461 ==
    /\ Live
    /\ epPhase # "healed"
    /\ IF copyState \in {"unrecoverable", "removed"}
       THEN /\ copyState' = "usable"
            /\ reqEpoch' = 2
            /\ reqBranch' = "canon"
            /\ epPhase' = "healed"
            /\ grantState' = [s \in Siblings |->
                  IF grantState[s] = "live" THEN "expired" ELSE grantState[s]]
            /\ pendingOfferValid' = FALSE
            /\ pendingOfferSlot' = 0
            /\ pendingOfferToken' = 0
            /\ pendingOfferExpired' = FALSE
            /\ pendingOfferExpiredLatch' = FALSE
            /\ replacedUsableVia461' = (replacedUsableVia461 \/ (copyState = "usable"))
            /\ saw461InstalledUnrecoverable' =
                  IF TrackWitnesses /\ copyState = "unrecoverable"
                  THEN TRUE ELSE saw461InstalledUnrecoverable
            /\ saw461InstalledRemoved' =
                  IF TrackWitnesses /\ copyState = "removed"
                  THEN TRUE ELSE saw461InstalledRemoved
            /\ UNCHANGED <<localStateToken, forkStatus, episode, attemptsUsed,
                           grantGroup, grantReqId, grantToken, grantKpRef,
                           netSibVars,
                           crashed, crashUsed, epDisruptionUsed, replayChecked,
                           usableReplacedWithoutValidGrant, grantsIssuedInEp, commitsInEp,
                           committedWhileConverged, badAutoInstall, committedWithoutLeaf,
                           maxAttemptsSeen, wasExhausted, maxLocalTokenSeen,
                           corrobMissedWindow,
                           sawUsableAutoHeal, sawTwoSibRaceHeal, sawCorrobBeatUncorrob,
                           sawUncorrobConfirm, sawForkLocalConfirm, sawAlreadyConvergedSpam,
                           saw461HeldUsable, sawUnrecoverable479FastPath,
                           sawStaleRefusedForBranchMove, sawBranchMoveRefuseThenHeal,
                           sawStaleRefusedForExpire, sawExpireRefuseThenHeal,
                           sawToctouLeafRefuse, sawCrashedInGranted,
                           sawCrashGrantedHeal, sawExhaustedRestart,
                           sawExpiredOfferRestarted, sawExpiredOfferRetiredAfterRestart,
                           sawOfflineSibStillHeals>>
       ELSE /\ saw461HeldUsable' = IF TrackWitnesses THEN TRUE ELSE saw461HeldUsable
            /\ UNCHANGED <<reqVars, grantVars, netSibVars, monitorVars,
                           sawUsableAutoHeal, sawTwoSibRaceHeal, sawCorrobBeatUncorrob,
                           sawUncorrobConfirm, sawForkLocalConfirm, sawAlreadyConvergedSpam,
                           saw461InstalledUnrecoverable, saw461InstalledRemoved,
                           sawUnrecoverable479FastPath, sawStaleRefusedForBranchMove,
                           sawBranchMoveRefuseThenHeal, sawStaleRefusedForExpire,
                           sawExpireRefuseThenHeal, sawToctouLeafRefuse,
                           sawCrashedInGranted, sawCrashGrantedHeal, sawExhaustedRestart,
                           sawExpiredOfferRestarted, sawExpiredOfferRetiredAfterRestart,
                           sawOfflineSibStillHeals>>

(* ---------------- Bounded Disruptions, Leaf Removal, Crash/Restart ---------------- *)

(* Local branch advances (changing local_state_token 1 -> 2), invalidating any
   in-flight grant or pending confirmation offer bound to token 1. Bounded by
   epDisruptionUsed so at most one episode-disrupting fault occurs within
   MaxEpisodes = 2. *)
AdvanceLocalBranch ==
    /\ Live
    /\ copyState = "usable"
    /\ epPhase \in {"granted", "pending_confirm"}
    /\ localStateToken = 1
    /\ ~epDisruptionUsed
    /\ localStateToken' = 2
    /\ maxLocalTokenSeen' = 2
    /\ epDisruptionUsed' = TRUE
    /\ UNCHANGED <<copyState, reqEpoch, reqBranch, forkStatus, episode, attemptsUsed,
                   epPhase, grantVars, netSibVars,
                   crashed, crashUsed, replayChecked,
                   replacedUsableVia461, usableReplacedWithoutValidGrant,
                   grantsIssuedInEp, commitsInEp, committedWhileConverged,
                   badAutoInstall, committedWithoutLeaf, maxAttemptsSeen,
                   wasExhausted, pendingOfferExpiredLatch, corrobMissedWindow,
                   witnessVars>>

(* Retire a live grant whose bound local_state_token no longer matches the
   moved local branch, freeing the requester to start a fresh episode. *)
RetireStaleGrant(s) ==
    /\ Live
    /\ epPhase = "granted"
    /\ grantState[s] = "live"
    /\ grantToken[s] # localStateToken
    /\ grantState' = [grantState EXCEPT ![s] = "expired"]
    /\ epPhase' = IF attemptsUsed = MaxEpisodes THEN "exhausted" ELSE "idle"
    /\ wasExhausted' = (wasExhausted \/ (attemptsUsed = MaxEpisodes))
    /\ UNCHANGED <<copyState, reqEpoch, reqBranch, localStateToken, forkStatus,
                   episode, attemptsUsed,
                   grantGroup, grantReqId, grantToken, grantKpRef,
                   pendingOfferValid, pendingOfferSlot, pendingOfferToken,
                   pendingOfferExpired,
                   netSibVars,
                   crashed, crashUsed, epDisruptionUsed, replayChecked,
                   replacedUsableVia461, usableReplacedWithoutValidGrant,
                   grantsIssuedInEp, commitsInEp, committedWhileConverged,
                   badAutoInstall, committedWithoutLeaf, maxAttemptsSeen,
                   maxLocalTokenSeen, pendingOfferExpiredLatch, corrobMissedWindow,
                   witnessVars>>

(* Grant expires before welcome admission (bounded by epDisruptionUsed). *)
ExpireGrant(s) ==
    /\ Live
    /\ epPhase = "granted"
    /\ grantState[s] = "live"
    /\ ~epDisruptionUsed
    /\ grantState' = [grantState EXCEPT ![s] = "expired"]
    /\ epPhase' = IF attemptsUsed = MaxEpisodes THEN "exhausted" ELSE "idle"
    /\ wasExhausted' = (wasExhausted \/ (attemptsUsed = MaxEpisodes))
    /\ epDisruptionUsed' = TRUE
    /\ UNCHANGED <<copyState, reqEpoch, reqBranch, localStateToken, forkStatus,
                   episode, attemptsUsed,
                   grantGroup, grantReqId, grantToken, grantKpRef,
                   pendingOfferValid, pendingOfferSlot, pendingOfferToken,
                   pendingOfferExpired,
                   netSibVars,
                   crashed, crashUsed, replayChecked,
                   replacedUsableVia461, usableReplacedWithoutValidGrant,
                   grantsIssuedInEp, commitsInEp, committedWhileConverged,
                   badAutoInstall, committedWithoutLeaf, maxAttemptsSeen,
                   maxLocalTokenSeen, pendingOfferExpiredLatch, corrobMissedWindow,
                   witnessVars>>

(* Mid-episode (TOCTOU) removal of requester's active leaf on sibling s after
   Grant issuance and before CoordinatorCommit. *)
RemoveRequesterLeaf(s) ==
    /\ epPhase = "granted"
    /\ grantState[s] = "live"
    /\ sibHasLeaf[s]
    /\ <<episode, s>> \notin committedRecovers
    /\ ~epDisruptionUsed
    /\ sibHasLeaf' = [sibHasLeaf EXCEPT ![s] = FALSE]
    /\ epDisruptionUsed' = TRUE
    /\ UNCHANGED <<reqVars, grantVars, sibKind, sibProbeReply, settleClosed,
                   wireGrants, committedRecovers, emittedWelcomes, receivedWelcomes,
                   consumedGrants,
                   crashed, crashUsed, replayChecked,
                   replacedUsableVia461, usableReplacedWithoutValidGrant,
                   grantsIssuedInEp, commitsInEp, committedWhileConverged,
                   badAutoInstall, committedWithoutLeaf, maxAttemptsSeen,
                   wasExhausted, maxLocalTokenSeen, pendingOfferExpiredLatch,
                   corrobMissedWindow, witnessVars>>

(* Process crash drops only volatile in-memory probe settle state (sibProbeReply,
   settleClosed); durable SQLite state (attemptsUsed, epPhase, localStateToken,
   Grant ledger, consumedGrants, pendingOffer fields) and wire state survive intact. *)
Crash ==
    /\ Live
    /\ ~crashUsed
    /\ epPhase \in {"probing", "granted", "pending_confirm", "exhausted"}
    /\ crashed' = TRUE
    /\ crashUsed' = TRUE
    /\ sibProbeReply' = [s \in Siblings |-> "none"]
    /\ settleClosed' = FALSE
    /\ sawCrashedInGranted' =
          IF TrackWitnesses /\ epPhase = "granted" THEN TRUE ELSE sawCrashedInGranted
    /\ UNCHANGED <<reqVars, grantVars, sibKind, sibHasLeaf, wireGrants,
                   committedRecovers, emittedWelcomes, receivedWelcomes,
                   consumedGrants, epDisruptionUsed, replayChecked,
                   replacedUsableVia461, usableReplacedWithoutValidGrant,
                   grantsIssuedInEp, commitsInEp, committedWhileConverged,
                   badAutoInstall, committedWithoutLeaf, maxAttemptsSeen,
                   wasExhausted, maxLocalTokenSeen, pendingOfferExpiredLatch,
                   corrobMissedWindow,
                   sawUsableAutoHeal, sawTwoSibRaceHeal, sawCorrobBeatUncorrob,
                   sawUncorrobConfirm, sawForkLocalConfirm, sawAlreadyConvergedSpam,
                   saw461HeldUsable, saw461InstalledUnrecoverable, saw461InstalledRemoved,
                   sawUnrecoverable479FastPath, sawStaleRefusedForBranchMove,
                   sawBranchMoveRefuseThenHeal, sawStaleRefusedForExpire,
                   sawExpireRefuseThenHeal, sawToctouLeafRefuse,
                   sawCrashGrantedHeal, sawExhaustedRestart,
                   sawExpiredOfferRestarted, sawExpiredOfferRetiredAfterRestart,
                   sawOfflineSibStillHeals>>

(* Restart rehydrates durable state without rearming budget, losing grants,
   clearing offer expiry, or rewinding localStateToken. *)
Restart ==
    /\ crashed
    /\ crashed' = FALSE
    /\ sawExhaustedRestart' =
          IF TrackWitnesses /\ epPhase = "exhausted" THEN TRUE ELSE sawExhaustedRestart
    /\ sawExpiredOfferRestarted' =
          IF TrackWitnesses /\ epPhase = "pending_confirm" /\ pendingOfferExpired
          THEN TRUE ELSE sawExpiredOfferRestarted
    /\ UNCHANGED <<reqVars, grantVars, netSibVars,
                   crashUsed, epDisruptionUsed, replayChecked,
                   replacedUsableVia461, usableReplacedWithoutValidGrant,
                   grantsIssuedInEp, commitsInEp, committedWhileConverged,
                   badAutoInstall, committedWithoutLeaf, maxAttemptsSeen,
                   wasExhausted, maxLocalTokenSeen, pendingOfferExpiredLatch,
                   corrobMissedWindow,
                   sawUsableAutoHeal, sawTwoSibRaceHeal, sawCorrobBeatUncorrob,
                   sawUncorrobConfirm, sawForkLocalConfirm, sawAlreadyConvergedSpam,
                   saw461HeldUsable, saw461InstalledUnrecoverable, saw461InstalledRemoved,
                   sawUnrecoverable479FastPath, sawStaleRefusedForBranchMove,
                   sawBranchMoveRefuseThenHeal, sawStaleRefusedForExpire,
                   sawExpireRefuseThenHeal, sawToctouLeafRefuse,
                   sawCrashedInGranted, sawCrashGrantedHeal,
                   sawExpiredOfferRetiredAfterRestart, sawOfflineSibStillHeals>>

AnyRespondToProbe == \E s \in Siblings : RespondToProbe(s)
AnyIssueGrant == \E s \in Siblings : IssueGrant(s)
AnyCoordinatorCommit ==
    \E ep \in 1..MaxEpisodes, s \in Siblings, tok \in 1..2 :
        CoordinatorCommit(ep, s, tok)
AnyCoordinatorRefuseRemovedLeaf == \E s \in Siblings : CoordinatorRefuseRemovedLeaf(s)
AnyRetireStaleGrant == \E s \in Siblings : RetireStaleGrant(s)
AnyReceiveEmittedWelcome ==
    \E ep \in 1..MaxEpisodes, s \in Siblings, tok \in 1..2 :
        ReceiveEmittedWelcome(ep, s, tok)

Next ==
    \/ StartEpisode
    \/ AnyRespondToProbe
    \/ CloseSettleWindow
    \/ FinishProbeNoEligible
    \/ AnyIssueGrant
    \/ AnyCoordinatorCommit
    \/ AnyCoordinatorRefuseRemovedLeaf
    \/ AnyReceiveEmittedWelcome
    \/ (\E ep \in 1..MaxEpisodes, s \in Siblings, tok \in 1..2 :
            ReplayEmittedWelcome(ep, s, tok))
    \/ (\E s \in Siblings, badField \in MismatchFields :
            ReceiveMismatched479(s, badField))
    \/ UserConfirm
    \/ ExpirePendingOffer
    \/ RetireStalePendingOffer
    \/ ReceiveUnsolicited461
    \/ AdvanceLocalBranch
    \/ AnyRetireStaleGrant
    \/ (\E s \in Siblings : ExpireGrant(s))
    \/ (\E s \in Siblings : RemoveRequesterLeaf(s))
    \/ Crash
    \/ Restart

Fairness ==
    /\ WF_vars(Restart)
    /\ WF_vars(StartEpisode)
    /\ WF_vars(AnyRespondToProbe)
    /\ WF_vars(CloseSettleWindow)
    /\ WF_vars(FinishProbeNoEligible)
    /\ WF_vars(AnyIssueGrant)
    /\ WF_vars(AnyCoordinatorCommit)
    /\ WF_vars(AnyCoordinatorRefuseRemovedLeaf)
    /\ WF_vars(AnyRetireStaleGrant)
    /\ WF_vars(RetireStalePendingOffer)
    /\ WF_vars(AnyReceiveEmittedWelcome)

Spec == Init /\ [][Next]_vars /\ (FairRun => Fairness)

(* ---------------- Safety Invariants ---------------- *)

TypeOK ==
    /\ copyState \in CopyStates
    /\ reqEpoch \in {1, 2}
    /\ reqBranch \in {"fork", "canon"}
    /\ localStateToken \in {1, 2}
    /\ forkStatus \in ForkStatuses
    /\ episode \in 0..MaxEpisodes
    /\ attemptsUsed \in 0..MaxEpisodes
    /\ epPhase \in EpPhases
    /\ grantState \in [Siblings -> GrantStates]
    /\ grantGroup \in [Siblings -> {0, TargetGroup}]
    /\ grantReqId \in [Siblings -> 0..MaxEpisodes]
    /\ grantToken \in [Siblings -> 0..2]
    /\ grantKpRef \in [Siblings -> 0..MaxEpisodes]
    /\ pendingOfferValid \in BOOLEAN
    /\ pendingOfferSlot \in 0..2
    /\ pendingOfferToken \in 0..2
    /\ pendingOfferExpired \in BOOLEAN
    /\ sibKind \in [Siblings -> SibKinds]
    /\ sibHasLeaf \in [Siblings -> BOOLEAN]
    /\ sibProbeReply \in [Siblings -> ProbeReplies]
    /\ settleClosed \in BOOLEAN
    /\ wireGrants \subseteq (1..MaxEpisodes) \X Siblings \X {1, 2}
    /\ committedRecovers \subseteq (1..MaxEpisodes) \X Siblings
    /\ emittedWelcomes \subseteq (1..MaxEpisodes) \X Siblings \X {1, 2}
    /\ receivedWelcomes \subseteq emittedWelcomes
    /\ consumedGrants \subseteq (1..MaxEpisodes) \X Siblings \X (1..MaxEpisodes)
    /\ crashed \in BOOLEAN
    /\ crashUsed \in BOOLEAN
    /\ epDisruptionUsed \in BOOLEAN
    /\ replayChecked \in BOOLEAN
    /\ replacedUsableVia461 \in BOOLEAN
    /\ usableReplacedWithoutValidGrant \in BOOLEAN
    /\ grantsIssuedInEp \in [1..MaxEpisodes -> 0..3]
    /\ commitsInEp \in [1..MaxEpisodes -> 0..3]
    /\ committedWhileConverged \in BOOLEAN
    /\ badAutoInstall \in BOOLEAN
    /\ committedWithoutLeaf \in BOOLEAN
    /\ maxAttemptsSeen \in 0..MaxEpisodes
    /\ wasExhausted \in BOOLEAN
    /\ maxLocalTokenSeen \in {1, 2}
    /\ pendingOfferExpiredLatch \in BOOLEAN
    /\ corrobMissedWindow \in BOOLEAN

(* 1. D72 Structural Isolation: unsolicited kind 461 never replaces a usable copy. *)
NoUnsolicitedUsableReplace == ~replacedUsableVia461

(* 2. Self-Signed Grant Binding: replacing a usable copy via kind 479 requires
      an unexpired, single-use, durable Grant matching all 5 fields and current
      local_state_token (including across crash/restart and pending_confirm
      expiry/branch rechecks). *)
UsableReplaceRequiresMatchingGrant == ~usableReplacedWithoutValidGrant

(* 3. Single-Winner Selection: at most one live grant at any moment, at most
      one wire grant per episode, and at most one RecoverMembers commit per
      episode (catching both multi-sibling races and same-coordinator replays). *)
AtMostOneLiveGrant ==
    /\ Cardinality({s \in Siblings : grantState[s] = "live"}) <= 1
    /\ \A ep \in 1..MaxEpisodes :
          Cardinality({g \in wireGrants : g[1] = ep}) <= 1
    /\ \A ep \in 1..MaxEpisodes :
          Cardinality({c \in committedRecovers : c[1] = ep}) <= 1
    /\ \A ep \in 1..MaxEpisodes : commitsInEp[ep] <= 1

(* 4. Already-Converged Spam Guard: a coordinator whose settled (epoch, branch)
      matches the Probe returns AlreadyConverged and never stages RecoverMembers. *)
NoCommitWhenConverged == ~committedWhileConverged

(* 5. Coordinator Canonicality & Hybrid Consent: auto-install on a usable copy
      occurs only when corroborated AND clean fork (~truncated /\ historyCovers
      /\ ~missingOwnMsgs); otherwise RecoveryWelcome lands in pending_confirm. *)
AutoInstallRequiresCorroboratedAndCleanFork == ~badAutoInstall

(* 6. No Resurrection of Removed/Left Leaves: a coordinator lacking requester's
      active leaf signing key never commits RecoverMembers. *)
NoResurrectRemovedLeaf == ~committedWithoutLeaf

(* 7a. Crash/Restart Durability: finite episode budget never rearms on restart. *)
NoBudgetRearmOnRestart ==
    /\ attemptsUsed >= maxAttemptsSeen
    /\ attemptsUsed <= MaxEpisodes
    /\ (wasExhausted => epPhase \in {"exhausted", "healed"})

(* 7b. Crash/Restart Durability: durable grant never allows duplicate grant
       issuance for the same episode after crash/restart. *)
NoDuplicateGrantAfterCrash ==
    \A ep \in 1..MaxEpisodes : grantsIssuedInEp[ep] <= 1

(* ---------------- Conditional Liveness Properties ---------------- *)

(* 8a. Under fairness, a genuinely diverged requester (usable or unrecoverable)
       with a persistent healthy corroborated sibling eventually reaches healed
       or pending_confirm — even when the other sibling is offline or a slow
       corroborated reply misses a partial settle window. *)
EventuallyHealsOrAwaitsConfirm ==
    ([](copyState \in {"usable", "unrecoverable"} /\ HasHealthyCorroboratedSibling))
    => <>(epPhase \in {"healed", "pending_confirm"})

(* 8b. When the fork is also clean and a corroborated reply arrives before the
       settle window closes (~corrobMissedWindow), corroboration-first ranking
       ensures automatic healing rather than stalling in pending_confirm. *)
CleanCorroboratedEventuallyHeals ==
    ([](copyState \in {"usable", "unrecoverable"} /\ HasHealthyCorroboratedSibling /\ CleanFork /\ ~corrobMissedWindow))
    => <>(epPhase = "healed")

(* 8c. A pending_confirm offer invalidated by branch movement or offer expiry
       eventually retires instead of wedging the requester. *)
StalePendingOfferEventuallyRetires ==
    []((epPhase = "pending_confirm" /\ (pendingOfferToken # localStateToken \/ pendingOfferExpired))
       => <>(epPhase # "pending_confirm"))

CrashEventuallyRecovers ==
    [](crashed => <>~crashed)

(* ---------------- Expected-Failure Reachability Probes ---------------- *)

NoUsableAutoHeal == ~sawUsableAutoHeal
NoTwoSibRaceHeal == ~sawTwoSibRaceHeal
NoCorrobBeatUncorrob == ~sawCorrobBeatUncorrob
NoUncorrobConfirm == ~sawUncorrobConfirm
NoForkLocalConfirm == ~sawForkLocalConfirm
NoAlreadyConvergedSpam == ~sawAlreadyConvergedSpam
No461HeldUsable == ~saw461HeldUsable
No461InstalledUnrecoverable == ~saw461InstalledUnrecoverable
No461InstalledRemoved == ~saw461InstalledRemoved
NoUnrecoverable479FastPath == ~sawUnrecoverable479FastPath
NoBranchMoveRefuseThenHeal == ~sawBranchMoveRefuseThenHeal
NoExpireRefuseThenHeal == ~sawExpireRefuseThenHeal
NoToctouLeafRefuse == ~sawToctouLeafRefuse
NoCrashGrantedHeal == ~sawCrashGrantedHeal
NoExhaustedRestart == ~sawExhaustedRestart
NoExpiredOfferRetiredAfterRestart == ~sawExpiredOfferRetiredAfterRestart
NoOfflineSibStillHeals == ~sawOfflineSibStillHeals
=============================================================================
