------------------------ MODULE ConvergenceLifecycle ------------------------
EXTENDS Naturals, TLC

CONSTANTS FairRun, MaxPassFailures, MaxSliceYields, MaxOwnCommitReissues

VARIABLES revision, historySynced, inputOpen, phase, frozenRevision, stagedRevision,
          crashed, crashOccurred, resourceAvailable, resourceFailureOccurred,
          cutoffDue, clockDiscontinuity, failedAttempts, passParked,
          explicitRetryUsed, sliceYields,
          adminPending, adminApplied, adminAbandoned, reissueAttempts,
          joiner, leavePending, selfRemoveWakeArmed,
          removed, removalOccurred, supersededRemovalOccurred,
          reinitPhase

historyVars == <<revision, historySynced>>
phaseVars == <<phase, frozenRevision, stagedRevision>>
clockVars == <<inputOpen, cutoffDue, clockDiscontinuity>>
retryVars == <<failedAttempts, passParked, explicitRetryUsed, sliceYields>>
faultVars == <<crashed, crashOccurred, resourceAvailable, resourceFailureOccurred>>
adminVars == <<adminPending, adminApplied, adminAbandoned, reissueAttempts>>
leaveVars == <<leavePending, selfRemoveWakeArmed>>
removalVars == <<removed, removalOccurred, supersededRemovalOccurred>>

vars == <<historyVars, phaseVars, clockVars, retryVars, faultVars,
          adminVars, joiner, leaveVars, removalVars, reinitPhase>>

Reinitialized == reinitPhase # "none"

(* Convergence lifecycle model aligned with MDK ef619c9b5b2e31cc69f7effdcffc877fa16f5a4d.
   - SelfUpdate is unbounded while inputOpen /\ ~cutoffDue (revision alternates
     {1, 2} to model arbitrary updates in a finite state space; no selfUpdates < 3 cap).
   - MaxPassFailures scales CONVERGENCE_PASS_PARK_AFTER_FAILURES = 12 (2 in .cfg).
   - MaxSliceYields bounds foreground/background replay slice yielding per freeze (1 in .cfg).
   - MaxOwnCommitReissues matches MAX_OWN_COMMIT_REISSUE_ATTEMPTS = 2 literally in
     ConvergenceLifecycle.fair.cfg and 0 in ConvergenceLifecycle.reinit-losing.cfg
     for losing ReInit commits (cleared by settle_reinit_after_convergence without reissue).
   - RestartWithBackwardClock models normalize_convergence_pass_for_runtime failing closed.
   - RequestSelfRemove / DriveSelfRemoveWake and RealizeDirectRemoval / SupersedeRemoval
     model SelfRemove wake across settlement and Group.removed lifecycle.
   - SettleReInitPass / CompleteReInitPhase2 / StitchReInitContinuity model the terminal
     ReInit Phase 1 -> Phase 2 successor handoff and next-checkpoint continuity stitch. *)

Init ==
    /\ revision = 1
    /\ historySynced = FALSE
    /\ inputOpen = TRUE
    /\ phase = "collecting"
    /\ frozenRevision = 0
    /\ stagedRevision = 0
    /\ crashed = FALSE
    /\ crashOccurred = FALSE
    /\ resourceAvailable = TRUE
    /\ resourceFailureOccurred = FALSE
    /\ cutoffDue = FALSE
    /\ clockDiscontinuity = FALSE
    /\ failedAttempts = 0
    /\ passParked = FALSE
    /\ explicitRetryUsed = FALSE
    /\ sliceYields = 0
    /\ adminPending = TRUE
    /\ adminApplied = FALSE
    /\ adminAbandoned = FALSE
    /\ reissueAttempts = 0
    /\ joiner = "none"
    /\ leavePending = FALSE
    /\ selfRemoveWakeArmed = FALSE
    /\ removed = FALSE
    /\ removalOccurred = FALSE
    /\ supersededRemovalOccurred = FALSE
    /\ reinitPhase = "none"

DeliverHistory ==
    /\ ~crashed /\ resourceAvailable /\ ~removed /\ ~Reinitialized /\ ~historySynced
    /\ historySynced' = TRUE
    /\ UNCHANGED <<revision, phaseVars, clockVars, retryVars, faultVars,
                    adminVars, joiner, leaveVars, removalVars, reinitPhase>>

CloseInput ==
    /\ inputOpen
    /\ inputOpen' = FALSE
    /\ cutoffDue' = TRUE
    /\ UNCHANGED <<historyVars, phaseVars, clockDiscontinuity, retryVars, faultVars,
                    adminVars, joiner, leaveVars, removalVars, reinitPhase>>

(* Unbounded while inputOpen and before collecting cutoff elapses; no artificial step cap. *)
SelfUpdate ==
    /\ inputOpen /\ ~crashed /\ resourceAvailable /\ ~removed /\ ~Reinitialized
    /\ phase = "collecting" /\ ~cutoffDue
    /\ revision' = IF revision = 1 THEN 2 ELSE 1
    /\ historySynced' = FALSE
    /\ UNCHANGED <<phaseVars, clockVars, retryVars, faultVars,
                    adminVars, joiner, leaveVars, removalVars, reinitPhase>>

FreezePass ==
    /\ ~crashed /\ resourceAvailable /\ ~removed /\ ~Reinitialized
    /\ historySynced /\ phase = "collecting" /\ (~inputOpen \/ cutoffDue)
    /\ phase' = "frozen"
    /\ frozenRevision' = revision
    /\ stagedRevision' = revision
    /\ clockDiscontinuity' = FALSE
    /\ failedAttempts' = 0
    /\ passParked' = FALSE
    /\ sliceYields' = 0
    /\ UNCHANGED <<historyVars, inputOpen, cutoffDue, explicitRetryUsed, faultVars,
                    adminVars, joiner, leaveVars, removalVars, reinitPhase>>

YieldSlice ==
    /\ ~crashed /\ resourceAvailable /\ ~removed /\ ~Reinitialized
    /\ phase = "frozen" /\ ~passParked /\ stagedRevision = frozenRevision
    /\ sliceYields < MaxSliceYields
    /\ sliceYields' = sliceYields + 1
    /\ UNCHANGED <<historyVars, phaseVars, clockVars,
                    failedAttempts, passParked, explicitRetryUsed,
                    faultVars, adminVars, joiner, leaveVars, removalVars, reinitPhase>>

PassAttemptFail ==
    /\ ~crashed /\ resourceAvailable /\ ~removed /\ ~Reinitialized
    /\ phase = "frozen" /\ ~passParked /\ stagedRevision = frozenRevision
    /\ LET nextFailures == IF failedAttempts < MaxPassFailures
                           THEN failedAttempts + 1
                           ELSE MaxPassFailures
       IN /\ failedAttempts' = nextFailures
          /\ passParked' = (nextFailures >= MaxPassFailures)
    /\ UNCHANGED <<historyVars, phaseVars, clockVars, explicitRetryUsed, sliceYields,
                    faultVars, adminVars, joiner, leaveVars, removalVars, reinitPhase>>

ExplicitRetryParkedPass ==
    /\ ~crashed /\ resourceAvailable /\ ~removed /\ ~Reinitialized
    /\ phase = "frozen" /\ passParked /\ ~explicitRetryUsed
    /\ passParked' = FALSE
    /\ explicitRetryUsed' = TRUE
    /\ UNCHANGED <<historyVars, phaseVars, clockVars, failedAttempts, sliceYields,
                    faultVars, adminVars, joiner, leaveVars, removalVars, reinitPhase>>

ReopenParkedOnNewInput ==
    /\ inputOpen /\ ~crashed /\ resourceAvailable /\ ~removed /\ ~Reinitialized
    /\ phase = "frozen" /\ failedAttempts > 0
    /\ phase' = "collecting"
    /\ frozenRevision' = 0
    /\ stagedRevision' = 0
    /\ cutoffDue' = FALSE
    /\ clockDiscontinuity' = FALSE
    /\ failedAttempts' = 0
    /\ passParked' = FALSE
    /\ sliceYields' = 0
    /\ UNCHANGED <<historyVars, inputOpen, explicitRetryUsed, faultVars,
                    adminVars, joiner, leaveVars, removalVars, reinitPhase>>

SettlePass ==
    /\ ~crashed /\ resourceAvailable /\ ~removed /\ ~Reinitialized
    /\ phase = "frozen" /\ ~passParked
    /\ frozenRevision = revision /\ stagedRevision = frozenRevision /\ historySynced
    /\ phase' = "settled"
    /\ adminApplied' = (adminApplied \/ adminPending)
    /\ adminPending' = FALSE
    /\ joiner' = IF joiner = "pending_losing" THEN "stranded" ELSE joiner
    /\ selfRemoveWakeArmed' = IF leavePending THEN TRUE ELSE selfRemoveWakeArmed
    /\ UNCHANGED <<historyVars, frozenRevision, stagedRevision, clockVars, retryVars,
                    faultVars, adminAbandoned, reissueAttempts, leavePending, removalVars,
                    reinitPhase>>

(* Phase 1 winning ReInit settlement (settle_reinit_after_convergence): atomically
   marks G_old terminal Reinitialized, deletes the convergence pass, and clears any
   pending leave request. *)
SettleReInitPass ==
    /\ ~crashed /\ resourceAvailable /\ ~removed /\ ~Reinitialized
    /\ phase = "frozen" /\ ~passParked
    /\ frozenRevision = revision /\ stagedRevision = frozenRevision /\ historySynced
    /\ adminPending /\ ~adminApplied
    /\ phase' = "settled"
    /\ reinitPhase' = "tombstone"
    /\ adminApplied' = TRUE
    /\ adminPending' = FALSE
    /\ leavePending' = FALSE
    /\ selfRemoveWakeArmed' = FALSE
    /\ joiner' = IF joiner = "pending_losing" THEN "stranded" ELSE joiner
    /\ UNCHANGED <<historyVars, frozenRevision, stagedRevision, clockVars, retryVars,
                    faultVars, adminAbandoned, reissueAttempts, removalVars>>

(* Phase 2 handoff: Engine commits successor G_new and its lineage edge from settled
   terminal G_old without running any convergence pass in G_old. *)
CompleteReInitPhase2 ==
    /\ ~crashed /\ resourceAvailable /\ ~removed
    /\ phase = "settled" /\ reinitPhase = "tombstone"
    /\ reinitPhase' = "successor_joined"
    /\ UNCHANGED <<historyVars, phaseVars, clockVars, retryVars, faultVars,
                    adminVars, joiner, leaveVars, removalVars>>

(* App continuity stitch (stitch_reinit_continuity_and_sync) on next checkpoint. *)
StitchReInitContinuity ==
    /\ ~crashed /\ resourceAvailable /\ ~removed
    /\ reinitPhase = "successor_joined"
    /\ reinitPhase' = "stitched"
    /\ UNCHANGED <<historyVars, phaseVars, clockVars, retryVars, faultVars,
                    adminVars, joiner, leaveVars, removalVars>>

SettlePassSupersedesAdmin ==
    /\ ~crashed /\ resourceAvailable /\ ~removed /\ ~Reinitialized
    /\ phase = "frozen" /\ ~passParked
    /\ frozenRevision = revision /\ stagedRevision = frozenRevision /\ historySynced
    /\ adminPending /\ ~adminApplied
    /\ IF reissueAttempts < MaxOwnCommitReissues
       THEN /\ reissueAttempts' = reissueAttempts + 1
            /\ phase' = "collecting"
            /\ frozenRevision' = 0
            /\ stagedRevision' = 0
            /\ failedAttempts' = 0
            /\ passParked' = FALSE
            /\ sliceYields' = 0
            /\ cutoffDue' = ~inputOpen
            /\ clockDiscontinuity' = FALSE
            /\ adminPending' = adminPending
            /\ adminAbandoned' = adminAbandoned
            /\ selfRemoveWakeArmed' = selfRemoveWakeArmed
       ELSE /\ reissueAttempts' = reissueAttempts
            /\ phase' = "settled"
            /\ frozenRevision' = frozenRevision
            /\ stagedRevision' = stagedRevision
            /\ failedAttempts' = failedAttempts
            /\ passParked' = passParked
            /\ sliceYields' = sliceYields
            /\ cutoffDue' = cutoffDue
            /\ clockDiscontinuity' = clockDiscontinuity
            /\ adminPending' = FALSE
            /\ adminAbandoned' = TRUE
            /\ selfRemoveWakeArmed' = IF leavePending THEN TRUE ELSE selfRemoveWakeArmed
    /\ joiner' = IF joiner = "pending_losing" THEN "stranded" ELSE joiner
    /\ UNCHANGED <<historyVars, inputOpen, explicitRetryUsed, faultVars,
                    adminApplied, leavePending, removalVars, reinitPhase>>

Crash ==
    /\ ~crashed /\ ~crashOccurred
    /\ crashed' = TRUE
    /\ crashOccurred' = TRUE
    /\ stagedRevision' = 0
    /\ UNCHANGED <<historyVars, phase, frozenRevision, clockVars, retryVars,
                    resourceAvailable, resourceFailureOccurred,
                    adminVars, joiner, leaveVars, removalVars, reinitPhase>>

Restart ==
    /\ crashed
    /\ crashed' = FALSE
    /\ stagedRevision' = IF phase = "frozen" THEN frozenRevision ELSE stagedRevision
    /\ UNCHANGED <<historyVars, phase, frozenRevision, clockVars, retryVars,
                    crashOccurred, resourceAvailable, resourceFailureOccurred,
                    adminVars, joiner, leaveVars, removalVars, reinitPhase>>

(* Backwards wall-clock jump across restart fails closed: collecting cutoff becomes due immediately. *)
RestartWithBackwardClock ==
    /\ crashed /\ phase = "collecting"
    /\ crashed' = FALSE
    /\ cutoffDue' = TRUE
    /\ clockDiscontinuity' = TRUE
    /\ UNCHANGED <<historyVars, phaseVars, inputOpen, retryVars,
                    crashOccurred, resourceAvailable, resourceFailureOccurred,
                    adminVars, joiner, leaveVars, removalVars, reinitPhase>>

FailResource ==
    /\ resourceAvailable /\ ~resourceFailureOccurred
    /\ resourceAvailable' = FALSE
    /\ resourceFailureOccurred' = TRUE
    /\ UNCHANGED <<historyVars, phaseVars, clockVars, retryVars,
                    crashed, crashOccurred,
                    adminVars, joiner, leaveVars, removalVars, reinitPhase>>

RecoverResource ==
    /\ ~resourceAvailable
    /\ resourceAvailable' = TRUE
    /\ UNCHANGED <<historyVars, phaseVars, clockVars, retryVars,
                    crashed, crashOccurred, resourceFailureOccurred,
                    adminVars, joiner, leaveVars, removalVars, reinitPhase>>

InviteLosingJoiner ==
    /\ joiner = "none" /\ phase # "settled" /\ ~removed /\ ~Reinitialized
    /\ joiner' = "pending_losing"
    /\ UNCHANGED <<historyVars, phaseVars, clockVars, retryVars, faultVars,
                    adminVars, leaveVars, removalVars, reinitPhase>>

RepairJoiner ==
    /\ joiner = "stranded"
    /\ joiner' = "rejoined_fresh"
    /\ UNCHANGED <<historyVars, phaseVars, clockVars, retryVars, faultVars,
                    adminVars, leaveVars, removalVars, reinitPhase>>

RequestSelfRemove ==
    /\ ~crashed /\ ~removed /\ ~Reinitialized /\ ~leavePending /\ ~removalOccurred
    /\ leavePending' = TRUE
    /\ selfRemoveWakeArmed' = (phase = "settled")
    /\ UNCHANGED <<historyVars, phaseVars, clockVars, retryVars, faultVars,
                    adminVars, joiner, removalVars, reinitPhase>>

DriveSelfRemoveWake ==
    /\ ~crashed /\ resourceAvailable /\ ~removed /\ ~Reinitialized /\ leavePending /\ selfRemoveWakeArmed
    /\ removed' = TRUE
    /\ removalOccurred' = TRUE
    /\ leavePending' = FALSE
    /\ selfRemoveWakeArmed' = FALSE
    /\ UNCHANGED <<historyVars, phaseVars, clockVars, retryVars, faultVars,
                    adminVars, joiner, supersededRemovalOccurred, reinitPhase>>

RealizeDirectRemoval ==
    /\ ~crashed /\ resourceAvailable /\ ~removed /\ ~Reinitialized /\ ~removalOccurred /\ phase = "collecting"
    /\ removed' = TRUE
    /\ removalOccurred' = TRUE
    /\ leavePending' = FALSE
    /\ selfRemoveWakeArmed' = FALSE
    /\ UNCHANGED <<historyVars, phaseVars, clockVars, retryVars, faultVars,
                    adminVars, joiner, supersededRemovalOccurred, reinitPhase>>

SupersedeRemoval ==
    /\ ~crashed /\ resourceAvailable /\ removed /\ ~Reinitialized /\ ~supersededRemovalOccurred
    /\ removed' = FALSE
    /\ supersededRemovalOccurred' = TRUE
    /\ phase' = "collecting"
    /\ frozenRevision' = 0
    /\ stagedRevision' = 0
    /\ failedAttempts' = 0
    /\ passParked' = FALSE
    /\ sliceYields' = 0
    /\ cutoffDue' = ~inputOpen
    /\ clockDiscontinuity' = FALSE
    /\ UNCHANGED <<historyVars, inputOpen, explicitRetryUsed, faultVars,
                    adminVars, joiner, leaveVars, removalOccurred, reinitPhase>>

Next == DeliverHistory \/ CloseInput \/ SelfUpdate \/ FreezePass
        \/ YieldSlice \/ PassAttemptFail \/ ExplicitRetryParkedPass \/ ReopenParkedOnNewInput
        \/ SettlePass \/ SettleReInitPass \/ CompleteReInitPhase2 \/ StitchReInitContinuity
        \/ SettlePassSupersedesAdmin
        \/ Crash \/ Restart \/ RestartWithBackwardClock \/ FailResource \/ RecoverResource
        \/ InviteLosingJoiner \/ RepairJoiner
        \/ RequestSelfRemove \/ DriveSelfRemoveWake \/ RealizeDirectRemoval \/ SupersedeRemoval

Fairness ==
    /\ SF_vars(CloseInput)
    /\ SF_vars(DeliverHistory)
    /\ SF_vars(Restart)
    /\ SF_vars(RecoverResource)
    /\ SF_vars(FreezePass)
    /\ SF_vars(SettlePass)
    /\ SF_vars(RepairJoiner)
    /\ SF_vars(DriveSelfRemoveWake)
    /\ WF_vars(StitchReInitContinuity)

Spec == Init /\ [][Next]_vars /\ (FairRun => Fairness)

TypeOK ==
    /\ revision \in {1, 2}
    /\ historySynced \in BOOLEAN
    /\ inputOpen \in BOOLEAN
    /\ phase \in {"collecting", "frozen", "settled"}
    /\ frozenRevision \in 0..2 /\ stagedRevision \in 0..2
    /\ crashed \in BOOLEAN /\ crashOccurred \in BOOLEAN
    /\ resourceAvailable \in BOOLEAN /\ resourceFailureOccurred \in BOOLEAN
    /\ cutoffDue \in BOOLEAN /\ clockDiscontinuity \in BOOLEAN
    /\ failedAttempts \in 0..MaxPassFailures /\ passParked \in BOOLEAN
    /\ explicitRetryUsed \in BOOLEAN /\ sliceYields \in 0..MaxSliceYields
    /\ adminPending \in BOOLEAN /\ adminApplied \in BOOLEAN /\ adminAbandoned \in BOOLEAN
    /\ reissueAttempts \in 0..MaxOwnCommitReissues
    /\ joiner \in {"none", "pending_losing", "stranded", "rejoined_fresh"}
    /\ leavePending \in BOOLEAN /\ selfRemoveWakeArmed \in BOOLEAN
    /\ removed \in BOOLEAN /\ removalOccurred \in BOOLEAN /\ supersededRemovalOccurred \in BOOLEAN
    /\ reinitPhase \in {"none", "tombstone", "successor_joined", "stitched"}

FrozenRevisionPartitioned ==
    phase = "frozen" =>
        /\ frozenRevision > 0
        /\ (crashed => stagedRevision = 0)
        /\ (~crashed => stagedRevision = frozenRevision)

SettledHistoriesEqual == phase = "settled" => historySynced

ParkedPassRequiresBudget ==
    passParked => (phase = "frozen" /\ failedAttempts = MaxPassFailures)

BackwardClockFailsClosed ==
    clockDiscontinuity => (phase = "collecting" /\ cutoffDue)

OwnCommitReissueBounded ==
    /\ reissueAttempts <= MaxOwnCommitReissues
    /\ adminAbandoned => (reissueAttempts = MaxOwnCommitReissues /\ ~adminPending /\ ~adminApplied)

SelfRemoveWakePreserved ==
    (phase = "settled" /\ leavePending /\ ~removed) => selfRemoveWakeArmed

NoFrozenPassWhileRemoved ==
    removed => phase # "frozen"

NoFrozenPassWhileReinitialized ==
    Reinitialized => phase # "frozen"

ReInitContinuityRequiresTerminalPredecessor ==
    (reinitPhase \in {"successor_joined", "stitched"}) =>
        (phase = "settled" /\ ~removed /\ ~leavePending)

FrozenCrashRecovers ==
    (phase = "frozen" /\ crashed /\ frozenRevision > 0 /\ stagedRevision = 0)
        ~> (~crashed /\ phase = "frozen" /\ stagedRevision = frozenRevision)

InputClosureLeadsToSettlement ==
    (~inputOpen /\ ~removed) ~> (phase = "settled" \/ passParked \/ removed)

AdminEventuallyResolves ==
    adminPending ~> (adminApplied \/ adminAbandoned \/ passParked \/ removed)

StrandedJoinerCanRepair ==
    joiner = "stranded" ~> joiner = "rejoined_fresh"

PendingLeaveEventuallyDrives ==
    (leavePending /\ ~removed /\ ~Reinitialized) ~> (removed \/ passParked \/ Reinitialized)

ReInitSuccessorEventuallyStitches ==
    (reinitPhase = "successor_joined") ~> (reinitPhase = "stitched")

(* Expected-failure reachability witnesses (checked with FairRun = FALSE). *)
NoFairSettlement == ~(phase = "settled" /\ adminApplied /\ ~passParked /\ ~removed)
NoParkedPass == ~passParked
NoRemoval == ~removed
NoAdminAbandoned == ~adminAbandoned
NoReInitImmediateAbandonment == ~(adminAbandoned /\ reissueAttempts = 0)
NoBackwardClock == ~clockDiscontinuity
NoSliceYield == sliceYields = 0
NoSupersededRemoval == ~supersededRemovalOccurred
NoSelfRemoveWake == ~selfRemoveWakeArmed
NoReInitStitched == reinitPhase # "stitched"
NoReInitCrashBeforeStitch == ~(crashed /\ reinitPhase = "successor_joined")
=============================================================================
