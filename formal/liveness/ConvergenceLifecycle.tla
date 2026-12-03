------------------------ MODULE ConvergenceLifecycle ------------------------
EXTENDS Naturals, TLC

CONSTANTS FairRun, MaxPassFailures, MaxSliceYields, MaxOwnCommitReissues

VARIABLES revision, historySynced, inputOpen, phase, frozenRevision, stagedRevision,
          crashed, crashOccurred, resourceAvailable, resourceFailureOccurred,
          cutoffDue, clockDiscontinuity, failedAttempts, passParked,
          explicitRetryUsed, sliceYielded, sliceYields,
          adminPending, adminApplied, adminAbandoned, reissueAttempts,
          joiner, leavePending, selfRemoveWakeArmed,
          removed, removalOccurred, supersededRemovalOccurred

vars == <<revision, historySynced, inputOpen, phase, frozenRevision, stagedRevision,
          crashed, crashOccurred, resourceAvailable, resourceFailureOccurred,
          cutoffDue, clockDiscontinuity, failedAttempts, passParked,
          explicitRetryUsed, sliceYielded, sliceYields,
          adminPending, adminApplied, adminAbandoned, reissueAttempts,
          joiner, leavePending, selfRemoveWakeArmed,
          removed, removalOccurred, supersededRemovalOccurred>>

(* Convergence lifecycle model aligned with MDK e9ff4bf6f907740a88a1ffede141ae50101fbbe2.
   - SelfUpdate is unbounded while inputOpen /\ ~cutoffDue (revision alternates
     {1, 2} to model arbitrary updates in a finite state space; no selfUpdates < 3 cap).
   - MaxPassFailures scales CONVERGENCE_PASS_PARK_AFTER_FAILURES = 12 (2 in .cfg).
   - MaxSliceYields bounds foreground/background replay slice yielding per freeze (1 in .cfg).
   - MaxOwnCommitReissues matches MAX_OWN_COMMIT_REISSUE_ATTEMPTS = 2 literally.
   - RestartWithBackwardClock models normalize_convergence_pass_for_runtime failing closed.
   - RequestSelfRemove / DriveSelfRemoveWake and RealizeDirectRemoval / SupersedeRemoval
     model SelfRemove wake across settlement and Group.removed lifecycle. *)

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
    /\ sliceYielded = FALSE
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

DeliverHistory ==
    /\ ~crashed /\ resourceAvailable /\ ~removed /\ ~historySynced
    /\ historySynced' = TRUE
    /\ UNCHANGED <<revision, inputOpen, phase, frozenRevision, stagedRevision,
                    crashed, crashOccurred, resourceAvailable, resourceFailureOccurred,
                    cutoffDue, clockDiscontinuity, failedAttempts, passParked,
                    explicitRetryUsed, sliceYielded, sliceYields,
                    adminPending, adminApplied, adminAbandoned, reissueAttempts,
                    joiner, leavePending, selfRemoveWakeArmed,
                    removed, removalOccurred, supersededRemovalOccurred>>

CloseInput ==
    /\ inputOpen
    /\ inputOpen' = FALSE
    /\ cutoffDue' = TRUE
    /\ UNCHANGED <<revision, historySynced, phase, frozenRevision, stagedRevision,
                    crashed, crashOccurred, resourceAvailable, resourceFailureOccurred,
                    clockDiscontinuity, failedAttempts, passParked,
                    explicitRetryUsed, sliceYielded, sliceYields,
                    adminPending, adminApplied, adminAbandoned, reissueAttempts,
                    joiner, leavePending, selfRemoveWakeArmed,
                    removed, removalOccurred, supersededRemovalOccurred>>

(* Unbounded while inputOpen and before collecting cutoff elapses; no artificial step cap. *)
SelfUpdate ==
    /\ inputOpen /\ ~crashed /\ resourceAvailable /\ ~removed
    /\ phase = "collecting" /\ ~cutoffDue
    /\ revision' = IF revision = 1 THEN 2 ELSE 1
    /\ historySynced' = FALSE
    /\ cutoffDue' = FALSE
    /\ UNCHANGED <<inputOpen, phase, frozenRevision, stagedRevision,
                    crashed, crashOccurred, resourceAvailable, resourceFailureOccurred,
                    clockDiscontinuity, failedAttempts, passParked,
                    explicitRetryUsed, sliceYielded, sliceYields,
                    adminPending, adminApplied, adminAbandoned, reissueAttempts,
                    joiner, leavePending, selfRemoveWakeArmed,
                    removed, removalOccurred, supersededRemovalOccurred>>

FreezePass ==
    /\ ~crashed /\ resourceAvailable /\ ~removed
    /\ historySynced /\ phase = "collecting" /\ (~inputOpen \/ cutoffDue)
    /\ phase' = "frozen"
    /\ frozenRevision' = revision
    /\ stagedRevision' = revision
    /\ clockDiscontinuity' = FALSE
    /\ failedAttempts' = 0
    /\ passParked' = FALSE
    /\ sliceYielded' = FALSE
    /\ sliceYields' = 0
    /\ UNCHANGED <<revision, historySynced, inputOpen, crashed, crashOccurred,
                    resourceAvailable, resourceFailureOccurred, cutoffDue,
                    explicitRetryUsed, adminPending, adminApplied, adminAbandoned,
                    reissueAttempts, joiner, leavePending, selfRemoveWakeArmed,
                    removed, removalOccurred, supersededRemovalOccurred>>

YieldSlice ==
    /\ ~crashed /\ resourceAvailable /\ ~removed
    /\ phase = "frozen" /\ ~passParked /\ stagedRevision = frozenRevision
    /\ sliceYields < MaxSliceYields
    /\ sliceYielded' = TRUE
    /\ sliceYields' = sliceYields + 1
    /\ UNCHANGED <<revision, historySynced, inputOpen, phase, frozenRevision, stagedRevision,
                    crashed, crashOccurred, resourceAvailable, resourceFailureOccurred,
                    cutoffDue, clockDiscontinuity, failedAttempts, passParked,
                    explicitRetryUsed, adminPending, adminApplied, adminAbandoned,
                    reissueAttempts, joiner, leavePending, selfRemoveWakeArmed,
                    removed, removalOccurred, supersededRemovalOccurred>>

PassAttemptFail ==
    /\ ~crashed /\ resourceAvailable /\ ~removed
    /\ phase = "frozen" /\ ~passParked /\ stagedRevision = frozenRevision
    /\ LET nextFailures == IF failedAttempts < MaxPassFailures
                           THEN failedAttempts + 1
                           ELSE MaxPassFailures
       IN /\ failedAttempts' = nextFailures
          /\ passParked' = (nextFailures >= MaxPassFailures)
    /\ sliceYielded' = FALSE
    /\ UNCHANGED <<revision, historySynced, inputOpen, phase, frozenRevision, stagedRevision,
                    crashed, crashOccurred, resourceAvailable, resourceFailureOccurred,
                    cutoffDue, clockDiscontinuity, explicitRetryUsed, sliceYields,
                    adminPending, adminApplied, adminAbandoned, reissueAttempts,
                    joiner, leavePending, selfRemoveWakeArmed,
                    removed, removalOccurred, supersededRemovalOccurred>>

ExplicitRetryParkedPass ==
    /\ ~crashed /\ resourceAvailable /\ ~removed
    /\ phase = "frozen" /\ passParked /\ ~explicitRetryUsed
    /\ passParked' = FALSE
    /\ explicitRetryUsed' = TRUE
    /\ UNCHANGED <<revision, historySynced, inputOpen, phase, frozenRevision, stagedRevision,
                    crashed, crashOccurred, resourceAvailable, resourceFailureOccurred,
                    cutoffDue, clockDiscontinuity, failedAttempts, sliceYielded, sliceYields,
                    adminPending, adminApplied, adminAbandoned, reissueAttempts,
                    joiner, leavePending, selfRemoveWakeArmed,
                    removed, removalOccurred, supersededRemovalOccurred>>

ReopenParkedOnNewInput ==
    /\ inputOpen /\ ~crashed /\ resourceAvailable /\ ~removed
    /\ phase = "frozen" /\ failedAttempts > 0
    /\ phase' = "collecting"
    /\ frozenRevision' = 0
    /\ stagedRevision' = 0
    /\ cutoffDue' = FALSE
    /\ clockDiscontinuity' = FALSE
    /\ failedAttempts' = 0
    /\ passParked' = FALSE
    /\ sliceYielded' = FALSE
    /\ sliceYields' = 0
    /\ UNCHANGED <<revision, historySynced, inputOpen, crashed, crashOccurred,
                    resourceAvailable, resourceFailureOccurred, explicitRetryUsed,
                    adminPending, adminApplied, adminAbandoned, reissueAttempts,
                    joiner, leavePending, selfRemoveWakeArmed,
                    removed, removalOccurred, supersededRemovalOccurred>>

SettlePass ==
    /\ ~crashed /\ resourceAvailable /\ ~removed
    /\ phase = "frozen" /\ ~passParked
    /\ frozenRevision = revision /\ stagedRevision = frozenRevision /\ historySynced
    /\ phase' = "settled"
    /\ sliceYielded' = FALSE
    /\ adminApplied' = (adminApplied \/ adminPending)
    /\ adminPending' = FALSE
    /\ joiner' = IF joiner = "pending_losing" THEN "stranded" ELSE joiner
    /\ selfRemoveWakeArmed' = IF leavePending THEN TRUE ELSE selfRemoveWakeArmed
    /\ UNCHANGED <<revision, historySynced, inputOpen, frozenRevision, stagedRevision,
                    crashed, crashOccurred, resourceAvailable, resourceFailureOccurred,
                    cutoffDue, clockDiscontinuity, failedAttempts, passParked,
                    explicitRetryUsed, sliceYields, adminAbandoned, reissueAttempts,
                    leavePending, removed, removalOccurred, supersededRemovalOccurred>>

SettlePassSupersedesAdmin ==
    /\ ~crashed /\ resourceAvailable /\ ~removed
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
            /\ sliceYielded' = FALSE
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
            /\ sliceYielded' = FALSE
            /\ sliceYields' = sliceYields
            /\ cutoffDue' = cutoffDue
            /\ clockDiscontinuity' = clockDiscontinuity
            /\ adminPending' = FALSE
            /\ adminAbandoned' = TRUE
            /\ selfRemoveWakeArmed' = IF leavePending THEN TRUE ELSE selfRemoveWakeArmed
    /\ joiner' = IF joiner = "pending_losing" THEN "stranded" ELSE joiner
    /\ UNCHANGED <<revision, historySynced, inputOpen, crashed, crashOccurred,
                    resourceAvailable, resourceFailureOccurred, explicitRetryUsed,
                    adminApplied, leavePending, removed, removalOccurred,
                    supersededRemovalOccurred>>

Crash ==
    /\ ~crashed /\ ~crashOccurred
    /\ crashed' = TRUE
    /\ crashOccurred' = TRUE
    /\ stagedRevision' = 0
    /\ sliceYielded' = FALSE
    /\ UNCHANGED <<revision, historySynced, inputOpen, phase, frozenRevision,
                    resourceAvailable, resourceFailureOccurred,
                    cutoffDue, clockDiscontinuity, failedAttempts, passParked,
                    explicitRetryUsed, sliceYields,
                    adminPending, adminApplied, adminAbandoned, reissueAttempts,
                    joiner, leavePending, selfRemoveWakeArmed,
                    removed, removalOccurred, supersededRemovalOccurred>>

Restart ==
    /\ crashed
    /\ crashed' = FALSE
    /\ stagedRevision' = IF phase = "frozen" THEN frozenRevision ELSE stagedRevision
    /\ UNCHANGED <<revision, historySynced, inputOpen, phase, frozenRevision, crashOccurred,
                    resourceAvailable, resourceFailureOccurred,
                    cutoffDue, clockDiscontinuity, failedAttempts, passParked,
                    explicitRetryUsed, sliceYielded, sliceYields,
                    adminPending, adminApplied, adminAbandoned, reissueAttempts,
                    joiner, leavePending, selfRemoveWakeArmed,
                    removed, removalOccurred, supersededRemovalOccurred>>

(* Backwards wall-clock jump across restart fails closed: collecting cutoff becomes due immediately. *)
RestartWithBackwardClock ==
    /\ crashed /\ phase = "collecting"
    /\ crashed' = FALSE
    /\ cutoffDue' = TRUE
    /\ clockDiscontinuity' = TRUE
    /\ UNCHANGED <<revision, historySynced, inputOpen, phase, frozenRevision, stagedRevision,
                    crashOccurred, resourceAvailable, resourceFailureOccurred,
                    failedAttempts, passParked, explicitRetryUsed, sliceYielded, sliceYields,
                    adminPending, adminApplied, adminAbandoned, reissueAttempts,
                    joiner, leavePending, selfRemoveWakeArmed,
                    removed, removalOccurred, supersededRemovalOccurred>>

FailResource ==
    /\ resourceAvailable /\ ~resourceFailureOccurred
    /\ resourceAvailable' = FALSE
    /\ resourceFailureOccurred' = TRUE
    /\ UNCHANGED <<revision, historySynced, inputOpen, phase, frozenRevision, stagedRevision,
                    crashed, crashOccurred, cutoffDue, clockDiscontinuity,
                    failedAttempts, passParked, explicitRetryUsed, sliceYielded, sliceYields,
                    adminPending, adminApplied, adminAbandoned, reissueAttempts,
                    joiner, leavePending, selfRemoveWakeArmed,
                    removed, removalOccurred, supersededRemovalOccurred>>

RecoverResource ==
    /\ ~resourceAvailable
    /\ resourceAvailable' = TRUE
    /\ UNCHANGED <<revision, historySynced, inputOpen, phase, frozenRevision, stagedRevision,
                    crashed, crashOccurred, resourceFailureOccurred,
                    cutoffDue, clockDiscontinuity, failedAttempts, passParked,
                    explicitRetryUsed, sliceYielded, sliceYields,
                    adminPending, adminApplied, adminAbandoned, reissueAttempts,
                    joiner, leavePending, selfRemoveWakeArmed,
                    removed, removalOccurred, supersededRemovalOccurred>>

InviteLosingJoiner ==
    /\ joiner = "none" /\ phase # "settled" /\ ~removed
    /\ joiner' = "pending_losing"
    /\ UNCHANGED <<revision, historySynced, inputOpen, phase, frozenRevision, stagedRevision,
                    crashed, crashOccurred, resourceAvailable, resourceFailureOccurred,
                    cutoffDue, clockDiscontinuity, failedAttempts, passParked,
                    explicitRetryUsed, sliceYielded, sliceYields,
                    adminPending, adminApplied, adminAbandoned, reissueAttempts,
                    leavePending, selfRemoveWakeArmed,
                    removed, removalOccurred, supersededRemovalOccurred>>

RepairJoiner ==
    /\ joiner = "stranded"
    /\ joiner' = "rejoined_fresh"
    /\ UNCHANGED <<revision, historySynced, inputOpen, phase, frozenRevision, stagedRevision,
                    crashed, crashOccurred, resourceAvailable, resourceFailureOccurred,
                    cutoffDue, clockDiscontinuity, failedAttempts, passParked,
                    explicitRetryUsed, sliceYielded, sliceYields,
                    adminPending, adminApplied, adminAbandoned, reissueAttempts,
                    leavePending, selfRemoveWakeArmed,
                    removed, removalOccurred, supersededRemovalOccurred>>

RequestSelfRemove ==
    /\ ~crashed /\ ~removed /\ ~leavePending /\ ~removalOccurred
    /\ leavePending' = TRUE
    /\ selfRemoveWakeArmed' = (phase = "settled")
    /\ UNCHANGED <<revision, historySynced, inputOpen, phase, frozenRevision, stagedRevision,
                    crashed, crashOccurred, resourceAvailable, resourceFailureOccurred,
                    cutoffDue, clockDiscontinuity, failedAttempts, passParked,
                    explicitRetryUsed, sliceYielded, sliceYields,
                    adminPending, adminApplied, adminAbandoned, reissueAttempts,
                    joiner, removed, removalOccurred, supersededRemovalOccurred>>

DriveSelfRemoveWake ==
    /\ ~crashed /\ resourceAvailable /\ ~removed /\ leavePending /\ selfRemoveWakeArmed
    /\ removed' = TRUE
    /\ removalOccurred' = TRUE
    /\ leavePending' = FALSE
    /\ selfRemoveWakeArmed' = FALSE
    /\ UNCHANGED <<revision, historySynced, inputOpen, phase, frozenRevision, stagedRevision,
                    crashed, crashOccurred, resourceAvailable, resourceFailureOccurred,
                    cutoffDue, clockDiscontinuity, failedAttempts, passParked,
                    explicitRetryUsed, sliceYielded, sliceYields,
                    adminPending, adminApplied, adminAbandoned, reissueAttempts,
                    joiner, supersededRemovalOccurred>>

RealizeDirectRemoval ==
    /\ ~crashed /\ resourceAvailable /\ ~removed /\ ~removalOccurred /\ phase = "collecting"
    /\ removed' = TRUE
    /\ removalOccurred' = TRUE
    /\ leavePending' = FALSE
    /\ selfRemoveWakeArmed' = FALSE
    /\ UNCHANGED <<revision, historySynced, inputOpen, phase, frozenRevision, stagedRevision,
                    crashed, crashOccurred, resourceAvailable, resourceFailureOccurred,
                    cutoffDue, clockDiscontinuity, failedAttempts, passParked,
                    explicitRetryUsed, sliceYielded, sliceYields,
                    adminPending, adminApplied, adminAbandoned, reissueAttempts,
                    joiner, supersededRemovalOccurred>>

SupersedeRemoval ==
    /\ ~crashed /\ resourceAvailable /\ removed /\ ~supersededRemovalOccurred
    /\ removed' = FALSE
    /\ supersededRemovalOccurred' = TRUE
    /\ phase' = "collecting"
    /\ frozenRevision' = 0
    /\ stagedRevision' = 0
    /\ failedAttempts' = 0
    /\ passParked' = FALSE
    /\ sliceYielded' = FALSE
    /\ sliceYields' = 0
    /\ cutoffDue' = ~inputOpen
    /\ clockDiscontinuity' = FALSE
    /\ UNCHANGED <<revision, historySynced, inputOpen, crashed, crashOccurred,
                    resourceAvailable, resourceFailureOccurred, explicitRetryUsed,
                    adminPending, adminApplied, adminAbandoned, reissueAttempts,
                    joiner, leavePending, selfRemoveWakeArmed, removalOccurred>>

Next == DeliverHistory \/ CloseInput \/ SelfUpdate \/ FreezePass
        \/ YieldSlice \/ PassAttemptFail \/ ExplicitRetryParkedPass \/ ReopenParkedOnNewInput
        \/ SettlePass \/ SettlePassSupersedesAdmin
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
    /\ explicitRetryUsed \in BOOLEAN
    /\ sliceYielded \in BOOLEAN /\ sliceYields \in 0..MaxSliceYields
    /\ adminPending \in BOOLEAN /\ adminApplied \in BOOLEAN /\ adminAbandoned \in BOOLEAN
    /\ reissueAttempts \in 0..MaxOwnCommitReissues
    /\ joiner \in {"none", "pending_losing", "stranded", "rejoined_fresh"}
    /\ leavePending \in BOOLEAN /\ selfRemoveWakeArmed \in BOOLEAN
    /\ removed \in BOOLEAN /\ removalOccurred \in BOOLEAN /\ supersededRemovalOccurred \in BOOLEAN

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

YieldDoesNotParkOrMutate ==
    sliceYielded => (phase = "frozen" /\ ~passParked /\ sliceYields <= MaxSliceYields)

OwnCommitReissueBounded ==
    /\ reissueAttempts <= MaxOwnCommitReissues
    /\ adminAbandoned => (reissueAttempts = MaxOwnCommitReissues /\ ~adminPending /\ ~adminApplied)

SelfRemoveWakePreserved ==
    (phase = "settled" /\ leavePending /\ ~removed) => selfRemoveWakeArmed

NoFrozenPassWhileRemoved ==
    removed => phase # "frozen"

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
    (leavePending /\ ~removed) ~> (removed \/ passParked)
=============================================================================
