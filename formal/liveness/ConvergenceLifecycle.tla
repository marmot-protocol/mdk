------------------------ MODULE ConvergenceLifecycle ------------------------
EXTENDS Naturals, TLC

CONSTANTS FairRun, MaxPassFailures, MaxSliceYields, MaxOwnCommitReissues

VARIABLES revision, historySynced, inputOpen, phase, frozenRevision, stagedRevision,
          crashed, crashOccurred, resourceAvailable, resourceFailureOccurred,
          cutoffDue, clockDiscontinuity, failedAttempts, passParked,
          explicitRetryUsed, sliceYields,
          adminPending, adminApplied, adminAbandoned, reissueAttempts,
          joiner, leavePending, selfRemoveWakeArmed,
          removed, removalOccurred, supersededRemovalOccurred

historyVars == <<revision, historySynced>>
phaseVars == <<phase, frozenRevision, stagedRevision>>
clockVars == <<inputOpen, cutoffDue, clockDiscontinuity>>
retryVars == <<failedAttempts, passParked, explicitRetryUsed, sliceYields>>
faultVars == <<crashed, crashOccurred, resourceAvailable, resourceFailureOccurred>>
adminVars == <<adminPending, adminApplied, adminAbandoned, reissueAttempts>>
leaveVars == <<leavePending, selfRemoveWakeArmed>>
removalVars == <<removed, removalOccurred, supersededRemovalOccurred>>

vars == <<historyVars, phaseVars, clockVars, retryVars, faultVars,
          adminVars, joiner, leaveVars, removalVars>>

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
    /\ UNCHANGED <<revision, phaseVars, clockVars, retryVars, faultVars,
                    adminVars, joiner, leaveVars, removalVars>>

CloseInput ==
    /\ inputOpen
    /\ inputOpen' = FALSE
    /\ cutoffDue' = TRUE
    /\ UNCHANGED <<historyVars, phaseVars, clockDiscontinuity, retryVars, faultVars,
                    adminVars, joiner, leaveVars, removalVars>>

(* Unbounded while inputOpen and before collecting cutoff elapses; no artificial step cap. *)
SelfUpdate ==
    /\ inputOpen /\ ~crashed /\ resourceAvailable /\ ~removed
    /\ phase = "collecting" /\ ~cutoffDue
    /\ revision' = IF revision = 1 THEN 2 ELSE 1
    /\ historySynced' = FALSE
    /\ UNCHANGED <<phaseVars, clockVars, retryVars, faultVars,
                    adminVars, joiner, leaveVars, removalVars>>

FreezePass ==
    /\ ~crashed /\ resourceAvailable /\ ~removed
    /\ historySynced /\ phase = "collecting" /\ (~inputOpen \/ cutoffDue)
    /\ phase' = "frozen"
    /\ frozenRevision' = revision
    /\ stagedRevision' = revision
    /\ clockDiscontinuity' = FALSE
    /\ failedAttempts' = 0
    /\ passParked' = FALSE
    /\ sliceYields' = 0
    /\ UNCHANGED <<historyVars, inputOpen, cutoffDue, explicitRetryUsed, faultVars,
                    adminVars, joiner, leaveVars, removalVars>>

YieldSlice ==
    /\ ~crashed /\ resourceAvailable /\ ~removed
    /\ phase = "frozen" /\ ~passParked /\ stagedRevision = frozenRevision
    /\ sliceYields < MaxSliceYields
    /\ sliceYields' = sliceYields + 1
    /\ UNCHANGED <<historyVars, phaseVars, clockVars,
                    failedAttempts, passParked, explicitRetryUsed,
                    faultVars, adminVars, joiner, leaveVars, removalVars>>

PassAttemptFail ==
    /\ ~crashed /\ resourceAvailable /\ ~removed
    /\ phase = "frozen" /\ ~passParked /\ stagedRevision = frozenRevision
    /\ LET nextFailures == IF failedAttempts < MaxPassFailures
                           THEN failedAttempts + 1
                           ELSE MaxPassFailures
       IN /\ failedAttempts' = nextFailures
          /\ passParked' = (nextFailures >= MaxPassFailures)
    /\ UNCHANGED <<historyVars, phaseVars, clockVars, explicitRetryUsed, sliceYields,
                    faultVars, adminVars, joiner, leaveVars, removalVars>>

ExplicitRetryParkedPass ==
    /\ ~crashed /\ resourceAvailable /\ ~removed
    /\ phase = "frozen" /\ passParked /\ ~explicitRetryUsed
    /\ passParked' = FALSE
    /\ explicitRetryUsed' = TRUE
    /\ UNCHANGED <<historyVars, phaseVars, clockVars, failedAttempts, sliceYields,
                    faultVars, adminVars, joiner, leaveVars, removalVars>>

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
    /\ sliceYields' = 0
    /\ UNCHANGED <<historyVars, inputOpen, explicitRetryUsed, faultVars,
                    adminVars, joiner, leaveVars, removalVars>>

SettlePass ==
    /\ ~crashed /\ resourceAvailable /\ ~removed
    /\ phase = "frozen" /\ ~passParked
    /\ frozenRevision = revision /\ stagedRevision = frozenRevision /\ historySynced
    /\ phase' = "settled"
    /\ adminApplied' = (adminApplied \/ adminPending)
    /\ adminPending' = FALSE
    /\ joiner' = IF joiner = "pending_losing" THEN "stranded" ELSE joiner
    /\ selfRemoveWakeArmed' = IF leavePending THEN TRUE ELSE selfRemoveWakeArmed
    /\ UNCHANGED <<historyVars, frozenRevision, stagedRevision, clockVars, retryVars,
                    faultVars, adminAbandoned, reissueAttempts, leavePending, removalVars>>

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
                    adminApplied, leavePending, removalVars>>

Crash ==
    /\ ~crashed /\ ~crashOccurred
    /\ crashed' = TRUE
    /\ crashOccurred' = TRUE
    /\ stagedRevision' = 0
    /\ UNCHANGED <<historyVars, phase, frozenRevision, clockVars, retryVars,
                    resourceAvailable, resourceFailureOccurred,
                    adminVars, joiner, leaveVars, removalVars>>

Restart ==
    /\ crashed
    /\ crashed' = FALSE
    /\ stagedRevision' = IF phase = "frozen" THEN frozenRevision ELSE stagedRevision
    /\ UNCHANGED <<historyVars, phase, frozenRevision, clockVars, retryVars,
                    crashOccurred, resourceAvailable, resourceFailureOccurred,
                    adminVars, joiner, leaveVars, removalVars>>

(* Backwards wall-clock jump across restart fails closed: collecting cutoff becomes due immediately. *)
RestartWithBackwardClock ==
    /\ crashed /\ phase = "collecting"
    /\ crashed' = FALSE
    /\ cutoffDue' = TRUE
    /\ clockDiscontinuity' = TRUE
    /\ UNCHANGED <<historyVars, phaseVars, inputOpen, retryVars,
                    crashOccurred, resourceAvailable, resourceFailureOccurred,
                    adminVars, joiner, leaveVars, removalVars>>

FailResource ==
    /\ resourceAvailable /\ ~resourceFailureOccurred
    /\ resourceAvailable' = FALSE
    /\ resourceFailureOccurred' = TRUE
    /\ UNCHANGED <<historyVars, phaseVars, clockVars, retryVars,
                    crashed, crashOccurred,
                    adminVars, joiner, leaveVars, removalVars>>

RecoverResource ==
    /\ ~resourceAvailable
    /\ resourceAvailable' = TRUE
    /\ UNCHANGED <<historyVars, phaseVars, clockVars, retryVars,
                    crashed, crashOccurred, resourceFailureOccurred,
                    adminVars, joiner, leaveVars, removalVars>>

InviteLosingJoiner ==
    /\ joiner = "none" /\ phase # "settled" /\ ~removed
    /\ joiner' = "pending_losing"
    /\ UNCHANGED <<historyVars, phaseVars, clockVars, retryVars, faultVars,
                    adminVars, leaveVars, removalVars>>

RepairJoiner ==
    /\ joiner = "stranded"
    /\ joiner' = "rejoined_fresh"
    /\ UNCHANGED <<historyVars, phaseVars, clockVars, retryVars, faultVars,
                    adminVars, leaveVars, removalVars>>

RequestSelfRemove ==
    /\ ~crashed /\ ~removed /\ ~leavePending /\ ~removalOccurred
    /\ leavePending' = TRUE
    /\ selfRemoveWakeArmed' = (phase = "settled")
    /\ UNCHANGED <<historyVars, phaseVars, clockVars, retryVars, faultVars,
                    adminVars, joiner, removalVars>>

DriveSelfRemoveWake ==
    /\ ~crashed /\ resourceAvailable /\ ~removed /\ leavePending /\ selfRemoveWakeArmed
    /\ removed' = TRUE
    /\ removalOccurred' = TRUE
    /\ leavePending' = FALSE
    /\ selfRemoveWakeArmed' = FALSE
    /\ UNCHANGED <<historyVars, phaseVars, clockVars, retryVars, faultVars,
                    adminVars, joiner, supersededRemovalOccurred>>

RealizeDirectRemoval ==
    /\ ~crashed /\ resourceAvailable /\ ~removed /\ ~removalOccurred /\ phase = "collecting"
    /\ removed' = TRUE
    /\ removalOccurred' = TRUE
    /\ leavePending' = FALSE
    /\ selfRemoveWakeArmed' = FALSE
    /\ UNCHANGED <<historyVars, phaseVars, clockVars, retryVars, faultVars,
                    adminVars, joiner, supersededRemovalOccurred>>

SupersedeRemoval ==
    /\ ~crashed /\ resourceAvailable /\ removed /\ ~supersededRemovalOccurred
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
                    adminVars, joiner, leaveVars, removalOccurred>>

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
    /\ explicitRetryUsed \in BOOLEAN /\ sliceYields \in 0..MaxSliceYields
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

(* Expected-failure reachability witnesses (checked with FairRun = FALSE). *)
NoFairSettlement == ~(phase = "settled" /\ adminApplied /\ ~passParked /\ ~removed)
NoParkedPass == ~passParked
NoRemoval == ~removed
NoAdminAbandoned == ~adminAbandoned
NoBackwardClock == ~clockDiscontinuity
NoSliceYield == sliceYields = 0
NoSupersededRemoval == ~supersededRemovalOccurred
NoSelfRemoveWake == ~selfRemoveWakeArmed
=============================================================================
