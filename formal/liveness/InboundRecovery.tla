--------------------------- MODULE InboundRecovery ---------------------------
(* Bounded TLA+ model of MDK's Gen-3 inbound history recovery state machine:
   RecoveryRunner + account_recovery_epoch_gaps + (route, relay) unit/coverage
   ledger + uncover fence + bounded cooldown/parking + crash/restart.

   Models one group route with two required relays (Relays = {1, 2}):
   - Durable SQLite state:
     * unitState[r]   \in {"Active", "Cooldown", "Broken"} (account_recovery_units)
     * unitFailures[r] \in 0..MaxUnitAttempts              (consecutive failures before Broken)
     * covered[r]     \in BOOLEAN                          (account_recovery_coverage)
     * uncoverGen     \in 1..MaxUncoverGen                 (account_recovery_coverage_uncover_state)
     * gapState       \in {"Open", "Visiting", "Resolved", "Parked"} (account_recovery_epoch_gaps)
     * gapVisits      \in 0..MaxGapVisits                  (account_recovery_epoch_gaps.visits)
     * gapVisitGen    \in 0..MaxUncoverGen                 (uncoverGen when current visit opened)
     * gapBackoff     \in BOOLEAN                          (epoch-gap separate retry backoff)
     * stagedReady    \in BOOLEAN                          (releasable group staging waiting to drain)
     * receiptReleased \in BOOLEAN                         (at-most-once mid-visit released receipt)
   - Volatile in-memory runner state (cleared on Crash):
     * openAttempt[r] \in BOOLEAN                          (OpenAttempts in-flight sweep quantum)
     * attemptMark[r] \in 0..MaxUncoverGen                 (uncover generation mark captured before I/O)
     * crashed, crashOccurred, unansweredOccurred
   - Specification monitors (never enable actions; independent proof & witnesses):
     * provedAtGen[r] \in 0..MaxUncoverGen                 (uncoverGen of last genuine SweepSucceeds)
     * terminalReached \in BOOLEAN                         (latches once gapState reaches Resolved/Parked)
     * visitStartedAfterTerminal \in BOOLEAN               (latches if a visit ever starts after terminal)
     * sawProgressiveUncoverResolve, sawAllStoppedPark,
       sawStaleSweepBlockedByUncover, sawCrashDuringVisitRecovery
*)
EXTENDS Naturals, FiniteSets, TLC

CONSTANTS FairRun, RelaysEventuallyRespond

Relays == {1, 2}
MaxUnitAttempts == 2
MaxGapVisits == 2
MaxUncoverGen == 4

VARIABLES unitState, unitFailures, covered, uncoverGen,
          gapState, gapVisits, gapVisitGen, gapBackoff,
          stagedReady, receiptReleased,
          openAttempt, attemptMark,
          crashed, crashOccurred, unansweredOccurred,
          provedAtGen, terminalReached, visitStartedAfterTerminal,
          sawProgressiveUncoverResolve, sawAllStoppedPark,
          sawStaleSweepBlockedByUncover, sawCrashDuringVisitRecovery

vars == <<unitState, unitFailures, covered, uncoverGen,
          gapState, gapVisits, gapVisitGen, gapBackoff,
          stagedReady, receiptReleased,
          openAttempt, attemptMark,
          crashed, crashOccurred, unansweredOccurred,
          provedAtGen, terminalReached, visitStartedAfterTerminal,
          sawProgressiveUncoverResolve, sawAllStoppedPark,
          sawStaleSweepBlockedByUncover, sawCrashDuringVisitRecovery>>

Live == ~crashed

(* Mirrors crates/marmot-app/src/client/history_recovery/recovery_runner/epoch_gap.rs
   (`epoch_gap::advance` / visit completion):
   a visit completes once staging drained, every required relay is covered or
   has left the admission frontier (Cooldown/Broken), and either at least one
   required relay answered (covered) OR no uncovered required relay is still
   pursued (all remaining uncovered relays are Broken). *)
Answered == \E r \in Relays : covered[r]
AnyPursuedUncovered == \E r \in Relays : ~covered[r] /\ unitState[r] # "Broken"
AllFrontierReady == \A r \in Relays : covered[r] \/ unitState[r] \in {"Cooldown", "Broken"}
VisitCanFinish == ~stagedReady /\ AllFrontierReady /\ (Answered \/ ~AnyPursuedUncovered)

Init ==
    /\ unitState = [r \in Relays |-> "Active"]
    /\ unitFailures = [r \in Relays |-> 0]
    /\ covered = [r \in Relays |-> TRUE]
    /\ uncoverGen = 1
    /\ gapState = "Open"
    /\ gapVisits = 0
    /\ gapVisitGen = 0
    /\ gapBackoff = FALSE
    /\ stagedReady = FALSE
    /\ receiptReleased = FALSE
    /\ openAttempt = [r \in Relays |-> FALSE]
    /\ attemptMark = [r \in Relays |-> 0]
    /\ crashed = FALSE
    /\ crashOccurred = FALSE
    /\ unansweredOccurred = FALSE
    /\ provedAtGen = [r \in Relays |-> 1]
    /\ terminalReached = FALSE
    /\ visitStartedAfterTerminal = FALSE
    /\ sawProgressiveUncoverResolve = FALSE
    /\ sawAllStoppedPark = FALSE
    /\ sawStaleSweepBlockedByUncover = FALSE
    /\ sawCrashDuringVisitRecovery = FALSE

(* Separate durable backoff before the next bounded epoch-gap visit elapses. *)
GapBackoffExpires ==
    /\ Live
    /\ gapState = "Open"
    /\ gapBackoff
    /\ gapBackoff' = FALSE
    /\ UNCHANGED <<unitState, unitFailures, covered, uncoverGen,
                   gapState, gapVisits, gapVisitGen,
                   stagedReady, receiptReleased,
                   openAttempt, attemptMark,
                   crashed, crashOccurred, unansweredOccurred,
                   provedAtGen, terminalReached, visitStartedAfterTerminal,
                   sawProgressiveUncoverResolve, sawAllStoppedPark,
                   sawStaleSweepBlockedByUncover, sawCrashDuringVisitRecovery>>

(* Begin a bounded epoch-gap visit with progressive uncover
   (begin_recovery_epoch_gap_retry_scoped). Uncovers all required relays at the
   next monotonic uncover generation without forging coverage or clearing Broken
   unit state. *)
BeginGapVisit ==
    /\ Live
    /\ gapState = "Open"
    /\ ~gapBackoff
    /\ gapVisits < MaxGapVisits
    /\ uncoverGen < MaxUncoverGen
    /\ gapState' = "Visiting"
    /\ gapVisits' = gapVisits + 1
    /\ uncoverGen' = uncoverGen + 1
    /\ gapVisitGen' = uncoverGen + 1
    /\ covered' = [r \in Relays |-> FALSE]
    /\ visitStartedAfterTerminal' = (visitStartedAfterTerminal \/ terminalReached)
    /\ UNCHANGED <<unitState, unitFailures, gapBackoff,
                   stagedReady, receiptReleased,
                   openAttempt, attemptMark,
                   crashed, crashOccurred, unansweredOccurred,
                   provedAtGen, terminalReached,
                   sawProgressiveUncoverResolve, sawAllStoppedPark,
                   sawStaleSweepBlockedByUncover, sawCrashDuringVisitRecovery>>

(* Begin a sweep quantum for an uncovered, active (route, relay) unit
   (quantum::begin + OpenAttempts::begun), capturing the current uncover
   generation mark before relay I/O. *)
BeginSweep(r) ==
    /\ Live
    /\ ~openAttempt[r]
    /\ unitState[r] = "Active"
    /\ ~covered[r]
    /\ openAttempt' = [openAttempt EXCEPT ![r] = TRUE]
    /\ attemptMark' = [attemptMark EXCEPT ![r] = uncoverGen]
    /\ UNCHANGED <<unitState, unitFailures, covered, uncoverGen,
                   gapState, gapVisits, gapVisitGen, gapBackoff,
                   stagedReady, receiptReleased,
                   crashed, crashOccurred, unansweredOccurred,
                   provedAtGen, terminalReached, visitStartedAfterTerminal,
                   sawProgressiveUncoverResolve, sawAllStoppedPark,
                   sawStaleSweepBlockedByUncover, sawCrashDuringVisitRecovery>>

(* A sweep quantum returns genuine EOSE proof (quantum::settle Outcome::Advanced
   + record_recovery_coverage + OpenAttempts::settled).
   Coverage is certified ONLY if no uncover landed after attemptMark[r]; a stale
   sweep begun before a mid-visit uncover or released receipt leaves covered[r]
   FALSE and must be re-swept. *)
SweepSucceeds(r) ==
    /\ Live
    /\ openAttempt[r]
    /\ openAttempt' = [openAttempt EXCEPT ![r] = FALSE]
    /\ attemptMark' = [attemptMark EXCEPT ![r] = 0]
    /\ unitFailures' = [unitFailures EXCEPT ![r] = 0]
    /\ unitState' = [unitState EXCEPT ![r] = "Active"]
    /\ IF attemptMark[r] = uncoverGen
       THEN /\ covered' = [covered EXCEPT ![r] = TRUE]
            /\ provedAtGen' = [provedAtGen EXCEPT ![r] = uncoverGen]
            /\ stagedReady' = (stagedReady \/ (gapState = "Visiting"))
            /\ sawStaleSweepBlockedByUncover' = sawStaleSweepBlockedByUncover
       ELSE /\ covered' = covered
            /\ provedAtGen' = provedAtGen
            /\ stagedReady' = stagedReady
            /\ sawStaleSweepBlockedByUncover' = TRUE
    /\ UNCHANGED <<uncoverGen, gapState, gapVisits, gapVisitGen, gapBackoff,
                   receiptReleased, crashed, crashOccurred, unansweredOccurred,
                   terminalReached, visitStartedAfterTerminal,
                   sawProgressiveUncoverResolve, sawAllStoppedPark,
                   sawCrashDuringVisitRecovery>>

(* A sweep quantum fails without progress (Outcome::NoProgress in
   recovery_units::settle_unit_tx).
   NEVER certifies coverage. Increments unitFailures and moves unit to Cooldown
   or Broken (parked at MaxUnitAttempts). *)
SweepNoProgress(r) ==
    /\ Live
    /\ openAttempt[r]
    /\ LET nextFail == unitFailures[r] + 1
       IN /\ openAttempt' = [openAttempt EXCEPT ![r] = FALSE]
          /\ attemptMark' = [attemptMark EXCEPT ![r] = 0]
          /\ unitFailures' = [unitFailures EXCEPT ![r] = nextFail]
          /\ unitState' = [unitState EXCEPT ![r] =
                IF nextFail >= MaxUnitAttempts THEN "Broken" ELSE "Cooldown"]
          /\ covered' = covered
    /\ UNCHANGED <<uncoverGen, gapState, gapVisits, gapVisitGen, gapBackoff,
                   stagedReady, receiptReleased,
                   crashed, crashOccurred, unansweredOccurred,
                   provedAtGen, terminalReached, visitStartedAfterTerminal,
                   sawProgressiveUncoverResolve, sawAllStoppedPark,
                   sawStaleSweepBlockedByUncover, sawCrashDuringVisitRecovery>>

(* A sweep quantum receives a definitive refusal (Outcome::Refused in
   quantum::classify -> settle_recovery_unit_saturated -> park_tx): immediately
   parks the unit as Broken WITHOUT incrementing no_progress (unitFailures) and
   NEVER certifies coverage. *)
SweepRefused(r) ==
    /\ Live
    /\ openAttempt[r]
    /\ openAttempt' = [openAttempt EXCEPT ![r] = FALSE]
    /\ attemptMark' = [attemptMark EXCEPT ![r] = 0]
    /\ unitState' = [unitState EXCEPT ![r] = "Broken"]
    /\ covered' = covered
    /\ UNCHANGED <<unitFailures, uncoverGen, gapState, gapVisits, gapVisitGen,
                   gapBackoff, stagedReady, receiptReleased,
                   crashed, crashOccurred, unansweredOccurred,
                   provedAtGen, terminalReached, visitStartedAfterTerminal,
                   sawProgressiveUncoverResolve, sawAllStoppedPark,
                   sawStaleSweepBlockedByUncover, sawCrashDuringVisitRecovery>>

(* A sweep quantum hits Unreachable or RateLimited in
   recovery_units::settle_unit_tx: updates retry cooldown and relay health
   WITHOUT incrementing no_progress (unitFailures) and NEVER certifies
   coverage. Persistently unreachable required relays therefore remain pursued
   and keep an epoch-gap visit open until at least one relay responds or stops
   making progress (see EventualResponse). *)
SweepUnreachable(r) ==
    /\ Live
    /\ openAttempt[r]
    /\ openAttempt' = [openAttempt EXCEPT ![r] = FALSE]
    /\ attemptMark' = [attemptMark EXCEPT ![r] = 0]
    /\ unitState' = [unitState EXCEPT ![r] = "Cooldown"]
    /\ covered' = covered
    /\ UNCHANGED <<unitFailures, uncoverGen, gapState, gapVisits, gapVisitGen,
                   gapBackoff, stagedReady, receiptReleased,
                   crashed, crashOccurred, unansweredOccurred,
                   provedAtGen, terminalReached, visitStartedAfterTerminal,
                   sawProgressiveUncoverResolve, sawAllStoppedPark,
                   sawStaleSweepBlockedByUncover, sawCrashDuringVisitRecovery>>

(* Post-begin error or stop refunds an open attempt as Unanswered
   (OpenAttempts::refund_one / OpenAttempts::refund). Leaves coverage, failure
   count, and unit state unchanged; bounded once to prevent no-progress loops. *)
SweepUnanswered(r) ==
    /\ Live
    /\ openAttempt[r]
    /\ ~unansweredOccurred
    /\ openAttempt' = [openAttempt EXCEPT ![r] = FALSE]
    /\ attemptMark' = [attemptMark EXCEPT ![r] = 0]
    /\ unansweredOccurred' = TRUE
    /\ covered' = covered
    /\ UNCHANGED <<unitState, unitFailures, uncoverGen,
                   gapState, gapVisits, gapVisitGen, gapBackoff,
                   stagedReady, receiptReleased,
                   crashed, crashOccurred,
                   provedAtGen, terminalReached, visitStartedAfterTerminal,
                   sawProgressiveUncoverResolve, sawAllStoppedPark,
                   sawStaleSweepBlockedByUncover, sawCrashDuringVisitRecovery>>

(* Bounded relay/unit cooldown expires, returning the unit to Active. *)
CooldownExpires(r) ==
    /\ Live
    /\ unitState[r] = "Cooldown"
    /\ ~openAttempt[r]
    /\ unitState' = [unitState EXCEPT ![r] = "Active"]
    /\ UNCHANGED <<unitFailures, covered, uncoverGen,
                   gapState, gapVisits, gapVisitGen, gapBackoff,
                   stagedReady, receiptReleased,
                   openAttempt, attemptMark,
                   crashed, crashOccurred, unansweredOccurred,
                   provedAtGen, terminalReached, visitStartedAfterTerminal,
                   sawProgressiveUncoverResolve, sawAllStoppedPark,
                   sawStaleSweepBlockedByUncover, sawCrashDuringVisitRecovery>>

(* A released receipt arrives mid-visit (uncover_released_second_tx), bumping
   uncoverGen and invalidating coverage so any in-flight sweep begun at an older
   attemptMark cannot certify the newly uncovered second. *)
ReleaseReceiptMidVisit ==
    /\ Live
    /\ gapState = "Visiting"
    /\ ~receiptReleased
    /\ uncoverGen < MaxUncoverGen
    /\ uncoverGen' = uncoverGen + 1
    /\ covered' = [r \in Relays |-> FALSE]
    /\ receiptReleased' = TRUE
    /\ UNCHANGED <<unitState, unitFailures,
                   gapState, gapVisits, gapVisitGen, gapBackoff,
                   stagedReady, openAttempt, attemptMark,
                   crashed, crashOccurred, unansweredOccurred,
                   provedAtGen, terminalReached, visitStartedAfterTerminal,
                   sawProgressiveUncoverResolve, sawAllStoppedPark,
                   sawStaleSweepBlockedByUncover, sawCrashDuringVisitRecovery>>

(* Draining staged events admits the missing commit and advances the group past
   stalled_epoch (clear_satisfied_epoch_gaps). *)
DrainStagedResolve ==
    /\ Live
    /\ gapState = "Visiting"
    /\ stagedReady
    /\ stagedReady' = FALSE
    /\ gapState' = "Resolved"
    /\ terminalReached' = TRUE
    /\ sawProgressiveUncoverResolve' = (sawProgressiveUncoverResolve \/ (gapVisits >= 2))
    /\ UNCHANGED <<unitState, unitFailures, covered, uncoverGen,
                   gapVisits, gapVisitGen, gapBackoff,
                   receiptReleased, openAttempt, attemptMark,
                   crashed, crashOccurred, unansweredOccurred,
                   provedAtGen, visitStartedAfterTerminal,
                   sawAllStoppedPark, sawStaleSweepBlockedByUncover,
                   sawCrashDuringVisitRecovery>>

(* Draining staged events completes without advancing past stalled_epoch yet. *)
DrainStagedStillStalled ==
    /\ Live
    /\ gapState = "Visiting"
    /\ stagedReady
    /\ stagedReady' = FALSE
    /\ UNCHANGED <<unitState, unitFailures, covered, uncoverGen,
                   gapState, gapVisits, gapVisitGen, gapBackoff,
                   receiptReleased, openAttempt, attemptMark,
                   crashed, crashOccurred, unansweredOccurred,
                   provedAtGen, terminalReached, visitStartedAfterTerminal,
                   sawProgressiveUncoverResolve, sawAllStoppedPark,
                   sawStaleSweepBlockedByUncover, sawCrashDuringVisitRecovery>>

(* Finish an in-progress epoch-gap visit once staging drained, every required
   relay is covered or off the frontier, and either >=1 relay answered or all
   uncovered relays stopped pursuing (Broken). Exhausted visits park visibly;
   earlier visits enter separate durable backoff before progressive uncover. *)
FinishGapVisit ==
    /\ Live
    /\ gapState = "Visiting"
    /\ VisitCanFinish
    /\ IF gapVisits >= MaxGapVisits
       THEN /\ gapState' = "Parked"
            /\ gapBackoff' = FALSE
            /\ terminalReached' = TRUE
            /\ sawAllStoppedPark' = (sawAllStoppedPark \/ (~Answered /\ ~AnyPursuedUncovered))
       ELSE /\ gapState' = "Open"
            /\ gapBackoff' = TRUE
            /\ terminalReached' = terminalReached
            /\ sawAllStoppedPark' = sawAllStoppedPark
    /\ UNCHANGED <<unitState, unitFailures, covered, uncoverGen,
                   gapVisits, gapVisitGen, stagedReady, receiptReleased,
                   openAttempt, attemptMark,
                   crashed, crashOccurred, unansweredOccurred,
                   provedAtGen, visitStartedAfterTerminal,
                   sawProgressiveUncoverResolve, sawStaleSweepBlockedByUncover,
                   sawCrashDuringVisitRecovery>>

(* Process crash (at most once): drops volatile OpenAttempts / in-flight sweep
   marks while preserving all durable SQLite unit, coverage, and epoch-gap rows. *)
Crash ==
    /\ Live
    /\ ~crashOccurred
    /\ gapState \in {"Open", "Visiting"}
    /\ crashed' = TRUE
    /\ crashOccurred' = TRUE
    /\ openAttempt' = [r \in Relays |-> FALSE]
    /\ attemptMark' = [r \in Relays |-> 0]
    /\ sawCrashDuringVisitRecovery' =
        (sawCrashDuringVisitRecovery \/ (gapState = "Visiting" /\ \E r \in Relays : openAttempt[r]))
    /\ UNCHANGED <<unitState, unitFailures, covered, uncoverGen,
                   gapState, gapVisits, gapVisitGen, gapBackoff,
                   stagedReady, receiptReleased, unansweredOccurred,
                   provedAtGen, terminalReached, visitStartedAfterTerminal,
                   sawProgressiveUncoverResolve, sawAllStoppedPark,
                   sawStaleSweepBlockedByUncover>>

(* Process restarts and resumes from durable SQLite state. *)
Restart ==
    /\ crashed
    /\ crashed' = FALSE
    /\ UNCHANGED <<unitState, unitFailures, covered, uncoverGen,
                   gapState, gapVisits, gapVisitGen, gapBackoff,
                   stagedReady, receiptReleased,
                   openAttempt, attemptMark,
                   crashOccurred, unansweredOccurred,
                   provedAtGen, terminalReached, visitStartedAfterTerminal,
                   sawProgressiveUncoverResolve, sawAllStoppedPark,
                   sawStaleSweepBlockedByUncover, sawCrashDuringVisitRecovery>>

Next ==
    \/ GapBackoffExpires
    \/ BeginGapVisit
    \/ ReleaseReceiptMidVisit
    \/ DrainStagedResolve
    \/ DrainStagedStillStalled
    \/ FinishGapVisit
    \/ Crash
    \/ Restart
    \/ \E r \in Relays :
        \/ BeginSweep(r)
        \/ SweepSucceeds(r)
        \/ SweepNoProgress(r)
        \/ SweepRefused(r)
        \/ SweepUnreachable(r)
        \/ SweepUnanswered(r)
        \/ CooldownExpires(r)

(* Local scheduling fairness: timers expire, crashed processes restart, and
   every begun sweep quantum settles via some outcome (including Unreachable). *)
Fairness ==
    /\ WF_vars(Restart)
    /\ WF_vars(GapBackoffExpires)
    /\ WF_vars(BeginGapVisit)
    /\ WF_vars(DrainStagedResolve \/ DrainStagedStillStalled)
    /\ WF_vars(FinishGapVisit)
    /\ \A r \in Relays :
        /\ WF_vars(CooldownExpires(r))
        /\ WF_vars(BeginSweep(r))
        /\ WF_vars(SweepSucceeds(r) \/ SweepNoProgress(r) \/ SweepRefused(r) \/ SweepUnreachable(r))

(* Network eventual-response assumption: a repeatedly attempted relay does not
   stay persistently Unreachable / RateLimited forever — it eventually yields
   either genuine EOSE proof (SweepSucceeds), a no-progress verdict
   (SweepNoProgress), or a definitive refusal (SweepRefused). Required for
   GapEventuallyResolvesOrParks and UnitsEventuallySettleAfterVisit; NOT
   required for safety, crash recovery, or OpenAttemptsEventuallySettleOrCrash. *)
EventualResponse ==
    \A r \in Relays : SF_vars(SweepSucceeds(r) \/ SweepNoProgress(r) \/ SweepRefused(r))

Spec ==
    /\ Init
    /\ [][Next]_vars
    /\ (FairRun => Fairness)
    /\ (RelaysEventuallyRespond => EventualResponse)

(* ---- Safety invariants ---- *)

TypeOK ==
    /\ unitState \in [Relays -> {"Active", "Cooldown", "Broken"}]
    /\ unitFailures \in [Relays -> 0..MaxUnitAttempts]
    /\ covered \in [Relays -> BOOLEAN]
    /\ uncoverGen \in 1..MaxUncoverGen
    /\ gapState \in {"Open", "Visiting", "Resolved", "Parked"}
    /\ gapVisits \in 0..MaxGapVisits
    /\ gapVisitGen \in 0..MaxUncoverGen
    /\ gapVisitGen <= uncoverGen
    /\ gapBackoff \in BOOLEAN
    /\ stagedReady \in BOOLEAN
    /\ receiptReleased \in BOOLEAN
    /\ openAttempt \in [Relays -> BOOLEAN]
    /\ attemptMark \in [Relays -> 0..MaxUncoverGen]
    /\ crashed \in BOOLEAN
    /\ crashOccurred \in BOOLEAN
    /\ unansweredOccurred \in BOOLEAN
    /\ provedAtGen \in [Relays -> 0..MaxUncoverGen]
    /\ terminalReached \in BOOLEAN
    /\ visitStartedAfterTerminal \in BOOLEAN
    /\ sawProgressiveUncoverResolve \in BOOLEAN
    /\ sawAllStoppedPark \in BOOLEAN
    /\ sawStaleSweepBlockedByUncover \in BOOLEAN
    /\ sawCrashDuringVisitRecovery \in BOOLEAN
    /\ \A r \in Relays :
        /\ provedAtGen[r] <= uncoverGen
        /\ openAttempt[r] => (attemptMark[r] >= 1 /\ attemptMark[r] <= uncoverGen)
        /\ ~openAttempt[r] => attemptMark[r] = 0

(* Coverage is never certified without a genuine SweepSucceeds at the current
   uncover generation: failed sweeps, unanswered refunds, and stale sweeps begun
   before an uncover/released receipt can never certify coverage. *)
NoFalseCertification ==
    \A r \in Relays : covered[r] => (provedAtGen[r] = uncoverGen /\ provedAtGen[r] > 0)

(* Epoch-gap visits stay strictly within MaxGapVisits and only park at budget. *)
BoundedGapVisits ==
    /\ gapVisits <= MaxGapVisits
    /\ (gapState = "Visiting" => gapVisits >= 1)
    /\ (gapState = "Parked" => gapVisits = MaxGapVisits)

(* Once an epoch gap resolves or parks visibly, no further automatic visit
   starts and no epoch-gap backoff remains armed. *)
NoVisitAfterTerminal ==
    /\ ~visitStartedAfterTerminal
    /\ (gapState \in {"Resolved", "Parked"} => ~gapBackoff)

(* Per-unit no-progress failures stay strictly bounded and park the unit as
   Broken at cap; a unit may also park as Broken earlier via SweepRefused with
   unitFailures < MaxUnitAttempts. *)
BoundedUnitFailures ==
    \A r \in Relays :
        /\ unitFailures[r] <= MaxUnitAttempts
        /\ (unitFailures[r] = MaxUnitAttempts => unitState[r] = "Broken")

(* Volatile open attempts exist only while live and on an Active unit. *)
OpenAttemptImpliesActiveAndLive ==
    \A r \in Relays : openAttempt[r] => (~crashed /\ unitState[r] = "Active")

(* ---- Temporal liveness properties ---- *)

GapEventuallyResolvesOrParks ==
    <>(gapState \in {"Resolved", "Parked"})

UnitsEventuallySettleAfterVisit ==
    \A r \in Relays :
        []((~covered[r] /\ unitState[r] # "Broken") => <>(covered[r] \/ unitState[r] = "Broken"))

OpenAttemptsEventuallySettleOrCrash ==
    \A r \in Relays : [](openAttempt[r] => <>~openAttempt[r])

CrashEventuallyRecovers ==
    [](crashed => <>~crashed)

(* ---- Reachability witnesses (negated invariants; must be violated by TLC) ---- *)

NoProgressiveUncoverResolve == ~sawProgressiveUncoverResolve

NoAllStoppedPark == ~sawAllStoppedPark

NoStaleSweepBlockedByUncover == ~sawStaleSweepBlockedByUncover

NoCrashDuringVisitRecovery ==
    ~(sawCrashDuringVisitRecovery /\ gapState \in {"Resolved", "Parked"})

NoRefusalPark ==
    \A r \in Relays : ~(unitState[r] = "Broken" /\ unitFailures[r] = 0)

=============================================================================
