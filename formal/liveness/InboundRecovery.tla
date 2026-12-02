--------------------------- MODULE InboundRecovery ---------------------------
(* Bounded TLA+ model of MDK's Gen-3 inbound history recovery state machine:
   RecoveryRunner + account_recovery_epoch_gaps + (route, relay) unit/coverage
   ledger with 2-band progressive visit widening (`recent` vs `deep`) +
   rejoin copy-floor retirement (`BeforeThisCopy`) + uncover fence + bounded
   cooldown/parking + crash/restart.

   Models one group's active route with two required relays (`Relays = {1, 2}`):
   - Durable SQLite state:
     * unitState[r]     \in {"Active", "Cooldown", "Broken"} (account_recovery_units)
     * unitFailures[r]  \in 0..MaxUnitAttempts              (consecutive failures before Broken)
     * covered[r][b]    \in BOOLEAN                         (account_recovery_coverage for b \in {"recent", "deep"})
     * uncoverGen       \in 1..MaxUncoverGen                (account_recovery_coverage_uncover_state)
     * bandUncoverGen[b] \in 1..MaxUncoverGen               (latest uncoverGen touching band b)
     * gapState         \in {"Open", "Visiting", "Resolved", "Parked"} (account_recovery_epoch_gaps)
     * gapVisits        \in 0..MaxGapVisits                 (account_recovery_epoch_gaps.visits)
     * gapVisitGen      \in 0..MaxUncoverGen                (uncoverGen when current visit opened)
     * gapBackoff       \in BOOLEAN                         (epoch-gap separate retry backoff)
     * finalWaitExpired \in BOOLEAN                         (turn.now >= visit_until_seconds + backoff_cap_seconds on final visit)
     * stagedReady      \in BOOLEAN                         (releasable group staging waiting to drain)
     * receiptReleased  \in BOOLEAN                         (at-most-once mid-visit released receipt)
   - Volatile in-memory runner state (cleared on Crash):
     * openAttempt[r]   \in BOOLEAN                         (OpenAttempts in-flight sweep quantum)
     * attemptBand[r]   \in {"none", "recent", "deep"}      (band targeted by openAttempt[r])
     * attemptMark[r]   \in 0..MaxUncoverGen                (uncover generation mark captured before I/O)
     * crashed, crashOccurred, unansweredOccurred
   - Specification monitors (never enable actions; independent proof & witnesses):
     * provedAtGen[r][b] \in 0..MaxUncoverGen               (bandUncoverGen of last genuine SweepSucceeds)
     * terminalReached, visitStartedAfterTerminal
     * parkedWithActiveUncovered, parkedWithCooldownUncovered
     * sawProgressiveUncoverResolve, sawAllStoppedPark,
       sawStaleSweepBlockedByUncover, sawCrashDuringVisitRecovery,
       sawNonFinalCooldownAdvance, sawFinalWaitExpiredPark
*)
EXTENDS Naturals, FiniteSets, TLC

CONSTANTS FairRun, RelaysEventuallyRespond, RejoinFloor, TrackWitnesses

Relays == {1, 2}
Bands == {"recent", "deep"}
NonRetiredBands == IF RejoinFloor THEN {"recent"} ELSE {"recent", "deep"}
MaxUnitAttempts == 2
MaxGapVisits == 2
MaxUncoverGen == 4

VARIABLES unitState, unitFailures, covered, uncoverGen, bandUncoverGen,
          gapState, gapVisits, gapVisitGen, gapBackoff, finalWaitExpired,
          stagedReady, receiptReleased,
          openAttempt, attemptBand, attemptMark,
          crashed, crashOccurred, unansweredOccurred,
          provedAtGen, terminalReached, visitStartedAfterTerminal,
          parkedWithActiveUncovered, parkedWithCooldownUncovered,
          sawProgressiveUncoverResolve, sawAllStoppedPark,
          sawStaleSweepBlockedByUncover, sawCrashDuringVisitRecovery,
          sawNonFinalCooldownAdvance, sawFinalWaitExpiredPark

vars == <<unitState, unitFailures, covered, uncoverGen, bandUncoverGen,
          gapState, gapVisits, gapVisitGen, gapBackoff, finalWaitExpired,
          stagedReady, receiptReleased,
          openAttempt, attemptBand, attemptMark,
          crashed, crashOccurred, unansweredOccurred,
          provedAtGen, terminalReached, visitStartedAfterTerminal,
          parkedWithActiveUncovered, parkedWithCooldownUncovered,
          sawProgressiveUncoverResolve, sawAllStoppedPark,
          sawStaleSweepBlockedByUncover, sawCrashDuringVisitRecovery,
          sawNonFinalCooldownAdvance, sawFinalWaitExpiredPark>>

Live == ~crashed

(* Mirrors `epoch_gap_visit_floor` (`recovery_coverage.rs:53-78`) clamped by
   `copy_floor` (`epoch_gap.rs:117-122`, `begin_recovery_epoch_gap_retry_scoped`
   with `CopyFloorReason::Clamp`):
   - Visit 1 reopens only `recent` (24h lookback; older `deep` proof stays intact).
   - Visit 2 (final bounded visit before exhaustion) widens to `recent \cup deep`
     (mirroring 72h -> 7d -> full route goal), UNLESS `RejoinFloor` holds, in
     which case `deep` is retired (`BeforeThisCopy`) and clamped out. *)
BandsForVisit(v) ==
    IF v <= 1 \/ RejoinFloor THEN {"recent"} ELSE {"recent", "deep"}

CurrentVisitBands == BandsForVisit(gapVisits)

(* True iff relay `r` currently covers every band required by the active visit. *)
VisitWindowCovered(r) == \A b \in CurrentVisitBands : covered[r][b]

(* True iff relay `r` currently covers every non-retired band. *)
AllNonRetiredCovered(r) == \A b \in NonRetiredBands : covered[r][b]

(* Oldest-first sweep selection (`select.rs:924`): when both `deep` and `recent`
   are owed on `r`, sweep `deep` first, then `recent`. *)
SweepableBands == NonRetiredBands
RelayOwesSweep(r) == \E b \in SweepableBands : ~covered[r][b]
OldestOwedBand(r) ==
    IF ("deep" \in SweepableBands /\ ~covered[r]["deep"])
    THEN "deep"
    ELSE "recent"

(* True iff relay `r` genuinely proved every non-retired band DURING the current
   visit (`provedAtGen[r][b] >= gapVisitGen`), not merely stale pre-gap proof. *)
ProvedFullNonRetiredWindow(r) ==
    \A b \in NonRetiredBands :
        /\ covered[r][b]
        /\ provedAtGen[r][b] >= gapVisitGen
        /\ provedAtGen[r][b] > 0

(* Mirrors `epoch_gap::advance` (`epoch_gap.rs:115-193`):
   a visit completes once staging drained, every required relay on the active
   route either covers the visit's non-retired window or has left the admission
   frontier (`Cooldown` / `Broken`), AND:
   - on non-final visits (`gapVisits < MaxGapVisits`), either at least one
     required relay answered (`VisitWindowCovered`) OR no uncovered required
     relay is still pursued (`Broken`), so healthy relays keep widening during
     a sibling's transient cooldown;
   - on the final exhausting visit (`gapVisits >= MaxGapVisits`), while the
     durable `backoff_cap_seconds` wait (`~finalWaitExpired`) has not elapsed,
     no uncovered required relay is still pursued (`~AnyPursuedUncovered`), so
     a transient sibling `Cooldown` never parks `NeedsDeepRepair` prematurely;
     once `finalWaitExpired` elapses, an answered final visit (`Answered`)
     parks cleanly so a permanently dead sibling relay cannot wedge the group
     indefinitely (while an all-offline device with `~Answered /\ AnyPursuedUncovered`
     still never parks falsely, and an all-`Broken` group still parks). *)
IsFinalVisit == gapVisits >= MaxGapVisits
WaitForSiblings == IsFinalVisit /\ ~finalWaitExpired
Answered == \E r \in Relays : VisitWindowCovered(r)
AnyPursuedUncovered == \E r \in Relays : ~VisitWindowCovered(r) /\ unitState[r] # "Broken"
AllFrontierReady == \A r \in Relays : VisitWindowCovered(r) \/ unitState[r] \in {"Cooldown", "Broken"}
VisitCanFinish ==
    /\ ~stagedReady
    /\ AllFrontierReady
    /\ (~AnyPursuedUncovered \/ (Answered /\ ~WaitForSiblings))

Init ==
    /\ unitState = [r \in Relays |-> "Active"]
    /\ unitFailures = [r \in Relays |-> 0]
    /\ covered = [r \in Relays |-> [b \in Bands |-> (b \in NonRetiredBands)]]
    /\ uncoverGen = 1
    /\ bandUncoverGen = [b \in Bands |-> 1]
    /\ gapState = "Open"
    /\ gapVisits = 0
    /\ gapVisitGen = 0
    /\ gapBackoff = FALSE
    /\ finalWaitExpired = FALSE
    /\ stagedReady = FALSE
    /\ receiptReleased = FALSE
    /\ openAttempt = [r \in Relays |-> FALSE]
    /\ attemptBand = [r \in Relays |-> "none"]
    /\ attemptMark = [r \in Relays |-> 0]
    /\ crashed = FALSE
    /\ crashOccurred = FALSE
    /\ unansweredOccurred = FALSE
    /\ provedAtGen = [r \in Relays |-> [b \in Bands |-> IF b \in NonRetiredBands THEN 1 ELSE 0]]
    /\ terminalReached = FALSE
    /\ visitStartedAfterTerminal = FALSE
    /\ parkedWithActiveUncovered = FALSE
    /\ parkedWithCooldownUncovered = FALSE
    /\ sawProgressiveUncoverResolve = FALSE
    /\ sawAllStoppedPark = FALSE
    /\ sawStaleSweepBlockedByUncover = FALSE
    /\ sawCrashDuringVisitRecovery = FALSE
    /\ sawNonFinalCooldownAdvance = FALSE
    /\ sawFinalWaitExpiredPark = FALSE

(* Separate durable backoff before the next bounded epoch-gap visit elapses. *)
GapBackoffExpires ==
    /\ Live
    /\ gapState = "Open"
    /\ gapBackoff
    /\ gapBackoff' = FALSE
    /\ UNCHANGED <<unitState, unitFailures, covered, uncoverGen, bandUncoverGen,
                   gapState, gapVisits, gapVisitGen, finalWaitExpired,
                   stagedReady, receiptReleased,
                   openAttempt, attemptBand, attemptMark,
                   crashed, crashOccurred, unansweredOccurred,
                   provedAtGen, terminalReached, visitStartedAfterTerminal,
                   parkedWithActiveUncovered, parkedWithCooldownUncovered,
                   sawProgressiveUncoverResolve, sawAllStoppedPark,
                   sawStaleSweepBlockedByUncover, sawCrashDuringVisitRecovery,
                   sawNonFinalCooldownAdvance, sawFinalWaitExpiredPark>>

(* Begin a bounded epoch-gap visit with progressive uncover
   (`epoch_gap_visit_floor` + `begin_recovery_epoch_gap_retry_scoped` with
   `CopyFloorReason::Clamp`). Visit 1 uncovers `recent`; Visit 2 widens to
   `recent \cup deep` unless `RejoinFloor` clamps `deep` as `BeforeThisCopy`. *)
BeginGapVisit ==
    /\ Live
    /\ gapState = "Open"
    /\ ~gapBackoff
    /\ gapVisits < MaxGapVisits
    /\ uncoverGen < MaxUncoverGen
    /\ LET nextVisits == gapVisits + 1
           nextGen == uncoverGen + 1
           uncoveredBands == BandsForVisit(nextVisits)
       IN /\ gapState' = "Visiting"
          /\ gapVisits' = nextVisits
          /\ uncoverGen' = nextGen
          /\ gapVisitGen' = nextGen
          /\ finalWaitExpired' = FALSE
          /\ bandUncoverGen' =
                [b \in Bands |-> IF b \in uncoveredBands THEN nextGen ELSE bandUncoverGen[b]]
          /\ covered' =
                [r \in Relays |->
                    [b \in Bands |-> IF b \in uncoveredBands THEN FALSE ELSE covered[r][b]]]
          /\ provedAtGen' =
                [r \in Relays |->
                    [b \in Bands |-> IF b \in uncoveredBands THEN 0 ELSE provedAtGen[r][b]]]
          /\ visitStartedAfterTerminal' = (visitStartedAfterTerminal \/ terminalReached)
    /\ UNCHANGED <<unitState, unitFailures, gapBackoff,
                   stagedReady, receiptReleased,
                   openAttempt, attemptBand, attemptMark,
                   crashed, crashOccurred, unansweredOccurred,
                   terminalReached,
                   parkedWithActiveUncovered, parkedWithCooldownUncovered,
                   sawProgressiveUncoverResolve, sawAllStoppedPark,
                   sawStaleSweepBlockedByUncover, sawCrashDuringVisitRecovery,
                   sawNonFinalCooldownAdvance, sawFinalWaitExpiredPark>>

(* Durable final-visit sibling-wait deadline elapses
   (`turn.now >= gap.visit_until_seconds + policy.unit.backoff_cap_seconds` in
   `epoch_gap.rs`): once elapsed, an answered final visit is no longer held open
   by a permanently unreachable sibling relay. *)
FinalVisitWaitExpires ==
    /\ Live
    /\ gapState = "Visiting"
    /\ IsFinalVisit
    /\ ~finalWaitExpired
    /\ finalWaitExpired' = TRUE
    /\ UNCHANGED <<unitState, unitFailures, covered, uncoverGen, bandUncoverGen,
                   gapState, gapVisits, gapVisitGen, gapBackoff,
                   stagedReady, receiptReleased,
                   openAttempt, attemptBand, attemptMark,
                   crashed, crashOccurred, unansweredOccurred,
                   provedAtGen, terminalReached, visitStartedAfterTerminal,
                   parkedWithActiveUncovered, parkedWithCooldownUncovered,
                   sawProgressiveUncoverResolve, sawAllStoppedPark,
                   sawStaleSweepBlockedByUncover, sawCrashDuringVisitRecovery,
                   sawNonFinalCooldownAdvance, sawFinalWaitExpiredPark>>

(* Begin a sweep quantum for an uncovered, active `(route, relay)` unit
   (`quantum::begin` + `OpenAttempts::begun`), targeting the oldest owed
   non-retired band and capturing the current uncover generation mark before I/O. *)
BeginSweep(r) ==
    /\ Live
    /\ ~openAttempt[r]
    /\ unitState[r] = "Active"
    /\ RelayOwesSweep(r)
    /\ openAttempt' = [openAttempt EXCEPT ![r] = TRUE]
    /\ attemptBand' = [attemptBand EXCEPT ![r] = OldestOwedBand(r)]
    /\ attemptMark' = [attemptMark EXCEPT ![r] = uncoverGen]
    /\ UNCHANGED <<unitState, unitFailures, covered, uncoverGen, bandUncoverGen,
                   gapState, gapVisits, gapVisitGen, gapBackoff, finalWaitExpired,
                   stagedReady, receiptReleased,
                   crashed, crashOccurred, unansweredOccurred,
                   provedAtGen, terminalReached, visitStartedAfterTerminal,
                   parkedWithActiveUncovered, parkedWithCooldownUncovered,
                   sawProgressiveUncoverResolve, sawAllStoppedPark,
                   sawStaleSweepBlockedByUncover, sawCrashDuringVisitRecovery,
                   sawNonFinalCooldownAdvance, sawFinalWaitExpiredPark>>

(* A sweep quantum returns genuine EOSE proof (`quantum::settle Outcome::Advanced`
   + `record_recovery_coverage` + `OpenAttempts::settled`).
   Coverage for `b = attemptBand[r]` is certified ONLY if no uncover touched
   band `b` after `attemptMark[r]` (`attemptMark[r] >= bandUncoverGen[b]`). *)
SweepSucceeds(r) ==
    /\ Live
    /\ openAttempt[r]
    /\ LET b == attemptBand[r]
       IN /\ openAttempt' = [openAttempt EXCEPT ![r] = FALSE]
          /\ attemptBand' = [attemptBand EXCEPT ![r] = "none"]
          /\ attemptMark' = [attemptMark EXCEPT ![r] = 0]
          /\ unitFailures' = [unitFailures EXCEPT ![r] = 0]
          /\ unitState' = [unitState EXCEPT ![r] = "Active"]
          /\ IF attemptMark[r] >= bandUncoverGen[b]
             THEN /\ covered' = [covered EXCEPT ![r][b] = TRUE]
                  /\ provedAtGen' = [provedAtGen EXCEPT ![r][b] = bandUncoverGen[b]]
                  /\ stagedReady' = (stagedReady \/ (gapState = "Visiting"))
                  /\ sawStaleSweepBlockedByUncover' = sawStaleSweepBlockedByUncover
             ELSE /\ covered' = covered
                  /\ provedAtGen' = provedAtGen
                  /\ stagedReady' = stagedReady
                  /\ sawStaleSweepBlockedByUncover' =
                        (sawStaleSweepBlockedByUncover \/ TrackWitnesses)
    /\ UNCHANGED <<uncoverGen, bandUncoverGen,
                   gapState, gapVisits, gapVisitGen, gapBackoff, finalWaitExpired,
                   receiptReleased, crashed, crashOccurred, unansweredOccurred,
                   terminalReached, visitStartedAfterTerminal,
                   parkedWithActiveUncovered, parkedWithCooldownUncovered,
                   sawProgressiveUncoverResolve, sawAllStoppedPark,
                   sawCrashDuringVisitRecovery, sawNonFinalCooldownAdvance,
                   sawFinalWaitExpiredPark>>

(* A sweep quantum fails without progress (`Outcome::NoProgress` in
   `recovery_units::settle_unit_tx`). NEVER certifies coverage. *)
SweepNoProgress(r) ==
    /\ Live
    /\ openAttempt[r]
    /\ LET nextFail == unitFailures[r] + 1
       IN /\ openAttempt' = [openAttempt EXCEPT ![r] = FALSE]
          /\ attemptBand' = [attemptBand EXCEPT ![r] = "none"]
          /\ attemptMark' = [attemptMark EXCEPT ![r] = 0]
          /\ unitFailures' = [unitFailures EXCEPT ![r] = nextFail]
          /\ unitState' = [unitState EXCEPT ![r] =
                IF nextFail >= MaxUnitAttempts THEN "Broken" ELSE "Cooldown"]
          /\ covered' = covered
    /\ UNCHANGED <<uncoverGen, bandUncoverGen,
                   gapState, gapVisits, gapVisitGen, gapBackoff, finalWaitExpired,
                   stagedReady, receiptReleased,
                   crashed, crashOccurred, unansweredOccurred,
                   provedAtGen, terminalReached, visitStartedAfterTerminal,
                   parkedWithActiveUncovered, parkedWithCooldownUncovered,
                   sawProgressiveUncoverResolve, sawAllStoppedPark,
                   sawStaleSweepBlockedByUncover, sawCrashDuringVisitRecovery,
                   sawNonFinalCooldownAdvance, sawFinalWaitExpiredPark>>

(* A sweep quantum receives a definitive refusal (`Outcome::Refused`):
   immediately parks the unit as `Broken` WITHOUT incrementing `unitFailures`
   and NEVER certifies coverage. *)
SweepRefused(r) ==
    /\ Live
    /\ openAttempt[r]
    /\ openAttempt' = [openAttempt EXCEPT ![r] = FALSE]
    /\ attemptBand' = [attemptBand EXCEPT ![r] = "none"]
    /\ attemptMark' = [attemptMark EXCEPT ![r] = 0]
    /\ unitState' = [unitState EXCEPT ![r] = "Broken"]
    /\ covered' = covered
    /\ UNCHANGED <<unitFailures, uncoverGen, bandUncoverGen,
                   gapState, gapVisits, gapVisitGen,
                   gapBackoff, finalWaitExpired, stagedReady, receiptReleased,
                   crashed, crashOccurred, unansweredOccurred,
                   provedAtGen, terminalReached, visitStartedAfterTerminal,
                   parkedWithActiveUncovered, parkedWithCooldownUncovered,
                   sawProgressiveUncoverResolve, sawAllStoppedPark,
                   sawStaleSweepBlockedByUncover, sawCrashDuringVisitRecovery,
                   sawNonFinalCooldownAdvance, sawFinalWaitExpiredPark>>

(* A sweep quantum hits `Unreachable` or `RateLimited`: moves unit to `Cooldown`
   WITHOUT incrementing `unitFailures` and NEVER certifies coverage. *)
SweepUnreachable(r) ==
    /\ Live
    /\ openAttempt[r]
    /\ openAttempt' = [openAttempt EXCEPT ![r] = FALSE]
    /\ attemptBand' = [attemptBand EXCEPT ![r] = "none"]
    /\ attemptMark' = [attemptMark EXCEPT ![r] = 0]
    /\ unitState' = [unitState EXCEPT ![r] = "Cooldown"]
    /\ covered' = covered
    /\ UNCHANGED <<unitFailures, uncoverGen, bandUncoverGen,
                   gapState, gapVisits, gapVisitGen, gapBackoff, finalWaitExpired,
                   stagedReady, receiptReleased,
                   crashed, crashOccurred, unansweredOccurred,
                   provedAtGen, terminalReached, visitStartedAfterTerminal,
                   parkedWithActiveUncovered, parkedWithCooldownUncovered,
                   sawProgressiveUncoverResolve, sawAllStoppedPark,
                   sawStaleSweepBlockedByUncover, sawCrashDuringVisitRecovery,
                   sawNonFinalCooldownAdvance, sawFinalWaitExpiredPark>>

(* Post-begin error or preemption refunds an open attempt as `Unanswered`
   (`OpenAttempts::refund_one` / `refund`). Bounded once. *)
SweepUnanswered(r) ==
    /\ Live
    /\ openAttempt[r]
    /\ ~unansweredOccurred
    /\ openAttempt' = [openAttempt EXCEPT ![r] = FALSE]
    /\ attemptBand' = [attemptBand EXCEPT ![r] = "none"]
    /\ attemptMark' = [attemptMark EXCEPT ![r] = 0]
    /\ unansweredOccurred' = TRUE
    /\ covered' = covered
    /\ UNCHANGED <<unitState, unitFailures, uncoverGen, bandUncoverGen,
                   gapState, gapVisits, gapVisitGen, gapBackoff, finalWaitExpired,
                   stagedReady, receiptReleased,
                   crashed, crashOccurred,
                   provedAtGen, terminalReached, visitStartedAfterTerminal,
                   parkedWithActiveUncovered, parkedWithCooldownUncovered,
                   sawProgressiveUncoverResolve, sawAllStoppedPark,
                   sawStaleSweepBlockedByUncover, sawCrashDuringVisitRecovery,
                   sawNonFinalCooldownAdvance, sawFinalWaitExpiredPark>>

(* Bounded relay/unit cooldown expires, returning the unit to `Active`. *)
CooldownExpires(r) ==
    /\ Live
    /\ unitState[r] = "Cooldown"
    /\ ~openAttempt[r]
    /\ unitState' = [unitState EXCEPT ![r] = "Active"]
    /\ UNCHANGED <<unitFailures, covered, uncoverGen, bandUncoverGen,
                   gapState, gapVisits, gapVisitGen, gapBackoff, finalWaitExpired,
                   stagedReady, receiptReleased,
                   openAttempt, attemptBand, attemptMark,
                   crashed, crashOccurred, unansweredOccurred,
                   provedAtGen, terminalReached, visitStartedAfterTerminal,
                   parkedWithActiveUncovered, parkedWithCooldownUncovered,
                   sawProgressiveUncoverResolve, sawAllStoppedPark,
                   sawStaleSweepBlockedByUncover, sawCrashDuringVisitRecovery,
                   sawNonFinalCooldownAdvance, sawFinalWaitExpiredPark>>

(* A released receipt arrives mid-visit (`uncover_released_second_tx`) on any
   non-retired band `b`, bumping `uncoverGen` and `bandUncoverGen[b]` and
   invalidating `b`'s coverage so any in-flight sweep of `b` begun at an older
   `attemptMark` cannot certify the newly uncovered second (exercising the
   stale-sweep fence on both `"recent"` and `"deep"`). *)
ReleaseReceiptMidVisit ==
    /\ Live
    /\ gapState = "Visiting"
    /\ ~receiptReleased
    /\ uncoverGen < MaxUncoverGen
    /\ \E b \in NonRetiredBands :
        LET nextGen == uncoverGen + 1
        IN /\ uncoverGen' = nextGen
           /\ bandUncoverGen' = [bandUncoverGen EXCEPT ![b] = nextGen]
           /\ covered' = [r \in Relays |-> [covered[r] EXCEPT ![b] = FALSE]]
           /\ provedAtGen' = [r \in Relays |-> [provedAtGen[r] EXCEPT ![b] = 0]]
           /\ receiptReleased' = TRUE
    /\ UNCHANGED <<unitState, unitFailures,
                   gapState, gapVisits, gapVisitGen, gapBackoff, finalWaitExpired,
                   stagedReady, openAttempt, attemptBand, attemptMark,
                   crashed, crashOccurred, unansweredOccurred,
                   terminalReached, visitStartedAfterTerminal,
                   parkedWithActiveUncovered, parkedWithCooldownUncovered,
                   sawProgressiveUncoverResolve, sawAllStoppedPark,
                   sawStaleSweepBlockedByUncover, sawCrashDuringVisitRecovery,
                   sawNonFinalCooldownAdvance, sawFinalWaitExpiredPark>>

(* Draining staged events admits the missing commit and advances the group past
   `stalled_epoch` (`clear_satisfied_epoch_gaps`). *)
DrainStagedResolve ==
    /\ Live
    /\ gapState = "Visiting"
    /\ stagedReady
    /\ stagedReady' = FALSE
    /\ gapState' = "Resolved"
    /\ terminalReached' = TRUE
    /\ sawProgressiveUncoverResolve' =
        IF TrackWitnesses THEN (sawProgressiveUncoverResolve \/ (gapVisits >= 2)) ELSE FALSE
    /\ UNCHANGED <<unitState, unitFailures, covered, uncoverGen, bandUncoverGen,
                   gapVisits, gapVisitGen, gapBackoff, finalWaitExpired,
                   receiptReleased, openAttempt, attemptBand, attemptMark,
                   crashed, crashOccurred, unansweredOccurred,
                   provedAtGen, visitStartedAfterTerminal,
                   parkedWithActiveUncovered, parkedWithCooldownUncovered,
                   sawAllStoppedPark, sawStaleSweepBlockedByUncover,
                   sawCrashDuringVisitRecovery, sawNonFinalCooldownAdvance,
                   sawFinalWaitExpiredPark>>

(* Draining staged events completes without advancing past `stalled_epoch` yet. *)
DrainStagedStillStalled ==
    /\ Live
    /\ gapState = "Visiting"
    /\ stagedReady
    /\ stagedReady' = FALSE
    /\ UNCHANGED <<unitState, unitFailures, covered, uncoverGen, bandUncoverGen,
                   gapState, gapVisits, gapVisitGen, gapBackoff, finalWaitExpired,
                   receiptReleased, openAttempt, attemptBand, attemptMark,
                   crashed, crashOccurred, unansweredOccurred,
                   provedAtGen, terminalReached, visitStartedAfterTerminal,
                   parkedWithActiveUncovered, parkedWithCooldownUncovered,
                   sawProgressiveUncoverResolve, sawAllStoppedPark,
                   sawStaleSweepBlockedByUncover, sawCrashDuringVisitRecovery,
                   sawNonFinalCooldownAdvance, sawFinalWaitExpiredPark>>

(* Finish an in-progress epoch-gap visit (`epoch_gap.rs:171-193`).
   Exhausted visits (`IsFinalVisit`) park visibly once every pursued required
   relay has covered the non-retired window or stopped pursuing (`Broken`), OR
   once the bounded `backoff_cap_seconds` sibling wait (`finalWaitExpired`)
   elapses after at least one required relay answered; earlier visits enter
   separate durable backoff before progressive widening, still advancing when
   a healthy sibling answered while another is in transient `Cooldown`. *)
FinishGapVisit ==
    /\ Live
    /\ gapState = "Visiting"
    /\ VisitCanFinish
    /\ IF IsFinalVisit
       THEN /\ gapState' = "Parked"
            /\ gapBackoff' = FALSE
            /\ terminalReached' = TRUE
            /\ parkedWithActiveUncovered' =
                  (parkedWithActiveUncovered
                   \/ \E r \in Relays : ~ProvedFullNonRetiredWindow(r) /\ unitState[r] = "Active")
            /\ parkedWithCooldownUncovered' =
                  (parkedWithCooldownUncovered
                   \/ (~finalWaitExpired
                       /\ \E r \in Relays : ~ProvedFullNonRetiredWindow(r) /\ unitState[r] = "Cooldown"))
            /\ sawAllStoppedPark' =
                  IF TrackWitnesses
                  THEN (sawAllStoppedPark \/ (~Answered /\ ~AnyPursuedUncovered))
                  ELSE FALSE
            /\ sawNonFinalCooldownAdvance' = sawNonFinalCooldownAdvance
            /\ sawFinalWaitExpiredPark' =
                  IF TrackWitnesses
                  THEN (sawFinalWaitExpiredPark
                        \/ (finalWaitExpired
                            /\ Answered
                            /\ \E r \in Relays : ~ProvedFullNonRetiredWindow(r) /\ unitState[r] = "Cooldown"))
                  ELSE FALSE
       ELSE /\ gapState' = "Open"
            /\ gapBackoff' = TRUE
            /\ terminalReached' = terminalReached
            /\ parkedWithActiveUncovered' = parkedWithActiveUncovered
            /\ parkedWithCooldownUncovered' = parkedWithCooldownUncovered
            /\ sawAllStoppedPark' = sawAllStoppedPark
            /\ sawNonFinalCooldownAdvance' =
                  IF TrackWitnesses
                  THEN (sawNonFinalCooldownAdvance
                        \/ (Answered /\ \E r \in Relays : ~VisitWindowCovered(r) /\ unitState[r] = "Cooldown"))
                  ELSE FALSE
            /\ sawFinalWaitExpiredPark' = sawFinalWaitExpiredPark
    /\ UNCHANGED <<unitState, unitFailures, covered, uncoverGen, bandUncoverGen,
                   gapVisits, gapVisitGen, finalWaitExpired, stagedReady, receiptReleased,
                   openAttempt, attemptBand, attemptMark,
                   crashed, crashOccurred, unansweredOccurred,
                   provedAtGen, visitStartedAfterTerminal,
                   sawProgressiveUncoverResolve, sawStaleSweepBlockedByUncover,
                   sawCrashDuringVisitRecovery>>

(* Process crash (at most once): drops volatile `OpenAttempts` / in-flight sweep
   marks while preserving all durable SQLite unit, coverage, and epoch-gap rows. *)
Crash ==
    /\ Live
    /\ ~crashOccurred
    /\ gapState \in {"Open", "Visiting"}
    /\ crashed' = TRUE
    /\ crashOccurred' = TRUE
    /\ openAttempt' = [r \in Relays |-> FALSE]
    /\ attemptBand' = [r \in Relays |-> "none"]
    /\ attemptMark' = [r \in Relays |-> 0]
    /\ sawCrashDuringVisitRecovery' =
        IF TrackWitnesses
        THEN (sawCrashDuringVisitRecovery \/ (gapState = "Visiting" /\ \E r \in Relays : openAttempt[r]))
        ELSE FALSE
    /\ UNCHANGED <<unitState, unitFailures, covered, uncoverGen, bandUncoverGen,
                   gapState, gapVisits, gapVisitGen, gapBackoff, finalWaitExpired,
                   stagedReady, receiptReleased, unansweredOccurred,
                   provedAtGen, terminalReached, visitStartedAfterTerminal,
                   parkedWithActiveUncovered, parkedWithCooldownUncovered,
                   sawProgressiveUncoverResolve, sawAllStoppedPark,
                   sawStaleSweepBlockedByUncover, sawNonFinalCooldownAdvance,
                   sawFinalWaitExpiredPark>>

(* Process restarts and resumes from durable SQLite state. *)
Restart ==
    /\ crashed
    /\ crashed' = FALSE
    /\ UNCHANGED <<unitState, unitFailures, covered, uncoverGen, bandUncoverGen,
                   gapState, gapVisits, gapVisitGen, gapBackoff, finalWaitExpired,
                   stagedReady, receiptReleased,
                   openAttempt, attemptBand, attemptMark,
                   crashOccurred, unansweredOccurred,
                   provedAtGen, terminalReached, visitStartedAfterTerminal,
                   parkedWithActiveUncovered, parkedWithCooldownUncovered,
                   sawProgressiveUncoverResolve, sawAllStoppedPark,
                   sawStaleSweepBlockedByUncover, sawCrashDuringVisitRecovery,
                   sawNonFinalCooldownAdvance, sawFinalWaitExpiredPark>>

Next ==
    \/ GapBackoffExpires
    \/ BeginGapVisit
    \/ FinalVisitWaitExpires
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
   every begun sweep quantum settles via some outcome (including Unreachable).
   `SF_vars(FinishGapVisit)` reflects that `epoch_gap::advance` runs on every
   debt turn after any relay enters `Cooldown`, so a dead sibling cycling
   `Cooldown <-> Active` cannot starve `FinishGapVisit` once `finalWaitExpired`
   and `Answered` hold. *)
Fairness ==
    /\ WF_vars(Restart)
    /\ WF_vars(GapBackoffExpires)
    /\ WF_vars(BeginGapVisit)
    /\ WF_vars(FinalVisitWaitExpires)
    /\ WF_vars(DrainStagedResolve \/ DrainStagedStillStalled)
    /\ SF_vars(FinishGapVisit)
    /\ \A r \in Relays :
        /\ WF_vars(CooldownExpires(r))
        /\ WF_vars(BeginSweep(r))
        /\ WF_vars(SweepSucceeds(r) \/ SweepNoProgress(r) \/ SweepRefused(r) \/ SweepUnreachable(r))

(* Network eventual-response assumption: a repeatedly attempted relay does not
   stay persistently Unreachable / RateLimited forever. *)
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
    /\ covered \in [Relays -> [Bands -> BOOLEAN]]
    /\ uncoverGen \in 1..MaxUncoverGen
    /\ bandUncoverGen \in [Bands -> 1..MaxUncoverGen]
    /\ gapState \in {"Open", "Visiting", "Resolved", "Parked"}
    /\ gapVisits \in 0..MaxGapVisits
    /\ gapVisitGen \in 0..MaxUncoverGen
    /\ gapVisitGen <= uncoverGen
    /\ gapBackoff \in BOOLEAN
    /\ finalWaitExpired \in BOOLEAN
    /\ stagedReady \in BOOLEAN
    /\ receiptReleased \in BOOLEAN
    /\ openAttempt \in [Relays -> BOOLEAN]
    /\ attemptBand \in [Relays -> {"none", "recent", "deep"}]
    /\ attemptMark \in [Relays -> 0..MaxUncoverGen]
    /\ crashed \in BOOLEAN
    /\ crashOccurred \in BOOLEAN
    /\ unansweredOccurred \in BOOLEAN
    /\ provedAtGen \in [Relays -> [Bands -> 0..MaxUncoverGen]]
    /\ terminalReached \in BOOLEAN
    /\ visitStartedAfterTerminal \in BOOLEAN
    /\ parkedWithActiveUncovered \in BOOLEAN
    /\ parkedWithCooldownUncovered \in BOOLEAN
    /\ sawProgressiveUncoverResolve \in BOOLEAN
    /\ sawAllStoppedPark \in BOOLEAN
    /\ sawStaleSweepBlockedByUncover \in BOOLEAN
    /\ sawCrashDuringVisitRecovery \in BOOLEAN
    /\ sawNonFinalCooldownAdvance \in BOOLEAN
    /\ sawFinalWaitExpiredPark \in BOOLEAN
    /\ \A b \in Bands : bandUncoverGen[b] <= uncoverGen
    /\ \A r \in Relays :
        /\ \A b \in Bands : provedAtGen[r][b] <= bandUncoverGen[b]
        /\ openAttempt[r] =>
              (attemptBand[r] \in NonRetiredBands
               /\ attemptMark[r] >= 1
               /\ attemptMark[r] <= uncoverGen)
        /\ ~openAttempt[r] => (attemptBand[r] = "none" /\ attemptMark[r] = 0)

(* Coverage is never certified without a genuine SweepSucceeds at the band's
   current uncover generation, and a retired `BeforeThisCopy` band (`deep` when
   `RejoinFloor`) is never certified. *)
NoFalseCertification ==
    \A r \in Relays :
        /\ (RejoinFloor => ~covered[r]["deep"])
        /\ \A b \in Bands :
            covered[r][b] => (provedAtGen[r][b] = bandUncoverGen[b] /\ provedAtGen[r][b] > 0)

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

(* An epoch gap never parks exhausted without opening and completing the full
   non-retired window (`NonRetiredBands`): no active relay is left unproved at
   park time, and either at least one active required relay genuinely proved
   every non-retired band during the final widened visit (never merely stale
   pre-gap proof) OR every required relay broke/refused. *)
NoExhaustedParkWithoutFullNonRetiredWindow ==
    /\ ~parkedWithActiveUncovered
    /\ (gapState = "Parked" =>
           ((\E r \in Relays : ProvedFullNonRetiredWindow(r))
            \/ (\A r \in Relays : unitState[r] = "Broken")))

(* Safety invariant: forbids parking exhausted while ANY required relay is
   still pursued in `Cooldown` BEFORE the bounded final-visit sibling wait
   (`finalWaitExpired`, mirroring `policy.unit.backoff_cap_seconds` from
   `gap.visit_until_seconds`) elapses. Enforced by `epoch_gap::advance`
   (`epoch_gap.rs:115-193`) + `Admission::source_pursued_in_window`
   (`admission.rs`). Once `finalWaitExpired` elapses, an answered final visit
   may park even if a permanently unreachable sibling remains in `Cooldown`. *)
StrictNoExhaustedParkWithCooldownRelay ==
    ~parkedWithCooldownUncovered

(* ---- Temporal liveness properties ---- *)

GapEventuallyResolvesOrParks ==
    <>(gapState \in {"Resolved", "Parked"})

UnitsEventuallySettleAfterVisit ==
    \A r \in Relays :
        []((~AllNonRetiredCovered(r) /\ unitState[r] # "Broken")
           => <>(AllNonRetiredCovered(r) \/ unitState[r] = "Broken"))

OpenAttemptsEventuallySettleOrCrash ==
    \A r \in Relays : [](openAttempt[r] => <>~openAttempt[r])

CrashEventuallyRecovers ==
    [](crashed => <>~crashed)

(* Even during a permanent sibling relay outage (`RelaysEventuallyRespond = FALSE`),
   once at least one required relay answers the final visit and keeps its proof,
   the bounded `backoff_cap_seconds` wait guarantees the gap resolves or parks
   instead of wedging indefinitely. *)
DeadSiblingDoesNotWedgeAnsweredFinalVisit ==
    []((gapState = "Visiting" /\ IsFinalVisit /\ Answered)
       => <>(gapState \in {"Resolved", "Parked"} \/ ~Answered))

(* ---- Reachability witnesses (negated invariants; must be violated by TLC) ---- *)

NoProgressiveUncoverResolve == ~sawProgressiveUncoverResolve

NoAllStoppedPark == ~sawAllStoppedPark

NoStaleSweepBlockedByUncover == ~sawStaleSweepBlockedByUncover

NoCrashDuringVisitRecovery ==
    ~(sawCrashDuringVisitRecovery /\ gapState \in {"Resolved", "Parked"})

NoRefusalPark ==
    \A r \in Relays : ~(unitState[r] = "Broken" /\ unitFailures[r] = 0)

NoDeepBandWidenPark ==
    ~(gapState = "Parked"
      /\ ~RejoinFloor
      /\ \E r \in Relays : ProvedFullNonRetiredWindow(r) /\ provedAtGen[r]["deep"] >= gapVisitGen)

NoRejoinFloorPark ==
    ~(gapState = "Parked"
      /\ RejoinFloor
      /\ \E r \in Relays : ProvedFullNonRetiredWindow(r) /\ ~covered[r]["deep"])

NoNonFinalCooldownAdvance == ~sawNonFinalCooldownAdvance

NoFinalWaitExpiredPark == ~sawFinalWaitExpiredPark

=============================================================================
