--------------------------- MODULE OutboundFanout ---------------------------
(* Bounded TLA+ model of MDK's frozen OutboundFanout state machine with
   quorum-met detached secondary relay completion, bounded secondary retention
   TTL, exposure tracking, MLS confirmation/rollback, crash/restart, and
   retirement.

   Models two relays (Relays = {1, 2}) with Quorum = 1:
   - Durable SQLite state per relay: status, exposed, attempts
   - Durable MLS state: Pending -> Confirmed | RolledBack
   - Volatile in-memory state: inFlight ("None" | "Foreground" | "Detached"),
     tailOwned (reservation preventing concurrent retries while a detached
     secondary tail runs), crashed, retired.
*)
EXTENDS Naturals, FiniteSets, TLC

CONSTANT FairRun

Relays == {1, 2}
Quorum == 1
MaxAttempts == 2

VARIABLES status, exposed, attempts, mls, inFlight, tailOwned,
          crashed, crashOccurred, crashedWhileDetached, retired,
          detachedCompleted, secondaryExpired

vars == <<status, exposed, attempts, mls, inFlight, tailOwned,
          crashed, crashOccurred, crashedWhileDetached, retired,
          detachedCompleted, secondaryExpired>>

AcceptedCount == Cardinality({r \in Relays : status[r] = "Accepted"})

Live == ~crashed /\ ~retired

Init ==
    /\ status = [r \in Relays |-> "NotAttempted"]
    /\ exposed = [r \in Relays |-> FALSE]
    /\ attempts = [r \in Relays |-> 0]
    /\ mls = "Pending"
    /\ inFlight = [r \in Relays |-> "None"]
    /\ tailOwned = [r \in Relays |-> FALSE]
    /\ crashed = FALSE
    /\ crashOccurred = FALSE
    /\ crashedWhileDetached = [r \in Relays |-> FALSE]
    /\ retired = FALSE
    /\ detachedCompleted = FALSE
    /\ secondaryExpired = FALSE

(* Start a foreground publish attempt on relay r.
   Durably marks status[r] = "Attempting" BEFORE relay I/O begins.
   A prior interrupted Attempting target becomes permanently exposed. *)
StartForegroundAttempt(r) ==
    /\ Live
    /\ ~tailOwned[r]
    /\ inFlight[r] = "None"
    /\ status[r] \in {"NotAttempted", "Attempting", "RetryableUnavailable", "PossiblyExposed"}
    /\ attempts[r] < MaxAttempts
    /\ status' = [status EXCEPT ![r] = "Attempting"]
    /\ exposed' = [exposed EXCEPT ![r] = IF status[r] = "Attempting" THEN TRUE ELSE @]
    /\ attempts' = [attempts EXCEPT ![r] = @ + 1]
    /\ inFlight' = [inFlight EXCEPT ![r] = "Foreground"]
    /\ UNCHANGED <<mls, tailOwned, crashed, crashOccurred, crashedWhileDetached, retired, detachedCompleted, secondaryExpired>>

(* Foreground relay r acknowledges the event. *)
RelayAckForeground(r) ==
    /\ Live
    /\ inFlight[r] = "Foreground"
    /\ status[r] = "Attempting"
    /\ status' = [status EXCEPT ![r] = "Accepted"]
    /\ inFlight' = [inFlight EXCEPT ![r] = "None"]
    /\ UNCHANGED <<exposed, attempts, mls, tailOwned, crashed, crashOccurred, crashedWhileDetached, retired, detachedCompleted, secondaryExpired>>

(* Foreground relay r fails before sending anything (connection refused /
   local size check): leaves exposed[r] unchanged. *)
RelayFailNothingSent(r) ==
    /\ Live
    /\ inFlight[r] = "Foreground"
    /\ status[r] = "Attempting"
    /\ status' = [status EXCEPT ![r] = IF exposed[r] THEN "PossiblyExposed" ELSE "RetryableUnavailable"]
    /\ inFlight' = [inFlight EXCEPT ![r] = "None"]
    /\ UNCHANGED <<exposed, attempts, mls, tailOwned, crashed, crashOccurred, crashedWhileDetached, retired, detachedCompleted, secondaryExpired>>

(* Foreground relay r fails with ambiguous outcome (timeout / closed after write):
   marks exposed[r] = TRUE and status[r] = "PossiblyExposed". *)
RelayFailAmbiguous(r) ==
    /\ Live
    /\ inFlight[r] = "Foreground"
    /\ status[r] = "Attempting"
    /\ status' = [status EXCEPT ![r] = "PossiblyExposed"]
    /\ exposed' = [exposed EXCEPT ![r] = TRUE]
    /\ inFlight' = [inFlight EXCEPT ![r] = "None"]
    /\ UNCHANGED <<attempts, mls, tailOwned, crashed, crashOccurred, crashedWhileDetached, retired, detachedCompleted, secondaryExpired>>

(* Foreground relay r definitively refuses the event (non-size TerminalRejected).
   Matches OutboundFanout::record_target_failure: once exposed[r] is set, only a
   confirmed commit's size refusal ends an exposed target Failed; other refusals
   keep PossiblyExposed. The model covers commits only: an application message
   has no MLS state to roll back, so there any definitive refusal ends it. *)
RelayFailTerminal(r) ==
    /\ Live
    /\ inFlight[r] = "Foreground"
    /\ status[r] = "Attempting"
    /\ status' = [status EXCEPT ![r] = IF exposed[r] THEN "PossiblyExposed" ELSE "TerminalFailed"]
    /\ inFlight' = [inFlight EXCEPT ![r] = "None"]
    /\ UNCHANGED <<exposed, attempts, mls, tailOwned, crashed, crashOccurred, crashedWhileDetached, retired, detachedCompleted, secondaryExpired>>

(* Once quorum is met, confirm MLS immediately and detach any other relay
   whose foreground publish is still in flight without cancelling its socket
   or marking it PossiblyExposed. *)
ConfirmMlsAndDetach ==
    /\ Live
    /\ mls = "Pending"
    /\ AcceptedCount >= Quorum
    /\ mls' = "Confirmed"
    /\ inFlight' = [r \in Relays |-> IF inFlight[r] = "Foreground" THEN "Detached" ELSE inFlight[r]]
    /\ tailOwned' = [r \in Relays |-> IF inFlight[r] = "Foreground" THEN TRUE ELSE tailOwned[r]]
    /\ UNCHANGED <<status, exposed, attempts, crashed, crashOccurred, crashedWhileDetached, retired, detachedCompleted, secondaryExpired>>

(* Foreground pressure yields an already-confirmed secondary retry pass into a
   detached tail without dropping its in-flight socket. *)
YieldConfirmedForegroundToDetached ==
    /\ Live
    /\ mls = "Confirmed"
    /\ \E r \in Relays : inFlight[r] = "Foreground"
    /\ inFlight' = [r \in Relays |-> IF inFlight[r] = "Foreground" THEN "Detached" ELSE inFlight[r]]
    /\ tailOwned' = [r \in Relays |-> IF inFlight[r] = "Foreground" THEN TRUE ELSE tailOwned[r]]
    /\ UNCHANGED <<status, exposed, attempts, mls, crashed, crashOccurred, crashedWhileDetached, retired, detachedCompleted, secondaryExpired>>

(* Rollback a pending MLS commit ONLY when zero relays accepted, zero relays
   are exposed, and zero attempts remain in flight or unattempted. *)
RollbackMls ==
    /\ Live
    /\ mls = "Pending"
    /\ AcceptedCount = 0
    /\ \A r \in Relays :
        /\ ~exposed[r]
        /\ ~tailOwned[r]
        /\ inFlight[r] = "None"
        /\ status[r] = "TerminalFailed"
    /\ mls' = "RolledBack"
    /\ UNCHANGED <<status, exposed, attempts, inFlight, tailOwned, crashed, crashOccurred, crashedWhileDetached, retired, detachedCompleted, secondaryExpired>>

(* Detached secondary relay r finishes with ACK: records Accepted and releases
   tailOwned[r] WITHOUT incrementing attempts[r]. *)
DetachedTailAck(r) ==
    /\ Live
    /\ tailOwned[r]
    /\ inFlight[r] = "Detached"
    /\ status[r] = "Attempting"
    /\ status' = [status EXCEPT ![r] = "Accepted"]
    /\ inFlight' = [inFlight EXCEPT ![r] = "None"]
    /\ tailOwned' = [tailOwned EXCEPT ![r] = FALSE]
    /\ detachedCompleted' = TRUE
    /\ UNCHANGED <<exposed, attempts, mls, crashed, crashOccurred, crashedWhileDetached, retired, secondaryExpired>>

(* Detached secondary relay r fails before sending anything (proves_nothing_sent):
   reattaching HeldAttemptToken preserves exposed[r] without incrementing attempts. *)
DetachedTailFailNothingSent(r) ==
    /\ Live
    /\ tailOwned[r]
    /\ inFlight[r] = "Detached"
    /\ status[r] = "Attempting"
    /\ status' = [status EXCEPT ![r] = IF exposed[r] THEN "PossiblyExposed" ELSE "RetryableUnavailable"]
    /\ inFlight' = [inFlight EXCEPT ![r] = "None"]
    /\ tailOwned' = [tailOwned EXCEPT ![r] = FALSE]
    /\ UNCHANGED <<exposed, attempts, mls, crashed, crashOccurred, crashedWhileDetached, retired, detachedCompleted, secondaryExpired>>

(* Detached secondary relay r finishes with retryable/ambiguous failure:
   sets exposed[r] = TRUE and status[r] = "PossiblyExposed". *)
DetachedTailFailAmbiguous(r) ==
    /\ Live
    /\ tailOwned[r]
    /\ inFlight[r] = "Detached"
    /\ status[r] = "Attempting"
    /\ status' = [status EXCEPT ![r] = "PossiblyExposed"]
    /\ exposed' = [exposed EXCEPT ![r] = TRUE]
    /\ inFlight' = [inFlight EXCEPT ![r] = "None"]
    /\ tailOwned' = [tailOwned EXCEPT ![r] = FALSE]
    /\ UNCHANGED <<attempts, mls, crashed, crashOccurred, crashedWhileDetached, retired, detachedCompleted, secondaryExpired>>

(* Detached secondary relay r finishes with definitive non-size refusal
   (TerminalRejected): reattaching HeldAttemptToken ends an unexposed target
   TerminalFailed without setting exposed[r], while preserving PossiblyExposed
   if an earlier attempt already exposed r. *)
DetachedTailFailTerminal(r) ==
    /\ Live
    /\ tailOwned[r]
    /\ inFlight[r] = "Detached"
    /\ status[r] = "Attempting"
    /\ status' = [status EXCEPT ![r] = IF exposed[r] THEN "PossiblyExposed" ELSE "TerminalFailed"]
    /\ inFlight' = [inFlight EXCEPT ![r] = "None"]
    /\ tailOwned' = [tailOwned EXCEPT ![r] = FALSE]
    /\ UNCHANGED <<exposed, attempts, mls, crashed, crashOccurred, crashedWhileDetached, retired, detachedCompleted, secondaryExpired>>

(* Detached tail task is cancelled/abandoned (shutdown or client replace):
   releases tailOwned[r] and leaves durable status[r] = "Attempting" intact
   so the next retry pass recovers it as exposed. *)
AbandonDetachedTail(r) ==
    /\ Live
    /\ tailOwned[r]
    /\ inFlight[r] = "Detached"
    /\ inFlight' = [inFlight EXCEPT ![r] = "None"]
    /\ tailOwned' = [tailOwned EXCEPT ![r] = FALSE]
    /\ UNCHANGED <<status, exposed, attempts, mls, crashed, crashOccurred, crashedWhileDetached, retired, detachedCompleted, secondaryExpired>>

(* Bounded secondary relay retention TTL expires an already-confirmed/quorum-met
   secondary relay once its wall-clock secondary retention TTL elapses and no
   detached tail owns it (at any attempt count, including NotAttempted). NEVER
   enabled while mls = "Pending". Preserves exposure if an interrupted
   Attempting target expires. *)
ExpireSecondaryTarget(r) ==
    /\ Live
    /\ mls = "Confirmed"
    /\ ~tailOwned[r]
    /\ inFlight[r] = "None"
    /\ status[r] \in {"NotAttempted", "Attempting", "RetryableUnavailable", "PossiblyExposed"}
    /\ status' = [status EXCEPT ![r] = "Abandoned"]
    /\ exposed' = [exposed EXCEPT ![r] = IF status[r] = "Attempting" THEN TRUE ELSE @]
    /\ secondaryExpired' = TRUE
    /\ UNCHANGED <<attempts, mls, inFlight, tailOwned, crashed, crashOccurred, crashedWhileDetached, retired, detachedCompleted>>

(* Bounded single crash: wipes volatile in-memory state (inFlight, tailOwned);
   SQLite durable state (status, exposed, attempts, mls) survives intact.
   Records which relays had an active detached tail at crash time for the
   post-restart recovery witness. *)
Crash ==
    /\ ~crashed
    /\ ~retired
    /\ ~crashOccurred
    /\ crashed' = TRUE
    /\ crashOccurred' = TRUE
    /\ crashedWhileDetached' = [r \in Relays |-> crashedWhileDetached[r] \/ tailOwned[r]]
    /\ inFlight' = [r \in Relays |-> "None"]
    /\ tailOwned' = [r \in Relays |-> FALSE]
    /\ UNCHANGED <<status, exposed, attempts, mls, retired, detachedCompleted, secondaryExpired>>

Restart ==
    /\ crashed
    /\ crashed' = FALSE
    /\ UNCHANGED <<status, exposed, attempts, mls, inFlight, tailOwned, crashOccurred, crashedWhileDetached, retired, detachedCompleted, secondaryExpired>>

(* Retire the durable fanout row once MLS is resolved and every relay is
   terminal (Accepted, TerminalFailed, or Abandoned) with no detached tail active. *)
RetireFanout ==
    /\ Live
    /\ mls \in {"Confirmed", "RolledBack"}
    /\ \A r \in Relays :
        /\ status[r] \in {"Accepted", "TerminalFailed", "Abandoned"}
        /\ ~tailOwned[r]
        /\ inFlight[r] = "None"
    /\ retired' = TRUE
    /\ UNCHANGED <<status, exposed, attempts, mls, inFlight, tailOwned, crashed, crashOccurred, crashedWhileDetached, detachedCompleted, secondaryExpired>>

Next ==
    \/ \E r \in Relays :
        \/ StartForegroundAttempt(r)
        \/ RelayAckForeground(r)
        \/ RelayFailNothingSent(r)
        \/ RelayFailAmbiguous(r)
        \/ RelayFailTerminal(r)
        \/ DetachedTailAck(r)
        \/ DetachedTailFailNothingSent(r)
        \/ DetachedTailFailAmbiguous(r)
        \/ DetachedTailFailTerminal(r)
        \/ AbandonDetachedTail(r)
        \/ ExpireSecondaryTarget(r)
    \/ ConfirmMlsAndDetach
    \/ YieldConfirmedForegroundToDetached
    \/ RollbackMls
    \/ Crash
    \/ Restart
    \/ RetireFanout

Fairness ==
    /\ WF_vars(Restart)
    /\ WF_vars(ConfirmMlsAndDetach)
    /\ WF_vars(RollbackMls)
    /\ WF_vars(RetireFanout)
    /\ \A r \in Relays :
        /\ WF_vars(StartForegroundAttempt(r))
        /\ WF_vars(RelayAckForeground(r) \/ RelayFailNothingSent(r) \/ RelayFailAmbiguous(r) \/ RelayFailTerminal(r))
        /\ WF_vars(DetachedTailAck(r) \/ DetachedTailFailNothingSent(r) \/ DetachedTailFailAmbiguous(r) \/ DetachedTailFailTerminal(r) \/ AbandonDetachedTail(r))
        /\ WF_vars(ExpireSecondaryTarget(r))

Spec == Init /\ [][Next]_vars /\ (FairRun => Fairness)

(* ---------------- Safety Invariants ---------------- *)

TypeOK ==
    /\ status \in [Relays -> {"NotAttempted", "Attempting", "Accepted", "RetryableUnavailable", "PossiblyExposed", "TerminalFailed", "Abandoned"}]
    /\ exposed \in [Relays -> BOOLEAN]
    /\ attempts \in [Relays -> 0..MaxAttempts]
    /\ mls \in {"Pending", "Confirmed", "RolledBack"}
    /\ inFlight \in [Relays -> {"None", "Foreground", "Detached"}]
    /\ tailOwned \in [Relays -> BOOLEAN]
    /\ crashed \in BOOLEAN
    /\ crashOccurred \in BOOLEAN
    /\ crashedWhileDetached \in [Relays -> BOOLEAN]
    /\ retired \in BOOLEAN
    /\ detachedCompleted \in BOOLEAN
    /\ secondaryExpired \in BOOLEAN

(* A commit that may have reached any relay (Accepted, Attempting, or exposed)
   must NEVER roll back. *)
NoRollbackAfterExposure ==
    mls = "RolledBack" =>
        \A r \in Relays :
            /\ ~exposed[r]
            /\ status[r] # "Accepted"
            /\ status[r] # "Attempting"
            /\ status[r] # "Abandoned"

(* MLS confirmation always rests on at least Quorum accepted relays. *)
ConfirmRequiresQuorum ==
    mls = "Confirmed" => AcceptedCount >= Quorum

(* While a detached tail owns relay r, its durable status is Attempting and
   no foreground attempt can race against it. *)
NoConcurrentRetryWhileDetached ==
    \A r \in Relays :
        tailOwned[r] =>
            /\ status[r] = "Attempting"
            /\ inFlight[r] = "Detached"

(* Detached tails exist only after quorum is met and MLS is confirmed. *)
DetachedOnlyAfterQuorum ==
    (\E r \in Relays : tailOwned[r]) => (AcceptedCount >= Quorum /\ mls = "Confirmed")

(* Secondary TTL abandonment NEVER occurs on an unconfirmed Pending commit:
   only after quorum is met and MLS is confirmed may a secondary relay expire. *)
AbandonedOnlyAfterQuorum ==
    (\E r \in Relays : status[r] = "Abandoned") => (AcceptedCount >= Quorum /\ mls = "Confirmed")

(* Fanout retirement happens only after MLS settles, every relay is terminal,
   and no detached tail reservation remains held. *)
RetireOnlyWhenSettled ==
    retired =>
        /\ mls \in {"Confirmed", "RolledBack"}
        /\ \A r \in Relays :
            /\ status[r] \in {"Accepted", "TerminalFailed", "Abandoned"}
            /\ ~tailOwned[r]
            /\ inFlight[r] = "None"

(* ---------------- Temporal Liveness Properties ---------------- *)

(* Every detached tail reservation eventually releases (by completion,
   abandonment, or crash recovery). *)
DetachedTailEventuallyReleases ==
    \A r \in Relays : tailOwned[r] ~> ~tailOwned[r]

(* Once MLS is confirmed and a secondary relay is outstanding, that relay
   eventually settles (Accepted, TerminalFailed, or Abandoned after its
   bounded retry budget/TTL). *)
SecondaryEventuallySettlesOrBounds ==
    \A r \in Relays :
        (mls = "Confirmed" /\ status[r] \in {"NotAttempted", "Attempting", "RetryableUnavailable", "PossiblyExposed"}) ~>
            status[r] \in {"Accepted", "TerminalFailed", "Abandoned"}

(* Every confirmed fanout eventually retires once secondary relays accept,
   refuse, or exhaust their bounded secondary retention TTL. *)
ConfirmedFanoutEventuallyRetires ==
    (mls = "Confirmed") ~> retired

(* ---------------- Reachability Witnesses (negated invariants) ---------------- *)

(* Violated when Relay 1 ACKs, MLS confirms & detaches Relay 2, and Relay 2
   completes via DetachedTailAck in exactly 1 attempt (zero retries!) and retires. *)
NoSingleAttemptDetachedCompletion ==
    ~(retired /\ mls = "Confirmed" /\ detachedCompleted /\ (\A r \in Relays : status[r] = "Accepted" /\ attempts[r] = 1))

(* Violated when a crash occurs while a detached tail is running on relay r
   and after restart that same relay recovers from durable Attempting ->
   exposed -> Accepted and the fanout retires. *)
NoCrashDuringDetachedTailRecovery ==
    ~(retired /\ mls = "Confirmed" /\ (\E r \in Relays : crashedWhileDetached[r] /\ exposed[r] /\ status[r] = "Accepted"))

(* Violated when an already-confirmed fanout's unreachable secondary relay
   exhausts its bounded retries, expires to Abandoned (preserving exposure),
   and retires cleanly. *)
NoSecondaryTtlExpiryRetirement ==
    ~(retired /\ mls = "Confirmed" /\ secondaryExpired /\ (\E r \in Relays : status[r] = "Abandoned" /\ exposed[r]))

=============================================================================
