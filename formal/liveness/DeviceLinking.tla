-------------------------- MODULE DeviceLinking --------------------------
EXTENDS Naturals, TLC

CONSTANT FairRun
VARIABLE s
vars == <<s>>

(* Bounded first-link and Device-Group Move linking lifecycle, corresponding to
   MDK commit ef619c9b5b2e31cc69f7effdcffc877fa16f5a4d (not MLS/crypto proof).
   Two attempts reuse or move across device groups with fresh KeyPackageRefs:
   - Attempt 1 covers first-link creation/admission, optional reset-for-repair
     (local reset cutoff with awaited_by_a_link bypass for the expected ref),
     and fresh same-group retry.
   - Attempt 2 from a trusted first link can also enter Device-Group Move
     multiplexing (group 2, signer 2), keeping original trust (group 1) until
     Made commits after the new device's first destination Commit lands.
   - Admission enforces marmot#521 inline device-roster key binding and
     marmot#565 0x0020 link profile (rosterState = "bound", refusing
     "missing_link_profile" without consuming the waiting link or KeyPackage
     reservation), D41 cross-group KeyPackage reservation, #3281/#3395
     rewind-restore quarantine (cleared only by Restart), #3708/D40 Welcome
     delivery deadlines, and #3946 durable cancel markers (.device-link-cancel.json).
   - After trust promotion (PromoteTrust or CommitMoveMade), SEED_HOLD_SECS
     (account_pq_seed.rs / private_key_packages.rs) holds back private
     KeyPackage issuance until either kind 478 seed adoption (AdoptPqSeed) or
     finite hold expiry (ExpireSeedHold), surviving Crash/Restart.
   Crypto-valid transcript comparison and kind 478 seed authenticity belong to
   pairing's separate security model and real Rust role tests. *)

Phases == {"request", "answer", "compare", "record", "wait", "ended"}
RosterStates == {"none", "unbound", "missing_link_profile", "bound"}
RefusalReasons == {"none", "d41_reserved", "missing_link_profile", "rejected"}
SeedHoldStates == {"none", "held", "adopted", "expired", "kp_issued", "kp_during_hold"}
Init == s = [attempt |-> 1, phase |-> "request",
    mode |-> "first", trustedGroup |-> 0, movePhase |-> "none",
    existingTap |-> FALSE, newTap |-> FALSE, existingConfirm |-> FALSE,
    verifiedExisting |-> FALSE, newConfirmReady |-> FALSE,
    newConfirmSent |-> FALSE, durableBeforeSend |-> FALSE,
    sentConfirms |-> {}, peerConfirms |-> {}, acceptedConfirms |-> {},
    confirmedAdds |-> {}, welcomeExpired |-> {}, consumedByOther |-> {}, consumedByJoin |-> {},
    waiting |-> FALSE, expected |-> FALSE, expectedRef |-> 0, expired |-> FALSE,
    recordedRef |-> 0, retired |-> FALSE,
    emitted |-> {}, joined |-> FALSE, ordinaryJoin |-> "none",
    joinRecorded |-> FALSE, trusted |-> FALSE, firstSelected |-> FALSE,
    made |-> FALSE, seedHold |-> "none",
    cancel |-> FALSE, cancelMarker |-> FALSE, cancelPersisted |-> FALSE,
    crashed |-> FALSE, crashUsed |-> FALSE,
    quarantined |-> FALSE, quarantineUsed |-> FALSE, joinedWhileQuarantined |-> FALSE,
    resetRequested |-> FALSE, resetCutoff |-> FALSE, bypassedResetCutoff |-> FALSE,
    admission |-> <<0, 0, 0, "none", FALSE>>, lastRefusal |-> "none"]

Live == ~s.crashed
TargetGroup == IF s.mode = "move" THEN 2 ELSE 1
TargetSigner == IF s.mode = "move" THEN 2 ELSE 1
AwaitedByLink(ref, group) ==
    s.expected /\ ~s.expired /\ group = TargetGroup /\ ref = s.expectedRef

Answer == /\ Live /\ s.phase = "request"
          /\ s' = [s EXCEPT !.phase = "answer"]
Reveal == /\ Live /\ s.phase = "answer"
          /\ s' = [s EXCEPT !.phase = "compare"]
CompareExisting == /\ Live /\ s.phase = "compare" /\ ~s.existingTap
                   /\ s' = [s EXCEPT !.existingTap = TRUE]
CompareNew == /\ Live /\ s.phase = "compare" /\ ~s.newTap
              /\ s' = [s EXCEPT !.newTap = TRUE]
ConfirmExisting == /\ Live /\ s.phase = "compare" /\ s.existingTap
                   /\ ~s.existingConfirm
                   /\ s' = [s EXCEPT !.existingConfirm = TRUE,
                                !.peerConfirms = @ \cup {s.attempt}]
DeliverExistingConfirm == /\ Live /\ s.phase = "compare"
                          /\ s.existingConfirm /\ ~s.verifiedExisting
                          /\ s' = [s EXCEPT !.verifiedExisting = TRUE]
ConfirmNew == /\ Live /\ s.phase = "compare"
              /\ s.newTap /\ s.verifiedExisting
              /\ s' = [s EXCEPT !.newConfirmReady = TRUE, !.phase = "record"]

RecordAwaiting == /\ Live /\ s.phase = "record" /\ s.mode = "first" /\ ~s.waiting
                  /\ s' = [s EXCEPT !.waiting = TRUE]
RecordExpectation == /\ Live /\ s.phase = "record" /\ s.mode = "first" /\ s.waiting
                     /\ ~s.expected /\ ~s.cancel /\ ~s.cancelMarker /\ ~s.expired
                     /\ s' = [s EXCEPT !.expected = TRUE, !.expectedRef = s.attempt,
                                  !.recordedRef = s.attempt]
PrepareMove == /\ Live /\ s.phase = "record" /\ s.mode = "move" /\ ~s.waiting
               /\ ~s.expected /\ ~s.cancel /\ ~s.cancelMarker /\ ~s.expired
               /\ s' = [s EXCEPT !.waiting = TRUE, !.expected = TRUE,
                            !.expectedRef = s.attempt, !.recordedRef = s.attempt,
                            !.movePhase = "waiting"]
PublishNewConfirm == /\ Live /\ s.phase = "record"
                     /\ s.waiting /\ s.expected /\ ~s.cancel /\ ~s.cancelMarker /\ ~s.expired
                     /\ s' = [s EXCEPT !.newConfirmSent = TRUE,
                         !.durableBeforeSend = s.waiting /\ s.expected,
                         !.phase = "wait",
                         !.sentConfirms = @ \cup {s.attempt}]

(* Peer work is indexed by attempt and survives the new device's local
   cancellation, crash, reset and retry. Old Adds can finish after retry, but
   invite/founding Welcomes stop being publishable once their delivery deadline expires. *)
DeliverNewConfirm(ref) == /\ ref \in s.sentConfirms \cap s.peerConfirms
                          /\ ref \notin s.acceptedConfirms
                          /\ s' = [s EXCEPT !.acceptedConfirms = @ \cup {ref}]
ConfirmAdd(ref) == /\ ref \in s.acceptedConfirms /\ ref \notin s.confirmedAdds
                   /\ s' = [s EXCEPT !.confirmedAdds = @ \cup {ref}]
ExpireWelcomeDeadline(ref) == /\ ref \in s.confirmedAdds /\ ref \notin s.emitted
                              /\ ref \notin s.welcomeExpired
                              /\ s' = [s EXCEPT !.welcomeExpired = @ \cup {ref}]
ReleaseWelcome(ref) == /\ ref \in s.confirmedAdds /\ ref \notin s.emitted
                       /\ ref \notin s.welcomeExpired
                       /\ s' = [s EXCEPT !.emitted = @ \cup {ref}]

(* Rewind-restore failure (#3281/#3395) quarantines the device group until Restart. *)
FailRewindRestore == /\ Live /\ s.waiting /\ ~s.joined /\ ~s.quarantined /\ ~s.quarantineUsed
                     /\ s' = [s EXCEPT !.quarantined = TRUE, !.quarantineUsed = TRUE]

(* D41 cross-group reservation: while waiting, the confirmed KeyPackageRef is
   reserved and cannot join any other group (e.g. a chat). An unreserved ref
   can genuinely be consumed by another group. *)
TryOtherGroupWelcome(ref) ==
    /\ Live /\ ~s.joined /\ s.phase \in {"wait", "ended"} /\ ref \in 1..s.attempt
    /\ ref \notin (s.consumedByOther \cup s.consumedByJoin)
    /\ IF s.expected /\ ~s.expired /\ ref = s.expectedRef
       THEN s' = [s EXCEPT !.lastRefusal = "d41_reserved"]
       ELSE s' = [s EXCEPT !.consumedByOther = @ \cup {ref},
                           !.lastRefusal = "none"]

(* Ordinary / non-link Welcome carrying a fresh unused non-link KeyPackage
   into the locally reset group (group 1). Step 5f (group_lifecycle.rs:1970-1980)
   rejects any non-matching Welcome while a stored expectation exists for
   group 1 (even if expired, until withdrawn), and resetCutoff blocks
   preCutoff Welcomes (group_lifecycle.rs:1734-1749). *)
TryOrdinaryWelcome(preCutoff) ==
    /\ Live /\ s.resetCutoff /\ ~s.joined /\ s.ordinaryJoin = "none"
    /\ ~(s.expected /\ TargetGroup = 1)
    /\ LET cutoffBlocks == s.resetCutoff /\ preCutoff
       IN IF ~s.quarantined /\ ~cutoffBlocks
          THEN s' = [s EXCEPT !.ordinaryJoin = IF preCutoff THEN "pre" ELSE "post",
                              !.lastRefusal = "none"]
          ELSE s' = [s EXCEPT !.lastRefusal = "rejected"]

(* Public traffic from another signer/group may be cryptographically valid.
   Matching-signer traffic for TargetGroup must come from an emitted Welcome.
   A rejected Welcome does not consume the reserved KeyPackage or expectation. *)
TryWelcome(ref, group, signer, rosterState, preCutoff) ==
    /\ Live /\ s.waiting /\ ~s.joined
    /\ (signer # TargetSigner \/ group # TargetGroup \/ ref \in s.emitted)
    /\ LET cutoffBlocks == s.resetCutoff /\ preCutoff /\ ~AwaitedByLink(ref, group)
           linkExpected == ~s.cancelMarker /\ ~s.quarantined /\ ~cutoffBlocks
                           /\ ref \notin (s.consumedByOther \cup s.consumedByJoin)
                           /\ s.expected /\ ~s.expired
                           /\ ref = s.expectedRef /\ group = TargetGroup
       IN IF linkExpected /\ signer = TargetSigner /\ rosterState = "bound"
          THEN s' = [s EXCEPT !.joined = TRUE, !.expected = FALSE,
                              !.consumedByJoin = @ \cup {ref},
                              !.joinRecorded = IF s.mode = "move" THEN TRUE ELSE @,
                              !.movePhase = IF s.mode = "move" THEN "joined" ELSE @,
                              !.resetCutoff = IF s.mode = "first" THEN FALSE ELSE @,
                              !.bypassedResetCutoff = @ \/ (s.resetCutoff /\ preCutoff),
                              !.joinedWhileQuarantined = @ \/ s.quarantined,
                              !.admission = <<ref, group, signer, rosterState,
                                              s.expected /\ ~s.expired /\ ~s.cancelMarker>>,
                              !.lastRefusal = "none"]
          ELSE IF linkExpected /\ signer = TargetSigner /\ rosterState = "missing_link_profile"
               THEN s' = [s EXCEPT !.lastRefusal = "missing_link_profile"]
               ELSE s' = [s EXCEPT !.lastRefusal = "rejected"]

RecordJoin == /\ Live /\ s.mode = "first" /\ s.joined /\ s.waiting /\ ~s.joinRecorded
              /\ s' = [s EXCEPT !.joinRecorded = TRUE]
PromoteTrust == /\ Live /\ s.mode = "first" /\ s.joined /\ s.waiting /\ s.joinRecorded
                /\ s' = [s EXCEPT !.trusted = TRUE, !.trustedGroup = TargetGroup,
                                  !.waiting = FALSE, !.seedHold = "held"]
SelectFirstCommit == /\ Live
                     /\ ((s.mode = "first" /\ s.trusted) \/ (s.mode = "move" /\ s.movePhase = "joined"))
                     /\ ~s.firstSelected
                     /\ s' = [s EXCEPT !.firstSelected = TRUE]
ObserveMade == /\ s.mode = "first" /\ s.firstSelected /\ ~s.made
               /\ s' = [s EXCEPT !.made = TRUE]
CommitMoveMade == /\ Live /\ s.mode = "move" /\ s.movePhase = "joined" /\ s.firstSelected
                  /\ s' = [s EXCEPT !.movePhase = "made", !.trusted = TRUE,
                               !.trustedGroup = 2, !.waiting = FALSE, !.made = TRUE,
                               !.seedHold = "held"]
FailJoinedMoveBeforeMade == /\ Live /\ s.mode = "move" /\ s.movePhase = "joined" /\ ~s.firstSelected
                            /\ s' = [s EXCEPT !.movePhase = "failed", !.joined = FALSE,
                                         !.joinRecorded = FALSE, !.waiting = FALSE,
                                         !.phase = "ended"]

(* Account PQ seed hold (SEED_HOLD_SECS in account_pq_seed.rs / private_key_packages.rs):
   after trust promotion in a 0x0020 device group, private KeyPackage issuance is
   held until either the linker's kind 478 seed is adopted or the finite hold expires. *)
AdoptPqSeed == /\ Live /\ s.trusted /\ s.seedHold = "held"
               /\ s' = [s EXCEPT !.seedHold = "adopted"]
ExpireSeedHold == /\ Live /\ s.trusted /\ s.seedHold = "held"
                  /\ s' = [s EXCEPT !.seedHold = "expired"]
IssuePrivateKp == /\ Live /\ s.trusted /\ s.seedHold \in {"adopted", "expired"}
                  /\ s' = [s EXCEPT !.seedHold = IF s.seedHold = "held" THEN "kp_during_hold" ELSE "kp_issued"]

(* Cancel persists a durable cancel marker (.device-link-cancel.json) while
   awaiting a Welcome so a crash before withdrawal replays withdrawal on Restart.
   A Cancel after atomic admission cannot roll the joined copy back. *)
Cancel == /\ Live /\ ~s.cancel
          /\ s' = [s EXCEPT !.cancel = TRUE,
               !.cancelMarker = IF s.waiting /\ ~s.joined THEN TRUE ELSE @,
               !.cancelPersisted = IF s.waiting /\ ~s.joined THEN TRUE ELSE @,
               !.phase = IF s.joined THEN @ ELSE "ended"]
Expire == /\ Live /\ ~s.expired /\ ~s.joined
          /\ s' = [s EXCEPT !.expired = TRUE,
               !.retired = TRUE,
               !.phase = IF s.waiting THEN @ ELSE "ended"]
WithdrawExpectation == /\ Live /\ (s.cancel \/ s.cancelMarker \/ s.expired)
                       /\ s.expected /\ ~s.joined
                       /\ s' = [s EXCEPT !.expected = FALSE,
                                      !.cancelMarker = FALSE,
                                      !.retired = TRUE]
CleanWaitingRow == /\ Live /\ s.waiting /\ ~s.expected /\ ~s.joined
                  /\ (s.cancel \/ s.cancelMarker \/ s.expired \/ s.retired \/ s.phase = "ended")
                  /\ s' = [s EXCEPT !.waiting = FALSE,
                                    !.cancelMarker = FALSE,
                                    !.movePhase = IF s.mode = "move" THEN "failed" ELSE @,
                                    !.phase = "ended"]

(* Crash loses the volatile in-memory cancel flag, not completed SQLite writes or
   durable .device-link-cancel.json / quarantine state. Restart clears quarantine
   and leaves an active cancelMarker to block Welcome admission until withdrawn. *)
Crash == /\ Live /\ ~s.crashUsed
         /\ s' = [s EXCEPT !.crashed = TRUE, !.crashUsed = TRUE,
             !.cancel = FALSE,
             !.phase = IF s.waiting \/ s.joined THEN @ ELSE "ended"]
Restart == /\ s.crashed
           /\ s' = [s EXCEPT !.crashed = FALSE, !.quarantined = FALSE,
               !.phase = IF s.waiting /\ s.expected /\ ~s.cancelMarker THEN "wait"
                         ELSE IF s.joined THEN @ ELSE "ended"]

RequestReset == /\ Live /\ s.mode = "first" /\ s.trusted /\ ~s.resetRequested /\ s.attempt = 1
                /\ s' = [s EXCEPT !.resetRequested = TRUE]
Reset == /\ Live /\ s.resetRequested /\ s.trusted
         /\ s' = [s EXCEPT !.trusted = FALSE, !.trustedGroup = 0, !.joined = FALSE,
             !.joinRecorded = FALSE, !.seedHold = "none", !.resetCutoff = TRUE, !.phase = "ended"]
Retry == /\ Live /\ s.phase = "ended" /\ ~s.waiting /\ ~s.joined /\ ~s.trusted /\ ~s.cancelMarker
         /\ s.attempt = 1
         /\ s' = [s EXCEPT !.attempt = 2, !.mode = "first", !.movePhase = "none",
             !.phase = "request",
             !.existingTap = FALSE, !.newTap = FALSE,
             !.existingConfirm = FALSE, !.verifiedExisting = FALSE,
             !.newConfirmReady = FALSE, !.newConfirmSent = FALSE,
             !.durableBeforeSend = FALSE,
             !.expected = FALSE, !.expired = FALSE,
             !.firstSelected = FALSE, !.made = FALSE, !.seedHold = "none",
             !.cancel = FALSE, !.cancelMarker = FALSE, !.cancelPersisted = FALSE,
             !.resetRequested = FALSE, !.recordedRef = 0, !.retired = FALSE,
             !.joinedWhileQuarantined = FALSE,
             !.admission = <<0, 0, 0, "none", FALSE>>, !.lastRefusal = "none"]
StartMove == /\ Live /\ s.attempt = 1 /\ s.mode = "first" /\ s.trusted /\ s.trustedGroup = 1
             /\ ~s.waiting /\ ~s.resetRequested /\ ~s.cancelMarker
             /\ s' = [s EXCEPT !.attempt = 2, !.mode = "move", !.movePhase = "none",
                 !.phase = "request",
                 !.existingTap = FALSE, !.newTap = FALSE,
                 !.existingConfirm = FALSE, !.verifiedExisting = FALSE,
                 !.newConfirmReady = FALSE, !.newConfirmSent = FALSE,
                 !.durableBeforeSend = FALSE,
                 !.expected = FALSE, !.expired = FALSE,
                 !.joined = FALSE, !.joinRecorded = FALSE,
                 !.firstSelected = FALSE, !.made = FALSE, !.seedHold = "none",
                 !.cancel = FALSE, !.cancelMarker = FALSE, !.cancelPersisted = FALSE,
                 !.recordedRef = 0, !.retired = FALSE,
                 !.joinedWhileQuarantined = FALSE,
                 !.admission = <<0, 0, 0, "none", FALSE>>, !.lastRefusal = "none"]

Next == Answer \/ Reveal \/ CompareExisting \/ CompareNew \/ ConfirmExisting
        \/ DeliverExistingConfirm \/ ConfirmNew \/ RecordAwaiting
        \/ RecordExpectation \/ PrepareMove \/ PublishNewConfirm
        \/ (\E ref \in 1..2:
                DeliverNewConfirm(ref) \/ ConfirmAdd(ref)
                \/ ExpireWelcomeDeadline(ref) \/ ReleaseWelcome(ref)
                \/ TryOtherGroupWelcome(ref))
        \/ FailRewindRestore
        \/ (\E preCutoff \in BOOLEAN: TryOrdinaryWelcome(preCutoff))
        \/ (\E ref \in 1..2, group \in 1..2, signer \in 1..2,
               rosterState \in RosterStates,
               preCutoff \in IF s.resetCutoff THEN BOOLEAN ELSE {FALSE}:
                TryWelcome(ref, group, signer, rosterState, preCutoff))
        \/ RecordJoin \/ PromoteTrust \/ SelectFirstCommit \/ ObserveMade
        \/ CommitMoveMade \/ FailJoinedMoveBeforeMade
        \/ AdoptPqSeed \/ ExpireSeedHold \/ IssuePrivateKp
        \/ Cancel \/ Expire \/ WithdrawExpectation \/ CleanWaitingRow
        \/ Crash \/ Restart \/ RequestReset \/ Reset \/ Retry \/ StartMove

Fairness == /\ SF_vars(Restart)
            /\ SF_vars(Expire)
            /\ SF_vars(WithdrawExpectation)
            /\ SF_vars(CleanWaitingRow)
            /\ SF_vars(RecordJoin)
            /\ SF_vars(PromoteTrust)
            /\ SF_vars(CommitMoveMade)
            /\ SF_vars(FailJoinedMoveBeforeMade)
            /\ WF_vars(ExpireSeedHold)
Spec == Init /\ [][Next]_vars /\ (IF FairRun THEN Fairness ELSE TRUE)

TypeOK == /\ s.attempt \in 1..2 /\ s.phase \in Phases
          /\ s.mode \in {"first", "move"} /\ s.trustedGroup \in 0..2
          /\ s.movePhase \in {"none", "waiting", "joined", "made", "failed"}
          /\ s.expectedRef \in 0..2
          /\ s.recordedRef \in 0..2 /\ s.retired \in BOOLEAN
          /\ s.emitted \subseteq s.confirmedAdds
          /\ s.welcomeExpired \subseteq s.confirmedAdds
          /\ s.confirmedAdds \subseteq s.acceptedConfirms
          /\ s.acceptedConfirms \subseteq s.sentConfirms
          /\ s.sentConfirms \subseteq s.peerConfirms
          /\ s.peerConfirms \subseteq 1..2
          /\ s.consumedByOther \subseteq 1..2 /\ s.consumedByJoin \subseteq 1..2
          /\ s.cancelMarker \in BOOLEAN /\ s.cancelPersisted \in BOOLEAN
          /\ s.quarantined \in BOOLEAN /\ s.quarantineUsed \in BOOLEAN
          /\ s.joinedWhileQuarantined \in BOOLEAN
          /\ s.ordinaryJoin \in {"none", "post", "pre"}
          /\ s.resetCutoff \in BOOLEAN /\ s.bypassedResetCutoff \in BOOLEAN
          /\ s.seedHold \in SeedHoldStates
          /\ s.lastRefusal \in RefusalReasons
          /\ s.admission \in {<<r, g, k, b, live>>:
                    r \in 0..2, g \in 0..2, k \in 0..2,
                    b \in RosterStates,
                    live \in BOOLEAN}
OrderedConfirm == s.newConfirmReady => s.verifiedExisting /\ s.existingConfirm
DurableBeforeNewConfirm == s.newConfirmSent => s.newConfirmReady /\ s.durableBeforeSend
WelcomeBound == s.joined =>
    <<s.admission[1], s.admission[2], s.admission[3], s.admission[4]>>
        = <<s.attempt, TargetGroup, TargetSigner, "bound">>
TrustRequiresJoined ==
    /\ (s.mode = "first" /\ s.trusted) => (s.joined /\ s.joinRecorded /\ s.trustedGroup = 1)
    /\ (s.mode = "move" /\ s.trustedGroup = 2) => (s.joined /\ s.joinRecorded /\ s.movePhase = "made")
MoveKeepsOriginalTrustUntilMade ==
    (s.mode = "move" /\ s.movePhase # "made") => (s.trusted /\ s.trustedGroup = 1)
MoveCutRequiresFirstCommit ==
    (s.mode = "move" /\ s.trustedGroup = 2) => (s.movePhase = "made" /\ s.firstSelected)
ExpectationConsumed == s.joined => ~s.expected
MadeRequiresFirstCommit == s.made => s.firstSelected
(* History monitor records the pre-admission expectation/deadline. It is not
   an extra implementation field. Cancellation linearizes at withdrawal,
   not at the user's first tap; atomic admission consumes the expectation. *)
AdmissionRequiresLiveExpectation == s.joined => s.admission[5]
(* These history monitors are never read by an enabling condition. They retain
   the current attempt's recording and retirement across restart; only a fresh
   authenticated attempt resets them. Old peer work remains indexed by ref. *)
AdmissionRespectsAttemptHistory == s.joined =>
    /\ s.admission[1] = s.recordedRef /\ ~s.retired
DurableCancelBlocksAdmission == s.joined => ~s.cancelPersisted
D41CrossGroupReserved ==
    (s.expected /\ ~s.expired) => s.expectedRef \notin s.consumedByOther
QuarantineBlocksWelcome == ~s.joinedWhileQuarantined
ResetCutoffEnforced == s.ordinaryJoin # "pre"
NoWelcomeReleasedPastDeadline == (s.emitted \cap s.welcomeExpired) = {}
SeedHoldBlocksPrivateKp == s.seedHold # "kp_during_hold"

WaitingEventuallyResolved == s.waiting ~> ~s.waiting
SeedHoldEventuallyReleases == (s.seedHold = "held") ~> (s.seedHold # "held")

(* These are expected-failure reachability probes, not safety guarantees. *)
NoSuccessfulJoin == ~s.trusted
NoFreshSameGroupJoin == ~(s.mode = "first" /\ s.trusted /\ s.attempt = 2 /\ 1 \in s.emitted)
NoPartialRecordCrash == ~(s.crashed /\ s.waiting /\ ~s.expected /\ ~s.joined)
NoLateOldPeerWork == ~(s.attempt = 2 /\ 1 \in s.sentConfirms /\ 1 \notin s.emitted)
NoMoveMade == ~(s.mode = "move" /\ s.movePhase = "made" /\ s.trustedGroup = 2)
NoDurableCancelCrash == ~(s.crashed /\ s.cancelMarker)
NoResetCutoffBypass == ~s.bypassedResetCutoff
NoQuarantineRestartJoin == ~(s.joined /\ s.quarantineUsed)
NoD41Refusal == s.lastRefusal # "d41_reserved"
NoMissingLinkProfileRefusal == ~(s.lastRefusal = "missing_link_profile" /\ s.expected /\ ~s.joined)
NoOtherGroupConsume == s.consumedByOther = {}
NoPostCutoffOrdinaryJoin == s.ordinaryJoin = "none"
NoSeedAdopted == s.seedHold # "adopted"
NoSeedHoldExpired == s.seedHold # "expired"
NoPrivateKpIssued == s.seedHold # "kp_issued"
=============================================================================
