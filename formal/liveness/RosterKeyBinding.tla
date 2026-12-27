------------------------ MODULE RosterKeyBinding ------------------------
(* Bounded TLA+ model of MDK's device-roster key binding (marmot#521),
   Device-Group Move trust cutover & foreign-key-stripped rejection carry
   (marmot#520), and UnlinkedPublishGate fail-closed recovery & SIGN_OUT_STEP
   isolation (mdk#2628 D67, mdk#3801).

   Models two roster slots (slot 1 = founder with key 1, slot 2 = linking /
   moving device with key 2), two device groups ("orig" and "dest"), and the
   per-account UnlinkedPublishGate across at most one process crash and one
   transient storage lookup error.
*)
EXTENDS Naturals, TLC

CONSTANT FairRun

Keys == {0, 1, 2}

VARIABLES
    \* Roster key-binding state for slot 2 in the original device group.
    leaf2, roster2, bound2, rejected2Reason, rejected2Key, everAdded2,
    \* Device-Group Move state from "orig" to "dest".
    movePhase, trustedGroup, destFirstCommit, destCarriedRejected,
    destCarriedKey, origMarkedMoved,
    \* Durable unlink state and volatile UnlinkedPublishGate state.
    storedRemoved, removedWasFailedLinkUndo, accountUnlinked,
    gateChecked, gateExplicitStop, gateStop, gatePendingRecheck,
    signOutStepActive,
    \* Bounded faults and specification monitors.
    crashed, crashUsed, transientStorageErr, transientErrUsed,
    publishedOrdinaryAfterUnlink, publishedOrdinarySuccess,
    publishedSignOutStep, sawTransientClosed,
    sawCrashBetweenRemovalAndMark, sawFailedLinkUndoLifted,
    sawInlineAddAndRemove

rosterVars == <<leaf2, roster2, bound2, rejected2Reason, rejected2Key, everAdded2>>
moveVars == <<movePhase, trustedGroup, destFirstCommit, destCarriedRejected,
              destCarriedKey, origMarkedMoved>>
gateVars == <<storedRemoved, removedWasFailedLinkUndo, accountUnlinked,
              gateChecked, gateExplicitStop, gateStop, gatePendingRecheck,
              signOutStepActive>>
faultMonitorVars == <<crashed, crashUsed, transientStorageErr, transientErrUsed,
                      publishedOrdinaryAfterUnlink, publishedOrdinarySuccess,
                      publishedSignOutStep, sawTransientClosed,
                      sawCrashBetweenRemovalAndMark, sawFailedLinkUndoLifted,
                      sawInlineAddAndRemove>>

vars == <<rosterVars, moveVars, gateVars, faultMonitorVars>>

Live == ~crashed
RealUnlinked == accountUnlinked \/ (storedRemoved /\ ~removedWasFailedLinkUndo)
TrustedOrigActive == trustedGroup = "orig" /\ ~storedRemoved /\ ~accountUnlinked

Init ==
    /\ leaf2 = 0
    /\ roster2 = 0
    /\ bound2 = 0
    /\ rejected2Reason = "none"
    /\ rejected2Key = 0
    /\ everAdded2 = FALSE
    /\ movePhase = "none"
    /\ trustedGroup = "orig"
    /\ destFirstCommit = FALSE
    /\ destCarriedRejected = FALSE
    /\ destCarriedKey = 0
    /\ origMarkedMoved = FALSE
    /\ storedRemoved = FALSE
    /\ removedWasFailedLinkUndo = FALSE
    /\ accountUnlinked = FALSE
    /\ gateChecked = FALSE
    /\ gateExplicitStop = FALSE
    /\ gateStop = FALSE
    /\ gatePendingRecheck = FALSE
    /\ signOutStepActive = FALSE
    /\ crashed = FALSE
    /\ crashUsed = FALSE
    /\ transientStorageErr = FALSE
    /\ transientErrUsed = FALSE
    /\ publishedOrdinaryAfterUnlink = FALSE
    /\ publishedOrdinarySuccess = FALSE
    /\ publishedSignOutStep = FALSE
    /\ sawTransientClosed = FALSE
    /\ sawCrashBetweenRemovalAndMark = FALSE
    /\ sawFailedLinkUndoLifted = FALSE
    /\ sawInlineAddAndRemove = FALSE

(* ---------------- Roster Key Binding (marmot#521) ---------------- *)

(* Inline Commit adding slot 2's leaf (key 2) and setting its roster entry
   inline with tag_signature_key = 2 (roster_key_binding::validate_commit). *)
CommitAddInline ==
    /\ Live
    /\ ~everAdded2
    /\ leaf2 = 0
    /\ roster2 = 0
    /\ bound2 = 0
    /\ ~storedRemoved
    /\ ~accountUnlinked
    /\ leaf2' = 2
    /\ roster2' = 2
    /\ bound2' = 2
    /\ everAdded2' = TRUE
    /\ rejected2Reason' = "none"
    /\ rejected2Key' = 0
    /\ UNCHANGED <<moveVars, gateVars, faultMonitorVars>>

(* Standalone or Commit SetDevice on an existing slot keeps tag_signature_key
   unchanged and never creates a new slot without an inline Add. *)
StandaloneSetDeviceExisting ==
    /\ Live
    /\ roster2 # 0
    /\ ~storedRemoved
    /\ ~accountUnlinked
    /\ roster2' = roster2
    /\ UNCHANGED <<leaf2, bound2, rejected2Reason, rejected2Key, everAdded2,
                   moveVars, gateVars, faultMonitorVars>>

(* Standalone Update proposal or Commit update-path leaf preserves the leaf's
   signature key (roster_key_binding::keeps_signature_key). *)
CommitLeafUpdate ==
    /\ Live
    /\ leaf2 # 0
    /\ ~storedRemoved
    /\ ~accountUnlinked
    /\ leaf2' = leaf2
    /\ UNCHANGED <<roster2, bound2, rejected2Reason, rejected2Key, everAdded2,
                   moveVars, gateVars, faultMonitorVars>>

(* Inline Commit removing slot 2's leaf AND keyed roster entry together,
   recording a Removed rejected slot with slot 2's own key, and arming the
   durable engine removal + volatile publish stop before account.json is marked. *)
CommitRemoveInlineAsUnlink ==
    /\ Live
    /\ trustedGroup = "orig"
    /\ leaf2 = 2
    /\ roster2 = 2
    /\ ~storedRemoved
    /\ ~accountUnlinked
    /\ leaf2' = 0
    /\ roster2' = 0
    /\ rejected2Reason' = "removed"
    /\ rejected2Key' = 2
    /\ storedRemoved' = TRUE
    /\ removedWasFailedLinkUndo' = FALSE
    /\ gateExplicitStop' = TRUE
    /\ gateChecked' = TRUE
    /\ gateStop' = TRUE
    /\ gatePendingRecheck' = FALSE
    /\ sawInlineAddAndRemove' = TRUE
    /\ UNCHANGED <<bound2, everAdded2, moveVars, accountUnlinked, signOutStepActive,
                   crashed, crashUsed, transientStorageErr, transientErrUsed,
                   publishedOrdinaryAfterUnlink, publishedOrdinarySuccess,
                   publishedSignOutStep, sawTransientClosed,
                   sawCrashBetweenRemovalAndMark, sawFailedLinkUndoLifted>>

(* D40 failed-link undo: removes slot 2's leaf + entry inline and sets a
   stored removal stop that lift_failed_link_publish_stop may later lift. *)
CommitRemoveInlineAsFailedLinkUndo ==
    /\ Live
    /\ trustedGroup = "orig"
    /\ movePhase = "none"
    /\ leaf2 = 2
    /\ roster2 = 2
    /\ ~storedRemoved
    /\ ~accountUnlinked
    /\ leaf2' = 0
    /\ roster2' = 0
    /\ rejected2Reason' = "removed"
    /\ rejected2Key' = 2
    /\ storedRemoved' = TRUE
    /\ removedWasFailedLinkUndo' = TRUE
    /\ gateExplicitStop' = TRUE
    /\ gateChecked' = TRUE
    /\ gateStop' = TRUE
    /\ gatePendingRecheck' = FALSE
    /\ UNCHANGED <<bound2, everAdded2, moveVars, accountUnlinked, signOutStepActive,
                   faultMonitorVars>>

(* Rejecting an unrecognized sign-in writes NotMe with NO tag_signature_key. *)
CommitSetRejectedNotMe ==
    /\ Live
    /\ leaf2 = 0
    /\ roster2 = 0
    /\ bound2 = 0
    /\ rejected2Reason = "none"
    /\ rejected2Reason' = "not_me"
    /\ rejected2Key' = 0
    /\ UNCHANGED <<leaf2, roster2, bound2, everAdded2, moveVars, gateVars, faultMonitorVars>>

(* Refreshing an existing Removed rejected slot preserves its exact slot key. *)
CommitRefreshRemovedRecord ==
    /\ Live
    /\ rejected2Reason = "removed"
    /\ rejected2Key = 2
    /\ rejected2Key' = rejected2Key
    /\ UNCHANGED <<leaf2, roster2, bound2, rejected2Reason, everAdded2,
                   moveVars, gateVars, faultMonitorVars>>

(* ---------------- Device-Group Move ---------------- *)

StartMove ==
    /\ Live
    /\ TrustedOrigActive
    /\ leaf2 = 2
    /\ roster2 = 2
    /\ movePhase = "none"
    /\ movePhase' = "waiting"
    /\ UNCHANGED <<rosterVars, trustedGroup, destFirstCommit, destCarriedRejected,
                   destCarriedKey, origMarkedMoved, gateVars, faultMonitorVars>>

(* Joining the destination Welcome transitions Waiting -> Joined WITHOUT
   cutting trust away from "orig" (accept_welcome in cross/device_group_moves.rs). *)
JoinDestMove ==
    /\ Live
    /\ ~RealUnlinked
    /\ movePhase = "waiting"
    /\ movePhase' = "joined"
    /\ trustedGroup' = trustedGroup
    /\ UNCHANGED <<rosterVars, destFirstCommit, destCarriedRejected,
                   destCarriedKey, origMarkedMoved, gateVars, faultMonitorVars>>

(* Device's first own Commit lands on the selected destination branch. *)
DestFirstCommit ==
    /\ Live
    /\ ~RealUnlinked
    /\ movePhase = "joined"
    /\ ~destFirstCommit
    /\ destFirstCommit' = TRUE
    /\ UNCHANGED <<rosterVars, movePhase, trustedGroup, destCarriedRejected,
                   destCarriedKey, origMarkedMoved, gateVars, faultMonitorVars>>

(* Atomic local Made cutover (commit_device_group_move_made): requires selected
   first-own destination Commit, cuts trust to "dest", and advances Joined -> Made. *)
CommitMoveMade ==
    /\ Live
    /\ ~RealUnlinked
    /\ movePhase = "joined"
    /\ destFirstCommit
    /\ movePhase' = "made"
    /\ trustedGroup' = "dest"
    /\ destCarriedKey' = 0
    /\ UNCHANGED <<rosterVars, destFirstCommit, destCarriedRejected,
                   origMarkedMoved, gateVars, faultMonitorVars>>

(* carry_move_rejections strips tag_signature_key = None (destCarriedKey = 0)
   because the destination group cannot check keys from another group (marmot#520). *)
CarryRejectionToDest ==
    /\ Live
    /\ ~RealUnlinked
    /\ movePhase = "made"
    /\ trustedGroup = "dest"
    /\ ~destCarriedRejected
    /\ destCarriedRejected' = TRUE
    /\ destCarriedKey' = 0
    /\ UNCHANGED <<rosterVars, movePhase, trustedGroup, destFirstCommit,
                   origMarkedMoved, gateVars, faultMonitorVars>>

(* finish_old_moved_status marks own slot Moved in "orig" after Made. *)
MarkOrigMoved ==
    /\ Live
    /\ ~RealUnlinked
    /\ movePhase = "made"
    /\ trustedGroup = "dest"
    /\ ~origMarkedMoved
    /\ origMarkedMoved' = TRUE
    /\ UNCHANGED <<rosterVars, movePhase, trustedGroup, destFirstCommit,
                   destCarriedRejected, destCarriedKey, gateVars, faultMonitorVars>>

(* forget_group_local(orig) + complete_device_group_move finishes the move. *)
FinishMoveCleanup ==
    /\ Live
    /\ ~RealUnlinked
    /\ movePhase = "made"
    /\ trustedGroup = "dest"
    /\ destCarriedRejected
    /\ origMarkedMoved
    /\ movePhase' = "finished"
    /\ UNCHANGED <<rosterVars, trustedGroup, destFirstCommit, destCarriedRejected,
                   destCarriedKey, origMarkedMoved, gateVars, faultMonitorVars>>

(* finish_move_before_made forgets only "dest" and preserves trust in "orig". *)
FailMoveBeforeMade ==
    /\ Live
    /\ movePhase \in {"waiting", "joined"}
    /\ movePhase' = "failed"
    /\ destFirstCommit' = FALSE
    /\ UNCHANGED <<rosterVars, trustedGroup, destCarriedRejected, destCarriedKey,
                   origMarkedMoved, gateVars, faultMonitorVars>>

(* ---------------- UnlinkedPublishGate (D67, mdk#3801) ---------------- *)

(* Persist account.unlinked = TRUE after durable engine removal (mark_device_unlinked). *)
MarkAccountUnlinked ==
    /\ Live
    /\ storedRemoved
    /\ ~removedWasFailedLinkUndo
    /\ ~accountUnlinked
    /\ accountUnlinked' = TRUE
    /\ gateExplicitStop' = TRUE
    /\ gateChecked' = TRUE
    /\ gateStop' = TRUE
    /\ gatePendingRecheck' = FALSE
    /\ UNCHANGED <<rosterVars, moveVars, storedRemoved, removedWasFailedLinkUndo,
                   signOutStepActive, faultMonitorVars>>

InjectTransientStorageError ==
    /\ Live
    /\ ~transientStorageErr
    /\ ~transientErrUsed
    /\ ~gateChecked
    /\ transientStorageErr' = TRUE
    /\ transientErrUsed' = TRUE
    /\ UNCHANGED <<rosterVars, moveVars, gateVars, crashed, crashUsed,
                   publishedOrdinaryAfterUnlink, publishedOrdinarySuccess,
                   publishedSignOutStep, sawTransientClosed,
                   sawCrashBetweenRemovalAndMark, sawFailedLinkUndoLifted,
                   sawInlineAddAndRemove>>

ClearTransientStorageError ==
    /\ Live
    /\ transientStorageErr
    /\ transientStorageErr' = FALSE
    /\ UNCHANGED <<rosterVars, moveVars, gateVars, crashed, crashUsed,
                   transientErrUsed, publishedOrdinaryAfterUnlink,
                   publishedOrdinarySuccess, publishedSignOutStep,
                   sawTransientClosed, sawCrashBetweenRemovalAndMark,
                   sawFailedLinkUndoLifted, sawInlineAddAndRemove>>

(* First-use resolution of AccountPublishStop (resolve_publish_stop_entry):
   transient error fails closed with pending_recheck = TRUE; otherwise checks
   both account.unlinked AND stored device-group removal. *)
ResolvePublishStop ==
    /\ Live
    /\ ~gateChecked
    /\ ~gatePendingRecheck
    /\ IF transientStorageErr
       THEN /\ gatePendingRecheck' = TRUE
            /\ gateStop' = TRUE
            /\ gateChecked' = FALSE
            /\ gateExplicitStop' = gateExplicitStop
            /\ sawTransientClosed' = TRUE
       ELSE IF accountUnlinked \/ storedRemoved
            THEN /\ gateExplicitStop' = TRUE
                 /\ gateChecked' = TRUE
                 /\ gateStop' = TRUE
                 /\ gatePendingRecheck' = FALSE
                 /\ sawTransientClosed' = sawTransientClosed
            ELSE /\ gateChecked' = TRUE
                 /\ gatePendingRecheck' = FALSE
                 /\ gateStop' = gateExplicitStop
                 /\ gateExplicitStop' = gateExplicitStop
                 /\ sawTransientClosed' = sawTransientClosed
    /\ UNCHANGED <<rosterVars, moveVars, storedRemoved, removedWasFailedLinkUndo,
                   accountUnlinked, signOutStepActive, crashed, crashUsed,
                   transientStorageErr, transientErrUsed,
                   publishedOrdinaryAfterUnlink, publishedOrdinarySuccess,
                   publishedSignOutStep, sawCrashBetweenRemovalAndMark,
                   sawFailedLinkUndoLifted, sawInlineAddAndRemove>>

(* Existing UnlinkedPublishGate retries resolve_publish_stop_entry when
   pending_recheck is set and storage has recovered (mdk#3801). *)
RetryGatePublish ==
    /\ Live
    /\ gatePendingRecheck
    /\ ~transientStorageErr
    /\ IF accountUnlinked \/ storedRemoved
       THEN /\ gateExplicitStop' = TRUE
            /\ gateChecked' = TRUE
            /\ gateStop' = TRUE
            /\ gatePendingRecheck' = FALSE
       ELSE /\ gateChecked' = TRUE
            /\ gatePendingRecheck' = FALSE
            /\ gateStop' = gateExplicitStop
            /\ gateExplicitStop' = gateExplicitStop
    /\ UNCHANGED <<rosterVars, moveVars, storedRemoved, removedWasFailedLinkUndo,
                   accountUnlinked, signOutStepActive, faultMonitorVars>>

(* Clean note_no_stored_device_group_removal clears a pending transient stop
   when no stored removal exists (mdk#3801). *)
NoteNoStoredRemovalLive ==
    /\ Live
    /\ gatePendingRecheck
    /\ ~transientStorageErr
    /\ ~storedRemoved
    /\ IF accountUnlinked
       THEN /\ gateExplicitStop' = TRUE
            /\ gateChecked' = TRUE
            /\ gateStop' = TRUE
            /\ gatePendingRecheck' = FALSE
       ELSE /\ gateChecked' = TRUE
            /\ gatePendingRecheck' = FALSE
            /\ gateStop' = gateExplicitStop
            /\ gateExplicitStop' = gateExplicitStop
    /\ UNCHANGED <<rosterVars, moveVars, storedRemoved, removedWasFailedLinkUndo,
                   accountUnlinked, signOutStepActive, faultMonitorVars>>

(* lift_failed_link_publish_stop (D40): clears stop ONLY for a failed-link undo,
   never for a real account unlink. *)
LiftFailedLinkPublishStop ==
    /\ Live
    /\ storedRemoved
    /\ removedWasFailedLinkUndo
    /\ ~accountUnlinked
    /\ storedRemoved' = FALSE
    /\ removedWasFailedLinkUndo' = FALSE
    /\ gateExplicitStop' = FALSE
    /\ gateChecked' = TRUE
    /\ gateStop' = FALSE
    /\ gatePendingRecheck' = FALSE
    /\ sawFailedLinkUndoLifted' = TRUE
    /\ UNCHANGED <<rosterVars, moveVars, accountUnlinked, signOutStepActive,
                   crashed, crashUsed, transientStorageErr, transientErrUsed,
                   publishedOrdinaryAfterUnlink, publishedOrdinarySuccess,
                   publishedSignOutStep, sawTransientClosed,
                   sawCrashBetweenRemovalAndMark, sawInlineAddAndRemove>>

(* Ordinary account publish outside SIGN_OUT_STEP requires a resolved open gate. *)
AttemptOrdinaryPublish ==
    /\ Live
    /\ gateChecked
    /\ ~signOutStepActive
    /\ ~gateStop
    /\ publishedOrdinarySuccess' = TRUE
    /\ publishedOrdinaryAfterUnlink' = (publishedOrdinaryAfterUnlink \/ RealUnlinked)
    /\ UNCHANGED <<rosterVars, moveVars, gateVars, crashed, crashUsed,
                   transientStorageErr, transientErrUsed,
                   publishedSignOutStep, sawTransientClosed,
                   sawCrashBetweenRemovalAndMark, sawFailedLinkUndoLifted,
                   sawInlineAddAndRemove>>

(* Scoped publish_as_sign_out_step (SIGN_OUT_STEP task-local) passes stop only
   for the sign-out step itself while ordinary publishers stay refused. *)
BeginSignOutStep ==
    /\ Live
    /\ gateChecked
    /\ gateStop
    /\ ~signOutStepActive
    /\ signOutStepActive' = TRUE
    /\ UNCHANGED <<rosterVars, moveVars, storedRemoved, removedWasFailedLinkUndo,
                   accountUnlinked, gateChecked, gateExplicitStop, gateStop,
                   gatePendingRecheck, faultMonitorVars>>

AttemptSignOutStepPublish ==
    /\ Live
    /\ gateChecked
    /\ gateStop
    /\ signOutStepActive
    /\ publishedSignOutStep' = TRUE
    /\ UNCHANGED <<rosterVars, moveVars, gateVars, crashed, crashUsed,
                   transientStorageErr, transientErrUsed,
                   publishedOrdinaryAfterUnlink, publishedOrdinarySuccess,
                   sawTransientClosed, sawCrashBetweenRemovalAndMark,
                   sawFailedLinkUndoLifted, sawInlineAddAndRemove>>

EndSignOutStep ==
    /\ Live
    /\ signOutStepActive
    /\ signOutStepActive' = FALSE
    /\ UNCHANGED <<rosterVars, moveVars, storedRemoved, removedWasFailedLinkUndo,
                   accountUnlinked, gateChecked, gateExplicitStop, gateStop,
                   gatePendingRecheck, faultMonitorVars>>

(* Process crash wipes volatile UnlinkedPublishGate state while durable SQLite
   (roster, move, storedRemoved) and account.json (accountUnlinked) survive. *)
Crash ==
    /\ Live
    /\ ~crashUsed
    /\ crashed' = TRUE
    /\ crashUsed' = TRUE
    /\ gateChecked' = FALSE
    /\ gateExplicitStop' = FALSE
    /\ gateStop' = FALSE
    /\ gatePendingRecheck' = FALSE
    /\ signOutStepActive' = FALSE
    /\ sawCrashBetweenRemovalAndMark' =
           (sawCrashBetweenRemovalAndMark \/ (storedRemoved /\ ~removedWasFailedLinkUndo /\ ~accountUnlinked))
    /\ UNCHANGED <<rosterVars, moveVars, storedRemoved, removedWasFailedLinkUndo,
                   accountUnlinked, transientStorageErr, transientErrUsed,
                   publishedOrdinaryAfterUnlink, publishedOrdinarySuccess,
                   publishedSignOutStep, sawTransientClosed,
                   sawFailedLinkUndoLifted, sawInlineAddAndRemove>>

Restart ==
    /\ crashed
    /\ crashed' = FALSE
    /\ UNCHANGED <<rosterVars, moveVars, gateVars, crashUsed,
                   transientStorageErr, transientErrUsed,
                   publishedOrdinaryAfterUnlink, publishedOrdinarySuccess,
                   publishedSignOutStep, sawTransientClosed,
                   sawCrashBetweenRemovalAndMark, sawFailedLinkUndoLifted,
                   sawInlineAddAndRemove>>

Next ==
    \/ CommitAddInline
    \/ StandaloneSetDeviceExisting
    \/ CommitLeafUpdate
    \/ CommitRemoveInlineAsUnlink
    \/ CommitRemoveInlineAsFailedLinkUndo
    \/ CommitSetRejectedNotMe
    \/ CommitRefreshRemovedRecord
    \/ StartMove
    \/ JoinDestMove
    \/ DestFirstCommit
    \/ CommitMoveMade
    \/ CarryRejectionToDest
    \/ MarkOrigMoved
    \/ FinishMoveCleanup
    \/ FailMoveBeforeMade
    \/ MarkAccountUnlinked
    \/ InjectTransientStorageError
    \/ ClearTransientStorageError
    \/ ResolvePublishStop
    \/ RetryGatePublish
    \/ NoteNoStoredRemovalLive
    \/ LiftFailedLinkPublishStop
    \/ AttemptOrdinaryPublish
    \/ BeginSignOutStep
    \/ AttemptSignOutStepPublish
    \/ EndSignOutStep
    \/ Crash
    \/ Restart

Fairness ==
    /\ WF_vars(Restart)
    /\ WF_vars(ClearTransientStorageError)
    /\ WF_vars(ResolvePublishStop)
    /\ WF_vars(RetryGatePublish)
    /\ WF_vars(NoteNoStoredRemovalLive)
    /\ WF_vars(FailMoveBeforeMade)
    /\ WF_vars(CommitMoveMade)
    /\ WF_vars(CarryRejectionToDest)
    /\ WF_vars(MarkOrigMoved)
    /\ WF_vars(FinishMoveCleanup)

Spec == Init /\ [][Next]_vars /\ (FairRun => Fairness)

(* ---------------- Safety Invariants ---------------- *)

TypeOK ==
    /\ leaf2 \in Keys
    /\ roster2 \in Keys
    /\ bound2 \in {0, 2}
    /\ rejected2Reason \in {"none", "not_me", "removed"}
    /\ rejected2Key \in Keys
    /\ everAdded2 \in BOOLEAN
    /\ movePhase \in {"none", "waiting", "joined", "made", "finished", "failed"}
    /\ trustedGroup \in {"orig", "dest"}
    /\ destFirstCommit \in BOOLEAN
    /\ destCarriedRejected \in BOOLEAN
    /\ destCarriedKey \in Keys
    /\ origMarkedMoved \in BOOLEAN
    /\ storedRemoved \in BOOLEAN
    /\ removedWasFailedLinkUndo \in BOOLEAN
    /\ accountUnlinked \in BOOLEAN
    /\ gateChecked \in BOOLEAN
    /\ gateExplicitStop \in BOOLEAN
    /\ gateStop \in BOOLEAN
    /\ gatePendingRecheck \in BOOLEAN
    /\ signOutStepActive \in BOOLEAN
    /\ crashed \in BOOLEAN
    /\ crashUsed \in BOOLEAN
    /\ transientStorageErr \in BOOLEAN
    /\ transientErrUsed \in BOOLEAN
    /\ publishedOrdinaryAfterUnlink \in BOOLEAN
    /\ publishedOrdinarySuccess \in BOOLEAN
    /\ publishedSignOutStep \in BOOLEAN
    /\ sawTransientClosed \in BOOLEAN
    /\ sawCrashBetweenRemovalAndMark \in BOOLEAN
    /\ sawFailedLinkUndoLifted \in BOOLEAN
    /\ sawInlineAddAndRemove \in BOOLEAN

(* Active leaf signature key and keyed roster entry always agree (bijection). *)
LeafKeyMatchesRoster ==
    leaf2 = roster2

(* Once slot 2 is bound to a signature key, neither its leaf nor its roster
   entry may ever change to a different key. *)
SlotKeyImmutable ==
    /\ (leaf2 # 0 => leaf2 = bound2)
    /\ (roster2 # 0 => roster2 = bound2)

(* A rejected-slot record carrying a tag_signature_key must have reason Removed
   and keep only its own slot's bound key. *)
RemovedRecordPreservesSlotKey ==
    rejected2Key # 0 => (rejected2Reason = "removed" /\ bound2 = rejected2Key)

(* Device-Group Move keeps trust on "orig" through Waiting, Joined, and Failed,
   cutting trust to "dest" only at Made / Finished. *)
MoveTrustCutRequiresMade ==
    (trustedGroup = "dest") <=> (movePhase \in {"made", "finished"})

(* Move never reaches Made / Finished without selected first-own Commit proof. *)
MoveMadeRequiresFirstCommit ==
    (movePhase \in {"made", "finished"}) => destFirstCommit

(* Carried rejections in the destination device group strip foreign keys. *)
CarriedRejectionStripsForeignKey ==
    destCarriedKey = 0

(* No ordinary publish ever succeeds once the device is unlinked (even across
   a crash between durable engine removal and durable account.json mark). *)
NoOrdinaryPublishAfterUnlink ==
    ~publishedOrdinaryAfterUnlink

(* A transient storage lookup error always fails closed and stays unchecked
   until resolved. *)
TransientErrorFailsClosed ==
    gatePendingRecheck => (gateStop /\ ~gateChecked)

(* Explicit stop is set only while backed by a durable removal or unlink mark. *)
ExplicitStopRequiresReason ==
    gateExplicitStop => (accountUnlinked \/ storedRemoved)

(* Failed-link undo never lifts a real account unlink stop. *)
FailedLinkUndoNeverLiftsRealUnlink ==
    accountUnlinked => (~gateChecked \/ gateStop)

(* ---------------- Temporal Liveness Properties ---------------- *)

(* Once a transient lookup error leaves a gate in pending_recheck, it
   eventually resolves cleanly instead of staying permanently bricked. *)
TransientGateEventuallyResolves ==
    gatePendingRecheck ~>
        (~gatePendingRecheck /\ gateChecked /\ (~gateStop \/ accountUnlinked \/ storedRemoved))

(* Every started Device-Group Move eventually finishes cleanup or fails
   cleanly (unless the account is unlinked for real). *)
MoveEventuallyResolves ==
    (movePhase \in {"waiting", "joined", "made"}) ~>
        (movePhase \in {"finished", "failed"} \/ RealUnlinked)

(* A crashed process eventually restarts. *)
CrashEventuallyRecovers ==
    crashed ~> ~crashed

(* ---------------- Reachability Witnesses (negated invariants) ---------------- *)

NoInlineAddAndRemove ==
    ~(sawInlineAddAndRemove /\ rejected2Reason = "removed" /\ rejected2Key = 2)

NoMoveMadeAndFinished ==
    ~(movePhase = "finished" /\ trustedGroup = "dest" /\ destCarriedRejected /\ origMarkedMoved)

NoMoveFailedKeepsOrig ==
    ~(movePhase = "failed" /\ trustedGroup = "orig")

NoCrashBetweenRemovalAndMark ==
    ~(sawCrashBetweenRemovalAndMark /\ ~crashed /\ gateChecked /\ gateStop /\ ~publishedOrdinaryAfterUnlink)

NoTransientErrorRecovery ==
    ~(sawTransientClosed /\ ~gatePendingRecheck /\ gateChecked /\ ~gateStop /\ publishedOrdinarySuccess)

NoSignOutStepPublish ==
    ~(publishedSignOutStep /\ gateStop /\ ~publishedOrdinaryAfterUnlink)

NoFailedLinkUndoLifted ==
    ~(sawFailedLinkUndoLifted /\ ~gateStop /\ publishedOrdinarySuccess)

=============================================================================
