------------------------ MODULE RosterKeyBinding ------------------------
(* Bounded TLA+ model of MDK's device-roster key binding (marmot#521),
   Device-Group Move trust cutover & foreign-key-stripped rejection carry
   (marmot#520), post-Made destination undo unlinking (mdk#3011), and
   UnlinkedPublishGate fail-closed recovery & SIGN_OUT_STEP isolation
   (mdk#2628 D67, mdk#3801).

   Models two active roster slots (slot 1 = founder with key 1, slot 2 =
   linking/moving device with key 2), a previously removed third slot in "orig"
   with tag_signature_key = 1 (origRemovedKey) that Device-Group Move carries
   into "dest", two device groups ("orig" and "dest"), and the per-account
   UnlinkedPublishGate across at most one process crash and one transient
   storage lookup error.
*)
EXTENDS Naturals, TLC

CONSTANTS FairRun, TrackWitnesses

Keys == {0, 1, 2}
OrigRemovedKey == 1

VARIABLES
    \* Roster key-binding state for slot 2 in the original device group.
    leaf2, roster2, bound2, rejected2Reason, rejected2Key, everAdded2,
    \* Device-Group Move state from "orig" to "dest".
    movePhase, trustedGroup, destFirstCommit, destCarriedRejected,
    destCarriedKey, origMarkedMoved,
    \* Durable unlink state and volatile UnlinkedPublishGate state.
    \* Note: failed-link undo vs. real unlink is derived from roster & move
    \* provenance (trustedGroup = "orig" /\ rejected2Reason = "none"), matching
    \* AppClient::removal_undid_failed_link (device_pairing/live.rs:2528-2570).
    storedRemoved, accountUnlinked,
    gateChecked, gateExplicitStop, gateStop, gatePendingRecheck,
    signOutStepActive,
    \* Bounded faults and specification monitors.
    crashed, crashUsed, transientStorageErr, transientErrUsed,
    publishedOrdinaryAfterUnlink, publishedOrdinarySuccess,
    publishedSignOutStep, sawTransientClosed,
    sawCrashBetweenRemovalAndMark, sawFailedLinkUndoLifted,
    sawInlineAddAndRemove, sawOrdinaryRefusedDuringSignOut,
    sawDestUndoAfterMadeUnlinked

rosterVars == <<leaf2, roster2, bound2, rejected2Reason, rejected2Key, everAdded2>>
moveVars == <<movePhase, trustedGroup, destFirstCommit, destCarriedRejected,
              destCarriedKey, origMarkedMoved>>
gateVars == <<storedRemoved, accountUnlinked,
              gateChecked, gateExplicitStop, gateStop, gatePendingRecheck,
              signOutStepActive>>
faultMonitorVars == <<crashed, crashUsed, transientStorageErr, transientErrUsed,
                      publishedOrdinaryAfterUnlink, publishedOrdinarySuccess,
                      publishedSignOutStep, sawTransientClosed,
                      sawCrashBetweenRemovalAndMark, sawFailedLinkUndoLifted,
                      sawInlineAddAndRemove, sawOrdinaryRefusedDuringSignOut,
                      sawDestUndoAfterMadeUnlinked>>

vars == <<rosterVars, moveVars, gateVars, faultMonitorVars>>

Live == ~crashed

(* Matches AppClient::removal_undid_failed_link: a stored removal is a liftable
   failed-link undo ONLY on a non-moved original device group whose roster left
   no `removed` record for slot 2. A post-Made destination removal ALWAYS counts
   as a real unlink even when its roster has no `removed` record (mdk#3011). *)
IsFailedLinkUndo ==
    storedRemoved /\ trustedGroup = "orig" /\ rejected2Reason = "none" /\ ~accountUnlinked

RealUnlinked ==
    accountUnlinked \/ (storedRemoved /\ ~IsFailedLinkUndo)

TrustedOrigActive ==
    trustedGroup = "orig" /\ ~storedRemoved /\ ~accountUnlinked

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
    /\ sawOrdinaryRefusedDuringSignOut = FALSE
    /\ sawDestUndoAfterMadeUnlinked = FALSE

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
    /\ gateExplicitStop' = TRUE
    /\ gateChecked' = TRUE
    /\ gateStop' = TRUE
    /\ gatePendingRecheck' = FALSE
    /\ sawInlineAddAndRemove' = (sawInlineAddAndRemove \/ TrackWitnesses)
    /\ UNCHANGED <<bound2, everAdded2, moveVars, accountUnlinked, signOutStepActive,
                   crashed, crashUsed, transientStorageErr, transientErrUsed,
                   publishedOrdinaryAfterUnlink, publishedOrdinarySuccess,
                   publishedSignOutStep, sawTransientClosed,
                   sawCrashBetweenRemovalAndMark, sawFailedLinkUndoLifted,
                   sawOrdinaryRefusedDuringSignOut, sawDestUndoAfterMadeUnlinked>>

(* D40 failed-link undo in "orig": removes slot 2's leaf + entry inline and
   leaves NO `removed` rejected-slot record (rejected2Reason = "none",
   rejected2Key = 0), which is how removal_undid_failed_link distinguishes it
   from a real unlink (device_pairing/live.rs:2528-2534). *)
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
    /\ rejected2Reason' = "none"
    /\ rejected2Key' = 0
    /\ storedRemoved' = TRUE
    /\ gateExplicitStop' = TRUE
    /\ gateChecked' = TRUE
    /\ gateStop' = TRUE
    /\ gatePendingRecheck' = FALSE
    /\ UNCHANGED <<bound2, everAdded2, moveVars, accountUnlinked, signOutStepActive,
                   faultMonitorVars>>

(* Post-Made destination removal (a_destination_undo_after_made_unlinks_the_moved_device,
   mdk#3011): even when the destination's roster leaves no `removed` record,
   removal from a group trusted via a Made move ALWAYS counts as a real unlink. *)
CommitRemoveInDestAfterMade ==
    /\ Live
    /\ trustedGroup = "dest"
    /\ movePhase \in {"made", "finished"}
    /\ ~storedRemoved
    /\ ~accountUnlinked
    /\ storedRemoved' = TRUE
    /\ gateExplicitStop' = TRUE
    /\ gateChecked' = TRUE
    /\ gateStop' = TRUE
    /\ gatePendingRecheck' = FALSE
    /\ sawDestUndoAfterMadeUnlinked' = (sawDestUndoAfterMadeUnlinked \/ TrackWitnesses)
    /\ UNCHANGED <<rosterVars, moveVars, accountUnlinked, signOutStepActive,
                   crashed, crashUsed, transientStorageErr, transientErrUsed,
                   publishedOrdinaryAfterUnlink, publishedOrdinarySuccess,
                   publishedSignOutStep, sawTransientClosed,
                   sawCrashBetweenRemovalAndMark, sawFailedLinkUndoLifted,
                   sawInlineAddAndRemove, sawOrdinaryRefusedDuringSignOut>>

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

(* carry_move_rejections carries an existing keyed "orig" rejection
   (OrigRemovedKey = 1) into "dest" while stripping tag_signature_key = None
   (destCarriedKey = 0, marmot#520). Runs independently of old-group cleanup
   in both Made and Finished phases (device_group_moves.rs:178-214). *)
CarryRejectionToDest ==
    /\ Live
    /\ ~RealUnlinked
    /\ movePhase \in {"made", "finished"}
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

(* forget_group_local(orig) + complete_device_group_move finishes the move
   independently of whether carry_move_rejections has settled yet. *)
FinishMoveCleanup ==
    /\ Live
    /\ ~RealUnlinked
    /\ movePhase = "made"
    /\ trustedGroup = "dest"
    /\ origMarkedMoved
    /\ movePhase' = "finished"
    /\ UNCHANGED <<rosterVars, trustedGroup, destFirstCommit, destCarriedRejected,
                   destCarriedKey, origMarkedMoved, gateVars, faultMonitorVars>>

(* finish_move_before_made forgets only "dest" and preserves trust in "orig".
   Abstracts finite Welcome-wait expiry (WELCOME_WAIT_SECS) or destination
   group failure/terminal state before Made. *)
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
    /\ RealUnlinked
    /\ ~accountUnlinked
    /\ accountUnlinked' = TRUE
    /\ gateExplicitStop' = TRUE
    /\ gateChecked' = TRUE
    /\ gateStop' = TRUE
    /\ gatePendingRecheck' = FALSE
    /\ UNCHANGED <<rosterVars, moveVars, storedRemoved, signOutStepActive,
                   faultMonitorVars>>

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
                   sawInlineAddAndRemove, sawOrdinaryRefusedDuringSignOut,
                   sawDestUndoAfterMadeUnlinked>>

ClearTransientStorageError ==
    /\ Live
    /\ transientStorageErr
    /\ transientStorageErr' = FALSE
    /\ UNCHANGED <<rosterVars, moveVars, gateVars, crashed, crashUsed,
                   transientErrUsed, publishedOrdinaryAfterUnlink,
                   publishedOrdinarySuccess, publishedSignOutStep,
                   sawTransientClosed, sawCrashBetweenRemovalAndMark,
                   sawFailedLinkUndoLifted, sawInlineAddAndRemove,
                   sawOrdinaryRefusedDuringSignOut, sawDestUndoAfterMadeUnlinked>>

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
            /\ sawTransientClosed' = (sawTransientClosed \/ TrackWitnesses)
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
    /\ UNCHANGED <<rosterVars, moveVars, storedRemoved, accountUnlinked,
                   signOutStepActive, crashed, crashUsed,
                   transientStorageErr, transientErrUsed,
                   publishedOrdinaryAfterUnlink, publishedOrdinarySuccess,
                   publishedSignOutStep, sawCrashBetweenRemovalAndMark,
                   sawFailedLinkUndoLifted, sawInlineAddAndRemove,
                   sawOrdinaryRefusedDuringSignOut, sawDestUndoAfterMadeUnlinked>>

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
    /\ UNCHANGED <<rosterVars, moveVars, storedRemoved, accountUnlinked,
                   signOutStepActive, faultMonitorVars>>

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
    /\ UNCHANGED <<rosterVars, moveVars, storedRemoved, accountUnlinked,
                   signOutStepActive, faultMonitorVars>>

(* lift_failed_link_publish_stop (D40): clears stop ONLY when
   IsFailedLinkUndo holds (trustedGroup = "orig" /\ rejected2Reason = "none"
   /\ ~accountUnlinked), never for a real unlink or post-Made dest undo. *)
LiftFailedLinkPublishStop ==
    /\ Live
    /\ IsFailedLinkUndo
    /\ gateStop
    /\ gateExplicitStop' = FALSE
    /\ gateChecked' = TRUE
    /\ gateStop' = FALSE
    /\ gatePendingRecheck' = FALSE
    /\ sawFailedLinkUndoLifted' = (sawFailedLinkUndoLifted \/ TrackWitnesses)
    /\ UNCHANGED <<rosterVars, moveVars, storedRemoved, accountUnlinked, signOutStepActive,
                   crashed, crashUsed, transientStorageErr, transientErrUsed,
                   publishedOrdinaryAfterUnlink, publishedOrdinarySuccess,
                   publishedSignOutStep, sawTransientClosed,
                   sawCrashBetweenRemovalAndMark, sawInlineAddAndRemove,
                   sawOrdinaryRefusedDuringSignOut, sawDestUndoAfterMadeUnlinked>>

(* Ordinary account publish from another task (MAY run concurrently while
   signOutStepActive = TRUE!): must still see ~gateStop and NEVER inherit the
   SIGN_OUT_STEP task-local bypass. *)
AttemptOrdinaryPublish ==
    /\ Live
    /\ gateChecked
    /\ ~gateStop
    /\ publishedOrdinarySuccess' = (publishedOrdinarySuccess \/ TrackWitnesses)
    /\ publishedOrdinaryAfterUnlink' = (publishedOrdinaryAfterUnlink \/ RealUnlinked)
    /\ UNCHANGED <<rosterVars, moveVars, gateVars, crashed, crashUsed,
                   transientStorageErr, transientErrUsed,
                   publishedSignOutStep, sawTransientClosed,
                   sawCrashBetweenRemovalAndMark, sawFailedLinkUndoLifted,
                   sawInlineAddAndRemove, sawOrdinaryRefusedDuringSignOut,
                   sawDestUndoAfterMadeUnlinked>>

(* Ordinary account publish attempted while gateStop = TRUE (including while
   signOutStepActive = TRUE!) is refused. *)
AttemptOrdinaryPublishRefused ==
    /\ Live
    /\ gateChecked
    /\ gateStop
    /\ TrackWitnesses
    /\ signOutStepActive
    /\ ~sawOrdinaryRefusedDuringSignOut
    /\ sawOrdinaryRefusedDuringSignOut' = TRUE
    /\ UNCHANGED <<rosterVars, moveVars, gateVars, crashed, crashUsed,
                   transientStorageErr, transientErrUsed,
                   publishedOrdinaryAfterUnlink, publishedOrdinarySuccess,
                   publishedSignOutStep, sawTransientClosed,
                   sawCrashBetweenRemovalAndMark, sawFailedLinkUndoLifted,
                   sawInlineAddAndRemove, sawDestUndoAfterMadeUnlinked>>

(* Scoped publish_as_sign_out_step (SIGN_OUT_STEP task-local) passes stop only
   for the sign-out step itself WITHOUT lifting the shared gateStop. *)
BeginSignOutStep ==
    /\ Live
    /\ gateChecked
    /\ gateStop
    /\ ~signOutStepActive
    /\ signOutStepActive' = TRUE
    /\ gateStop' = gateStop
    /\ UNCHANGED <<rosterVars, moveVars, storedRemoved, accountUnlinked,
                   gateChecked, gateExplicitStop, gatePendingRecheck,
                   faultMonitorVars>>

AttemptSignOutStepPublish ==
    /\ Live
    /\ gateChecked
    /\ gateStop
    /\ signOutStepActive
    /\ publishedSignOutStep' = (publishedSignOutStep \/ TrackWitnesses)
    /\ UNCHANGED <<rosterVars, moveVars, gateVars, crashed, crashUsed,
                   transientStorageErr, transientErrUsed,
                   publishedOrdinaryAfterUnlink, publishedOrdinarySuccess,
                   sawTransientClosed, sawCrashBetweenRemovalAndMark,
                   sawFailedLinkUndoLifted, sawInlineAddAndRemove,
                   sawOrdinaryRefusedDuringSignOut, sawDestUndoAfterMadeUnlinked>>

EndSignOutStep ==
    /\ Live
    /\ signOutStepActive
    /\ signOutStepActive' = FALSE
    /\ gateStop' = gateStop
    /\ UNCHANGED <<rosterVars, moveVars, storedRemoved, accountUnlinked,
                   gateChecked, gateExplicitStop, gatePendingRecheck,
                   faultMonitorVars>>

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
           (sawCrashBetweenRemovalAndMark \/ (TrackWitnesses /\ RealUnlinked /\ ~accountUnlinked))
    /\ UNCHANGED <<rosterVars, moveVars, storedRemoved, accountUnlinked,
                   transientStorageErr, transientErrUsed,
                   publishedOrdinaryAfterUnlink, publishedOrdinarySuccess,
                   publishedSignOutStep, sawTransientClosed,
                   sawFailedLinkUndoLifted, sawInlineAddAndRemove,
                   sawOrdinaryRefusedDuringSignOut, sawDestUndoAfterMadeUnlinked>>

Restart ==
    /\ crashed
    /\ crashed' = FALSE
    /\ UNCHANGED <<rosterVars, moveVars, gateVars, crashUsed,
                   transientStorageErr, transientErrUsed,
                   publishedOrdinaryAfterUnlink, publishedOrdinarySuccess,
                   publishedSignOutStep, sawTransientClosed,
                   sawCrashBetweenRemovalAndMark, sawFailedLinkUndoLifted,
                   sawInlineAddAndRemove, sawOrdinaryRefusedDuringSignOut,
                   sawDestUndoAfterMadeUnlinked>>

Next ==
    \/ CommitAddInline
    \/ StandaloneSetDeviceExisting
    \/ CommitLeafUpdate
    \/ CommitRemoveInlineAsUnlink
    \/ CommitRemoveInlineAsFailedLinkUndo
    \/ CommitRemoveInDestAfterMade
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
    \/ AttemptOrdinaryPublishRefused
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
    /\ sawOrdinaryRefusedDuringSignOut \in BOOLEAN
    /\ sawDestUndoAfterMadeUnlinked \in BOOLEAN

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

(* Carried rejections in the destination device group strip OrigRemovedKey. *)
CarriedRejectionStripsForeignKey ==
    destCarriedKey = 0

(* No ordinary publish ever succeeds once the device is unlinked — including
   concurrently during SIGN_OUT_STEP, after post-Made destination undo, or
   across a crash between durable engine removal and account.json mark. *)
NoOrdinaryPublishAfterUnlink ==
    ~publishedOrdinaryAfterUnlink

(* A transient storage lookup error always fails closed and stays unchecked
   until resolved. *)
TransientErrorFailsClosed ==
    gatePendingRecheck => (gateStop /\ ~gateChecked)

(* Explicit stop is set only while backed by a durable removal or unlink mark. *)
ExplicitStopRequiresReason ==
    gateExplicitStop => (accountUnlinked \/ storedRemoved)

(* Failed-link undo never lifts a real account unlink or post-Made dest undo. *)
FailedLinkUndoNeverLiftsRealUnlink ==
    RealUnlinked => (~gateChecked \/ gateStop)

(* ---------------- Temporal Liveness Properties ---------------- *)

(* Once a transient lookup error leaves a gate in pending_recheck, it
   eventually resolves cleanly instead of staying permanently bricked. *)
TransientGateEventuallyResolves ==
    gatePendingRecheck ~>
        (~gatePendingRecheck /\ gateChecked /\ (~gateStop \/ accountUnlinked \/ storedRemoved))

(* Every started Device-Group Move eventually finishes cleanup (and carries
   rejections) or fails cleanly, unless the account is unlinked for real. *)
MoveEventuallyResolves ==
    (movePhase \in {"waiting", "joined", "made"}) ~>
        (movePhase \in {"finished", "failed"} \/ RealUnlinked)

(* Once a move reaches Made, carried rejections eventually settle too
   (even if cleanup already moved phase to Finished), unless unlinked. *)
MoveCarryEventuallySettles ==
    (movePhase \in {"made", "finished"} /\ ~destCarriedRejected) ~>
        (destCarriedRejected \/ RealUnlinked)

(* A crashed process eventually restarts. *)
CrashEventuallyRecovers ==
    crashed ~> ~crashed

(* ---------------- Reachability Witnesses (negated invariants) ---------------- *)

NoInlineAddAndRemove ==
    ~(sawInlineAddAndRemove /\ rejected2Reason = "removed" /\ rejected2Key = 2)

NoMoveMadeAndFinished ==
    ~(movePhase = "finished" /\ trustedGroup = "dest" /\ destCarriedRejected /\ origMarkedMoved /\ destCarriedKey = 0)

NoFinishedWithPendingCarry ==
    ~(movePhase = "finished" /\ ~destCarriedRejected)

NoMoveFailedKeepsOrig ==
    ~(movePhase = "failed" /\ trustedGroup = "orig")

NoCrashBetweenRemovalAndMark ==
    ~(sawCrashBetweenRemovalAndMark /\ ~crashed /\ gateChecked /\ gateStop /\ ~publishedOrdinaryAfterUnlink)

NoTransientErrorRecovery ==
    ~(sawTransientClosed /\ ~gatePendingRecheck /\ gateChecked /\ ~gateStop /\ publishedOrdinarySuccess)

NoSignOutStepPublish ==
    ~(publishedSignOutStep /\ sawOrdinaryRefusedDuringSignOut /\ gateStop /\ ~publishedOrdinaryAfterUnlink)

NoFailedLinkUndoLifted ==
    ~(sawFailedLinkUndoLifted /\ ~gateStop /\ rejected2Reason = "none" /\ publishedOrdinarySuccess)

NoDestUndoAfterMadeUnlinked ==
    ~(sawDestUndoAfterMadeUnlinked /\ RealUnlinked /\ accountUnlinked /\ gateStop /\ ~publishedOrdinaryAfterUnlink)

=============================================================================
