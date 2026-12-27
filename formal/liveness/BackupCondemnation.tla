----------------------- MODULE BackupCondemnation -----------------------
(* Bounded TLA+ model of MDK's backup condemnation, pointer publication &
   post-publish ledger completion, 7-day quiet-writer / immediate gone-writer
   takeover, and manual history-only backup restore safety
   (crates/marmot-app/src/client/{backup_writer,backup_restore}.rs,
   crates/storage-sqlite/src/app/backup_ledger.rs).

   Models two devices (1 = initial backup writer, 2 = non-writer sibling),
   two recovery keys (1 -> 2 word rotation), two backups (1 = initial live
   backup, 2 = replacement backup), full vs. partial pointer relay discovery,
   per-backup condemnation generations (condemnGen / graceGen) so re-listed
   backups can be re-condemned with a fresh 1-hour grace period, a split
   between relay pointer acceptance and finish_backup_run ledger deletion,
   and bounded faults (up to MaxFaults = 2 injected faults per trace across
   crash, partial-relay outage, pointer publish refusal, and signer delete
   refusal, plus at most one manual restore). BackupPass and BackupRestore
   serialize on the account worker's media lane.
*)
EXTENDS Naturals, TLC

CONSTANTS FairRun, TrackWitnesses

Backups == {1, 2}
Keys == {1, 2}
Devices == {1, 2}
MaxFaults == 2

VARIABLES
    \* Roster backup role & writer takeover state.
    activeKey, writer, writerEpoch, writerStatus, seenWriter,
    quietWeekElapsed, takeoverReason,
    \* Pointer, Blossom blob, and SQLite backup ledger state.
    fullPointerListed, blobState, everDeleted,
    condemned, condemnedKey, deletedByKey,
    condemnGen, graceGen, deleteWindowElapsed,
    signerStopped, signerStopUsed,
    runState, runKey,
    \* Volatile in-flight BackupPass state.
    passState, passKey, passWriter, passObservedListed,
    publishedStalePointer, forgotWhileSignerStopped,
    \* Manual BackupRestore state.
    restorePhase, restoreStarted, restoreSecretsHeld,
    restoreDiscoveryComplete, restoreCatalog,
    memberActive, restoreSkipped, importedWhileNonMember,
    \* Bounded faults and TrackWitnesses-gated reachability monitors.
    crashed, crashUsed, relaysPartial, partialFaultUsed, publishFailUsed,
    faultCount,
    sawPartialBlockedWriter, sawReListedNotDeleted,
    sawSignerStoppedKeptPastWeek, sawMidPassKeyRotationAbandon,
    sawGoneTakeover, sawQuietWeekTakeover,
    sawRestorePartialCatalogKept, sawRestoreSkippedLostMember,
    sawHeadlessCrashAbandon, sawCrashBeforeFinishRunSettled

writerVars == <<activeKey, writer, writerEpoch, writerStatus, seenWriter,
                quietWeekElapsed, takeoverReason>>
backupVars == <<fullPointerListed, blobState, everDeleted,
                condemned, condemnedKey, deletedByKey,
                condemnGen, graceGen, deleteWindowElapsed,
                signerStopped, signerStopUsed,
                runState, runKey>>
passVars == <<passState, passKey, passWriter, passObservedListed,
              publishedStalePointer, forgotWhileSignerStopped>>
restoreVars == <<restorePhase, restoreStarted, restoreSecretsHeld,
                 restoreDiscoveryComplete, restoreCatalog,
                 memberActive, restoreSkipped, importedWhileNonMember>>
faultVars == <<crashed, crashUsed, relaysPartial, partialFaultUsed, publishFailUsed,
               faultCount,
               sawPartialBlockedWriter, sawReListedNotDeleted,
               sawSignerStoppedKeptPastWeek, sawMidPassKeyRotationAbandon,
               sawGoneTakeover, sawQuietWeekTakeover,
               sawRestorePartialCatalogKept, sawRestoreSkippedLostMember,
               sawHeadlessCrashAbandon, sawCrashBeforeFinishRunSettled>>

vars == <<writerVars, backupVars, passVars, restoreVars, faultVars>>

Live == ~crashed
RestoreActive == restorePhase \in {"discovering", "restoring"}
RosterWindow == passState \in {"idle", "pending_publish"} /\ ~RestoreActive

GraceReady(b) ==
    condemnGen[b] > 0 /\ graceGen[b] = condemnGen[b]

HasDueCondemnedForPass ==
    /\ ~signerStopped
    /\ \E b \in Backups :
        /\ condemned[b] = "pending"
        /\ condemnedKey[b] = passKey
        /\ GraceReady(b)

PassWorkDue ==
    \/ (\E b \in Backups : condemned[b] = "pending")
    \/ runState # "none"
    \/ (activeKey = 1 /\ writer = 1 /\ blobState[2] = "absent" /\ 2 \notin fullPointerListed)

Init ==
    /\ activeKey = 1
    /\ writer = 1
    /\ writerEpoch = 0
    /\ writerStatus = "active"
    /\ seenWriter = 0
    /\ quietWeekElapsed = FALSE
    /\ takeoverReason = "none"
    /\ fullPointerListed = {1}
    /\ blobState = [b \in Backups |-> IF b = 1 THEN "present" ELSE "absent"]
    /\ everDeleted = {}
    /\ condemned = [b \in Backups |-> "none"]
    /\ condemnedKey = [b \in Backups |-> 0]
    /\ deletedByKey = [b \in Backups |-> 0]
    /\ condemnGen = [b \in Backups |-> 0]
    /\ graceGen = [b \in Backups |-> 0]
    /\ deleteWindowElapsed = [b \in Backups |-> FALSE]
    /\ signerStopped = FALSE
    /\ signerStopUsed = FALSE
    /\ runState = "none"
    /\ runKey = 0
    /\ passState = "idle"
    /\ passKey = 0
    /\ passWriter = 0
    /\ passObservedListed = {}
    /\ publishedStalePointer = FALSE
    /\ forgotWhileSignerStopped = FALSE
    /\ restorePhase = "idle"
    /\ restoreStarted = FALSE
    /\ restoreSecretsHeld = FALSE
    /\ restoreDiscoveryComplete = FALSE
    /\ restoreCatalog = {1}
    /\ memberActive = TRUE
    /\ restoreSkipped = FALSE
    /\ importedWhileNonMember = FALSE
    /\ crashed = FALSE
    /\ crashUsed = FALSE
    /\ relaysPartial = FALSE
    /\ partialFaultUsed = FALSE
    /\ publishFailUsed = FALSE
    /\ faultCount = 0
    /\ sawPartialBlockedWriter = FALSE
    /\ sawReListedNotDeleted = FALSE
    /\ sawSignerStoppedKeptPastWeek = FALSE
    /\ sawMidPassKeyRotationAbandon = FALSE
    /\ sawGoneTakeover = FALSE
    /\ sawQuietWeekTakeover = FALSE
    /\ sawRestorePartialCatalogKept = FALSE
    /\ sawRestoreSkippedLostMember = FALSE
    /\ sawHeadlessCrashAbandon = FALSE
    /\ sawCrashBeforeFinishRunSettled = FALSE

(* ---------------- Writer Takeover (7-day quiet or gone/leaving) ---------------- *)

MarkWriterLeaving ==
    /\ Live
    /\ RosterWindow
    /\ writer = 1
    /\ seenWriter = 0
    /\ writerStatus = "active"
    /\ writerStatus' = "leaving"
    /\ UNCHANGED <<activeKey, writer, writerEpoch, seenWriter, quietWeekElapsed,
                   takeoverReason, backupVars, passVars, restoreVars, faultVars>>

(* note_backup_writer(key, &writer, now): records first observation of writer 1
   under activeKey, starting a fresh 7-day quiet clock. *)
NoteWriter ==
    /\ Live
    /\ RosterWindow
    /\ writer = 1
    /\ seenWriter = 0
    /\ seenWriter' = 1
    /\ quietWeekElapsed' = FALSE
    /\ UNCHANGED <<activeKey, writer, writerEpoch, writerStatus, takeoverReason,
                   backupVars, passVars, restoreVars, faultVars>>

(* 7 days (TAKEOVER_AFTER_SECS) elapse with no new backup listed by writer 1. *)
AdvanceQuietWeek ==
    /\ Live
    /\ RosterWindow
    /\ writer = 1
    /\ seenWriter = 1
    /\ ~quietWeekElapsed
    /\ quietWeekElapsed' = TRUE
    /\ UNCHANGED <<activeKey, writer, writerEpoch, writerStatus, seenWriter,
                   takeoverReason, backupVars, passVars, restoreVars, faultVars>>

(* take_over_from_a_gone_writer: immediate CAS takeover when writer is leaving/gone. *)
TakeOverGoneWriter ==
    /\ Live
    /\ RosterWindow
    /\ writer = 1
    /\ writerStatus = "leaving"
    /\ writer' = 2
    /\ writerEpoch' = 1
    /\ takeoverReason' = "gone"
    /\ sawGoneTakeover' = (sawGoneTakeover \/ TrackWitnesses)
    /\ UNCHANGED <<activeKey, writerStatus, seenWriter, quietWeekElapsed,
                   backupVars, passVars, restoreVars,
                   crashed, crashUsed, relaysPartial, partialFaultUsed, publishFailUsed,
                   faultCount, sawPartialBlockedWriter, sawReListedNotDeleted,
                   sawSignerStoppedKeptPastWeek, sawMidPassKeyRotationAbandon,
                   sawQuietWeekTakeover, sawRestorePartialCatalogKept,
                   sawRestoreSkippedLostMember, sawHeadlessCrashAbandon,
                   sawCrashBeforeFinishRunSettled>>

(* take_over_a_quiet_writer: CAS takeover only after 7 days since max(newest, seen). *)
TakeOverQuietWriter ==
    /\ Live
    /\ RosterWindow
    /\ writer = 1
    /\ seenWriter = 1
    /\ quietWeekElapsed
    /\ writer' = 2
    /\ writerEpoch' = 1
    /\ takeoverReason' = "quiet_week"
    /\ sawQuietWeekTakeover' = (sawQuietWeekTakeover \/ TrackWitnesses)
    /\ UNCHANGED <<activeKey, writerStatus, seenWriter, quietWeekElapsed,
                   backupVars, passVars, restoreVars,
                   crashed, crashUsed, relaysPartial, partialFaultUsed, publishFailUsed,
                   faultCount, sawPartialBlockedWriter, sawReListedNotDeleted,
                   sawSignerStoppedKeptPastWeek, sawMidPassKeyRotationAbandon,
                   sawGoneTakeover, sawRestorePartialCatalogKept,
                   sawRestoreSkippedLostMember, sawHeadlessCrashAbandon,
                   sawCrashBeforeFinishRunSettled>>

(* Rotate recovery words 1 -> 2: resets writer 1's quiet clock for the new key;
   any in-flight pass keeps its original passKey so finish_backup_pass catches it. *)
RotateRecoveryKey ==
    /\ Live
    /\ RosterWindow
    /\ activeKey = 1
    /\ activeKey' = 2
    /\ seenWriter' = IF writer = 1 THEN 0 ELSE seenWriter
    /\ quietWeekElapsed' = IF writer = 1 THEN FALSE ELSE quietWeekElapsed
    /\ UNCHANGED <<writer, writerEpoch, writerStatus, takeoverReason,
                   backupVars, passVars, restoreVars, faultVars>>

(* ---------------- Relay Partiality & Time Progress ---------------- *)

(* Inject a transient partial-relay outage right before a relay discovery step. *)
InjectRelaysPartial ==
    /\ Live
    /\ ~relaysPartial
    /\ ~partialFaultUsed
    /\ faultCount < MaxFaults
    /\ (passState = "prepared" \/ restorePhase = "discovering")
    /\ relaysPartial' = TRUE
    /\ partialFaultUsed' = TRUE
    /\ faultCount' = faultCount + 1
    /\ UNCHANGED <<writerVars, backupVars, passVars, restoreVars,
                   crashed, crashUsed, publishFailUsed,
                   sawPartialBlockedWriter, sawReListedNotDeleted,
                   sawSignerStoppedKeptPastWeek, sawMidPassKeyRotationAbandon,
                   sawGoneTakeover, sawQuietWeekTakeover,
                   sawRestorePartialCatalogKept, sawRestoreSkippedLostMember,
                   sawHeadlessCrashAbandon, sawCrashBeforeFinishRunSettled>>

ClearRelaysPartial ==
    /\ Live
    /\ relaysPartial
    /\ relaysPartial' = FALSE
    /\ UNCHANGED <<writerVars, backupVars, passVars, restoreVars,
                   crashed, crashUsed, partialFaultUsed, publishFailUsed, faultCount,
                   sawPartialBlockedWriter, sawReListedNotDeleted,
                   sawSignerStoppedKeptPastWeek, sawMidPassKeyRotationAbandon,
                   sawGoneTakeover, sawQuietWeekTakeover,
                   sawRestorePartialCatalogKept, sawRestoreSkippedLostMember,
                   sawHeadlessCrashAbandon, sawCrashBeforeFinishRunSettled>>

(* 1-hour grace period (DELETE_AFTER_SECS) elapses for the current condemnation
   generation of backup b. *)
AdvanceGrace(b) ==
    /\ Live
    /\ ~RestoreActive
    /\ condemned[b] = "pending"
    /\ graceGen[b] < condemnGen[b]
    /\ graceGen' = [graceGen EXCEPT ![b] = condemnGen[b]]
    /\ UNCHANGED <<writerVars, fullPointerListed, blobState, everDeleted,
                   condemned, condemnedKey, deletedByKey, condemnGen,
                   deleteWindowElapsed, signerStopped, signerStopUsed,
                   runState, runKey, passVars, restoreVars, faultVars>>

(* 7-day delete retry window (DELETE_FOR_SECS) elapses after grace for unlisted b. *)
AdvanceDeleteWindow(b) ==
    /\ Live
    /\ ~RestoreActive
    /\ condemned[b] = "pending"
    /\ GraceReady(b)
    /\ b \notin fullPointerListed
    /\ ~deleteWindowElapsed[b]
    /\ deleteWindowElapsed' = [deleteWindowElapsed EXCEPT ![b] = TRUE]
    /\ UNCHANGED <<writerVars, fullPointerListed, blobState, everDeleted,
                   condemned, condemnedKey, deletedByKey, condemnGen, graceGen,
                   signerStopped, signerStopUsed,
                   runState, runKey, passVars, restoreVars, faultVars>>

(* ---------------- Backup Pass, Condemnation & Deletion ---------------- *)

(* prepare_due_backup_pass: forgets runs and condemned rows under any other key
   (forget_backups_except) without deleting those blobs, and abandons any
   headless run left by a prior crash by condemning its recorded blobs. *)
PreparePass ==
    /\ Live
    /\ ~RestoreActive
    /\ passState = "idle"
    /\ PassWorkDue
    /\ LET abandonHeadless == (runState = "uploading" /\ runKey = activeKey)
           forgetForeignRun == (runState # "none" /\ runKey # activeKey)
       IN /\ condemned' = [b \in Backups |->
               IF b = 2 /\ abandonHeadless
               THEN "pending"
               ELSE IF condemned[b] = "pending" /\ condemnedKey[b] # activeKey
                    THEN "forgotten"
                    ELSE condemned[b]]
          /\ condemnedKey' = [b \in Backups |->
               IF b = 2 /\ abandonHeadless THEN activeKey ELSE condemnedKey[b]]
          /\ condemnGen' = [b \in Backups |->
               IF b = 2 /\ abandonHeadless THEN condemnGen[2] + 1 ELSE condemnGen[b]]
          /\ deleteWindowElapsed' = [b \in Backups |->
               IF b = 2 /\ abandonHeadless THEN FALSE ELSE deleteWindowElapsed[b]]
          /\ runState' = IF abandonHeadless \/ forgetForeignRun THEN "none" ELSE runState
          /\ runKey' = IF abandonHeadless \/ forgetForeignRun THEN 0 ELSE runKey
          /\ sawHeadlessCrashAbandon' = (sawHeadlessCrashAbandon \/ (TrackWitnesses /\ abandonHeadless))
    /\ signerStopped' = FALSE
    /\ passState' = "prepared"
    /\ passKey' = activeKey
    /\ passWriter' = writer
    /\ passObservedListed' = {}
    /\ UNCHANGED <<writerVars, fullPointerListed, blobState, everDeleted,
                   deletedByKey, graceGen, signerStopUsed,
                   publishedStalePointer, forgotWhileSignerStopped,
                   restoreVars, crashed, crashUsed, relaysPartial, partialFaultUsed,
                   publishFailUsed, faultCount, sawPartialBlockedWriter, sawReListedNotDeleted,
                   sawSignerStoppedKeptPastWeek, sawMidPassKeyRotationAbandon,
                   sawGoneTakeover, sawQuietWeekTakeover,
                   sawRestorePartialCatalogKept, sawRestoreSkippedLostMember,
                   sawCrashBeforeFinishRunSettled>>

(* read_backup_pointer succeeds only when every requested relay completes. *)
FetchPointerComplete ==
    /\ Live
    /\ passState = "prepared"
    /\ ~relaysPartial
    /\ passState' = "fetched_deleting"
    /\ passObservedListed' = IF passKey = 1 THEN fullPointerListed ELSE {}
    /\ UNCHANGED <<writerVars, backupVars, passKey, passWriter,
                   publishedStalePointer, forgotWhileSignerStopped,
                   restoreVars, faultVars>>

(* read_backup_pointer refuses the pass on incomplete relay discovery: no
   condemnation, no deletion, and no pointer replacement occur. *)
FetchPointerPartialRefused ==
    /\ Live
    /\ passState = "prepared"
    /\ relaysPartial
    /\ passState' = "idle"
    /\ passKey' = 0
    /\ passWriter' = 0
    /\ passObservedListed' = {}
    /\ sawPartialBlockedWriter' = (sawPartialBlockedWriter \/ TrackWitnesses)
    /\ UNCHANGED <<writerVars, backupVars, publishedStalePointer,
                   forgotWhileSignerStopped, restoreVars,
                   crashed, crashUsed, relaysPartial, partialFaultUsed, publishFailUsed,
                   faultCount, sawReListedNotDeleted, sawSignerStoppedKeptPastWeek,
                   sawMidPassKeyRotationAbandon, sawGoneTakeover, sawQuietWeekTakeover,
                   sawRestorePartialCatalogKept, sawRestoreSkippedLostMember,
                   sawHeadlessCrashAbandon, sawCrashBeforeFinishRunSettled>>

(* delete_condemned: if the complete pointer still lists b, forget the
   condemned row WITHOUT deleting the blob on Blossom. *)
ForgetReListedCondemnedBlob(b) ==
    /\ Live
    /\ passState = "fetched_deleting"
    /\ condemned[b] = "pending"
    /\ condemnedKey[b] = passKey
    /\ GraceReady(b)
    /\ b \in passObservedListed
    /\ condemned' = [condemned EXCEPT ![b] = "forgotten"]
    /\ sawReListedNotDeleted' = (sawReListedNotDeleted \/ TrackWitnesses)
    /\ UNCHANGED <<writerVars, fullPointerListed, blobState, everDeleted,
                   condemnedKey, deletedByKey, condemnGen, graceGen, deleteWindowElapsed,
                   signerStopped, signerStopUsed, runState, runKey,
                   passVars, restoreVars,
                   crashed, crashUsed, relaysPartial, partialFaultUsed, publishFailUsed,
                   faultCount, sawPartialBlockedWriter, sawSignerStoppedKeptPastWeek,
                   sawMidPassKeyRotationAbandon, sawGoneTakeover, sawQuietWeekTakeover,
                   sawRestorePartialCatalogKept, sawRestoreSkippedLostMember,
                   sawHeadlessCrashAbandon, sawCrashBeforeFinishRunSettled>>

(* delete_condemned: delete an unlisted condemned blob once its current
   condemnation's 1-hour grace period elapsed, under its own recovery key. *)
DeleteCondemnedBlobSuccess(b) ==
    /\ Live
    /\ passState = "fetched_deleting"
    /\ condemned[b] = "pending"
    /\ condemnedKey[b] = passKey
    /\ GraceReady(b)
    /\ b \notin passObservedListed
    /\ ~signerStopped
    /\ blobState' = [blobState EXCEPT ![b] = "deleted"]
    /\ everDeleted' = everDeleted \cup {b}
    /\ condemned' = [condemned EXCEPT ![b] = "forgotten"]
    /\ deletedByKey' = [deletedByKey EXCEPT ![b] = passKey]
    /\ UNCHANGED <<writerVars, fullPointerListed, condemnedKey,
                   condemnGen, graceGen, deleteWindowElapsed, signerStopped, signerStopUsed,
                   runState, runKey, passVars, restoreVars, faultVars>>

(* delete_condemned: signer refuses/fails to sign delete -> stop remaining
   deletes in this pass without forgetting them (even past 7 days). *)
DeleteCondemnedBlobSignerStops(b) ==
    /\ Live
    /\ passState = "fetched_deleting"
    /\ condemned[b] = "pending"
    /\ condemnedKey[b] = passKey
    /\ GraceReady(b)
    /\ b \notin passObservedListed
    /\ ~signerStopped
    /\ ~signerStopUsed
    /\ faultCount < MaxFaults
    /\ signerStopped' = TRUE
    /\ signerStopUsed' = TRUE
    /\ faultCount' = faultCount + 1
    /\ sawSignerStoppedKeptPastWeek' =
           (sawSignerStoppedKeptPastWeek \/ (TrackWitnesses /\ deleteWindowElapsed[b]))
    /\ UNCHANGED <<writerVars, fullPointerListed, blobState, everDeleted,
                   condemned, condemnedKey, deletedByKey, condemnGen, graceGen, deleteWindowElapsed,
                   runState, runKey, passVars, restoreVars,
                   crashed, crashUsed, relaysPartial, partialFaultUsed, publishFailUsed,
                   sawPartialBlockedWriter, sawReListedNotDeleted,
                   sawMidPassKeyRotationAbandon, sawGoneTakeover, sawQuietWeekTakeover,
                   sawRestorePartialCatalogKept, sawRestoreSkippedLostMember,
                   sawHeadlessCrashAbandon, sawCrashBeforeFinishRunSettled>>

(* delete_condemned: server deletes tried and failing past DELETE_FOR_SECS
   (7 days) are given up on ONLY when actually tried (~signerStopped). *)
ExpireCondemnedBlobAfterWeek(b) ==
    /\ Live
    /\ passState = "fetched_deleting"
    /\ condemned[b] = "pending"
    /\ condemnedKey[b] = passKey
    /\ GraceReady(b)
    /\ b \notin passObservedListed
    /\ ~signerStopped
    /\ deleteWindowElapsed[b]
    /\ condemned' = [condemned EXCEPT ![b] = "forgotten"]
    /\ forgotWhileSignerStopped' = (forgotWhileSignerStopped \/ signerStopped)
    /\ UNCHANGED <<writerVars, fullPointerListed, blobState, everDeleted,
                   condemnedKey, deletedByKey, condemnGen, graceGen, deleteWindowElapsed,
                   signerStopped, signerStopUsed, runState, runKey,
                   passState, passKey, passWriter, passObservedListed,
                   publishedStalePointer, restoreVars, faultVars>>

(* End delete_condemned phase and settle any previously uploaded run (settle_runs).
   Resets pass-local signerStopped; if a prior pass crashed after relay pointer
   acceptance and before finish_backup_run, settleListed clears runState
   without condemning backup 2. *)
FinishDeletePhase ==
    /\ Live
    /\ passState = "fetched_deleting"
    /\ ~HasDueCondemnedForPass
    /\ LET settleListed == (runState = "head_uploaded" /\ 2 \in passObservedListed)
           abandonFormer == (runState = "head_uploaded" /\ 2 \notin passObservedListed /\ passWriter # 1)
       IN /\ condemned' = [condemned EXCEPT ![2] = IF abandonFormer THEN "pending" ELSE condemned[2]]
          /\ condemnedKey' = [condemnedKey EXCEPT ![2] = IF abandonFormer THEN runKey ELSE condemnedKey[2]]
          /\ condemnGen' = [condemnGen EXCEPT ![2] =
               IF abandonFormer THEN condemnGen[2] + 1 ELSE condemnGen[2]]
          /\ deleteWindowElapsed' = [deleteWindowElapsed EXCEPT ![2] =
               IF abandonFormer THEN FALSE ELSE deleteWindowElapsed[2]]
          /\ runState' = IF settleListed \/ abandonFormer THEN "none" ELSE runState
          /\ runKey' = IF settleListed \/ abandonFormer THEN 0 ELSE runKey
          /\ sawCrashBeforeFinishRunSettled' =
               (sawCrashBeforeFinishRunSettled \/ (TrackWitnesses /\ settleListed))
    /\ signerStopped' = FALSE
    /\ passState' = "fetched_ready"
    /\ UNCHANGED <<writerVars, fullPointerListed, blobState, everDeleted,
                   deletedByKey, graceGen, signerStopUsed,
                   passKey, passWriter, passObservedListed,
                   publishedStalePointer, forgotWhileSignerStopped,
                   restoreVars, crashed, crashUsed, relaysPartial, partialFaultUsed,
                   publishFailUsed, faultCount, sawPartialBlockedWriter, sawReListedNotDeleted,
                   sawSignerStoppedKeptPastWeek, sawMidPassKeyRotationAbandon,
                   sawGoneTakeover, sawQuietWeekTakeover,
                   sawRestorePartialCatalogKept, sawRestoreSkippedLostMember,
                   sawHeadlessCrashAbandon>>

(* Step 1 of write_backup: begin_backup_run and upload blob before head is recorded. *)
WriteBackupUploadBlob ==
    /\ Live
    /\ passState = "fetched_ready"
    /\ passKey = 1
    /\ passWriter = 1
    /\ runState = "none"
    /\ blobState[2] = "absent"
    /\ 2 \notin fullPointerListed
    /\ runState' = "uploading"
    /\ runKey' = 1
    /\ blobState' = [blobState EXCEPT ![2] = "present"]
    /\ UNCHANGED <<writerVars, fullPointerListed, everDeleted,
                   condemned, condemnedKey, deletedByKey, condemnGen, graceGen,
                   deleteWindowElapsed, signerStopped, signerStopUsed, passVars,
                   restoreVars, faultVars>>

(* Step 2 of write_backup + listing(): record head, build replacement pointer
   dropping backup 1, and condemn backup 1's blobs BEFORE publishing the pointer. *)
WriteBackupRecordHeadAndCondemn ==
    /\ Live
    /\ passState = "fetched_ready"
    /\ passKey = 1
    /\ passWriter = 1
    /\ runState = "uploading"
    /\ runKey = 1
    /\ LET condemnOld == (1 \in passObservedListed /\ condemned[1] # "pending" /\ blobState[1] = "present")
       IN /\ condemned' = [condemned EXCEPT ![1] = IF condemnOld THEN "pending" ELSE condemned[1]]
          /\ condemnedKey' = [condemnedKey EXCEPT ![1] = IF condemnOld THEN 1 ELSE condemnedKey[1]]
          /\ condemnGen' = [condemnGen EXCEPT ![1] =
               IF condemnOld THEN condemnGen[1] + 1 ELSE condemnGen[1]]
          /\ deleteWindowElapsed' = [deleteWindowElapsed EXCEPT ![1] =
               IF condemnOld THEN FALSE ELSE deleteWindowElapsed[1]]
    /\ runState' = "head_uploaded"
    /\ passState' = "pending_publish"
    /\ UNCHANGED <<writerVars, fullPointerListed, blobState, everDeleted,
                   deletedByKey, graceGen, signerStopped, signerStopUsed, runKey,
                   passKey, passWriter, passObservedListed,
                   publishedStalePointer, forgotWhileSignerStopped,
                   restoreVars, faultVars>>

(* Re-attempt pointer publication for a head_uploaded run from an earlier pass.
   If backup 1 was forgotten after being re-listed on a prior pass, listing()
   inserts a fresh condemnation row with a new grace generation (condemnGen[1] = 2). *)
RepublishPendingRun ==
    /\ Live
    /\ passState = "fetched_ready"
    /\ passKey = 1
    /\ passWriter = 1
    /\ runState = "head_uploaded"
    /\ runKey = 1
    /\ 2 \notin passObservedListed
    /\ LET condemnOld == (1 \in passObservedListed /\ condemned[1] # "pending" /\ blobState[1] = "present")
       IN /\ condemned' = [condemned EXCEPT ![1] = IF condemnOld THEN "pending" ELSE condemned[1]]
          /\ condemnedKey' = [condemnedKey EXCEPT ![1] = IF condemnOld THEN 1 ELSE condemnedKey[1]]
          /\ condemnGen' = [condemnGen EXCEPT ![1] =
               IF condemnOld THEN condemnGen[1] + 1 ELSE condemnGen[1]]
          /\ deleteWindowElapsed' = [deleteWindowElapsed EXCEPT ![1] =
               IF condemnOld THEN FALSE ELSE deleteWindowElapsed[1]]
    /\ passState' = "pending_publish"
    /\ UNCHANGED <<writerVars, fullPointerListed, blobState, everDeleted,
                   deletedByKey, graceGen, signerStopped, signerStopUsed, runState, runKey,
                   passKey, passWriter, passObservedListed,
                   publishedStalePointer, forgotWhileSignerStopped,
                   restoreVars, faultVars>>

(* Step 1 of settle_backup_pass (backup_writer.rs:1059-1064): re-checks role &
   key before publishing pointer; relay accepts replacement pointer BEFORE
   finish_backup_run deletes the durable run row (crash window modeled!). *)
PublishPointerAccepted ==
    /\ Live
    /\ passState = "pending_publish"
    /\ passKey = activeKey
    /\ passWriter = writer
    /\ fullPointerListed' = {2}
    /\ quietWeekElapsed' = FALSE
    /\ passState' = "finishing_run"
    /\ publishedStalePointer' = (publishedStalePointer \/ (passKey # activeKey) \/ (passWriter # writer))
    /\ UNCHANGED <<activeKey, writer, writerEpoch, writerStatus, seenWriter, takeoverReason,
                   blobState, everDeleted, condemned, condemnedKey, deletedByKey,
                   condemnGen, graceGen, deleteWindowElapsed, signerStopped, signerStopUsed,
                   runState, runKey, passKey, passWriter, passObservedListed,
                   forgotWhileSignerStopped, restoreVars, faultVars>>

(* Step 2 of settle_backup_pass: finish_backup_run clears the durable run row
   after relay acceptance. *)
FinishBackupRunLedger ==
    /\ Live
    /\ passState = "finishing_run"
    /\ runState' = "none"
    /\ runKey' = 0
    /\ passState' = "idle"
    /\ passKey' = 0
    /\ passWriter' = 0
    /\ passObservedListed' = {}
    /\ UNCHANGED <<writerVars, fullPointerListed, blobState, everDeleted,
                   condemned, condemnedKey, deletedByKey, condemnGen, graceGen,
                   deleteWindowElapsed, signerStopped, signerStopUsed,
                   publishedStalePointer, forgotWhileSignerStopped,
                   restoreVars, faultVars>>

(* Pointer publish refused by relays: fullPointerListed stays unchanged and run
   remains head_uploaded for a later pass (bounded to at most 1 refusal). *)
FinishPassPublishFailed ==
    /\ Live
    /\ passState = "pending_publish"
    /\ passKey = activeKey
    /\ passWriter = writer
    /\ ~publishFailUsed
    /\ faultCount < MaxFaults
    /\ publishFailUsed' = TRUE
    /\ faultCount' = faultCount + 1
    /\ passState' = "idle"
    /\ passKey' = 0
    /\ passWriter' = 0
    /\ passObservedListed' = {}
    /\ UNCHANGED <<writerVars, backupVars, publishedStalePointer, forgotWhileSignerStopped,
                   restoreVars, crashed, crashUsed, relaysPartial, partialFaultUsed,
                   sawPartialBlockedWriter, sawReListedNotDeleted,
                   sawSignerStoppedKeptPastWeek, sawMidPassKeyRotationAbandon,
                   sawGoneTakeover, sawQuietWeekTakeover,
                   sawRestorePartialCatalogKept, sawRestoreSkippedLostMember,
                   sawHeadlessCrashAbandon, sawCrashBeforeFinishRunSettled>>

(* settle_backup_pass: key rotated or another device took over mid-pass ->
   never publish pointer; abandon run and condemn its blobs under passKey. *)
FinishPassAbandonRoleOrKeyChanged ==
    /\ Live
    /\ passState = "pending_publish"
    /\ (passKey # activeKey \/ passWriter # writer)
    /\ runState' = "none"
    /\ runKey' = 0
    /\ condemned' = [condemned EXCEPT ![2] = "pending"]
    /\ condemnedKey' = [condemnedKey EXCEPT ![2] = passKey]
    /\ condemnGen' = [condemnGen EXCEPT ![2] = condemnGen[2] + 1]
    /\ deleteWindowElapsed' = [deleteWindowElapsed EXCEPT ![2] = FALSE]
    /\ passState' = "idle"
    /\ passKey' = 0
    /\ passWriter' = 0
    /\ passObservedListed' = {}
    /\ sawMidPassKeyRotationAbandon' =
           (sawMidPassKeyRotationAbandon \/ (TrackWitnesses /\ passKey # activeKey))
    /\ UNCHANGED <<writerVars, fullPointerListed, blobState, everDeleted,
                   deletedByKey, graceGen, signerStopped, signerStopUsed,
                   publishedStalePointer, forgotWhileSignerStopped,
                   restoreVars, crashed, crashUsed, relaysPartial, partialFaultUsed,
                   publishFailUsed, faultCount, sawPartialBlockedWriter, sawReListedNotDeleted,
                   sawSignerStoppedKeptPastWeek, sawGoneTakeover, sawQuietWeekTakeover,
                   sawRestorePartialCatalogKept, sawRestoreSkippedLostMember,
                   sawHeadlessCrashAbandon, sawCrashBeforeFinishRunSettled>>

FinishPassNoop ==
    /\ Live
    /\ passState = "fetched_ready"
    /\ ~(passKey = 1 /\ passWriter = 1 /\ runState = "uploading")
    /\ ~(passKey = 1 /\ passWriter = 1 /\ runState = "none" /\ blobState[2] = "absent" /\ 2 \notin fullPointerListed)
    /\ ~(passKey = 1 /\ passWriter = 1 /\ runState = "head_uploaded" /\ runKey = 1 /\ 2 \notin passObservedListed)
    /\ passState' = "idle"
    /\ passKey' = 0
    /\ passWriter' = 0
    /\ passObservedListed' = {}
    /\ UNCHANGED <<writerVars, backupVars, publishedStalePointer,
                   forgotWhileSignerStopped, restoreVars, faultVars>>

(* ---------------- Manual History-Only Backup Restore ---------------- *)

(* Device loses own MLS leaf before fetch (discovering) or before apply (restoring). *)
LoseChatMembership ==
    /\ Live
    /\ memberActive
    /\ RestoreActive
    /\ memberActive' = FALSE
    /\ UNCHANGED <<writerVars, backupVars, passVars,
                   restorePhase, restoreStarted, restoreSecretsHeld,
                   restoreDiscoveryComplete, restoreCatalog,
                   restoreSkipped, importedWhileNonMember, faultVars>>

(* Shares the single-credit media lane with BackupPass. Scoped to the
   pre-takeover / pre-rotation roster state so restore interleaves with both
   pre-replacement ({1}) and post-replacement ({2}) pointers without
   multiplying unrelated writer-takeover states. *)
BeginRestore ==
    /\ Live
    /\ passState = "idle"
    /\ runState = "none"
    /\ activeKey = 1
    /\ writer = 1
    /\ writerStatus = "active"
    /\ seenWriter = 0
    /\ ~restoreStarted
    /\ restorePhase = "idle"
    /\ restoreStarted' = TRUE
    /\ restorePhase' = "discovering"
    /\ restoreSecretsHeld' = TRUE
    /\ restoreDiscoveryComplete' = FALSE
    /\ restoreSkipped' = FALSE
    /\ UNCHANGED <<writerVars, backupVars, passVars,
                   restoreCatalog, memberActive, importedWhileNonMember, faultVars>>

(* Complete discovery updates the private archive catalog via
   retain_backup_restore_archives and proceeds to restoring. *)
FinishRestoreDiscoveryComplete ==
    /\ Live
    /\ restorePhase = "discovering"
    /\ ~relaysPartial
    /\ restoreDiscoveryComplete' = TRUE
    /\ restoreCatalog' = fullPointerListed
    /\ restorePhase' = "restoring"
    /\ UNCHANGED <<writerVars, backupVars, passVars,
                   restoreStarted, restoreSecretsHeld, memberActive,
                   restoreSkipped, importedWhileNonMember, faultVars>>

(* Partial discovery with a usable pointer keeps the private catalog unpruned
   regardless of whether fullPointerListed already advanced to {2}, and records
   discovery_complete = FALSE so completion reports Partial. *)
FinishRestoreDiscoveryPartialWithPointer ==
    /\ Live
    /\ restorePhase = "discovering"
    /\ relaysPartial
    /\ restoreDiscoveryComplete' = FALSE
    /\ restoreCatalog' = restoreCatalog
    /\ restorePhase' = "restoring"
    /\ sawRestorePartialCatalogKept' = (sawRestorePartialCatalogKept \/ TrackWitnesses)
    /\ UNCHANGED <<writerVars, backupVars, passVars,
                   restoreStarted, restoreSecretsHeld, memberActive,
                   restoreSkipped, importedWhileNonMember,
                   crashed, crashUsed, relaysPartial, partialFaultUsed, publishFailUsed,
                   faultCount, sawPartialBlockedWriter, sawReListedNotDeleted,
                   sawSignerStoppedKeptPastWeek, sawMidPassKeyRotationAbandon,
                   sawGoneTakeover, sawQuietWeekTakeover,
                   sawRestoreSkippedLostMember, sawHeadlessCrashAbandon,
                   sawCrashBeforeFinishRunSettled>>

(* Partial empty discovery or relay failure releases ephemeral secrets cleanly
   without pruning the private catalog. *)
FinishRestoreDiscoveryUnavailable ==
    /\ Live
    /\ restorePhase = "discovering"
    /\ relaysPartial
    /\ restorePhase' = "unavailable"
    /\ restoreSecretsHeld' = FALSE
    /\ memberActive' = TRUE
    /\ UNCHANGED <<writerVars, backupVars, passVars,
                   restoreStarted, restoreDiscoveryComplete, restoreCatalog,
                   restoreSkipped, importedWhileNonMember, faultVars>>

(* finish_backup_restore re-checks restore_chat_is_member before applying the
   opened bundle, then drops RestoreJob and its ephemeral secrets. *)
FinishRestoreBlobImport ==
    /\ Live
    /\ restorePhase = "restoring"
    /\ memberActive
    /\ restorePhase' = IF restoreDiscoveryComplete /\ ~restoreSkipped THEN "complete" ELSE "partial"
    /\ restoreSecretsHeld' = FALSE
    /\ memberActive' = TRUE
    /\ importedWhileNonMember' = (importedWhileNonMember \/ ~memberActive)
    /\ UNCHANGED <<writerVars, backupVars, passVars,
                   restoreStarted, restoreDiscoveryComplete, restoreCatalog,
                   restoreSkipped, faultVars>>

(* Losing own leaf before fetch or before apply skips the bundle and finishes Partial. *)
FinishRestoreBlobSkipNonMember ==
    /\ Live
    /\ restorePhase = "restoring"
    /\ ~memberActive
    /\ restoreSkipped' = TRUE
    /\ restorePhase' = "partial"
    /\ restoreSecretsHeld' = FALSE
    /\ memberActive' = TRUE
    /\ sawRestoreSkippedLostMember' = (sawRestoreSkippedLostMember \/ TrackWitnesses)
    /\ UNCHANGED <<writerVars, backupVars, passVars,
                   restoreStarted, restoreDiscoveryComplete, restoreCatalog,
                   importedWhileNonMember,
                   crashed, crashUsed, relaysPartial, partialFaultUsed, publishFailUsed,
                   faultCount, sawPartialBlockedWriter, sawReListedNotDeleted,
                   sawSignerStoppedKeptPastWeek, sawMidPassKeyRotationAbandon,
                   sawGoneTakeover, sawQuietWeekTakeover,
                   sawRestorePartialCatalogKept, sawHeadlessCrashAbandon,
                   sawCrashBeforeFinishRunSettled>>

CancelRestore ==
    /\ Live
    /\ RestoreActive
    /\ restorePhase' = "cancelled"
    /\ restoreSecretsHeld' = FALSE
    /\ memberActive' = TRUE
    /\ UNCHANGED <<writerVars, backupVars, passVars,
                   restoreStarted, restoreDiscoveryComplete, restoreCatalog,
                   restoreSkipped, importedWhileNonMember, faultVars>>

(* ---------------- Crash & Restart ---------------- *)

Crash ==
    /\ Live
    /\ ~crashUsed
    /\ faultCount < MaxFaults
    /\ (passState # "idle" \/ runState # "none" \/ RestoreActive)
    /\ crashed' = TRUE
    /\ crashUsed' = TRUE
    /\ faultCount' = faultCount + 1
    /\ signerStopped' = FALSE
    /\ passState' = "idle"
    /\ passKey' = 0
    /\ passWriter' = 0
    /\ passObservedListed' = {}
    /\ restorePhase' = IF RestoreActive THEN "cancelled" ELSE restorePhase
    /\ restoreSecretsHeld' = FALSE
    /\ memberActive' = IF RestoreActive THEN TRUE ELSE memberActive
    /\ UNCHANGED <<writerVars, fullPointerListed, blobState, everDeleted,
                   condemned, condemnedKey, deletedByKey, condemnGen, graceGen, deleteWindowElapsed,
                   signerStopUsed, runState, runKey,
                   publishedStalePointer, forgotWhileSignerStopped,
                   restoreStarted, restoreDiscoveryComplete, restoreCatalog,
                   restoreSkipped, importedWhileNonMember,
                   relaysPartial, partialFaultUsed, publishFailUsed,
                   sawPartialBlockedWriter, sawReListedNotDeleted,
                   sawSignerStoppedKeptPastWeek, sawMidPassKeyRotationAbandon,
                   sawGoneTakeover, sawQuietWeekTakeover,
                   sawRestorePartialCatalogKept, sawRestoreSkippedLostMember,
                   sawHeadlessCrashAbandon, sawCrashBeforeFinishRunSettled>>

Restart ==
    /\ crashed
    /\ crashed' = FALSE
    /\ UNCHANGED <<writerVars, backupVars, passVars, restoreVars,
                   crashUsed, relaysPartial, partialFaultUsed, publishFailUsed, faultCount,
                   sawPartialBlockedWriter, sawReListedNotDeleted,
                   sawSignerStoppedKeptPastWeek, sawMidPassKeyRotationAbandon,
                   sawGoneTakeover, sawQuietWeekTakeover,
                   sawRestorePartialCatalogKept, sawRestoreSkippedLostMember,
                   sawHeadlessCrashAbandon, sawCrashBeforeFinishRunSettled>>

Next ==
    \/ MarkWriterLeaving
    \/ NoteWriter
    \/ AdvanceQuietWeek
    \/ TakeOverGoneWriter
    \/ TakeOverQuietWriter
    \/ RotateRecoveryKey
    \/ InjectRelaysPartial
    \/ ClearRelaysPartial
    \/ PreparePass
    \/ FetchPointerComplete
    \/ FetchPointerPartialRefused
    \/ \E b \in Backups :
        \/ AdvanceGrace(b)
        \/ AdvanceDeleteWindow(b)
        \/ ForgetReListedCondemnedBlob(b)
        \/ DeleteCondemnedBlobSuccess(b)
        \/ DeleteCondemnedBlobSignerStops(b)
        \/ ExpireCondemnedBlobAfterWeek(b)
    \/ FinishDeletePhase
    \/ WriteBackupUploadBlob
    \/ WriteBackupRecordHeadAndCondemn
    \/ RepublishPendingRun
    \/ PublishPointerAccepted
    \/ FinishBackupRunLedger
    \/ FinishPassPublishFailed
    \/ FinishPassAbandonRoleOrKeyChanged
    \/ FinishPassNoop
    \/ LoseChatMembership
    \/ BeginRestore
    \/ FinishRestoreDiscoveryComplete
    \/ FinishRestoreDiscoveryPartialWithPointer
    \/ FinishRestoreDiscoveryUnavailable
    \/ FinishRestoreBlobImport
    \/ FinishRestoreBlobSkipNonMember
    \/ CancelRestore
    \/ Crash
    \/ Restart

Fairness ==
    /\ WF_vars(Restart)
    /\ WF_vars(ClearRelaysPartial)
    /\ SF_vars(TakeOverGoneWriter)
    /\ SF_vars(TakeOverQuietWriter)
    /\ WF_vars(PreparePass)
    /\ WF_vars(FetchPointerComplete)
    /\ \A b \in Backups :
        /\ WF_vars(AdvanceGrace(b))
        /\ WF_vars(AdvanceDeleteWindow(b))
        /\ WF_vars(ForgetReListedCondemnedBlob(b))
        /\ WF_vars(DeleteCondemnedBlobSuccess(b) \/ ExpireCondemnedBlobAfterWeek(b))
    /\ WF_vars(FinishDeletePhase)
    /\ WF_vars(WriteBackupUploadBlob)
    /\ WF_vars(WriteBackupRecordHeadAndCondemn)
    /\ WF_vars(RepublishPendingRun)
    /\ WF_vars(PublishPointerAccepted)
    /\ WF_vars(FinishBackupRunLedger)
    /\ WF_vars(FinishPassAbandonRoleOrKeyChanged)
    /\ WF_vars(FinishPassNoop)
    /\ WF_vars(FinishRestoreDiscoveryComplete)
    /\ WF_vars(FinishRestoreBlobImport)
    /\ WF_vars(FinishRestoreBlobSkipNonMember)

Spec == Init /\ [][Next]_vars /\ (FairRun => Fairness)

(* ---------------- Safety Invariants ---------------- *)

TypeOK ==
    /\ activeKey \in Keys
    /\ writer \in Devices
    /\ writerEpoch \in {0, 1}
    /\ writerStatus \in {"active", "leaving"}
    /\ seenWriter \in {0, 1}
    /\ quietWeekElapsed \in BOOLEAN
    /\ takeoverReason \in {"none", "gone", "quiet_week"}
    /\ fullPointerListed \subseteq Backups
    /\ blobState \in [Backups -> {"absent", "present", "deleted"}]
    /\ everDeleted \subseteq Backups
    /\ condemned \in [Backups -> {"none", "pending", "forgotten"}]
    /\ condemnedKey \in [Backups -> {0, 1, 2}]
    /\ deletedByKey \in [Backups -> {0, 1, 2}]
    /\ condemnGen \in [Backups -> 0..(MaxFaults + 1)]
    /\ graceGen \in [Backups -> 0..(MaxFaults + 1)]
    /\ deleteWindowElapsed \in [Backups -> BOOLEAN]
    /\ signerStopped \in BOOLEAN
    /\ signerStopUsed \in BOOLEAN
    /\ runState \in {"none", "uploading", "head_uploaded"}
    /\ runKey \in {0, 1, 2}
    /\ passState \in {"idle", "prepared", "fetched_deleting", "fetched_ready", "pending_publish", "finishing_run"}
    /\ passKey \in {0, 1, 2}
    /\ passWriter \in {0, 1, 2}
    /\ passObservedListed \subseteq Backups
    /\ publishedStalePointer \in BOOLEAN
    /\ forgotWhileSignerStopped \in BOOLEAN
    /\ restorePhase \in {"idle", "discovering", "restoring", "complete", "partial", "unavailable", "cancelled"}
    /\ restoreStarted \in BOOLEAN
    /\ restoreSecretsHeld \in BOOLEAN
    /\ restoreDiscoveryComplete \in BOOLEAN
    /\ restoreCatalog \subseteq Backups
    /\ memberActive \in BOOLEAN
    /\ restoreSkipped \in BOOLEAN
    /\ importedWhileNonMember \in BOOLEAN
    /\ crashed \in BOOLEAN
    /\ crashUsed \in BOOLEAN
    /\ relaysPartial \in BOOLEAN
    /\ partialFaultUsed \in BOOLEAN
    /\ publishFailUsed \in BOOLEAN
    /\ faultCount \in 0..MaxFaults
    /\ sawPartialBlockedWriter \in BOOLEAN
    /\ sawReListedNotDeleted \in BOOLEAN
    /\ sawSignerStoppedKeptPastWeek \in BOOLEAN
    /\ sawMidPassKeyRotationAbandon \in BOOLEAN
    /\ sawGoneTakeover \in BOOLEAN
    /\ sawQuietWeekTakeover \in BOOLEAN
    /\ sawRestorePartialCatalogKept \in BOOLEAN
    /\ sawRestoreSkippedLostMember \in BOOLEAN
    /\ sawHeadlessCrashAbandon \in BOOLEAN
    /\ sawCrashBeforeFinishRunSettled \in BOOLEAN

(* No blob listed by the authoritative account pointer is ever deleted (covers
   both direct listed-blob protection and partial-relay discovery refusal). *)
NoDeleteWhileListed ==
    \A b \in Backups : blobState[b] = "deleted" => b \notin fullPointerListed

(* Once a condemned backup's blob is deleted on Blossom, it never resurrects to
   present or re-enters the authoritative pointer. *)
CondemnedBackupNeverResurrects ==
    \A b \in everDeleted : blobState[b] = "deleted" /\ b \notin fullPointerListed

(* No condemned blob is deleted before its CURRENT condemnation's 1-hour
   DELETE_AFTER_SECS grace window elapses (prevents both premature deletion and
   reusing a stale grace period after re-listing and re-condemnation). *)
NoDeleteBeforeGrace ==
    \A b \in Backups : blobState[b] = "deleted" => GraceReady(b)

(* A backup pass only deletes blobs condemned under its own recovery key. *)
NoCrossKeyDelete ==
    \A b \in Backups : deletedByKey[b] # 0 => deletedByKey[b] = condemnedKey[b]

(* finish_backup_pass never publishes a pointer built under a stale key or role. *)
NoPublishAfterRoleOrKeyChange ==
    ~publishedStalePointer

(* Device 2 takes over writing only via monotonic epoch advance when writer 1 is
   leaving/gone or has been quiet for a full 7-day week since observation. *)
TakeoverRequiresGoneOrQuietWeek ==
    /\ (writer = 2) <=> (writerEpoch = 1 /\ takeoverReason # "none")
    /\ (takeoverReason = "gone") => (writerStatus = "leaving")
    /\ (takeoverReason = "quiet_week") => (seenWriter = 1 /\ quietWeekElapsed)

(* A delete skipped because the signer declined/did not answer is never
   forgotten merely because the 7-day delete window elapsed. *)
SkippedDeletePreservedPastWindow ==
    ~forgotWhileSignerStopped

(* Manual backup restore never imports a bundle without current own-leaf membership. *)
NoImportWithoutCurrentMembership ==
    ~importedWhileNonMember

(* Partial relay discovery during restore NEVER prunes the pre-existing private
   archive catalog, even after fullPointerListed has already moved to {2}. *)
NoCatalogPruneOnPartialDiscovery ==
    ~restoreDiscoveryComplete => (1 \in restoreCatalog)

(* Ephemeral restore words/archive keys are dropped as soon as restore is inactive. *)
RestoreSecretsClearedWhenInactive ==
    (restorePhase \in {"idle", "complete", "partial", "unavailable", "cancelled"}) =>
        ~restoreSecretsHeld

(* Restore reports Complete only after complete relay discovery with zero skips. *)
PartialDiscoveryNeverComplete ==
    restorePhase = "complete" => (restoreDiscoveryComplete /\ ~restoreSkipped)

(* ---------------- Temporal Liveness Properties ---------------- *)

(* A leaving/gone writer is eventually taken over by its sibling. *)
GoneWriterEventuallyTakenOver ==
    (writerStatus = "leaving" /\ writer = 1) ~> (writer = 2)

(* A writer quiet for 7 days is eventually taken over unless refreshed/rotated. *)
QuietWriterEventuallyTakenOverOrRefreshed ==
    (writer = 1 /\ seenWriter = 1 /\ quietWeekElapsed) ~> (writer = 2 \/ ~quietWeekElapsed)

(* Every condemned blob eventually settles (deleted, forgotten on re-list,
   retired after 7-day retry window, or forgotten after key rotation). *)
CondemnedEventuallySettles ==
    \A b \in Backups : (condemned[b] = "pending") ~> (condemned[b] = "forgotten")

(* Every started manual restore eventually terminates and clears secrets. *)
RestoreEventuallyTerminates ==
    (restorePhase \in {"discovering", "restoring"}) ~>
        (restorePhase \in {"complete", "partial", "unavailable", "cancelled"})

(* A crashed process eventually restarts. *)
CrashEventuallyRecovers ==
    crashed ~> ~crashed

(* ---------------- Reachability Witnesses (negated invariants) ---------------- *)

NoReplacementAndCondemnedDelete ==
    ~(2 \in fullPointerListed /\ 1 \in everDeleted /\ condemned[1] = "forgotten")

NoReListedNotDeleted ==
    ~(sawReListedNotDeleted /\ 1 \in fullPointerListed /\ blobState[1] = "present")

NoReListReCondemnAndDelete ==
    ~(sawReListedNotDeleted /\ condemnGen[1] = 2 /\ 1 \in everDeleted)

NoThirdCondemnationAndDelete ==
    ~(sawReListedNotDeleted /\ condemnGen[1] = 3 /\ 1 \in everDeleted)

NoPartialBlockedWriter ==
    ~sawPartialBlockedWriter

NoSignerStoppedKeptPastWeek ==
    ~sawSignerStoppedKeptPastWeek

NoMidPassKeyRotationAbandon ==
    ~sawMidPassKeyRotationAbandon

NoGoneTakeover ==
    ~(sawGoneTakeover /\ writer = 2)

NoQuietWeekTakeover ==
    ~(sawQuietWeekTakeover /\ writer = 2)

NoRestorePartialCatalogKept ==
    ~(sawRestorePartialCatalogKept /\ fullPointerListed = {2} /\ restorePhase = "partial" /\ 1 \in restoreCatalog)

NoRestoreSkippedLostMember ==
    ~(sawRestoreSkippedLostMember /\ restorePhase = "partial" /\ ~importedWhileNonMember)

NoHeadlessCrashAbandon ==
    ~(sawHeadlessCrashAbandon /\ 2 \in everDeleted)

NoCrashBeforeFinishRunSettled ==
    ~(sawCrashBeforeFinishRunSettled /\ runState = "none" /\ 2 \in fullPointerListed /\ blobState[2] = "present")

=============================================================================
