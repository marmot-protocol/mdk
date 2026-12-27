----------------------- MODULE BackupCondemnation -----------------------
(* Bounded TLA+ model of MDK's backup condemnation, pointer publication,
   7-day quiet-writer / immediate gone-writer takeover, and manual history-only
   backup restore safety (crates/marmot-app/src/client/{backup_writer,backup_restore}.rs,
   crates/storage-sqlite/src/app/backup_ledger.rs).

   Models two devices (1 = initial backup writer, 2 = non-writer sibling),
   two recovery keys (1 -> 2 word rotation), two backups (1 = initial live
   backup, 2 = replacement backup), full vs. partial pointer relay discovery,
   at most one process crash, one partial-relay outage, one pointer publish
   refusal, and one signer stop on delete.
*)
EXTENDS Naturals, TLC

CONSTANT FairRun

Backups == {1, 2}
Keys == {1, 2}
Devices == {1, 2}

VARIABLES
    \* Roster backup role & writer takeover state.
    activeKey, writer, writerEpoch, writerStatus, seenWriter,
    quietWeekElapsed, takeoverReason,
    \* Pointer, Blossom blob, and SQLite backup ledger state.
    fullPointerListed, pointerVersion, blobState, everDeleted,
    condemned, condemnedKey, deletedByKey,
    graceElapsed, deleteWindowElapsed, signerStopped, signerStopUsed,
    runState, runKey,
    \* Volatile in-flight BackupPass state.
    passState, passKey, passWriter, passDiscoveryComplete,
    passObservedListed, passReplaces,
    publishedStalePointer, forgotWhileSignerStopped,
    \* Manual BackupRestore state.
    restorePhase, restoreStarted, restoreSecretsHeld,
    restoreDiscoveryComplete, restoreCatalog,
    memberActive, restoreSkipped, importedWhileNonMember,
    \* Bounded faults and reachability monitors.
    crashed, crashUsed, relaysPartial, partialFaultUsed, publishFailUsed,
    sawPartialBlockedWriter, sawReListedNotDeleted,
    sawSignerStoppedKeptPastWeek, sawMidPassKeyRotationAbandon,
    sawGoneTakeover, sawQuietWeekTakeover,
    sawRestorePartialCatalogKept, sawRestoreSkippedLostMember,
    sawHeadlessCrashAbandon

writerVars == <<activeKey, writer, writerEpoch, writerStatus, seenWriter,
                quietWeekElapsed, takeoverReason>>
backupVars == <<fullPointerListed, pointerVersion, blobState, everDeleted,
                condemned, condemnedKey, deletedByKey,
                graceElapsed, deleteWindowElapsed, signerStopped, signerStopUsed,
                runState, runKey>>
passVars == <<passState, passKey, passWriter, passDiscoveryComplete,
              passObservedListed, passReplaces,
              publishedStalePointer, forgotWhileSignerStopped>>
restoreVars == <<restorePhase, restoreStarted, restoreSecretsHeld,
                 restoreDiscoveryComplete, restoreCatalog,
                 memberActive, restoreSkipped, importedWhileNonMember>>
faultVars == <<crashed, crashUsed, relaysPartial, partialFaultUsed, publishFailUsed,
               sawPartialBlockedWriter, sawReListedNotDeleted,
               sawSignerStoppedKeptPastWeek, sawMidPassKeyRotationAbandon,
               sawGoneTakeover, sawQuietWeekTakeover,
               sawRestorePartialCatalogKept, sawRestoreSkippedLostMember,
               sawHeadlessCrashAbandon>>

vars == <<writerVars, backupVars, passVars, restoreVars, faultVars>>

Live == ~crashed

HasDueCondemnedForPass ==
    /\ ~signerStopped
    /\ \E b \in Backups :
        /\ condemned[b] = "pending"
        /\ condemnedKey[b] = passKey
        /\ graceElapsed[b]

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
    /\ pointerVersion = 1
    /\ blobState = [b \in Backups |-> IF b = 1 THEN "present" ELSE "absent"]
    /\ everDeleted = {}
    /\ condemned = [b \in Backups |-> "none"]
    /\ condemnedKey = [b \in Backups |-> 0]
    /\ deletedByKey = [b \in Backups |-> 0]
    /\ graceElapsed = [b \in Backups |-> FALSE]
    /\ deleteWindowElapsed = [b \in Backups |-> FALSE]
    /\ signerStopped = FALSE
    /\ signerStopUsed = FALSE
    /\ runState = "none"
    /\ runKey = 0
    /\ passState = "idle"
    /\ passKey = 0
    /\ passWriter = 0
    /\ passDiscoveryComplete = FALSE
    /\ passObservedListed = {}
    /\ passReplaces = 0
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
    /\ sawPartialBlockedWriter = FALSE
    /\ sawReListedNotDeleted = FALSE
    /\ sawSignerStoppedKeptPastWeek = FALSE
    /\ sawMidPassKeyRotationAbandon = FALSE
    /\ sawGoneTakeover = FALSE
    /\ sawQuietWeekTakeover = FALSE
    /\ sawRestorePartialCatalogKept = FALSE
    /\ sawRestoreSkippedLostMember = FALSE
    /\ sawHeadlessCrashAbandon = FALSE

(* ---------------- Writer Takeover (7-day quiet or gone/leaving) ---------------- *)

MarkWriterLeaving ==
    /\ Live
    /\ writer = 1
    /\ writerStatus = "active"
    /\ writerStatus' = "leaving"
    /\ UNCHANGED <<activeKey, writer, writerEpoch, seenWriter, quietWeekElapsed,
                   takeoverReason, backupVars, passVars, restoreVars, faultVars>>

(* note_backup_writer(key, &writer, now): records first observation of writer 1
   under activeKey, starting a fresh 7-day quiet clock. *)
NoteWriter ==
    /\ Live
    /\ writer = 1
    /\ seenWriter = 0
    /\ seenWriter' = 1
    /\ quietWeekElapsed' = FALSE
    /\ UNCHANGED <<activeKey, writer, writerEpoch, writerStatus, takeoverReason,
                   backupVars, passVars, restoreVars, faultVars>>

(* 7 days (TAKEOVER_AFTER_SECS) elapse with no new backup listed by writer 1. *)
AdvanceQuietWeek ==
    /\ Live
    /\ writer = 1
    /\ seenWriter = 1
    /\ ~quietWeekElapsed
    /\ quietWeekElapsed' = TRUE
    /\ UNCHANGED <<activeKey, writer, writerEpoch, writerStatus, seenWriter,
                   takeoverReason, backupVars, passVars, restoreVars, faultVars>>

(* take_over_from_a_gone_writer: immediate CAS takeover when writer is leaving/gone. *)
TakeOverGoneWriter ==
    /\ Live
    /\ writer = 1
    /\ writerStatus = "leaving"
    /\ writer' = 2
    /\ writerEpoch' = 1
    /\ takeoverReason' = "gone"
    /\ sawGoneTakeover' = TRUE
    /\ UNCHANGED <<activeKey, writerStatus, seenWriter, quietWeekElapsed,
                   backupVars, passVars, restoreVars,
                   crashed, crashUsed, relaysPartial, partialFaultUsed, publishFailUsed,
                   sawPartialBlockedWriter, sawReListedNotDeleted,
                   sawSignerStoppedKeptPastWeek, sawMidPassKeyRotationAbandon,
                   sawQuietWeekTakeover, sawRestorePartialCatalogKept,
                   sawRestoreSkippedLostMember, sawHeadlessCrashAbandon>>

(* take_over_a_quiet_writer: CAS takeover only after 7 days since max(newest, seen). *)
TakeOverQuietWriter ==
    /\ Live
    /\ writer = 1
    /\ seenWriter = 1
    /\ quietWeekElapsed
    /\ writer' = 2
    /\ writerEpoch' = 1
    /\ takeoverReason' = "quiet_week"
    /\ sawQuietWeekTakeover' = TRUE
    /\ UNCHANGED <<activeKey, writerStatus, seenWriter, quietWeekElapsed,
                   backupVars, passVars, restoreVars,
                   crashed, crashUsed, relaysPartial, partialFaultUsed, publishFailUsed,
                   sawPartialBlockedWriter, sawReListedNotDeleted,
                   sawSignerStoppedKeptPastWeek, sawMidPassKeyRotationAbandon,
                   sawGoneTakeover, sawRestorePartialCatalogKept,
                   sawRestoreSkippedLostMember, sawHeadlessCrashAbandon>>

(* Rotate recovery words 1 -> 2: resets writer 1's quiet clock for the new key;
   any in-flight pass keeps its original passKey so finish_backup_pass catches it. *)
RotateRecoveryKey ==
    /\ Live
    /\ activeKey = 1
    /\ activeKey' = 2
    /\ seenWriter' = IF writer = 1 THEN 0 ELSE seenWriter
    /\ quietWeekElapsed' = IF writer = 1 THEN FALSE ELSE quietWeekElapsed
    /\ UNCHANGED <<writer, writerEpoch, writerStatus, takeoverReason,
                   backupVars, passVars, restoreVars, faultVars>>

(* ---------------- Relay Partiality & Time Progress ---------------- *)

InjectRelaysPartial ==
    /\ Live
    /\ ~relaysPartial
    /\ ~partialFaultUsed
    /\ relaysPartial' = TRUE
    /\ partialFaultUsed' = TRUE
    /\ UNCHANGED <<writerVars, backupVars, passVars, restoreVars,
                   crashed, crashUsed, publishFailUsed,
                   sawPartialBlockedWriter, sawReListedNotDeleted,
                   sawSignerStoppedKeptPastWeek, sawMidPassKeyRotationAbandon,
                   sawGoneTakeover, sawQuietWeekTakeover,
                   sawRestorePartialCatalogKept, sawRestoreSkippedLostMember,
                   sawHeadlessCrashAbandon>>

ClearRelaysPartial ==
    /\ Live
    /\ relaysPartial
    /\ relaysPartial' = FALSE
    /\ UNCHANGED <<writerVars, backupVars, passVars, restoreVars,
                   crashed, crashUsed, partialFaultUsed, publishFailUsed,
                   sawPartialBlockedWriter, sawReListedNotDeleted,
                   sawSignerStoppedKeptPastWeek, sawMidPassKeyRotationAbandon,
                   sawGoneTakeover, sawQuietWeekTakeover,
                   sawRestorePartialCatalogKept, sawRestoreSkippedLostMember,
                   sawHeadlessCrashAbandon>>

(* 1-hour grace period (DELETE_AFTER_SECS) elapses for condemned backup b. *)
AdvanceGrace(b) ==
    /\ Live
    /\ condemned[b] = "pending"
    /\ ~graceElapsed[b]
    /\ graceElapsed' = [graceElapsed EXCEPT ![b] = TRUE]
    /\ UNCHANGED <<writerVars, fullPointerListed, pointerVersion, blobState, everDeleted,
                   condemned, condemnedKey, deletedByKey,
                   deleteWindowElapsed, signerStopped, signerStopUsed,
                   runState, runKey, passVars, restoreVars, faultVars>>

(* 7-day delete retry window (DELETE_FOR_SECS) elapses after grace for backup b. *)
AdvanceDeleteWindow(b) ==
    /\ Live
    /\ condemned[b] = "pending"
    /\ graceElapsed[b]
    /\ ~deleteWindowElapsed[b]
    /\ deleteWindowElapsed' = [deleteWindowElapsed EXCEPT ![b] = TRUE]
    /\ UNCHANGED <<writerVars, fullPointerListed, pointerVersion, blobState, everDeleted,
                   condemned, condemnedKey, deletedByKey,
                   graceElapsed, signerStopped, signerStopUsed,
                   runState, runKey, passVars, restoreVars, faultVars>>

(* ---------------- Backup Pass, Condemnation & Deletion ---------------- *)

(* prepare_due_backup_pass: forgets runs and condemned rows under any other key
   (forget_backups_except) without deleting those blobs, and abandons any
   headless run left by a prior crash by condemning its recorded blobs. *)
PreparePass ==
    /\ Live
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
          /\ runState' = IF abandonHeadless \/ forgetForeignRun THEN "none" ELSE runState
          /\ runKey' = IF abandonHeadless \/ forgetForeignRun THEN 0 ELSE runKey
          /\ sawHeadlessCrashAbandon' = (sawHeadlessCrashAbandon \/ abandonHeadless)
    /\ signerStopped' = FALSE
    /\ passState' = "prepared"
    /\ passKey' = activeKey
    /\ passWriter' = writer
    /\ passDiscoveryComplete' = FALSE
    /\ passObservedListed' = {}
    /\ passReplaces' = 0
    /\ UNCHANGED <<writerVars, fullPointerListed, pointerVersion, blobState, everDeleted,
                   deletedByKey, graceElapsed, deleteWindowElapsed, signerStopUsed,
                   publishedStalePointer, forgotWhileSignerStopped,
                   restoreVars, crashed, crashUsed, relaysPartial, partialFaultUsed,
                   publishFailUsed, sawPartialBlockedWriter, sawReListedNotDeleted,
                   sawSignerStoppedKeptPastWeek, sawMidPassKeyRotationAbandon,
                   sawGoneTakeover, sawQuietWeekTakeover,
                   sawRestorePartialCatalogKept, sawRestoreSkippedLostMember>>

(* read_backup_pointer succeeds only when every requested relay completes. *)
FetchPointerComplete ==
    /\ Live
    /\ passState = "prepared"
    /\ ~relaysPartial
    /\ passState' = "fetched_deleting"
    /\ passDiscoveryComplete' = TRUE
    /\ passObservedListed' = IF passKey = 1 THEN fullPointerListed ELSE {}
    /\ passReplaces' = pointerVersion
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
    /\ passDiscoveryComplete' = FALSE
    /\ passObservedListed' = {}
    /\ passReplaces' = 0
    /\ sawPartialBlockedWriter' = TRUE
    /\ UNCHANGED <<writerVars, backupVars, publishedStalePointer,
                   forgotWhileSignerStopped, restoreVars,
                   crashed, crashUsed, relaysPartial, partialFaultUsed, publishFailUsed,
                   sawReListedNotDeleted, sawSignerStoppedKeptPastWeek,
                   sawMidPassKeyRotationAbandon, sawGoneTakeover, sawQuietWeekTakeover,
                   sawRestorePartialCatalogKept, sawRestoreSkippedLostMember,
                   sawHeadlessCrashAbandon>>

(* delete_condemned: if the complete pointer still lists b, forget the
   condemned row WITHOUT deleting the blob on Blossom. *)
ForgetReListedCondemnedBlob(b) ==
    /\ Live
    /\ passState = "fetched_deleting"
    /\ condemned[b] = "pending"
    /\ condemnedKey[b] = passKey
    /\ graceElapsed[b]
    /\ b \in passObservedListed
    /\ condemned' = [condemned EXCEPT ![b] = "forgotten"]
    /\ sawReListedNotDeleted' = TRUE
    /\ UNCHANGED <<writerVars, fullPointerListed, pointerVersion, blobState, everDeleted,
                   condemnedKey, deletedByKey, graceElapsed, deleteWindowElapsed,
                   signerStopped, signerStopUsed, runState, runKey,
                   passVars, restoreVars,
                   crashed, crashUsed, relaysPartial, partialFaultUsed, publishFailUsed,
                   sawPartialBlockedWriter, sawSignerStoppedKeptPastWeek,
                   sawMidPassKeyRotationAbandon, sawGoneTakeover, sawQuietWeekTakeover,
                   sawRestorePartialCatalogKept, sawRestoreSkippedLostMember,
                   sawHeadlessCrashAbandon>>

(* delete_condemned: delete an unlisted condemned blob once its 1-hour grace
   period elapsed, under its own recovery key, while signer cooperates. *)
DeleteCondemnedBlobSuccess(b) ==
    /\ Live
    /\ passState = "fetched_deleting"
    /\ condemned[b] = "pending"
    /\ condemnedKey[b] = passKey
    /\ graceElapsed[b]
    /\ b \notin passObservedListed
    /\ ~signerStopped
    /\ blobState' = [blobState EXCEPT ![b] = "deleted"]
    /\ everDeleted' = everDeleted \cup {b}
    /\ condemned' = [condemned EXCEPT ![b] = "forgotten"]
    /\ deletedByKey' = [deletedByKey EXCEPT ![b] = passKey]
    /\ UNCHANGED <<writerVars, fullPointerListed, pointerVersion, condemnedKey,
                   graceElapsed, deleteWindowElapsed, signerStopped, signerStopUsed,
                   runState, runKey, passVars, restoreVars, faultVars>>

(* delete_condemned: signer refuses/fails to sign delete -> stop remaining
   deletes in this pass without forgetting them (even past 7 days). *)
DeleteCondemnedBlobSignerStops(b) ==
    /\ Live
    /\ passState = "fetched_deleting"
    /\ condemned[b] = "pending"
    /\ condemnedKey[b] = passKey
    /\ graceElapsed[b]
    /\ b \notin passObservedListed
    /\ ~signerStopped
    /\ ~signerStopUsed
    /\ signerStopped' = TRUE
    /\ signerStopUsed' = TRUE
    /\ sawSignerStoppedKeptPastWeek' = (sawSignerStoppedKeptPastWeek \/ deleteWindowElapsed[b])
    /\ UNCHANGED <<writerVars, fullPointerListed, pointerVersion, blobState, everDeleted,
                   condemned, condemnedKey, deletedByKey, graceElapsed, deleteWindowElapsed,
                   runState, runKey, passVars, restoreVars,
                   crashed, crashUsed, relaysPartial, partialFaultUsed, publishFailUsed,
                   sawPartialBlockedWriter, sawReListedNotDeleted,
                   sawMidPassKeyRotationAbandon, sawGoneTakeover, sawQuietWeekTakeover,
                   sawRestorePartialCatalogKept, sawRestoreSkippedLostMember,
                   sawHeadlessCrashAbandon>>

(* delete_condemned: server deletes tried and failing past DELETE_FOR_SECS
   (7 days) are given up on ONLY when actually tried (~signerStopped). *)
ExpireCondemnedBlobAfterWeek(b) ==
    /\ Live
    /\ passState = "fetched_deleting"
    /\ condemned[b] = "pending"
    /\ condemnedKey[b] = passKey
    /\ graceElapsed[b]
    /\ b \notin passObservedListed
    /\ ~signerStopped
    /\ deleteWindowElapsed[b]
    /\ condemned' = [condemned EXCEPT ![b] = "forgotten"]
    /\ forgotWhileSignerStopped' = (forgotWhileSignerStopped \/ signerStopped)
    /\ UNCHANGED <<writerVars, fullPointerListed, pointerVersion, blobState, everDeleted,
                   condemnedKey, deletedByKey, graceElapsed, deleteWindowElapsed,
                   signerStopped, signerStopUsed, runState, runKey,
                   passState, passKey, passWriter, passDiscoveryComplete,
                   passObservedListed, passReplaces, publishedStalePointer,
                   restoreVars, faultVars>>

(* End delete_condemned phase and settle any previously uploaded run (settle_runs). *)
FinishDeletePhase ==
    /\ Live
    /\ passState = "fetched_deleting"
    /\ ~HasDueCondemnedForPass
    /\ LET settleListed == (runState = "head_uploaded" /\ 2 \in passObservedListed)
           abandonFormer == (runState = "head_uploaded" /\ 2 \notin passObservedListed /\ passWriter # 1)
       IN /\ condemned' = [condemned EXCEPT ![2] = IF abandonFormer THEN "pending" ELSE condemned[2]]
          /\ condemnedKey' = [condemnedKey EXCEPT ![2] = IF abandonFormer THEN runKey ELSE condemnedKey[2]]
          /\ runState' = IF settleListed \/ abandonFormer THEN "none" ELSE runState
          /\ runKey' = IF settleListed \/ abandonFormer THEN 0 ELSE runKey
    /\ passState' = "fetched_ready"
    /\ UNCHANGED <<writerVars, fullPointerListed, pointerVersion, blobState, everDeleted,
                   deletedByKey, graceElapsed, deleteWindowElapsed, signerStopped, signerStopUsed,
                   passKey, passWriter, passDiscoveryComplete, passObservedListed,
                   passReplaces, publishedStalePointer, forgotWhileSignerStopped,
                   restoreVars, faultVars>>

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
    /\ UNCHANGED <<writerVars, fullPointerListed, pointerVersion, everDeleted,
                   condemned, condemnedKey, deletedByKey, graceElapsed, deleteWindowElapsed,
                   signerStopped, signerStopUsed, passVars, restoreVars, faultVars>>

(* Step 2 of write_backup + listing(): record head, build replacement pointer
   dropping backup 1, and condemn backup 1's blobs BEFORE publishing the pointer. *)
WriteBackupRecordHeadAndCondemn ==
    /\ Live
    /\ passState = "fetched_ready"
    /\ passKey = 1
    /\ passWriter = 1
    /\ runState = "uploading"
    /\ runKey = 1
    /\ LET condemnOld == (1 \in passObservedListed /\ condemned[1] = "none")
       IN /\ condemned' = [condemned EXCEPT ![1] = IF condemnOld THEN "pending" ELSE condemned[1]]
          /\ condemnedKey' = [condemnedKey EXCEPT ![1] = IF condemnOld THEN 1 ELSE condemnedKey[1]]
    /\ runState' = "head_uploaded"
    /\ passState' = "pending_publish"
    /\ UNCHANGED <<writerVars, fullPointerListed, pointerVersion, blobState, everDeleted,
                   deletedByKey, graceElapsed, deleteWindowElapsed, signerStopped, signerStopUsed, runKey,
                   passKey, passWriter, passDiscoveryComplete, passObservedListed,
                   passReplaces, publishedStalePointer, forgotWhileSignerStopped,
                   restoreVars, faultVars>>

(* Re-attempt pointer publication for a head_uploaded run from an earlier pass. *)
RepublishPendingRun ==
    /\ Live
    /\ passState = "fetched_ready"
    /\ passKey = 1
    /\ passWriter = 1
    /\ runState = "head_uploaded"
    /\ runKey = 1
    /\ 2 \notin passObservedListed
    /\ LET condemnOld == (1 \in passObservedListed /\ condemned[1] = "none")
       IN /\ condemned' = [condemned EXCEPT ![1] = IF condemnOld THEN "pending" ELSE condemned[1]]
          /\ condemnedKey' = [condemnedKey EXCEPT ![1] = IF condemnOld THEN 1 ELSE condemnedKey[1]]
    /\ passState' = "pending_publish"
    /\ UNCHANGED <<writerVars, fullPointerListed, pointerVersion, blobState, everDeleted,
                   deletedByKey, graceElapsed, deleteWindowElapsed, signerStopped, signerStopUsed, runState, runKey,
                   passKey, passWriter, passDiscoveryComplete, passObservedListed,
                   passReplaces, publishedStalePointer, forgotWhileSignerStopped,
                   restoreVars, faultVars>>

(* finish_backup_pass -> settle_backup_pass: re-checks role & key before
   publishing pointer; postdates replaces and finishes the run. *)
FinishPassPublishSuccess ==
    /\ Live
    /\ passState = "pending_publish"
    /\ passKey = activeKey
    /\ passWriter = writer
    /\ fullPointerListed' = {2}
    /\ pointerVersion' = 2
    /\ runState' = "none"
    /\ runKey' = 0
    /\ quietWeekElapsed' = FALSE
    /\ passState' = "idle"
    /\ passKey' = 0
    /\ passWriter' = 0
    /\ passDiscoveryComplete' = FALSE
    /\ passObservedListed' = {}
    /\ passReplaces' = 0
    /\ publishedStalePointer' = (publishedStalePointer \/ (passKey # activeKey) \/ (passWriter # writer))
    /\ UNCHANGED <<activeKey, writer, writerEpoch, writerStatus, seenWriter, takeoverReason,
                   blobState, everDeleted, condemned, condemnedKey, deletedByKey,
                   graceElapsed, deleteWindowElapsed, signerStopped, signerStopUsed,
                   forgotWhileSignerStopped, restoreVars, faultVars>>

(* Pointer publish refused by relays: fullPointerListed stays unchanged and run
   remains head_uploaded for a later pass (bounded to at most 1 refusal). *)
FinishPassPublishFailed ==
    /\ Live
    /\ passState = "pending_publish"
    /\ passKey = activeKey
    /\ passWriter = writer
    /\ ~publishFailUsed
    /\ publishFailUsed' = TRUE
    /\ passState' = "idle"
    /\ passKey' = 0
    /\ passWriter' = 0
    /\ passDiscoveryComplete' = FALSE
    /\ passObservedListed' = {}
    /\ passReplaces' = 0
    /\ UNCHANGED <<writerVars, backupVars, publishedStalePointer, forgotWhileSignerStopped,
                   restoreVars, crashed, crashUsed, relaysPartial, partialFaultUsed,
                   sawPartialBlockedWriter, sawReListedNotDeleted,
                   sawSignerStoppedKeptPastWeek, sawMidPassKeyRotationAbandon,
                   sawGoneTakeover, sawQuietWeekTakeover,
                   sawRestorePartialCatalogKept, sawRestoreSkippedLostMember,
                   sawHeadlessCrashAbandon>>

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
    /\ passState' = "idle"
    /\ passKey' = 0
    /\ passWriter' = 0
    /\ passDiscoveryComplete' = FALSE
    /\ passObservedListed' = {}
    /\ passReplaces' = 0
    /\ sawMidPassKeyRotationAbandon' = (sawMidPassKeyRotationAbandon \/ (passKey # activeKey))
    /\ UNCHANGED <<writerVars, fullPointerListed, pointerVersion, blobState, everDeleted,
                   deletedByKey, graceElapsed, deleteWindowElapsed, signerStopped, signerStopUsed,
                   publishedStalePointer, forgotWhileSignerStopped,
                   restoreVars, crashed, crashUsed, relaysPartial, partialFaultUsed,
                   publishFailUsed, sawPartialBlockedWriter, sawReListedNotDeleted,
                   sawSignerStoppedKeptPastWeek, sawGoneTakeover, sawQuietWeekTakeover,
                   sawRestorePartialCatalogKept, sawRestoreSkippedLostMember,
                   sawHeadlessCrashAbandon>>

FinishPassNoop ==
    /\ Live
    /\ passState = "fetched_ready"
    /\ ~(passKey = 1 /\ passWriter = 1 /\ runState = "uploading")
    /\ passState' = "idle"
    /\ passKey' = 0
    /\ passWriter' = 0
    /\ passDiscoveryComplete' = FALSE
    /\ passObservedListed' = {}
    /\ passReplaces' = 0
    /\ UNCHANGED <<writerVars, backupVars, publishedStalePointer,
                   forgotWhileSignerStopped, restoreVars, faultVars>>

(* ---------------- Manual History-Only Backup Restore ---------------- *)

LoseChatMembership ==
    /\ Live
    /\ memberActive
    /\ memberActive' = FALSE
    /\ UNCHANGED <<writerVars, backupVars, passVars,
                   restorePhase, restoreStarted, restoreSecretsHeld,
                   restoreDiscoveryComplete, restoreCatalog,
                   restoreSkipped, importedWhileNonMember, faultVars>>

BeginRestore ==
    /\ Live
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
   and records discovery_complete = FALSE so completion reports Partial. *)
FinishRestoreDiscoveryPartialWithPointer ==
    /\ Live
    /\ restorePhase = "discovering"
    /\ relaysPartial
    /\ restoreDiscoveryComplete' = FALSE
    /\ restoreCatalog' = restoreCatalog
    /\ restorePhase' = "restoring"
    /\ sawRestorePartialCatalogKept' = TRUE
    /\ UNCHANGED <<writerVars, backupVars, passVars,
                   restoreStarted, restoreSecretsHeld, memberActive,
                   restoreSkipped, importedWhileNonMember,
                   crashed, crashUsed, relaysPartial, partialFaultUsed, publishFailUsed,
                   sawPartialBlockedWriter, sawReListedNotDeleted,
                   sawSignerStoppedKeptPastWeek, sawMidPassKeyRotationAbandon,
                   sawGoneTakeover, sawQuietWeekTakeover,
                   sawRestoreSkippedLostMember, sawHeadlessCrashAbandon>>

(* Partial empty discovery or relay failure releases ephemeral secrets cleanly
   without pruning the private catalog. *)
FinishRestoreDiscoveryUnavailable ==
    /\ Live
    /\ restorePhase = "discovering"
    /\ relaysPartial
    /\ restorePhase' = "unavailable"
    /\ restoreSecretsHeld' = FALSE
    /\ UNCHANGED <<writerVars, backupVars, passVars,
                   restoreStarted, restoreDiscoveryComplete, restoreCatalog,
                   memberActive, restoreSkipped, importedWhileNonMember, faultVars>>

(* finish_backup_restore re-checks restore_chat_is_member before applying the
   opened bundle, then drops RestoreJob and its ephemeral secrets. *)
FinishRestoreBlobImport ==
    /\ Live
    /\ restorePhase = "restoring"
    /\ memberActive
    /\ restorePhase' = IF restoreDiscoveryComplete /\ ~restoreSkipped THEN "complete" ELSE "partial"
    /\ restoreSecretsHeld' = FALSE
    /\ importedWhileNonMember' = (importedWhileNonMember \/ ~memberActive)
    /\ UNCHANGED <<writerVars, backupVars, passVars,
                   restoreStarted, restoreDiscoveryComplete, restoreCatalog,
                   memberActive, restoreSkipped, faultVars>>

(* Losing own leaf before fetch or before apply skips the bundle and finishes Partial. *)
FinishRestoreBlobSkipNonMember ==
    /\ Live
    /\ restorePhase = "restoring"
    /\ ~memberActive
    /\ restoreSkipped' = TRUE
    /\ restorePhase' = "partial"
    /\ restoreSecretsHeld' = FALSE
    /\ sawRestoreSkippedLostMember' = TRUE
    /\ UNCHANGED <<writerVars, backupVars, passVars,
                   restoreStarted, restoreDiscoveryComplete, restoreCatalog,
                   memberActive, importedWhileNonMember,
                   crashed, crashUsed, relaysPartial, partialFaultUsed, publishFailUsed,
                   sawPartialBlockedWriter, sawReListedNotDeleted,
                   sawSignerStoppedKeptPastWeek, sawMidPassKeyRotationAbandon,
                   sawGoneTakeover, sawQuietWeekTakeover,
                   sawRestorePartialCatalogKept, sawHeadlessCrashAbandon>>

CancelRestore ==
    /\ Live
    /\ restorePhase \in {"discovering", "restoring"}
    /\ restorePhase' = "cancelled"
    /\ restoreSecretsHeld' = FALSE
    /\ UNCHANGED <<writerVars, backupVars, passVars,
                   restoreStarted, restoreDiscoveryComplete, restoreCatalog,
                   memberActive, restoreSkipped, importedWhileNonMember, faultVars>>

(* ---------------- Crash & Restart ---------------- *)

Crash ==
    /\ Live
    /\ ~crashUsed
    /\ crashed' = TRUE
    /\ crashUsed' = TRUE
    /\ signerStopped' = FALSE
    /\ passState' = "idle"
    /\ passKey' = 0
    /\ passWriter' = 0
    /\ passDiscoveryComplete' = FALSE
    /\ passObservedListed' = {}
    /\ passReplaces' = 0
    /\ restorePhase' = IF restorePhase \in {"discovering", "restoring"} THEN "cancelled" ELSE restorePhase
    /\ restoreSecretsHeld' = FALSE
    /\ UNCHANGED <<writerVars, fullPointerListed, pointerVersion, blobState, everDeleted,
                   condemned, condemnedKey, deletedByKey, graceElapsed, deleteWindowElapsed,
                   signerStopUsed, runState, runKey,
                   publishedStalePointer, forgotWhileSignerStopped,
                   restoreStarted, restoreDiscoveryComplete, restoreCatalog,
                   memberActive, restoreSkipped, importedWhileNonMember,
                   relaysPartial, partialFaultUsed, publishFailUsed,
                   sawPartialBlockedWriter, sawReListedNotDeleted,
                   sawSignerStoppedKeptPastWeek, sawMidPassKeyRotationAbandon,
                   sawGoneTakeover, sawQuietWeekTakeover,
                   sawRestorePartialCatalogKept, sawRestoreSkippedLostMember,
                   sawHeadlessCrashAbandon>>

Restart ==
    /\ crashed
    /\ crashed' = FALSE
    /\ UNCHANGED <<writerVars, backupVars, passVars, restoreVars,
                   crashUsed, relaysPartial, partialFaultUsed, publishFailUsed,
                   sawPartialBlockedWriter, sawReListedNotDeleted,
                   sawSignerStoppedKeptPastWeek, sawMidPassKeyRotationAbandon,
                   sawGoneTakeover, sawQuietWeekTakeover,
                   sawRestorePartialCatalogKept, sawRestoreSkippedLostMember,
                   sawHeadlessCrashAbandon>>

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
    \/ FinishPassPublishSuccess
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
    /\ WF_vars(TakeOverGoneWriter)
    /\ WF_vars(TakeOverQuietWriter)
    /\ WF_vars(PreparePass)
    /\ WF_vars(FetchPointerComplete)
    /\ \A b \in Backups :
        /\ WF_vars(AdvanceGrace(b))
        /\ WF_vars(AdvanceDeleteWindow(b))
        /\ WF_vars(ForgetReListedCondemnedBlob(b))
        /\ WF_vars(DeleteCondemnedBlobSuccess(b) \/ ExpireCondemnedBlobAfterWeek(b))
    /\ WF_vars(FinishDeletePhase)
    /\ WF_vars(WriteBackupRecordHeadAndCondemn)
    /\ WF_vars(FinishPassPublishSuccess)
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
    /\ pointerVersion \in {1, 2}
    /\ blobState \in [Backups -> {"absent", "present", "deleted"}]
    /\ everDeleted \subseteq Backups
    /\ condemned \in [Backups -> {"none", "pending", "forgotten"}]
    /\ condemnedKey \in [Backups -> {0, 1, 2}]
    /\ deletedByKey \in [Backups -> {0, 1, 2}]
    /\ graceElapsed \in [Backups -> BOOLEAN]
    /\ deleteWindowElapsed \in [Backups -> BOOLEAN]
    /\ signerStopped \in BOOLEAN
    /\ signerStopUsed \in BOOLEAN
    /\ runState \in {"none", "uploading", "head_uploaded"}
    /\ runKey \in {0, 1, 2}
    /\ passState \in {"idle", "prepared", "fetched_deleting", "fetched_ready", "pending_publish"}
    /\ passKey \in {0, 1, 2}
    /\ passWriter \in {0, 1, 2}
    /\ passDiscoveryComplete \in BOOLEAN
    /\ passObservedListed \subseteq Backups
    /\ passReplaces \in {0, 1, 2}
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
    /\ sawPartialBlockedWriter \in BOOLEAN
    /\ sawReListedNotDeleted \in BOOLEAN
    /\ sawSignerStoppedKeptPastWeek \in BOOLEAN
    /\ sawMidPassKeyRotationAbandon \in BOOLEAN
    /\ sawGoneTakeover \in BOOLEAN
    /\ sawQuietWeekTakeover \in BOOLEAN
    /\ sawRestorePartialCatalogKept \in BOOLEAN
    /\ sawRestoreSkippedLostMember \in BOOLEAN
    /\ sawHeadlessCrashAbandon \in BOOLEAN

(* No blob listed by the authoritative account pointer is ever deleted (covers
   both direct listed-blob protection and partial-relay discovery refusal). *)
NoDeleteWhileListed ==
    \A b \in Backups : blobState[b] = "deleted" => b \notin fullPointerListed

(* Once a condemned backup's blob is deleted on Blossom, it never resurrects to
   present or re-enters the authoritative pointer. *)
CondemnedBackupNeverResurrects ==
    \A b \in everDeleted : blobState[b] = "deleted" /\ b \notin fullPointerListed

(* No condemned blob is deleted before the 1-hour DELETE_AFTER_SECS grace window. *)
NoDeleteBeforeGrace ==
    \A b \in Backups : blobState[b] = "deleted" => graceElapsed[b]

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

(* Partial relay discovery during restore never prunes the private archive catalog. *)
NoCatalogPruneOnPartialDiscovery ==
    (~restoreDiscoveryComplete /\ 1 \in fullPointerListed) => (1 \in restoreCatalog)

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
    ~(sawRestorePartialCatalogKept /\ restorePhase = "partial" /\ 1 \in restoreCatalog)

NoRestoreSkippedLostMember ==
    ~(sawRestoreSkippedLostMember /\ restorePhase = "partial" /\ ~importedWhileNonMember)

NoHeadlessCrashAbandon ==
    ~(sawHeadlessCrashAbandon /\ 2 \in everDeleted)

=============================================================================
