package dev.ipf.marmotkit

/** Exercise generated record layout and enum discriminants, including presentation roles. */
fun main() {
    // Generated host ABI ownership: typed source payloads and optional ephemeral operation tokens.
    val backupSource = BackupHistorySourceFfi("recovery", "archive", "head", ULong.MAX_VALUE)
    for (provenance in listOf(HistoryImportProvenanceFfi.Device("slot"), HistoryImportProvenanceFfi.Backup(backupSource))) {
        check(FfiConverterTypeHistoryImportProvenanceFfi.lift(FfiConverterTypeHistoryImportProvenanceFfi.lower(provenance)) == provenance)
    }
    for (phase in BackupRestorePhaseFfi.entries) {
        val status = BackupRestoreStatusFfi(if (phase == BackupRestorePhaseFfi.IDLE) null else "opaque", phase, 1uL, ULong.MAX_VALUE, 2uL, 3uL, 4uL, 5uL)
        check(FfiConverterTypeBackupRestoreStatusFfi.lift(FfiConverterTypeBackupRestoreStatusFfi.lower(status)) == status)
    }
    for (query in listOf(
        AccountAttachmentQueryFfi(emptyList(), emptyList(), null, null),
        AccountAttachmentQueryFfi(listOf("aa"), listOf("sender"), 0uL, ULong.MAX_VALUE),
    )) {
        check(FfiConverterTypeAccountAttachmentQueryFfi.lift(FfiConverterTypeAccountAttachmentQueryFfi.lower(query)) == query)
    }
    for (role in AttachmentRoleFfi.entries) {
        val entry = AttachmentEntryFfi("m", "s", "a", 1u, 2u, null, AttachmentCategoryFfi.REJECTED, role,
            MediaAttachmentOutcomeFfi.Rejected(7u, MediaAttachmentRejectionFfi(MediaAttachmentRejectionKindFfi.UNSUPPORTED_FORMAT, "unsupported")))
        check(FfiConverterTypeAttachmentEntryFfi.lift(FfiConverterTypeAttachmentEntryFfi.lower(entry)) == entry)
    }
    val options = MarmotOptions(
        attachmentAcquisitionMode = AttachmentAcquisitionModeFfi.HOST_MANAGED,
        deployment = marmotDeploymentNeutral(),
    )
    check(FfiConverterTypeMarmotOptions.lift(FfiConverterTypeMarmotOptions.lower(options)) == options)
    val permission = AttachmentAutomaticPermissionFfi(false, true, false, true)
    check(FfiConverterTypeAttachmentAutomaticPermissionFfi.lift(FfiConverterTypeAttachmentAutomaticPermissionFfi.lower(permission)) == permission)
    for (state in listOf(AttachmentTransferStateFfi.PREVIOUSLY_ACQUIRED_UNAVAILABLE, AttachmentTransferStateFfi.COMPLETED_UNRETAINED, AttachmentTransferStateFfi.RETRY_EXHAUSTED)) {
        val request = AutomaticAttachmentRequestFfi(AttachmentTransferStatusFfi("opaque", state, 4uL, 0uL, null, null), false)
        check(FfiConverterTypeAutomaticAttachmentRequestFfi.lift(FfiConverterTypeAutomaticAttachmentRequestFfi.lower(request)) == request)
    }

    for (preview in listOf(SelectedChatPreviewFfi.Draft(ChatListDraftPreviewFfi("draft 🦀", true, 2u, ChatListAttachmentKindFfi.MIXED)), SelectedChatPreviewFfi.Message, SelectedChatPreviewFfi.Invitation, SelectedChatPreviewFfi.Empty)) {
        val copy = FfiConverterTypeSelectedChatPreviewFfi.lift(FfiConverterTypeSelectedChatPreviewFfi.lower(preview))
        check(copy == preview)
    }
    val rowActions = ChatListRowActionsFfi(true, false, true, false, true, false, true, false, true, false)
    check(FfiConverterTypeChatListRowActionsFfi.lift(FfiConverterTypeChatListRowActionsFfi.lower(rowActions)) == rowActions)

    val transfer = AttachmentTransferStatusFfi("job", AttachmentTransferStateFfi.VERIFYING_PLAINTEXT, ULong.MAX_VALUE, 17uL, null, 42uL)
    val transferFrame = AttachmentTransferSnapshotFfi(listOf(transfer))
    check(FfiConverterTypeAttachmentTransferSnapshotFfi.lift(FfiConverterTypeAttachmentTransferSnapshotFfi.lower(transferFrame)) == transferFrame)
    val localTarget = AttachmentLocalTargetFfi("message", "source", UInt.MAX_VALUE)
    check(FfiConverterTypeAttachmentLocalTargetFfi.lift(FfiConverterTypeAttachmentLocalTargetFfi.lower(localTarget)) == localTarget)
    val verification = AttachmentVerificationFfi(AttachmentKindFfi.APK, "image/jpeg",
        AttachmentDeclaredMatchFfi.DIFFERS, AttachmentOpenClassFfi.RUNS_CODE, "cat.apk")
    for (asset in listOf(AttachmentLocalAssetFfi(null, 0uL, null), AttachmentLocalAssetFfi("opaque", ULong.MAX_VALUE, verification))) {
        check(FfiConverterTypeAttachmentLocalAssetFfi.lift(FfiConverterTypeAttachmentLocalAssetFfi.lower(asset)) == asset)
    }
    for (chunk in listOf(AttachmentLocalBytesFfi(false, byteArrayOf()), AttachmentLocalBytesFfi(true, byteArrayOf()), AttachmentLocalBytesFfi(true, byteArrayOf(0,-1,0,42)))) {
        val copy = FfiConverterTypeAttachmentLocalBytesFfi.lift(FfiConverterTypeAttachmentLocalBytesFfi.lower(chunk))
        check(copy.available == chunk.available && copy.bytes.contentEquals(chunk.bytes))
    }
    val timing = RuntimePerformanceSnapshotFfi("conversation_open", 5u, 4u, 1u, 1u, 1u, 1u, 0u,
        1u, 800u, 0u, DurationHistogramSnapshotFfi(listOf(DurationHistogramBucketFfi(100u, 4u)), 0u, 400u))
    check(FfiConverterTypeRuntimePerformanceSnapshotFfi.lift(FfiConverterTypeRuntimePerformanceSnapshotFfi.lower(timing)) == timing)
    for (outcome in HostPerformanceOutcomeFfi.entries) {
        check(FfiConverterTypeHostPerformanceOutcomeFfi.lift(FfiConverterTypeHostPerformanceOutcomeFfi.lower(outcome)) == outcome)
    }
    for (state in AvatarAvailabilityFfi.entries) {
        for (acquisition in AvatarAcquisitionStateFfi.entries) {
            val asset = AvatarAssetFfi("opaque-target", "opaque-reference", state, acquisition, 7u, 4u)
            check(FfiConverterTypeAvatarAssetFfi.lift(FfiConverterTypeAvatarAssetFfi.lower(asset)) == asset)
        }
        val image = AvatarBytesFfi("opaque-reference", state, 7u, 4u, false, byteArrayOf(1,2,3,4), "image/png", 1u, 1u)
        val copy = FfiConverterTypeAvatarBytesFfi.lift(FfiConverterTypeAvatarBytesFfi.lower(image))
        check(copy.bytes.contentEquals(image.bytes) && copy.copy(bytes = image.bytes) == image)
    }
    for (provenance in GroupSystemEventProvenanceFfi.entries) {
        val event = GroupSystemEventFfi(provenance, "Actor", "Subject", "member_added", "Member added", "actor", "subject", null, null, null, null)
        val preview = ChatListMessagePreviewFfi(event, "selected", "actor", null, "raw", MarkdownDocumentFfi(emptyList(), false, byteArrayOf()),
            1210u, null, 50u, null, null, false, DeletionSourceFfi.UNKNOWN, null, 0u, ChatListMessageDeliveryStateFfi.NOT_APPLICABLE)
        val copy = FfiConverterTypeChatListMessagePreviewFfi.lift(FfiConverterTypeChatListMessagePreviewFfi.lower(preview))
        // Kotlin ByteArray equality is referential; compare the nested bytes by content.
        check(copy.contentTokens.blankLinesBefore.contentEquals(preview.contentTokens.blankLinesBefore))
        check(copy.contentTokens.blocks == preview.contentTokens.blocks && copy.contentTokens.truncated == preview.contentTokens.truncated)
        check(copy.copy(contentTokens = preview.contentTokens) == preview && copy.groupSystem?.provenance == provenance)
        for ((seconds, expiry) in listOf<Pair<ULong?, ULong?>>(null to null, 0uL to null, 300uL to 350uL, 300uL to null)) {
            val timed = preview.copy(retentionSeconds = seconds, retentionExpiresAt = expiry)
            val timedCopy = FfiConverterTypeChatListMessagePreviewFfi.lift(FfiConverterTypeChatListMessagePreviewFfi.lower(timed))
            check(timedCopy.retentionSeconds == seconds && timedCopy.retentionExpiresAt == expiry)
        }
    }
    for (source in DeletionSourceFfi.entries) {
        val preview = TimelineReplyPreviewFfi(
            messageIdHex = "deleted",
            replyToMessageIdHex = "parent",
            sender = "author",
            plaintext = "",
            contentTokens = MarkdownDocumentFfi(emptyList(), false, byteArrayOf()),
            kind = 9u,
            sticker = null,
            mediaJson = null,
            media = emptyList(),
            deleted = true,
            deletionSource = source,
            invalidationStatus = null,
            thread = TimelineThreadRefFfi("root", "parent"),
            retentionSeconds = 300uL,
            retentionExpiresAt = 350uL,
        )
        val copy = FfiConverterTypeTimelineReplyPreviewFfi.lift(FfiConverterTypeTimelineReplyPreviewFfi.lower(preview))
        check(
            copy.deletionSource == source && copy.deleted && copy.plaintext.isEmpty() &&
                copy.replyToMessageIdHex == preview.replyToMessageIdHex &&
                copy.thread == preview.thread &&
                copy.retentionSeconds == preview.retentionSeconds &&
                copy.retentionExpiresAt == preview.retentionExpiresAt,
        )
    }
    val edit = TimelineEditSummaryFfi(3u, "edit", 17u)
    check(FfiConverterTypeTimelineEditSummaryFfi.lift(FfiConverterTypeTimelineEditSummaryFfi.lower(edit)) == edit)
    val history = TimelineEditHistoryPageFfi(listOf(TimelineEditVersionFfi("edit", 17u, "replacement")), true)
    check(FfiConverterTypeTimelineEditHistoryPageFfi.lift(FfiConverterTypeTimelineEditHistoryPageFfi.lower(history)) == history)
    val blocks = BlockListSnapshotFfi(ULong.MAX_VALUE, listOf(BlockedUserFfi("key", true, 123L)))
    check(FfiConverterTypeBlockListSnapshotFfi.lift(FfiConverterTypeBlockListSnapshotFfi.lower(blocks)) == blocks)
    val anchors = listOf(ChatListAnchorOutcomeFfi.Top, ChatListAnchorOutcomeFfi.Retained("aabb", 0u),
        ChatListAnchorOutcomeFfi.Recovered("ccdd", 199u), ChatListAnchorOutcomeFfi.Reset)
    for (view in ChatListViewFfi.entries) {
        for (anchor in anchors) {
            val value = ChatListWindowSnapshotFfi("generation", ULong.MAX_VALUE, view, emptyList(), true, false, anchor)
            val copy = FfiConverterTypeChatListWindowSnapshotFfi.lift(FfiConverterTypeChatListWindowSnapshotFfi.lower(value))
            check(copy == value)
        }
    }
    val states = listOf(AccountAttentionStateFfi.Ready(AccountAttentionTotalFfi(ULong.MAX_VALUE, 7u, 4u, 1u)),
        AccountAttentionStateFfi.Unavailable(AccountAttentionUnavailableFfi.PREPARING),
        AccountAttentionStateFfi.Unavailable(AccountAttentionUnavailableFfi.READ_FAILED),
        AccountAttentionStateFfi.Unavailable(AccountAttentionUnavailableFfi.RESETTING))
    val value = AccountAttentionSnapshotFfi("summary", ULong.MAX_VALUE, states.map { AccountAttentionEntryFfi("account", it) })
    val copy = FfiConverterTypeAccountAttentionSnapshotFfi.lift(FfiConverterTypeAccountAttentionSnapshotFfi.lower(value))
    check(copy == value)
    val report = ContentReportFfi("report", "message", "author", "member", ReportReasonFfi.OTHER, "explanation", 42uL, true)
    val reports = ContentReportPageFfi(listOf(report), null)
    check(FfiConverterTypeContentReportPageFfi.lift(FfiConverterTypeContentReportPageFfi.lower(reports)) == reports)
    val labels = ReportDismissalPageFfi(listOf(ReportDismissalFfi("label", "admin", "reviewed", 43uL)), "cursor")
    check(FfiConverterTypeReportDismissalPageFfi.lift(FfiConverterTypeReportDismissalPageFfi.lower(labels)) == labels)
    conversationRoundTrips()
    println("Kotlin C4/C5/C6 projection round trips passed")
}

suspend fun compileScreenCommands(marmot: Marmot, account: String) {
    marmot.openChatListWindow(account, ChatListViewFfi.CHATS, 50u).use { list ->
        list.snapshot()?.let { initial ->
            val page = list.page(initial.sequence, ChatListPageDirectionFfi.FORWARD, 50u)
            page.rows.firstOrNull()?.let { row ->
                val anchored = list.setVisibleAnchor(page.sequence, row.row.groupIdHex)
                list.returnToTop(anchored.sequence)
            }
        }
        list.next()
    }
    marmot.subscribeAccountAttention().use { summary ->
        summary.snapshot()
        summary.next()
    }
}

fun conversationRoundTrips() {
    val revision = ConversationWindowRevisionFfi("window", ULong.MAX_VALUE)
    check(FfiConverterTypeConversationWindowRevisionFfi.lift(FfiConverterTypeConversationWindowRevisionFfi.lower(revision)) == revision)
    for (kind in ConversationAnchorKindFfi.entries) {
        val value = ConversationAnchorOutcomeFfi(kind, if (kind == ConversationAnchorKindFfi.EMPTY) null else 199u)
        check(FfiConverterTypeConversationAnchorOutcomeFfi.lift(FfiConverterTypeConversationAnchorOutcomeFfi.lower(value)) == value)
    }
    for (reacted in listOf(false, true)) {
        val value = ConversationReactionFfi("👍", 3u, listOf("other-a", "other-b"), reacted, null)
        val copy = FfiConverterTypeConversationReactionFfi.lift(FfiConverterTypeConversationReactionFfi.lower(value))
        check(copy.viewerReacted == reacted && copy == value)
    }
    val reactions = ConversationReactionsFfi(ULong.MAX_VALUE, 10u,
        listOf(ConversationReactionFfi("👍", ULong.MAX_VALUE, listOf("author"), true, null)), 9u)
    for (mentionsViewer in listOf(false, true)) {
        val refs = ConversationMessageReferencesFfi("message", "author", null, listOf("author"), true, mentionsViewer,
            emptyList(), false, ConversationSystemReferencesFfi("member_removed", "author", null), reactions)
        val copy = FfiConverterTypeConversationMessageReferencesFfi.lift(FfiConverterTypeConversationMessageReferencesFfi.lower(refs))
        check(copy.mentionsViewer == mentionsViewer && copy == refs)
    }
    val attachment = SelectedMessageDraftAttachmentFfi("a", "voice.ogg", "audio/ogg", ULong.MAX_VALUE,
        null, "thumb", 1.5, listOf(0.2, 0.5))
    check(!attachment.fileBacked)
    val staged = SelectedMessageDraftAttachmentFfi("v", "clip.mp4", "video/mp4", ULong.MAX_VALUE,
        null, null, null, emptyList(), true)
    val draft = SelectedMessageDraftContentFfi("group", "unsent", null, listOf(attachment, staged), 1L, 2L)
    check(FfiConverterTypeSelectedMessageDraftContentFfi.lift(FfiConverterTypeSelectedMessageDraftContentFfi.lower(draft)) == draft)
}
suspend fun compileConversationCommands(marmot: Marmot, account: String, group: String) {
    marmot.openConversationWindow(account, group, ConversationOpenModeFfi.AUTOMATIC, null, 50u, 0u).use { window ->
        window.snapshot()?.let { initial ->
            val page = window.page(initial.revision, ConversationPageDirectionFfi.OLDER, 50u, 0u)
            page.messages.firstOrNull()?.let { row ->
                val anchor = window.setVisibleAnchor(page.revision, row.timeline.messageIdHex, 0u)
                val jumped = window.jumpToMessage(anchor.revision, row.timeline.messageIdHex, 0u)
                window.returnToLatest(jumped.revision, 0u)
            }
            marmot.messageDraftAttachmentIfRevision(account, initial.draft.revision, "a")
            marmot.saveMessageDraftIfRevision(account, initial.draft.revision, "draft", null, emptyList())
            val control = MediaFileTransferControlFfi()
            check(control.progress() == MediaFileTransferProgressFfi(MediaFileTransferPhaseFfi.PREPARING, 0uL, 0uL, 0u))
            val request = MessageDraftAttachmentFileRequestFfi("v", "/tmp/clip.mp4", null, "clip.mp4", "video/mp4",
                null, null, null, emptyList())
            val staged = marmot.stageMessageDraftAttachmentFile(account, initial.draft.revision, request, control)
            marmot.saveMessageDraftInputsIfRevision(account, staged.revision, "draft", null,
                listOf(MessageDraftAttachmentInputFfi.Retained("v")))
            marmot.readMessageDraftAttachment(account, staged.revision, "v", 0uL, 1024u)
            marmot.openMessageDraftAttachmentHandoff(account, staged.revision, "v", control)
            marmot.uploadMessageDraftAttachments(account, staged.revision, listOf("v"), null, control)
        }
        window.next()
        window.cancel()
    }
}

suspend fun compileBlockCommands(marmot: Marmot, account: String, user: String) {
    marmot.blockUser(account, user)
    marmot.unblockUser(account, user)
    marmot.getBlockedUsers(account)
    marmot.isUserBlocked(account, user)
    marmot.subscribeBlockedUsers(account).use { sub -> sub.snapshot(); sub.next() }
}

suspend fun compileModerationCommands(marmot: Marmot, account: String, group: String) {
    marmot.reportMessage(account, group, "message", ReportReasonFfi.SPAM, "")
    marmot.dismissReports(account, group, listOf("report"), "reviewed")
    marmot.contentReports(account, group, "message", null, 50u)
    marmot.reportedMessage(account, group, "message")
    marmot.reportDismissals(account, group, "report", null, 50u)
}

fun compileEditHistory(marmot: Marmot, account: String, group: String, target: String) {
    val page = marmot.messageEditHistory(account, group, target, null, null, 50u)
    page.versions.firstOrNull()?.let { oldest ->
        marmot.messageEditHistory(account, group, target, oldest.editedAt, oldest.messageIdHex, 50u)
    }
}

suspend fun compileAvatarCommands(marmot: Marmot, account: String, asset: AvatarAssetFfi) {
    val requested = marmot.requestAvatarAssets(account, listOf(asset.target))
    marmot.readAvatarAssets(account, requested.mapNotNull { it.reference }, 1024uL * 1024uL)
    marmot.clearAvatarCache(account)
}

suspend fun compileAttachmentCommands(marmot: Marmot, account: String, group: String) {
    val result = marmot.attachmentHistoryPage(account, group, 50u, null)
    if (result is AttachmentPageReadFfi.Page) {
        val page = result.page
        marmot.attachmentHistoryVersion(account, group).use { current ->
            current.changeSince(page.version)
        }
        if (page.hasMore) marmot.attachmentHistoryPage(account, group, 50u, page.nextCursor)
    }
}

suspend fun compileLocalAttachmentCommands(marmot: Marmot, account: String, group: String,
                                          message: String, source: String, index: UInt) {
    val target = AttachmentLocalTargetFfi(message, source, index)
    val assets = marmot.attachmentLocalAssets(account, group, listOf(target))
    assets.firstOrNull()?.reference?.let { reference ->
        val chunk = marmot.readAttachmentAsset(account, reference, 0uL, 65536u)
        if (chunk.available) check(chunk.bytes.size <= 65536)
    }
}

suspend fun compileAttachmentControls(marmot: Marmot, account: String, group: String, target: AttachmentLocalTargetFfi) {
    val policy = marmot.attachmentDownloadPolicy(account)
    marmot.setAttachmentDownloadPolicy(account, policy.copy(automatic = false))
    val snapshot = marmot.attachmentTransferSnapshot(account, group, listOf(target))
    snapshot.items.firstOrNull()?.reference?.let { reference ->
        marmot.controlAttachment(account, reference, AttachmentControlFfi.CANCEL)
        marmot.controlAttachment(account, reference, AttachmentControlFfi.RETRY)
        marmot.controlAttachment(account, reference, AttachmentControlFfi.REMOVE)
    }
    marmot.downloadAttachmentAgain(account, group, target)
    marmot.subscribeAttachmentTransfers(account, group, listOf(target)).use { stream ->
        stream.next()
        stream.cancel()
    }
}

suspend fun compileAutomaticAttachment(marmot: Marmot, account: String, group: String, target: AttachmentLocalTargetFfi) {
    val generation = marmot.beginAttachmentPermissionUpdate(account)
    val applied = marmot.setAttachmentAutomaticPermission(account, generation, AttachmentAutomaticPermissionFfi(true, false, false, true))
    if (applied) {
        val result = marmot.requestAutomaticAttachment(account, group, target)
        check(!result.newlyQueued || result.status.state == AttachmentTransferStateFfi.QUEUED)
    }
}

suspend fun compileBackupCommands(marmot: Marmot, account: String, group: String, words: String) {
    val setup = marmot.beginRecoveryWords(account)
    marmot.confirmRecoveryWords(account, setup.confirmPositions.map { setup.words[it.toInt() - 1] })
    marmot.cancelRecoveryWords(account)
    marmot.backupSettings(account)
    marmot.setBackupBackgroundConditions(account, true, false)
    val begun = marmot.beginBackupRestore(account, words)
    marmot.watchBackupRestore(account).use { observer ->
        observer.snapshot()
        observer.next()
    }
    marmot.backupRestoreStatus(account)
    marmot.backupHistoryAvailability(account, group)
    begun.operation?.let { marmot.cancelBackupRestore(account, it) }
    marmot.turnOffBackups(account)
}
