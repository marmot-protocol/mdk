//! One bounded local maintenance step. Shared snapshots are released before account writes.
use super::{presentation_peer, select_chat_presentation};
use crate::{AppError, UserProfileMetadata};
use storage_sqlite::SqliteAppStorage;
use storage_sqlite::{
    CHAT_PRESENTATION_BATCH_LIMIT, ChatPresentationActivePeer, ChatPresentationCatchUp,
    ChatPresentationInput, ChatPresentationVersion, SqliteAccountStorage, SqliteSharedStorage,
    StoredChatPresentation,
};

/// One local preparation batch shared by the account worker and offline first reads.
/// Storage CAS checks make overlapping callers safe; `false` alone does not establish
/// readiness because another caller may have committed the work in the meantime.
pub(crate) fn prepare_batch(
    account: &SqliteAccountStorage,
    shared: &SqliteSharedStorage,
    local: &str,
) -> Result<bool, AppError> {
    let initialized = prepare_base_rows(&account.app_storage(), local)?;
    Ok(maintain(account, shared, local)? || initialized)
}

/// Initialize one bounded batch without preparing unrelated selected values.
pub(crate) fn prepare_base_rows(account: &SqliteAppStorage, local: &str) -> Result<bool, AppError> {
    // Rows from before the agent session title fill it here, since neither
    // the worker nor the chat-list window runs the full projection check.
    account.ensure_chat_list_agent_sessions()?;
    let classifier = crate::MarmotApp::chat_list_mention_classifier(local);
    let mut initialized = false;
    for group in account.pending_chat_presentation_rows()? {
        initialized |= account.initialize_chat_presentation_row(local, &group, &classifier)?;
    }
    Ok(initialized)
}

fn prepare(
    shared: &SqliteSharedStorage,
    local: &str,
    epoch: &[u8],
    inputs: Vec<ChatPresentationInput>,
) -> Result<Vec<(ChatPresentationInput, StoredChatPresentation)>, AppError> {
    inputs
        .into_iter()
        .map(|mut input| {
            let peer = presentation_peer(&input, local);
            let (profile, version) = if let Some(peer) = &peer {
                let evidence = shared.directory_presentation(peer)?;
                if evidence.version.store_epoch != epoch {
                    return Err(cgka_traits::storage::StorageError::Serialization(
                        "directory incarnation changed during presentation preparation".into(),
                    )
                    .into());
                }
                let profile = evidence
                    .profile_json
                    .map(|json| {
                        serde_json::from_str::<UserProfileMetadata>(&json).map_err(|_| {
                            cgka_traits::storage::StorageError::Serialization(
                                "invalid cached presentation profile".into(),
                            )
                        })
                    })
                    .transpose()?;
                (profile, evidence.version)
            } else {
                (
                    None,
                    ChatPresentationVersion {
                        store_epoch: epoch.to_vec(),
                        revision: 0,
                    },
                )
            };
            let mut presentation =
                select_chat_presentation(&input, local, peer.as_deref().zip(profile.as_ref()));
            // The session title is read from the row, never retained here.
            presentation.agent_session = None;
            input.search_peer_names = super::search_peer_names(&presentation, profile.as_ref());
            Ok((
                input,
                StoredChatPresentation {
                    presentation,
                    profile_version: Some(version),
                },
            ))
        })
        .collect()
}

/// Returns whether another bounded step should be scheduled after yielding.
pub(crate) fn maintain(
    account: &SqliteAccountStorage,
    shared: &SqliteSharedStorage,
    local: &str,
) -> Result<bool, AppError> {
    let account_app = account.app_storage();
    let checkpoint = account_app.chat_presentation_checkpoint()?;
    let head = shared.directory_presentation_version()?;
    let mut next = checkpoint.state.clone();
    if next.shared_epoch != head.store_epoch {
        next = ChatPresentationCatchUp {
            shared_epoch: head.store_epoch,
            // Reconciliation reads current profiles directly. Only changes after this
            // captured head need replaying, including changes made while it runs.
            revision: head.revision,
            ..Default::default()
        };
        return commit_progress(&account_app, &checkpoint, &next, &[]);
    }
    if next.reconciling {
        let inputs = account_app.chat_presentation_inputs_after(next.reconcile_after.as_deref())?;
        next.reconcile_after = inputs
            .last()
            .map(|input| input.group_id_hex.clone())
            .or(next.reconcile_after);
        if inputs.len() < CHAT_PRESENTATION_BATCH_LIMIT {
            next.reconciling = false;
            next.reconcile_after = None;
        }
        let values = prepare(shared, local, &next.shared_epoch, inputs)?;
        return commit_progress(&account_app, &checkpoint, &next, &values);
    }
    // New dependencies hydrate directly even when their profile predates the watermark.
    let pending = account_app.pending_chat_presentation_inputs()?;
    if !pending.is_empty() {
        let values = prepare(shared, local, &next.shared_epoch, pending)?;
        return commit_progress(&account_app, &checkpoint, &next, &values);
    }
    if let Some(mut active) = next.active.clone() {
        let current = shared.directory_presentation(&active.member_id_hex)?;
        if current.version.store_epoch != next.shared_epoch {
            return Ok(true);
        }
        if current.version.revision != active.revision {
            // Coalescing moved this identity past other unprocessed revisions. Abandon the old
            // cursor but keep the watermark; advancing it to the newer revision would skip them.
            next.active = None;
            return commit_progress(&account_app, &checkpoint, &next, &[]);
        }
        let groups = account_app
            .chat_presentation_dependents(&active.member_id_hex, active.after_group.as_deref())?;
        active.after_group = groups.last().cloned().or(active.after_group);
        if groups.len() < CHAT_PRESENTATION_BATCH_LIMIT {
            next.revision = active.revision;
            next.active = None;
        } else {
            next.active = Some(active);
        }
        let mut inputs = Vec::with_capacity(groups.len());
        for group in groups {
            if let Some(input) = account_app.chat_presentation_input(&group)? {
                inputs.push(input);
            }
        }
        let values = prepare(shared, local, &next.shared_epoch, inputs)?;
        return commit_progress(&account_app, &checkpoint, &next, &values);
    }
    if next.revision == head.revision {
        return Ok(false);
    }
    let changes = shared.directory_presentation_changes(next.revision)?;
    if changes.head.store_epoch != next.shared_epoch {
        return Ok(true);
    }
    for change in &changes.changes {
        if account_app
            .chat_presentation_dependents(&change.member_id_hex, None)?
            .is_empty()
        {
            next.revision = change.version.revision;
            continue;
        }
        next.active = Some(ChatPresentationActivePeer {
            member_id_hex: change.member_id_hex.clone(),
            revision: change.version.revision,
            after_group: None,
        });
        break;
    }
    if changes.changes.is_empty() {
        next.revision = changes.head.revision;
    }
    commit_progress(&account_app, &checkpoint, &next, &[])
}

fn commit_progress(
    account: &SqliteAppStorage,
    checkpoint: &storage_sqlite::ChatPresentationCheckpoint,
    next: &ChatPresentationCatchUp,
    values: &[(ChatPresentationInput, StoredChatPresentation)],
) -> Result<bool, AppError> {
    let advanced = account.commit_chat_presentation_batch(checkpoint, next, values)?;
    if !advanced {
        tracing::warn!(target: "marmot_app::runtime", method = "chat_presentation_maintenance",
            "presentation batch made no progress; retrying on the next wakeup or maintenance tick");
    }
    Ok(advanced)
}

/// Prepare only missing selections required by a bounded screen window. This does
/// not advance the account-wide catch-up checkpoint or wait for unrelated rows.
/// A batch whose checkpoint moved while it was prepared is read again, up to
/// [`WINDOW_PREPARE_ATTEMPTS`] times; rows it could not store stay pending.
pub(crate) fn prepare_window(
    account: &SqliteAppStorage,
    shared: &SqliteSharedStorage,
    local: &str,
    groups: &[String],
) -> Result<(), AppError> {
    for chunk in groups.chunks(CHAT_PRESENTATION_BATCH_LIMIT) {
        for _ in 0..WINDOW_PREPARE_ATTEMPTS {
            let batch = read_window_batch(account, shared, local, chunk)?;
            if commit_window_batch(account, &batch)? {
                break;
            }
        }
    }
    Ok(())
}

/// Attempts per window batch when the catch-up checkpoint moves under it.
const WINDOW_PREPARE_ATTEMPTS: usize = 3;

/// One window batch, prepared from profiles read after `checkpoint`.
pub(crate) struct WindowBatch {
    checkpoint: storage_sqlite::ChatPresentationCheckpoint,
    epoch: Vec<u8>,
    values: Vec<(ChatPresentationInput, StoredChatPresentation)>,
}

pub(crate) fn read_window_batch(
    account: &SqliteAppStorage,
    shared: &SqliteSharedStorage,
    local: &str,
    groups: &[String],
) -> Result<WindowBatch, AppError> {
    // Captured before any profile is read; see `commit_window_batch`.
    let checkpoint = account.chat_presentation_checkpoint()?;
    let epoch = shared.directory_presentation_version()?.store_epoch;
    let mut inputs = Vec::with_capacity(groups.len());
    for group in groups {
        if let Some(input) = account.chat_presentation_input(group)? {
            inputs.push(input);
        }
    }
    let values = prepare(shared, local, &epoch, inputs)?;
    Ok(WindowBatch {
        checkpoint,
        epoch,
        values,
    })
}

/// Store a window batch only if the catch-up checkpoint has not moved since
/// its profiles were read. A pending chat has no profile dependencies, so a
/// catch-up step can pass a change to its peer without touching it; a value
/// read before that change and stored after it would never be revisited.
/// Returns false when the checkpoint moved and the batch should be read again.
pub(crate) fn commit_window_batch(
    account: &SqliteAppStorage,
    batch: &WindowBatch,
) -> Result<bool, AppError> {
    if batch.checkpoint.state.shared_epoch != batch.epoch {
        // The catch-up has not adopted this directory yet. Adopting it starts a
        // pass that re-reads every chat's current profile, and a store never
        // moves a chat's profile version back.
        for (input, value) in &batch.values {
            account.store_chat_presentation(input, value)?;
        }
        return Ok(true);
    }
    if account.commit_chat_presentation_batch(
        &batch.checkpoint,
        &batch.checkpoint.state,
        &batch.values,
    )? {
        return Ok(true);
    }
    // Nothing applied: either every value was stale or unchanged (done), or
    // the checkpoint moved (read again).
    Ok(account.chat_presentation_checkpoint()?.generation == batch.checkpoint.generation)
}

/// Whether the account's committed catch-up checkpoint is behind the shared
/// directory: profile changes some chat's stored search text may not reflect
/// yet. Pending rows are checked by the storage read itself.
pub(crate) fn search_catch_up_owed(
    account: &SqliteAppStorage,
    shared: &SqliteSharedStorage,
) -> Result<bool, AppError> {
    let state = account.chat_presentation_checkpoint()?.state;
    let head = shared.directory_presentation_version()?;
    // A peer selected for fan-out holds `revision` back until its chats are
    // rewritten, so the revision covers it.
    Ok(state.shared_epoch != head.store_epoch
        || state.reconciling
        || state.revision != head.revision)
}

/// Catch-up steps a text read runs before reporting "not ready".
const SEARCH_CATCH_UP_STEPS: usize = 4;

/// Bring the search text a query over `view` matches up to date, in bounded
/// work, so a text read never needs a running account worker: a few steps of
/// the account-wide profile catch-up (`maintain`), then one batch of the rows
/// pending in the view. The storage read reports pending rows as not ready;
/// catch-up still owed after these steps is reported here as
/// `ChatPresentationNotReady`, and the caller's retry continues it.
///
/// Readiness comes from the committed checkpoint ([`search_catch_up_owed`]),
/// not from `maintain`'s result: `false` there also means another caller won
/// the checkpoint, possibly before it refreshed the rows it selected.
pub(crate) fn prepare_search_batch(
    app: &crate::MarmotApp,
    label: &str,
    account: &SqliteAccountStorage,
    local: &str,
    view: storage_sqlite::ChatListView,
) -> Result<(), AppError> {
    let shared = app.shared_storage()?;
    let app_storage = account.app_storage();
    let before = app_storage.chat_presentation_version()?;
    for _ in 0..SEARCH_CATCH_UP_STEPS {
        if !search_catch_up_owed(&app_storage, &shared)? {
            break;
        }
        maintain(account, &shared, local)?;
    }
    let owed = search_catch_up_owed(&app_storage, &shared)?;
    let pending = app_storage.chat_list_pending_search_text(view, CHAT_PRESENTATION_BATCH_LIMIT)?;
    let prepared = prepare_window(&app_storage, &shared, local, &pending);
    if owed || !pending.is_empty() {
        app.inner.presentation_signals.wake_account(label);
    }
    let after = app_storage.chat_presentation_version()?;
    if after != before {
        // Other windows re-read rows this step rewrote.
        let _ =
            app.inner
                .presentation_signals
                .updates
                .send(super::signals::PresentationInvalidation {
                    account_label: label.to_owned(),
                    version: after,
                });
    }
    prepared?;
    if owed {
        return Err(AppError::ChatPresentationNotReady);
    }
    Ok(())
}

#[cfg(test)]
mod tests;
