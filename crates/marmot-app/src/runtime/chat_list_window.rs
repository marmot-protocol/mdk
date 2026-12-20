//! One actor owns each bounded window. Commands and invalidations never splice
//! independently read pages; every replacement resolves current stable anchors.
use super::event_routing::{projection_update_from_event, runtime_group_event_route};
use super::{MarmotAppRuntime, blocking_app_task, wait_for_runtime_shutdown};
use crate::chat_presentation::signals::PresentationInvalidation;
use crate::{AppError, MarmotApp, MarmotAppEvent, PresentedChatRow};
use std::{sync::Arc, time::Duration};
pub use storage_sqlite::{
    ChatListCondition, ChatListFilter, ChatListFilterNode, ChatListPageDirection,
    ChatListQueryError, ChatListView, ChatListViewQuery, MAX_CHAT_LIST_FILTER_DEPTH,
    MAX_CHAT_LIST_FILTER_GROUP_IDS, MAX_CHAT_LIST_FILTER_NODES, MAX_CHAT_LIST_FILTER_TEXT_BYTES,
};
use storage_sqlite::{ChatListWindowQuery, ChatListWindowRead};
use tokio::sync::{broadcast, mpsc, oneshot, watch};

pub const CHAT_LIST_WINDOW_INITIAL_ROWS: usize = 50;
pub const CHAT_LIST_WINDOW_MAX_ROWS: usize = 200;
// Receiver::len includes messages already overwritten after lag. Bound drain
// attempts even when a paused consumer missed millions of invalidations.
const INVALIDATION_DRAIN_LIMIT: usize = 1024;

#[derive(Clone, Debug, thiserror::Error)]
pub enum ChatListWindowError {
    #[error("chat window requests must contain 1 to 100 rows")]
    InvalidLimit,
    #[error("chat window changed; use the current sequence")]
    StaleWindow,
    #[error("visible anchor must belong to the retained window")]
    AnchorOutsideWindow,
    #[error("chat window is closed")]
    Closed,
    #[error(transparent)]
    Query(Arc<storage_sqlite::ChatListPageError>),
    #[error(transparent)]
    App(Arc<AppError>),
}
impl From<AppError> for ChatListWindowError {
    fn from(value: AppError) -> Self {
        Self::App(Arc::new(value))
    }
}

/// Anchor identity and its current row index. Pixel offsets remain client-owned.
#[derive(Clone, PartialEq, Eq)]
pub enum ChatListAnchorOutcome {
    Top,
    Retained { group_id_hex: String, index: usize },
    Recovered { group_id_hex: String, index: usize },
    Reset,
}
impl std::fmt::Debug for ChatListAnchorOutcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Top => "Top",
            Self::Retained { .. } => "Retained",
            Self::Recovered { .. } => "Recovered",
            Self::Reset => "Reset",
        })
    }
}

/// Complete replacement; boundaries describe this sequence and are not restart tokens.
/// Effective badge fields suppress invitations and Left; lower-level rows retain raw read intent.
#[derive(Clone, PartialEq, Eq)]
pub struct ChatListWindowSnapshot {
    pub subscription_generation: String,
    pub sequence: u64,
    /// The query's base view.
    pub view: ChatListView,
    pub rows: Vec<PresentedChatRow>,
    pub has_more_before: bool,
    pub has_more_after: bool,
    pub anchor: ChatListAnchorOutcome,
}
impl std::fmt::Debug for ChatListWindowSnapshot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChatListWindowSnapshot")
            .field("sequence", &self.sequence)
            .field("view", &self.view)
            .field("rows", &self.rows.len())
            .field("anchor", &self.anchor)
            .finish_non_exhaustive()
    }
}

/// Commands apply to the current retained viewport. Background replacements (preview,
/// badge, order or membership changes) do not supersede a sequence;
/// `set_visible_anchor` returns `StaleWindow` if a background replacement dropped
/// its row. Once a replacement showing a command's viewport move is published,
/// every earlier sequence returns `StaleWindow`, as does a sequence not yet
/// published. Consume the latest snapshot and reassess the user's intent before retrying.
#[derive(Clone)]
pub struct ChatListWindowHandle {
    commands: mpsc::Sender<Command>,
}
impl ChatListWindowHandle {
    /// Commands stay available while the subscription's recv is waiting. A command
    /// accepted by the actor outlives caller cancellation; its result remains in the stream.
    pub async fn page(
        &self,
        sequence: u64,
        direction: ChatListPageDirection,
        count: usize,
    ) -> Result<ChatListWindowSnapshot, ChatListWindowError> {
        self.send(Action::Page(direction, count), sequence).await
    }
    pub async fn set_visible_anchor(
        &self,
        sequence: u64,
        group_id_hex: &str,
    ) -> Result<ChatListWindowSnapshot, ChatListWindowError> {
        let group = crate::ids::normalize_group_id_hex_app(group_id_hex)?;
        self.send(Action::Anchor(group), sequence).await
    }
    pub async fn return_to_top(
        &self,
        sequence: u64,
    ) -> Result<ChatListWindowSnapshot, ChatListWindowError> {
        self.send(Action::Top, sequence).await
    }
    async fn send(
        &self,
        action: Action,
        sequence: u64,
    ) -> Result<ChatListWindowSnapshot, ChatListWindowError> {
        let (reply, rx) = oneshot::channel();
        self.commands
            .send(Command {
                action,
                sequence,
                reply,
            })
            .await
            .map_err(|_| ChatListWindowError::Closed)?;
        rx.await.map_err(|_| ChatListWindowError::Closed)?
    }
}

/// Initial snapshot plus an attached live subscription. Slow receivers coalesce to
/// the latest complete window; sequence gaps are valid. Drop closes the actor even
/// when a separate command handle survives. No lock is held while recv waits.
pub struct RuntimeChatListWindowSubscription {
    pub snapshot: ChatListWindowSnapshot,
    handle: ChatListWindowHandle,
    updates: watch::Receiver<Result<ChatListWindowSnapshot, ChatListWindowError>>,
    stopping: watch::Receiver<bool>,
}
impl RuntimeChatListWindowSubscription {
    pub fn window_handle(&self) -> ChatListWindowHandle {
        self.handle.clone()
    }
    /// Cancellation does not consume a notification. Read failures are explicit and
    /// retried by the actor without another external event.
    pub async fn recv(&mut self) -> Result<Option<ChatListWindowSnapshot>, ChatListWindowError> {
        tokio::select! {
            biased;
            _ = wait_for_runtime_shutdown(&mut self.stopping) => Ok(None),
            result = self.updates.changed() => {
                if result.is_err() { return Ok(None); }
                self.updates.borrow_and_update().clone().map(Some)
            }
        }
    }
}

enum Action {
    Page(ChatListPageDirection, usize),
    Anchor(String),
    Top,
}
struct Command {
    action: Action,
    sequence: u64,
    reply: oneshot::Sender<Result<ChatListWindowSnapshot, ChatListWindowError>>,
}
#[derive(Clone, PartialEq)]
struct Position {
    limit: usize,
    anchor: Option<String>,
    before: usize,
}
struct Reader {
    app: MarmotApp,
    label: String,
    account_id: String,
    store_epoch: Vec<u8>,
    query: ChatListViewQuery,
    /// Re-read on a draft change to any chat, not only visible ones, because
    /// the filter's matches depend on drafts.
    drafts_anywhere: bool,
    /// Re-read on a profile change to anyone, because a `Text` filter's
    /// matches depend on peer names. The read itself catches search text up
    /// (`prepare_search_batch`), so this holds without an account worker.
    profiles_anywhere: bool,
}

impl MarmotAppRuntime {
    /// A live window over `query`: a fixed view (`ChatListView`), or a view
    /// narrowed by a filter matched in SQL before paging. No legacy full-list
    /// subscription or account-wide selected-presentation preparation is used
    /// on this path. An invalid query fails here with `InvalidChatListQuery`,
    /// as does one testing message text (`MessageTextInWindow`): its cost grows
    /// with history, so only `chat_list_ids` and `revalidate_chat_list_ids`
    /// accept it.
    pub async fn open_chat_list_window(
        &self,
        account_ref: &str,
        query: impl Into<ChatListViewQuery>,
        initial_rows: Option<usize>,
    ) -> Result<RuntimeChatListWindowSubscription, ChatListWindowError> {
        self.shared.lifecycle().ensure_running()?;
        let count = initial_rows.unwrap_or(CHAT_LIST_WINDOW_INITIAL_ROWS);
        if !(1..=100).contains(&count) {
            return Err(ChatListWindowError::InvalidLimit);
        }
        let query = super::chat_list_selection::prepare_query(query)?;
        query
            .validate_for_window()
            .map_err(AppError::InvalidChatListQuery)?;
        let view = query.view;
        let account = self.accounts.resolve(account_ref)?;
        // All invalidations attach BEFORE the first local read.
        let events = self.events.subscribe();
        let profiles = self
            .accounts
            .app
            .inner
            .presentation_signals
            .profile_updates
            .subscribe();
        let presentation = self
            .accounts
            .app
            .inner
            .presentation_signals
            .updates
            .subscribe();
        let avatars = self
            .accounts
            .app
            .inner
            .presentation_signals
            .avatars
            .subscribe();
        let drafts = self.accounts.app.subscribe_message_draft_changes();
        let mut stopping = self.shared.lifecycle().subscribe_shutdown();
        let mut resets = self
            .accounts
            .app
            .inner
            .presentation_signals
            .account_resets
            .subscribe();
        let mut reader = Reader {
            app: self.accounts.app.clone(),
            label: account.label,
            account_id: account.account_id_hex,
            store_epoch: Vec::new(),
            drafts_anywhere: query.references(ChatListCondition::HasDraft),
            profiles_anywhere: query.references_text(),
            query,
        };
        let position = Position {
            limit: count,
            anchor: None,
            before: 0,
        };
        let read = tokio::select! {
            biased;
            _ = wait_for_runtime_shutdown(&mut stopping) => return Err(ChatListWindowError::Closed),
            _ = wait_for_account_reset(&mut resets, &reader.label) => return Err(ChatListWindowError::Closed),
            read = reader.initial_read(&position) => read?,
        };
        reader.store_epoch = read
            .snapshot
            .as_ref()
            .expect("prepared")
            .presentation_version
            .store_epoch
            .clone();
        let generation = hex::encode(rand::random::<[u8; 16]>());
        let mute_wake = read.next_mute_expiry_ms;
        let snapshot = snapshot(read, &position, generation, 0, view);
        let (updates, rx) = watch::channel(Ok(snapshot.clone()));
        let (commands, command_rx) = mpsc::channel(8);
        tokio::spawn(run(
            reader,
            position,
            (snapshot.clone(), mute_wake),
            Sources {
                drafts,
                avatars,
                profiles,
                events,
                presentation,
                stopping,
            },
            resets,
            command_rx,
            updates,
        ));
        Ok(RuntimeChatListWindowSubscription {
            snapshot,
            handle: ChatListWindowHandle { commands },
            updates: rx,
            stopping: self.shared.lifecycle().subscribe_shutdown(),
        })
    }
}

impl Reader {
    async fn initial_read(
        &self,
        position: &Position,
    ) -> Result<ChatListWindowRead, ChatListWindowError> {
        loop {
            match self.read(position, &[]).await {
                Err(ChatListWindowError::App(error))
                    if matches!(error.as_ref(), AppError::ChatPresentationNotReady) =>
                {
                    // Each attempt initializes at most one base-row batch. Yield
                    // between batches; the caller owns cancellation/shutdown/reset.
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
                result => return result,
            }
        }
    }

    async fn read(
        &self,
        position: &Position,
        prior: &[PresentedChatRow],
    ) -> Result<ChatListWindowRead, ChatListWindowError> {
        let mut anchors = Vec::new();
        if let Some(anchor) = &position.anchor {
            anchors.push(anchor.clone());
            if let Some(index) = prior.iter().position(|r| r.row.group_id_hex == *anchor) {
                anchors.extend(
                    prior[index + 1..]
                        .iter()
                        .map(|r| r.row.group_id_hex.clone()),
                );
                anchors.extend(
                    prior[..index]
                        .iter()
                        .rev()
                        .map(|r| r.row.group_id_hex.clone()),
                );
            }
        }
        let query = ChatListWindowQuery {
            query: self.query.clone(),
            limit: position.limit,
            anchors,
            before_anchor: position.before,
            now_ms: self.app.chat_list_now_ms(),
        };
        let app = self.app.clone();
        let label = self.label.clone();
        let account_id = self.account_id.clone();
        let epoch = self.store_epoch.clone();
        blocking_app_task(move || {
            let account = app.account_home().account(&label)?;
            if account.account_id_hex != account_id {
                return Err(marmot_account::AccountHomeError::AccountIdMismatch.into());
            }
            let storage = app.account_storage(&label)?;
            if !epoch.is_empty()
                && storage
                    .app_storage()
                    .chat_presentation_version()?
                    .store_epoch
                    != epoch
            {
                return Err(AppError::RuntimeStopping);
            }
            // Legacy/imported accounts can lack navigation rows entirely. Repair
            // one bounded batch even without an active account worker; selected
            // preparation below remains limited to the requested window.
            crate::chat_presentation::maintenance::prepare_base_rows(
                &storage.app_storage(),
                &account_id,
            )?;
            // A text query waits for search text across its whole view. Prepare
            // one bounded batch of it here; the account worker does the rest.
            if query.query.references_text() {
                crate::chat_presentation::maintenance::prepare_search_batch(
                    &app,
                    &label,
                    &storage,
                    &account_id,
                    query.query.view,
                )?;
            }
            let read = || storage.app_storage().read_chat_list_window(query.clone());
            let mut result =
                match read().inspect_err(|_| app.inner.presentation_signals.wake_account(&label)) {
                    Ok(result) => result,
                    Err(error) => return Ok(Err(error)),
                };
            if result.snapshot.is_none() {
                let prepared = crate::chat_presentation::maintenance::prepare_window(
                    &storage.app_storage(),
                    &app.shared_storage()?,
                    &account_id,
                    &result.pending_presentations,
                );
                app.inner.presentation_signals.wake_account(&label);
                // Notify other windows even when a later selection failed.
                let _ = app
                    .inner
                    .presentation_signals
                    .updates
                    .send(PresentationInvalidation {
                        account_label: label,
                        version: storage.app_storage().chat_presentation_version()?,
                    });
                prepared?;
                result = match read() {
                    Ok(result) => result,
                    Err(error) => return Ok(Err(error)),
                };
            }
            let Some(snapshot) = result.snapshot.as_mut() else {
                return Err(AppError::ChatPresentationNotReady);
            };
            let mut rows = snapshot
                .rows
                .iter()
                .map(|r| r.row.clone())
                .collect::<Vec<_>>();
            app.hydrate_chat_list_rows(&mut rows)?;
            for (selected, mut row) in snapshot.rows.iter_mut().zip(rows) {
                if row.pending_confirmation || query.query.view == ChatListView::Left {
                    row.unread_count = 0;
                    row.unread_mention_count = 0;
                    row.has_unread = false;
                    row.has_unread_mention = false;
                    row.manually_marked_unread = false;
                    row.first_unread_message_id_hex = None;
                }
                selected.row = row;
            }
            Ok(Ok(result))
        })
        .await?
        .map_err(|error| match error {
            storage_sqlite::ChatListPageError::Storage(
                cgka_traits::storage::StorageError::NotFound,
            )
            | storage_sqlite::ChatListPageError::SearchTextNotReady => {
                AppError::ChatPresentationNotReady.into()
            }
            storage_sqlite::ChatListPageError::Storage(error) => AppError::Storage(error).into(),
            storage_sqlite::ChatListPageError::InvalidQuery(error) => {
                AppError::InvalidChatListQuery(error).into()
            }
            error => ChatListWindowError::Query(Arc::new(error)),
        })
    }
}

fn snapshot(
    read: ChatListWindowRead,
    position: &Position,
    generation: String,
    sequence: u64,
    view: ChatListView,
) -> ChatListWindowSnapshot {
    let rows = read.snapshot.expect("prepared window").rows;
    let anchor = match (position.anchor.as_ref(), read.anchor) {
        (None, _) => ChatListAnchorOutcome::Top,
        (Some(wanted), Some(group_id_hex)) => {
            let index = rows
                .iter()
                .position(|r| r.row.group_id_hex == group_id_hex)
                .expect("anchor included");
            if *wanted == group_id_hex {
                ChatListAnchorOutcome::Retained {
                    group_id_hex,
                    index,
                }
            } else {
                ChatListAnchorOutcome::Recovered {
                    group_id_hex,
                    index,
                }
            }
        }
        (Some(_), None) => ChatListAnchorOutcome::Reset,
    };
    ChatListWindowSnapshot {
        subscription_generation: generation,
        sequence,
        view,
        rows,
        has_more_before: read.page.has_more_before,
        has_more_after: read.page.has_more_after,
        anchor,
    }
}
struct Sources {
    drafts: broadcast::Receiver<crate::drafts::MessageDraftInvalidation>,
    avatars: broadcast::Receiver<String>,
    profiles: broadcast::Receiver<String>,
    events: broadcast::Receiver<MarmotAppEvent>,
    presentation: broadcast::Receiver<PresentationInvalidation>,
    stopping: watch::Receiver<bool>,
}
impl Sources {
    fn relevant(reader: &Reader, event: &MarmotAppEvent) -> bool {
        projection_update_from_event(event).is_some_and(|u| u.account_id_hex == reader.account_id)
            || runtime_group_event_route(event)
                .is_some_and(|(account, _)| account == reader.account_id)
    }
    fn drain(&mut self) {
        for _ in 0..self.drafts.len().min(INVALIDATION_DRAIN_LIMIT) {
            let _ = self.drafts.try_recv();
        }
        for _ in 0..self.avatars.len().min(INVALIDATION_DRAIN_LIMIT) {
            let _ = self.avatars.try_recv();
        }
        // Drain only the bounded queued prefix. Events arriving during a read stay queued.
        for _ in 0..self.events.len().min(INVALIDATION_DRAIN_LIMIT) {
            let _ = self.events.try_recv();
        }
        for _ in 0..self.presentation.len().min(INVALIDATION_DRAIN_LIMIT) {
            let _ = self.presentation.try_recv();
        }
        for _ in 0..self.profiles.len().min(INVALIDATION_DRAIN_LIMIT) {
            let _ = self.profiles.try_recv();
        }
    }
    async fn invalidated(
        &mut self,
        reader: &Reader,
        expiry: Option<i64>,
        rows: &[PresentedChatRow],
    ) {
        loop {
            tokio::select! {
                event = self.drafts.recv() => match event {
                    Ok(event) if event.account_label == reader.label
                        && (reader.drafts_anywhere || rows.iter().any(|r| r.row.group_id_hex == event.group_id_hex)) => return,
                    Err(_) => return, _ => {}
                },
                event = self.avatars.recv() => match event { Ok(label) if label == reader.label => return, Err(_) => return, _ => {} },
                profile = self.profiles.recv() => match profile {
                    Ok(profile) if reader.profiles_anywhere || rows.iter().any(|r| {
                        r.row.last_message.as_ref().is_some_and(|m| {
                            m.sender.eq_ignore_ascii_case(&profile)
                                || m.group_system.as_ref().is_some_and(|e| {
                                    [e.actor_account_id_hex.as_deref(), e.subject_account_id_hex.as_deref()]
                                        .into_iter().flatten().any(|id| id.eq_ignore_ascii_case(&profile))
                                })
                        })
                    }) => return,
                    Err(_) => return,
                    _ => {},
                },
                event = self.events.recv() => match event {
                    Ok(event) if Self::relevant(reader, &event) => return,
                    Err(_) => return,
                    _ => {},
                },
                event = self.presentation.recv() => match event {
                    Ok(event) if event.account_label == reader.label => return,
                    Err(_) => return,
                    _ => {},
                },
                _ = async {
                    if let Some(at) = expiry { tokio::time::sleep(Duration::from_millis(at.saturating_sub(reader.app.chat_list_now_ms()).max(0) as u64)).await; }
                    else { std::future::pending::<()>().await; }
                } => return,
            }
        }
    }
}

fn command_position(
    command: &Command,
    current: &ChatListWindowSnapshot,
    position: &Position,
    viewport_sequence: u64,
) -> Result<Position, ChatListWindowError> {
    // Background replacements keep old sequences usable unless they drop the
    // row named by set_visible_anchor. A published viewport move supersedes
    // earlier sequences.
    if !(viewport_sequence..=current.sequence).contains(&command.sequence) {
        return Err(ChatListWindowError::StaleWindow);
    }
    let mut next = position.clone();
    match &command.action {
        Action::Top => {
            next.anchor = None;
            next.before = 0;
        }
        Action::Anchor(group) => {
            let index = current
                .rows
                .iter()
                .position(|r| r.row.group_id_hex.eq_ignore_ascii_case(group))
                .ok_or(if command.sequence == current.sequence {
                    ChatListWindowError::AnchorOutsideWindow
                } else {
                    ChatListWindowError::StaleWindow
                })?;
            next.anchor = if index == 0 && !current.has_more_before {
                None
            } else {
                Some(current.rows[index].row.group_id_hex.clone())
            };
            next.before = index;
        }
        Action::Page(direction, count) => {
            if !(1..=100).contains(count) {
                return Err(ChatListWindowError::InvalidLimit);
            }
            // Establish an anchor if the client has not yet supplied a viewport.
            if next.anchor.is_none()
                && *direction == ChatListPageDirection::Backward
                && let Some(row) = current.rows.first()
            {
                next.anchor = Some(row.row.group_id_hex.clone());
            }
            let old_limit = next.limit;
            next.limit = (old_limit + count).min(CHAT_LIST_WINDOW_MAX_ROWS);
            match direction {
                ChatListPageDirection::Forward => {
                    next.before = next.before.saturating_sub(old_limit + count - next.limit)
                }
                ChatListPageDirection::Backward => {
                    next.before = (next.before + count).min(next.limit - 1)
                }
            }
        }
    }
    Ok(next)
}

async fn run(
    reader: Reader,
    mut position: Position,
    // The published window, and for a Muted filter the next mute expiry its
    // read reported among chats in the view, visible or not.
    (mut current, mut mute_wake): (ChatListWindowSnapshot, Option<i64>),
    mut sources: Sources,
    mut resets: broadcast::Receiver<String>,
    mut commands: mpsc::Receiver<Command>,
    updates: watch::Sender<Result<ChatListWindowSnapshot, ChatListWindowError>>,
) {
    let mut dirty = false;
    let mut failed = false;
    // First published sequence showing the viewport the latest command moved to.
    let mut viewport_sequence = current.sequence;
    loop {
        // Visible rows show their mute state; a Muted filter's matches also
        // change when an off-screen chat's mute expires.
        let expiry = current
            .rows
            .iter()
            .filter_map(|r| r.row.muted_until_ms)
            .chain(mute_wake)
            .min();
        let command = if dirty {
            tokio::select! {
                biased;
                _ = wait_for_runtime_shutdown(&mut sources.stopping) => return,
                _ = updates.closed() => return,
                _ = wait_for_account_reset(&mut resets, &reader.label) => return,
                command = commands.recv() => { let Some(command) = command else { return; }; Some(command) },
                _ = tokio::time::sleep(if failed { Duration::from_secs(1) } else { Duration::from_millis(10) }) => None,
            }
        } else {
            // Clone the shutdown receiver so waiting for invalidations borrows no command state.
            let mut stopping = sources.stopping.clone();
            tokio::select! {
                biased;
                _ = wait_for_runtime_shutdown(&mut stopping) => return,
                _ = updates.closed() => return,
                _ = wait_for_account_reset(&mut resets, &reader.label) => return,
                command = commands.recv() => { let Some(command) = command else { return; }; Some(command) },
                _ = sources.invalidated(&reader, expiry, &current.rows) => { dirty = true; continue; },
            }
        };
        let next = match command
            .as_ref()
            .map(|c| command_position(c, &current, &position, viewport_sequence))
            .transpose()
        {
            Ok(next) => next.unwrap_or_else(|| position.clone()),
            Err(error) => {
                if let Some(command) = command {
                    let _ = command.reply.send(Err(error));
                }
                continue;
            }
        };
        // A failed read keeps `position`, so it is always the viewport `current` shows.
        let moves_viewport = next != position;
        sources.drain();
        let result = tokio::select! {
            biased;
            _ = wait_for_runtime_shutdown(&mut sources.stopping) => return,
            _ = updates.closed() => return,
            _ = wait_for_account_reset(&mut resets, &reader.label) => return,
            result = reader.read(&next, &current.rows) => result,
        };
        match result {
            Ok(read) => {
                mute_wake = read.next_mute_expiry_ms;
                let mut replacement = snapshot(
                    read,
                    &next,
                    current.subscription_generation.clone(),
                    current.sequence,
                    reader.query.view,
                );
                // Activity outside this window also triggers re-reads. Do not invalidate
                // client commands or redraw when the visible content is unchanged.
                let changed = replacement.rows != current.rows
                    || replacement.has_more_before != current.has_more_before
                    || replacement.has_more_after != current.has_more_after
                    || replacement.anchor != current.anchor
                    || command.is_some();
                if changed {
                    replacement.sequence = current
                        .sequence
                        .checked_add(1)
                        .expect("window sequence exhausted");
                }
                position = next;
                match &replacement.anchor {
                    ChatListAnchorOutcome::Retained {
                        group_id_hex,
                        index,
                    }
                    | ChatListAnchorOutcome::Recovered {
                        group_id_hex,
                        index,
                    } => {
                        position.anchor = Some(group_id_hex.clone());
                        position.before = *index;
                    }
                    _ => {
                        position.anchor = None;
                        position.before = 0;
                    }
                }
                current = replacement;
                if moves_viewport {
                    viewport_sequence = current.sequence;
                }
                if changed || failed {
                    let _ = updates.send_replace(Ok(current.clone()));
                }
                if let Some(command) = command {
                    let _ = command.reply.send(Ok(current.clone()));
                }
                dirty = false;
                failed = false;
            }
            Err(error) => {
                if matches!(&error, ChatListWindowError::App(e) if matches!(e.as_ref(), AppError::RuntimeStopping | AppError::AccountHome(marmot_account::AccountHomeError::AccountIdMismatch | marmot_account::AccountHomeError::UnknownAccount(_)) | AppError::Storage(cgka_traits::storage::StorageError::Closed(_))))
                {
                    return;
                }
                if !failed {
                    let _ = updates.send_replace(Err(error.clone()));
                }
                let invalid_query = matches!(&error, ChatListWindowError::Query(_));
                if let Some(command) = command {
                    let _ = command.reply.send(Err(error));
                }
                if invalid_query {
                    // Internal query/cursor invariants cannot recover through retries.
                    return;
                }
                dirty = true;
                failed = true;
            }
        }
    }
}

async fn wait_for_account_reset(resets: &mut broadcast::Receiver<String>, label: &str) {
    loop {
        match resets.recv().await {
            Ok(reset) if reset == label => return,
            // A lost teardown signal is terminal, never a reason to rebind a handle.
            Err(_) => return,
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests;
