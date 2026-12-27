//! One owner for each account's in-memory state (mdk#4936).

use std::sync::Arc;

use crate::moderation_reports::AccountSlot;
use crate::{AccountOpenProgress, MarmotApp, TimelineReadPolicy};

/// What this process holds in memory for one account of its home. New state of
/// one account is a field here, not another map on `MarmotAppInner`.
///
/// State about what an identity publishes, such as its relay-list edit lock, is
/// keyed by account id on `MarmotAppInner` instead: one identity can be stored
/// under two labels.
///
/// Created on first use; it then stays until the process ends, also when the
/// account is removed.
#[derive(Default)]
pub(crate) struct AccountContext {
    /// Held for one change of the block list, and for one join, which decides by
    /// that list.
    pub(crate) block_list_edit: Arc<tokio::sync::Mutex<()>>,
    /// Serialization for public sticker-pack/install mutations. Protocol truth
    /// and pending intent remain in the account SQLCipher database.
    pub(crate) sticker_edit: Arc<tokio::sync::Mutex<()>>,
    /// As `sticker_edit`, for emoji sets.
    pub(crate) emoji_set_edit: Arc<tokio::sync::Mutex<()>>,
    pub(crate) timeline_read_policy: Arc<TimelineReadPolicy>,
    /// See [`MarmotApp::account_open_progress`].
    pub(crate) open_progress: Arc<AccountOpenProgress>,
    pub(crate) moderation_reports: Arc<AccountSlot>,
}

impl MarmotApp {
    /// The one context of the account `label`, shared by every clone of this
    /// app. It takes the account's own label: an npub or another reference to
    /// the account would get a context of its own.
    pub(crate) fn account_context(&self, label: &str) -> Arc<AccountContext> {
        let mut contexts = self
            .inner
            .account_contexts
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(context) = contexts.get(label) {
            return context.clone();
        }
        contexts.entry(label.to_owned()).or_default().clone()
    }
}
