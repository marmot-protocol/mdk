//! A chat's history moved from one of the account's devices to another
//! (mdk#2628 4.2a).
//!
//! The sending device packs its history of one chat into bundles
//! (`history_bundle.rs`), and the receiving device imports each one;
//! `history_delivery.rs` carries them through the device group (4.2b). An
//! import only adds rows: storage never overwrites a held row, marks each new
//! one with the sending device's slot, and never counts it as unread.
//!
//! The receiver was never in the epochs it imports, so it cannot derive an
//! attachment's key from the epoch's media secret. The sender puts each
//! attachment's own key in the bundle instead, and the receiver keeps it with
//! the message for downloads and for passing the history on.
//!
//! A chat an MLS `ReInit` replaced (mdk#3976) keeps its history under the
//! group it was sent in. The sender sends each predecessor's history as its
//! own bundles, carrying the `ReInit`s that lead to the chat; the receiver,
//! which joined only the newest group, links each predecessor into that
//! chat's conversation as a hidden group in the transaction that imports its
//! rows. The last link must be the `ReInit` the held chat's MLS group context
//! names, so a bundle never attaches history to a chat MLS says it did not
//! replace.

use super::AppClient;
use crate::history_bundle::{
    BundledEvent, ChatPosition, FileKey, HistoryBundle, HistoryBundleBuilder, ReInitLink,
    links_form_chains, links_lead, open_history_bundle,
};
use crate::media::{
    EncryptedMediaVersion, MediaAttachmentReference, media_attachment_from_imeta_tag,
    media_file_key_for_reference, media_imeta_tags_preserve_message,
};
use crate::messages::is_nip22_comment;
use crate::{AppError, AppProjectionUpdate, unix_now_seconds};
use cgka_traits::MarmotAppEvent;
use cgka_traits::app_components::DeviceSlotId;
use cgka_traits::app_event::{
    MARMOT_APP_EVENT_KIND_CHAT, MARMOT_APP_EVENT_KIND_GROUP_SYSTEM, MARMOT_APP_EVENT_KIND_REACTION,
};
use cgka_traits::types::GroupId;
use std::collections::BTreeSet;
use storage_sqlite::{ImportedAppEvent, SqliteAccountStorage, SqliteAppStorage};
use zeroize::Zeroizing;

const TRACE_TARGET: &str = "marmot_app::chat_history";
/// Rows read from storage at a time while filling a bundle.
const EXPORT_PAGE_ROWS: usize = 512;

impl AppClient {
    /// The next bundle of the chat `group_id`'s own history after `after`,
    /// the previous bundle's `to`, or from the start, of at most `budget`
    /// bytes of plaintext. None once nothing follows.
    #[cfg(all(test, feature = "test-policy-overrides"))]
    pub(crate) fn export_chat_history(
        &self,
        group_id: &GroupId,
        after: Option<&ChatPosition>,
        budget: usize,
    ) -> Result<Option<ExportedBundle>, AppError> {
        let group_id_hex = self.history_chat(group_id)?;
        export_history(
            &self.app.account_storage(&self.state.label)?,
            group_id,
            &group_id_hex,
            &[],
            after,
            None,
            budget,
            self.app.allow_loopback_blob_endpoints(),
        )
    }

    /// Import one bundle of the chat `group_id`'s history, sent by the device
    /// at `source_slot` with `key` and `ciphertext_sha256`. Returns the
    /// projection change, or none when nothing was new.
    ///
    /// Refuses the whole bundle when its hash differs, it does not decrypt, it
    /// breaks the format, or it names another chat than `group_id` or one of
    /// its `ReInit` predecessors. Drops an event outside the bundle's stretch,
    /// or one that carries an authority verdict its kind does not take.
    pub(crate) fn import_history_bundle(
        &mut self,
        group_id: &GroupId,
        source_slot: &DeviceSlotId,
        key: &[u8; 32],
        ciphertext_sha256: &[u8; 32],
        ciphertext: &[u8],
    ) -> Result<Option<AppProjectionUpdate>, AppError> {
        self.history_chat(group_id)?;
        let bundle = open_history_bundle(key, ciphertext_sha256, ciphertext)?;
        let lineage = bundle.lineage().to_vec();
        self.import_plaintext_history_bundle(
            group_id,
            &storage_sqlite::HistoryImportProvenance::Device(*source_slot),
            bundle,
            &lineage,
        )
        .map(|(_, update)| update)
    }

    /// Shared plaintext validation/application after either the sibling or
    /// backup archive envelope has opened. Backup callers additionally check
    /// authoritative current own-leaf membership immediately before this call.
    ///
    /// `lineage` leads from the bundle's chat to `group_id`, oldest first,
    /// and is empty when the bundle is `group_id`'s own. Its last link must
    /// be the `ReInit` `group_id`'s MLS group context names.
    pub(super) fn import_plaintext_history_bundle(
        &mut self,
        group_id: &GroupId,
        source: &storage_sqlite::HistoryImportProvenance,
        bundle: HistoryBundle,
        lineage: &[ReInitLink],
    ) -> Result<(usize, Option<AppProjectionUpdate>), AppError> {
        let group_id_hex = self.history_chat(group_id)?;
        if !links_lead(&bundle.chat, lineage, &group_id_hex) {
            return Err(AppError::DeviceGroupRefused("history_bundle_chat"));
        }
        if let Some(link) = lineage.last() {
            self.check_reinit_origin(group_id, link)?;
        }
        let count = bundle.events.len();
        let events = bundle
            .events
            .iter()
            .filter(|event| event.in_stretch(&bundle))
            .cloned()
            .map(BundledEvent::imported)
            .collect::<Vec<_>>();
        if events.len() != count {
            tracing::warn!(
                target: TRACE_TARGET,
                method = "import_history_bundle",
                dropped = count - events.len(),
                "dropping history bundle events outside its stretch or with a misplaced verdict",
            );
        }
        self.import_chat_history(&bundle.chat, source, &events, lineage)
    }

    /// Refuses `link` into the held chat `group_id` unless it is the `ReInit`
    /// that `group_id`'s MLS group context names: the group it replaced and
    /// that group's last epoch.
    fn check_reinit_origin(&self, group_id: &GroupId, link: &ReInitLink) -> Result<(), AppError> {
        let origin = self
            .stored_group(group_id)?
            .and_then(|group| group.reinit_origin);
        if origin.is_some_and(|origin| {
            hex::encode(origin.old_group_id.as_slice()) == link.predecessor
                && origin.old_group_epoch.0 == link.old_epoch
        }) {
            Ok(())
        } else {
            Err(AppError::DeviceGroupRefused("history_bundle_lineage"))
        }
    }

    /// Import `events` into the group `group_id_hex`, with their actual
    /// device or backup provenance, after linking each predecessor `lineage`
    /// names that this device does not hold into its successor's
    /// conversation, in the same transaction. Drops an event whose id does
    /// not match its content, a group-system row (those are local to each
    /// device), a chat message or comment whose encrypted-media reference the
    /// live path would reject, and each attachment key that names none of its
    /// message's attachments.
    fn import_chat_history(
        &mut self,
        group_id_hex: &str,
        source: &storage_sqlite::HistoryImportProvenance,
        events: &[ImportedAppEvent],
        lineage: &[ReInitLink],
    ) -> Result<(usize, Option<AppProjectionUpdate>), AppError> {
        let allow_loopback_http = self.app.allow_loopback_blob_endpoints();
        let importable = events
            .iter()
            .filter(|event| importable(event, allow_loopback_http))
            .cloned()
            .map(|mut event| {
                keep_keys_naming_attachments(&mut event, allow_loopback_http);
                event
            })
            .collect::<Vec<_>>();
        if importable.len() != events.len() {
            tracing::warn!(
                target: TRACE_TARGET,
                method = "import_chat_history",
                dropped = events.len() - importable.len(),
                "dropping imported history events that fail their checks",
            );
        }
        // Until the next seam, storage may hold no names (a new connection)
        // or old ones: give it the roster's, so these rows name their source.
        self.refresh_device_labels(self.linked_devices_changed);
        // A predecessor this device holds is its own: its rows import as they
        // are, only through the `ReInit` link it already holds, so a bundle
        // never puts rows into a group this device has not seen replaced.
        // The links it adds must form chains with those held and never name
        // a device group: one that storage would refuse is refused here, not
        // retried.
        let (held, links): (Vec<_>, Vec<_>) = lineage
            .iter()
            .cloned()
            .partition(|link| self.state.groups.get_hex(&link.predecessor).is_some());
        if !lineage.is_empty() {
            let mut chains = self
                .app
                .account_storage(&self.state.label)?
                .app_storage()
                .list_reinit_continuity_edges()?
                .into_iter()
                .map(ReInitLink::from)
                .collect::<Vec<_>>();
            let held_ok = held.iter().all(|link| chains.contains(link));
            for link in &links {
                if !chains.contains(link) {
                    chains.push(link.clone());
                }
            }
            let mut device_group = false;
            for link in &links {
                for group in [&link.predecessor, &link.successor] {
                    device_group |= self.is_device_group(&GroupId::new(hex::decode(group)?))?;
                }
            }
            if !held_ok || device_group || !links_form_chains(&chains) {
                return Err(AppError::DeviceGroupRefused("history_bundle_lineage"));
            }
        }
        self.group_facts
            .unsettle_media(&GroupId::new(hex::decode(group_id_hex)?));
        let (imported, update, linked) = self.app.import_account_app_events(
            &self.state.label,
            group_id_hex,
            source,
            &importable,
            &links,
        )?;
        if linked {
            self.note_reinit_lineage_changed();
        }
        Ok((imported, update))
    }

    /// The chat's group id as hex, once this device advertises the roster and
    /// holds `group_id` as one of the user's chats, never a device group.
    pub(super) fn history_chat(&self, group_id: &GroupId) -> Result<String, AppError> {
        if !self.app.device_groups_enabled() {
            return Err(AppError::DeviceGroupRefused("roster_unsupported"));
        }
        if self.is_device_group(group_id)? {
            return Err(AppError::DeviceGroupRefused("history_of_device_group"));
        }
        let group_id_hex = hex::encode(group_id.as_slice());
        if self.state.groups.get_hex(&group_id_hex).is_none() {
            return Err(AppError::UnknownGroup(group_id_hex));
        }
        Ok(group_id_hex)
    }

    /// Test-policy hook: the chat's whole history as sealed bundles, as a
    /// sibling would send them.
    #[cfg(feature = "test-policy-overrides")]
    #[doc(hidden)]
    pub fn dev_export_chat_history(
        &self,
        group_id: &GroupId,
    ) -> Result<Vec<DevSealedHistoryBundle>, AppError> {
        let group_id_hex = self.history_chat(group_id)?;
        let storage = self.app.account_storage(&self.state.label)?;
        let mut sealed = Vec::new();
        for segment in history_segments(&storage.app_storage(), &group_id_hex)? {
            let mut after = None;
            while let Some(ExportedBundle { bundle, .. }) = export_history(
                &storage,
                &segment.group,
                &segment.group_hex,
                &segment.lineage,
                after.as_ref(),
                None,
                crate::history_bundle::HISTORY_BUNDLE_MAX_PLAINTEXT,
                self.app.allow_loopback_blob_endpoints(),
            )? {
                let bundle_sealed = crate::history_bundle::seal_history_bundle(&bundle)?;
                sealed.push(DevSealedHistoryBundle {
                    key: *bundle_sealed.key,
                    ciphertext_sha256: bundle_sealed.ciphertext_sha256,
                    ciphertext: bundle_sealed.ciphertext,
                });
                after = Some(bundle.to);
            }
        }
        Ok(sealed)
    }

    /// Test-policy hook: import one sealed bundle as if a sibling had sent it.
    #[cfg(feature = "test-policy-overrides")]
    #[doc(hidden)]
    pub fn dev_import_history_bundle(
        &mut self,
        group_id: &GroupId,
        source_slot: &DeviceSlotId,
        bundle: &DevSealedHistoryBundle,
    ) -> Result<Option<AppProjectionUpdate>, AppError> {
        self.import_history_bundle(
            group_id,
            source_slot,
            &bundle.key,
            &bundle.ciphertext_sha256,
            &bundle.ciphertext,
        )
    }
}

/// Test-policy view of one sealed history bundle: what the carrying message
/// seals to the receiving device, and the ciphertext.
#[cfg(feature = "test-policy-overrides")]
#[doc(hidden)]
#[derive(Clone, Debug)]
pub struct DevSealedHistoryBundle {
    pub key: [u8; 32],
    pub ciphertext_sha256: [u8; 32],
    pub ciphertext: Vec<u8>,
}

/// One exported bundle, and whether it left out an event too large for its
/// budget that a larger one could carry.
pub(crate) struct ExportedBundle {
    pub(crate) bundle: HistoryBundle,
    pub(crate) left_out_oversized: bool,
}

/// One group whose history is part of a chat's: the chat itself, or a group
/// an MLS `ReInit` replaced on the way to it.
pub(crate) struct HistorySegment {
    pub(crate) group: GroupId,
    pub(crate) group_hex: String,
    /// The `ReInit`s from this group to the chat, oldest first; empty for
    /// the chat itself.
    pub(crate) lineage: Vec<ReInitLink>,
}

/// The groups whose history is part of the chat `chat_hex`'s, oldest first,
/// ending with the chat: each predecessor its `ReInit` links lead from.
pub(crate) fn history_segments(
    storage: &SqliteAppStorage,
    chat_hex: &str,
) -> Result<Vec<HistorySegment>, AppError> {
    let edges = storage.list_reinit_continuity_edges()?;
    let mut lineage = Vec::new();
    let mut segments = vec![(chat_hex.to_owned(), Vec::new())];
    let mut at = chat_hex.to_owned();
    while let Some(edge) = edges.iter().find(|edge| edge.successor_group_id_hex == at) {
        // The ledger is acyclic, so this ends; the bound only guards a
        // corrupted one.
        if lineage.len() == crate::history_bundle::MAX_REINIT_LINKS {
            return Err(AppError::DeviceGroupRefused("history_bundle_lineage"));
        }
        lineage.insert(0, ReInitLink::from(edge.clone()));
        at = edge.predecessor_group_id_hex.clone();
        segments.push((at.clone(), lineage.clone()));
    }
    segments
        .into_iter()
        .rev()
        .map(|(group_hex, lineage)| {
            Ok(HistorySegment {
                group: GroupId::new(hex::decode(&group_hex)?),
                group_hex,
                lineage,
            })
        })
        .collect()
}

/// The next bundle of the group `group_id`'s history in `storage`, as
/// [`AppClient::export_chat_history`] gives it, for a caller that already
/// checked the chat and holds no client. `lineage` leads from the group to
/// the chat the bundle is for, and is empty when that is the group itself.
///
/// When `after` is `None` and `start_floor` is `Some((epoch, timestamp))`,
/// export starts strictly after `(epoch, timestamp, "")` (including every row
/// at `(epoch, >= timestamp)`) while leaving `bundle.from` set to the first
/// real exported row's well-formed `ChatPosition` (for scoped delta
/// `KIND_HISTORY_DELIVERY` on sibling recovery).
#[expect(
    clippy::too_many_arguments,
    reason = "export_history keeps storage, group identity, lineage, cursor/floor, budget, and transport policy explicit"
)]
pub(crate) fn export_history(
    storage: &SqliteAccountStorage,
    group_id: &GroupId,
    group_id_hex: &str,
    lineage: &[ReInitLink],
    after: Option<&ChatPosition>,
    start_floor: Option<(u64, u64)>,
    budget: usize,
    allow_loopback_http: bool,
) -> Result<Option<ExportedBundle>, AppError> {
    let now = unix_now_seconds();
    // Every page of one bundle comes from one snapshot, so a row that lands
    // inside the stretch already read is never vouched for but left out.
    cgka_traits::StorageProvider::with_read_snapshot(storage, |storage| {
        let storage = storage.app_storage();
        let mut bundle =
            HistoryBundleBuilder::new(group_id.as_slice(), lineage, after.cloned(), budget);
        let mut cursor = after.cloned();
        let finish = |bundle: HistoryBundleBuilder| {
            let left_out_oversized = bundle.left_out_oversized();
            bundle.finish().map(|bundle| ExportedBundle {
                bundle,
                left_out_oversized,
            })
        };
        loop {
            let page_after = match cursor.as_ref() {
                Some(position) => Some((position.epoch, position.at, position.id.as_str())),
                None => start_floor.map(|(epoch, ts)| (epoch, ts, "")),
            };
            let page =
                storage.history_export_page(group_id_hex, page_after, now, EXPORT_PAGE_ROWS)?;
            let last_page = page.len() < EXPORT_PAGE_ROWS;
            for row in page {
                let position = ChatPosition::of_row(&row);
                let event = match row.event {
                    Some(event) => {
                        let keys = attachment_keys(
                            &storage,
                            group_id_hex,
                            &event.event,
                            row.source_epoch,
                            allow_loopback_http,
                        )?;
                        Some(BundledEvent::exported(event, row.source_epoch, keys))
                    }
                    None => None,
                };
                if !bundle.take(position.clone(), event) {
                    return Ok(finish(bundle));
                }
                cursor = Some(position);
            }
            if last_page {
                return Ok(finish(bundle));
            }
        }
    })
}

/// Where the newest `cap` bundles of the group's history start, each of at
/// most `budget` bytes of plaintext, and how many of them there are: the
/// history's start (none) when it takes at most `cap`, else the end of the
/// bundle before them. It reads the whole history once, one bundle at a time.
#[expect(
    clippy::too_many_arguments,
    reason = "newest_bundles_start forwards the same scoped export parameters as export_history"
)]
pub(crate) fn newest_bundles_start(
    storage: &SqliteAccountStorage,
    group_id: &GroupId,
    group_id_hex: &str,
    lineage: &[ReInitLink],
    start_floor: Option<(u64, u64)>,
    budget: usize,
    cap: usize,
    allow_loopback_http: bool,
) -> Result<(Option<ChatPosition>, usize), AppError> {
    let mut starts = std::collections::VecDeque::with_capacity(cap + 1);
    let mut after = None;
    while let Some(exported) = export_history(
        storage,
        group_id,
        group_id_hex,
        lineage,
        after.as_ref(),
        start_floor,
        budget,
        allow_loopback_http,
    )? {
        starts.push_back(after.replace(exported.bundle.to));
        if starts.len() > cap {
            starts.pop_front();
        }
    }
    let count = starts.len();
    Ok((starts.pop_front().flatten(), count))
}

/// The newest `cap` bundles of a history made of `segments`, oldest first:
/// each segment that holds some of them, by its index, and where its share
/// starts, as [`newest_bundles_start`] gives it.
pub(crate) fn newest_segment_starts(
    storage: &SqliteAccountStorage,
    segments: &[HistorySegment],
    start_floor: Option<(u64, u64)>,
    budget: usize,
    cap: usize,
    allow_loopback_http: bool,
) -> Result<Vec<(usize, Option<ChatPosition>)>, AppError> {
    let mut starts = Vec::new();
    let mut left = cap;
    let last_index = segments.len().saturating_sub(1);
    for (at, segment) in segments.iter().enumerate().rev() {
        if left == 0 {
            break;
        }
        // Scoped delta deliveries only export the target chat's own segment
        // from its floor onward (not older ReInit predecessors).
        if start_floor.is_some() && at != last_index {
            break;
        }
        let segment_floor = if at == last_index { start_floor } else { None };
        let (start, count) = newest_bundles_start(
            storage,
            &segment.group,
            &segment.group_hex,
            &segment.lineage,
            segment_floor,
            budget,
            left,
            allow_loopback_http,
        )?;
        if count > 0 {
            starts.push((at, start));
            left -= count;
        }
    }
    starts.reverse();
    Ok(starts)
}

fn importable(event: &ImportedAppEvent, allow_loopback_http: bool) -> bool {
    let id = MarmotAppEvent::new(
        &event.sender,
        event.created_at,
        event.kind,
        event.tags.clone(),
        &event.plaintext,
    )
    .id;
    id == event.message_id_hex
        && event.kind != MARMOT_APP_EVENT_KIND_GROUP_SYSTEM
        && !super::device_group::is_device_group_kind(event.kind)
        && (!(event.kind == MARMOT_APP_EVENT_KIND_CHAT
            || is_nip22_comment(event.kind, &event.tags))
            || media_imeta_tags_preserve_message(&event.tags, allow_loopback_http))
}

/// The encrypted-media references of a chat message, reaction or comment, each with
/// `epoch` as its source epoch. Empty for any other kind.
fn chat_media_references(
    kind: u64,
    tags: &[Vec<String>],
    epoch: u64,
    allow_loopback_http: bool,
) -> Vec<MediaAttachmentReference> {
    if !matches!(
        kind,
        MARMOT_APP_EVENT_KIND_CHAT | MARMOT_APP_EVENT_KIND_REACTION
    ) && !is_nip22_comment(kind, tags)
    {
        return Vec::new();
    }
    tags.iter()
        .filter(|tag| tag.first().map(String::as_str) == Some("imeta"))
        .filter_map(|tag| {
            media_attachment_from_imeta_tag(tag, Some(epoch), allow_loopback_http).ok()
        })
        .collect()
}

/// A key for each attachment of `event` this device can open: the key a
/// sibling sent when this device imported the message, or else one derived
/// from the source epoch's media secret while this device still holds it.
/// The epoch secret itself never goes in a bundle.
fn attachment_keys(
    storage: &SqliteAppStorage,
    group_id_hex: &str,
    event: &MarmotAppEvent,
    epoch: u64,
    allow_loopback_http: bool,
) -> Result<Vec<FileKey>, AppError> {
    let references = chat_media_references(event.kind, &event.tags, epoch, allow_loopback_http);
    if references.is_empty() {
        return Ok(Vec::new());
    }
    let imported = storage.imported_media_file_keys(group_id_hex, &event.id)?;
    let mut keys = Vec::new();
    for reference in references {
        let ciphertext_sha256 = reference.ciphertext_sha256.to_ascii_lowercase();
        if keys
            .iter()
            .any(|key: &FileKey| key.ciphertext_sha256 == ciphertext_sha256)
        {
            continue;
        }
        let key = match imported
            .iter()
            .find(|key| key.ciphertext_sha256 == ciphertext_sha256)
        {
            Some(imported) => imported.key.clone(),
            None => {
                let Ok(version) = EncryptedMediaVersion::parse(&reference.version) else {
                    continue;
                };
                let Some(secret) = storage.encrypted_media_epoch_secret(
                    group_id_hex,
                    version.component_id(),
                    epoch,
                )?
                else {
                    continue;
                };
                let secret = Zeroizing::new(secret);
                match media_file_key_for_reference(&secret, &reference) {
                    Ok(key) => Zeroizing::new(key),
                    Err(_) => continue,
                }
            }
        };
        keys.push(FileKey {
            ciphertext_sha256,
            key: hex::encode(*key),
        });
    }
    Ok(keys)
}

/// The key a sibling sent for `reference` with the imported message
/// `message_id_hex`, or with any of the chat when the caller names none. A
/// received message has none.
///
/// The name, type and epoch go into a file's key, so a key sent for the same
/// ciphertext under others does not open this file. [`attachment_keys`] sends
/// one key per ciphertext, for the message's first reference to it, so that
/// one must name this very file.
pub(super) fn imported_file_key_for_reference(
    storage: &SqliteAppStorage,
    group_id_hex: &str,
    message_id_hex: Option<&str>,
    reference: &MediaAttachmentReference,
    allow_loopback_http: bool,
) -> Result<Option<Zeroizing<[u8; 32]>>, AppError> {
    let file = |reference: &MediaAttachmentReference| {
        (
            reference.ciphertext_sha256.to_ascii_lowercase(),
            reference.plaintext_sha256.to_ascii_lowercase(),
            reference.version.clone(),
            reference.media_type.clone(),
            reference.file_name.clone(),
            reference.source_epoch,
        )
    };
    let wanted = file(reference);
    for (imported_id, key) in
        storage.imported_media_file_keys_for_ciphertext(group_id_hex, &wanted.0)?
    {
        if message_id_hex.is_some_and(|message_id_hex| message_id_hex != imported_id) {
            continue;
        }
        let Some(message) = storage.app_message(group_id_hex, &imported_id)? else {
            continue;
        };
        let Some(epoch) = message.source_epoch else {
            continue;
        };
        if chat_media_references(message.kind, &message.tags, epoch, allow_loopback_http)
            .iter()
            .map(file)
            .find(|named| named.0 == wanted.0)
            .is_some_and(|named| named == wanted)
        {
            return Ok(Some(key));
        }
    }
    Ok(None)
}

/// Drops each key that names none of the event's attachments.
fn keep_keys_naming_attachments(event: &mut ImportedAppEvent, allow_loopback_http: bool) {
    if event.file_keys.is_empty() {
        return;
    }
    let named = chat_media_references(
        event.kind,
        &event.tags,
        event.source_epoch,
        allow_loopback_http,
    )
    .into_iter()
    .map(|reference| reference.ciphertext_sha256.to_ascii_lowercase())
    .collect::<BTreeSet<_>>();
    let count = event.file_keys.len();
    event
        .file_keys
        .retain(|key| named.contains(&key.ciphertext_sha256));
    if event.file_keys.len() != count {
        tracing::warn!(
            target: TRACE_TARGET,
            method = "keep_keys_naming_attachments",
            dropped = count - event.file_keys.len(),
            "dropping imported attachment keys that name no attachment",
        );
    }
}
