use super::{ConversationAuthority, ConversationCapabilities};
use crate::chat_presentation::{canonical_identity, safe_image_url, safe_name};
use crate::{
    AppError, AppGroupLifecycleState, ConversationPresentation, MarmotApp, SelectedAvatar,
};
use std::collections::{BTreeMap, BTreeSet};
pub use storage_sqlite::ConversationPresentationPage;
use storage_sqlite::{ChatPresentationInput, TimelineMessageRecord};

pub const MAX_CONVERSATION_TAG_SCAN: usize = 256;
pub const MAX_CONVERSATION_MENTIONS: usize = 8;
pub const MAX_CONVERSATION_REACTION_KINDS: usize = 8;
pub const MAX_CONVERSATION_REACTOR_PREVIEWS: usize = 2;
pub const MAX_CONVERSATION_IDENTITIES: usize = crate::MAX_TIMELINE_LIMIT
    * (4 + 2 * MAX_CONVERSATION_MENTIONS
        + MAX_CONVERSATION_REACTION_KINDS * MAX_CONVERSATION_REACTOR_PREVIEWS)
    + 1;
const MAX_IMAGE_MEDIA_TYPE_BYTES: usize = 128;
const MAX_REFERENCE_BYTES: usize = 1024;
const MAX_NAME_BYTES: usize = 256;

/// Scalars from the same worker capture as the selected account/group input.
/// M4 owns capture and revisions. Neither header construction nor identity
/// hydration loads a roster or decides command authority from cached profiles.
#[derive(Clone, Copy, Debug)]
pub struct ConversationHeaderState {
    pub authority: ConversationAuthority,
    pub archived: bool,
    /// None denotes local-only presentation; live action capabilities are suppressed.
    pub epoch: Option<u64>,
}

#[derive(Clone, PartialEq, Eq)]
#[cfg_attr(test, derive(serde::Serialize))]
pub struct ConversationHeader {
    pub avatar_asset: Option<storage_sqlite::AvatarAssetPresentation>,
    pub selected: ConversationPresentation,
    pub member_count: Option<u64>,
    pub archived: bool,
    /// None denotes local-only presentation; live action capabilities are suppressed.
    pub epoch: Option<u64>,
    pub lifecycle: AppGroupLifecycleState,
    pub disbanding: bool,
    pub unrecoverable: bool,
    pub capabilities: ConversationCapabilities,
}

#[derive(Clone, PartialEq, Eq)]
#[cfg_attr(test, derive(serde::Serialize))]
pub struct ConversationIdentity {
    pub avatar_asset: Option<storage_sqlite::AvatarAssetPresentation>,
    pub account_id_hex: String,
    pub display_name: String,
    pub avatar: SelectedAvatar,
    pub has_cached_profile: bool,
}

/// `None` means unavailable/malformed identity, not an invitation to look it up.
/// Every `Some` reference in this projection has an entry in `identities`.
#[derive(Clone, PartialEq, Eq)]
#[cfg_attr(test, derive(serde::Serialize))]
pub struct ConversationMessageReferences {
    pub message_id_hex: String,
    pub sender: Option<String>,
    pub reply_author: Option<String>,
    pub mentions: Vec<String>,
    /// Resolution may be incomplete: either reference slots overflowed or
    /// the bounded input scan ended. Does not prove additional mentions exist
    /// and must not drive a count or a client profile-fetch affordance.
    pub mentions_truncated: bool,
    /// Whether this message mentions the viewing account under MDK's shared
    /// mention classifier (protocol `p` tags and bounded inline mentions),
    /// independently of the capped `mentions` display list and scan limit.
    pub mentions_viewer: bool,
    /// Inline references in the returned reply body, using their own budget.
    pub reply_mentions: Vec<String>,
    /// Same conservative completeness meaning as `mentions_truncated`.
    pub reply_mentions_truncated: bool,
    /// Only backed by the stored local synthesized-event identity, never arbitrary
    /// kind-1210 JSON. Invalidation remains on the accompanying timeline row.
    pub system: Option<ConversationSystemReferences>,
    pub reactions: ConversationReactions,
}

#[derive(Clone, PartialEq, Eq)]
#[cfg_attr(test, derive(serde::Serialize))]
pub struct ConversationSystemReferences {
    pub system_type: String,
    pub actor: Option<String>,
    pub subject: Option<String>,
}

#[derive(Clone, PartialEq, Eq)]
#[cfg_attr(test, derive(serde::Serialize))]
pub struct ConversationReaction {
    pub emoji: String,
    pub count: usize,
    pub reactors: Vec<String>,
    /// Whether the viewing account has an active reaction of this emoji,
    /// independently of the bounded reactor preview.
    pub viewer_reacted: bool,
    /// Earliest active kind-7 carrying this emoji. A NIP-30 `:shortcode:`
    /// reaction names its image through that event's `emoji` and `imeta` tags.
    pub reaction_message_id_hex: Option<String>,
}

#[derive(Clone, Default, PartialEq, Eq)]
#[cfg_attr(test, derive(serde::Serialize))]
pub struct ConversationReactions {
    pub total_count: usize,
    pub total_kinds: usize,
    pub items: Vec<ConversationReaction>,
    pub omitted_kinds: usize,
}

/// Presentation sidecar to the retained timeline, not a second transcript.
/// Only these explicit references request resolved identity rendering. Raw
/// tags/content remain available through the existing narrow timeline API.
/// Ancillary lists report truncation; aggregate reaction counts stay exact.
#[derive(Clone, PartialEq, Eq)]
#[cfg_attr(test, derive(serde::Serialize))]
pub struct ConversationWindowPresentation {
    pub header: ConversationHeader,
    pub messages: Vec<ConversationMessageReferences>,
    pub identities: BTreeMap<String, ConversationIdentity>,
}

impl std::fmt::Debug for ConversationWindowPresentation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConversationWindowPresentation")
            .field("messages", &self.messages.len())
            .field("identities", &self.identities.len())
            .finish_non_exhaustive()
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ConversationPresentationError {
    #[error("conversation presentation exceeds its bounded input or output budget")]
    LimitExceeded,
    #[error("conversation presentation inputs belong to different groups")]
    GroupMismatch,
    #[error("conversation input belongs to a different account store")]
    StoreMismatch,
    #[error("conversation header membership inputs disagree")]
    MembershipMismatch,
    #[error(transparent)]
    App(#[from] AppError),
}

impl From<nostr_directory::error::DirectoryError> for ConversationPresentationError {
    fn from(error: nostr_directory::error::DirectoryError) -> Self {
        Self::App(error.into())
    }
}

impl ConversationWindowPresentation {
    /// Reuse the existing profile-commit signal. Lag means refresh all; M4
    /// owns subscription-before-read coordination and retry obligations.
    pub fn depends_on_profile(&self, account_id_hex: &str) -> bool {
        canonical_identity(account_id_hex).is_some_and(|id| self.identities.contains_key(&id))
    }
}

/// Outcome and elapsed time of the directory identity-hydration phase inside
/// [`MarmotApp::conversation_window_presentation_with_timings`].
pub(crate) struct PresentationHydrationTiming {
    pub(crate) elapsed: std::time::Duration,
    pub(crate) succeeded: bool,
}

impl MarmotApp {
    /// Build shared presentation from a captured header input and bounded
    /// timeline page using local caches only. The account worker must capture
    /// `input`, `state`, `page` and provenance in its account read boundary;
    /// shared directory enrichment is a separate consistency domain.
    ///
    /// This foundation does not open a live window. M4 supplies the combined
    /// snapshot/stream contract. A refresh calls this again, so former members
    /// and profile-only changes resolve without roster membership or a network
    /// request. Narrow APIs remain available for expanded reactions/details.
    pub fn conversation_window_presentation(
        &self,
        label: &str,
        input: &ChatPresentationInput,
        state: ConversationHeaderState,
        prepared: &ConversationPresentationPage,
    ) -> Result<ConversationWindowPresentation, ConversationPresentationError> {
        self.conversation_window_presentation_with_timings(label, input, state, prepared)
            .0
    }

    pub(crate) fn conversation_window_presentation_with_timings(
        &self,
        label: &str,
        input: &ChatPresentationInput,
        state: ConversationHeaderState,
        prepared: &ConversationPresentationPage,
    ) -> (
        Result<ConversationWindowPresentation, ConversationPresentationError>,
        Option<PresentationHydrationTiming>,
    ) {
        let total_started = std::time::Instant::now();
        let pre_hydration_result: Result<_, ConversationPresentationError> = (|| {
            let page = prepared.page();
            if input
                .avatar
                .as_ref()
                .and_then(|a| a.media_type.as_ref())
                .is_some_and(|value| value.len() > MAX_IMAGE_MEDIA_TYPE_BYTES)
            {
                return Err(ConversationPresentationError::LimitExceeded);
            }
            if input.self_membership != state.authority.self_membership {
                return Err(ConversationPresentationError::MembershipMismatch);
            }
            let account = self.account_home().account(label).map_err(AppError::from)?;
            let storage = self.account_storage(label)?.app_storage();
            if prepared.store_epoch() != input.source_version.store_epoch {
                return Err(ConversationPresentationError::StoreMismatch);
            }
            if storage
                .chat_presentation_version()
                .map_err(AppError::from)?
                .store_epoch
                != input.source_version.store_epoch
            {
                return Err(ConversationPresentationError::StoreMismatch);
            }
            let mut ids = BTreeSet::new();
            let peer = crate::chat_presentation::presentation_peer(input, &account.account_id_hex);
            if let Some(peer) = &peer {
                ids.insert(peer.clone());
            }
            let mut messages = Vec::with_capacity(page.messages.len());
            for (index, message) in page.messages.iter().enumerate() {
                if message.group_id_hex != input.group_id_hex {
                    return Err(ConversationPresentationError::GroupMismatch);
                }
                if message.message_id_hex.len() > MAX_REFERENCE_BYTES {
                    return Err(ConversationPresentationError::LimitExceeded);
                }
                let references = message_references(
                    message,
                    &account.account_id_hex,
                    prepared.authenticated_system_content(index),
                    prepared.original_plaintext(index),
                    &mut ids,
                );
                messages.push(references);
            }
            Ok((account, storage, peer, ids, messages))
        })();
        let pre_hydration_elapsed = total_started.elapsed();
        let (account, storage, peer, ids, messages) = match pre_hydration_result {
            Ok(extracted) => extracted,
            Err(error) => return (Err(error), None),
        };

        let hydration_started = std::time::Instant::now();
        let hydration_result: Result<_, ConversationPresentationError> = (|| {
            let mut identities = BTreeMap::new();
            let mut peer_profile: Option<nostr_directory::DirectoryProfileSummary> = None;
            let mut cache_store_count = 0usize;
            let mut hydrated_profile_count = 0usize;
            if !ids.is_empty() {
                // Reuse one set of handles for the entire bounded window, batch-read
                // compact profile summaries per store, and release cache/shared handles
                // before the remaining presentation work.
                let (mut profiles, local_accounts) = {
                    let caches = self.directory_caches()?;
                    let shared = self.shared_storage()?;
                    let directory = self.directory();
                    let local_accounts = directory.local_accounts_by_id()?;
                    cache_store_count = caches.len();
                    let account_ids: Vec<String> = ids.iter().cloned().collect();
                    let profiles = directory.profile_summaries_for_account_ids_with_handles(
                        &account_ids,
                        &caches,
                        &shared,
                    )?;
                    (profiles, local_accounts)
                };
                hydrated_profile_count = profiles.len();
                for id in ids {
                    let profile = profiles.remove(&id);
                    if peer.as_ref() == Some(&id) {
                        peer_profile = profile.clone();
                    }
                    // Each canonical reference receives an entry, including a
                    // stable fallback when no cached record exists.
                    identities.insert(
                        id.clone(),
                        identity(
                            &id,
                            profile.as_ref(),
                            local_accounts
                                .get(&id)
                                .map(|account| account.label.as_str()),
                            input,
                            &account.account_id_hex,
                        ),
                    );
                }
            }
            Ok((
                identities,
                peer_profile,
                cache_store_count,
                hydrated_profile_count,
            ))
        })();
        let hydration_elapsed = hydration_started.elapsed();
        let (mut identities, peer_profile, cache_store_count, hydrated_profile_count) =
            match hydration_result {
                Ok(hydrated) => hydrated,
                Err(error) => {
                    return (
                        Err(error),
                        Some(PresentationHydrationTiming {
                            elapsed: hydration_elapsed,
                            succeeded: false,
                        }),
                    );
                }
            };
        let hydration_timing = Some(PresentationHydrationTiming {
            elapsed: hydration_elapsed,
            succeeded: true,
        });

        let post_hydration_started = std::time::Instant::now();
        let finish_result: Result<_, ConversationPresentationError> = (|| {
            let peer_metadata = peer_profile.map(|summary| crate::UserProfileMetadata {
                name: summary.name,
                display_name: summary.display_name,
                picture: summary.picture,
                created_at: summary.created_at,
                ..Default::default()
            });
            let selected = crate::chat_presentation::select_chat_presentation(
                input,
                &account.account_id_hex,
                peer.as_deref().zip(peer_metadata.as_ref()),
            );
            let mut capabilities = state.authority.capabilities();
            if state.epoch.is_none() {
                capabilities = ConversationCapabilities {
                    participation: capabilities.participation,
                    is_self_admin: false,
                    is_last_admin: false,
                    can_send: false,
                    can_invite: false,
                    can_edit_group: false,
                    can_leave: false,
                    requires_self_demote_before_leave: false,
                    can_cancel_leave: false,
                    can_enable_disbanding: false,
                    can_disband: false,
                };
            }
            if let Some(peer) = peer.as_deref()
                && storage.is_user_blocked(peer).map_err(AppError::from)?
            {
                capabilities.can_send = false;
            }
            let selections: Vec<_> = std::iter::once((None, &selected.avatar))
                .chain(
                    identities
                        .values()
                        .map(|identity| (Some(identity.account_id_hex.as_str()), &identity.avatar)),
                )
                .collect();
            let mut assets = storage
                .avatar_target_presentations(
                    &input.group_id_hex,
                    &selections,
                    crate::unix_now_seconds(),
                )
                .map_err(AppError::from)?
                .into_iter();
            let avatar_asset = assets.next().flatten();
            for (identity, asset) in identities.values_mut().zip(assets) {
                identity.avatar_asset = asset;
            }
            Ok(ConversationWindowPresentation {
                header: ConversationHeader {
                    avatar_asset,
                    selected,
                    member_count: input.member_count,
                    archived: state.archived,
                    epoch: state.epoch,
                    lifecycle: state.authority.lifecycle,
                    disbanding: state.authority.disbanding,
                    unrecoverable: state.authority.unrecoverable
                        || state.authority.lifecycle == AppGroupLifecycleState::Unrecoverable,
                    capabilities,
                },
                messages,
                identities,
            })
        })();
        let post_hydration_elapsed = post_hydration_started.elapsed();
        let result = match finish_result {
            Ok(result) => result,
            Err(error) => return (Err(error), hydration_timing),
        };

        let reference_extraction_us =
            u64::try_from(pre_hydration_elapsed.as_micros()).unwrap_or(u64::MAX);
        let identity_hydration_us =
            u64::try_from(hydration_elapsed.as_micros()).unwrap_or(u64::MAX);
        let presentation_us = u64::try_from(post_hydration_elapsed.as_micros()).unwrap_or(u64::MAX);
        let total_us = u64::try_from(total_started.elapsed().as_micros()).unwrap_or(u64::MAX);
        tracing::debug!(
            target: "marmot_app::conversation_presentation",
            method = "conversation_window_presentation",
            message_count = result.messages.len(),
            identity_count = result.identities.len(),
            hydrated_profile_count,
            cache_store_count,
            reference_extraction_us,
            identity_hydration_us,
            presentation_us,
            total_us,
            "built conversation window presentation"
        );
        (Ok(result), hydration_timing)
    }
}

fn bounded_text(text: &str, limit: usize) -> String {
    let mut end = text.len().min(limit);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].to_owned()
}

fn identity_display_name_from_fields(
    id: &str,
    display_name: Option<&str>,
    name: Option<&str>,
    local_label: Option<&str>,
) -> String {
    let resolved = display_name
        .and_then(safe_name)
        .or_else(|| name.and_then(safe_name))
        .or_else(|| local_label.and_then(safe_name))
        .unwrap_or_else(|| crate::profile_pseudonyms::default_profile_pseudonym(id));
    bounded_text(&resolved, MAX_NAME_BYTES)
}

/// Shared by conversation identities and text-only system preview attribution.
pub(crate) fn identity_display_name(
    id: &str,
    profile: Option<&crate::UserProfileMetadata>,
    local_label: Option<&str>,
) -> String {
    identity_display_name_from_fields(
        id,
        profile.and_then(|p| p.display_name.as_deref()),
        profile.and_then(|p| p.name.as_deref()),
        local_label,
    )
}

fn identity(
    id: &str,
    profile: Option<&nostr_directory::DirectoryProfileSummary>,
    local_label: Option<&str>,
    input: &ChatPresentationInput,
    local_id: &str,
) -> ConversationIdentity {
    let display_name = identity_display_name_from_fields(
        id,
        profile.and_then(|p| p.display_name.as_deref()),
        profile.and_then(|p| p.name.as_deref()),
        local_label,
    );
    let avatar = profile
        .and_then(|p| p.picture.as_deref())
        .and_then(safe_image_url)
        .map(|url| SelectedAvatar::RemoteImage {
            cache_key: crate::chat_presentation::presentation_cache_key(
                input,
                local_id,
                id,
                "peer-url",
                &[&url],
            ),
            url,
        })
        .unwrap_or_else(|| SelectedAvatar::Placeholder {
            stable_seed: crate::chat_presentation::presentation_cache_key(
                input,
                local_id,
                id,
                "person",
                &[],
            ),
            source: crate::PresentationSource::PeerFallback,
        });
    ConversationIdentity {
        avatar_asset: None,
        account_id_hex: id.to_owned(),
        display_name,
        avatar,
        has_cached_profile: profile.is_some(),
    }
}

fn reference(raw: &str, ids: &mut BTreeSet<String>) -> Option<String> {
    let id = canonical_identity(raw)?;
    ids.insert(id.clone());
    Some(id)
}

/// Mentions of a chat message (`is_chat`: kind 9 or a thread message).
fn mentions(
    is_chat: bool,
    plaintext: &str,
    tags: &[Vec<String>],
    ids: &mut BTreeSet<String>,
) -> (Vec<String>, bool) {
    if !is_chat {
        return (Vec::new(), false);
    }
    let mut found = Vec::new();
    // Inline parsing reuses the same bounded Markdown/NIP-27 parser as sends
    // and unread classification. Never interpret a raw hex substring as a mention.
    for id in crate::messages::inline_mention_pubkey_hexes(plaintext)
        .into_iter()
        .chain(
            tags.iter()
                .take(MAX_CONVERSATION_TAG_SCAN)
                .filter(|t| t.first().is_some_and(|v| v == "p"))
                .filter_map(|t| t.get(1))
                .filter(|v| v.len() <= MAX_REFERENCE_BYTES)
                .filter_map(|v| crate::messages::mention_pubkey_hex(v)),
        )
    {
        if !found.contains(&id) {
            found.push(id);
        }
        if found.len() > MAX_CONVERSATION_MENTIONS {
            break;
        }
    }
    let truncated = found.len() > MAX_CONVERSATION_MENTIONS
        || plaintext.len() > crate::messages::MAX_MARKDOWN_MENTION_SCAN_BYTES
        || tags.len() > MAX_CONVERSATION_TAG_SCAN;
    let found: Vec<_> = found.into_iter().take(MAX_CONVERSATION_MENTIONS).collect();
    ids.extend(found.iter().cloned());
    (found, truncated)
}

fn message_references(
    message: &TimelineMessageRecord,
    viewer: &str,
    trusted: Option<&str>,
    original_plaintext: Option<&str>,
    ids: &mut BTreeSet<String>,
) -> ConversationMessageReferences {
    let sender = reference(&message.sender, ids);
    let reply_author = message
        .reply_preview
        .as_ref()
        .and_then(|p| reference(&p.sender, ids));
    let (mentions, mentions_truncated) = mentions(
        cgka_traits::is_chat_message(message.kind, &message.tags),
        &message.plaintext,
        &message.tags,
        ids,
    );
    let mentions_viewer = !message.deleted
        && crate::notifications::message_text_mentions_account(
            message.kind,
            original_plaintext.unwrap_or(&message.plaintext),
            &message.tags,
            viewer,
        );
    let (reply_mentions, reply_mentions_truncated) = message
        .reply_preview
        .as_ref()
        .map(|p| {
            let is_chat = cgka_traits::is_chat_message(p.kind, &p.tags);
            self::mentions(is_chat, &p.plaintext, &[], ids)
        })
        .unwrap_or_default();
    let system = trusted
        .and_then(|text| crate::group_system_event_from_message(message.kind, text))
        .map(|event| ConversationSystemReferences {
            system_type: bounded_text(&event.system_type, MAX_NAME_BYTES),
            actor: event
                .actor_account_id_hex
                .as_deref()
                .and_then(|id| reference(id, ids)),
            subject: event
                .subject_account_id_hex
                .as_deref()
                .and_then(|id| reference(id, ids)),
        });
    let mut reactions = ConversationReactions {
        total_kinds: message.reactions.by_emoji.len(),
        ..Default::default()
    };
    // Match the existing native order: most-used first, then emoji. Keep only
    // a fixed-size selection of borrowed entries, not a roster-sized sort.
    let mut visible: Vec<(&String, &Vec<String>)> = Vec::new();
    for (emoji, reactors) in &message.reactions.by_emoji {
        reactions.total_count = reactions.total_count.saturating_add(reactors.len());
        if emoji.len() > MAX_NAME_BYTES {
            continue;
        }
        let position = visible.partition_point(|(key, values)| {
            values.len() > reactors.len() || (values.len() == reactors.len() && *key < emoji)
        });
        if position < MAX_CONVERSATION_REACTION_KINDS {
            visible.insert(position, (emoji, reactors));
            visible.truncate(MAX_CONVERSATION_REACTION_KINDS);
        }
    }
    for (emoji, reactors) in visible {
        let previews = reactors
            .iter()
            .take(MAX_CONVERSATION_REACTOR_PREVIEWS)
            .filter_map(|id| reference(id, ids))
            .collect();
        reactions.items.push(ConversationReaction {
            emoji: emoji.clone(),
            count: reactors.len(),
            reactors: previews,
            viewer_reacted: reactors.iter().any(|id| id.eq_ignore_ascii_case(viewer)),
            reaction_message_id_hex: message
                .reactions
                .user_reactions
                .iter()
                .find(|reaction| &reaction.emoji == emoji)
                .map(|reaction| reaction.reaction_message_id_hex.clone()),
        });
    }
    reactions.omitted_kinds = reactions.total_kinds - reactions.items.len();
    ConversationMessageReferences {
        message_id_hex: message.message_id_hex.clone(),
        sender,
        reply_author,
        mentions,
        mentions_truncated,
        mentions_viewer,
        reply_mentions,
        reply_mentions_truncated,
        system,
        reactions,
    }
}

#[cfg(test)]
mod budget_tests {
    use super::*;

    // A regression budget for the structural caps, not a production wire
    // contract or an instruction to encode every projection at runtime.
    const MAX_CONVERSATION_PRESENTATION_BYTES: usize = 64 * 1024 * 1024;

    #[test]
    fn conversation_field_limits_bound_escaped_output_without_runtime_encoding() {
        use storage_sqlite::{
            ChatListAvatar, StoredAppEvent, TimelinePage, TimelineReactionSummary,
            TimelineReplyPreview, TimelineUserReaction,
        };

        let dir = tempfile::tempdir().unwrap();
        let account = marmot_account::AccountHome::open(dir.path())
            .create_account("alice")
            .unwrap();
        let app = MarmotApp::with_relay(dir.path(), "wss://relay.example");
        app.ensure_account_state("alice").unwrap();
        let store = app.account_storage("alice").unwrap();

        let quote_sender = "bb".repeat(32);
        let emoji_sender = "cc".repeat(32);
        let max_avatar_url = format!(
            "https://example.com/{}",
            "a".repeat(
                cgka_traits::app_components::GROUP_AVATAR_URL_MAX_LEN
                    - "https://example.com/".len()
            )
        );
        let save_profile = |id: &str, display_name: String| {
            let mut record = app.directory().empty_directory_record_for_test(id);
            record.profile = Some(crate::UserProfileMetadata {
                display_name: Some(display_name),
                picture: Some(max_avatar_url.clone()),
                created_at: 1,
                ..Default::default()
            });
            app.directory()
                .save_directory_entry_for_test(&record)
                .unwrap();
        };
        // Hostile oversized profiles: quotes (2x JSON expansion) and 4-byte UTF-8
        // with ASCII controls + bidi override that must be stripped before bounding.
        save_profile(
            &quote_sender,
            format!("\u{0000}\u{202e}{}", "\"".repeat(MAX_NAME_BYTES * 2)),
        );
        save_profile(
            &emoji_sender,
            format!("\u{0000}\u{202e}{}", "🦫".repeat(300)),
        );

        let group_id_hex = "11".repeat(16);
        let chat_message_id_hex = "a".repeat(MAX_REFERENCE_BYTES);
        let mut by_emoji = BTreeMap::new();
        let mut user_reactions = Vec::new();
        for kind_idx in 0..(MAX_CONVERSATION_REACTION_KINDS + 3) {
            let prefix = format!("{kind_idx:02}-");
            let emoji = format!("{prefix}{}", "\"".repeat(MAX_NAME_BYTES - prefix.len()));
            let reactors = (0..(MAX_CONVERSATION_REACTOR_PREVIEWS + 3))
                .map(|r| format!("{:064x}", 1_000 + kind_idx * 16 + r))
                .collect();
            user_reactions.push(TimelineUserReaction {
                reaction_message_id_hex: format!("{:064x}", 5_000 + kind_idx),
                target_message_id_hex: chat_message_id_hex.clone(),
                sender: account.account_id_hex.clone(),
                emoji: emoji.clone(),
                reacted_at: 1,
            });
            by_emoji.insert(emoji, reactors);
        }
        // Oversized reaction key must be omitted from projected reaction items.
        by_emoji.insert(
            "x".repeat(MAX_NAME_BYTES + 1),
            vec![quote_sender.clone(); 50],
        );

        let mut tags = Vec::new();
        for idx in 0..(MAX_CONVERSATION_MENTIONS + 5) {
            tags.push(vec!["p".into(), format!("{:064x}", 100 + idx)]);
        }
        let reply_mention_ids: Vec<String> = (0..(MAX_CONVERSATION_MENTIONS + 5))
            .map(|idx| format!("{:064x}", 200 + idx))
            .collect();
        let reply_plaintext = reply_mention_ids
            .iter()
            .map(|id| format!("nostr:{}", crate::npub_for_account_id(id).unwrap()))
            .collect::<Vec<_>>()
            .join(" ");
        let reply_tags = reply_mention_ids
            .iter()
            .map(|id| vec!["p".into(), id.clone()])
            .collect();
        let chat_row = TimelineMessageRecord {
            client_token: None,
            has_reports: false,
            group_system: None,
            poll: None,
            edit: None,
            message_id_hex: chat_message_id_hex,
            source_message_id_hex: Some("02".repeat(32)),
            source_epoch: Some(1),
            retention_seconds: None,
            retention_expires_at: None,
            direction: "received".into(),
            group_id_hex: group_id_hex.clone(),
            sender: quote_sender.clone(),
            plaintext: "hello".into(),
            kind: 9,
            tags,
            timeline_at: 1,
            received_at: 1,
            reply_to_message_id_hex: None,
            reply_preview: Some(TimelineReplyPreview {
                message_id_hex: "03".repeat(32),
                reply_to_message_id_hex: None,
                sender: emoji_sender.clone(),
                plaintext: reply_plaintext,
                tags: reply_tags,
                kind: 9,
                source_epoch: Some(1),
                retention_seconds: None,
                retention_expires_at: None,
                media: None,
                deleted: false,
                deletion_source: Default::default(),
                invalidation_status: None,
                thread: None,
            }),
            thread: None,
            media: None,
            reactions: TimelineReactionSummary {
                by_emoji,
                user_reactions,
            },
            deleted: false,
            deletion_source: Default::default(),
            deleted_by_message_id_hex: None,
            invalidation_status: None,
            recipient_confirmed: false,
            imported_from: None,
            history_import_provenance: None,
            agent_item: None,
            timeline_order_seq: 0,
            lineage_hop_index: 0,
            agent_item_first_event_missing: false,
        };

        let oversized_system_type = "s".repeat(MAX_NAME_BYTES * 2);
        let system_plaintext = format!(
            r#"{{"v":1,"system_type":"{oversized_system_type}","text":"sys","data":{{"actor":"{quote_sender}","subject":"{emoji_sender}"}}}}"#
        );
        let system_row = TimelineMessageRecord {
            message_id_hex: "b".repeat(MAX_REFERENCE_BYTES),
            source_message_id_hex: None,
            direction: "system".into(),
            sender: emoji_sender.clone(),
            plaintext: system_plaintext.clone(),
            kind: cgka_traits::app_event::MARMOT_APP_EVENT_KIND_GROUP_SYSTEM,
            tags: vec![],
            reply_preview: None,
            reactions: TimelineReactionSummary::default(),
            ..chat_row.clone()
        };
        store
            .app_storage()
            .record_app_event(&StoredAppEvent {
                group_id_hex: group_id_hex.clone(),
                message_id_hex: system_row.message_id_hex.clone(),
                source_message_id_hex: None,
                source_epoch: system_row.source_epoch,
                direction: system_row.direction.clone(),
                sender: system_row.sender.clone(),
                plaintext: system_plaintext,
                kind: system_row.kind,
                tags: vec![],
                recorded_at: 1,
                received_at: 1,
                origin_commit_id: Some("aa".repeat(32)),
                moderation_grant: false,
            })
            .unwrap();

        let page = TimelinePage {
            messages: vec![chat_row, system_row],
            has_more_before: false,
            has_more_after: false,
        };
        let prepared = store
            .app_storage()
            .conversation_presentation_page(page)
            .unwrap();
        let authority = ConversationAuthority {
            is_member: true,
            self_membership: crate::SelfMembership::Member,
            is_admin: true,
            admin_count: 1,
            pending_confirmation: true,
            leave_request_pending: false,
            leave_blocked: false,
            lifecycle: AppGroupLifecycleState::Stable,
            unrecoverable: false,
            disbanding: false,
            disbanding_enabled: false,
            has_disbanding_blockers: false,
            admin_leave_steps_down: false,
        };
        let header_state = ConversationHeaderState {
            authority,
            archived: false,
            epoch: Some(u64::MAX),
        };
        let mut input = ChatPresentationInput {
            group_id_hex,
            source_version: store.app_storage().chat_presentation_version().unwrap(),
            row_epoch: vec![1; 16],
            group_name: format!("\u{0000}\u{202e}{}", "\"".repeat(5_000)),
            member_count: Some(u64::MAX),
            self_membership: crate::SelfMembership::Member,
            members: vec![account.account_id_hex, quote_sender.clone()],
            avatar_url: Some(max_avatar_url),
            avatar: None,
            group_description: String::new(),
            search_peer_names: Vec::new(),
        };

        let remote = app
            .conversation_window_presentation("alice", &input, header_state, &prepared)
            .unwrap();

        // Verify production projection caps every oversized/hostile field.
        let crate::PresentationText::Literal(title) = &remote.header.selected.title else {
            panic!("expected literal custom title");
        };
        assert_eq!(title.chars().count(), 4096);
        assert!(title.chars().all(|c| c == '"'));

        assert!(matches!(
            &remote.header.selected.avatar,
            SelectedAvatar::RemoteImage { url, .. }
                if url.len() == cgka_traits::app_components::GROUP_AVATAR_URL_MAX_LEN
        ));

        let projected_quote = &remote.identities[&quote_sender];
        assert_eq!(projected_quote.display_name.len(), MAX_NAME_BYTES);
        assert!(projected_quote.display_name.chars().all(|c| c == '"'));
        assert!(matches!(
            &projected_quote.avatar,
            SelectedAvatar::RemoteImage { url, .. }
                if url.len() == cgka_traits::app_components::GROUP_AVATAR_URL_MAX_LEN
        ));

        let projected_emoji = &remote.identities[&emoji_sender];
        assert_eq!(projected_emoji.display_name.len(), MAX_NAME_BYTES);
        assert!(projected_emoji.display_name.chars().all(|c| c == '🦫'));

        let projected_chat = &remote.messages[0];
        assert!(projected_chat.mentions_truncated);
        assert_eq!(projected_chat.mentions.len(), MAX_CONVERSATION_MENTIONS);
        assert!(projected_chat.reply_mentions_truncated);
        assert_eq!(
            projected_chat.reply_mentions.len(),
            MAX_CONVERSATION_MENTIONS
        );
        assert_eq!(
            projected_chat.reactions.items.len(),
            MAX_CONVERSATION_REACTION_KINDS
        );
        assert!(projected_chat.reactions.items.iter().all(|item| {
            item.emoji.len() <= MAX_NAME_BYTES
                && item.reactors.len() == MAX_CONVERSATION_REACTOR_PREVIEWS
                && item.reaction_message_id_hex.is_some()
        }));
        let projected_system = remote.messages[1]
            .system
            .as_ref()
            .expect("authenticated system event");
        assert_eq!(projected_system.system_type.len(), MAX_NAME_BYTES);

        // Extrapolate worst-case escaped JSON byte budget from real projected shapes.
        let identity_bytes =
            serde_json::to_vec(projected_quote).unwrap().len() + quote_sender.len() + 4;
        let row_bytes = serde_json::to_vec(projected_chat)
            .unwrap()
            .len()
            .max(serde_json::to_vec(&remote.messages[1]).unwrap().len())
            + 1;
        let remote_header_bytes = serde_json::to_vec(&remote.header).unwrap().len();
        let bound = identity_bytes * MAX_CONVERSATION_IDENTITIES
            + row_bytes * crate::MAX_TIMELINE_LIMIT
            + remote_header_bytes
            + 1024;
        assert!(bound < MAX_CONVERSATION_PRESENTATION_BYTES, "{bound}");

        // Encrypted group avatar header stays smaller than a maximal remote URL header.
        input.avatar = Some(ChatListAvatar {
            image_hash_hex: "11".repeat(32),
            image_key_hex: "22".repeat(32),
            image_nonce_hex: "a".repeat(24),
            image_upload_key_hex: "33".repeat(32),
            media_type: Some("\"".repeat(MAX_IMAGE_MEDIA_TYPE_BYTES)),
        });
        let encrypted = app
            .conversation_window_presentation("alice", &input, header_state, &prepared)
            .unwrap();
        assert!(matches!(
            encrypted.header.selected.avatar,
            SelectedAvatar::EncryptedGroupImage { .. }
        ));
        assert!(serde_json::to_vec(&encrypted.header).unwrap().len() < remote_header_bytes);
    }

    #[test]
    fn conversation_mentions_report_bounded_parser_prefix() {
        let mut ids = BTreeSet::new();
        let text = "x".repeat(crate::messages::MAX_MARKDOWN_MENTION_SCAN_BYTES + 1);
        let (references, truncated) = mentions(true, &text, &[], &mut ids);
        assert!(references.is_empty() && truncated);
        let (references, _) = mentions(true, &"aa".repeat(32), &[], &mut ids);
        assert!(references.is_empty());
        let mut tags = vec![vec!["p".into(), "aa".repeat(32)]; MAX_CONVERSATION_TAG_SCAN];
        tags.push(vec!["p".into(), "bb".repeat(32)]);
        let (references, truncated) = mentions(true, "", &tags, &mut ids);
        assert!(truncated);
        assert_eq!(references, vec!["aa".repeat(32)]);
    }
}
