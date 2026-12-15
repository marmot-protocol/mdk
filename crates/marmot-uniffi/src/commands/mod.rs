//! Per-domain `impl Marmot` command blocks for the UniFFI surface.
//!
//! [`crate::lib`] keeps the [`Marmot`](crate::Marmot) struct, the UniFFI
//! scaffolding, construction/lifecycle methods, broadly-shared free helpers,
//! and the re-exports. Each sub-module here adds an `impl Marmot { ... }` block
//! for one app-API domain, mirroring the split already used in
//! `crate::conversions`. The blocks keep every `#[uniffi::export]` attribute
//! attached to the same methods, so the generated bindings are unaffected.

mod account;
mod audit;
mod backups;
mod chat_list;
mod compromise_warning;
mod device_link;
mod device_security;
mod directory;
mod draft;
mod emoji_set;
mod group;
mod history_import;
mod history_notice;
mod linked_device;
mod local_submissions;
mod media;
mod message;
mod nostr_verification;
mod peer_pq_keys;
pub use local_submissions::{LocalSendAcceptanceFfi, LocalSendStatusFfi, MediaUploadSubmissionFfi};
mod notification;
mod onboarding;
mod push;
mod reference;
mod relay;
mod sign_in;
mod sticker;
mod subscription;
mod telemetry;
mod timeline;

pub use group::{
    CreateGroupOptionsFfi, DirectConversationOptionsFfi, InitialGroupImageFfi,
    MemberKeyPackagePrewarmSummaryFfi, PreparedGroupImageUploadFfi,
    PreparedGroupImageUploadStateFfi,
};
pub use media::parse_media_imeta_tag;
pub use nostr_verification::verify_public_nostr_event_json;
pub use onboarding::OnboardingSubscription;
pub use reference::decode_reference;

mod product_analytics;
mod public_event_preview;
pub use public_event_preview::{PublicEventPreviewFfi, PublicEventPreviewStateFfi};

mod presentation;

mod chat_window;

mod conversation_window;
pub mod user_blocks;

mod avatar;
pub mod moderation;

mod attachment_history;

mod attachment_access;
mod attachment_storage;

mod attachment_controls;
pub use attachment_controls::AttachmentTransferSubscription;

mod account_attachment_history;
mod startup_diagnostics;
