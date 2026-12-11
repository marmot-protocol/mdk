mod account;
mod account_attachment_history;
mod attachment_access;
mod attachment_controls;
mod attachment_history;
mod attachment_storage;
mod audit;
mod avatar;
#[cfg(feature = "alloc-audit")]
mod backups;
mod chat_list;
mod chat_window;
mod commands;
#[cfg(feature = "alloc-audit")]
mod compromise_warning;
mod conversation_window;
#[cfg(feature = "alloc-audit")]
mod device_link;
#[cfg(feature = "alloc-audit")]
mod device_security;
mod directory;
mod draft;
mod emoji_set_install;
#[cfg(feature = "alloc-audit")]
mod event;
mod file_media;
#[cfg(feature = "alloc-audit")]
mod follow_availability;
mod group;
#[cfg(feature = "alloc-audit")]
mod history_import;
#[cfg(feature = "alloc-audit")]
mod history_notice;
#[cfg(feature = "alloc-audit")]
mod linked_device;
mod local_submissions;
mod markdown;
pub(crate) mod memory;
mod network;
#[cfg(feature = "alloc-audit")]
mod moderation;
#[cfg(feature = "alloc-audit")]
mod onboarding;
#[cfg(feature = "alloc-audit")]
mod peer_pq_keys;
mod presentation;
mod product_analytics;
mod push;
mod reference;
mod relay;
#[cfg(feature = "alloc-audit")]
mod sign_in;
mod sticker;
mod telemetry;
mod timeline;
#[cfg(feature = "alloc-audit")]
mod user_blocks;
