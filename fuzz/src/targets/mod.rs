//! Fuzz target entrypoints for MDK's untrusted-input parsing seams.

pub mod marmot_markdown;
pub mod marmot_media_events;
pub mod mls_ingest;
pub mod nostr_peeler;
pub mod uniffi_media;

pub use marmot_markdown::fuzz_marmot_markdown;
pub use marmot_media_events::fuzz_marmot_media_events;
pub use mls_ingest::fuzz_mls_ingest;
pub use nostr_peeler::fuzz_nostr_peeler;
pub use uniffi_media::fuzz_uniffi_media;
