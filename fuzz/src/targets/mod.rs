//! Fuzz target entrypoints for MDK's untrusted-input parsing seams.

pub mod app_components;
pub mod attachment_sniff;
pub mod image_headers;
pub mod marmot_markdown;
pub mod marmot_media_events;
pub mod marmot_pairing;
pub mod mls_ingest;
pub mod nip19_references;
pub mod nostr_peeler;
pub mod pq_app_wire;
pub mod pq_welcome;
pub mod uniffi_media;

pub use app_components::fuzz_app_components;
pub use attachment_sniff::fuzz_attachment_sniff;
pub use image_headers::fuzz_image_headers;
pub use marmot_markdown::fuzz_marmot_markdown;
pub use marmot_media_events::fuzz_marmot_media_events;
pub use marmot_pairing::fuzz_marmot_pairing;
pub use mls_ingest::fuzz_mls_ingest;
pub use nip19_references::fuzz_nip19_references;
pub use nostr_peeler::fuzz_nostr_peeler;
pub use pq_app_wire::fuzz_pq_app_wire;
pub use pq_welcome::fuzz_pq_welcome;
pub use uniffi_media::fuzz_uniffi_media;
