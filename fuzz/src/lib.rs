//! Bounded native fuzzing harnesses, synthetic regression corpora, and
//! deterministic runner/minimization utilities for MDK.

pub mod cursor;
pub mod json_bounds;
pub mod minimize;
pub mod privacy;
pub mod runner;
pub mod targets;

use std::fmt;
use std::io::{Read as _, Write};
use std::path::Path;
use std::str::FromStr;

use crate::privacy::{SanitizedFailure, classify_panic_payload, sha256_hex};

/// Hard maximum untrusted byte length admitted by any fuzz target (`64 KiB`).
pub const MAX_INPUT_BYTES: usize = 64 * 1024;
/// Hard maximum collection elements (tags, relay entries, JSON list/map items).
pub const MAX_COLLECTION_ELEMENTS: usize = 64;
/// Hard maximum recursion depth for structured JSON fuzz generation.
pub const MAX_NESTING_DEPTH: usize = 16;
/// Hard maximum multi-step message count for replay/ingest sequences.
pub const MAX_SEQUENCE_STEPS: usize = 32;
/// Hard maximum concurrent fuzzing worker threads per run.
pub const MAX_WORKERS: usize = 2;
/// Hard maximum wall-clock duration per fuzz target in seconds (`3 min`).
pub const MAX_SECONDS_PER_TARGET: u64 = 180;

/// Process exit code when a target or command completes cleanly.
pub const EXIT_CODE_OK: u8 = 0;
/// Process exit code when a target panics or fails a fuzz invariant.
pub const EXIT_CODE_TARGET_FAILURE: u8 = 1;
/// Process exit code for CLI usage, configuration, or I/O errors.
pub const EXIT_CODE_CLI_OR_IO_ERROR: u8 = 2;
/// Process exit code when a bounded replay times out and is forcefully killed.
pub const EXIT_CODE_TIMEOUT: u8 = 124;

/// Read at most `max_bytes` bytes from `path` without allocating for arbitrary file sizes.
pub fn read_file_bounded(path: &Path, max_bytes: usize) -> std::io::Result<Vec<u8>> {
    let file = std::fs::File::open(path)?;
    let mut buf = Vec::with_capacity(max_bytes.min(8192));
    let limit = u64::try_from(max_bytes).unwrap_or(u64::MAX);
    file.take(limit).read_to_end(&mut buf)?;
    Ok(buf)
}

/// Install a process-wide payload-free panic hook once so panics never print
/// compared values, media refs, keys, URLs, or attacker-controlled bytes to
/// stderr before `catch_unwind` constructs a [`SanitizedFailure`].
pub fn install_sanitized_panic_hook() {
    static INSTALL: std::sync::Once = std::sync::Once::new();
    INSTALL.call_once(|| {
        std::panic::set_hook(Box::new(|info| {
            let class = classify_panic_payload(info.payload());
            let mut stderr = std::io::stderr();
            if let Some(loc) = info.location() {
                let _ = writeln!(
                    stderr,
                    "marmot-fuzz panic: class={class} at {}:{}:{}",
                    loc.file(),
                    loc.line(),
                    loc.column()
                );
            } else {
                let _ = writeln!(stderr, "marmot-fuzz panic: class={class}");
            }
        }));
    });
}

/// Workspace version tag recorded in sanitized run reports.
#[must_use]
pub fn engine_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

/// Identifier of each bounded parser/ingest fuzz target seam.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TargetId {
    NostrPeeler,
    MlsIngest,
    MarmotMediaEvents,
    UniffiMedia,
    MarmotMarkdown,
    ImageHeaders,
    Nip19References,
    AttachmentSniff,
    PqWelcome,
    MarmotPairing,
    AppComponents,
    PqAppWire,
}

impl TargetId {
    /// All fuzz targets in canonical sequential order.
    pub const ALL: [Self; 12] = [
        Self::NostrPeeler,
        Self::MlsIngest,
        Self::MarmotMediaEvents,
        Self::UniffiMedia,
        Self::MarmotMarkdown,
        Self::ImageHeaders,
        Self::Nip19References,
        Self::AttachmentSniff,
        Self::PqWelcome,
        Self::MarmotPairing,
        Self::AppComponents,
        Self::PqAppWire,
    ];

    /// Canonical CLI and directory identifier for this target.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NostrPeeler => "nostr_peeler",
            Self::MlsIngest => "mls_ingest",
            Self::MarmotMediaEvents => "marmot_media_events",
            Self::UniffiMedia => "uniffi_media",
            Self::MarmotMarkdown => "marmot_markdown",
            Self::ImageHeaders => "image_headers",
            Self::Nip19References => "nip19_references",
            Self::AttachmentSniff => "attachment_sniff",
            Self::PqWelcome => "pq_welcome",
            Self::MarmotPairing => "marmot_pairing",
            Self::AppComponents => "app_components",
            Self::PqAppWire => "pq_app_wire",
        }
    }

    /// Execute the underlying bounded fuzz target on raw input bytes.
    pub fn run(self, data: &[u8]) {
        match self {
            Self::NostrPeeler => targets::fuzz_nostr_peeler(data),
            Self::MlsIngest => targets::fuzz_mls_ingest(data),
            Self::MarmotMediaEvents => targets::fuzz_marmot_media_events(data),
            Self::UniffiMedia => targets::fuzz_uniffi_media(data),
            Self::MarmotMarkdown => targets::fuzz_marmot_markdown(data),
            Self::ImageHeaders => targets::fuzz_image_headers(data),
            Self::Nip19References => targets::fuzz_nip19_references(data),
            Self::AttachmentSniff => targets::fuzz_attachment_sniff(data),
            Self::PqWelcome => targets::fuzz_pq_welcome(data),
            Self::MarmotPairing => targets::fuzz_marmot_pairing(data),
            Self::AppComponents => targets::fuzz_app_components(data),
            Self::PqAppWire => targets::fuzz_pq_app_wire(data),
        }
    }

    /// Execute the target under `catch_unwind`, converting any panic into a
    /// sanitized failure descriptor containing no payload or secret material.
    pub fn run_caught(self, data: &[u8]) -> Result<(), SanitizedFailure> {
        let clamped_len = data.len().min(MAX_INPUT_BYTES);
        let bounded = &data[..clamped_len];
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.run(bounded);
        }));
        match result {
            Ok(()) => Ok(()),
            Err(payload) => Err(SanitizedFailure {
                input_sha256: sha256_hex(bounded),
                input_len: bounded.len(),
                error_class: classify_panic_payload(&*payload),
            }),
        }
    }
}

impl fmt::Display for TargetId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for TargetId {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "nostr_peeler" | "nostr-peeler" => Ok(Self::NostrPeeler),
            "mls_ingest" | "mls-ingest" => Ok(Self::MlsIngest),
            "marmot_media_events" | "marmot-media-events" => Ok(Self::MarmotMediaEvents),
            "uniffi_media" | "uniffi-media" => Ok(Self::UniffiMedia),
            "marmot_markdown" | "marmot-markdown" => Ok(Self::MarmotMarkdown),
            "image_headers" | "image-headers" => Ok(Self::ImageHeaders),
            "nip19_references" | "nip19-references" => Ok(Self::Nip19References),
            "attachment_sniff" | "attachment-sniff" => Ok(Self::AttachmentSniff),
            "pq_welcome" | "pq-welcome" => Ok(Self::PqWelcome),
            "marmot_pairing" | "marmot-pairing" => Ok(Self::MarmotPairing),
            "app_components" | "app-components" => Ok(Self::AppComponents),
            "pq_app_wire" | "pq-app-wire" => Ok(Self::PqAppWire),
            other => Err(format!(
                "unknown fuzz target '{other}' (expected nostr_peeler, mls_ingest, marmot_media_events, uniffi_media, marmot_markdown, image_headers, nip19_references, attachment_sniff, pq_welcome, marmot_pairing, app_components, or pq_app_wire)"
            )),
        }
    }
}
