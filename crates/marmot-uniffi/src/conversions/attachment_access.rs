//! Source-slot lookup and verified local bytes, independent of transfer progress.
use marmot_app as app;
#[derive(Clone, uniffi::Record)]
pub struct AttachmentLocalTargetFfi {
    pub message_id_hex: String,
    pub source_message_id_hex: String,
    pub attachment_index: u32,
}
impl From<AttachmentLocalTargetFfi> for app::AttachmentLocalTarget {
    fn from(v: AttachmentLocalTargetFfi) -> Self {
        Self {
            message_id_hex: v.message_id_hex,
            source_message_id_hex: v.source_message_id_hex,
            attachment_index: v.attachment_index,
        }
    }
}
/// The kind of file an attachment's bytes are, from their own signature.
/// Decode and present by this, never by the declared media type. The set
/// only grows.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum AttachmentKindFfi {
    Jpeg,
    Png,
    Gif,
    Webp,
    /// HEIC or another HEIF image.
    Heic,
    Avif,
    /// An MP4 or QuickTime container. Its tracks are not read: it may hold
    /// video, audio only, or both.
    Mp4,
    /// MPEG-4 audio (M4A) or a raw AAC stream.
    M4a,
    Mp3,
    /// Ogg audio (Vorbis, Opus, FLAC or Speex). Other Ogg streams, such as
    /// Theora video, are `Unknown`.
    Ogg,
    Wave,
    Pdf,
    PlainText,
    /// A ZIP archive that is not an Android package.
    Zip,
    /// An Android package.
    Apk,
    /// A program, script, installer package, disk image or shortcut.
    Executable,
    /// No signature MDK recognizes.
    Unknown,
}
impl From<app::AttachmentKind> for AttachmentKindFfi {
    fn from(v: app::AttachmentKind) -> Self {
        use app::AttachmentKind as K;
        match v {
            K::Jpeg => Self::Jpeg,
            K::Png => Self::Png,
            K::Gif => Self::Gif,
            K::Webp => Self::Webp,
            K::Heic => Self::Heic,
            K::Avif => Self::Avif,
            K::Mp4 => Self::Mp4,
            K::M4a => Self::M4a,
            K::Mp3 => Self::Mp3,
            K::Ogg => Self::Ogg,
            K::Wave => Self::Wave,
            K::Pdf => Self::Pdf,
            K::PlainText => Self::PlainText,
            K::Zip => Self::Zip,
            K::Apk => Self::Apk,
            K::Executable => Self::Executable,
            K::Unknown => Self::Unknown,
        }
    }
}
/// Whether the bytes are the kind of file the sender declared.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum AttachmentDeclaredMatchFfi {
    /// The bytes are of the declared family, or the sender declared only
    /// `application/octet-stream`.
    Matches,
    /// The bytes are a recognized kind the declared type does not name: show
    /// the declared type as what the sender said and `kind` as what it is.
    Differs,
    /// The bytes match no recognized kind, or the declaration could not be read
    /// back, so the declared type is unconfirmed.
    Unrecognized,
}
impl From<app::AttachmentDeclaredMatch> for AttachmentDeclaredMatchFfi {
    fn from(v: app::AttachmentDeclaredMatch) -> Self {
        match v {
            app::AttachmentDeclaredMatch::Matches => Self::Matches,
            app::AttachmentDeclaredMatch::Differs => Self::Differs,
            app::AttachmentDeclaredMatch::Unrecognized => Self::Unrecognized,
        }
    }
}
/// What a file is when it comes to opening it. The host decides what it does
/// with each class.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum AttachmentOpenClassFfi {
    /// An image, audio or video format the app decodes and shows itself.
    Media,
    /// A document another app's viewer opens without running anything.
    Document,
    /// An archive: opening it hands its contents to an unarchiver, and what
    /// it unpacks is not vouched for.
    Archive,
    /// Opening it can run code, install software or change settings.
    RunsCode,
}
impl From<app::AttachmentOpenClass> for AttachmentOpenClassFfi {
    fn from(v: app::AttachmentOpenClass) -> Self {
        match v {
            app::AttachmentOpenClass::Media => Self::Media,
            app::AttachmentOpenClass::Document => Self::Document,
            app::AttachmentOpenClass::Archive => Self::Archive,
            app::AttachmentOpenClass::RunsCode => Self::RunsCode,
        }
    }
}
/// What an attachment's verified bytes really are.
#[derive(Clone, uniffi::Record)]
pub struct AttachmentVerificationFfi {
    pub kind: AttachmentKindFfi,
    /// The media type the sender declared, unchecked.
    pub declared_media_type: String,
    pub declared_match: AttachmentDeclaredMatchFfi,
    pub open_class: AttachmentOpenClassFfi,
    /// The name for any file written from these bytes (handoff, save,
    /// export): the display-safe name with the verified kind's extension.
    pub file_name: String,
}
impl From<app::AttachmentVerification> for AttachmentVerificationFfi {
    fn from(v: app::AttachmentVerification) -> Self {
        Self {
            kind: v.kind.into(),
            declared_media_type: v.declared_media_type,
            declared_match: v.declared_match.into(),
            open_class: v.open_class.into(),
            file_name: v.file_name,
        }
    }
}
#[derive(Clone, uniffi::Record)]
pub struct AttachmentLocalAssetFfi {
    /// None means no readable retained bytes. It does not mean a download is queued.
    /// Opaque, account/store/source-bound locator; do not parse or persist it.
    pub reference: Option<String>,
    /// Verified full plaintext length, including zero for an available empty file.
    /// Zero also accompanies an unavailable reference; inspect reference first.
    pub byte_count: u64,
    /// What the bytes are, sniffed from their header when looked up. Present
    /// exactly when `reference` is.
    pub verification: Option<AttachmentVerificationFfi>,
}
impl From<Option<app::AttachmentLocalAsset>> for AttachmentLocalAssetFfi {
    fn from(v: Option<app::AttachmentLocalAsset>) -> Self {
        match v {
            Some(v) => Self {
                reference: Some(v.reference.to_opaque()),
                byte_count: v.byte_count,
                verification: Some(v.verification.into()),
            },
            None => Self {
                reference: None,
                byte_count: 0,
                verification: None,
            },
        }
    }
}
#[derive(Clone, uniffi::Record)]
pub struct AttachmentLocalBytesFfi {
    /// False means discard any partially assembled host result. True with empty
    /// bytes means EOF, including a verified zero-byte attachment.
    pub available: bool,
    pub bytes: Vec<u8>,
}
impl From<Option<zeroize::Zeroizing<Vec<u8>>>> for AttachmentLocalBytesFfi {
    fn from(v: Option<zeroize::Zeroizing<Vec<u8>>>) -> Self {
        Self {
            available: v.is_some(),
            bytes: v.map(|b| b.to_vec()).unwrap_or_default(),
        }
    }
}
/// A plaintext copy of a retained attachment lent to the host (a handoff
/// lease). Pass `path` to the OS surface that needs a file, then call
/// `release_attachment_handoff` with `lease` when it is done.
#[derive(Clone, uniffi::Record)]
pub struct AttachmentHandoffFfi {
    /// Opaque lease id for `release_attachment_handoff`.
    pub lease: String,
    /// Absolute path of the private plaintext copy under the account's
    /// `handoff/` directory. Valid until the lease is released.
    pub path: String,
    pub byte_count: u64,
    /// The media type the sender declared, unchecked.
    pub media_type: String,
    /// The copy's name: the attachment's own name made safe, with the
    /// extension of the kind its bytes are (`verification.file_name`).
    pub file_name: String,
    /// What the copied bytes really are.
    pub verification: AttachmentVerificationFfi,
}
impl From<app::AttachmentHandoff> for AttachmentHandoffFfi {
    fn from(v: app::AttachmentHandoff) -> Self {
        Self {
            lease: v.lease,
            path: v.path.to_string_lossy().into_owned(),
            byte_count: v.byte_count,
            media_type: v.media_type,
            file_name: v.file_name,
            verification: v.verification.into(),
        }
    }
}
redact!(AttachmentHandoffFfi);
redact!(AttachmentVerificationFfi);
redact!(AttachmentLocalTargetFfi);
redact!(AttachmentLocalAssetFfi);
redact!(AttachmentLocalBytesFfi);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_results_distinguish_unavailable_from_available_empty() {
        let locator = "1:00112233445566778899aabbccddeeff:ffeeddccbbaa99887766554433221100";
        let absent = AttachmentLocalAssetFfi::from(None);
        assert!(absent.reference.is_none());
        assert_eq!(absent.byte_count, 0);
        let empty = AttachmentLocalAssetFfi::from(Some(app::AttachmentLocalAsset {
            reference: app::AttachmentAssetRef::from_opaque(locator).unwrap(),
            byte_count: 0,
            verification: app::AttachmentVerification::of_bytes(b"", "text/plain", "empty.txt"),
        }));
        assert_eq!(empty.reference.as_deref(), Some(locator));
        assert_eq!(empty.byte_count, 0);
        assert!(absent.verification.is_none() && empty.verification.is_some());
        let missing_bytes = AttachmentLocalBytesFfi::from(None);
        assert!(!missing_bytes.available && missing_bytes.bytes.is_empty());
        let empty_bytes = AttachmentLocalBytesFfi::from(Some(zeroize::Zeroizing::new(Vec::new())));
        assert!(empty_bytes.available && empty_bytes.bytes.is_empty());
        let bytes = AttachmentLocalBytesFfi::from(Some(zeroize::Zeroizing::new(vec![0x89, 0x2a])));
        assert!(bytes.available);
        assert_eq!(bytes.bytes, [0x89, 0x2a]);
    }
}
