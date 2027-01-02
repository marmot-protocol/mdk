//! Closed vocabularies for encrypted-media attachment upload and download
//! outcome rows (`attachment_upload_outcome`, `attachment_download_outcome`,
//! `marmot-protocol/mdk#4093`).
//!
//! All fields are privacy-safe: closed enums, coarse size buckets, counts,
//! durations, and one-way `endpoint_ref` digests of normalized Blossom server
//! URLs. Zero filenames, MIME types, keys, plaintext, tokens, or raw URLs.
use serde::{Deserialize, Serialize};

/// Which stage of an attachment upload produced an outcome.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttachmentUploadStage {
    /// Input validation, sanitization, key derivation, and AEAD encryption.
    Encrypt,
    /// Endpoint resolution, host-safety check, and Blossom kind 24242 auth signing.
    Auth,
    /// HTTP PUT transfer and response/descriptor body read.
    Http,
    /// Descriptor digest/size/URL validation and post-upload epoch verification.
    Verify,
}

/// Terminal disposition of one attachment upload attempt or pre-upload failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttachmentUploadStatus {
    Succeeded,
    Failed,
}

/// Settlement disposition of one attachment download or acquisition attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttachmentDownloadStatus {
    /// Downloaded, authenticated, decrypted, and retained (or reused from a retained copy).
    Completed,
    /// Failed retryably: either scheduled or requeued for an automatic
    /// background retry (including a delayed trusted-copy check) or returned as
    /// a retry-eligible failure on an interactive request so the caller may
    /// retry.
    RetryableFailure,
    /// Failed permanently; no automatic retry will be scheduled.
    TerminalFailure,
    /// Parked without an automatic retry timer (by local capacity, size policy,
    /// trusted-host policy, or permission pause), or refused by policy on an
    /// interactive request.
    Blocked,
}

/// Closed failure vocabulary for attachment uploads and downloads.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttachmentFailureCategory {
    Validation,
    Crypto,
    Staging,
    StorageFull,
    /// Local filesystem or OS I/O error (for example a failed free-space probe
    /// or local checkpoint/staging read/seek failure), distinct from measured
    /// disk exhaustion (`StorageFull`) and verified mismatch (`IntegrityMismatch`).
    LocalIo,
    PolicyBlocked,
    AuthSigning,
    Dns,
    Connect,
    Timeout,
    RateLimited,
    ClientRejected,
    ServerError,
    Redirect,
    InvalidResponse,
    IntegrityMismatch,
    StaleEpoch,
    Cancelled,
    Other,
}

/// Coarse HTTP response status class (`1xx`..=`5xx`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum HttpStatusClass {
    #[serde(rename = "1xx")]
    Status1xx,
    #[serde(rename = "2xx")]
    Status2xx,
    #[serde(rename = "3xx")]
    Status3xx,
    #[serde(rename = "4xx")]
    Status4xx,
    #[serde(rename = "5xx")]
    Status5xx,
}

impl HttpStatusClass {
    /// Maps a standard HTTP status code into its coarse status class.
    pub const fn from_status(status: u16) -> Option<Self> {
        match status {
            100..=199 => Some(Self::Status1xx),
            200..=299 => Some(Self::Status2xx),
            300..=399 => Some(Self::Status3xx),
            400..=499 => Some(Self::Status4xx),
            500..=599 => Some(Self::Status5xx),
            _ => None,
        }
    }
}

/// Coarse encrypted-payload size bucket, avoiding exact-size fingerprinting.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AttachmentByteSizeBucket {
    #[serde(rename = "unknown")]
    Unknown,
    #[serde(rename = "under_64_kib")]
    Under64Kib,
    #[serde(rename = "from_64_to_256_kib")]
    From64To256Kib,
    #[serde(rename = "from_256_kib_to_1_mib")]
    From256KibTo1Mib,
    #[serde(rename = "from_1_to_4_mib")]
    From1To4Mib,
    #[serde(rename = "from_4_to_16_mib")]
    From4To16Mib,
    #[serde(rename = "from_16_to_64_mib")]
    From16To64Mib,
    #[serde(rename = "over_64_mib")]
    Over64Mib,
}

impl AttachmentByteSizeBucket {
    /// Classifies an attachment byte length into a coarse bucket.
    pub const fn from_bytes(bytes: u64) -> Self {
        const KIB: u64 = 1024;
        const MIB: u64 = 1024 * KIB;
        if bytes < 64 * KIB {
            Self::Under64Kib
        } else if bytes < 256 * KIB {
            Self::From64To256Kib
        } else if bytes < MIB {
            Self::From256KibTo1Mib
        } else if bytes < 4 * MIB {
            Self::From1To4Mib
        } else if bytes < 16 * MIB {
            Self::From4To16Mib
        } else if bytes < 64 * MIB {
            Self::From16To64Mib
        } else {
            Self::Over64Mib
        }
    }

    /// Classifies an optional byte length, returning [`Self::Unknown`] when absent.
    pub const fn from_opt_bytes(bytes: Option<u64>) -> Self {
        match bytes {
            Some(bytes) => Self::from_bytes(bytes),
            None => Self::Unknown,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::tests::{V5_SCHEMA, V5_VALIDATOR, assert_enum_catalog, v5_recorder};
    use crate::audit::{AuditEventKind, AuditRecord, ForensicRecorder};
    use crate::v5;

    #[test]
    fn v5_schema_tracks_attachment_enum_catalogs() {
        use AttachmentUploadStage as Stage;
        let stages = [Stage::Encrypt, Stage::Auth, Stage::Http, Stage::Verify];
        for stage in stages {
            match stage {
                Stage::Encrypt | Stage::Auth | Stage::Http | Stage::Verify => {}
            }
        }
        assert_enum_catalog(&V5_SCHEMA, "Operational_attachmentUploadStage", &stages);

        use AttachmentUploadStatus as UpStatus;
        let upload_statuses = [UpStatus::Succeeded, UpStatus::Failed];
        for status in upload_statuses {
            match status {
                UpStatus::Succeeded | UpStatus::Failed => {}
            }
        }
        assert_enum_catalog(
            &V5_SCHEMA,
            "Operational_attachmentUploadStatus",
            &upload_statuses,
        );

        use AttachmentDownloadStatus as DownStatus;
        let download_statuses = [
            DownStatus::Completed,
            DownStatus::RetryableFailure,
            DownStatus::TerminalFailure,
            DownStatus::Blocked,
        ];
        for status in download_statuses {
            match status {
                DownStatus::Completed
                | DownStatus::RetryableFailure
                | DownStatus::TerminalFailure
                | DownStatus::Blocked => {}
            }
        }
        assert_enum_catalog(
            &V5_SCHEMA,
            "Operational_attachmentDownloadStatus",
            &download_statuses,
        );

        use AttachmentFailureCategory as Cat;
        let categories = [
            Cat::Validation,
            Cat::Crypto,
            Cat::Staging,
            Cat::StorageFull,
            Cat::LocalIo,
            Cat::PolicyBlocked,
            Cat::AuthSigning,
            Cat::Dns,
            Cat::Connect,
            Cat::Timeout,
            Cat::RateLimited,
            Cat::ClientRejected,
            Cat::ServerError,
            Cat::Redirect,
            Cat::InvalidResponse,
            Cat::IntegrityMismatch,
            Cat::StaleEpoch,
            Cat::Cancelled,
            Cat::Other,
        ];
        for cat in categories {
            match cat {
                Cat::Validation
                | Cat::Crypto
                | Cat::Staging
                | Cat::StorageFull
                | Cat::LocalIo
                | Cat::PolicyBlocked
                | Cat::AuthSigning
                | Cat::Dns
                | Cat::Connect
                | Cat::Timeout
                | Cat::RateLimited
                | Cat::ClientRejected
                | Cat::ServerError
                | Cat::Redirect
                | Cat::InvalidResponse
                | Cat::IntegrityMismatch
                | Cat::StaleEpoch
                | Cat::Cancelled
                | Cat::Other => {}
            }
        }
        assert_enum_catalog(
            &V5_SCHEMA,
            "Operational_attachmentFailureCategory",
            &categories,
        );

        use HttpStatusClass as Status;
        let classes = [
            Status::Status1xx,
            Status::Status2xx,
            Status::Status3xx,
            Status::Status4xx,
            Status::Status5xx,
        ];
        for class in classes {
            match class {
                Status::Status1xx
                | Status::Status2xx
                | Status::Status3xx
                | Status::Status4xx
                | Status::Status5xx => {}
            }
        }
        assert_enum_catalog(&V5_SCHEMA, "Operational_httpStatusClass", &classes);

        use AttachmentByteSizeBucket as Bucket;
        let buckets = [
            Bucket::Unknown,
            Bucket::Under64Kib,
            Bucket::From64To256Kib,
            Bucket::From256KibTo1Mib,
            Bucket::From1To4Mib,
            Bucket::From4To16Mib,
            Bucket::From16To64Mib,
            Bucket::Over64Mib,
        ];
        for bucket in buckets {
            match bucket {
                Bucket::Unknown
                | Bucket::Under64Kib
                | Bucket::From64To256Kib
                | Bucket::From256KibTo1Mib
                | Bucket::From1To4Mib
                | Bucket::From4To16Mib
                | Bucket::From16To64Mib
                | Bucket::Over64Mib => {}
            }
        }
        assert_enum_catalog(&V5_SCHEMA, "Operational_attachmentByteSizeBucket", &buckets);
    }

    #[test]
    fn byte_size_bucket_and_http_status_class_boundaries() {
        assert_eq!(HttpStatusClass::from_status(99), None);
        assert_eq!(
            HttpStatusClass::from_status(200),
            Some(HttpStatusClass::Status2xx)
        );
        assert_eq!(
            HttpStatusClass::from_status(404),
            Some(HttpStatusClass::Status4xx)
        );
        assert_eq!(
            HttpStatusClass::from_status(503),
            Some(HttpStatusClass::Status5xx)
        );
        assert_eq!(HttpStatusClass::from_status(600), None);

        assert_eq!(
            AttachmentByteSizeBucket::from_opt_bytes(None),
            AttachmentByteSizeBucket::Unknown
        );
        assert_eq!(
            AttachmentByteSizeBucket::from_bytes(0),
            AttachmentByteSizeBucket::Under64Kib
        );
        assert_eq!(
            AttachmentByteSizeBucket::from_bytes(64 * 1024),
            AttachmentByteSizeBucket::From64To256Kib
        );
        assert_eq!(
            AttachmentByteSizeBucket::from_bytes(64 * 1024 * 1024),
            AttachmentByteSizeBucket::Over64Mib
        );
    }

    #[test]
    fn strict_writer_hashes_blossom_endpoints_and_refuses_inconsistent_rows() {
        let (_dir, path, recorder) = v5_recorder();
        let raw_url = "https://blossom.secret.example/";
        let group = Some("ab".repeat(16));

        // Valid upload success & download failure.
        recorder.record(AuditRecord::new(
            group.clone(),
            AuditEventKind::AttachmentUploadOutcome {
                endpoint_url: Some(raw_url.to_owned()),
                stage: AttachmentUploadStage::Verify,
                outcome: AttachmentUploadStatus::Succeeded,
                failure_category: None,
                http_status_class: Some(HttpStatusClass::Status2xx),
                byte_size_bucket: AttachmentByteSizeBucket::From64To256Kib,
                duration_ms: 42,
            },
        ));
        recorder.record(AuditRecord::new(
            group.clone(),
            AuditEventKind::AttachmentDownloadOutcome {
                endpoint_url: Some(raw_url.to_owned()),
                outcome: AttachmentDownloadStatus::RetryableFailure,
                failure_category: Some(AttachmentFailureCategory::ServerError),
                http_status_class: Some(HttpStatusClass::Status5xx),
                retry_count: 1,
                duration_ms: 85,
            },
        ));

        // Refused inconsistent rows:
        // 1. Succeeded upload with failure_category.
        recorder.record(AuditRecord::new(
            group.clone(),
            AuditEventKind::AttachmentUploadOutcome {
                endpoint_url: Some(raw_url.to_owned()),
                stage: AttachmentUploadStage::Verify,
                outcome: AttachmentUploadStatus::Succeeded,
                failure_category: Some(AttachmentFailureCategory::Other),
                http_status_class: Some(HttpStatusClass::Status2xx),
                byte_size_bucket: AttachmentByteSizeBucket::Under64Kib,
                duration_ms: 1,
            },
        ));
        // 2. Failed upload without failure_category.
        recorder.record(AuditRecord::new(
            group.clone(),
            AuditEventKind::AttachmentUploadOutcome {
                endpoint_url: Some(raw_url.to_owned()),
                stage: AttachmentUploadStage::Http,
                outcome: AttachmentUploadStatus::Failed,
                failure_category: None,
                http_status_class: Some(HttpStatusClass::Status5xx),
                byte_size_bucket: AttachmentByteSizeBucket::Under64Kib,
                duration_ms: 1,
            },
        ));
        // 3. Encrypt stage carrying http_status_class or endpoint_url.
        recorder.record(AuditRecord::new(
            group.clone(),
            AuditEventKind::AttachmentUploadOutcome {
                endpoint_url: Some(raw_url.to_owned()),
                stage: AttachmentUploadStage::Encrypt,
                outcome: AttachmentUploadStatus::Failed,
                failure_category: Some(AttachmentFailureCategory::Crypto),
                http_status_class: None,
                byte_size_bucket: AttachmentByteSizeBucket::Under64Kib,
                duration_ms: 1,
            },
        ));
        // 4. Completed download with failure_category.
        recorder.record(AuditRecord::new(
            group,
            AuditEventKind::AttachmentDownloadOutcome {
                endpoint_url: Some(raw_url.to_owned()),
                outcome: AttachmentDownloadStatus::Completed,
                failure_category: Some(AttachmentFailureCategory::Timeout),
                http_status_class: Some(HttpStatusClass::Status2xx),
                retry_count: 0,
                duration_ms: 5,
            },
        ));

        let written = std::fs::read_to_string(&path).unwrap();
        let rows = written
            .lines()
            .filter(|line| {
                line.contains("attachment_upload_outcome")
                    || line.contains("attachment_download_outcome")
            })
            .collect::<Vec<_>>();
        assert_eq!(rows.len(), 2, "only consistent rows are written: {rows:#?}");
        let expected_endpoint = v5::EndpointRef::from_normalized_url(raw_url).unwrap();
        for row in rows {
            assert!(!row.contains("https://"), "raw URL must not reach v5");
            assert!(
                !row.contains("endpoint_url"),
                "raw URL field must be renamed"
            );
            let value: serde_json::Value = serde_json::from_str(row).unwrap();
            assert_eq!(
                value["event"]["endpoint_ref"].as_str().unwrap(),
                expected_endpoint.as_str()
            );
            assert!(V5_VALIDATOR.is_valid(&value));
            let decoded = v5::Record::from_json(row.as_bytes()).unwrap();
            assert_eq!(
                v5::Record::from_json(&decoded.to_json().unwrap()).unwrap(),
                decoded
            );
        }
        assert!(recorder.health_snapshot().serialization_failures >= 4);
    }
}
