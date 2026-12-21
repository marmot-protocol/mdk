//! Active opt-in v5 forensic record contract. New app audit sessions record
//! typed lifecycle, app, Welcome and operational events here; historical v4 files remain
//! readable but are never delivered.
mod operational;
mod primitives;
mod strict_json;
mod types;
mod validation;
pub use operational::{OperationalEvent, group_ref_from_legacy_hex};
pub use primitives::*;
pub use types::*;

pub const SCHEMA_VERSION: &str = "marmot-forensics-audit/v5";
pub const MAX_BODY_BYTES: usize = 65_535;
pub const MAX_ENDPOINTS: usize = 16;
pub const MAX_MEMBERS: usize = 64;
pub const JSON_SCHEMA: &str = include_str!("../../schema/audit-log-event.v5.schema.json");

/// Safe categorical error: never includes supplied JSON, identifiers or free-form values.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContractError(&'static str);
impl ContractError {
    pub(crate) fn rule(message: &'static str) -> Self {
        Self(message)
    }
}
impl std::fmt::Display for ContractError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}
impl std::error::Error for ContractError {}

/// Counts compact UTF-8 JSON bytes without allocating a throwaway output buffer.
struct CountingWriter {
    written: usize,
}

impl std::io::Write for CountingWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.written = self.written.saturating_add(buf.len());
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Validated, immutable record. Keep original input bytes for replay; decoding is not
/// permission to re-serialize existing records into a different original body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record(RecordFields);
impl Record {
    pub fn new(fields: RecordFields) -> Result<Self, ContractError> {
        validation::validate(&fields)?;
        let mut counter = CountingWriter { written: 0 };
        serde_json::to_writer(&mut counter, &fields)
            .map_err(|_| ContractError::rule("record serialization failed"))?;
        if counter.written > MAX_BODY_BYTES {
            return Err(ContractError::rule("record exceeds body limit"));
        }
        Ok(Self(fields))
    }

    /// Validate and encode a record in one serialization pass for the recorder hot path.
    pub(crate) fn encode_validated(fields: RecordFields) -> Result<Vec<u8>, ContractError> {
        validation::validate(&fields)?;
        Self(fields).to_json()
    }
    pub fn fields(&self) -> &RecordFields {
        &self.0
    }
    /// Decode one JSON body (no trailing JSONL newline). Reject duplicate keys before
    /// tagged-enum buffering, which can otherwise discard duplicate discriminators.
    pub fn from_json(body: &[u8]) -> Result<Self, ContractError> {
        if body.is_empty()
            || body.len() > MAX_BODY_BYTES
            || body.contains(&b'\n')
            || body.contains(&b'\r')
        {
            return Err(ContractError::rule("invalid body framing or size"));
        }
        let value = strict_json::parse(body)?;
        let fields = serde_json::from_value(value.clone())
            .map_err(|_| ContractError::rule("invalid v5 record shape or scalar"))?;
        // Serde accepts enum indexes and object-form unit variants that the
        // wire schema rejects. Compare parsed values, not original JSON text:
        // key order, whitespace and equivalent string escapes remain valid.
        let encoded = serde_json::to_value(&fields)
            .map_err(|_| ContractError::rule("record serialization failed"))?;
        if encoded != value {
            return Err(ContractError::rule("invalid v5 record shape or scalar"));
        }
        Self::new(fields)
    }
    /// Compact UTF-8 JSON body, excluding the JSONL newline.
    pub fn to_json(&self) -> Result<Vec<u8>, ContractError> {
        let body = serde_json::to_vec(&self.0)
            .map_err(|_| ContractError::rule("record serialization failed"))?;
        if body.len() > MAX_BODY_BYTES {
            return Err(ContractError::rule("record exceeds body limit"));
        }
        Ok(body)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::{AuditEventKind, AuditRecord};

    fn sample_fields(event: Event) -> RecordFields {
        RecordFields {
            schema_version: SchemaVersion::V5,
            source_ref: SourceRef::try_from("0123456789abcdef0123456789abcdef".to_owned()).unwrap(),
            session_id: SessionId::try_from("fedcba9876543210fedcba9876543210".to_owned()).unwrap(),
            seq: 1u64.into(),
            wall_time_ms: 1_700_000_000_000i64.into(),
            mono_us: 42u64.into(),
            producer: Producer {
                mdk_revision: Some(
                    Revision::try_from("0123456789abcdef0123456789abcdef01234567".to_owned())
                        .unwrap(),
                ),
                build_profile: BuildProfile::Release,
                platform: Platform::Ios,
                host_build: None,
            },
            group_ref: None,
            event,
        }
    }

    #[test]
    fn encode_validated_matches_record_new_then_to_json() {
        let hex32 = "0123456789abcdef0123456789abcdef";
        let hex64 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let events = [
            Event::RecordingSessionStopped(RecordingSessionStopped {
                reason: RecordingStopReason::CleanRuntimeShutdown,
            }),
            Event::WelcomeObserved(WelcomeObserved {
                receive_id: LocalId::try_from(hex32.to_owned()).unwrap(),
                outer_event_ref: NostrEventRef::try_from(hex64.to_owned()).unwrap(),
                acquisition: Acquisition::Live,
                endpoint_ref: Some(EndpointRef::try_from(hex64.to_owned()).unwrap()),
                fetch_id: None,
            }),
            Event::Operational(Box::new(OperationalEvent::from_audit(AuditRecord::new(
                None,
                AuditEventKind::SendEntry {
                    intent_kind: "application".to_owned(),
                },
            )))),
        ];
        for event in events {
            let fields = sample_fields(event);
            let direct = Record::encode_validated(fields.clone()).unwrap();
            let two_step = Record::new(fields).unwrap().to_json().unwrap();
            assert_eq!(direct, two_step);
            assert_eq!(
                Record::from_json(&direct).unwrap().to_json().unwrap(),
                direct
            );
        }
    }

    #[test]
    fn encode_validated_and_record_new_reject_invalid_and_oversize_identically() {
        let mut bad_seq = sample_fields(Event::RecordingSessionStopped(RecordingSessionStopped {
            reason: RecordingStopReason::CleanRuntimeShutdown,
        }));
        bad_seq.seq = 0u64.into();
        assert_eq!(
            Record::encode_validated(bad_seq.clone()),
            Err(ContractError::rule("sequence must be positive"))
        );
        assert_eq!(
            Record::new(bad_seq),
            Err(ContractError::rule("sequence must be positive"))
        );

        let oversize = sample_fields(Event::Operational(Box::new(OperationalEvent::from_audit(
            AuditRecord::new(
                None,
                AuditEventKind::ConvergenceDecision {
                    current_tip_epoch: 1,
                    max_rewind_commits: 4,
                    candidates: Vec::new(),
                    decisive_rule: None,
                    selected_branch_id: Some("branch-selected".to_owned()),
                    selected_fork_epoch: None,
                    selected_tip_epoch: None,
                    losing_branch_ids: (0..1200).map(|i| format!("branch-{i}")).collect(),
                    error_kinds: Vec::new(),
                },
            ),
        ))));
        assert_eq!(
            Record::encode_validated(oversize.clone()),
            Err(ContractError::rule("record exceeds body limit"))
        );
        assert_eq!(
            Record::new(oversize),
            Err(ContractError::rule("record exceeds body limit"))
        );
    }
}
