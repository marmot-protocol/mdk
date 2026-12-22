use super::rows::{
    GroupStateCheckpoint, OpenMlsValueSnapshot, OrderedMessage, OrderedQueuedOutbound, Snapshot,
};
use crate::base::codec::{SensitiveBytes, serialize_sensitive};
use crate::protocol::storage::record_codec::{
    Decoder, MAX_FIELD_LEN, MAX_LIST_ITEMS, decode_group_binary, encode_group, serialization,
    write_quic_varint,
};
use crate::{deserialize, i64_to_u64, message_state_from_i64, message_state_to_i64, serialize};
use cgka_traits::message::MessageRecord;
use cgka_traits::storage::StorageResult;
use cgka_traits::types::{EpochId, GroupId, MessageId};
use serde::de::DeserializeOwned;

const SNAPSHOT_MAGIC: &[u8; 4] = b"MDKS";
const SNAPSHOT_VERSION_V2: u16 = 2;
const SNAPSHOT_VERSION: u16 = 3;

// Borrow captured state so checkpoint encoding copies each OpenMLS value only
// into the final zeroizing envelope, never into an intermediate Snapshot.
struct SnapshotRef<'a> {
    group: &'a cgka_traits::group::Group,
    messages: Option<&'a [OrderedMessage]>,
    queued_outbound: Option<&'a [OrderedQueuedOutbound]>,
    convergence_policy: Option<&'a [u8]>,
    validated_tree_marker: Option<&'a [u8]>,
    openmls_values: &'a [OpenMlsValueSnapshot],
}

pub(super) fn encode(snapshot: &Snapshot) -> StorageResult<SensitiveBytes> {
    encode_ref(&SnapshotRef {
        group: &snapshot.group,
        messages: snapshot.messages.as_deref(),
        queued_outbound: snapshot.queued_outbound.as_deref(),
        convergence_policy: snapshot.convergence_policy.as_deref(),
        validated_tree_marker: snapshot.validated_tree_marker.as_deref(),
        openmls_values: &snapshot.openmls_values,
    })
}

fn encode_ref(snapshot: &SnapshotRef<'_>) -> StorageResult<SensitiveBytes> {
    let prepared = PreparedSnapshot::new(snapshot)?;
    let lengths = snapshot_encoded_len(snapshot, &prepared)?;
    let mut encoder = Encoder::new(lengths.total);
    encoder.bytes(SNAPSHOT_MAGIC)?;
    encoder.u16(SNAPSHOT_VERSION)?;
    encoder.var(prepared.group.as_slice())?;
    encoder.option_list_with_len(
        snapshot.messages,
        lengths.messages_body,
        |message, index, encoder| {
            encoder.u64(i64_to_u64(message.insert_order)?)?;
            encode_message(
                &message.record,
                prepared.message_deferred[index].as_deref(),
                encoder,
            )
        },
    )?;
    encoder.option_list_with_len(
        snapshot.queued_outbound,
        lengths.queued_body,
        |queued, index, encoder| {
            encoder.u64(i64_to_u64(queued.insert_order)?)?;
            encoder.var(prepared.queued[index].as_slice())
        },
    )?;
    // Retired member-capability list: always an empty body.
    encoder.var(&[])?;
    encoder.option_bytes(snapshot.convergence_policy)?;
    encoder.option_bytes(snapshot.validated_tree_marker)?;
    encoder.list_with_len(
        snapshot.openmls_values,
        lengths.openmls_body,
        |value, _, encoder| {
            encoder.var(&value.label)?;
            encoder.var(&value.storage_key)?;
            encoder.var(&value.group_key)?;
            encoder.var(value.value.as_slice())
        },
    )?;
    encoder.finish()
}

pub(super) fn decode(bytes: &[u8]) -> StorageResult<Snapshot> {
    if !bytes.starts_with(SNAPSHOT_MAGIC) {
        return deserialize(bytes);
    }
    let mut decoder = Decoder::new(bytes);
    decoder.expect(SNAPSHOT_MAGIC, "snapshot magic")?;
    let version = decoder.u16("snapshot version")?;
    let group = match version {
        SNAPSHOT_VERSION_V2 => decoder.json("group")?,
        SNAPSHOT_VERSION => decode_group_binary(decoder.var("group")?)?,
        _ => {
            return Err(serialization(format!(
                "unsupported group snapshot version {version}"
            )));
        }
    };
    let messages = decoder.option_list("messages", |decoder| {
        let insert_order = decoder.i64_from_u64("message insert order")?;
        let id = MessageId::new(decoder.var("message id")?.to_vec());
        let group_id = GroupId::new(decoder.var("message group id")?.to_vec());
        let epoch = EpochId(decoder.u64("message epoch")?);
        let state = message_state_from_i64(i64::from(decoder.u8("message state")?))?;
        let payload = decoder.var("message payload")?.to_vec();
        let deferred_peel = decoder.option_json("deferred peel")?;
        Ok(OrderedMessage {
            insert_order,
            record: MessageRecord {
                id,
                group_id,
                epoch,
                state,
                payload,
                deferred_peel,
            },
        })
    })?;
    let queued_outbound = decoder.option_list("queued outbound", |decoder| {
        Ok(OrderedQueuedOutbound {
            insert_order: decoder.i64_from_u64("queued insert order")?,
            record: decoder.json("queued outbound record")?,
        })
    })?;
    // Snapshots written before the member-capability cache was retired carry
    // its rows here; the engine now reads capabilities from the tree.
    decoder.var("retired member capabilities")?;
    let convergence_policy = decoder.option_bytes("convergence policy")?;
    let validated_tree_marker = decoder.option_bytes("validated tree marker")?;
    let openmls_values = decoder.list("OpenMLS values", |decoder| {
        Ok(OpenMlsValueSnapshot {
            label: decoder.var("OpenMLS label")?.to_vec(),
            storage_key: decoder.var("OpenMLS storage key")?.to_vec(),
            group_key: decoder.var("OpenMLS group key")?.to_vec(),
            value: SensitiveBytes::new(decoder.var("OpenMLS value")?.to_vec()),
        })
    })?;
    decoder.finish("group snapshot")?;
    Ok(Snapshot {
        group,
        messages,
        queued_outbound,
        convergence_policy,
        validated_tree_marker,
        openmls_values,
    })
}

pub(super) fn encode_checkpoint(
    checkpoint: &GroupStateCheckpoint,
) -> StorageResult<SensitiveBytes> {
    encode_ref(&SnapshotRef {
        group: &checkpoint.group,
        messages: None,
        queued_outbound: None,
        convergence_policy: None,
        validated_tree_marker: checkpoint.validated_tree_marker.as_deref(),
        openmls_values: &checkpoint.openmls_values,
    })
}

pub(super) fn decode_checkpoint(bytes: &[u8]) -> StorageResult<GroupStateCheckpoint> {
    if !bytes.starts_with(SNAPSHOT_MAGIC) {
        return deserialize(bytes);
    }
    let snapshot = decode(bytes)?;
    if snapshot.messages.is_some()
        || snapshot.queued_outbound.is_some()
        || snapshot.convergence_policy.is_some()
    {
        return Err(serialization(
            "group-state checkpoint contains rollback-only fields",
        ));
    }
    Ok(GroupStateCheckpoint {
        group: snapshot.group,
        validated_tree_marker: snapshot.validated_tree_marker,
        openmls_values: snapshot.openmls_values,
    })
}

struct PreparedSnapshot {
    group: SensitiveBytes,
    message_deferred: Vec<Option<Vec<u8>>>,
    queued: Vec<SensitiveBytes>,
}

impl PreparedSnapshot {
    fn new(snapshot: &SnapshotRef<'_>) -> StorageResult<Self> {
        Ok(Self {
            group: encode_group(snapshot.group)?,
            message_deferred: snapshot
                .messages
                .unwrap_or_default()
                .iter()
                .map(|message| {
                    message
                        .record
                        .deferred_peel
                        .as_ref()
                        .map(serialize)
                        .transpose()
                })
                .collect::<StorageResult<Vec<_>>>()?,
            queued: snapshot
                .queued_outbound
                .unwrap_or_default()
                .iter()
                .map(|queued| serialize_sensitive(&queued.record))
                .collect::<StorageResult<Vec<_>>>()?,
        })
    }
}

fn encode_message(
    message: &MessageRecord,
    deferred: Option<&[u8]>,
    encoder: &mut Encoder,
) -> StorageResult<()> {
    encoder.var(message.id.as_slice())?;
    encoder.var(message.group_id.as_slice())?;
    encoder.u64(message.epoch.0)?;
    encoder.u8(u8::try_from(message_state_to_i64(message.state))
        .map_err(|_| serialization("message state does not fit the snapshot encoding"))?)?;
    encoder.var(&message.payload)?;
    encoder.option_bytes(deferred)
}

struct SnapshotEncodedLengths {
    total: usize,
    messages_body: Option<usize>,
    queued_body: Option<usize>,
    openmls_body: usize,
}

// Compute the complete length and per-list body lengths so encoding writes
// directly into one exact-capacity zeroizing envelope without intermediate
// list buffers.
fn snapshot_encoded_len(
    snapshot: &SnapshotRef<'_>,
    prepared: &PreparedSnapshot,
) -> StorageResult<SnapshotEncodedLengths> {
    let mut len = SNAPSHOT_MAGIC.len() + 2 + var_len(prepared.group.len())?;
    len = checked_add(len, 1)?;
    let messages_body = if let Some(messages) = &snapshot.messages {
        let mut body = 0;
        for (index, message) in messages.iter().enumerate() {
            body = checked_add(body, 8)?;
            body = checked_add(
                body,
                message_encoded_len(&message.record, prepared.message_deferred[index].as_deref())?,
            )?;
        }
        len = checked_add(len, var_len(body)?)?;
        Some(body)
    } else {
        None
    };
    len = checked_add(len, 1)?;
    let queued_body = if let Some(queued) = &snapshot.queued_outbound {
        let mut body = 0;
        for (index, _) in queued.iter().enumerate() {
            body = checked_add(body, 8)?;
            body = checked_add(body, var_len(prepared.queued[index].len())?)?;
        }
        len = checked_add(len, var_len(body)?)?;
        Some(body)
    } else {
        None
    };
    len = checked_add(len, var_len(0)?)?;
    len = checked_add(len, option_len(snapshot.convergence_policy)?)?;
    len = checked_add(len, option_len(snapshot.validated_tree_marker)?)?;
    let mut openmls_body = 0;
    for value in snapshot.openmls_values {
        for field_len in [
            value.label.len(),
            value.storage_key.len(),
            value.group_key.len(),
            value.value.as_slice().len(),
        ] {
            openmls_body = checked_add(openmls_body, var_len(field_len)?)?;
        }
    }
    let total = checked_add(len, var_len(openmls_body)?)?;
    Ok(SnapshotEncodedLengths {
        total,
        messages_body,
        queued_body,
        openmls_body,
    })
}

fn message_encoded_len(message: &MessageRecord, deferred: Option<&[u8]>) -> StorageResult<usize> {
    let mut len = var_len(message.id.as_slice().len())?;
    len = checked_add(len, var_len(message.group_id.as_slice().len())?)?;
    len = checked_add(len, 8 + 1)?;
    len = checked_add(len, var_len(message.payload.len())?)?;
    checked_add(len, option_len(deferred)?)
}

fn option_len(value: Option<&[u8]>) -> StorageResult<usize> {
    match value {
        None => Ok(1),
        Some(value) => checked_add(1, var_len(value.len())?),
    }
}

fn var_len(len: usize) -> StorageResult<usize> {
    if len > MAX_FIELD_LEN {
        return Err(serialization("snapshot field exceeds format limit"));
    }
    checked_add(quic_len(len)?, len)
}

fn quic_len(value: usize) -> StorageResult<usize> {
    match value {
        0..=63 => Ok(1),
        64..=16_383 => Ok(2),
        16_384..=1_073_741_823 => Ok(4),
        _ if value <= MAX_FIELD_LEN => Ok(8),
        _ => Err(serialization("snapshot length exceeds format limit")),
    }
}

fn checked_add(left: usize, right: usize) -> StorageResult<usize> {
    left.checked_add(right)
        .ok_or_else(|| serialization("snapshot encoded length overflow"))
}

struct Encoder {
    out: SensitiveBytes,
    expected_len: usize,
}

impl Encoder {
    fn new(expected_len: usize) -> Self {
        Self {
            out: SensitiveBytes::with_capacity(expected_len),
            expected_len,
        }
    }

    fn bytes(&mut self, bytes: &[u8]) -> StorageResult<()> {
        self.out.extend_exact(bytes)
    }

    fn u8(&mut self, value: u8) -> StorageResult<()> {
        self.bytes(&[value])
    }

    fn u16(&mut self, value: u16) -> StorageResult<()> {
        self.bytes(&value.to_be_bytes())
    }

    fn u64(&mut self, value: u64) -> StorageResult<()> {
        self.bytes(&value.to_be_bytes())
    }

    fn var(&mut self, bytes: &[u8]) -> StorageResult<()> {
        if bytes.len() > MAX_FIELD_LEN {
            return Err(serialization("snapshot field exceeds format limit"));
        }
        write_quic_varint(bytes.len(), |prefix| self.bytes(prefix))?;
        self.bytes(bytes)
    }

    fn option_bytes(&mut self, bytes: Option<&[u8]>) -> StorageResult<()> {
        match bytes {
            None => self.u8(0),
            Some(bytes) => {
                self.u8(1)?;
                self.var(bytes)
            }
        }
    }

    fn list_with_len<T>(
        &mut self,
        values: &[T],
        body_len: usize,
        mut encode: impl FnMut(&T, usize, &mut Encoder) -> StorageResult<()>,
    ) -> StorageResult<()> {
        if values.len() > MAX_LIST_ITEMS {
            return Err(serialization("snapshot list exceeds item limit"));
        }
        if body_len > MAX_FIELD_LEN {
            return Err(serialization("snapshot field exceeds format limit"));
        }
        write_quic_varint(body_len, |prefix| self.bytes(prefix))?;
        let body_start = self.out.len();
        for (index, value) in values.iter().enumerate() {
            encode(value, index, self)?;
        }
        let written = self.out.len() - body_start;
        if written != body_len {
            return Err(serialization(format!(
                "snapshot list length mismatch: expected {body_len}, wrote {written}"
            )));
        }
        Ok(())
    }

    fn option_list_with_len<T>(
        &mut self,
        values: Option<&[T]>,
        body_len: Option<usize>,
        encode: impl FnMut(&T, usize, &mut Encoder) -> StorageResult<()>,
    ) -> StorageResult<()> {
        match (values, body_len) {
            (None, None) => self.u8(0),
            (Some(values), Some(body_len)) => {
                self.u8(1)?;
                self.list_with_len(values, body_len, encode)
            }
            _ => Err(serialization("snapshot optional list length mismatch")),
        }
    }

    fn finish(self) -> StorageResult<SensitiveBytes> {
        if self.out.len() != self.expected_len || self.out.capacity() != self.expected_len {
            return Err(serialization(format!(
                "snapshot length mismatch: expected {}, wrote {}",
                self.expected_len,
                self.out.len()
            )));
        }
        Ok(self.out)
    }
}

impl Decoder<'_> {
    fn i64_from_u64(&mut self, label: &str) -> StorageResult<i64> {
        i64::try_from(self.u64(label)?)
            .map_err(|_| serialization(format!("{label} exceeds SQLite integer range")))
    }

    fn json<T: DeserializeOwned>(&mut self, label: &str) -> StorageResult<T> {
        deserialize(self.var(label)?)
    }

    fn option_bytes(&mut self, label: &str) -> StorageResult<Option<Vec<u8>>> {
        match self.u8("option discriminant")? {
            0 => Ok(None),
            1 => Ok(Some(self.var(label)?.to_vec())),
            value => Err(serialization(format!(
                "invalid option discriminant {value}"
            ))),
        }
    }

    fn option_json<T: DeserializeOwned>(&mut self, label: &str) -> StorageResult<Option<T>> {
        self.option_bytes(label)?
            .as_deref()
            .map(deserialize)
            .transpose()
    }

    fn option_list<T>(
        &mut self,
        label: &str,
        decode: impl FnMut(&mut Decoder<'_>) -> StorageResult<T>,
    ) -> StorageResult<Option<Vec<T>>> {
        match self.u8("option discriminant")? {
            0 => Ok(None),
            1 => self.list(label, decode).map(Some),
            value => Err(serialization(format!(
                "invalid option discriminant {value}"
            ))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::base::test_support::{gid, sample_group};
    use cgka_traits::storage::StorageError;

    const STATE_SCOPED_V2: &str = "4d444b530002410f7b226964223a5b312c312c312c315d2c226e616d65223a2273616d706c65222c226465736372697074696f6e223a2264657363222c2265706f6368223a302c226d656d62657273223a5b5d2c2272657175697265645f6361706162696c6974696573223a7b2270726f706f73616c73223a5b5d2c22657874656e73696f6e73223a5b5d2c226170705f636f6d706f6e656e7473223a7b22696473223a5b5d7d7d2c2270726f746f636f6c5f70726f66696c65223a226c6567616379222c2272656d6f766564223a66616c73652c22756e7265636f76657261626c65223a66616c73652c226a6f696e5f65706f6368223a302c226c6f63616c5f636f70795f696e7374616c6c5f65706f6368223a307d000000000000";

    #[test]
    fn state_scoped_v2_golden_bytes_still_decode_and_v3_uses_binary_group() {
        let snapshot = Snapshot {
            group: sample_group(gid(1), 0, 0),
            messages: None,
            queued_outbound: None,
            convergence_policy: None,
            validated_tree_marker: None,
            openmls_values: Vec::new(),
        };
        let legacy_v2 = hex::decode(STATE_SCOPED_V2).unwrap();
        let decoded_v2 = decode(&legacy_v2).unwrap();
        assert_eq!(decoded_v2.group, snapshot.group);
        assert!(decoded_v2.messages.is_none());
        assert!(decoded_v2.queued_outbound.is_none());
        assert!(decoded_v2.openmls_values.is_empty());

        let encoded = encode(&snapshot).unwrap();
        let expected_v3_hex = "4d444b53000340404d444b4752000104010101010673616d706c65046465736300000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000";
        assert_eq!(hex::encode(encoded.as_slice()), expected_v3_hex);
        assert!(
            encoded.as_slice().len() < legacy_v2.len(),
            "v3 binary group snapshot ({}) should be smaller than v2 JSON group ({})",
            encoded.as_slice().len(),
            legacy_v2.len()
        );
        let decoded_v3 = decode(&hex::decode(expected_v3_hex).unwrap()).unwrap();
        assert_eq!(decoded_v3.group, snapshot.group);
        assert!(decoded_v3.messages.is_none());
        assert!(decoded_v3.queued_outbound.is_none());
        assert!(decoded_v3.openmls_values.is_empty());
    }

    #[test]
    fn v2_snapshot_with_retired_member_capabilities_still_decodes() {
        let snapshot = Snapshot {
            group: sample_group(gid(1), 0, 0),
            messages: None,
            queued_outbound: None,
            convergence_policy: None,
            validated_tree_marker: Some(b"marker".to_vec()),
            openmls_values: Vec::new(),
        };
        let encoded = encode(&snapshot).unwrap();
        // Splice in one row of the retired member-capability list, as a
        // snapshot captured before its removal carries it: the body sits
        // after the two empty option lists and before the convergence policy.
        let var = |bytes: &[u8], out: &mut Vec<u8>| {
            cgka_traits::app_components::encode_quic_varint(bytes.len() as u64, out).unwrap();
            out.extend_from_slice(bytes);
        };
        let mut caps_body = Vec::new();
        var(&[7; 32], &mut caps_body);
        var(
            br#"{"proposals":[10],"extensions":[],"app_components":{"ids":[]}}"#,
            &mut caps_body,
        );
        let mut old_field = Vec::new();
        var(&caps_body, &mut old_field);
        let v2 = hex::decode(STATE_SCOPED_V2).unwrap();
        assert_eq!(&v2[..6], b"MDKS\x00\x02");
        let v2_prefix = v2.strip_suffix(&[0; 4]).unwrap();
        let v3_prefix = encoded
            .as_slice()
            .strip_suffix(b"\x00\x00\x01\x06marker\x00")
            .unwrap();
        for prefix in [v2_prefix, v3_prefix] {
            assert!(prefix.ends_with(&[0, 0]));
            let legacy = [prefix, &old_field, b"\x00\x01\x06marker\x00"].concat();
            let decoded = decode(&legacy).unwrap();
            assert_eq!(decoded.group, snapshot.group);
            assert_eq!(
                decoded.validated_tree_marker,
                snapshot.validated_tree_marker
            );
            assert_eq!(
                encode(&decoded).unwrap().as_slice(),
                encoded.as_slice(),
                "re-encoding drops the retired rows"
            );
            let checkpoint = decode_checkpoint(&legacy).unwrap();
            assert_eq!(
                checkpoint.validated_tree_marker,
                snapshot.validated_tree_marker
            );
            assert_eq!(checkpoint.group, snapshot.group);
        }
    }

    /// A stored snapshot that is cut short, has bytes left over or carries a
    /// bad option tag must fail to decode rather than restore something else,
    /// and a rollback snapshot must not pass as a group-state checkpoint.
    #[test]
    fn damaged_snapshot_bytes_fail_to_decode() {
        let mut snapshot = Snapshot {
            group: sample_group(gid(1), 0, 0),
            messages: None,
            queued_outbound: None,
            convergence_policy: None,
            validated_tree_marker: None,
            openmls_values: Vec::new(),
        };
        // The group, then six one-byte fields: the message and queued option
        // tags, the retired list, the policy and marker option tags, the
        // values list. The offsets below count back from the end.
        let good = encode(&snapshot).unwrap().as_slice().to_vec();
        let mut layout = [SNAPSHOT_MAGIC.as_slice(), &SNAPSHOT_VERSION.to_be_bytes()].concat();
        let group = encode_group(&snapshot.group).unwrap();
        cgka_traits::app_components::encode_quic_varint(group.len() as u64, &mut layout).unwrap();
        layout.extend_from_slice(group.as_slice());
        layout.extend_from_slice(&[0; 6]);
        assert_eq!(good, layout, "tail layout moved");
        let at = |offset: usize, tag: u8| {
            let mut bytes = good.clone();
            let index = bytes.len() - offset;
            bytes[index] = tag;
            bytes
        };
        let cases = [
            (
                [good.as_slice(), &[0]].concat(),
                "group snapshot has trailing bytes",
            ),
            (
                good[..good.len() - 2].to_vec(),
                "truncated option discriminant",
            ),
            (at(3, 2), "invalid option discriminant 2"),
            (at(6, 2), "invalid option discriminant 2"),
        ];
        for (bytes, expected) in cases {
            let error = decode(&bytes).err();
            assert!(
                matches!(&error, Some(StorageError::Serialization(message)) if message == expected),
                "{expected}: {error:?}"
            );
        }

        snapshot.messages = Some(Vec::new());
        let error = decode_checkpoint(encode(&snapshot).unwrap().as_slice()).err();
        assert!(
            matches!(&error, Some(StorageError::Serialization(message))
                if message == "group-state checkpoint contains rollback-only fields"),
            "{error:?}"
        );
    }

    #[test]
    fn direct_list_encoding_roundtrips_populated_snapshot_and_rejects_body_mismatch() {
        use crate::base::test_support::{mid, sample_message, sample_queued_intent};

        let group_id = gid(9);
        let mut message = sample_message(mid(1), group_id.clone(), 5);
        message.payload = vec![0x5a; 200];
        let snapshot = Snapshot {
            group: sample_group(group_id.clone(), 5, 3),
            messages: Some(vec![OrderedMessage {
                insert_order: 11,
                record: message,
            }]),
            queued_outbound: Some(vec![OrderedQueuedOutbound {
                insert_order: 22,
                record: sample_queued_intent(mid(7), group_id),
            }]),
            convergence_policy: Some(b"policy".to_vec()),
            validated_tree_marker: Some(b"marker".to_vec()),
            openmls_values: vec![
                OpenMlsValueSnapshot {
                    label: b"Tree".to_vec(),
                    storage_key: vec![0x01; 24],
                    group_key: vec![0x02; 16],
                    value: SensitiveBytes::new(vec![0x33; 17_000]),
                },
                OpenMlsValueSnapshot {
                    label: b"GroupContext".to_vec(),
                    storage_key: vec![0x03; 24],
                    group_key: vec![0x02; 16],
                    value: SensitiveBytes::new(vec![0x44; 128]),
                },
            ],
        };

        let encoded = encode(&snapshot).unwrap();
        assert_eq!(encoded.capacity(), encoded.len());
        let decoded = decode(encoded.as_slice()).unwrap();
        assert_eq!(decoded.group, snapshot.group);
        assert_eq!(
            decoded.messages.as_ref().map(Vec::len),
            snapshot.messages.as_ref().map(Vec::len)
        );
        assert_eq!(
            decoded.queued_outbound.as_ref().map(Vec::len),
            snapshot.queued_outbound.as_ref().map(Vec::len)
        );
        assert_eq!(decoded.convergence_policy, snapshot.convergence_policy);
        assert_eq!(
            decoded.validated_tree_marker,
            snapshot.validated_tree_marker
        );
        assert_eq!(decoded.openmls_values.len(), snapshot.openmls_values.len());
        for (actual, expected) in decoded.openmls_values.iter().zip(&snapshot.openmls_values) {
            assert_eq!(actual.label, expected.label);
            assert_eq!(actual.storage_key, expected.storage_key);
            assert_eq!(actual.group_key, expected.group_key);
            assert_eq!(actual.value.as_slice(), expected.value.as_slice());
        }

        // Fail closed when a caller passes a body length that disagrees with
        // the bytes actually encoded into the list.
        let mut bad_encoder = Encoder::new(32);
        let mismatch = bad_encoder.list_with_len(&[1u8], 4, |byte, _, enc| enc.u8(*byte));
        assert!(matches!(
            mismatch,
            Err(StorageError::Serialization(ref message))
                if message == "snapshot list length mismatch: expected 4, wrote 1"
        ));
    }
}
