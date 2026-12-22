//! Version-prefixed binary storage codecs for `cgka_groups` (`MDKGR` v1) and
//! `cgka_transport_fanout` (`MDKTF` v1), following the MDK binary grammar in
//! `docs/marmot-architecture/storage-format-v2.md`.
//!
//! Legacy `serde_json` blobs (which never start with the `MDK*` magic prefix)
//! continue to decode transparently on read, while new writes emit the compact
//! binary envelope so raw byte vectors (`Member::credential`, PQ Welcome
//! payloads, ReInit ratchet trees, etc.) are stored as length-prefixed bytes
//! instead of JSON decimal integer arrays. Tagged blobs with unknown versions
//! or corrupt bodies fail closed and never fall back to JSON.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write as _;

use cgka_traits::app_components::AppComponentSet;
use cgka_traits::capabilities::GroupCapabilities;
use cgka_traits::group::{
    AcceptedReInitWelcome, DeviceRosterDeparture, DeviceRosterDepartureCause, DisbandTombstone,
    Group, GroupReInitLineage, Member, ProtocolProfile, ReInitOldLeafKey, ReInitTombstone,
    ReceivedReInitOffer, RedactedSecretBlob, StagedReInitCreatorOffer,
};
use cgka_traits::maintenance::{
    DurableTransportFanout, TransportFanoutAttemptState, TransportFanoutTarget,
};
use cgka_traits::storage::{StorageError, StorageResult};
use cgka_traits::transport::{Timestamp, TransportEnvelope, TransportMessage, TransportSource};
use cgka_traits::transport_adapter::{TransportEndpoint, TransportPublishTarget};
use cgka_traits::types::{EpochId, GroupId, MemberId, MessageId};

use crate::base::codec::SensitiveBytes;
use crate::deserialize;

pub(crate) const GROUP_MAGIC: &[u8; 5] = b"MDKGR";
pub(crate) const GROUP_VERSION: u16 = 1;

pub(crate) const TRANSPORT_FANOUT_MAGIC: &[u8; 5] = b"MDKTF";
pub(crate) const TRANSPORT_FANOUT_VERSION: u16 = 1;

pub(super) const MAX_FIELD_LEN: usize = 1 << 30;
pub(super) const MAX_LIST_ITEMS: usize = 1 << 20;

/// Write a canonical RFC 9000 QUIC varint directly from stack bytes without
/// allocating a temporary `Vec`.
pub(super) fn write_quic_varint(
    value: usize,
    mut write: impl FnMut(&[u8]) -> StorageResult<()>,
) -> StorageResult<()> {
    let value = u64::try_from(value).map_err(|_| serialization("encoded length exceeds u64"))?;
    if value > cgka_traits::app_components::MAX_QUIC_VARINT {
        return Err(serialization("encoded length exceeds QUIC varint limit"));
    }
    if value < 64 {
        write(&[value as u8])
    } else if value < 16_384 {
        write(&(0x4000 | value as u16).to_be_bytes())
    } else if value < 1_073_741_824 {
        write(&(0x8000_0000 | value as u32).to_be_bytes())
    } else {
        write(&(0xC000_0000_0000_0000 | value).to_be_bytes())
    }
}

/// Encode a `Group` record in `MDKGR` v1 binary form inside a zeroizing buffer
/// (a `ReInitTombstone` may carry `openmls_reinit_info` secret material).
pub(crate) fn encode_group(group: &Group) -> StorageResult<SensitiveBytes> {
    let mut enc = SensitiveEncoder::new();
    enc.bytes(GROUP_MAGIC)?;
    enc.u16(GROUP_VERSION)?;
    encode_group_body(group, &mut enc)?;
    Ok(enc.finish())
}

/// Decode a `Group` record from `MDKGR` v1 binary form or legacy JSON.
///
/// Blobs beginning with `MDKGR` never fall back to JSON on error.
pub(crate) fn decode_group(bytes: &[u8]) -> StorageResult<Group> {
    if !bytes.starts_with(GROUP_MAGIC) {
        return deserialize(bytes);
    }
    decode_group_binary(bytes)
}

/// Decode a `Group` record strictly as `MDKGR` v1 binary (no JSON fallback).
pub(crate) fn decode_group_binary(bytes: &[u8]) -> StorageResult<Group> {
    let mut dec = Decoder::new(bytes);
    dec.expect(GROUP_MAGIC, "group magic")?;
    let version = dec.u16("group version")?;
    if version != GROUP_VERSION {
        return Err(serialization(format!(
            "unsupported group record version {version}"
        )));
    }
    let group = decode_group_body(&mut dec)?;
    dec.finish("group record")?;
    Ok(group)
}

/// Encode a `DurableTransportFanout` record in `MDKTF` v1 binary form.
pub(crate) fn encode_transport_fanout(record: &DurableTransportFanout) -> StorageResult<Vec<u8>> {
    encode_transport_fanout_with_payload(record, false)
}

/// Encode a `DurableTransportFanout` with its heavy `exact_message.payload`
/// cleared and `pow_message` omitted, preserving every delivery metadata field.
pub(crate) fn encode_compacted_transport_fanout(
    record: &DurableTransportFanout,
) -> StorageResult<Vec<u8>> {
    encode_transport_fanout_with_payload(record, true)
}

/// Decode a `DurableTransportFanout` from `MDKTF` v1 binary form or legacy JSON.
///
/// Blobs beginning with `MDKTF` never fall back to JSON on error.
pub(crate) fn decode_transport_fanout(bytes: &[u8]) -> StorageResult<DurableTransportFanout> {
    if !bytes.starts_with(TRANSPORT_FANOUT_MAGIC) {
        return deserialize(bytes);
    }
    let mut dec = Decoder::new(bytes);
    dec.expect(TRANSPORT_FANOUT_MAGIC, "transport fanout magic")?;
    let version = dec.u16("transport fanout version")?;
    if version != TRANSPORT_FANOUT_VERSION {
        return Err(serialization(format!(
            "unsupported transport fanout version {version}"
        )));
    }
    let record = decode_transport_fanout_body(&mut dec)?;
    dec.finish("transport fanout")?;
    Ok(record)
}

fn encode_group_body(group: &Group, enc: &mut SensitiveEncoder) -> StorageResult<()> {
    let Group {
        id,
        name,
        description,
        epoch,
        members,
        required_capabilities,
        protocol_profile,
        removed,
        unrecoverable,
        disbanded,
        join_epoch,
        local_copy_install_epoch,
        self_removed_sibling_slots,
        local_copy_welcome_created_at,
        local_copy_welcome_created_at_is_lower_bound,
        device_roster_departures,
        leaf_incarnations,
        reinit_offers,
        reinitialized,
        reinit_origin,
    } = group;

    enc.var(id.as_slice())?;
    enc.str(name)?;
    enc.str(description)?;
    enc.u64(epoch.0)?;
    enc.list(members, encode_member)?;
    encode_group_capabilities(required_capabilities, enc)?;
    enc.u8(match protocol_profile {
        ProtocolProfile::Legacy => 0,
        ProtocolProfile::Current => 1,
    })?;
    enc.bool(*removed)?;
    enc.bool(*unrecoverable)?;
    enc.option(disbanded.as_ref(), encode_disband_tombstone)?;
    enc.u64(join_epoch.0)?;
    enc.u64(local_copy_install_epoch.0)?;
    enc.iter_list(
        self_removed_sibling_slots.len(),
        self_removed_sibling_slots.iter(),
        |slot, body| body.bytes(slot),
    )?;
    enc.option(local_copy_welcome_created_at.as_ref(), |ts, body| {
        body.u64(ts.0)
    })?;
    enc.bool(*local_copy_welcome_created_at_is_lower_bound)?;
    enc.list(device_roster_departures, encode_device_roster_departure)?;
    enc.iter_list(
        leaf_incarnations.len(),
        leaf_incarnations.iter(),
        |(leaf, ep), body| {
            body.u32(*leaf)?;
            body.u64(ep.0)
        },
    )?;
    enc.list(reinit_offers, encode_received_reinit_offer)?;
    enc.option(reinitialized.as_ref(), encode_reinit_tombstone)?;
    enc.option(reinit_origin.as_ref(), encode_group_reinit_lineage)?;
    Ok(())
}

fn encode_member(member: &Member, enc: &mut SensitiveEncoder) -> StorageResult<()> {
    let Member { id, credential } = member;
    enc.var(id.as_slice())?;
    enc.var(credential)
}

fn encode_group_capabilities(
    caps: &GroupCapabilities,
    enc: &mut SensitiveEncoder,
) -> StorageResult<()> {
    let GroupCapabilities {
        proposals,
        extensions,
        app_components,
    } = caps;
    let AppComponentSet { ids } = app_components;
    enc.iter_list(proposals.len(), proposals.iter(), |v, body| body.u16(*v))?;
    enc.iter_list(extensions.len(), extensions.iter(), |v, body| body.u16(*v))?;
    enc.iter_list(ids.len(), ids.iter(), |v, body| body.u16(*v))
}

fn encode_disband_tombstone(
    tombstone: &DisbandTombstone,
    enc: &mut SensitiveEncoder,
) -> StorageResult<()> {
    let DisbandTombstone {
        epoch,
        actor,
        origin_commit_id,
        commit_digest,
        local_was_committer_leaf,
        former_members,
        announced,
    } = tombstone;
    enc.u64(epoch.0)?;
    enc.var(actor.as_slice())?;
    enc.option(origin_commit_id.as_ref(), |id, body| {
        body.var(id.as_slice())
    })?;
    enc.bytes(commit_digest)?;
    enc.bool(*local_was_committer_leaf)?;
    enc.list(former_members, encode_member)?;
    enc.bool(*announced)
}

fn encode_device_roster_departure(
    dep: &DeviceRosterDeparture,
    enc: &mut SensitiveEncoder,
) -> StorageResult<()> {
    let DeviceRosterDeparture {
        label,
        slot,
        tag_signature_key,
        linked_at,
        entry_rename_id,
        source_epoch,
        commit_id,
        cause,
    } = dep;
    enc.str(label)?;
    enc.bytes(slot)?;
    enc.option(tag_signature_key.as_deref(), |key, body| body.var(key))?;
    enc.u64(*linked_at)?;
    enc.option(entry_rename_id.as_ref(), |id, body| body.bytes(id))?;
    enc.u64(source_epoch.0)?;
    enc.var(commit_id.as_slice())?;
    enc.u8(match cause {
        DeviceRosterDepartureCause::Moved => 0,
        DeviceRosterDepartureCause::Ordinary => 1,
    })
}

fn encode_received_reinit_offer(
    offer: &ReceivedReInitOffer,
    enc: &mut SensitiveEncoder,
) -> StorageResult<()> {
    let ReceivedReInitOffer {
        sender_leaf_index,
        account_identity,
        old_leaf_signature_key,
        target_ciphersuite,
        sending_epoch,
        created_at,
        key_package_ref,
        key_package_bytes,
        not_before,
        not_after,
    } = offer;
    enc.u32(*sender_leaf_index)?;
    enc.var(account_identity.as_slice())?;
    enc.var(old_leaf_signature_key)?;
    enc.u16(*target_ciphersuite)?;
    enc.u64(*sending_epoch)?;
    enc.u64(*created_at)?;
    enc.var(key_package_ref)?;
    enc.var(key_package_bytes)?;
    enc.u64(*not_before)?;
    enc.u64(*not_after)
}

fn encode_reinit_tombstone(
    tombstone: &ReInitTombstone,
    enc: &mut SensitiveEncoder,
) -> StorageResult<()> {
    let ReInitTombstone {
        old_group_epoch,
        old_ciphersuite,
        new_group_id,
        new_version,
        new_ciphersuite,
        new_extensions_tls,
        primary_creator,
        old_creator_leaf_index,
        primary_creator_signature_key,
        local_was_committer_leaf,
        old_leaf_keys,
        former_members,
        origin_commit_id,
        commit_digest,
        openmls_reinit_info,
        resumption_psk_erased,
        staged_creator_offers,
        settled_at,
        abandonment_deadline,
        dismissed,
        announced,
        accepted_reinit_welcomes,
    } = tombstone;
    enc.u64(old_group_epoch.0)?;
    enc.u16(*old_ciphersuite)?;
    enc.var(new_group_id.as_slice())?;
    enc.u16(*new_version)?;
    enc.u16(*new_ciphersuite)?;
    enc.var(new_extensions_tls)?;
    enc.var(primary_creator.as_slice())?;
    enc.u32(*old_creator_leaf_index)?;
    enc.var(primary_creator_signature_key)?;
    enc.bool(*local_was_committer_leaf)?;
    enc.list(old_leaf_keys, |entry, body| {
        let ReInitOldLeafKey {
            old_leaf_index,
            account_identity,
            old_leaf_signature_key,
        } = entry;
        body.u32(*old_leaf_index)?;
        body.var(account_identity.as_slice())?;
        body.var(old_leaf_signature_key)
    })?;
    enc.list(former_members, encode_member)?;
    enc.option(origin_commit_id.as_ref(), |id, body| {
        body.var(id.as_slice())
    })?;
    enc.bytes(commit_digest)?;
    enc.option(openmls_reinit_info.as_ref(), |blob, body| {
        body.var(blob.as_slice())
    })?;
    enc.bool(*resumption_psk_erased)?;
    enc.option(staged_creator_offers.as_deref(), |offers, body| {
        body.list(offers, |offer, item| {
            let StagedReInitCreatorOffer {
                old_leaf_index,
                account_identity,
                key_package_ref,
                key_package_bytes,
                not_after,
            } = offer;
            item.u32(*old_leaf_index)?;
            item.var(account_identity.as_slice())?;
            item.var(key_package_ref)?;
            item.var(key_package_bytes)?;
            item.u64(*not_after)
        })
    })?;
    enc.u64(*settled_at)?;
    enc.u64(*abandonment_deadline)?;
    enc.bool(*dismissed)?;
    enc.bool(*announced)?;
    enc.list(accepted_reinit_welcomes, |accepted, body| {
        let AcceptedReInitWelcome {
            new_group_id,
            welcome_digest,
        } = accepted;
        body.var(new_group_id.as_slice())?;
        body.bytes(welcome_digest)
    })
}

fn encode_group_reinit_lineage(
    lineage: &GroupReInitLineage,
    enc: &mut SensitiveEncoder,
) -> StorageResult<()> {
    let GroupReInitLineage {
        old_group_id,
        old_group_epoch,
        welcome_digest,
        epoch1_external_ratchet_tree,
        reinit_welcome_verified,
    } = lineage;
    enc.var(old_group_id.as_slice())?;
    enc.u64(old_group_epoch.0)?;
    enc.option(welcome_digest.as_ref(), |digest, body| body.bytes(digest))?;
    enc.option(epoch1_external_ratchet_tree.as_deref(), |tree, body| {
        body.var(tree)
    })?;
    enc.bool(*reinit_welcome_verified)
}

fn decode_group_body(dec: &mut Decoder<'_>) -> StorageResult<Group> {
    let id = GroupId::new(dec.var("group id")?.to_vec());
    let name = dec.str("group name")?;
    let description = dec.str("group description")?;
    let epoch = EpochId(dec.u64("group epoch")?);
    let members = dec.list("group members", decode_member)?;
    let required_capabilities = decode_group_capabilities(dec)?;
    let protocol_profile = match dec.u8("group protocol profile")? {
        0 => ProtocolProfile::Legacy,
        1 => ProtocolProfile::Current,
        tag => {
            return Err(serialization(format!(
                "invalid group protocol profile discriminant {tag}"
            )));
        }
    };
    let removed = dec.bool("group removed")?;
    let unrecoverable = dec.bool("group unrecoverable")?;
    let disbanded = dec.option("group disbanded", decode_disband_tombstone)?;
    let join_epoch = EpochId(dec.u64("group join epoch")?);
    let local_copy_install_epoch = EpochId(dec.u64("group local copy install epoch")?);
    let self_removed_sibling_slots: BTreeSet<[u8; 32]> = dec
        .list("self-removed sibling slots", |d| {
            d.fixed::<32>("sibling slot id")
        })?
        .into_iter()
        .collect();
    let local_copy_welcome_created_at = dec
        .option("local copy welcome created at", |d| {
            d.u64("welcome created at")
        })?
        .map(Timestamp);
    let local_copy_welcome_created_at_is_lower_bound =
        dec.bool("local copy welcome created at is lower bound")?;
    let device_roster_departures =
        dec.list("device roster departures", decode_device_roster_departure)?;
    let leaf_incarnations: BTreeMap<u32, EpochId> = dec
        .list("leaf incarnations", |d| {
            Ok((d.u32("leaf index")?, EpochId(d.u64("incarnation epoch")?)))
        })?
        .into_iter()
        .collect();
    let reinit_offers = dec.list("reinit offers", decode_received_reinit_offer)?;
    let reinitialized = dec.option("reinitialized tombstone", decode_reinit_tombstone)?;
    let reinit_origin = dec.option("reinit origin", decode_group_reinit_lineage)?;
    Ok(Group {
        id,
        name,
        description,
        epoch,
        members,
        required_capabilities,
        protocol_profile,
        removed,
        unrecoverable,
        disbanded,
        join_epoch,
        local_copy_install_epoch,
        self_removed_sibling_slots,
        local_copy_welcome_created_at,
        local_copy_welcome_created_at_is_lower_bound,
        device_roster_departures,
        leaf_incarnations,
        reinit_offers,
        reinitialized,
        reinit_origin,
    })
}

fn decode_member(dec: &mut Decoder<'_>) -> StorageResult<Member> {
    let id = MemberId::new(dec.var("member id")?.to_vec());
    let credential = dec.var("member credential")?.to_vec();
    Ok(Member { id, credential })
}

fn decode_group_capabilities(dec: &mut Decoder<'_>) -> StorageResult<GroupCapabilities> {
    let proposals = dec
        .list("capability proposals", |d| d.u16("proposal id"))?
        .into_iter()
        .collect();
    let extensions = dec
        .list("capability extensions", |d| d.u16("extension id"))?
        .into_iter()
        .collect();
    let ids = dec
        .list("capability app components", |d| d.u16("app component id"))?
        .into_iter()
        .collect();
    Ok(GroupCapabilities {
        proposals,
        extensions,
        app_components: AppComponentSet { ids },
    })
}

fn decode_disband_tombstone(dec: &mut Decoder<'_>) -> StorageResult<DisbandTombstone> {
    let epoch = EpochId(dec.u64("disband epoch")?);
    let actor = MemberId::new(dec.var("disband actor")?.to_vec());
    let origin_commit_id = dec.option("disband origin commit id", |d| {
        Ok(MessageId::new(d.var("origin commit id")?.to_vec()))
    })?;
    let commit_digest = dec.fixed::<32>("disband commit digest")?;
    let local_was_committer_leaf = dec.bool("disband local committer")?;
    let former_members = dec.list("disband former members", decode_member)?;
    let announced = dec.bool("disband announced")?;
    Ok(DisbandTombstone {
        epoch,
        actor,
        origin_commit_id,
        commit_digest,
        local_was_committer_leaf,
        former_members,
        announced,
    })
}

fn decode_device_roster_departure(dec: &mut Decoder<'_>) -> StorageResult<DeviceRosterDeparture> {
    let label = dec.str("departure label")?;
    let slot = dec.fixed::<32>("departure slot")?;
    let tag_signature_key = dec.option("departure tag signature key", |d| {
        Ok(d.var("tag signature key")?.to_vec())
    })?;
    let linked_at = dec.u64("departure linked at")?;
    let entry_rename_id = dec.option("departure entry rename id", |d| {
        d.fixed::<16>("entry rename id")
    })?;
    let source_epoch = EpochId(dec.u64("departure source epoch")?);
    let commit_id = MessageId::new(dec.var("departure commit id")?.to_vec());
    let cause = match dec.u8("departure cause")? {
        0 => DeviceRosterDepartureCause::Moved,
        1 => DeviceRosterDepartureCause::Ordinary,
        tag => {
            return Err(serialization(format!(
                "invalid device roster departure cause discriminant {tag}"
            )));
        }
    };
    Ok(DeviceRosterDeparture {
        label,
        slot,
        tag_signature_key,
        linked_at,
        entry_rename_id,
        source_epoch,
        commit_id,
        cause,
    })
}

fn decode_received_reinit_offer(dec: &mut Decoder<'_>) -> StorageResult<ReceivedReInitOffer> {
    Ok(ReceivedReInitOffer {
        sender_leaf_index: dec.u32("reinit offer sender leaf index")?,
        account_identity: MemberId::new(dec.var("reinit offer account identity")?.to_vec()),
        old_leaf_signature_key: dec.var("reinit offer old leaf signature key")?.to_vec(),
        target_ciphersuite: dec.u16("reinit offer target ciphersuite")?,
        sending_epoch: dec.u64("reinit offer sending epoch")?,
        created_at: dec.u64("reinit offer created at")?,
        key_package_ref: dec.var("reinit offer key package ref")?.to_vec(),
        key_package_bytes: dec.var("reinit offer key package bytes")?.to_vec(),
        not_before: dec.u64("reinit offer not before")?,
        not_after: dec.u64("reinit offer not after")?,
    })
}

fn decode_reinit_tombstone(dec: &mut Decoder<'_>) -> StorageResult<ReInitTombstone> {
    let old_group_epoch = EpochId(dec.u64("reinit old group epoch")?);
    let old_ciphersuite = dec.u16("reinit old ciphersuite")?;
    let new_group_id = GroupId::new(dec.var("reinit new group id")?.to_vec());
    let new_version = dec.u16("reinit new version")?;
    let new_ciphersuite = dec.u16("reinit new ciphersuite")?;
    let new_extensions_tls = dec.var("reinit new extensions tls")?.to_vec();
    let primary_creator = MemberId::new(dec.var("reinit primary creator")?.to_vec());
    let old_creator_leaf_index = dec.u32("reinit old creator leaf index")?;
    let primary_creator_signature_key = dec.var("reinit primary creator sig key")?.to_vec();
    let local_was_committer_leaf = dec.bool("reinit local committer")?;
    let old_leaf_keys = dec.list("reinit old leaf keys", |d| {
        Ok(ReInitOldLeafKey {
            old_leaf_index: d.u32("old leaf index")?,
            account_identity: MemberId::new(d.var("old leaf account identity")?.to_vec()),
            old_leaf_signature_key: d.var("old leaf signature key")?.to_vec(),
        })
    })?;
    let former_members = dec.list("reinit former members", decode_member)?;
    let origin_commit_id = dec.option("reinit origin commit id", |d| {
        Ok(MessageId::new(d.var("origin commit id")?.to_vec()))
    })?;
    let commit_digest = dec.fixed::<32>("reinit commit digest")?;
    let openmls_reinit_info = dec.option("reinit openmls info", |d| {
        Ok(RedactedSecretBlob::new(
            d.var("openmls reinit info")?.to_vec(),
        ))
    })?;
    let resumption_psk_erased = dec.bool("reinit resumption psk erased")?;
    let staged_creator_offers = dec.option("reinit staged creator offers", |d| {
        d.list("staged creator offers", |item| {
            Ok(StagedReInitCreatorOffer {
                old_leaf_index: item.u32("staged offer leaf index")?,
                account_identity: MemberId::new(item.var("staged offer account")?.to_vec()),
                key_package_ref: item.var("staged offer kp ref")?.to_vec(),
                key_package_bytes: item.var("staged offer kp bytes")?.to_vec(),
                not_after: item.u64("staged offer not after")?,
            })
        })
    })?;
    let settled_at = dec.u64("reinit settled at")?;
    let abandonment_deadline = dec.u64("reinit abandonment deadline")?;
    let dismissed = dec.bool("reinit dismissed")?;
    let announced = dec.bool("reinit announced")?;
    let accepted_reinit_welcomes = dec.list("reinit accepted welcomes", |d| {
        Ok(AcceptedReInitWelcome {
            new_group_id: GroupId::new(d.var("accepted welcome group id")?.to_vec()),
            welcome_digest: d.fixed::<32>("accepted welcome digest")?,
        })
    })?;
    Ok(ReInitTombstone {
        old_group_epoch,
        old_ciphersuite,
        new_group_id,
        new_version,
        new_ciphersuite,
        new_extensions_tls,
        primary_creator,
        old_creator_leaf_index,
        primary_creator_signature_key,
        local_was_committer_leaf,
        old_leaf_keys,
        former_members,
        origin_commit_id,
        commit_digest,
        openmls_reinit_info,
        resumption_psk_erased,
        staged_creator_offers,
        settled_at,
        abandonment_deadline,
        dismissed,
        announced,
        accepted_reinit_welcomes,
    })
}

fn decode_group_reinit_lineage(dec: &mut Decoder<'_>) -> StorageResult<GroupReInitLineage> {
    let old_group_id = GroupId::new(dec.var("lineage old group id")?.to_vec());
    let old_group_epoch = EpochId(dec.u64("lineage old group epoch")?);
    let welcome_digest = dec.option("lineage welcome digest", |d| {
        d.fixed::<32>("welcome digest")
    })?;
    let epoch1_external_ratchet_tree = dec.option("lineage epoch1 external ratchet tree", |d| {
        Ok(d.var("epoch1 external ratchet tree")?.to_vec())
    })?;
    let reinit_welcome_verified = dec.bool("lineage reinit welcome verified")?;
    Ok(GroupReInitLineage {
        old_group_id,
        old_group_epoch,
        welcome_digest,
        epoch1_external_ratchet_tree,
        reinit_welcome_verified,
    })
}

fn encode_transport_fanout_with_payload(
    record: &DurableTransportFanout,
    compact_payload: bool,
) -> StorageResult<Vec<u8>> {
    let DurableTransportFanout {
        id,
        group_id,
        evolution_id,
        exact_message,
        pow_message,
        target,
        targets,
        required_acks,
        evolution_confirmed,
        possible_exposure,
        created_at,
        bounded_until,
    } = record;

    let mut enc = SensitiveEncoder::new();
    enc.bytes(TRANSPORT_FANOUT_MAGIC)?;
    enc.u16(TRANSPORT_FANOUT_VERSION)?;
    enc.var(id.as_slice())?;
    enc.option(group_id.as_ref(), |g, body| body.var(g.as_slice()))?;
    enc.option(evolution_id.as_ref(), |e, body| body.var(e.as_slice()))?;
    encode_transport_message(exact_message, compact_payload, &mut enc)?;
    let pow = if compact_payload {
        None
    } else {
        pow_message.as_ref()
    };
    enc.option(pow, |msg, body| encode_transport_message(msg, false, body))?;
    encode_publish_target(target, &mut enc)?;
    enc.list(targets, encode_fanout_target)?;
    enc.u64(*required_acks as u64)?;
    enc.bool(*evolution_confirmed)?;
    enc.bool(*possible_exposure)?;
    enc.u64(created_at.0)?;
    enc.option(bounded_until.as_ref(), |ts, body| body.u64(ts.0))?;
    Ok(enc.finish_vec())
}

fn encode_transport_message(
    message: &TransportMessage,
    empty_payload: bool,
    enc: &mut SensitiveEncoder,
) -> StorageResult<()> {
    let TransportMessage {
        id,
        payload,
        timestamp,
        causal_deps,
        source,
        envelope,
    } = message;
    enc.var(id.as_slice())?;
    enc.var(if empty_payload { &[] } else { payload })?;
    enc.u64(timestamp.0)?;
    enc.list(causal_deps, |dep, body| body.var(dep.as_slice()))?;
    enc.str(&source.0)?;
    match envelope {
        TransportEnvelope::GroupMessage { transport_group_id } => {
            enc.u8(0)?;
            enc.var(transport_group_id)
        }
        TransportEnvelope::Welcome { recipient } => {
            enc.u8(1)?;
            enc.var(recipient.as_slice())
        }
    }
}

fn encode_publish_target(
    target: &TransportPublishTarget,
    enc: &mut SensitiveEncoder,
) -> StorageResult<()> {
    match target {
        TransportPublishTarget::Group {
            group_id,
            transport_group_id,
            endpoints,
        } => {
            enc.u8(0)?;
            enc.var(group_id.as_slice())?;
            enc.var(transport_group_id)?;
            enc.list(endpoints, |ep, body| body.str(&ep.0))
        }
        TransportPublishTarget::Inbox {
            recipient,
            endpoints,
        } => {
            enc.u8(1)?;
            enc.var(recipient.as_slice())?;
            enc.list(endpoints, |ep, body| body.str(&ep.0))
        }
    }
}

fn encode_fanout_target(
    target: &TransportFanoutTarget,
    enc: &mut SensitiveEncoder,
) -> StorageResult<()> {
    let TransportFanoutTarget {
        endpoint,
        state,
        attempt_count,
        last_attempt_at,
        failure_code,
    } = target;
    enc.str(&endpoint.0)?;
    enc.u8(match state {
        TransportFanoutAttemptState::Unattempted => 0,
        TransportFanoutAttemptState::Accepted => 1,
        TransportFanoutAttemptState::AttemptedFailed => 2,
        TransportFanoutAttemptState::PolicyProhibited => 3,
    })?;
    enc.u32(*attempt_count)?;
    enc.option(last_attempt_at.as_ref(), |ts, body| body.u64(ts.0))?;
    enc.option(failure_code.as_deref(), |code, body| body.str(code))
}

fn decode_transport_fanout_body(dec: &mut Decoder<'_>) -> StorageResult<DurableTransportFanout> {
    let id = MessageId::new(dec.var("fanout id")?.to_vec());
    let group_id = dec.option("fanout group id", |d| {
        Ok(GroupId::new(d.var("group id")?.to_vec()))
    })?;
    let evolution_id = dec.option("fanout evolution id", |d| {
        Ok(MessageId::new(d.var("evolution id")?.to_vec()))
    })?;
    let exact_message = decode_transport_message(dec)?;
    let pow_message = dec.option("fanout pow message", decode_transport_message)?;
    let target = decode_publish_target(dec)?;
    let targets = dec.list("fanout targets", decode_fanout_target)?;
    let required_acks = usize::try_from(dec.u64("fanout required acks")?)
        .map_err(|_| serialization("fanout required_acks exceeds usize"))?;
    let evolution_confirmed = dec.bool("fanout evolution confirmed")?;
    let possible_exposure = dec.bool("fanout possible exposure")?;
    let created_at = Timestamp(dec.u64("fanout created at")?);
    let bounded_until = dec
        .option("fanout bounded until", |d| d.u64("bounded until"))?
        .map(Timestamp);
    Ok(DurableTransportFanout {
        id,
        group_id,
        evolution_id,
        exact_message,
        pow_message,
        target,
        targets,
        required_acks,
        evolution_confirmed,
        possible_exposure,
        created_at,
        bounded_until,
    })
}

fn decode_transport_message(dec: &mut Decoder<'_>) -> StorageResult<TransportMessage> {
    let id = MessageId::new(dec.var("message id")?.to_vec());
    let payload = dec.var("message payload")?.to_vec();
    let timestamp = Timestamp(dec.u64("message timestamp")?);
    let causal_deps = dec.list("message causal deps", |d| {
        Ok(MessageId::new(d.var("causal dep")?.to_vec()))
    })?;
    let source = TransportSource(dec.str("message source")?);
    let envelope = match dec.u8("message envelope discriminant")? {
        0 => TransportEnvelope::GroupMessage {
            transport_group_id: dec.var("transport group id")?.to_vec(),
        },
        1 => TransportEnvelope::Welcome {
            recipient: MemberId::new(dec.var("welcome recipient")?.to_vec()),
        },
        tag => {
            return Err(serialization(format!(
                "invalid transport envelope discriminant {tag}"
            )));
        }
    };
    Ok(TransportMessage {
        id,
        payload,
        timestamp,
        causal_deps,
        source,
        envelope,
    })
}

fn decode_publish_target(dec: &mut Decoder<'_>) -> StorageResult<TransportPublishTarget> {
    match dec.u8("publish target discriminant")? {
        0 => Ok(TransportPublishTarget::Group {
            group_id: GroupId::new(dec.var("target group id")?.to_vec()),
            transport_group_id: dec.var("target transport group id")?.to_vec(),
            endpoints: dec.list("group target endpoints", |d| {
                Ok(TransportEndpoint(d.str("endpoint")?))
            })?,
        }),
        1 => Ok(TransportPublishTarget::Inbox {
            recipient: MemberId::new(dec.var("target recipient")?.to_vec()),
            endpoints: dec.list("inbox target endpoints", |d| {
                Ok(TransportEndpoint(d.str("endpoint")?))
            })?,
        }),
        tag => Err(serialization(format!(
            "invalid publish target discriminant {tag}"
        ))),
    }
}

fn decode_fanout_target(dec: &mut Decoder<'_>) -> StorageResult<TransportFanoutTarget> {
    let endpoint = TransportEndpoint(dec.str("target endpoint")?);
    let state = match dec.u8("target attempt state")? {
        0 => TransportFanoutAttemptState::Unattempted,
        1 => TransportFanoutAttemptState::Accepted,
        2 => TransportFanoutAttemptState::AttemptedFailed,
        3 => TransportFanoutAttemptState::PolicyProhibited,
        tag => {
            return Err(serialization(format!(
                "invalid transport fanout attempt state discriminant {tag}"
            )));
        }
    };
    let attempt_count = dec.u32("target attempt count")?;
    let last_attempt_at = dec
        .option("target last attempt at", |d| d.u64("last attempt at"))?
        .map(Timestamp);
    let failure_code = dec.option("target failure code", |d| d.str("failure code"))?;
    Ok(TransportFanoutTarget {
        endpoint,
        state,
        attempt_count,
        last_attempt_at,
        failure_code,
    })
}

struct SensitiveEncoder {
    out: SensitiveBytes,
}

impl SensitiveEncoder {
    fn new() -> Self {
        Self {
            out: SensitiveBytes::with_capacity(256),
        }
    }

    fn bytes(&mut self, bytes: &[u8]) -> StorageResult<()> {
        self.out
            .write_all(bytes)
            .map_err(|error| serialization(error.to_string()))
    }

    fn u8(&mut self, value: u8) -> StorageResult<()> {
        self.bytes(&[value])
    }

    fn bool(&mut self, value: bool) -> StorageResult<()> {
        self.u8(u8::from(value))
    }

    fn u16(&mut self, value: u16) -> StorageResult<()> {
        self.bytes(&value.to_be_bytes())
    }

    fn u32(&mut self, value: u32) -> StorageResult<()> {
        self.bytes(&value.to_be_bytes())
    }

    fn u64(&mut self, value: u64) -> StorageResult<()> {
        self.bytes(&value.to_be_bytes())
    }

    fn var(&mut self, bytes: &[u8]) -> StorageResult<()> {
        if bytes.len() > MAX_FIELD_LEN {
            return Err(serialization("encoded field exceeds format limit"));
        }
        write_quic_varint(bytes.len(), |prefix| self.bytes(prefix))?;
        self.bytes(bytes)
    }

    fn str(&mut self, value: &str) -> StorageResult<()> {
        self.var(value.as_bytes())
    }

    fn option<T: ?Sized>(
        &mut self,
        value: Option<&T>,
        encode: impl FnOnce(&T, &mut Self) -> StorageResult<()>,
    ) -> StorageResult<()> {
        match value {
            None => self.u8(0),
            Some(value) => {
                self.u8(1)?;
                encode(value, self)
            }
        }
    }

    fn list<T>(
        &mut self,
        values: &[T],
        encode: impl FnMut(&T, &mut Self) -> StorageResult<()>,
    ) -> StorageResult<()> {
        self.iter_list(values.len(), values.iter(), encode)
    }

    fn iter_list<T>(
        &mut self,
        len: usize,
        values: impl Iterator<Item = T>,
        mut encode: impl FnMut(T, &mut Self) -> StorageResult<()>,
    ) -> StorageResult<()> {
        if len > MAX_LIST_ITEMS {
            return Err(serialization("encoded list exceeds item limit"));
        }
        let mut body = Self::new();
        for value in values {
            encode(value, &mut body)?;
        }
        let body = body.finish();
        self.var(body.as_slice())
    }

    fn finish(self) -> SensitiveBytes {
        self.out
    }

    fn finish_vec(self) -> Vec<u8> {
        self.out.as_slice().to_vec()
    }
}

pub(super) struct Decoder<'a> {
    remaining: &'a [u8],
}

impl<'a> Decoder<'a> {
    pub(super) fn new(bytes: &'a [u8]) -> Self {
        Self { remaining: bytes }
    }

    pub(super) fn expect(&mut self, expected: &[u8], label: &str) -> StorageResult<()> {
        if !self.remaining.starts_with(expected) {
            return Err(serialization(format!("invalid {label}")));
        }
        self.remaining = &self.remaining[expected.len()..];
        Ok(())
    }

    fn take(&mut self, len: usize, label: &str) -> StorageResult<&'a [u8]> {
        if self.remaining.len() < len {
            return Err(serialization(format!("truncated {label}")));
        }
        let value = &self.remaining[..len];
        self.remaining = &self.remaining[len..];
        Ok(value)
    }

    pub(super) fn u8(&mut self, label: &str) -> StorageResult<u8> {
        Ok(self.take(1, label)?[0])
    }

    fn bool(&mut self, label: &str) -> StorageResult<bool> {
        match self.u8(label)? {
            0 => Ok(false),
            1 => Ok(true),
            value => Err(serialization(format!(
                "invalid boolean discriminant {value} for {label}"
            ))),
        }
    }

    fn fixed<const N: usize>(&mut self, label: &str) -> StorageResult<[u8; N]> {
        let mut bytes = [0; N];
        bytes.copy_from_slice(self.take(N, label)?);
        Ok(bytes)
    }

    pub(super) fn u16(&mut self, label: &str) -> StorageResult<u16> {
        Ok(u16::from_be_bytes(self.fixed(label)?))
    }

    fn u32(&mut self, label: &str) -> StorageResult<u32> {
        Ok(u32::from_be_bytes(self.fixed(label)?))
    }

    pub(super) fn u64(&mut self, label: &str) -> StorageResult<u64> {
        Ok(u64::from_be_bytes(self.fixed(label)?))
    }

    pub(super) fn var(&mut self, label: &str) -> StorageResult<&'a [u8]> {
        let (len, prefix_len) = cgka_traits::app_components::decode_quic_varint(self.remaining)
            .map_err(|error| serialization(format!("{label} length: {error}")))?;
        let len = usize::try_from(len).map_err(|_| serialization(format!("{label} too large")))?;
        if len > MAX_FIELD_LEN {
            return Err(serialization(format!("{label} exceeds format limit")));
        }
        self.take(prefix_len, label)?;
        self.take(len, label)
    }

    fn str(&mut self, label: &str) -> StorageResult<String> {
        let bytes = self.var(label)?;
        std::str::from_utf8(bytes)
            .map(ToOwned::to_owned)
            .map_err(|error| serialization(format!("invalid UTF-8 in {label}: {error}")))
    }

    fn option<T>(
        &mut self,
        label: &str,
        decode: impl FnOnce(&mut Self) -> StorageResult<T>,
    ) -> StorageResult<Option<T>> {
        match self.u8("option discriminant")? {
            0 => Ok(None),
            1 => decode(self).map(Some),
            value => Err(serialization(format!(
                "invalid option discriminant {value} for {label}"
            ))),
        }
    }

    pub(super) fn list<T>(
        &mut self,
        label: &str,
        mut decode: impl FnMut(&mut Decoder<'_>) -> StorageResult<T>,
    ) -> StorageResult<Vec<T>> {
        let body = self.var(label)?;
        let mut decoder = Decoder::new(body);
        let mut values = Vec::new();
        while !decoder.remaining.is_empty() {
            if values.len() == MAX_LIST_ITEMS {
                return Err(serialization(format!("{label} exceeds item limit")));
            }
            values.push(decode(&mut decoder)?);
        }
        Ok(values)
    }

    pub(super) fn finish(self, label: &str) -> StorageResult<()> {
        if self.remaining.is_empty() {
            Ok(())
        } else {
            Err(serialization(format!("{label} has trailing bytes")))
        }
    }
}

pub(super) fn serialization(message: impl Into<String>) -> StorageError {
    StorageError::Serialization(message.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use cgka_traits::capabilities::Capability;

    fn populated_pq_group(member_count: usize, credential_len: usize) -> Group {
        let members: Vec<Member> = (0..member_count)
            .map(|idx| {
                let mut id = vec![0x10; 32];
                id[0] = (idx & 0xff) as u8;
                id[1] = ((idx >> 8) & 0xff) as u8;
                let credential: Vec<u8> = (0..credential_len)
                    .map(|byte| ((idx.wrapping_mul(31) ^ byte.wrapping_mul(17)) & 0xff) as u8)
                    .collect();
                Member {
                    id: MemberId::new(id),
                    credential,
                }
            })
            .collect();
        let mut required_capabilities = GroupCapabilities::default();
        required_capabilities.insert(Capability::Proposal(10));
        required_capabilities.insert(Capability::Extension(0x8010));
        required_capabilities.insert(Capability::AppComponent(0x8011));
        let mut self_removed_sibling_slots = BTreeSet::new();
        self_removed_sibling_slots.insert([0x22; 32]);
        let mut leaf_incarnations = BTreeMap::new();
        leaf_incarnations.insert(0, EpochId(1));
        leaf_incarnations.insert(7, EpochId(5));
        Group {
            id: GroupId::new(vec![0xAB; 16]),
            name: "PQ Large Group".into(),
            description: "50-member post-quantum test group".into(),
            epoch: EpochId(16),
            members: members.clone(),
            required_capabilities,
            protocol_profile: ProtocolProfile::Current,
            removed: true,
            unrecoverable: true,
            disbanded: Some(DisbandTombstone {
                epoch: EpochId(16),
                actor: MemberId::new(vec![0x33; 32]),
                origin_commit_id: Some(MessageId::new(vec![0x44; 32])),
                commit_digest: [0x55; 32],
                local_was_committer_leaf: true,
                former_members: members[..2].to_vec(),
                announced: true,
            }),
            join_epoch: EpochId(2),
            local_copy_install_epoch: EpochId(4),
            self_removed_sibling_slots,
            local_copy_welcome_created_at: Some(Timestamp(1_800_000_000)),
            local_copy_welcome_created_at_is_lower_bound: true,
            device_roster_departures: vec![DeviceRosterDeparture {
                label: "phone".into(),
                slot: [0x66; 32],
                tag_signature_key: Some(vec![0x77; 1_312]),
                linked_at: 1_799_000_000,
                entry_rename_id: Some([0x88; 16]),
                source_epoch: EpochId(12),
                commit_id: MessageId::new(vec![0x99; 32]),
                cause: DeviceRosterDepartureCause::Moved,
            }],
            leaf_incarnations,
            reinit_offers: vec![ReceivedReInitOffer {
                sender_leaf_index: 3,
                account_identity: MemberId::new(vec![0xA1; 32]),
                old_leaf_signature_key: vec![0xA2; 1_312],
                target_ciphersuite: 0x0020,
                sending_epoch: 15,
                created_at: 1_800_000_123,
                key_package_ref: vec![0xA3; 48],
                key_package_bytes: vec![0xA4; 2_500],
                not_before: 1_799_000_000,
                not_after: 1_810_000_000,
            }],
            reinitialized: Some(ReInitTombstone {
                old_group_epoch: EpochId(16),
                old_ciphersuite: 0x0001,
                new_group_id: GroupId::new(vec![0xB1; 16]),
                new_version: 1,
                new_ciphersuite: 0x0020,
                new_extensions_tls: vec![0xB2; 96],
                primary_creator: MemberId::new(vec![0xB3; 32]),
                old_creator_leaf_index: 0,
                primary_creator_signature_key: vec![0xB4; 1_312],
                local_was_committer_leaf: false,
                old_leaf_keys: vec![ReInitOldLeafKey {
                    old_leaf_index: 1,
                    account_identity: MemberId::new(vec![0xB5; 32]),
                    old_leaf_signature_key: vec![0xB6; 1_312],
                }],
                former_members: members[..1].to_vec(),
                origin_commit_id: Some(MessageId::new(vec![0xB7; 32])),
                commit_digest: [0xB8; 32],
                openmls_reinit_info: Some(RedactedSecretBlob::new(vec![0xB9; 128])),
                resumption_psk_erased: false,
                staged_creator_offers: Some(vec![StagedReInitCreatorOffer {
                    old_leaf_index: 2,
                    account_identity: MemberId::new(vec![0xBA; 32]),
                    key_package_ref: vec![0xBB; 48],
                    key_package_bytes: vec![0xBC; 2_500],
                    not_after: 1_810_000_000,
                }]),
                settled_at: 1_800_000_500,
                abandonment_deadline: 1_800_600_500,
                dismissed: false,
                announced: true,
                accepted_reinit_welcomes: vec![AcceptedReInitWelcome {
                    new_group_id: GroupId::new(vec![0xBD; 16]),
                    welcome_digest: [0xBE; 32],
                }],
            }),
            reinit_origin: Some(GroupReInitLineage {
                old_group_id: GroupId::new(vec![0xC1; 16]),
                old_group_epoch: EpochId(9),
                welcome_digest: Some([0xC2; 32]),
                epoch1_external_ratchet_tree: Some(vec![0xC3; 4_096]),
                reinit_welcome_verified: true,
            }),
        }
    }

    fn pq_welcome_fanout(payload_len: usize, with_pow: bool) -> DurableTransportFanout {
        const BASE64_ALPHABET: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let recipient = MemberId::new(vec![0x7A; 32]);
        let payload: Vec<u8> = (0..payload_len)
            .map(|i| BASE64_ALPHABET[(i * 17) & 63])
            .collect();
        let make_msg = |id_byte: u8| TransportMessage {
            id: MessageId::new(vec![id_byte; 32]),
            payload: payload.clone(),
            timestamp: Timestamp(1_800_000_000),
            causal_deps: vec![MessageId::new(vec![0x11; 32])],
            source: TransportSource("marmot.transport.nostr".into()),
            envelope: TransportEnvelope::Welcome {
                recipient: recipient.clone(),
            },
        };
        DurableTransportFanout {
            id: MessageId::new(vec![0x01; 32]),
            group_id: None,
            evolution_id: None,
            exact_message: make_msg(0x01),
            pow_message: with_pow.then(|| make_msg(0x02)),
            target: TransportPublishTarget::Inbox {
                recipient,
                endpoints: vec![
                    TransportEndpoint("wss://inbox-a.example".into()),
                    TransportEndpoint("wss://inbox-b.example".into()),
                ],
            },
            targets: vec![
                TransportFanoutTarget {
                    endpoint: TransportEndpoint("wss://inbox-a.example".into()),
                    state: TransportFanoutAttemptState::Accepted,
                    attempt_count: 1,
                    last_attempt_at: Some(Timestamp(1_800_000_005)),
                    failure_code: None,
                },
                TransportFanoutTarget {
                    endpoint: TransportEndpoint("wss://inbox-b.example".into()),
                    state: TransportFanoutAttemptState::AttemptedFailed,
                    attempt_count: 2,
                    last_attempt_at: Some(Timestamp(1_800_000_010)),
                    failure_code: Some("timeout".into()),
                },
            ],
            required_acks: 1,
            evolution_confirmed: false,
            possible_exposure: true,
            created_at: Timestamp(1_800_000_000),
            bounded_until: Some(Timestamp(1_800_086_400)),
        }
    }

    #[test]
    fn group_binary_codec_round_trips_all_populated_fields_and_shrinks_pq_50_member_group() {
        let full = populated_pq_group(50, 1_350);
        let binary = encode_group(&full).unwrap();
        assert!(binary.as_slice().starts_with(b"MDKGR\0\x01"));
        assert_eq!(decode_group(binary.as_slice()).unwrap(), full);

        let legacy_json = serde_json::to_vec(&full).unwrap();
        assert_eq!(decode_group(&legacy_json).unwrap(), full);

        // Typical 50-member PQ live group (without tombstones/offers): 50 * ~1.35 KB credentials.
        let mut live = populated_pq_group(50, 1_350);
        live.disbanded = None;
        live.device_roster_departures.clear();
        live.reinit_offers.clear();
        live.reinitialized = None;
        live.reinit_origin = None;
        let live_json_len = serde_json::to_vec(&live).unwrap().len();
        let live_bin_len = encode_group(&live).unwrap().len();
        assert!(
            live_json_len >= live_bin_len * 3 + live_bin_len / 2,
            "expected >=3.5x reduction on 50-member PQ Group: json={live_json_len} bin={live_bin_len}"
        );
    }

    #[test]
    fn transport_fanout_binary_codec_shrinks_pq_welcome_and_decodes_legacy_json() {
        // Representative 50-member PQ Welcome (~600 KB UTF-8 JSON gift wrap event).
        let welcome = pq_welcome_fanout(600_000, false);
        let json_bytes = serde_json::to_vec(&welcome).unwrap();
        let bin_bytes = encode_transport_fanout(&welcome).unwrap();
        assert!(bin_bytes.starts_with(b"MDKTF\0\x01"));
        assert_eq!(decode_transport_fanout(&bin_bytes).unwrap(), welcome);
        assert_eq!(decode_transport_fanout(&json_bytes).unwrap(), welcome);
        assert!(
            json_bytes.len() * 10 >= bin_bytes.len() * 33,
            "expected >=3.3x reduction on base64 PQ Welcome fanout: json={} bin={}",
            json_bytes.len(),
            bin_bytes.len()
        );

        let compacted = encode_compacted_transport_fanout(&welcome).unwrap();
        assert!(
            compacted.len() < 512,
            "compacted fanout should retain tiny metadata only, got {} bytes",
            compacted.len()
        );
        let decoded_compacted = decode_transport_fanout(&compacted).unwrap();
        assert!(decoded_compacted.exact_message.payload.is_empty());
        assert!(decoded_compacted.pow_message.is_none());
        assert_eq!(decoded_compacted.targets, welcome.targets);
        assert_eq!(decoded_compacted.target, welcome.target);
        assert_eq!(decoded_compacted.exact_message.id, welcome.exact_message.id);
        assert_eq!(
            decoded_compacted.exact_message.envelope,
            welcome.exact_message.envelope
        );

        // Also cover pow_message + GroupMessage envelope + Group publish target.
        let with_pow = pq_welcome_fanout(2_048, true);
        assert_eq!(
            decode_transport_fanout(&encode_transport_fanout(&with_pow).unwrap()).unwrap(),
            with_pow
        );
        let group_fanout = DurableTransportFanout {
            id: MessageId::new(vec![0x55; 32]),
            group_id: Some(GroupId::new(vec![0x66; 16])),
            evolution_id: Some(MessageId::new(vec![0x77; 32])),
            exact_message: TransportMessage {
                id: MessageId::new(vec![0x55; 32]),
                payload: vec![0x88; 4_096],
                timestamp: Timestamp(1_800_000_000),
                causal_deps: Vec::new(),
                source: TransportSource("marmot.transport.nostr".into()),
                envelope: TransportEnvelope::GroupMessage {
                    transport_group_id: vec![0x99; 32],
                },
            },
            pow_message: None,
            target: TransportPublishTarget::Group {
                group_id: GroupId::new(vec![0x66; 16]),
                transport_group_id: vec![0x99; 32],
                endpoints: vec![TransportEndpoint("wss://group.example".into())],
            },
            targets: vec![TransportFanoutTarget {
                endpoint: TransportEndpoint("wss://group.example".into()),
                state: TransportFanoutAttemptState::PolicyProhibited,
                attempt_count: 1,
                last_attempt_at: None,
                failure_code: Some("oversized".into()),
            }],
            required_acks: 1,
            evolution_confirmed: true,
            possible_exposure: false,
            created_at: Timestamp(1_800_000_000),
            bounded_until: None,
        };
        assert_eq!(
            decode_transport_fanout(&encode_transport_fanout(&group_fanout).unwrap()).unwrap(),
            group_fanout
        );
    }

    #[test]
    fn group_and_fanout_decoders_reject_corrupt_truncated_trailing_and_oversized_envelopes() {
        let group = populated_pq_group(2, 64);
        let good_group = encode_group(&group).unwrap().as_slice().to_vec();

        // Unknown version fails closed (never falls back to JSON).
        let mut bad_ver = good_group.clone();
        bad_ver[5..7].copy_from_slice(&2_u16.to_be_bytes());
        assert!(matches!(
            decode_group(&bad_ver),
            Err(StorageError::Serialization(msg)) if msg == "unsupported group record version 2"
        ));

        // Truncated header & body.
        assert!(matches!(
            decode_group(&good_group[..6]),
            Err(StorageError::Serialization(msg)) if msg == "truncated group version"
        ));
        assert!(matches!(
            decode_group(&good_group[..good_group.len() - 1]),
            Err(StorageError::Serialization(msg)) if msg.contains("truncated")
        ));

        // Trailing bytes.
        let mut trailing = good_group.clone();
        trailing.push(0);
        assert!(matches!(
            decode_group(&trailing),
            Err(StorageError::Serialization(msg)) if msg == "group record has trailing bytes"
        ));

        // Oversized QUIC varint length (1 << 30 + 1) rejected without allocating.
        let mut huge_len = b"MDKGR\0\x01".to_vec();
        cgka_traits::app_components::encode_quic_varint((MAX_FIELD_LEN as u64) + 1, &mut huge_len)
            .unwrap();
        assert!(matches!(
            decode_group(&huge_len),
            Err(StorageError::Serialization(msg)) if msg == "group id exceeds format limit"
        ));

        // Invalid UTF-8 in group name.
        let mut bad_utf8 = b"MDKGR\0\x01".to_vec();
        bad_utf8.extend_from_slice(&[1, 0x01, 2, 0xff, 0xfe]);
        assert!(matches!(
            decode_group(&bad_utf8),
            Err(StorageError::Serialization(msg)) if msg.contains("invalid UTF-8 in group name")
        ));

        // Fanout corruption cases.
        let fanout = pq_welcome_fanout(64, false);
        let good_fanout = encode_transport_fanout(&fanout).unwrap();

        let mut bad_fanout_ver = good_fanout.clone();
        bad_fanout_ver[5..7].copy_from_slice(&9_u16.to_be_bytes());
        assert!(matches!(
            decode_transport_fanout(&bad_fanout_ver),
            Err(StorageError::Serialization(msg)) if msg == "unsupported transport fanout version 9"
        ));

        let mut trailing_fanout = good_fanout.clone();
        trailing_fanout.push(0x42);
        assert!(matches!(
            decode_transport_fanout(&trailing_fanout),
            Err(StorageError::Serialization(msg)) if msg == "transport fanout has trailing bytes"
        ));

        assert!(matches!(
            decode_transport_fanout(&good_fanout[..good_fanout.len() - 3]),
            Err(StorageError::Serialization(msg)) if msg.contains("truncated")
        ));

        let mut huge_fanout_len = b"MDKTF\0\x01".to_vec();
        cgka_traits::app_components::encode_quic_varint(
            (MAX_FIELD_LEN as u64) + 1,
            &mut huge_fanout_len,
        )
        .unwrap();
        assert!(matches!(
            decode_transport_fanout(&huge_fanout_len),
            Err(StorageError::Serialization(msg)) if msg == "fanout id exceeds format limit"
        ));
    }

    #[test]
    fn golden_hex_bytes_pin_mdkgr_v1_and_mdktf_v1_layouts() {
        let group = Group {
            id: GroupId::new(vec![0x11, 0x22, 0x33, 0x44]),
            name: "alpha".into(),
            description: "beta".into(),
            epoch: EpochId(7),
            members: vec![Member {
                id: MemberId::new(vec![0xaa, 0xbb]),
                credential: vec![0x01, 0x02, 0x03],
            }],
            required_capabilities: GroupCapabilities {
                proposals: BTreeSet::from([1, 2]),
                extensions: BTreeSet::from([3]),
                app_components: AppComponentSet::new([0x8004]),
            },
            protocol_profile: ProtocolProfile::Current,
            removed: false,
            unrecoverable: true,
            join_epoch: EpochId(1),
            local_copy_install_epoch: EpochId(3),
            local_copy_welcome_created_at: Some(Timestamp(1_700_000_000)),
            local_copy_welcome_created_at_is_lower_bound: true,
            disbanded: None,
            self_removed_sibling_slots: BTreeSet::from([[0x55; 32]]),
            device_roster_departures: Vec::new(),
            reinit_offers: Vec::new(),
            reinitialized: None,
            reinit_origin: None,
            leaf_incarnations: BTreeMap::from([(0, EpochId(4))]),
        };
        let expected_group_hex = "4d444b47520001041122334405616c706861046265746100000000000000070702aabb030102030400010002020003028004010001000000000000000001000000000000000320555555555555555555555555555555555555555555555555555555555555555501000000006553f10001000c000000000000000000000004000000";
        let encoded_group = encode_group(&group).unwrap();
        assert_eq!(hex::encode(encoded_group.as_slice()), expected_group_hex);
        assert_eq!(
            decode_group(&hex::decode(expected_group_hex).unwrap()).unwrap(),
            group
        );

        let fanout = DurableTransportFanout {
            id: MessageId::new(vec![0x0a, 0x0b]),
            group_id: None,
            evolution_id: None,
            exact_message: TransportMessage {
                id: MessageId::new(vec![0x0a, 0x0b]),
                payload: vec![0xde, 0xad, 0xbe, 0xef],
                timestamp: Timestamp(1_700_000_001),
                causal_deps: vec![MessageId::new(vec![0x0c])],
                source: TransportSource("nostr".into()),
                envelope: TransportEnvelope::Welcome {
                    recipient: MemberId::new(vec![0x77, 0x88]),
                },
            },
            pow_message: None,
            target: TransportPublishTarget::Inbox {
                recipient: MemberId::new(vec![0x77, 0x88]),
                endpoints: vec![TransportEndpoint("wss://r.example".into())],
            },
            targets: vec![TransportFanoutTarget {
                endpoint: TransportEndpoint("wss://r.example".into()),
                state: TransportFanoutAttemptState::Accepted,
                attempt_count: 2,
                last_attempt_at: Some(Timestamp(1_700_000_002)),
                failure_code: None,
            }],
            required_acks: 1,
            evolution_confirmed: false,
            possible_exposure: true,
            created_at: Timestamp(1_700_000_000),
            bounded_until: Some(Timestamp(1_700_086_400)),
        };
        let expected_fanout_hex = "4d444b54460001020a0b0000020a0b04deadbeef000000006553f10102010c056e6f737472010277880001027788100f7773733a2f2f722e6578616d706c651f0f7773733a2f2f722e6578616d706c65010000000201000000006553f1020000000000000000010001000000006553f100010000000065554280";
        let encoded_fanout = encode_transport_fanout(&fanout).unwrap();
        assert_eq!(hex::encode(&encoded_fanout), expected_fanout_hex);
        assert_eq!(
            decode_transport_fanout(&hex::decode(expected_fanout_hex).unwrap()).unwrap(),
            fanout
        );

        let expected_compacted_hex = "4d444b54460001020a0b0000020a0b00000000006553f10102010c056e6f737472010277880001027788100f7773733a2f2f722e6578616d706c651f0f7773733a2f2f722e6578616d706c65010000000201000000006553f1020000000000000000010001000000006553f100010000000065554280";
        let encoded_compacted = encode_compacted_transport_fanout(&fanout).unwrap();
        assert_eq!(hex::encode(&encoded_compacted), expected_compacted_hex);
        let mut expected_compacted = fanout;
        expected_compacted.exact_message.payload.clear();
        assert_eq!(
            decode_transport_fanout(&hex::decode(expected_compacted_hex).unwrap()).unwrap(),
            expected_compacted
        );
    }

    #[test]
    fn write_quic_varint_matches_canonical_encoder_at_width_boundaries() {
        for value in [
            0usize,
            1,
            63,
            64,
            16_383,
            16_384,
            1_073_741_823,
            1_073_741_824,
            MAX_FIELD_LEN,
        ] {
            let mut expected = Vec::new();
            cgka_traits::app_components::encode_quic_varint(value as u64, &mut expected).unwrap();
            let mut actual = Vec::new();
            write_quic_varint(value, |bytes| {
                actual.extend_from_slice(bytes);
                Ok(())
            })
            .unwrap();
            assert_eq!(actual, expected, "varint mismatch at {value}");
        }
        #[cfg(target_pointer_width = "64")]
        {
            let overflow = (cgka_traits::app_components::MAX_QUIC_VARINT + 1) as usize;
            assert!(matches!(
                write_quic_varint(overflow, |_| Ok(())),
                Err(StorageError::Serialization(_))
            ));
        }
    }
}
