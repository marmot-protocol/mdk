//! Migration 0248: authenticated protocol `ReInit` lineage persistence (`marmot-protocol/mdk#3976`).
//!
//! Creates `cgka_group_reinit_lineage` (`Side::Protocol`) and backfills
//! verified `predecessor_group_id -> successor_group_id` edges from existing
//! non-device `cgka_groups` records ONLY when BOTH:
//! 1. Durable completion evidence confirms this device either locally created
//!    `G_new` via `ReInit` Phase 2 (`local_was_committer_leaf`,
//!    `origin.welcome_digest.is_none()`, `cgka_invitation_admissions.created_locally = 1`)
//!    or accepted a verified `ReInit` / sibling Welcome recorded in
//!    `accepted_reinit_welcomes` matching `G_new.reinit_origin.welcome_digest`
//!    with `resumption_psk_erased = true`; AND
//! 2. `G_new`'s persisted `openmls_values` `GroupContext` ciphersuite (or, if
//!    `G_new` is itself a settled `Reinitialized` hop without live OpenMLS
//!    state, its `reinitialized.old_ciphersuite`) matches `G_old.reinitialized.new_ciphersuite`.

use crate::SqliteResultExt;
use cgka_traits::app_components::{AppComponentSet, DEVICE_ROSTER_COMPONENT_ID};
use cgka_traits::storage::StorageResult;
use cgka_traits::types::{EpochId, GroupId};
use openmls_traits::storage::CURRENT_VERSION;
use openmls_traits::types::Ciphersuite;
use rusqlite::{OptionalExtension, Transaction, params};
use serde::Deserialize;
use std::collections::{HashMap, HashSet};

const OPENMLS_VALUE_ENCODING_V2_PREFIX: [u8; 2] = [0x00, 0x02];
const OPENMLS_GROUP_CONTEXT_LABEL: &[u8] = b"GroupContext";

#[derive(Deserialize)]
struct BackfillGroupRecord {
    #[serde(default)]
    required_capabilities: BackfillCapabilities,
    #[serde(default)]
    disbanded: Option<serde::de::IgnoredAny>,
    #[serde(default)]
    reinitialized: Option<BackfillReInitTombstone>,
    #[serde(default)]
    reinit_origin: Option<BackfillReInitOrigin>,
}

#[derive(Default, Deserialize)]
struct BackfillCapabilities {
    #[serde(default)]
    app_components: AppComponentSet,
}

#[derive(Deserialize)]
struct BackfillAcceptedReInitWelcome {
    new_group_id: GroupId,
    welcome_digest: [u8; 32],
}

#[derive(Deserialize)]
struct BackfillReInitTombstone {
    old_group_epoch: EpochId,
    #[serde(default)]
    old_ciphersuite: u16,
    new_group_id: GroupId,
    new_ciphersuite: u16,
    #[serde(default)]
    local_was_committer_leaf: bool,
    #[serde(default)]
    resumption_psk_erased: bool,
    settled_at: u64,
    #[serde(default)]
    accepted_reinit_welcomes: Vec<BackfillAcceptedReInitWelcome>,
}

#[derive(Deserialize)]
struct BackfillReInitOrigin {
    old_group_id: GroupId,
    old_group_epoch: EpochId,
    #[serde(default)]
    welcome_digest: Option<[u8; 32]>,
}

/// Mirror of `openmls::group::GroupContext`'s serialized field order so both
/// positional MessagePack (`value_store.rs` v2) and legacy JSON decode cleanly.
#[derive(Deserialize)]
struct BackfillGroupContext {
    #[serde(rename = "protocol_version")]
    _protocol_version: serde::de::IgnoredAny,
    ciphersuite: String,
    #[serde(rename = "group_id")]
    _group_id: serde::de::IgnoredAny,
    #[serde(rename = "epoch")]
    _epoch: serde::de::IgnoredAny,
    #[serde(rename = "tree_hash")]
    _tree_hash: serde::de::IgnoredAny,
    #[serde(rename = "confirmed_transcript_hash")]
    _confirmed_transcript_hash: serde::de::IgnoredAny,
    #[serde(rename = "extensions")]
    _extensions: serde::de::IgnoredAny,
}

fn ciphersuite_id_from_name(name: &str) -> Option<u16> {
    match name {
        "MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519" => Some(u16::from(
            Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519,
        )),
        "MLS_128_DHKEMP256_AES128GCM_SHA256_P256" => Some(u16::from(
            Ciphersuite::MLS_128_DHKEMP256_AES128GCM_SHA256_P256,
        )),
        "MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519" => Some(u16::from(
            Ciphersuite::MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519,
        )),
        "MLS_256_DHKEMX448_AES256GCM_SHA512_Ed448" => Some(u16::from(
            Ciphersuite::MLS_256_DHKEMX448_AES256GCM_SHA512_Ed448,
        )),
        "MLS_256_DHKEMP521_AES256GCM_SHA512_P521" => Some(u16::from(
            Ciphersuite::MLS_256_DHKEMP521_AES256GCM_SHA512_P521,
        )),
        "MLS_256_DHKEMX448_CHACHA20POLY1305_SHA512_Ed448" => Some(u16::from(
            Ciphersuite::MLS_256_DHKEMX448_CHACHA20POLY1305_SHA512_Ed448,
        )),
        "MLS_256_DHKEMP384_AES256GCM_SHA384_P384" => Some(u16::from(
            Ciphersuite::MLS_256_DHKEMP384_AES256GCM_SHA384_P384,
        )),
        // Draft-08 PQ variants in `openmls_traits::types::Ciphersuite`, decoded by
        // serialized variant name even when `storage-sqlite` builds without the PQ feature.
        "MLS_256_XWING_CHACHA20POLY1305_SHA256_Ed25519" => Some(0x004D),
        "MLS_256_MLKEM1024_AES256GCM_SHA512_MLDSA87" => Some(0x0906),
        "MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519" => Some(0x0010),
        "MLS_128_MLKEM768X25519_AES256GCM_SHA384_Ed25519" => Some(0x0011),
        "MLS_128_MLKEM768P256_AES128GCM_SHA256_P256" => Some(0x0012),
        "MLS_128_MLKEM768P256_AES256GCM_SHA384_P256" => Some(0x0013),
        "MLS_192_MLKEM1024P384_AES256GCM_SHA384_P384" => Some(0x0014),
        "MLS_128_MLKEM768_AES256GCM_SHA384_Ed25519" => Some(0x0015),
        "MLS_128_MLKEM768_AES256GCM_SHA384_P256" => Some(0x0016),
        "MLS_192_MLKEM1024_AES256GCM_SHA384_P384" => Some(0x0017),
        "MLS_128_MLKEM768X25519_CHACHA20POLY1305_SHA384_MLDSA44" => Some(0x0020),
        "MLS_192_MLKEM768_AES256GCM_SHA384_MLDSA65" => Some(0x0021),
        "MLS_256_MLKEM1024_AES256GCM_SHA384_MLDSA87" => Some(0x0022),
        _ => None,
    }
}

pub(crate) fn decode_group_context_ciphersuite(bytes: &[u8]) -> Option<u16> {
    let ctx = match bytes.strip_prefix(&OPENMLS_VALUE_ENCODING_V2_PREFIX) {
        Some(body) => rmp_serde::from_slice::<BackfillGroupContext>(body).ok()?,
        None => serde_json::from_slice::<BackfillGroupContext>(bytes).ok()?,
    };
    ciphersuite_id_from_name(&ctx.ciphersuite)
}

pub(crate) fn apply(tx: &Transaction<'_>) -> StorageResult<()> {
    tx.execute_batch(
        r#"
CREATE TABLE cgka_group_reinit_lineage (
    predecessor_group_id BLOB PRIMARY KEY NOT NULL CHECK (length(predecessor_group_id) > 0),
    successor_group_id BLOB NOT NULL UNIQUE CHECK (length(successor_group_id) > 0),
    old_group_epoch INTEGER NOT NULL CHECK (old_group_epoch >= 0),
    new_ciphersuite INTEGER NOT NULL CHECK (new_ciphersuite BETWEEN 0 AND 65535),
    authenticated_at INTEGER NOT NULL CHECK (authenticated_at >= 0),
    CHECK (predecessor_group_id <> successor_group_id)
);
"#,
    )
    .storage()?;

    let disbanded_tombstones = {
        let mut stmt = tx
            .prepare("SELECT group_id FROM cgka_disband_tombstones")
            .storage()?;
        let rows = stmt
            .query_map([], |row| row.get::<_, Vec<u8>>(0))
            .storage()?;
        rows.map(|row| row.storage())
            .collect::<StorageResult<HashSet<Vec<u8>>>>()?
    };

    let locally_created_groups = {
        let mut stmt = tx
            .prepare(
                "SELECT group_id FROM cgka_invitation_admissions
                 WHERE created_locally = 1 AND via_welcome IS NULL",
            )
            .storage()?;
        let rows = stmt
            .query_map([], |row| row.get::<_, Vec<u8>>(0))
            .storage()?;
        rows.map(|row| row.storage())
            .collect::<StorageResult<HashSet<Vec<u8>>>>()?
    };

    let decoded_rows = {
        let mut stmt = tx
            .prepare("SELECT id, record FROM cgka_groups ORDER BY id ASC")
            .storage()?;
        let rows = stmt
            .query_map([], |row| {
                Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?))
            })
            .storage()?;
        let mut out = Vec::new();
        for row in rows {
            let (id, bytes) = row.storage()?;
            if let Ok(record) = serde_json::from_slice::<BackfillGroupRecord>(&bytes) {
                out.push((id, record));
            }
        }
        out
    };

    let by_id: HashMap<&[u8], &BackfillGroupRecord> = decoded_rows
        .iter()
        .map(|(id, rec)| (id.as_slice(), rec))
        .collect();
    let mut accepted_edges: HashMap<&[u8], &[u8]> = HashMap::new();
    let mut used_successors: HashSet<&[u8]> = HashSet::new();
    let mut group_context_stmt = tx
        .prepare(
            "SELECT value FROM openmls_values
             WHERE provider_version = ?1 AND group_key = ?2 AND label = ?3",
        )
        .storage()?;
    let mut insert = tx
        .prepare(
            "INSERT OR IGNORE INTO cgka_group_reinit_lineage (
                predecessor_group_id,
                successor_group_id,
                old_group_epoch,
                new_ciphersuite,
                authenticated_at
            ) VALUES (?1, ?2, ?3, ?4, ?5)",
        )
        .storage()?;

    for (pred_id, pred_rec) in &decoded_rows {
        let pred_slice = pred_id.as_slice();
        if pred_slice.is_empty()
            || disbanded_tombstones.contains(pred_slice)
            || pred_rec.disbanded.is_some()
            || pred_rec
                .required_capabilities
                .app_components
                .contains(DEVICE_ROSTER_COMPONENT_ID)
        {
            continue;
        }
        let Some(tomb) = pred_rec.reinitialized.as_ref() else {
            continue;
        };
        if !tomb.resumption_psk_erased {
            continue;
        }
        let succ_slice = tomb.new_group_id.as_slice();
        if succ_slice.is_empty() || succ_slice == pred_slice || used_successors.contains(succ_slice)
        {
            continue;
        }
        let Some(succ_rec) = by_id.get(succ_slice) else {
            continue;
        };
        if succ_rec
            .required_capabilities
            .app_components
            .contains(DEVICE_ROSTER_COMPONENT_ID)
        {
            continue;
        }
        let Some(origin) = succ_rec.reinit_origin.as_ref() else {
            continue;
        };
        if origin.old_group_id.as_slice() != pred_slice
            || origin.old_group_epoch != tomb.old_group_epoch
        {
            continue;
        }

        // Durable verified-completion check: either Phase 2 created `G_new`
        // locally (`created_locally = 1`, no Welcome digest) or a verified
        // Epoch-1 `ReInit` / sibling Welcome was recorded in
        // `accepted_reinit_welcomes` matching `G_new.reinit_origin.welcome_digest`.
        let creator_completed = tomb.local_was_committer_leaf
            && origin.welcome_digest.is_none()
            && locally_created_groups.contains(succ_slice);
        let welcome_completed = origin.welcome_digest.is_some_and(|digest| {
            tomb.accepted_reinit_welcomes.iter().any(|entry| {
                entry.new_group_id.as_slice() == succ_slice && entry.welcome_digest == digest
            })
        });
        if !creator_completed && !welcome_completed {
            continue;
        }

        // Verify the successor's actual OpenMLS GroupContext ciphersuite (or,
        // if the successor is itself an already-settled intermediate hop whose
        // live OpenMLS state was deleted, its recorded `old_ciphersuite`).
        let Ok(mls_group_key) =
            serde_json::to_vec(&openmls::group::GroupId::from_slice(succ_slice))
        else {
            continue;
        };
        let raw_ctx: Option<Vec<u8>> = group_context_stmt
            .query_row(
                params![
                    CURRENT_VERSION,
                    mls_group_key.as_slice(),
                    OPENMLS_GROUP_CONTEXT_LABEL
                ],
                |row| row.get(0),
            )
            .optional()
            .storage()?;
        let suite_verified = if let Some(ctx_bytes) = raw_ctx {
            decode_group_context_ciphersuite(&ctx_bytes) == Some(tomb.new_ciphersuite)
        } else if let Some(succ_tomb) = succ_rec.reinitialized.as_ref() {
            succ_tomb.old_ciphersuite != 0 && succ_tomb.old_ciphersuite == tomb.new_ciphersuite
        } else {
            false
        };
        if !suite_verified {
            continue;
        }

        // Guard against synthetic or corrupt cyclic pairs in pre-migration records.
        let mut creates_cycle = false;
        let mut cursor = succ_slice;
        let mut visited = HashSet::new();
        visited.insert(cursor);
        while let Some(&next) = accepted_edges.get(cursor) {
            if next == pred_slice || !visited.insert(next) {
                creates_cycle = true;
                break;
            }
            cursor = next;
        }
        if creates_cycle {
            continue;
        }

        let (Ok(old_epoch_i64), Ok(authenticated_at_i64)) = (
            i64::try_from(tomb.old_group_epoch.0),
            i64::try_from(tomb.settled_at),
        ) else {
            continue;
        };
        insert
            .execute(params![
                pred_slice,
                succ_slice,
                old_epoch_i64,
                i64::from(tomb.new_ciphersuite),
                authenticated_at_i64,
            ])
            .storage()?;
        accepted_edges.insert(pred_slice, succ_slice);
        used_successors.insert(succ_slice);
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ciphersuite_id_from_name_matches_openmls_serde_names() {
        let suites = [
            Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519,
            Ciphersuite::MLS_128_DHKEMP256_AES128GCM_SHA256_P256,
            Ciphersuite::MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519,
            Ciphersuite::MLS_256_DHKEMX448_AES256GCM_SHA512_Ed448,
            Ciphersuite::MLS_256_DHKEMP521_AES256GCM_SHA512_P521,
            Ciphersuite::MLS_256_DHKEMX448_CHACHA20POLY1305_SHA512_Ed448,
            Ciphersuite::MLS_256_DHKEMP384_AES256GCM_SHA384_P384,
            Ciphersuite::MLS_128_MLKEM768X25519_CHACHA20POLY1305_SHA384_MLDSA44,
            Ciphersuite::MLS_192_MLKEM768_AES256GCM_SHA384_MLDSA65,
            Ciphersuite::MLS_256_MLKEM1024_AES256GCM_SHA384_MLDSA87,
        ];
        for suite in suites {
            let serialized = serde_json::to_value(suite).expect("serialize Ciphersuite");
            let name = serialized
                .as_str()
                .expect("Ciphersuite serializes as JSON string");
            assert_eq!(
                ciphersuite_id_from_name(name),
                Some(u16::from(suite)),
                "mismatch for {name}"
            );
        }
        // Also cross-check every codepoint listed in `ciphersuite_id_from_name`
        // that `Ciphersuite::try_from` recognizes in this build.
        for (name, id) in [
            ("MLS_256_XWING_CHACHA20POLY1305_SHA256_Ed25519", 0x004D_u16),
            ("MLS_256_MLKEM1024_AES256GCM_SHA512_MLDSA87", 0x0906_u16),
            (
                "MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519",
                0x0010_u16,
            ),
            (
                "MLS_128_MLKEM768X25519_AES256GCM_SHA384_Ed25519",
                0x0011_u16,
            ),
            ("MLS_128_MLKEM768P256_AES128GCM_SHA256_P256", 0x0012_u16),
            ("MLS_128_MLKEM768P256_AES256GCM_SHA384_P256", 0x0013_u16),
            ("MLS_192_MLKEM1024P384_AES256GCM_SHA384_P384", 0x0014_u16),
            ("MLS_128_MLKEM768_AES256GCM_SHA384_Ed25519", 0x0015_u16),
            ("MLS_128_MLKEM768_AES256GCM_SHA384_P256", 0x0016_u16),
            ("MLS_192_MLKEM1024_AES256GCM_SHA384_P384", 0x0017_u16),
        ] {
            if let Ok(suite) = Ciphersuite::try_from(id) {
                let serialized = serde_json::to_value(suite).expect("serialize Ciphersuite");
                assert_eq!(serialized.as_str(), Some(name));
            }
            assert_eq!(ciphersuite_id_from_name(name), Some(id));
        }
    }
}
