#[cfg(test)]
use crate::SqliteAccountStorage;
use crate::base::connection::{CachedSql, canonical_group_id_hex};
use std::collections::BTreeSet;

use crate::{
    SqliteAppStorage, SqliteResultExt, StoredAppEvent, i64_to_u64, u64_to_i64, unix_now_seconds_i64,
};
use cgka_traits::app_components::{
    ENCRYPTED_MEDIA_FORMAT_V1, ENCRYPTED_MEDIA_FORMAT_V2, GROUP_ENCRYPTED_MEDIA_V1_COMPONENT_ID,
    GROUP_ENCRYPTED_MEDIA_V2_COMPONENT_ID,
};
use cgka_traits::app_event::{MARMOT_APP_EVENT_KIND_CHAT, MARMOT_APP_EVENT_KIND_REACTION};
use cgka_traits::storage::{StorageError, StorageResult};
use rusqlite::{Connection, OptionalExtension, params};

impl SqliteAppStorage {
    pub fn remember_encrypted_media_epoch_secret(
        &self,
        group_id_hex: &str,
        component_id: u16,
        source_epoch: u64,
        secret: &[u8],
    ) -> StorageResult<()> {
        if group_id_hex.trim().is_empty() {
            return Err(StorageError::Backend(
                "encrypted media secret group id must not be empty".to_owned(),
            ));
        }
        if secret.is_empty() {
            return Err(StorageError::Backend(
                "encrypted media secret must not be empty".to_owned(),
            ));
        }
        let group_id_hex = canonical_group_id_hex(group_id_hex);
        self.lock()?
            .execute_cached(
                "INSERT INTO encrypted_media_epoch_secrets (
                     group_id_hex,
                     component_id,
                     source_epoch,
                     secret,
                     created_at_unix_seconds,
                     retention_managed
                 )
                 SELECT
                     ?1, ?2, ?3, ?4, ?5,
                     EXISTS (
                         SELECT 1
                         FROM encrypted_media_epoch_secret_references
                         WHERE group_id_hex = ?1 AND source_epoch = ?3
                     )
                 WHERE NOT EXISTS (
                     SELECT 1
                     FROM encrypted_media_epoch_secret_retirement_watermarks
                     WHERE group_id_hex = ?1 AND retired_through_epoch >= ?3
                 ) OR EXISTS (
                     SELECT 1
                     FROM encrypted_media_epoch_secret_references
                     WHERE group_id_hex = ?1 AND source_epoch = ?3
                 )
                 ON CONFLICT(group_id_hex, component_id, source_epoch) DO UPDATE SET
                     secret = excluded.secret,
                     created_at_unix_seconds = excluded.created_at_unix_seconds,
                     retention_managed = CASE
                         WHEN excluded.retention_managed = 1 THEN 1
                         ELSE encrypted_media_epoch_secrets.retention_managed
                     END
                 WHERE excluded.retention_managed = 1
                    OR NOT EXISTS (
                        SELECT 1
                        FROM encrypted_media_epoch_secret_retirement_watermarks
                        WHERE group_id_hex = excluded.group_id_hex
                          AND retired_through_epoch >= excluded.source_epoch
                    )",
                params![
                    group_id_hex.as_ref(),
                    i64::from(component_id),
                    u64_to_i64(source_epoch)?,
                    secret,
                    unix_now_seconds_i64(),
                ],
            )
            .storage()?;
        Ok(())
    }

    pub fn encrypted_media_epoch_secret(
        &self,
        group_id_hex: &str,
        component_id: u16,
        source_epoch: u64,
    ) -> StorageResult<Option<Vec<u8>>> {
        let group_id_hex = canonical_group_id_hex(group_id_hex);
        self.lock()?
            .query_row_cached(
                "SELECT secret
                 FROM encrypted_media_epoch_secrets
                 WHERE group_id_hex = ?1
                   AND component_id = ?2
                   AND source_epoch = ?3
                   AND (
                       EXISTS (
                           SELECT 1
                           FROM encrypted_media_epoch_secret_references AS refs
                           WHERE refs.group_id_hex = encrypted_media_epoch_secrets.group_id_hex
                             AND refs.source_epoch = encrypted_media_epoch_secrets.source_epoch
                       )
                       OR NOT EXISTS (
                           SELECT 1
                           FROM encrypted_media_epoch_secret_retirement_watermarks AS watermarks
                           WHERE watermarks.group_id_hex = encrypted_media_epoch_secrets.group_id_hex
                             AND watermarks.retired_through_epoch >= encrypted_media_epoch_secrets.source_epoch
                       )
                   )",
                params![
                    group_id_hex.as_ref(),
                    i64::from(component_id),
                    u64_to_i64(source_epoch)?,
                ],
                |row| row.get(0),
            )
            .optional()
            .storage()
    }

    /// Whether the epoch secret may be returned to a media caller. Epochs that
    /// have never been retired remain usable for freshly uploaded, not-yet-sent
    /// media. Once the final retained reference retires an epoch, only a new
    /// durable reference can make that epoch usable again.
    pub fn encrypted_media_epoch_secret_may_be_served(
        &self,
        group_id_hex: &str,
        source_epoch: u64,
    ) -> StorageResult<bool> {
        let group_id_hex = canonical_group_id_hex(group_id_hex);
        Ok(self
            .lock()?
            .query_row_cached(
                "SELECT
                     EXISTS (
                         SELECT 1
                         FROM encrypted_media_epoch_secret_references
                         WHERE group_id_hex = ?1 AND source_epoch = ?2
                     )
                     OR NOT EXISTS (
                         SELECT 1
                         FROM encrypted_media_epoch_secret_retirement_watermarks
                         WHERE group_id_hex = ?1 AND retired_through_epoch >= ?2
                     )",
                params![group_id_hex.as_ref(), u64_to_i64(source_epoch)?],
                |row| row.get::<_, i64>(0),
            )
            .storage()?
            != 0)
    }
}

pub(crate) fn encrypted_media_component_ids(tags: &[Vec<String>]) -> BTreeSet<u16> {
    let mut component_ids = BTreeSet::new();
    for tag in tags
        .iter()
        .filter(|tag| tag.first().is_some_and(|name| name == "imeta"))
    {
        let mut versions = tag
            .iter()
            .skip(1)
            .filter_map(|field| field.strip_prefix("v "));
        let Some(version) = versions.next() else {
            continue;
        };
        // Valid encrypted-media imeta carries exactly one version. Treat
        // duplicate or mixed version fields as malformed instead of pinning
        // multiple component secrets for one attachment.
        if versions.next().is_some() {
            continue;
        }
        match version {
            ENCRYPTED_MEDIA_FORMAT_V1 => {
                component_ids.insert(GROUP_ENCRYPTED_MEDIA_V1_COMPONENT_ID);
            }
            ENCRYPTED_MEDIA_FORMAT_V2 => {
                component_ids.insert(GROUP_ENCRYPTED_MEDIA_V2_COMPONENT_ID);
            }
            _ => {}
        }
    }
    component_ids
}

/// Replace one retained message's versioned media-secret references. This runs
/// inside the same transaction as the owning `app_events` upsert, so a restart
/// observes either the old event/reference set or the new one, never a torn mix.
pub(crate) fn replace_encrypted_media_secret_references_tx(
    tx: &Connection,
    event: &StoredAppEvent,
) -> StorageResult<()> {
    let group_id_hex = canonical_group_id_hex(&event.group_id_hex);
    // The app-event upsert intentionally freezes the first non-null source
    // epoch. Always bind references to that durable value, not to a conflicting
    // replay's in-memory event.
    let (source_epoch, content_scrubbed) = tx
        .query_row_cached(
            "SELECT source_epoch, content_scrubbed != 0
             FROM app_events
             WHERE group_id_hex = ?1 AND message_id_hex = ?2",
            params![group_id_hex.as_ref(), &event.message_id_hex],
            |row| Ok((row.get::<_, Option<i64>>(0)?, row.get::<_, bool>(1)?)),
        )
        .storage()?;
    if content_scrubbed {
        tx.execute_cached(
            "DELETE FROM encrypted_media_epoch_secret_references
             WHERE group_id_hex = ?1 AND message_id_hex = ?2",
            params![group_id_hex.as_ref(), &event.message_id_hex],
        )
        .storage()?;
        return Ok(());
    }
    let source_epoch = source_epoch.map(i64_to_u64).transpose()?;
    replace_encrypted_media_secret_references_for_parts_tx(
        tx,
        group_id_hex.as_ref(),
        &event.message_id_hex,
        event.kind,
        source_epoch,
        &event.tags,
    )
}

pub(crate) fn replace_encrypted_media_secret_references_for_parts_tx(
    tx: &Connection,
    group_id_hex: &str,
    message_id_hex: &str,
    kind: u64,
    source_epoch: Option<u64>,
    tags: &[Vec<String>],
) -> StorageResult<()> {
    let group_id_hex = canonical_group_id_hex(group_id_hex);
    let group_id_hex = group_id_hex.as_ref();
    let retiring_epochs =
        encrypted_media_secret_reference_epochs_for_message_tx(tx, group_id_hex, message_id_hex)?;
    tx.execute_cached(
        "DELETE FROM encrypted_media_epoch_secret_references
         WHERE group_id_hex = ?1 AND message_id_hex = ?2",
        params![group_id_hex, message_id_hex],
    )
    .storage()?;

    // Comments carry attachments; reactions carry NIP-30 custom emoji images.
    let comment = cgka_traits::is_nip22_comment(kind, tags);
    if (kind == MARMOT_APP_EVENT_KIND_CHAT || kind == MARMOT_APP_EVENT_KIND_REACTION || comment)
        && let Some(source_epoch) = source_epoch
    {
        let source_epoch = u64_to_i64(source_epoch)?;
        let component_ids = encrypted_media_component_ids(tags);
        for component_id in &component_ids {
            tx.execute_cached(
                "INSERT INTO encrypted_media_epoch_secret_references (
                     group_id_hex, message_id_hex, component_id, source_epoch
                 ) VALUES (?1, ?2, ?3, ?4)",
                params![
                    group_id_hex,
                    message_id_hex,
                    i64::from(*component_id),
                    source_epoch,
                ],
            )
            .storage()?;
        }
        // All media formats share the exporter; mark its cached rows once.
        if !component_ids.is_empty() {
            tx.execute_cached(
                "UPDATE encrypted_media_epoch_secrets
                 SET retention_managed = 1
                 WHERE group_id_hex = ?1
                   AND source_epoch = ?2
                   AND retention_managed = 0",
                params![group_id_hex, source_epoch],
            )
            .storage()?;
        }
    }

    retire_unreferenced_encrypted_media_secret_epochs_tx(tx, group_id_hex, &retiring_epochs)?;
    Ok(())
}

pub(crate) fn encrypted_media_secret_reference_epochs_for_message_tx(
    tx: &Connection,
    group_id_hex: &str,
    message_id_hex: &str,
) -> StorageResult<BTreeSet<i64>> {
    let group_id_hex = canonical_group_id_hex(group_id_hex);
    let mut statement = tx
        .prepare_cached(
            "SELECT DISTINCT source_epoch
             FROM encrypted_media_epoch_secret_references
             WHERE group_id_hex = ?1 AND message_id_hex = ?2",
        )
        .storage()?;
    statement
        .query_map(params![group_id_hex.as_ref(), message_id_hex], |row| {
            row.get(0)
        })
        .storage()?
        .collect::<Result<BTreeSet<_>, _>>()
        .storage()
}

/// Retire candidate exporter epochs that no retained V1 or V2 message still
/// references. The retirement watermark is independent of key-row existence,
/// so a later cache hydration cannot resurrect an epoch pruned before its key
/// was ever persisted. V1 and V2 share the same MLS exporter value; their
/// references therefore protect every cached component row for the epoch.
pub(crate) fn retire_unreferenced_encrypted_media_secret_epochs_tx(
    tx: &Connection,
    group_id_hex: &str,
    candidate_epochs: &BTreeSet<i64>,
) -> StorageResult<usize> {
    if candidate_epochs.is_empty() {
        return Ok(0);
    }
    let group_id_hex = canonical_group_id_hex(group_id_hex);
    let group_id_hex = group_id_hex.as_ref();
    let mut deleted = 0usize;
    for source_epoch in candidate_epochs {
        let referenced = tx
            .query_row_cached(
                "SELECT EXISTS (
                     SELECT 1
                     FROM encrypted_media_epoch_secret_references
                     WHERE group_id_hex = ?1 AND source_epoch = ?2
                 )",
                params![group_id_hex, source_epoch],
                |row| row.get::<_, i64>(0),
            )
            .storage()?
            != 0;
        if referenced {
            continue;
        }

        tx.execute_cached(
            "INSERT INTO encrypted_media_epoch_secret_retirement_watermarks (
                 group_id_hex, retired_through_epoch, retired_at_unix_seconds
             ) VALUES (?1, ?2, ?3)
             ON CONFLICT(group_id_hex) DO UPDATE SET
                 retired_through_epoch = max(
                     encrypted_media_epoch_secret_retirement_watermarks.retired_through_epoch,
                     excluded.retired_through_epoch
                 ),
                 retired_at_unix_seconds = excluded.retired_at_unix_seconds",
            params![group_id_hex, source_epoch, unix_now_seconds_i64()],
        )
        .storage()?;
        tx.execute_cached(
            "UPDATE encrypted_media_epoch_secrets
             SET secret = zeroblob(length(secret))
             WHERE retention_managed = 1
               AND group_id_hex = ?1
               AND source_epoch = ?2",
            params![group_id_hex, source_epoch],
        )
        .storage()?;
        deleted = deleted.saturating_add(
            tx.execute_cached(
                "DELETE FROM encrypted_media_epoch_secrets
                 WHERE retention_managed = 1
                   AND group_id_hex = ?1
                   AND source_epoch = ?2",
                params![group_id_hex, source_epoch],
            )
            .storage()?,
        );
    }
    Ok(deleted)
}

/// Securely wipe every cached exporter value for a locally deleted group and
/// leave a group-wide barrier. MLS state intentionally survives local app-data
/// deletion, so the barrier prevents that retained state from immediately
/// rehydrating wiped epochs; a newly retained media reference still authorizes
/// its exact source epoch.
pub(crate) fn retire_all_encrypted_media_secrets_for_group_tx(
    tx: &Connection,
    group_id_hex: &str,
) -> StorageResult<usize> {
    let group_id_hex = canonical_group_id_hex(group_id_hex);
    let group_id_hex = group_id_hex.as_ref();
    let has_group_data = tx
        .query_row_cached(
            "SELECT EXISTS (SELECT 1 FROM account_groups WHERE group_id_hex = ?1)
                 OR EXISTS (SELECT 1 FROM app_events WHERE group_id_hex = ?1)
                 OR EXISTS (SELECT 1 FROM encrypted_media_epoch_secrets WHERE group_id_hex = ?1)
                 OR EXISTS (SELECT 1 FROM encrypted_media_epoch_secret_references WHERE group_id_hex = ?1)",
            params![group_id_hex],
            |row| row.get::<_, i64>(0),
        )
        .storage()?
        != 0;
    if !has_group_data {
        return Ok(0);
    }

    tx.execute_cached(
        "INSERT INTO encrypted_media_epoch_secret_retirement_watermarks (
             group_id_hex, retired_through_epoch, retired_at_unix_seconds
         ) VALUES (?1, ?2, ?3)
         ON CONFLICT(group_id_hex) DO UPDATE SET
             retired_through_epoch = excluded.retired_through_epoch,
             retired_at_unix_seconds = excluded.retired_at_unix_seconds",
        params![group_id_hex, i64::MAX, unix_now_seconds_i64()],
    )
    .storage()?;
    tx.execute_cached(
        "UPDATE encrypted_media_epoch_secrets
         SET secret = zeroblob(length(secret))
         WHERE group_id_hex = ?1",
        params![group_id_hex],
    )
    .storage()?;
    tx.execute_cached(
        "DELETE FROM encrypted_media_epoch_secrets
         WHERE group_id_hex = ?1",
        params![group_id_hex],
    )
    .storage()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::StoredAppEvent;
    use cgka_traits::app_event::MARMOT_APP_EVENT_KIND_CHAT;

    fn no_mentions(_plaintext: &str, _tags: &[Vec<String>]) -> bool {
        false
    }

    fn media_event(id: &str, recorded_at: u64, source_epoch: u64) -> StoredAppEvent {
        media_event_with_versions(id, recorded_at, source_epoch, &[ENCRYPTED_MEDIA_FORMAT_V1])
    }

    fn media_event_with_versions(
        id: &str,
        recorded_at: u64,
        source_epoch: u64,
        versions: &[&str],
    ) -> StoredAppEvent {
        StoredAppEvent {
            group_id_hex: "aa".to_owned(),
            message_id_hex: id.to_owned(),
            source_message_id_hex: Some(format!("source-{id}")),
            source_epoch: Some(source_epoch),
            direction: "received".to_owned(),
            sender: "sender".to_owned(),
            plaintext: String::new(),
            kind: MARMOT_APP_EVENT_KIND_CHAT,
            tags: versions
                .iter()
                .map(|version| {
                    vec![
                        "imeta".to_owned(),
                        format!("v {version}"),
                        format!("ciphertext_sha256 {}", "ab".repeat(32)),
                    ]
                })
                .collect(),
            recorded_at,
            received_at: recorded_at,
            origin_commit_id: None,
            moderation_grant: false,
        }
    }

    fn secret_is_referenced(
        store: &SqliteAccountStorage,
        group_id_hex: &str,
        component_id: u16,
        source_epoch: u64,
    ) -> bool {
        store
            .lock()
            .unwrap()
            .query_row(
                "SELECT EXISTS (
                     SELECT 1
                     FROM encrypted_media_epoch_secret_references
                     WHERE group_id_hex = ?1
                       AND component_id = ?2
                       AND source_epoch = ?3
                 )",
                params![
                    group_id_hex,
                    i64::from(component_id),
                    u64_to_i64(source_epoch).unwrap()
                ],
                |row| row.get::<_, i64>(0),
            )
            .unwrap()
            != 0
    }

    #[test]
    fn encrypted_media_epoch_secret_round_trips_and_replaces() {
        let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
        let group_id_hex = "aa";
        store
            .record_app_event(&media_event("retained", 10, 7))
            .unwrap();
        assert_eq!(
            store
                .encrypted_media_epoch_secret(group_id_hex, 0x8008, 7)
                .unwrap(),
            None
        );

        store
            .remember_encrypted_media_epoch_secret(group_id_hex, 0x8008, 7, &[1, 2, 3])
            .unwrap();
        assert_eq!(
            store
                .encrypted_media_epoch_secret(group_id_hex, 0x8008, 7)
                .unwrap(),
            Some(vec![1, 2, 3])
        );

        store
            .remember_encrypted_media_epoch_secret(group_id_hex, 0x8008, 7, &[4, 5, 6])
            .unwrap();
        assert_eq!(
            store
                .encrypted_media_epoch_secret(group_id_hex, 0x8008, 7)
                .unwrap(),
            Some(vec![4, 5, 6])
        );
    }

    #[test]
    fn encrypted_media_v1_and_v2_epoch_secrets_are_isolated() {
        let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
        let group_id_hex = "cd".repeat(32);
        store
            .remember_encrypted_media_epoch_secret(&group_id_hex, 0x8008, 7, &[1; 32])
            .unwrap();
        store
            .remember_encrypted_media_epoch_secret(&group_id_hex, 0x800b, 7, &[2; 32])
            .unwrap();

        assert_eq!(
            store
                .encrypted_media_epoch_secret(&group_id_hex, 0x8008, 7)
                .unwrap(),
            Some(vec![1; 32])
        );
        assert_eq!(
            store
                .encrypted_media_epoch_secret(&group_id_hex, 0x800b, 7)
                .unwrap(),
            Some(vec![2; 32])
        );
    }

    #[test]
    fn duplicate_attachments_create_one_epoch_secret_reference() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        store
            .app_storage()
            .remember_encrypted_media_epoch_secret("aa", 0x8008, 7, &[1, 2, 3])
            .unwrap();
        let duplicate = media_event_with_versions(
            "duplicate",
            10,
            7,
            &[ENCRYPTED_MEDIA_FORMAT_V1, ENCRYPTED_MEDIA_FORMAT_V1],
        );

        store.app_storage().record_app_event(&duplicate).unwrap();

        let references: i64 = store
            .lock()
            .unwrap()
            .query_row(
                "SELECT count(*) FROM encrypted_media_epoch_secret_references
                 WHERE group_id_hex = 'aa' AND message_id_hex = 'duplicate'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(references, 1);
    }

    #[test]
    fn conflicting_replay_cannot_retarget_a_durable_source_epoch_reference() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        store
            .app_storage()
            .record_app_event(&media_event("stable", 10, 7))
            .unwrap();

        let replay = media_event("stable", 20, 8);
        store.app_storage().record_app_event(&replay).unwrap();

        let referenced_epochs = {
            let conn = store.lock().unwrap();
            let mut statement = conn
                .prepare(
                    "SELECT DISTINCT source_epoch
                     FROM encrypted_media_epoch_secret_references
                     WHERE group_id_hex = 'aa' AND message_id_hex = 'stable'",
                )
                .unwrap();
            statement
                .query_map([], |row| row.get::<_, i64>(0))
                .unwrap()
                .collect::<Result<Vec<_>, _>>()
                .unwrap()
        };
        assert_eq!(referenced_epochs, vec![7]);
    }

    #[test]
    fn malformed_or_non_chat_imeta_does_not_retain_a_media_secret() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        let mut malformed = media_event("malformed", 10, 7);
        malformed.tags = vec![vec![
            "imeta".to_owned(),
            format!("v {ENCRYPTED_MEDIA_FORMAT_V1}"),
            format!("v {ENCRYPTED_MEDIA_FORMAT_V2}"),
        ]];
        store.app_storage().record_app_event(&malformed).unwrap();

        let mut non_chat = media_event("non-chat", 20, 8);
        non_chat.kind = cgka_traits::app_event::MARMOT_APP_EVENT_KIND_EDIT;
        store.app_storage().record_app_event(&non_chat).unwrap();

        let mut unmarked = media_event("unmarked", 20, 8);
        unmarked.kind = 1111;
        store.app_storage().record_app_event(&unmarked).unwrap();

        let references: i64 = store
            .lock()
            .unwrap()
            .query_row(
                "SELECT count(*) FROM encrypted_media_epoch_secret_references",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(references, 0);
    }

    // A NIP-30 reaction's image must stay decryptable like a chat's.
    #[test]
    fn reaction_imeta_retains_a_media_secret() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        let mut reaction = media_event("reaction", 20, 8);
        reaction.kind = cgka_traits::app_event::MARMOT_APP_EVENT_KIND_REACTION;
        store.app_storage().record_app_event(&reaction).unwrap();

        let epochs: Vec<i64> = {
            let conn = store.lock().unwrap();
            let mut statement = conn
                .prepare(
                    "SELECT source_epoch FROM encrypted_media_epoch_secret_references
                     WHERE message_id_hex = 'reaction'",
                )
                .unwrap();
            statement
                .query_map([], |row| row.get::<_, i64>(0))
                .unwrap()
                .collect::<Result<Vec<_>, _>>()
                .unwrap()
        };
        assert_eq!(epochs, vec![8]);
        store
            .app_storage()
            .remember_encrypted_media_epoch_secret("aa", 0x8008, 8, &[1, 2, 3])
            .unwrap();
        let swept = store
            .app_storage()
            .secure_prune_app_events_before("aa", 21, "local", &no_mentions)
            .unwrap();
        assert_eq!(
            swept.pruned_media_epoch_secrets, 1,
            "the last reaction reference retires its source key"
        );
        assert_eq!(
            store
                .app_storage()
                .encrypted_media_epoch_secret("aa", 0x8008, 8)
                .unwrap(),
            None
        );
    }

    #[test]
    fn comment_media_key_lifetime() {
        for (version, component_id) in [
            (
                ENCRYPTED_MEDIA_FORMAT_V1,
                GROUP_ENCRYPTED_MEDIA_V1_COMPONENT_ID,
            ),
            (
                ENCRYPTED_MEDIA_FORMAT_V2,
                GROUP_ENCRYPTED_MEDIA_V2_COMPONENT_ID,
            ),
        ] {
            let store = SqliteAccountStorage::in_memory().unwrap();
            let app = store.app_storage();
            app.record_app_event(&media_event_with_versions("old", 10, 8, &[version]))
                .unwrap();
            let mut comment = media_event_with_versions("comment", 20, 7, &[version]);
            comment.kind = 1111;
            comment.tags.push(vec!["k".into(), "9".into()]);
            app.record_app_event(&comment).unwrap();
            for epoch in [7, 8] {
                app.remember_encrypted_media_epoch_secret("aa", component_id, epoch, &[1, 2, 3])
                    .unwrap();
            }

            let sweep = app
                .secure_prune_app_events_before("aa", 15, "local", &no_mentions)
                .unwrap();
            assert_eq!(sweep.pruned_messages, 1);
            assert!(
                app.encrypted_media_epoch_secret_may_be_served("aa", 7)
                    .unwrap()
            );
            assert_eq!(
                app.encrypted_media_epoch_secret("aa", component_id, 7)
                    .unwrap(),
                Some(vec![1, 2, 3])
            );

            let final_sweep = app
                .secure_prune_app_events_before("aa", 21, "local", &no_mentions)
                .unwrap();
            assert_eq!(final_sweep.pruned_media_epoch_secrets, 1);
            assert!(
                !app.encrypted_media_epoch_secret_may_be_served("aa", 7)
                    .unwrap()
            );
            assert_eq!(
                app.encrypted_media_epoch_secret("aa", component_id, 7)
                    .unwrap(),
                None
            );
        }
    }

    #[test]
    fn comment_only_key_retirement() {
        for damaged in [false, true] {
            let store = SqliteAccountStorage::in_memory().unwrap();
            let app = store.app_storage();
            for (id, at, epoch) in [("comment", 10, 7), ("retained", 50, 6)] {
                let mut event = media_event(id, at, epoch);
                event.kind = 1111;
                event.tags.push(vec!["k".into(), "9".into()]);
                app.record_app_event(&event).unwrap();
                app.remember_encrypted_media_epoch_secret("aa", 0x8008, epoch, &[1, 2, 3])
                    .unwrap();
            }
            if damaged {
                store
                    .lock()
                    .unwrap()
                    .execute(
                        "UPDATE app_events SET tags_json=x'ff' WHERE message_id_hex='comment'",
                        [],
                    )
                    .unwrap();
            }
            let swept = app
                .secure_prune_app_events_before("aa", 11, "local", &no_mentions)
                .unwrap();
            assert_eq!(swept.pruned_media_epoch_secrets, 1);
            assert!(
                !app.encrypted_media_epoch_secret_may_be_served("aa", 7)
                    .unwrap()
            );
            assert_eq!(
                app.encrypted_media_epoch_secret("aa", 0x8008, 7).unwrap(),
                None
            );
            assert_eq!(store.lock().unwrap().query_row("SELECT count(*) FROM encrypted_media_epoch_secrets WHERE group_id_hex='aa' AND source_epoch=7", [], |row| row.get::<_, i64>(0)).unwrap(), 0);
            assert!(
                app.encrypted_media_epoch_secret_may_be_served("aa", 6)
                    .unwrap()
            );
            assert_eq!(
                app.encrypted_media_epoch_secret("aa", 0x8008, 6).unwrap(),
                Some(vec![1, 2, 3])
            );
        }
    }

    #[test]
    fn shared_epoch_secret_survives_partial_sweep_until_final_reference() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        let app = store.app_storage();
        app.remember_encrypted_media_epoch_secret("aa", 0x8008, 7, &[1, 2, 3])
            .unwrap();
        app.record_app_event(&media_event("old", 10, 7)).unwrap();
        app.record_app_event(&media_event("new", 20, 7)).unwrap();

        let partial = app
            .secure_prune_app_events_before("aa", 15, "local", &no_mentions)
            .unwrap();
        assert_eq!(partial.pruned_messages, 1);
        assert_eq!(partial.pruned_media_epoch_secrets, 0);
        assert!(secret_is_referenced(&store, "aa", 0x8008, 7));
        assert_eq!(
            app.encrypted_media_epoch_secret("aa", 0x8008, 7).unwrap(),
            Some(vec![1, 2, 3])
        );

        let final_sweep = app
            .secure_prune_app_events_before("aa", 21, "local", &no_mentions)
            .unwrap();
        assert_eq!(final_sweep.pruned_messages, 1);
        assert_eq!(final_sweep.pruned_media_epoch_secrets, 1);
        assert_eq!(
            app.encrypted_media_epoch_secret("aa", 0x8008, 7).unwrap(),
            None
        );
    }

    #[test]
    fn media_v2_reference_is_tracked_under_its_distinct_component_id() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        let app = store.app_storage();
        app.remember_encrypted_media_epoch_secret(
            "aa",
            GROUP_ENCRYPTED_MEDIA_V2_COMPONENT_ID,
            7,
            &[4, 5, 6],
        )
        .unwrap();
        app.record_app_event(&media_event_with_versions(
            "v2",
            10,
            7,
            &[ENCRYPTED_MEDIA_FORMAT_V2],
        ))
        .unwrap();

        assert!(secret_is_referenced(
            &store,
            "aa",
            GROUP_ENCRYPTED_MEDIA_V2_COMPONENT_ID,
            7,
        ));
        assert!(!secret_is_referenced(
            &store,
            "aa",
            GROUP_ENCRYPTED_MEDIA_V1_COMPONENT_ID,
            7,
        ));
        let outcome = app
            .secure_prune_app_events_before("aa", 11, "local", &no_mentions)
            .unwrap();
        assert_eq!(outcome.pruned_media_epoch_secrets, 1);
        assert_eq!(
            app.encrypted_media_epoch_secret("aa", GROUP_ENCRYPTED_MEDIA_V2_COMPONENT_ID, 7,)
                .unwrap(),
            None
        );
    }

    #[test]
    fn retired_secret_cannot_be_rehydrated_without_a_new_retained_reference() {
        let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
        store
            .remember_encrypted_media_epoch_secret("aa", 0x8008, 7, &[1, 2, 3])
            .unwrap();
        store.record_app_event(&media_event("old", 10, 7)).unwrap();
        store
            .secure_prune_app_events_before("aa", 11, "local", &no_mentions)
            .unwrap();

        store
            .remember_encrypted_media_epoch_secret("aa", 0x8008, 7, &[9, 9, 9])
            .unwrap();
        assert!(
            !store
                .encrypted_media_epoch_secret_may_be_served("aa", 7)
                .unwrap()
        );
        assert_eq!(
            store.encrypted_media_epoch_secret("aa", 0x8008, 7).unwrap(),
            None,
            "eager current-epoch caching must not resurrect a retired secret"
        );

        store.record_app_event(&media_event("late", 20, 7)).unwrap();
        assert!(
            store
                .encrypted_media_epoch_secret_may_be_served("aa", 7)
                .unwrap()
        );
        store
            .remember_encrypted_media_epoch_secret("aa", 0x8008, 7, &[9, 9, 9])
            .unwrap();
        assert_eq!(
            store.encrypted_media_epoch_secret("aa", 0x8008, 7).unwrap(),
            Some(vec![9, 9, 9]),
            "a newly retained sibling makes the source epoch usable again"
        );
    }

    #[test]
    fn retirement_watermark_is_bounded_and_advances_monotonically() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        store
            .app_storage()
            .remember_encrypted_media_epoch_secret("aa", 0x8008, 7, &[1, 2, 3])
            .unwrap();
        store
            .app_storage()
            .record_app_event(&media_event("seven", 10, 7))
            .unwrap();
        store
            .app_storage()
            .secure_prune_app_events_before("aa", 11, "local", &no_mentions)
            .unwrap();

        store
            .app_storage()
            .remember_encrypted_media_epoch_secret("aa", 0x8008, 6, &[6])
            .unwrap();
        store
            .app_storage()
            .remember_encrypted_media_epoch_secret("aa", 0x8008, 8, &[8])
            .unwrap();
        let durable_epochs = |store: &SqliteAccountStorage| {
            let conn = store.lock().unwrap();
            let mut statement = conn
                .prepare(
                    "SELECT source_epoch FROM encrypted_media_epoch_secrets
                     ORDER BY source_epoch",
                )
                .unwrap();
            statement
                .query_map([], |row| row.get::<_, i64>(0))
                .unwrap()
                .collect::<Result<Vec<_>, _>>()
                .unwrap()
        };
        assert_eq!(durable_epochs(&store), vec![8]);

        store
            .app_storage()
            .record_app_event(&media_event("eight", 20, 8))
            .unwrap();
        store
            .app_storage()
            .secure_prune_app_events_before("aa", 21, "local", &no_mentions)
            .unwrap();
        let watermark = |store: &SqliteAccountStorage| -> (i64, i64) {
            store
                .lock()
                .unwrap()
                .query_row(
                    "SELECT count(*), max(retired_through_epoch)
                     FROM encrypted_media_epoch_secret_retirement_watermarks",
                    [],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .unwrap()
        };
        assert_eq!(watermark(&store), (1, 8));

        // Retiring a lower epoch afterwards never lowers it: epoch 8 is not
        // cached again.
        let app = store.app_storage();
        let retire = |id: &str, at: u64, epoch: u64| {
            app.record_app_event(&media_event(id, at, epoch)).unwrap();
            let pruned = app
                .secure_prune_app_events_before("aa", at + 1, "local", &no_mentions)
                .unwrap();
            assert_eq!(pruned.pruned_messages, 1, "{id}");
        };
        retire("five", 30, 5);
        assert_eq!(watermark(&store), (1, 8));
        app.remember_encrypted_media_epoch_secret("aa", 0x8008, 8, &[8])
            .unwrap();
        assert_eq!(
            app.encrypted_media_epoch_secret("aa", 0x8008, 8).unwrap(),
            None
        );

        // Nor after a wipe of the group's data, whose barrier covers every
        // epoch.
        app.record_app_event(&media_event("wiped", 40, 3)).unwrap();
        store.delete_local_group_data("aa").unwrap();
        assert_eq!(watermark(&store), (1, i64::MAX));
        retire("three", 50, 3);
        assert_eq!(watermark(&store), (1, i64::MAX));
        app.remember_encrypted_media_epoch_secret("aa", 0x8008, 5, &[5])
            .unwrap();
        assert_eq!(
            app.encrypted_media_epoch_secret("aa", 0x8008, 5).unwrap(),
            None
        );
    }

    /// A retired epoch stays unavailable in session and after a reopen
    /// (mdk#1056), whether its secret was cached before the prune or the
    /// message's reference was all there was. Each row reopens a plain
    /// SQLite file.
    #[test]
    fn retired_secret_stays_unavailable_after_restart() {
        for cached_before_prune in [true, false] {
            let directory = tempfile::tempdir().unwrap();
            let path = directory.path().join("media-retirement.sqlite");
            let open = || {
                SqliteAccountStorage::from_connection_with_options(
                    rusqlite::Connection::open(&path).unwrap(),
                    crate::SqliteStorageOptions::default(),
                )
                .unwrap()
            };
            let store = open();
            let app = store.app_storage();
            if cached_before_prune {
                app.remember_encrypted_media_epoch_secret("aa", 0x8008, 7, &[1, 2, 3])
                    .unwrap();
            }
            app.record_app_event(&media_event("old", 10, 7)).unwrap();
            app.secure_prune_app_events_before("aa", 11, "local", &no_mentions)
                .unwrap();
            app.remember_encrypted_media_epoch_secret("aa", 0x8008, 7, &[9, 9, 9])
                .unwrap();
            assert_eq!(
                app.encrypted_media_epoch_secret("aa", 0x8008, 7).unwrap(),
                None,
                "cached before the prune: {cached_before_prune}; retirement must not \
                 depend on a key row existing at prune time"
            );
            drop(app);
            drop(store);

            let reopened = open().app_storage();
            reopened
                .remember_encrypted_media_epoch_secret("aa", 0x8008, 7, &[4, 5, 6])
                .unwrap();
            assert_eq!(
                reopened
                    .encrypted_media_epoch_secret("aa", 0x8008, 7)
                    .unwrap(),
                None,
                "cached before the prune: {cached_before_prune}"
            );
        }
    }

    #[test]
    fn v1_and_v2_references_share_one_exporter_secret_lifetime() {
        let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
        store
            .remember_encrypted_media_epoch_secret(
                "aa",
                GROUP_ENCRYPTED_MEDIA_V1_COMPONENT_ID,
                7,
                &[1, 2, 3],
            )
            .unwrap();
        store
            .record_app_event(&media_event_with_versions(
                "v1-old",
                10,
                7,
                &[ENCRYPTED_MEDIA_FORMAT_V1],
            ))
            .unwrap();
        store
            .record_app_event(&media_event_with_versions(
                "v2-new",
                20,
                7,
                &[ENCRYPTED_MEDIA_FORMAT_V2],
            ))
            .unwrap();

        let partial = store
            .secure_prune_app_events_before("aa", 15, "local", &no_mentions)
            .unwrap();
        assert_eq!(partial.pruned_messages, 1);
        assert_eq!(partial.pruned_media_epoch_secrets, 0);
        assert_eq!(
            store
                .encrypted_media_epoch_secret("aa", GROUP_ENCRYPTED_MEDIA_V1_COMPONENT_ID, 7)
                .unwrap(),
            Some(vec![1, 2, 3]),
            "a retained V2 sibling needs the same source-epoch exporter secret"
        );

        let final_sweep = store
            .secure_prune_app_events_before("aa", 21, "local", &no_mentions)
            .unwrap();
        assert_eq!(final_sweep.pruned_messages, 1);
        assert_eq!(final_sweep.pruned_media_epoch_secrets, 1);
        assert_eq!(
            store
                .encrypted_media_epoch_secret("aa", GROUP_ENCRYPTED_MEDIA_V1_COMPONENT_ID, 7)
                .unwrap(),
            None
        );
    }

    #[test]
    fn prune_failure_rolls_back_message_reference_secret_and_retirement() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        let app = store.app_storage();
        app.remember_encrypted_media_epoch_secret("aa", 0x8008, 7, &[1, 2, 3])
            .unwrap();
        app.record_app_event(&media_event("old", 10, 7)).unwrap();
        store
            .lock()
            .unwrap()
            .execute_batch(
                "CREATE TEMP TRIGGER abort_media_secret_delete
                 BEFORE DELETE ON encrypted_media_epoch_secrets
                 BEGIN
                    SELECT RAISE(ABORT, 'abort media secret delete');
                 END;",
            )
            .unwrap();

        let error = app
            .secure_prune_app_events_before("aa", 11, "local", &no_mentions)
            .expect_err("secret-delete failure must abort the whole prune");
        assert!(format!("{error}").contains("abort media secret delete"));
        assert_eq!(app.app_message_count().unwrap(), 1);
        assert!(secret_is_referenced(&store, "aa", 0x8008, 7));
        assert_eq!(
            app.encrypted_media_epoch_secret("aa", 0x8008, 7).unwrap(),
            Some(vec![1, 2, 3])
        );
        let retirement_watermarks: i64 = store
            .lock()
            .unwrap()
            .query_row(
                "SELECT count(*) FROM encrypted_media_epoch_secret_retirement_watermarks",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(retirement_watermarks, 0);
    }

    /// Regression for PR #3818 review: caching an epoch secret with an uppercase
    /// `group_id_hex` before recording an uppercase media event must mark the
    /// cached row `retention_managed = 1` under the canonical lowercase key and
    /// erase it when that message is pruned.
    #[test]
    fn uppercase_cache_before_attach_is_marked_retention_managed_and_erased_on_prune() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        let app = store.app_storage();

        app.remember_encrypted_media_epoch_secret(
            "AABB",
            GROUP_ENCRYPTED_MEDIA_V1_COMPONENT_ID,
            7,
            b"cached-before-attach",
        )
        .unwrap();

        let mut event = media_event("upper-media", 10, 7);
        event.group_id_hex = "AABB".to_owned();
        app.record_app_event(&event).unwrap();

        let (stored_group, retention_managed): (String, i64) = store
            .lock()
            .unwrap()
            .query_row(
                "SELECT group_id_hex, retention_managed
                 FROM encrypted_media_epoch_secrets
                 WHERE source_epoch = 7",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(stored_group, "aabb");
        assert_eq!(
            retention_managed, 1,
            "recording an uppercase media event must promote the cached secret to retention_managed = 1"
        );
        assert!(secret_is_referenced(
            &store,
            "aabb",
            GROUP_ENCRYPTED_MEDIA_V1_COMPONENT_ID,
            7
        ));

        let pruned = app
            .secure_prune_app_events_before("AABB", 11, "local", &no_mentions)
            .unwrap();
        assert_eq!(pruned.pruned_messages, 1);
        assert_eq!(pruned.pruned_media_epoch_secrets, 1);
        for casing in ["AABB", "AaBb", "aabb"] {
            assert_eq!(
                app.encrypted_media_epoch_secret(casing, GROUP_ENCRYPTED_MEDIA_V1_COMPONENT_ID, 7)
                    .unwrap(),
                None
            );
            assert!(
                !app.encrypted_media_epoch_secret_may_be_served(casing, 7)
                    .unwrap()
            );
        }
    }

    /// Regression for PR #3818 review: hot-path media-secret reads, writes, and
    /// attachment reference updates must use direct indexed `group_id_hex = ?1`
    /// lookups with no recursive loose-index-scan CTEs or `LOWER(...)` scans.
    #[test]
    fn encrypted_media_secret_hot_paths_use_direct_indexed_lookups() {
        thread_local! {
            static TRACED_SQLS: std::cell::RefCell<Vec<String>> = const { std::cell::RefCell::new(Vec::new()) };
        }
        fn record_queries(event: rusqlite::trace::TraceEvent<'_>) {
            if let rusqlite::trace::TraceEvent::Stmt(_, sql) = event
                && (sql.contains("encrypted_media_epoch_secrets")
                    || sql.contains("encrypted_media_epoch_secret_references")
                    || sql.contains("encrypted_media_epoch_secret_retirement_watermarks"))
            {
                TRACED_SQLS.with_borrow_mut(|sqls| sqls.push(sql.to_owned()));
            }
        }

        let store = SqliteAccountStorage::in_memory().unwrap();
        let app = store.app_storage();

        TRACED_SQLS.with_borrow_mut(Vec::clear);
        store
            .lock()
            .unwrap()
            .trace_v2(
                rusqlite::trace::TraceEventCodes::SQLITE_TRACE_STMT,
                Some(record_queries),
            )
            .unwrap();
        app.remember_encrypted_media_epoch_secret(
            "AABB",
            GROUP_ENCRYPTED_MEDIA_V1_COMPONENT_ID,
            7,
            b"secret",
        )
        .unwrap();
        let mut event = media_event("m1", 10, 7);
        event.group_id_hex = "AABB".to_owned();
        app.record_app_event(&event).unwrap();
        assert!(
            app.encrypted_media_epoch_secret("AABB", GROUP_ENCRYPTED_MEDIA_V1_COMPONENT_ID, 7)
                .unwrap()
                .is_some()
        );
        assert!(
            app.encrypted_media_epoch_secret_may_be_served("AABB", 7)
                .unwrap()
        );
        store
            .lock()
            .unwrap()
            .trace_v2(
                rusqlite::trace::TraceEventCodes::SQLITE_TRACE_STMT,
                None::<fn(rusqlite::trace::TraceEvent<'_>)>,
            )
            .unwrap();

        let sqls = TRACED_SQLS.take();
        assert!(!sqls.is_empty());
        assert!(
            sqls.iter().all(
                |s| !s.contains("WITH RECURSIVE") && !s.to_ascii_lowercase().contains("lower(")
            ),
            "media-secret hot paths must not run recursive CTEs or LOWER() scans: {sqls:?}"
        );
        let conn = store.lock().unwrap();
        for sql in sqls {
            if sql.trim_start().starts_with("INSERT") {
                continue;
            }
            let mut stmt = conn.prepare(&format!("EXPLAIN QUERY PLAN {sql}")).unwrap();
            let params_vec = vec!["aabb"; stmt.parameter_count()];
            let details: Vec<String> = stmt
                .query_map(rusqlite::params_from_iter(params_vec), |row| {
                    row.get::<_, String>(3)
                })
                .unwrap()
                .collect::<Result<Vec<_>, _>>()
                .unwrap();
            assert!(
                details.iter().any(|line| line.contains("SEARCH ")),
                "expected indexed SEARCH plan for `{sql}`, got {details:?}"
            );
            assert!(
                !details
                    .iter()
                    .any(|line| line.contains("SCAN ") && line != "SCAN CONSTANT ROW"),
                "must not full-table SCAN for `{sql}`, got {details:?}"
            );
        }
    }
}
