//! Account-private NIP-51 state. Never stored in the shared directory database.
#[cfg(test)]
use crate::SqliteAccountStorage;
use crate::{
    SqliteAppStorage, SqliteResultExt,
    base::connection::{canonical_group_id_hex, retry_on_busy},
};
use cgka_traits::storage::StorageResult;
use rusqlite::{OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockedUser {
    pub public_key: String,
    pub is_private: bool,
    pub created_at_ms: i64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockListSnapshot {
    pub revision: u64,
    pub users: Vec<BlockedUser>,
}

#[derive(Clone, Default)]
pub struct StoredBlockList {
    pub event_id: String,
    pub event_created_at: u64,
    pub public_tags: Vec<Vec<String>>,
    pub private_tags: Vec<Vec<String>>,
}

#[derive(Clone)]
pub struct PendingBlockPublication {
    pub target: String,
    pub blocked: bool,
    pub event_json: String,
}

impl SqliteAppStorage {
    /// Cheap policy probes for live subscriptions; never materialize the list.
    pub fn has_blocked_users(&self) -> StorageResult<bool> {
        self.lock()?
            .query_row("SELECT EXISTS(SELECT 1 FROM user_blocks)", [], |row| {
                row.get(0)
            })
            .storage()
    }

    pub fn block_list_revision(&self) -> StorageResult<u64> {
        let revision: i64 = self
            .lock()?
            .query_row("SELECT revision FROM user_block_list", [], |row| row.get(0))
            .storage()?;
        crate::i64_to_u64(revision)
    }

    pub fn block_list_snapshot(&self) -> StorageResult<BlockListSnapshot> {
        let conn = self.lock()?;
        let revision: i64 = conn
            .query_row("SELECT revision FROM user_block_list", [], |r| r.get(0))
            .storage()?;
        let mut stmt = conn.prepare("SELECT public_key, is_private, created_at_ms FROM user_blocks ORDER BY created_at_ms DESC, public_key").storage()?;
        let users = stmt
            .query_map([], |r| {
                Ok(BlockedUser {
                    public_key: r.get(0)?,
                    is_private: r.get(1)?,
                    created_at_ms: r.get(2)?,
                })
            })
            .storage()?
            .collect::<Result<Vec<_>, _>>()
            .storage()?;
        Ok(BlockListSnapshot {
            revision: crate::i64_to_u64(revision)?,
            users,
        })
    }

    pub fn direct_conversation_has_blocked_user(&self, group_id_hex: &str) -> StorageResult<bool> {
        let group_id_hex = canonical_group_id_hex(group_id_hex);
        self.lock()?.query_row("SELECT EXISTS(SELECT 1 FROM direct_conversation_members WHERE group_id_hex=?1 AND member_id_hex IN (SELECT public_key FROM user_blocks))",[group_id_hex.as_ref()],|r|r.get(0)).storage()
    }

    pub fn is_app_author_visible(&self, sender: &str, group_id_hex: &str) -> StorageResult<bool> {
        let group_id_hex = canonical_group_id_hex(group_id_hex);
        self.lock()?.query_row("SELECT NOT EXISTS(SELECT 1 FROM user_blocks WHERE public_key=?1) AND NOT EXISTS(SELECT 1 FROM blocked_pending_invites WHERE group_id_hex=?2)",params![sender,group_id_hex.as_ref()],|r|r.get(0)).storage()
    }

    /// Whether this account blocked the author of `message_id_hex`, found in
    /// whichever hop of `group_id_hex`'s ReInit lineage stores it, as the
    /// carrier of the attachment `ciphertext_sha256_hex` from `source_epoch`
    /// (mdk#4230). `None` unless that stored message, of any kind, has an
    /// `imeta` tag naming the ciphertext and (when it records one) the epoch,
    /// so a message cannot vouch for an attachment it does not carry.
    pub fn message_carrier_author_blocked(
        &self,
        group_id_hex: &str,
        message_id_hex: &str,
        source_epoch: u64,
        ciphertext_sha256_hex: &str,
    ) -> StorageResult<Option<bool>> {
        let message_id_hex = message_id_hex.to_ascii_lowercase();
        let Some(origin) = self.message_origin_group_id_hex(group_id_hex, &message_id_hex)? else {
            return Ok(None);
        };
        let epoch = crate::u64_to_i64(source_epoch)?;
        let field = format!(
            "ciphertext_sha256 {}",
            ciphertext_sha256_hex.to_ascii_lowercase()
        );
        self.connection.with_read_only(|conn| {
            conn.query_row(
                "SELECT a.sender IN (SELECT public_key FROM user_blocks) FROM app_events a
                 WHERE a.group_id_hex=?1 AND a.message_id_hex=?2
                   AND (a.source_epoch IS NULL OR a.source_epoch=?3)
                   AND EXISTS(SELECT 1 FROM json_each(CASE WHEN json_valid(a.tags_json)
                                AND json_type(a.tags_json)='array' THEN a.tags_json ELSE '[]' END) t,
                            json_each(CASE WHEN t.type='array' THEN t.value ELSE '[]' END) f
                        WHERE json_extract(t.value,'$[0]')='imeta' AND f.key>0
                          AND f.type='text' AND lower(f.value)=?4)",
                params![origin, message_id_hex, epoch, field],
                |r| r.get(0),
            )
            .optional()
            .storage()
        })
    }

    pub fn is_user_blocked(&self, public_key: &str) -> StorageResult<bool> {
        self.connection.with_read_only(|conn| {
            conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM user_blocks WHERE public_key=?1)",
                [public_key],
                |r| r.get(0),
            )
            .storage()
        })
    }

    pub fn stored_block_list(&self) -> StorageResult<StoredBlockList> {
        let conn = self.lock()?;
        let (event_id, event_created_at, public, private): (String, i64, String, String) = conn
            .query_row(
                "SELECT event_id,event_created_at,public_tags,private_tags FROM user_block_list",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .storage()?;
        Ok(StoredBlockList {
            event_id,
            event_created_at: crate::i64_to_u64(event_created_at)?,
            public_tags: serde_json::from_str(&public).map_err(json_error)?,
            private_tags: serde_json::from_str(&private).map_err(json_error)?,
        })
    }

    /// NIP-01: newest timestamp wins; lowest event id breaks equal-time ties.
    /// Entries and accepted version become visible in one transaction.
    ///
    /// The transaction reads the accepted version and then writes, so it takes
    /// the write lock up front. A deferred read-then-write transaction fails
    /// with `SQLITE_BUSY` at its first write, without waiting, when another
    /// connection to this file (the account engine's) commits after the read;
    /// an immediate one waits on `busy_timeout` and retries as a whole.
    pub fn adopt_block_list(
        &self,
        list: &StoredBlockList,
        entries: &[(String, bool)],
        now_ms: i64,
        local_account_id: &str,
        mention_classifier: &crate::app::chat_list::MentionClassifier<'_>,
    ) -> StorageResult<bool> {
        retry_on_busy(|| {
            let mut conn = self.lock()?;
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .storage()?;
            let (id, at): (String, i64) = tx
                .query_row(
                    "SELECT event_id,event_created_at FROM user_block_list",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .storage()?;
            let at = crate::i64_to_u64(at)?;
            if !id.is_empty()
                && (list.event_created_at < at
                    || (list.event_created_at == at && list.event_id >= id))
            {
                return Ok(false);
            }
            tx.execute_batch("CREATE TEMP TABLE IF NOT EXISTS incoming_user_blocks(public_key TEXT PRIMARY KEY, is_private INTEGER NOT NULL); DELETE FROM incoming_user_blocks;").storage()?;
            for (key, private) in entries {
                tx.execute("INSERT INTO incoming_user_blocks VALUES (?1,?2) ON CONFLICT(public_key) DO UPDATE SET is_private=min(is_private,excluded.is_private)",params![key,private]).storage()?;
            }
            tx.execute("DELETE FROM user_blocks WHERE public_key NOT IN (SELECT public_key FROM incoming_user_blocks)", []).storage()?;
            tx.execute("INSERT INTO user_blocks SELECT public_key,is_private,?1 FROM incoming_user_blocks WHERE true ON CONFLICT(public_key) DO UPDATE SET is_private=excluded.is_private", [now_ms]).storage()?;
            tx.execute("UPDATE user_block_list SET event_id=?1,event_created_at=?2,public_tags=?3,private_tags=?4,revision=revision+1",params![list.event_id,crate::u64_to_i64(list.event_created_at)?,serde_json::to_string(&list.public_tags).map_err(json_error)?,serde_json::to_string(&list.private_tags).map_err(json_error)?]).storage()?;
            tx.execute("DELETE FROM chat_list_unread_ready_groups", [])
                .storage()?;
            crate::app::chat_list::rebuild_all_chat_list_rows_tx(
                &tx,
                local_account_id,
                mention_classifier,
            )?;
            tx.commit().storage()?;
            Ok(true)
        })
    }

    /// An authenticated but unreadable replacement must not be overwritten even
    /// if a subsequent complete relay read happens not to return it.
    pub fn record_unreadable_block_list(
        &self,
        event_id: &str,
        created_at: u64,
    ) -> StorageResult<()> {
        self.lock()?.execute("UPDATE user_block_list SET unreadable_event_id=?1,unreadable_event_created_at=?2 WHERE unreadable_event_id='' OR unreadable_event_created_at < ?2 OR (unreadable_event_created_at=?2 AND unreadable_event_id > ?1)",params![event_id,crate::u64_to_i64(created_at)?]).storage()?;
        Ok(())
    }

    pub fn block_list_has_unreadable_replacement(&self) -> StorageResult<bool> {
        self.lock()?.query_row("SELECT unreadable_event_id!='' AND (event_id='' OR unreadable_event_created_at > event_created_at OR (unreadable_event_created_at=event_created_at AND unreadable_event_id < event_id)) FROM user_block_list",[],|r|r.get(0)).storage()
    }

    pub fn pending_block_publication(&self) -> StorageResult<Option<PendingBlockPublication>> {
        self.lock()?
            .query_row(
                "SELECT target,blocked,event_json FROM user_block_publication",
                [],
                |r| {
                    Ok(PendingBlockPublication {
                        target: r.get(0)?,
                        blocked: r.get(1)?,
                        event_json: r.get(2)?,
                    })
                },
            )
            .optional()
            .storage()
    }
    pub fn stage_block_publication(&self, pending: &PendingBlockPublication) -> StorageResult<()> {
        self.lock()?.execute("INSERT INTO user_block_publication VALUES (1,?1,?2,?3) ON CONFLICT(id) DO UPDATE SET target=excluded.target,blocked=excluded.blocked,event_json=excluded.event_json",params![pending.target,pending.blocked,pending.event_json]).storage()?;
        Ok(())
    }
    pub fn clear_block_publication(&self) -> StorageResult<()> {
        self.lock()?
            .execute("DELETE FROM user_block_publication", [])
            .storage()?;
        Ok(())
    }
    /// Persist suppression when notification generation itself observes a block,
    /// including events received before the block was adopted.
    pub fn suppress_blocked_notification(
        &self,
        sender: &str,
        group_id: &str,
        message_id: &str,
    ) -> StorageResult<bool> {
        let group_id = canonical_group_id_hex(group_id);
        let conn = self.lock()?;
        conn.execute("INSERT OR IGNORE INTO blocked_notification_suppressions SELECT ?1,?2 WHERE EXISTS(SELECT 1 FROM user_blocks WHERE public_key=?3)",params![group_id.as_ref(),message_id,sender]).storage()?;
        conn.query_row("SELECT EXISTS(SELECT 1 FROM blocked_notification_suppressions WHERE group_id=?1 AND message_id=?2)",params![group_id.as_ref(),message_id],|r|r.get(0)).storage()
    }

    pub fn blocked_notification_suppressed(
        &self,
        group_id: &str,
        message_id: &str,
    ) -> StorageResult<bool> {
        let group_id = canonical_group_id_hex(group_id);
        self.lock()?.query_row("SELECT EXISTS(SELECT 1 FROM blocked_notification_suppressions WHERE group_id=?1 AND message_id=?2)",params![group_id.as_ref(),message_id],|r|r.get(0)).storage()
    }
    pub fn dismiss_blocked_welcome(&self, message_id: &str) -> StorageResult<()> {
        self.lock()?
            .execute(
                "INSERT OR IGNORE INTO blocked_welcome_dismissals VALUES (?1)",
                [message_id],
            )
            .storage()?;
        Ok(())
    }
    pub fn is_blocked_welcome_dismissed(&self, message_id: &str) -> StorageResult<bool> {
        self.lock()?
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM blocked_welcome_dismissals WHERE message_id=?1)",
                [message_id],
                |r| r.get(0),
            )
            .storage()
    }
}

impl cgka_traits::peeler::WelcomeAuthorBlockChecker for SqliteAppStorage {
    fn is_welcome_author_blocked(
        &self,
        author: &cgka_traits::types::MemberId,
    ) -> StorageResult<bool> {
        self.is_user_blocked(&hex::encode(author.as_slice()))
    }

    fn record_blocked_welcome_dismissed(
        &self,
        welcome_message_id: &cgka_traits::types::MessageId,
    ) -> StorageResult<()> {
        self.dismiss_blocked_welcome(&hex::encode(welcome_message_id.as_slice()))
    }
}

fn json_error(_: serde_json::Error) -> cgka_traits::storage::StorageError {
    cgka_traits::storage::StorageError::Serialization("invalid block-list state".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn adopt(store: &SqliteAccountStorage, id: &str, at: u64, entries: &[(&str, bool)]) -> bool {
        store
            .app_storage()
            .adopt_block_list(
                &StoredBlockList {
                    event_id: id.into(),
                    event_created_at: at,
                    ..Default::default()
                },
                &entries
                    .iter()
                    .map(|(k, p)| (k.to_string(), *p))
                    .collect::<Vec<_>>(),
                100,
                "local",
                &|_, _| false,
            )
            .unwrap()
    }
    #[test]
    fn user_blocks_versions_and_public_precedence() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        assert!(!store.app_storage().has_blocked_users().unwrap());
        assert!(adopt(
            &store,
            "bb",
            10,
            &[("alice", true), ("alice", false), ("bob", true)]
        ));
        let first = store.app_storage().block_list_snapshot().unwrap();
        assert!(store.app_storage().has_blocked_users().unwrap());
        assert_eq!(
            first
                .users
                .iter()
                .map(|u| u.public_key.as_str())
                .collect::<Vec<_>>(),
            ["alice", "bob"]
        );
        assert!(!first.users[0].is_private);
        assert!(!adopt(&store, "cc", 10, &[]));
        assert!(!adopt(&store, "aa", 9, &[]));
        assert_eq!(store.app_storage().block_list_snapshot().unwrap(), first);
        assert!(store.app_storage().has_blocked_users().unwrap());
        assert!(adopt(&store, "aa", 10, &[]));
        assert!(
            store
                .app_storage()
                .block_list_snapshot()
                .unwrap()
                .users
                .is_empty()
        );
        assert_eq!(
            store.app_storage().block_list_snapshot().unwrap().revision,
            first.revision + 1
        );
        assert!(!store.app_storage().has_blocked_users().unwrap());
    }
    #[test]
    fn unreadable_block_replacements_use_newest_timestamp_then_lowest_id() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        let app = store.app_storage();
        assert!(!app.block_list_has_unreadable_replacement().unwrap());
        app.record_unreadable_block_list("cc", 9).unwrap();
        assert!(app.block_list_has_unreadable_replacement().unwrap());
        assert!(adopt(&store, "bb", 10, &[]));
        assert!(!app.block_list_has_unreadable_replacement().unwrap());
        for (incoming_id, incoming_at, kept_id, kept_at, blocks_edit) in [
            ("aa", 8, "cc", 9, false),
            ("dd", 9, "cc", 9, false),
            ("bb", 9, "bb", 9, false),
            ("cc", 10, "cc", 10, false),
            ("bb", 10, "bb", 10, false),
            ("aa", 10, "aa", 10, true),
            ("zz", 11, "zz", 11, true),
        ] {
            app.record_unreadable_block_list(incoming_id, incoming_at)
                .unwrap();
            let kept: (String, i64) = app
                .lock()
                .unwrap()
                .query_row(
                    "SELECT unreadable_event_id,unreadable_event_created_at FROM user_block_list",
                    [],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .unwrap();
            assert_eq!(kept, (kept_id.into(), kept_at));
            assert_eq!(
                app.block_list_has_unreadable_replacement().unwrap(),
                blocks_edit
            );
        }
        // Resolving the exact event, a lower equal-time id, or a newer readable
        // list must all supersede the previously unreadable replacement.
        assert!(adopt(&store, "zz", 11, &[]));
        assert!(!app.block_list_has_unreadable_replacement().unwrap());
        assert!(adopt(&store, "yy", 11, &[]));
        assert!(!app.block_list_has_unreadable_replacement().unwrap());
        app.record_unreadable_block_list("xx", 11).unwrap();
        assert!(app.block_list_has_unreadable_replacement().unwrap());
        assert!(adopt(&store, "aa", 12, &[]));
        assert!(!app.block_list_has_unreadable_replacement().unwrap());
    }
    #[test]
    fn user_blocks_transaction_failure_preserves_list_and_revision() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        adopt(&store, "a", 1, &[("alice", true)]);
        let before = store.app_storage().block_list_snapshot().unwrap();
        store.lock().unwrap().execute_batch("CREATE TRIGGER fail_block_version BEFORE UPDATE ON user_block_list BEGIN SELECT RAISE(ABORT,'injected'); END;").unwrap();
        let refused = store.app_storage().adopt_block_list(
            &StoredBlockList {
                event_id: "b".into(),
                event_created_at: 2,
                ..Default::default()
            },
            &[],
            200,
            "local",
            &|_, _| false,
        );
        assert!(
            matches!(
                &refused,
                Err(cgka_traits::storage::StorageError::Backend(message))
                    if message.contains("injected")
            ),
            "{refused:?}"
        );
        assert_eq!(store.app_storage().block_list_snapshot().unwrap(), before);
    }
    /// mdk#3046: the account engine writes to the same file through its own
    /// connection. Adopting a block list while that connection holds the write
    /// lock must wait for it, not fail at its first write.
    #[test]
    fn user_blocks_adoption_waits_for_another_connections_writer() {
        use std::cell::Cell;
        use std::sync::mpsc;
        use std::time::Duration;

        thread_local! {
            static BUSY_OBSERVED: Cell<Option<mpsc::Sender<()>>> = const { Cell::new(None) };
        }
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("account.sqlite");
        let key = crate::SqlCipherKey::raw([7; 32]);
        let store = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
        adopt(&store, "b", 1, &[("alice", true)]);
        let engine = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
        engine
            .lock()
            .unwrap()
            .execute_batch(
                "BEGIN IMMEDIATE; INSERT INTO blocked_welcome_dismissals VALUES ('engine');",
            )
            .unwrap();
        let (busy_tx, busy_rx) = mpsc::channel();
        let writer = store.clone();
        let worker = std::thread::spawn(move || {
            BUSY_OBSERVED.set(Some(busy_tx));
            writer
                .lock()
                .unwrap()
                .busy_handler(Some(|attempt| {
                    BUSY_OBSERVED.with(|signal| {
                        if let Some(signal) = signal.take() {
                            let _ = signal.send(());
                        }
                    });
                    std::thread::sleep(Duration::from_millis(5));
                    attempt < 1_000
                }))
                .unwrap();
            writer.app_storage().adopt_block_list(
                &StoredBlockList {
                    event_id: "a".into(),
                    event_created_at: 2,
                    ..Default::default()
                },
                &[("bob".into(), true)],
                200,
                "local",
                &|_, _| false,
            )
        });
        // Commit the other connection's write only once adoption is waiting on
        // it. A deferred adoption never waits: it fails before this times out.
        let observed = busy_rx.recv_timeout(Duration::from_secs(5));
        let committed = engine.lock().unwrap().execute_batch("COMMIT");
        let adopted = worker.join().unwrap();
        committed.unwrap();
        assert!(matches!(adopted, Ok(true)), "{adopted:?}");
        observed.unwrap();
        let app = store.app_storage();
        assert!(app.is_user_blocked("bob").unwrap());
        assert!(!app.is_user_blocked("alice").unwrap());
        assert!(app.is_blocked_welcome_dismissed("engine").unwrap());
        store.close().unwrap();
        engine.close().unwrap();
    }
    #[test]
    fn user_blocks_pending_and_dismissal_survive_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("account.sqlite");
        let key = crate::SqlCipherKey::raw([7; 32]);
        let store = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
        let app = store.app_storage();
        app.record_app_event(&crate::StoredAppEvent {
            group_id_hex: "group".into(),
            message_id_hex: "already-received".into(),
            source_message_id_hex: Some("source".into()),
            source_epoch: Some(1),
            direction: "received".into(),
            sender: "alice".into(),
            plaintext: "received before blocking".into(),
            kind: 9,
            tags: Vec::new(),
            recorded_at: 1,
            received_at: 1,
            origin_commit_id: None,
            moderation_grant: false,
        })
        .unwrap();
        assert!(
            !app.suppress_blocked_notification("alice", "group", "already-received")
                .unwrap()
        );
        adopt(&store, "a", 1, &[("alice", true)]);
        assert!(
            app.suppress_blocked_notification("alice", "group", "already-received")
                .unwrap()
        );
        assert!(
            !app.suppress_blocked_notification("bob", "group", "unrelated")
                .unwrap()
        );
        assert!(
            !app.blocked_notification_suppressed("another-group", "already-received")
                .unwrap()
        );
        store
            .app_storage()
            .stage_block_publication(&PendingBlockPublication {
                target: "bob".into(),
                blocked: true,
                event_json: "signed bytes".into(),
            })
            .unwrap();
        store
            .app_storage()
            .dismiss_blocked_welcome("welcome")
            .unwrap();
        drop(app);
        drop(store);
        let reopened = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
        assert!(reopened.app_storage().is_user_blocked("alice").unwrap());
        let pending = reopened
            .app_storage()
            .pending_block_publication()
            .unwrap()
            .unwrap();
        assert_eq!(
            (
                pending.target.as_str(),
                pending.blocked,
                pending.event_json.as_str()
            ),
            ("bob", true, "signed bytes")
        );
        assert!(
            reopened
                .app_storage()
                .is_blocked_welcome_dismissed("welcome")
                .unwrap()
        );
        let app = reopened.app_storage();
        assert!(
            app.blocked_notification_suppressed("group", "already-received")
                .unwrap()
        );
        app.clear_block_publication().unwrap();
        assert!(app.pending_block_publication().unwrap().is_none());
        assert!(app.is_user_blocked("alice").unwrap());
        assert!(adopt(&reopened, "b", 2, &[]));
        assert!(
            app.suppress_blocked_notification("alice", "group", "already-received")
                .unwrap()
        );
        assert!(
            !app.suppress_blocked_notification("alice", "group", "after-unblock")
                .unwrap()
        );
        drop(app);
        drop(reopened);
        let reopened = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
        let app = reopened.app_storage();
        assert!(app.pending_block_publication().unwrap().is_none());
        assert!(app.is_blocked_welcome_dismissed("welcome").unwrap());
        assert!(!app.has_blocked_users().unwrap());
        assert!(
            app.blocked_notification_suppressed("group", "already-received")
                .unwrap()
        );
        assert!(
            !app.blocked_notification_suppressed("another-group", "already-received")
                .unwrap()
        );
        assert!(
            !app.blocked_notification_suppressed("group", "unrelated")
                .unwrap()
        );
    }
}
